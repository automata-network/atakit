pub mod deps;
pub mod destroy;
pub mod disk;
pub mod firewall;
pub mod image;
pub mod instance;

use std::collections::BTreeMap;

use crate::error::CloudError;
use crate::exec::CommandRunner;
use crate::naming::ResourceNames;
use crate::plan::*;
use crate::provider::{deployment_firewall_ports, CloudProvider, DeployOptions, DestroyOptions};
use crate::state::DeployState;

/// GCP cloud provider.
pub struct GcpProvider {
    pub project: String,
    pub zone: String,
}

impl GcpProvider {
    pub fn new(project: String, zone: String) -> Self {
        Self { project, zone }
    }

    /// Create from a deploy state's GCP resources.
    pub fn from_state(state: &DeployState) -> Result<Self, CloudError> {
        let gcp = state
            .resources
            .gcp
            .as_ref()
            .ok_or_else(|| CloudError::State {
                message: "deployment has no GCP resources".to_string(),
            })?;
        Ok(Self {
            project: gcp.project.clone(),
            zone: gcp.zone.clone(),
        })
    }
}

fn apply_console_policy(metadata: &mut BTreeMap<String, String>, image_ref: &str) {
    // Instance metadata takes precedence over GCP project metadata.
    if !image_ref.ends_with("-debug") {
        metadata.retain(|key, _| {
            !key.eq_ignore_ascii_case("serial-port-enable")
                && !key.eq_ignore_ascii_case("serial-port-logging-enable")
        });
        metadata.insert("serial-port-enable".into(), "false".into());
        metadata.insert("serial-port-logging-enable".into(), "false".into());
    }
}

#[async_trait::async_trait]
impl CloudProvider for GcpProvider {
    fn check_deps(&self) -> Result<(), CloudError> {
        deps::check_gcloud()
    }

    async fn plan_deploy(&self, opts: &DeployOptions) -> Result<DeployPlan, CloudError> {
        crate::init::validate_attach_disks_for_platform(
            crate::PlatformKind::Gcp,
            &opts.attached_disks,
        )?;
        let names = ResourceNames::for_gcp(&opts.instance_name, &opts.image_ref);
        let mut steps = vec![DeployStep::CheckDeps];

        // Image upload/verify.
        let image_source = opts
            .source_image_path
            .clone()
            .or_else(|| opts.target.metadata.get("image_path").cloned());
        steps.push(DeployStep::UploadImage {
            bucket: names.bucket.clone(),
            image_name: names.image.clone(),
            source_path: image_source,
            certs_dir: opts.source_image_certs_dir.clone(),
            cc_types: opts.cc_types.clone(),
            force: opts.force_image,
        });

        // Firewall - always open the cvm-agent ports (2024 portal/measurements,
        // 1024 workload init), plus workload ports. Skipping these breaks
        // `fetch-platform-measurements` and image-only deploys (gcloud
        // `--rules=` rejects an empty list).
        // workload_ports are already resolved "port/proto" strings from the manifest.
        let ports = deployment_firewall_ports(opts);
        steps.push(DeployStep::OpenPorts {
            firewall_rule: names.firewall.clone(),
            ports,
        });

        // Disks from the workload manifest.
        // G4 and C4 require Hyperdisk for workload disks.
        let disk_type = if opts.target.vmtype.starts_with("c4-standard-")
            || opts.target.vmtype == "g4-standard-48"
        {
            "hyperdisk-balanced"
        } else {
            "pd-balanced"
        };
        let mut disks_to_create = Vec::new();
        let mut instance_disks = Vec::new();
        for (disk_name, index, size_gb) in &opts.workload_disks {
            if let Some(existing_name) = opts.attached_disks.get(disk_name) {
                instance_disks.push(DiskSpec {
                    performance: None,
                    name: existing_name.clone(),
                    device_name: disk_name.clone(),
                    index: *index,
                    size_gb: *size_gb,
                    disk_type: disk_type.to_string(),
                    existing: true,
                });
            } else {
                let mut spec = DiskSpec {
                    performance: None,
                    name: format!("{}-{disk_name}", names.instance),
                    device_name: disk_name.clone(),
                    index: *index,
                    size_gb: *size_gb,
                    disk_type: disk_type.to_string(),
                    existing: false,
                };
                opts.disk_configuration.apply(&mut spec);
                if spec.disk_type != "local-ssd" {
                    disks_to_create.push(spec.clone());
                    instance_disks.push(spec);
                }
            }
        }
        if !disks_to_create.is_empty() {
            steps.push(DeployStep::CreateDisks {
                disks: disks_to_create,
                resource_group: None,
            });
        }

        let mut instance_metadata = opts.metadata.clone();
        apply_console_policy(&mut instance_metadata, &opts.image_ref);
        let metadata: Vec<(String, String)> = instance_metadata
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .chain(
                opts.init_auth
                    .iter()
                    .map(|value| ("atakit-init-auth".to_string(), value.clone())),
            )
            .collect();
        steps.push(DeployStep::CreateInstance {
            spot: opts.target.spot,
            boot_disk_performance: opts.disk_configuration.boot.clone(),
            instance_name: names.instance.clone(),
            machine_type: opts.target.vmtype.clone(),
            zone: self.zone.clone(),
            image: names.image.clone(),
            cc_type: opts.target.resolved_cc_type(crate::PlatformKind::Gcp)?,
            metadata,
            disks: instance_disks,
            boot_disk_size_gb: opts.boot_disk_size_gb,
            static_ip: opts.static_ip.clone(),
        });

        if !opts.skip_init {
            // Wait for portal.
            steps.push(DeployStep::WaitForPortal {
                timeout_secs: crate::init::PORTAL_READINESS_TIMEOUT_SECONDS,
            });
            // Initialize workload.
            steps.push(DeployStep::InitializeWorkload {
                archive_path: opts.archive_path.clone(),
            });
        }

        Ok(DeployPlan { steps })
    }

    async fn execute_step(
        &self,
        step: &DeployStep,
        runner: &dyn CommandRunner,
        verbose: bool,
    ) -> Result<StepResult, CloudError> {
        let mut updates = ResourceUpdates::default();

        match step {
            DeployStep::CheckDeps => {
                self.check_deps()?;
            }

            DeployStep::UploadImage {
                bucket,
                image_name,
                source_path,
                certs_dir,
                cc_types,
                force,
            } => {
                let exists = image::check_image_exists(&self.project, image_name, runner).await?;
                if exists && *force {
                    tracing::info!("force: deleting existing image '{image_name}'");
                    image::delete_image(&self.project, image_name, runner).await?;
                    image::delete_bucket(bucket, runner).await.ok();
                } else if exists {
                    tracing::info!("image '{image_name}' already exists, skipping upload");
                }
                if !exists || *force {
                    if let Some(src) = source_path {
                        let certs =
                            certs_dir
                                .as_deref()
                                .ok_or_else(|| CloudError::ImageUploadFailed {
                                    message: format!(
                                        "cannot register GCE image '{image_name}': no \
                                     secure_boot_certs/ directory resolved for the \
                                     base image. atakit requires Secure Boot to be \
                                     enabled on every CVM deploy."
                                    ),
                                })?;
                        image::ensure_bucket(&self.project, bucket, &self.zone, runner).await?;
                        let gcs_uri = image::upload_image(bucket, src, runner, verbose).await?;
                        image::register_image(
                            &self.project,
                            image_name,
                            &gcs_uri,
                            cc_types,
                            certs,
                            runner,
                        )
                        .await?;
                        updates.bucket = Some(bucket.clone());
                    } else {
                        return Err(CloudError::ImageUploadFailed {
                            message: format!(
                                "GCE image '{image_name}' does not exist and no source file was provided"
                            ),
                        });
                    }
                }
                updates.image = Some(image_name.clone());
            }

            DeployStep::OpenPorts {
                firewall_rule,
                ports,
            } => {
                if firewall::check_firewall_exists(&self.project, firewall_rule, runner).await? {
                    tracing::info!("firewall rule '{firewall_rule}' already exists");
                } else {
                    firewall::create_firewall(&self.project, firewall_rule, ports, runner).await?;
                }
                updates.firewall_rule = Some(firewall_rule.clone());
            }

            DeployStep::CreateDisks { disks, .. } => {
                for spec in disks {
                    if spec.existing {
                        return Err(CloudError::DiskError {
                            message: format!(
                                "existing attached disk '{}' must not be created",
                                spec.name
                            ),
                        });
                    }
                    if !runner
                        .creation_recorded(&format!("disk:{}", spec.device_name))
                        .await?
                        && disk::check_disk_exists(&self.project, &self.zone, &spec.name, runner)
                            .await?
                    {
                        return Err(CloudError::DiskError {
                            message: format!("disk '{}' already exists; refusing to reuse or initialize an unowned disk", spec.name),
                        });
                    } else {
                        disk::create_disk(&self.project, &self.zone, spec, runner).await?;
                    }
                    updates.disks.push(spec.name.clone());
                }
            }

            DeployStep::CreateInstance {
                spot,
                boot_disk_performance,
                instance_name,
                machine_type,
                zone,
                image,
                cc_type,
                metadata,
                disks,
                boot_disk_size_gb,
                static_ip,
            } => {
                let recovering_instance = runner
                    .recorded_creation("instance")
                    .await?
                    .is_some_and(|c| c.result.is_some() || c.receipt.is_some());
                for disk in disks {
                    if disk.existing {
                        let observed = disk::validate_existing_disk(
                            &self.project,
                            zone,
                            disk,
                            recovering_instance.then_some(instance_name.as_str()),
                            runner,
                        )
                        .await?;
                        runner
                            .record_attached_disk(&crate::disk_inventory::AttachedDisk {
                                name: disk.name.clone(),
                                device_name: disk.device_name.clone(),
                                id: Some(observed.id),
                                index: Some(disk.index),
                            })
                            .await?;
                    } else {
                        disk::create_disk(&self.project, zone, disk, runner).await?;
                    }
                }
                let static_ip_address = if let Some(saved) =
                    runner.recorded_creation("instance").await?
                {
                    match saved.request {
                        crate::provisioning::CreateRequest::Gcp { body, .. } => body
                            ["networkInterfaces"][0]["accessConfigs"][0]["natIP"]
                            .as_str()
                            .map(str::to_owned),
                        _ => None,
                    }
                } else {
                    match static_ip {
                        Some(name) => Some(
                            instance::resolve_static_ip_address(&self.project, zone, name, runner)
                                .await?,
                        ),
                        None => None,
                    }
                };
                let ip = instance::create_instance(
                    &self.project,
                    zone,
                    instance_name,
                    machine_type,
                    image,
                    *cc_type,
                    *spot,
                    metadata,
                    disks,
                    *boot_disk_size_gb,
                    boot_disk_performance.as_ref(),
                    static_ip_address.as_deref(),
                    runner,
                )
                .await?;
                updates.instance = Some(instance_name.clone());
                updates.external_ip = Some(ip);
            }

            DeployStep::WaitForPortal { .. } => {
                // IP must be set from a previous step - caller passes it.
                // This will be handled by the CLI layer.
            }

            DeployStep::InitializeWorkload { .. } => {
                // Handled by the CLI layer (calls init::post_init).
            }

            // Azure / AWS / QEMU steps - should not be executed by GCP provider.
            DeployStep::CreateResourceGroup { .. }
            | DeployStep::UploadImageAzure { .. }
            | DeployStep::CreateInstanceAzure { .. }
            | DeployStep::UploadImageAws { .. }
            | DeployStep::CreateInstanceAws { .. }
            | DeployStep::StartLocalVm { .. } => {
                return Err(CloudError::State {
                    message: "non-GCP step executed by GCP provider".to_string(),
                });
            }
        }

        Ok(StepResult {
            resource_updates: updates,
        })
    }

    fn plan_destroy(
        &self,
        state: &DeployState,
        opts: &DestroyOptions,
    ) -> Result<DestroyPlan, CloudError> {
        let gcp = state
            .resources
            .gcp
            .as_ref()
            .ok_or_else(|| CloudError::State {
                message: "no GCP resources in state".to_string(),
            })?;

        let mut steps = Vec::new();

        // Delete instance first.
        if let Some(ref name) = gcp.instance {
            steps.push(DestroyStep::DeleteInstance { name: name.clone() });
        }

        // Delete disks (unless preserved).
        if !opts.preserve.contains(&"disks".to_string()) && !gcp.disks.is_empty() {
            steps.push(DestroyStep::DeleteDisks {
                names: gcp.disks.clone(),
                resource_group: None,
            });
        }

        // Delete firewall (unless preserved).
        if !opts.preserve.contains(&"firewall".to_string()) {
            if let Some(ref name) = gcp.firewall_rule {
                steps.push(DestroyStep::DeleteFirewall { name: name.clone() });
            }
        }

        // Delete image (unless preserved).
        if !opts.preserve.contains(&"image".to_string()) {
            if let Some(ref name) = gcp.image {
                steps.push(DestroyStep::DeleteImage { name: name.clone() });
            }
        }

        // Delete bucket (unless image preserved).
        if !opts.preserve.contains(&"image".to_string()) {
            if let Some(ref name) = gcp.bucket {
                steps.push(DestroyStep::DeleteBucket { name: name.clone() });
            }
        }

        Ok(DestroyPlan { steps })
    }

    async fn execute_destroy_step(
        &self,
        step: &DestroyStep,
        runner: &dyn CommandRunner,
        _verbose: bool,
    ) -> Result<(), CloudError> {
        match step {
            DestroyStep::DeleteInstance { name } => {
                instance::delete_instance(&self.project, &self.zone, name, runner).await
            }
            DestroyStep::DeleteDisks { names, .. } => {
                for name in names {
                    disk::delete_disk(&self.project, &self.zone, name, runner).await?;
                }
                Ok(())
            }
            DestroyStep::DeleteFirewall { name } => {
                firewall::delete_firewall(&self.project, name, runner).await
            }
            DestroyStep::DeleteImage { name } => {
                image::delete_image(&self.project, name, runner).await
            }
            DestroyStep::DeleteBucket { name } => image::delete_bucket(name, runner).await,

            // Azure / AWS / QEMU steps.
            DestroyStep::DeleteAzureResource { .. }
            | DestroyStep::DeleteResourceGroup { .. }
            | DestroyStep::DeleteImageVersion { .. }
            | DestroyStep::DeleteImageDefinition { .. }
            | DestroyStep::DeleteSecurityGroup { .. }
            | DestroyStep::DeleteAmi { .. }
            | DestroyStep::DeleteS3Bucket { .. }
            | DestroyStep::StopLocalVm { .. }
            | DestroyStep::RemoveLocalInstanceDir { .. } => Err(CloudError::State {
                message: "non-GCP destroy step executed by GCP provider".to_string(),
            }),
        }
    }

    async fn get_instance_ip(
        &self,
        state: &DeployState,
        runner: &dyn CommandRunner,
    ) -> Result<Option<String>, CloudError> {
        let instance_name = state
            .resources
            .gcp
            .as_ref()
            .and_then(|g| g.instance.as_ref())
            .ok_or_else(|| CloudError::State {
                message: "no instance in state".to_string(),
            })?;
        instance::get_instance_ip(&self.project, &self.zone, instance_name, runner).await
    }

    async fn get_serial_output(
        &self,
        state: &DeployState,
        runner: &dyn CommandRunner,
    ) -> Result<String, CloudError> {
        let instance_name = state
            .resources
            .gcp
            .as_ref()
            .and_then(|g| g.instance.as_ref())
            .ok_or_else(|| CloudError::State {
                message: "no instance in state".to_string(),
            })?;
        instance::get_serial_output(&self.project, &self.zone, instance_name, runner).await
    }

    fn ssh_command(&self, state: &DeployState) -> Result<Vec<String>, CloudError> {
        let instance_name = state
            .resources
            .gcp
            .as_ref()
            .and_then(|g| g.instance.as_ref())
            .ok_or_else(|| CloudError::State {
                message: "no instance in state".to_string(),
            })?;
        Ok(vec![
            "gcloud".to_string(),
            "compute".to_string(),
            "ssh".to_string(),
            instance_name.clone(),
            "--project".to_string(),
            self.project.clone(),
            "--zone".to_string(),
            self.zone.clone(),
        ])
    }

    fn serial_command(&self, state: &DeployState) -> Result<Vec<String>, CloudError> {
        let instance_name = state
            .resources
            .gcp
            .as_ref()
            .and_then(|g| g.instance.as_ref())
            .ok_or_else(|| CloudError::State {
                message: "no instance in state".to_string(),
            })?;
        Ok(vec![
            "gcloud".to_string(),
            "compute".to_string(),
            "connect-to-serial-port".to_string(),
            instance_name.clone(),
            "--project".to_string(),
            self.project.clone(),
            "--zone".to_string(),
            self.zone.clone(),
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn workload_disks_use_storage_supported_by_the_machine_type() {
        let provider = GcpProvider::new("project".into(), "us-central1-a".into());
        for (machine, expected_type) in [
            ("c4-standard-8", "hyperdisk-balanced"),
            ("g4-standard-48", "hyperdisk-balanced"),
            ("c3-standard-8", "pd-balanced"),
            ("n2d-standard-4", "pd-balanced"),
        ] {
            let target = serde_json::from_value(serde_json::json!({
                "provider": "gcp", "vmtype": machine
            }))
            .unwrap();
            let opts = DeployOptions {
                disk_configuration: Default::default(),
                init_auth: None,
                instance_name: "test-instance".into(),
                target_name: "test-target".into(),
                target,
                image_ref: "automata-linux:v0.3.5".into(),
                source_image_path: None,
                source_image_certs_dir: None,
                archive_path: "test.atawl".into(),
                archive_hash: String::new(),
                workload_name: "test-workload".into(),
                workload_version: "v0.0.1".into(),
                init_env: Default::default(),
                metadata: BTreeMap::new(),
                force_image: false,
                skip_init: true,
                cc_types: vec![],
                workload_ports: vec![],
                portal_ports: Default::default(),
                workload_disks: vec![("data".into(), 10, 10)],
                attached_disks: BTreeMap::new(),
                boot_disk_size_gb: None,
                static_ip: None,
                static_ip_resource_group: None,
            };
            let plan = provider.plan_deploy(&opts).await.unwrap();
            let mut checked_steps = 0;
            for step in &plan.steps {
                if let DeployStep::CreateDisks { disks, .. }
                | DeployStep::CreateInstance { disks, .. } = step
                {
                    assert_eq!(disks.len(), 1);
                    assert_eq!(disks[0].disk_type, expected_type, "{machine}");
                    assert_eq!(disks[0].device_name, "data");
                    assert_eq!(disks[0].size_gb, 10);
                    assert_eq!(disks[0].index, 10);
                    checked_steps += 1;
                }
            }
            assert_eq!(checked_steps, 2, "must create and attach the workload disk");
            let mut local_opts = opts;
            local_opts.target.vmtype = "c3-standard-8-lssd".into();
            local_opts.disk_configuration.disks.insert(
                "data".into(),
                crate::disk_profiles::DiskPerformance {
                    disk_type: "local-ssd".into(),
                    ..Default::default()
                },
            );
            let plan = provider.plan_deploy(&local_opts).await.unwrap();
            assert!(!plan
                .steps
                .iter()
                .any(|step| matches!(step, DeployStep::CreateDisks { .. })));
            assert!(plan.steps.iter().any(
                |step| matches!(step, DeployStep::CreateInstance { disks, .. } if disks.is_empty())
            ));
        }
    }

    #[test]
    fn release_image_overrides_serial_metadata_while_debug_image_keeps_it() {
        let mut release = BTreeMap::from([
            ("serial-port-enable".into(), "true".into()),
            ("serial-port-logging-enable".into(), "true".into()),
        ]);
        apply_console_policy(&mut release, "automata-linux:v0.3.5");
        assert_eq!(release.get("serial-port-enable").unwrap(), "false");
        assert_eq!(release.get("serial-port-logging-enable").unwrap(), "false");

        let mut debug = BTreeMap::from([("serial-port-enable".into(), "true".into())]);
        apply_console_policy(&mut debug, "automata-linux:v0.3.5-debug");
        assert_eq!(debug.get("serial-port-enable").unwrap(), "true");
    }

    #[tokio::test]
    async fn attached_disks_skip_creation_attach_to_vm_and_are_preserved_on_destroy() {
        let provider = GcpProvider::new("project".into(), "us-central1-a".into());
        let target = serde_json::from_value(serde_json::json!({
            "provider": "gcp", "vmtype": "g4-standard-48"
        }))
        .unwrap();
        let opts = DeployOptions {
            disk_configuration: Default::default(),
            init_auth: None,
            instance_name: "example-vm".into(),
            target_name: "g4-spot".into(),
            target,
            image_ref: "automata-linux:v0.4.0".into(),
            source_image_path: None,
            source_image_certs_dir: None,
            archive_path: "test.atawl".into(),
            archive_hash: String::new(),
            workload_name: "example-app".into(),
            workload_version: "v0.1.0".into(),
            init_env: Default::default(),
            metadata: BTreeMap::new(),
            force_image: false,
            skip_init: true,
            cc_types: vec![],
            workload_ports: vec![],
            portal_ports: Default::default(),
            workload_disks: vec![("models".into(), 1, 80), ("runtime".into(), 2, 32)],
            attached_disks: BTreeMap::from([("models".into(), "shared-models".into())]),
            boot_disk_size_gb: None,
            static_ip: None,
            static_ip_resource_group: None,
        };

        let plan = provider.plan_deploy(&opts).await.unwrap();
        let created_disks = plan.steps.iter().find_map(|s| match s {
            DeployStep::CreateDisks { disks, .. } => Some(disks),
            _ => None,
        });
        let created = created_disks.expect("runtime disk should still be created");
        assert_eq!(created.len(), 1);
        assert_eq!(created[0].device_name, "runtime");
        assert_eq!(created[0].name, "example-vm-runtime");
        assert!(!created[0].existing);

        let attached = plan
            .steps
            .iter()
            .find_map(|s| match s {
                DeployStep::CreateInstance { disks, .. } => Some(disks),
                _ => None,
            })
            .expect("instance step");
        assert_eq!(attached.len(), 2);
        assert_eq!(attached[0].device_name, "models");
        assert_eq!(attached[0].name, "shared-models");
        assert!(attached[0].existing);
        assert_eq!(attached[1].device_name, "runtime");
        assert!(!attached[1].existing);

        // When all workload disks are attached, CreateDisks is omitted completely.
        let mut all_attached = opts;
        all_attached
            .attached_disks
            .insert("runtime".into(), "existing-runtime".into());
        let plan_all = provider.plan_deploy(&all_attached).await.unwrap();
        assert!(!plan_all
            .steps
            .iter()
            .any(|s| matches!(s, DeployStep::CreateDisks { .. })));

        // Destroy plan deletes only owned created disks, never attached_disks,
        // and provisioning_cleanup skips attached disks from unrecorded retained_disks.
        let mut state = DeployState::new(crate::state::NewDeployParams {
            instance_name: "example-vm".into(),
            workload_publisher: "0x01".into(),
            workload_name: "example-app".into(),
            workload_version: "v0.1.0".into(),
            target_name: "g4-spot".into(),
            provider_name: "gcp".into(),
            platform: crate::PlatformKind::Gcp,
            image_ref: "automata-linux:v0.4.0".into(),
            base_image_ref: None,
            archive_path: String::new(),
            archive_hash: String::new(),
            init_env: Default::default(),
            portal_ports: Default::default(),
            total_steps: 4,
        });
        state.cloud_instance_id = Some("999".into());
        state.resources.gcp = Some(crate::state::GcpResources {
            project: "project".into(),
            zone: "us-central1-a".into(),
            instance: Some("example-vm".into()),
            disks: vec!["example-vm-runtime".into()],
            ..Default::default()
        });
        state.attached_disks.insert(
            "models".into(),
            crate::disk_inventory::AttachedDisk {
                name: "shared-models".into(),
                device_name: "models".into(),
                id: Some("4407688247581324541".into()),
                index: Some(1),
            },
        );
        state.created_disks.insert(
            "runtime".into(),
            crate::disk_inventory::CreatedDisk {
                creation_verified: true,
                specification: created[0].clone(),
                observed: crate::disk_inventory::ObservedDisk {
                    id: "123".into(),
                    disk_type: "hyperdisk-balanced".into(),
                    size_gb: 32,
                    iops: None,
                    throughput_mibps: None,
                },
            },
        );

        let destroy_plan = provider
            .plan_destroy(&state, &DestroyOptions { preserve: vec![] })
            .unwrap();
        let deleted_disks: Vec<String> = destroy_plan
            .steps
            .iter()
            .filter_map(|s| match s {
                DestroyStep::DeleteDisks { names, .. } => Some(names.clone()),
                _ => None,
            })
            .flatten()
            .collect();
        assert_eq!(deleted_disks, vec!["example-vm-runtime".to_string()]);

        struct MockCleanupRunner;
        #[async_trait::async_trait]
        impl CommandRunner for MockCleanupRunner {
            async fn run_capture(
                &self,
                _program: &str,
                args: &[&str],
            ) -> Result<crate::exec::CommandOutput, CloudError> {
                if args.starts_with(&["compute", "instances", "describe"]) {
                    Ok(crate::exec::CommandOutput {
                        status: 0,
                        stdout: serde_json::json!({
                            "id": "999",
                            "disks": [
                                {"boot": true, "source": "projects/project/zones/us-central1-a/disks/example-vm"},
                                {"boot": false, "deviceName": "models", "source": "projects/project/zones/us-central1-a/disks/shared-models"},
                                {"boot": false, "deviceName": "runtime", "source": "projects/project/zones/us-central1-a/disks/example-vm-runtime"}
                            ]
                        })
                        .to_string(),
                        stderr: String::new(),
                    })
                } else if args.starts_with(&["compute", "disks", "describe", "shared-models"]) {
                    Ok(crate::exec::CommandOutput {
                        status: 0,
                        stdout: serde_json::json!({
                            "id": "4407688247581324541",
                            "name": "shared-models",
                            "status": "READY",
                            "sizeGb": "128",
                            "type": "projects/project/zones/us-central1-a/diskTypes/hyperdisk-balanced"
                        })
                        .to_string(),
                        stderr: String::new(),
                    })
                } else if args.starts_with(&["compute", "disks", "describe", "example-vm-runtime"])
                {
                    Ok(crate::exec::CommandOutput {
                        status: 0,
                        stdout: serde_json::json!({
                            "id": "123",
                            "name": "example-vm-runtime",
                            "status": "READY",
                            "sizeGb": "32",
                            "type": "projects/project/zones/us-central1-a/diskTypes/hyperdisk-balanced"
                        })
                        .to_string(),
                        stderr: String::new(),
                    })
                } else {
                    unreachable!("unexpected gcloud call: {args:?}")
                }
            }
            async fn run_stream(
                &self,
                _program: &str,
                _args: &[&str],
                _verbose: bool,
            ) -> Result<crate::exec::CommandOutput, CloudError> {
                unreachable!()
            }
        }

        // disk_inventory::verify checks both created and attached disks.
        let obs = crate::disk_inventory::verify(&state, &MockCleanupRunner)
            .await
            .unwrap();
        assert_eq!(obs["models"].id, "4407688247581324541");
        assert_eq!(obs["runtime"].id, "123");

        // Identity replacement of an attached disk must fail verification.
        let mut replaced_state = state.clone();
        replaced_state.attached_disks.get_mut("models").unwrap().id = Some("wrong-id".into());
        assert!(
            crate::disk_inventory::verify(&replaced_state, &MockCleanupRunner)
                .await
                .unwrap_err()
                .to_string()
                .contains("was replaced")
        );

        // Cleanup records boot disk only; attached disk is NOT flagged as an unrecorded retained disk.
        state.created_boot_disk = Some(crate::disk_inventory::ObservedDisk {
            id: "boot-1".into(),
            disk_type: "hyperdisk-balanced".into(),
            size_gb: 40,
            iops: None,
            throughput_mibps: None,
        });
        assert!(
            crate::provisioning_cleanup::record_attachments(&mut state, &MockCleanupRunner)
                .await
                .unwrap()
        );
        assert!(state.cleanup.retained_disks.is_empty());

        crate::provisioning_cleanup::report_remaining(&mut state, &[], &MockCleanupRunner)
            .await
            .unwrap();
        assert_eq!(
            state
                .cleanup
                .remaining
                .get("attached disk shared-models")
                .map(String::as_str),
            Some("preserved operator-supplied disk; storage charges may continue")
        );
    }
}
