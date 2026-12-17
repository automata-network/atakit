use crate::{
    disk_inventory::{self, CreatedDisk},
    provisioning::{error, CreateRequest},
    CloudError, CommandRunner, DiskSpec,
};
use serde_json::{json, Value};

pub async fn create(
    region: &str,
    zone: &str,
    spec: &DiskSpec,
    runner: &dyn CommandRunner,
) -> Result<CreatedDisk, CloudError> {
    let mut args = vec![
        "ec2".into(),
        "create-volume".into(),
        "--region".into(),
        region.into(),
        "--availability-zone".into(),
        zone.into(),
        "--volume-type".into(),
        spec.disk_type.clone(),
        "--size".into(),
        spec.size_gb.to_string(),
        "--output".into(),
        "json".into(),
    ];
    if let Some(p) = &spec.performance {
        if let Some(v) = p.iops {
            args.extend(["--iops".into(), v.to_string()]);
        }
        if let Some(v) = p.throughput_mibps {
            args.extend(["--throughput".into(), v.to_string()]);
        }
    }
    let value = runner
        .create_resource(
            &format!("disk:{}", spec.device_name),
            &CreateRequest::Aws { args },
        )
        .await?;
    let observed = disk_inventory::aws_observation(&value)?;
    let mut record = CreatedDisk {
        creation_verified: false,
        specification: spec.clone(),
        observed,
    };
    runner.record_created_disk(&record).await?;
    disk_inventory::require_empty_source(&value, &["SnapshotId", "SourceVolumeId"])?;
    if value["AvailabilityZone"] != zone {
        return Err(error("AWS disk creation returned a different zone"));
    }
    disk_inventory::validate(spec, &record.observed)?;
    record.creation_verified = true;
    runner.record_created_disk(&record).await?;
    let current = disk_inventory::aws_volume(region, &record.observed.id, runner).await?;
    let actual = disk_inventory::aws_observation(&current)?;
    if actual.id != record.observed.id {
        return Err(error("AWS disk identity changed"));
    }
    disk_inventory::validate(spec, &actual)?;
    Ok(record)
}

/// Map a workload disk index (`0..=20`) to its AWS EBS device slot
/// (`/dev/sdf` through `/dev/sdz`).
pub fn device_name(index: u32) -> Result<String, CloudError> {
    if index > 20 {
        return Err(CloudError::Config {
            message: format!(
                "AWS workload disk index {index} exceeds maximum supported slot 20 (/dev/sdz)"
            ),
        });
    }
    Ok(format!("/dev/sd{}", (b'f' + index as u8) as char))
}

pub async fn attach(
    region: &str,
    instance: &str,
    disk: &CreatedDisk,
    runner: &dyn CommandRunner,
) -> Result<(), CloudError> {
    let device = device_name(disk.specification.index)?;
    let vm = disk_inventory::aws_instance(region, instance, runner).await?;
    let mappings = vm["BlockDeviceMappings"]
        .as_array()
        .ok_or_else(|| error("missing AWS attachment list"))?;
    let slot: Vec<_> = mappings
        .iter()
        .filter(|m| m["DeviceName"] == device)
        .collect();
    if slot.len() > 1
        || slot
            .first()
            .is_some_and(|m| m["Ebs"]["VolumeId"] != disk.observed.id)
    {
        return Err(error(
            "AWS disk attachment is occupied by a different volume",
        ));
    }
    if slot.is_empty() {
        if mappings
            .iter()
            .any(|m| m["Ebs"]["VolumeId"] == disk.observed.id)
        {
            return Err(error("AWS disk is attached at a different device"));
        }
        let value = disk_inventory::aws_volume(region, &disk.observed.id, runner).await?;
        let actual = disk_inventory::aws_observation(&value)?;
        disk_inventory::validate(&disk.specification, &actual)?;
        if actual.id != disk.observed.id
            || value["Attachments"]
                .as_array()
                .is_none_or(|a| !a.is_empty())
        {
            return Err(error("AWS volume identity or attachment changed"));
        }
        runner
            .run_capture(
                "aws",
                &[
                    "ec2",
                    "wait",
                    "volume-available",
                    "--region",
                    region,
                    "--volume-ids",
                    &disk.observed.id,
                ],
            )
            .await?;
        runner
            .run_capture(
                "aws",
                &[
                    "ec2",
                    "attach-volume",
                    "--region",
                    region,
                    "--instance-id",
                    instance,
                    "--volume-id",
                    &disk.observed.id,
                    "--device",
                    &device,
                    "--output",
                    "json",
                ],
            )
            .await?;
    }
    runner
        .run_capture(
            "aws",
            &[
                "ec2",
                "wait",
                "volume-in-use",
                "--region",
                region,
                "--volume-ids",
                &disk.observed.id,
            ],
        )
        .await?;
    // Separate attachments otherwise default to retaining the volume.
    let mapping = json!([{"DeviceName":device,"Ebs":{"VolumeId":disk.observed.id,"DeleteOnTermination":true}}]).to_string();
    let vm = disk_inventory::aws_instance(region, instance, runner).await?;
    let matches: Vec<_> = vm["BlockDeviceMappings"]
        .as_array()
        .ok_or_else(|| error("missing AWS attachments"))?
        .iter()
        .filter(|m| m["DeviceName"] == device && m["Ebs"]["VolumeId"] == disk.observed.id)
        .collect();
    if matches.len() != 1 {
        return Err(error("AWS attachment verification failed"));
    }
    if matches[0]["Ebs"]["DeleteOnTermination"] != true {
        runner
            .run_capture(
                "aws",
                &[
                    "ec2",
                    "modify-instance-attribute",
                    "--region",
                    region,
                    "--instance-id",
                    instance,
                    "--block-device-mappings",
                    &mapping,
                ],
            )
            .await?;
        let confirmed = disk_inventory::aws_instance(region, instance, runner).await?;
        if !confirmed["BlockDeviceMappings"]
            .as_array()
            .is_some_and(|m| {
                m.iter().any(|v| {
                    v["DeviceName"] == device
                        && v["Ebs"]["VolumeId"] == disk.observed.id
                        && v["Ebs"]["DeleteOnTermination"] == true
                })
            })
        {
            return Err(error(
                "AWS did not confirm DeleteOnTermination for the created disk",
            ));
        }
    }
    Ok(())
}

pub fn validate_volume_id(id: &str) -> Result<(), CloudError> {
    if !id.strip_prefix("vol-").is_some_and(|suffix| {
        !suffix.is_empty()
            && suffix
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }) {
        return Err(CloudError::Config {
            message: format!(
                "invalid AWS EBS volume ID '{id}'; expected 'vol-' followed by lowercase hex digits"
            ),
        });
    }
    Ok(())
}

/// Validate an existing operator-managed AWS EBS volume before attaching it.
///
/// Requires the volume to exist in the target region, meet `spec.size_gb`, and
/// be `available` and unattached (or `in-use` attached solely to
/// `expected_instance` during recovery). Returns `(observed, availability_zone)`.
pub async fn validate_existing_volume(
    region: &str,
    spec: &DiskSpec,
    expected_instance: Option<&str>,
    runner: &dyn CommandRunner,
) -> Result<(disk_inventory::ObservedDisk, String), CloudError> {
    validate_volume_id(&spec.name)?;
    let value = disk_inventory::aws_volume(region, &spec.name, runner)
        .await
        .map_err(|e| match e {
            CloudError::CommandFailed { ref stderr, .. }
                if stderr.contains("InvalidVolume.NotFound") =>
            {
                CloudError::DiskError {
                    message: format!(
                        "existing AWS volume '{}' was not found in region '{}'",
                        spec.name, region
                    ),
                }
            }
            other => other,
        })?;
    if value["VolumeId"].as_str() != Some(spec.name.as_str()) {
        return Err(CloudError::DiskError {
            message: format!(
                "AWS describe-volumes returned unexpected volume ID for '{}'",
                spec.name
            ),
        });
    }
    let attachments = value["Attachments"]
        .as_array()
        .ok_or_else(|| CloudError::DiskError {
            message: format!("existing AWS volume '{}' is missing Attachments", spec.name),
        })?;
    let mut other_instances = Vec::new();
    let mut attached_to_self = false;
    for attachment in attachments {
        let Some(inst) = attachment["InstanceId"].as_str() else {
            return Err(CloudError::DiskError {
                message: format!(
                    "existing AWS volume '{}' has an attachment without InstanceId",
                    spec.name
                ),
            });
        };
        if expected_instance == Some(inst) {
            attached_to_self = true;
        } else {
            other_instances.push(inst.to_string());
        }
    }
    if !other_instances.is_empty() {
        return Err(CloudError::DiskError {
            message: format!(
                "existing AWS volume '{}' is currently attached to instance(s): {}; detach it first",
                spec.name,
                other_instances.join(", ")
            ),
        });
    }
    let state = value["State"].as_str().unwrap_or("");
    let state_ok = state == "available" || (state == "in-use" && attached_to_self);
    if !state_ok {
        return Err(CloudError::DiskError {
            message: format!(
                "existing AWS volume '{}' is not available (state: '{}')",
                spec.name,
                if state.is_empty() { "unknown" } else { state }
            ),
        });
    }
    let zone = value["AvailabilityZone"]
        .as_str()
        .filter(|z| !z.is_empty())
        .ok_or_else(|| CloudError::DiskError {
            message: format!(
                "existing AWS volume '{}' is missing AvailabilityZone",
                spec.name
            ),
        })?
        .to_string();
    let observed = disk_inventory::aws_observation(&value)?;
    if observed.size_gb < spec.size_gb {
        return Err(CloudError::DiskError {
            message: format!(
                "existing AWS volume '{}' is {}GB, smaller than the {}GB required for workload disk '{}'",
                spec.name, observed.size_gb, spec.size_gb, spec.device_name
            ),
        });
    }
    Ok((observed, zone))
}

/// Attach a pre-existing operator-managed EBS volume without setting
/// `DeleteOnTermination=true`. Idempotent during recovery if already attached
/// to `instance` at the planned device slot.
pub async fn attach_existing(
    region: &str,
    zone: &str,
    instance: &str,
    spec: &DiskSpec,
    runner: &dyn CommandRunner,
) -> Result<disk_inventory::ObservedDisk, CloudError> {
    let device = device_name(spec.index)?;
    let vm = disk_inventory::aws_instance(region, instance, runner).await?;
    let mappings = vm["BlockDeviceMappings"]
        .as_array()
        .ok_or_else(|| error("missing AWS attachment list"))?;
    let slot: Vec<_> = mappings
        .iter()
        .filter(|m| m["DeviceName"] == device)
        .collect();
    if slot.len() > 1
        || slot
            .first()
            .is_some_and(|m| m["Ebs"]["VolumeId"] != spec.name)
    {
        return Err(error(
            "AWS disk attachment is occupied by a different volume",
        ));
    }
    let observed = if slot.is_empty() {
        if mappings.iter().any(|m| m["Ebs"]["VolumeId"] == spec.name) {
            return Err(error("AWS disk is attached at a different device"));
        }
        let (observed, vol_zone) = validate_existing_volume(region, spec, None, runner).await?;
        if vol_zone != zone {
            return Err(CloudError::DiskError {
                message: format!(
                    "existing AWS volume '{}' is in availability zone '{}', but instance '{}' is in '{}'",
                    spec.name, vol_zone, instance, zone
                ),
            });
        }
        runner
            .run_capture(
                "aws",
                &[
                    "ec2",
                    "attach-volume",
                    "--region",
                    region,
                    "--instance-id",
                    instance,
                    "--volume-id",
                    &spec.name,
                    "--device",
                    &device,
                    "--output",
                    "json",
                ],
            )
            .await?;
        observed
    } else {
        let (observed, vol_zone) =
            validate_existing_volume(region, spec, Some(instance), runner).await?;
        if vol_zone != zone {
            return Err(CloudError::DiskError {
                message: format!(
                    "existing AWS volume '{}' is in availability zone '{}', but instance '{}' is in '{}'",
                    spec.name, vol_zone, instance, zone
                ),
            });
        }
        observed
    };
    runner
        .run_capture(
            "aws",
            &[
                "ec2",
                "wait",
                "volume-in-use",
                "--region",
                region,
                "--volume-ids",
                &spec.name,
            ],
        )
        .await?;
    let vm = disk_inventory::aws_instance(region, instance, runner).await?;
    let matches: Vec<_> = vm["BlockDeviceMappings"]
        .as_array()
        .ok_or_else(|| error("missing AWS attachments"))?
        .iter()
        .filter(|m| {
            m["DeviceName"] == device
                && m["Ebs"]["VolumeId"] == spec.name
                && m["Ebs"]["Status"] == "attached"
        })
        .collect();
    if matches.len() != 1 {
        return Err(error(
            "AWS attachment verification failed (volume is not attached at the expected device)",
        ));
    }
    if matches[0]["Ebs"]["DeleteOnTermination"] != false {
        let mapping =
            json!([{"DeviceName":device,"Ebs":{"VolumeId":spec.name,"DeleteOnTermination":false}}])
                .to_string();
        runner
            .run_capture(
                "aws",
                &[
                    "ec2",
                    "modify-instance-attribute",
                    "--region",
                    region,
                    "--instance-id",
                    instance,
                    "--block-device-mappings",
                    &mapping,
                ],
            )
            .await?;
        let confirmed = disk_inventory::aws_instance(region, instance, runner).await?;
        if !confirmed["BlockDeviceMappings"]
            .as_array()
            .is_some_and(|m| {
                m.iter().any(|v| {
                    v["DeviceName"] == device
                        && v["Ebs"]["VolumeId"] == spec.name
                        && v["Ebs"]["Status"] == "attached"
                        && v["Ebs"]["DeleteOnTermination"] == false
                })
            })
        {
            return Err(error(
                "AWS did not confirm DeleteOnTermination=false for the attached existing volume",
            ));
        }
    }
    Ok(observed)
}

pub async fn delete(region: &str, id: &str, runner: &dyn CommandRunner) -> Result<(), CloudError> {
    // IDs, not names, are the deletion targets. A terminated instance may have
    // already removed this exact volume through DeleteOnTermination.
    match disk_inventory::aws_volume(region, id, runner).await {
        Err(CloudError::CommandFailed { stderr, .. })
            if stderr.contains("InvalidVolume.NotFound") =>
        {
            return Ok(())
        }
        Err(e) => return Err(e),
        Ok(v) => {
            if v["VolumeId"] != id || v["Attachments"].as_array().is_none_or(|a| !a.is_empty()) {
                return Err(error(
                    "refusing to delete an attached or mismatched AWS disk",
                ));
            }
        }
    }
    runner
        .run_capture(
            "aws",
            &[
                "ec2",
                "wait",
                "volume-available",
                "--region",
                region,
                "--volume-ids",
                id,
            ],
        )
        .await?;
    runner
        .run_capture(
            "aws",
            &[
                "ec2",
                "delete-volume",
                "--region",
                region,
                "--volume-id",
                id,
            ],
        )
        .await?;
    Ok(())
}

pub async fn subnet_zone(
    region: &str,
    subnet: &str,
    runner: &dyn CommandRunner,
) -> Result<String, CloudError> {
    let out = runner
        .run_capture(
            "aws",
            &[
                "ec2",
                "describe-subnets",
                "--region",
                region,
                "--subnet-ids",
                subnet,
                "--output",
                "json",
            ],
        )
        .await?;
    let value: Value = serde_json::from_str(&out.stdout)?;
    if value["Subnets"][0]["SubnetId"] != subnet {
        return Err(error("AWS subnet identity mismatch"));
    }
    value["Subnets"][0]["AvailabilityZone"]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| error("AWS subnet has no zone"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exec::CommandOutput;
    use std::collections::VecDeque;
    use std::sync::Mutex;

    struct QueueRunner {
        responses: Mutex<VecDeque<Result<CommandOutput, CloudError>>>,
        calls: Mutex<Vec<Vec<String>>>,
    }

    impl QueueRunner {
        fn new(responses: Vec<Result<CommandOutput, CloudError>>) -> Self {
            Self {
                responses: Mutex::new(responses.into()),
                calls: Mutex::new(Vec::new()),
            }
        }

        fn calls(&self) -> Vec<Vec<String>> {
            self.calls.lock().unwrap().clone()
        }
    }

    #[async_trait::async_trait]
    impl CommandRunner for QueueRunner {
        async fn run_capture(
            &self,
            program: &str,
            args: &[&str],
        ) -> Result<CommandOutput, CloudError> {
            let mut full = vec![program.to_string()];
            full.extend(args.iter().map(|s| s.to_string()));
            self.calls.lock().unwrap().push(full);
            self.responses
                .lock()
                .unwrap()
                .pop_front()
                .expect("unexpected command")
        }

        async fn run_stream(
            &self,
            _program: &str,
            _args: &[&str],
            _verbose: bool,
        ) -> Result<CommandOutput, CloudError> {
            unreachable!()
        }
    }

    fn ok_json(v: Value) -> Result<CommandOutput, CloudError> {
        Ok(CommandOutput {
            status: 0,
            stdout: v.to_string(),
            stderr: String::new(),
        })
    }

    fn attached_spec() -> DiskSpec {
        DiskSpec {
            performance: None,
            name: "vol-0123456789abcdef0".into(),
            device_name: "models".into(),
            index: 0,
            size_gb: 80,
            disk_type: "existing".into(),
            existing: true,
        }
    }

    #[test]
    fn validate_volume_id_enforces_lowercase_hex() {
        assert!(validate_volume_id("vol-0123456789abcdef0").is_ok());
        assert!(validate_volume_id("vol-1234abcd").is_ok());
        for bad in [
            "",
            "vol-",
            "vol-ABCDEF01",
            "vol-xyz",
            "my-disk",
            "rg/vol-1234",
        ] {
            assert!(validate_volume_id(bad).is_err(), "should reject {bad:?}");
        }
    }

    #[tokio::test]
    async fn validate_existing_volume_checks_availability_size_and_attachments() {
        let spec = attached_spec();
        let ok_runner = QueueRunner::new(vec![ok_json(json!({
            "Volumes": [{
                "VolumeId": "vol-0123456789abcdef0",
                "State": "available",
                "AvailabilityZone": "us-east-2a",
                "Size": 100,
                "VolumeType": "gp3",
                "Attachments": []
            }]
        }))]);
        let (obs, az) = validate_existing_volume("us-east-2", &spec, None, &ok_runner)
            .await
            .unwrap();
        assert_eq!(obs.id, "vol-0123456789abcdef0");
        assert_eq!(obs.size_gb, 100);
        assert_eq!(az, "us-east-2a");

        // Reject missing volume cleanly.
        let missing_runner = QueueRunner::new(vec![Err(CloudError::CommandFailed {
            program: "aws".into(),
            args: String::new(),
            stderr: "InvalidVolume.NotFound".into(),
            code: Some(254),
        })]);
        let err = validate_existing_volume("us-east-2", &spec, None, &missing_runner)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("was not found"), "{err}");

        // Reject smaller volume.
        let small_runner = QueueRunner::new(vec![ok_json(json!({
            "Volumes": [{
                "VolumeId": "vol-0123456789abcdef0",
                "State": "available",
                "AvailabilityZone": "us-east-2a",
                "Size": 40,
                "VolumeType": "gp3",
                "Attachments": []
            }]
        }))]);
        let err = validate_existing_volume("us-east-2", &spec, None, &small_runner)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("smaller than"), "{err}");

        // Reject volume attached to another instance.
        let busy_runner = QueueRunner::new(vec![ok_json(json!({
            "Volumes": [{
                "VolumeId": "vol-0123456789abcdef0",
                "State": "in-use",
                "AvailabilityZone": "us-east-2a",
                "Size": 100,
                "VolumeType": "gp3",
                "Attachments": [{"InstanceId": "i-other"}]
            }]
        }))]);
        let err = validate_existing_volume("us-east-2", &spec, None, &busy_runner)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("i-other"), "{err}");

        // Accept in-use volume attached solely to expected_instance during recovery.
        let recover_runner = QueueRunner::new(vec![ok_json(json!({
            "Volumes": [{
                "VolumeId": "vol-0123456789abcdef0",
                "State": "in-use",
                "AvailabilityZone": "us-east-2a",
                "Size": 100,
                "VolumeType": "gp3",
                "Attachments": [{"InstanceId": "i-self"}]
            }]
        }))]);
        assert!(
            validate_existing_volume("us-east-2", &spec, Some("i-self"), &recover_runner)
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn attach_existing_attaches_and_preserves_delete_on_termination_false() {
        let spec = attached_spec();
        let runner = QueueRunner::new(vec![
            // describe-instances before attach
            ok_json(
                json!({"Reservations": [{"Instances": [{"InstanceId": "i-123", "BlockDeviceMappings": []}]}]}),
            ),
            // describe-volumes in validate_existing_volume
            ok_json(
                json!({"Volumes": [{"VolumeId": "vol-0123456789abcdef0", "State": "available", "AvailabilityZone": "us-east-2a", "Size": 100, "VolumeType": "gp3", "Attachments": []}]}),
            ),
            // attach-volume
            ok_json(json!({"State": "attaching"})),
            // wait volume-in-use
            ok_json(json!({})),
            // describe-instances after attach
            ok_json(
                json!({"Reservations": [{"Instances": [{"InstanceId": "i-123", "BlockDeviceMappings": [{"DeviceName": "/dev/sdf", "Ebs": {"VolumeId": "vol-0123456789abcdef0", "Status": "attached", "DeleteOnTermination": false}}]}]}]}),
            ),
        ]);
        let obs = attach_existing("us-east-2", "us-east-2a", "i-123", &spec, &runner)
            .await
            .unwrap();
        assert_eq!(obs.id, "vol-0123456789abcdef0");
        let calls = runner.calls();
        assert!(calls.iter().any(|c| c.contains(&"attach-volume".into())));
        assert!(!calls
            .iter()
            .any(|c| c.contains(&"modify-instance-attribute".into())));

        // Reject an attachment whose Ebs.Status is still "attaching".
        let attaching_runner = QueueRunner::new(vec![
            ok_json(
                json!({"Reservations": [{"Instances": [{"InstanceId": "i-123", "BlockDeviceMappings": []}]}]}),
            ),
            ok_json(
                json!({"Volumes": [{"VolumeId": "vol-0123456789abcdef0", "State": "available", "AvailabilityZone": "us-east-2a", "Size": 100, "VolumeType": "gp3", "Attachments": []}]}),
            ),
            ok_json(json!({"State": "attaching"})),
            ok_json(json!({})),
            ok_json(
                json!({"Reservations": [{"Instances": [{"InstanceId": "i-123", "BlockDeviceMappings": [{"DeviceName": "/dev/sdf", "Ebs": {"VolumeId": "vol-0123456789abcdef0", "Status": "attaching", "DeleteOnTermination": false}}]}]}]}),
            ),
        ]);
        assert!(
            attach_existing("us-east-2", "us-east-2a", "i-123", &spec, &attaching_runner)
                .await
                .is_err()
        );

        // Resume skips attach-volume when already attached at the expected slot and
        // clears DeleteOnTermination=true back to false.
        let resume_clear_runner = QueueRunner::new(vec![
            ok_json(
                json!({"Reservations": [{"Instances": [{"InstanceId": "i-123", "BlockDeviceMappings": [{"DeviceName": "/dev/sdf", "Ebs": {"VolumeId": "vol-0123456789abcdef0", "Status": "attached", "DeleteOnTermination": true}}]}]}]}),
            ),
            ok_json(
                json!({"Volumes": [{"VolumeId": "vol-0123456789abcdef0", "State": "in-use", "AvailabilityZone": "us-east-2a", "Size": 100, "VolumeType": "gp3", "Attachments": [{"InstanceId": "i-123"}]}]}),
            ),
            ok_json(json!({})),
            ok_json(
                json!({"Reservations": [{"Instances": [{"InstanceId": "i-123", "BlockDeviceMappings": [{"DeviceName": "/dev/sdf", "Ebs": {"VolumeId": "vol-0123456789abcdef0", "Status": "attached", "DeleteOnTermination": true}}]}]}]}),
            ),
            ok_json(json!({})),
            ok_json(
                json!({"Reservations": [{"Instances": [{"InstanceId": "i-123", "BlockDeviceMappings": [{"DeviceName": "/dev/sdf", "Ebs": {"VolumeId": "vol-0123456789abcdef0", "Status": "attached", "DeleteOnTermination": false}}]}]}]}),
            ),
        ]);
        attach_existing(
            "us-east-2",
            "us-east-2a",
            "i-123",
            &spec,
            &resume_clear_runner,
        )
        .await
        .unwrap();
        let calls = resume_clear_runner.calls();
        assert!(!calls.iter().any(|c| c.contains(&"attach-volume".into())));
        assert!(calls
            .iter()
            .any(|c| c.contains(&"modify-instance-attribute".into())));
    }

    #[test]
    fn device_name_enforces_valid_aws_slot_bounds() {
        assert_eq!(device_name(0).unwrap(), "/dev/sdf");
        assert_eq!(device_name(20).unwrap(), "/dev/sdz");
        assert!(device_name(21).is_err());
        assert!(device_name(266).is_err());
    }

    #[tokio::test]
    async fn attach_existing_rejects_availability_zone_mismatch() {
        let spec = attached_spec();
        let runner = QueueRunner::new(vec![
            ok_json(
                json!({"Reservations": [{"Instances": [{"InstanceId": "i-123", "BlockDeviceMappings": []}]}]}),
            ),
            ok_json(
                json!({"Volumes": [{"VolumeId": "vol-0123456789abcdef0", "State": "available", "AvailabilityZone": "us-east-2b", "Size": 100, "VolumeType": "gp3", "Attachments": []}]}),
            ),
        ]);
        let err = attach_existing("us-east-2", "us-east-2a", "i-123", &spec, &runner)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("us-east-2b"), "{err}");
    }
}
