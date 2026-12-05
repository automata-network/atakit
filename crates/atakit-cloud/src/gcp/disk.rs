use crate::error::CloudError;
use crate::exec::CommandRunner;
use crate::plan::DiskSpec;

/// Create a persistent disk.
pub async fn create_disk(
    project: &str,
    zone: &str,
    spec: &DiskSpec,
    runner: &dyn CommandRunner,
) -> Result<(), CloudError> {
    let key = format!("disk:{}", spec.device_name);
    let mut body = serde_json::json!({"name":spec.name,"sizeGb":spec.size_gb.to_string(),
        "type":format!("projects/{project}/zones/{zone}/diskTypes/{}",spec.disk_type)});
    if let Some(p) = &spec.performance {
        if let Some(iops) = p.iops {
            body["provisionedIops"] = iops.to_string().into();
        }
        if let Some(throughput) = p.throughput_mibps {
            body["provisionedThroughput"] = throughput.to_string().into();
        }
    }
    let created = runner
        .create_resource(
            &key,
            &crate::provisioning::CreateRequest::Gcp {
                project: project.into(),
                zone: zone.into(),
                collection: "disks".into(),
                body,
            },
        )
        .await?;
    let value = &created;
    if value["name"].as_str() != Some(&spec.name) {
        return Err(crate::provisioning::error(
            "GCP create returned a different disk name",
        ));
    }
    let observed = crate::disk_inventory::gcp_observation(value)?;
    // Track the resource even if the returned settings fail verification.
    let mut record = crate::disk_inventory::CreatedDisk {
        creation_verified: false,
        specification: spec.clone(),
        observed: observed.clone(),
    };
    runner.record_created_disk(&record).await?;
    crate::disk_inventory::require_empty_source(
        value,
        &[
            "sourceImage",
            "sourceSnapshot",
            "sourceDisk",
            "sourceInstantSnapshot",
        ],
    )?;
    crate::disk_inventory::validate(spec, &observed)?;
    record.creation_verified = true;
    runner.record_created_disk(&record).await?;
    let live = runner
        .run_capture(
            "gcloud",
            &[
                "compute",
                "disks",
                "describe",
                &spec.name,
                "--project",
                project,
                "--zone",
                zone,
                "--format=json",
            ],
        )
        .await?;
    let actual = crate::disk_inventory::gcp_observation(&serde_json::from_str(&live.stdout)?)?;
    if actual.id != record.observed.id {
        return Err(crate::provisioning::error(
            "GCP disk was replaced; refusing attachment",
        ));
    }
    crate::disk_inventory::validate(spec, &actual)?;
    Ok(())
}

/// Validate an existing operator-managed GCP persistent disk before attaching it.
///
/// Requires the disk to exist in the target project/zone, be in `READY` status,
/// be at least as large as `spec.size_gb`, and not be attached to another VM
/// (unless `expected_instance` matches during recovery of this deployment's VM).
pub async fn validate_existing_disk(
    project: &str,
    zone: &str,
    spec: &DiskSpec,
    expected_instance: Option<&str>,
    runner: &dyn CommandRunner,
) -> Result<crate::disk_inventory::ObservedDisk, CloudError> {
    let out = runner
        .run_capture(
            "gcloud",
            &[
                "compute",
                "disks",
                "describe",
                &spec.name,
                "--project",
                project,
                "--zone",
                zone,
                "--format=json",
            ],
        )
        .await
        .map_err(|e| match e {
            CloudError::CommandFailed { ref stderr, .. } if stderr.contains("was not found") => {
                CloudError::DiskError {
                    message: format!(
                        "existing GCP disk '{}' was not found in project '{}' zone '{}'",
                        spec.name, project, zone
                    ),
                }
            }
            other => other,
        })?;
    let value: serde_json::Value = serde_json::from_str(&out.stdout)?;
    if value["name"].as_str() != Some(spec.name.as_str()) {
        return Err(CloudError::DiskError {
            message: format!(
                "GCP describe returned unexpected disk name for '{}'",
                spec.name
            ),
        });
    }
    let status = value["status"].as_str().unwrap_or("");
    if status != "READY" {
        return Err(CloudError::DiskError {
            message: format!(
                "existing GCP disk '{}' is not READY (status: '{}')",
                spec.name,
                if status.is_empty() { "unknown" } else { status }
            ),
        });
    }
    let observed = crate::disk_inventory::gcp_observation(&value)?;
    if observed.size_gb < spec.size_gb {
        return Err(CloudError::DiskError {
            message: format!(
                "existing GCP disk '{}' is {}GB, smaller than the {}GB required for workload disk '{}'",
                spec.name, observed.size_gb, spec.size_gb, spec.device_name
            ),
        });
    }
    let expected_user_suffix =
        expected_instance.map(|inst| format!("projects/{project}/zones/{zone}/instances/{inst}"));
    if let Some(users) = value.get("users").and_then(|v| v.as_array()) {
        let mut other_users = Vec::new();
        for user in users {
            let Some(user_str) = user.as_str() else {
                return Err(CloudError::DiskError {
                    message: format!("existing GCP disk '{}' has invalid users entry", spec.name),
                });
            };
            let matches_self = expected_user_suffix.as_ref().is_some_and(|suffix| {
                user_str == suffix || user_str.ends_with(&format!("/{suffix}"))
            });
            if !matches_self {
                other_users.push(user_str.rsplit('/').next().unwrap_or(user_str).to_string());
            }
        }
        if !other_users.is_empty() {
            return Err(CloudError::DiskError {
                message: format!(
                    "existing GCP disk '{}' is currently attached to instance(s): {}; detach it first",
                    spec.name,
                    other_users.join(", ")
                ),
            });
        }
    }
    Ok(observed)
}

/// Check if a disk exists.
pub async fn check_disk_exists(
    project: &str,
    zone: &str,
    name: &str,
    runner: &dyn CommandRunner,
) -> Result<bool, CloudError> {
    match runner
        .run_capture(
            "gcloud",
            &[
                "compute",
                "disks",
                "describe",
                name,
                "--project",
                project,
                "--zone",
                zone,
                "--format=json",
            ],
        )
        .await
    {
        Ok(_) => Ok(true),
        Err(CloudError::CommandFailed { stderr, .. }) if stderr.contains("was not found") => {
            Ok(false)
        }
        Err(e) => Err(e),
    }
}

/// Delete a persistent disk.
pub async fn delete_disk(
    project: &str,
    zone: &str,
    name: &str,
    runner: &dyn CommandRunner,
) -> Result<(), CloudError> {
    match runner
        .run_capture(
            "gcloud",
            &[
                "compute",
                "disks",
                "delete",
                name,
                "--project",
                project,
                "--zone",
                zone,
                "--quiet",
            ],
        )
        .await
    {
        Ok(_) => Ok(()),
        Err(CloudError::CommandFailed { stderr, .. }) if stderr.contains("was not found") => {
            tracing::debug!("disk '{name}' already deleted");
            Ok(())
        }
        Err(e) => Err(CloudError::DestroyFailed {
            resource: format!("disk/{name}"),
            message: e.to_string(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exec::CommandOutput;

    struct StaticRunner {
        result: Result<CommandOutput, CloudError>,
    }

    #[async_trait::async_trait]
    impl CommandRunner for StaticRunner {
        async fn run_capture(
            &self,
            _program: &str,
            _args: &[&str],
        ) -> Result<CommandOutput, CloudError> {
            match &self.result {
                Ok(out) => Ok(out.clone()),
                Err(CloudError::CommandFailed {
                    program,
                    args,
                    stderr,
                    code,
                }) => Err(CloudError::CommandFailed {
                    program: program.clone(),
                    args: args.clone(),
                    stderr: stderr.clone(),
                    code: *code,
                }),
                Err(e) => Err(CloudError::DiskError {
                    message: e.to_string(),
                }),
            }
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

    fn attached_spec() -> DiskSpec {
        DiskSpec {
            performance: None,
            name: "shared-models".into(),
            device_name: "models".into(),
            index: 1,
            size_gb: 80,
            disk_type: "hyperdisk-balanced".into(),
            existing: true,
        }
    }

    #[tokio::test]
    async fn validate_existing_disk_accepts_ready_unattached_disk_meeting_size() {
        let runner = StaticRunner {
            result: Ok(CommandOutput {
                status: 0,
                stdout: serde_json::json!({
                    "id": "4407688247581324541",
                    "name": "shared-models",
                    "status": "READY",
                    "sizeGb": "128",
                    "type": "projects/proj/zones/us-central1-a/diskTypes/hyperdisk-balanced"
                })
                .to_string(),
                stderr: String::new(),
            }),
        };
        let obs = validate_existing_disk("proj", "us-central1-a", &attached_spec(), None, &runner)
            .await
            .unwrap();
        assert_eq!(obs.id, "4407688247581324541");
        assert_eq!(obs.size_gb, 128);
        assert_eq!(obs.disk_type, "hyperdisk-balanced");
    }

    #[tokio::test]
    async fn validate_existing_disk_rejects_missing_undersized_unready_and_in_use() {
        let missing = StaticRunner {
            result: Err(CloudError::CommandFailed {
                program: "gcloud".into(),
                args: "compute disks describe".into(),
                stderr: "ERROR: resource was not found".into(),
                code: Some(1),
            }),
        };
        assert!(
            validate_existing_disk("proj", "zone", &attached_spec(), None, &missing)
                .await
                .unwrap_err()
                .to_string()
                .contains("was not found")
        );

        let undersized = StaticRunner {
            result: Ok(CommandOutput {
                status: 0,
                stdout: serde_json::json!({
                    "id": "1",
                    "name": "shared-models",
                    "status": "READY",
                    "sizeGb": "64",
                    "type": "projects/proj/zones/zone/diskTypes/hyperdisk-balanced"
                })
                .to_string(),
                stderr: String::new(),
            }),
        };
        assert!(
            validate_existing_disk("proj", "zone", &attached_spec(), None, &undersized)
                .await
                .unwrap_err()
                .to_string()
                .contains("smaller than")
        );

        let creating = StaticRunner {
            result: Ok(CommandOutput {
                status: 0,
                stdout: serde_json::json!({
                    "id": "1",
                    "name": "shared-models",
                    "status": "CREATING",
                    "sizeGb": "128",
                    "type": "projects/proj/zones/zone/diskTypes/hyperdisk-balanced"
                })
                .to_string(),
                stderr: String::new(),
            }),
        };
        assert!(
            validate_existing_disk("proj", "zone", &attached_spec(), None, &creating)
                .await
                .unwrap_err()
                .to_string()
                .contains("not READY")
        );

        let in_use = StaticRunner {
            result: Ok(CommandOutput {
                status: 0,
                stdout: serde_json::json!({
                    "id": "1",
                    "name": "shared-models",
                    "status": "READY",
                    "sizeGb": "128",
                    "type": "projects/proj/zones/zone/diskTypes/hyperdisk-balanced",
                    "users": ["https://www.googleapis.com/compute/v1/projects/proj/zones/zone/instances/other-vm"]
                })
                .to_string(),
                stderr: String::new(),
            }),
        };
        assert!(
            validate_existing_disk("proj", "zone", &attached_spec(), None, &in_use)
                .await
                .unwrap_err()
                .to_string()
                .contains("currently attached")
        );
        // Allowed when recovering the same instance.
        assert!(validate_existing_disk(
            "proj",
            "zone",
            &attached_spec(),
            Some("other-vm"),
            &in_use
        )
        .await
        .is_ok());
    }
}
