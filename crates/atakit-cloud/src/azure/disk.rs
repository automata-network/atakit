use crate::error::CloudError;
use crate::exec::CommandRunner;
use crate::plan::DiskSpec;

/// Standalone Azure disk PUT updates existing disks and ignores If-None-Match.
/// New disks must be created by the create-only VM request.
pub async fn create_disk(
    _subscription: &str,
    _rg: &str,
    _region: &str,
    _spec: &DiskSpec,
    _runner: &dyn CommandRunner,
) -> Result<(), CloudError> {
    Err(CloudError::CreationRejected {
        message: "standalone Azure disk creation is unsafe; create data disks with the VM".into(),
    })
}

pub async fn record_vm_created_disk(
    subscription: &str,
    group: &str,
    vm_name: &str,
    spec: &DiskSpec,
    runner: &dyn CommandRunner,
) -> Result<(), CloudError> {
    use crate::provisioning::{error, identity, CreateRequest};
    let saved = runner
        .recorded_creation("instance")
        .await?
        .ok_or_else(|| error("Azure VM creation request is missing"))?;
    let CreateRequest::AzureVm { body, .. } = &saved.request else {
        return Err(error(
            "Azure data disk has no create-only VM creation proof",
        ));
    };
    let original = saved
        .result
        .as_ref()
        .ok_or_else(|| error("Azure VM creation result is missing"))?;
    let expected_vm = identity(&original["properties"]["vmId"])?;
    let id = resource_id(subscription, group, &spec.name);
    let requested = body["properties"]["storageProfile"]["dataDisks"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|d| d["lun"] == spec.index && d["name"] == spec.name && d["createOption"] == "Empty")
        .ok_or_else(|| error("disk was not requested as a new empty VM disk"))?;
    if requested["diskSizeGB"] != spec.size_gb
        || requested["managedDisk"]["storageAccountType"] != spec.disk_type
    {
        return Err(error(
            "Azure disk specification differs from the saved VM creation request",
        ));
    }
    let out = runner
        .run_capture(
            "az",
            &[
                "vm",
                "show",
                "--subscription",
                subscription,
                "--resource-group",
                group,
                "--name",
                vm_name,
                "--output",
                "json",
            ],
        )
        .await?;
    let vm: serde_json::Value = serde_json::from_str(&out.stdout)?;
    if vm["vmId"] != expected_vm {
        return Err(error("Azure VM was replaced"));
    }
    // Attaching an existing disk changes createOption to Attach. Do not accept
    // a disk detached/replaced since the original VM creation.
    if !vm["storageProfile"]["dataDisks"]
        .as_array()
        .is_some_and(|disks| {
            disks.iter().any(|d| {
                d["lun"] == spec.index
                    && d["name"] == spec.name
                    && d["createOption"] == "Empty"
                    && d["managedDisk"]["id"]
                        .as_str()
                        .is_some_and(|v| v.eq_ignore_ascii_case(&id))
            })
        })
    {
        return Err(error(
            "Azure disk is not the Empty disk attached by VM creation",
        ));
    }
    let mut actual = show(subscription, group, &spec.name, runner).await?;
    let observed = crate::disk_inventory::azure_observation(&actual)?;
    verify_id(&actual, &id, &observed.id)?;
    let props = actual.get("properties").unwrap_or(&actual);
    if props["creationData"]["createOption"] != "Empty" {
        return Err(error("Azure disk was copied or restored"));
    }
    let vm_id = format!("/subscriptions/{subscription}/resourceGroups/{group}/providers/Microsoft.Compute/virtualMachines/{vm_name}");
    if !actual["managedBy"]
        .as_str()
        .or_else(|| props["managedBy"].as_str())
        .is_some_and(|id| id.eq_ignore_ascii_case(&vm_id))
    {
        return Err(error("Azure disk is not owned by the recorded VM"));
    }
    if props["provisioningState"] == "Failed" {
        return Err(error("Azure disk provisioning failed"));
    }
    let previous = runner.recorded_disk(&spec.device_name).await?;
    if previous.as_ref().is_some_and(|old| {
        old.observed.id != observed.id
            || serde_json::to_value(&old.specification).ok() != serde_json::to_value(spec).ok()
    }) {
        return Err(error("Azure disk identity or saved specification changed"));
    }
    // A verified disk is no longer being provisioned. Resume must never retune
    // one after its performance was changed outside this creation attempt.
    if previous.as_ref().is_some_and(|old| old.creation_verified) {
        if props["provisioningState"] == "Updating" {
            return Err(error("Azure disk performance update is still pending"));
        }
        crate::disk_inventory::validate_azure(spec, &actual)?;
        return Ok(());
    }
    let mut record = crate::disk_inventory::CreatedDisk {
        specification: spec.clone(),
        observed,
        creation_verified: false,
    };
    runner.record_created_disk(&record).await?;
    let mut shape = spec.clone();
    shape.performance = None;
    crate::disk_inventory::validate(&shape, &record.observed)?;
    if matches!(spec.disk_type.as_str(), "PremiumV2_LRS" | "UltraSSD_LRS")
        && (crate::disk_inventory::validate_azure(spec, &actual).is_err()
            || props["provisioningState"] == "Updating")
    {
        let p = spec
            .performance
            .as_ref()
            .ok_or_else(|| error("missing Azure performance selection"))?;
        let mut properties = serde_json::Map::new();
        if let Some(iops) = p.iops {
            properties.insert("diskIOPSReadWrite".into(), iops.into());
        }
        if let Some(mibps) = p.throughput_mibps {
            properties.insert(
                "diskMBpsReadWrite".into(),
                crate::disk_profiles::azure_mbps(mibps)?.into(),
            );
        }
        // PATCH cannot create or replace a disk. Ownership and the immutable
        // uniqueId were checked above and are checked again after completion.
        let props = actual.get("properties").unwrap_or(&actual);
        if props["provisioningState"] != "Updating" {
            runner
                .azure_api(
                    "PATCH",
                    &format!("https://management.azure.com{id}?api-version=2024-03-02"),
                    Some(&serde_json::json!({"properties":properties})),
                    false,
                )
                .await?;
        }
        actual = tokio::time::timeout(std::time::Duration::from_secs(300), async {
            loop {
                let value = show(subscription, group, &spec.name, runner).await?;
                verify_id(&value, &id, &record.observed.id)?;
                let props = value.get("properties").unwrap_or(&value);
                if props["provisioningState"] == "Failed" {
                    return Err(error("Azure disk performance update failed"));
                }
                if props["provisioningState"] != "Updating"
                    && crate::disk_inventory::validate_azure(spec, &value).is_ok()
                {
                    return Ok(value);
                }
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            }
        })
        .await
        .map_err(|_| error("Azure disk performance update is still pending; use cloud resume"))??;
        record.observed = crate::disk_inventory::azure_observation(&actual)?;
    }
    crate::disk_inventory::validate_azure(spec, &actual)?;
    record.creation_verified = true;
    runner.record_created_disk(&record).await
}

/// Parse an Azure existing disk reference in `RESOURCE_GROUP/DISK_NAME` form.
pub fn parse_existing_disk_ref(value: &str) -> Result<(&str, &str), CloudError> {
    let Some((rg, name)) = value.split_once('/') else {
        return Err(CloudError::Config {
            message: format!(
                "expected Azure disk reference 'RESOURCE_GROUP/DISK_NAME', got '{value}'"
            ),
        });
    };
    if name.contains('/') {
        return Err(CloudError::Config {
            message: format!(
                "expected Azure disk reference 'RESOURCE_GROUP/DISK_NAME' (single '/'), got '{value}'"
            ),
        });
    }
    let valid_rg = !rg.is_empty()
        && rg.chars().count() <= 90
        && rg != "."
        && rg != ".."
        && !rg.ends_with('.')
        && rg
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '-' | '_' | '.' | '(' | ')'));
    if !valid_rg {
        return Err(CloudError::Config {
            message: format!(
                "invalid Azure resource group name '{rg}' in disk reference '{value}'"
            ),
        });
    }
    let valid_name = !name.is_empty()
        && name.len() <= 80
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    if !valid_name {
        return Err(CloudError::Config {
            message: format!(
                "invalid Azure managed disk name '{name}' in disk reference '{value}'"
            ),
        });
    }
    Ok((rg, name))
}

pub(crate) fn eq_ignore_case(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}

fn normalize_azure_location(value: &str) -> String {
    value
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .flat_map(char::to_lowercase)
        .collect()
}

/// Validate an existing operator-managed Azure managed disk before attaching it.
///
/// Requires the disk to exist in the target subscription and region, have
/// `provisioningState=Succeeded`, meet `spec.size_gb`, match the VM's
/// availability zone (unless ZRS), and be `Unattached` (or attached solely to
/// `expected_vm` during recovery).
pub async fn validate_existing_disk(
    subscription: &str,
    region: &str,
    availability_zone: Option<&str>,
    spec: &DiskSpec,
    expected_vm: Option<(&str, &str)>,
    runner: &dyn CommandRunner,
) -> Result<crate::disk_inventory::ObservedDisk, CloudError> {
    let (disk_rg, disk_name) = parse_existing_disk_ref(&spec.name)?;
    let expected_id = resource_id(subscription, disk_rg, disk_name);
    let actual = show(subscription, disk_rg, disk_name, runner)
        .await
        .map_err(|e| match e {
            CloudError::CommandFailed { ref stderr, .. }
                if stderr.contains("ResourceNotFound")
                    || stderr.contains("ResourceGroupNotFound") =>
            {
                CloudError::DiskError {
                    message: format!(
                        "existing Azure disk '{disk_rg}/{disk_name}' was not found in subscription '{subscription}'"
                    ),
                }
            }
            other => other,
        })?;
    if !actual["id"]
        .as_str()
        .is_some_and(|s| eq_ignore_case(s, &expected_id))
    {
        return Err(CloudError::DiskError {
            message: format!(
                "Azure disk show returned unexpected resource ID for '{disk_rg}/{disk_name}'"
            ),
        });
    }
    let location = actual["location"].as_str().unwrap_or("");
    if location.is_empty() || normalize_azure_location(location) != normalize_azure_location(region)
    {
        return Err(CloudError::DiskError {
            message: format!(
                "existing Azure disk '{disk_rg}/{disk_name}' is in location '{}', which does not match target region '{region}'",
                if location.is_empty() {
                    "unknown"
                } else {
                    location
                }
            ),
        });
    }
    let props = actual.get("properties").unwrap_or(&actual);
    let provisioning_state = props["provisioningState"]
        .as_str()
        .or_else(|| actual["provisioningState"].as_str())
        .unwrap_or("");
    if provisioning_state != "Succeeded" {
        return Err(CloudError::DiskError {
            message: format!(
                "existing Azure disk '{disk_rg}/{disk_name}' is not ready (provisioningState: '{}')",
                if provisioning_state.is_empty() {
                    "unknown"
                } else {
                    provisioning_state
                }
            ),
        });
    }
    let expected_vm_id = expected_vm.map(|(vm_rg, vm_name)| {
        format!(
            "/subscriptions/{subscription}/resourceGroups/{vm_rg}/providers/Microsoft.Compute/virtualMachines/{vm_name}"
        )
    });
    let mut attached_to_self = false;
    let mut other_owners = Vec::new();
    if let Some(owner) = actual["managedBy"]
        .as_str()
        .or_else(|| props["managedBy"].as_str())
        .filter(|s| !s.is_empty())
    {
        if expected_vm_id
            .as_deref()
            .is_some_and(|id| eq_ignore_case(owner, id))
        {
            attached_to_self = true;
        } else {
            other_owners.push(owner.to_string());
        }
    }
    if let Some(owners) = actual["managedByExtended"]
        .as_array()
        .or_else(|| props["managedByExtended"].as_array())
    {
        for owner in owners {
            let Some(owner_str) = owner.as_str() else {
                return Err(CloudError::DiskError {
                    message: format!(
                        "existing Azure disk '{disk_rg}/{disk_name}' has invalid managedByExtended entry"
                    ),
                });
            };
            if owner_str.is_empty() {
                continue;
            }
            if expected_vm_id
                .as_deref()
                .is_some_and(|id| eq_ignore_case(owner_str, id))
            {
                attached_to_self = true;
            } else {
                other_owners.push(owner_str.to_string());
            }
        }
    }
    if !other_owners.is_empty() {
        return Err(CloudError::DiskError {
            message: format!(
                "existing Azure disk '{disk_rg}/{disk_name}' is currently attached to VM(s): {}; detach it first",
                other_owners.join(", ")
            ),
        });
    }
    let disk_state = props["diskState"]
        .as_str()
        .or_else(|| actual["diskState"].as_str())
        .unwrap_or("");
    let state_ok = disk_state == "Unattached" || (disk_state == "Attached" && attached_to_self);
    if !state_ok {
        return Err(CloudError::DiskError {
            message: format!(
                "existing Azure disk '{disk_rg}/{disk_name}' is not Unattached (diskState: '{}')",
                if disk_state.is_empty() {
                    "unknown"
                } else {
                    disk_state
                }
            ),
        });
    }
    let observed = crate::disk_inventory::azure_observation(&actual)?;
    if observed.size_gb < spec.size_gb {
        return Err(CloudError::DiskError {
            message: format!(
                "existing Azure disk '{disk_rg}/{disk_name}' is {}GB, smaller than the {}GB required for workload disk '{}'",
                observed.size_gb, spec.size_gb, spec.device_name
            ),
        });
    }
    let is_zrs = observed.disk_type.ends_with("_ZRS");
    if !is_zrs {
        let disk_zones: Vec<&str> = actual["zones"]
            .as_array()
            .map(|arr| arr.iter().filter_map(|v| v.as_str()).collect())
            .unwrap_or_default();
        match (availability_zone, disk_zones.as_slice()) {
            (None, []) => {}
            (Some(target_az), [disk_az]) if target_az == *disk_az => {}
            (None, [disk_az]) => {
                return Err(CloudError::DiskError {
                    message: format!(
                        "existing Azure disk '{disk_rg}/{disk_name}' is in availability zone '{disk_az}', but target has no availability_zone; set availability_zone = \"{disk_az}\" on the target"
                    ),
                });
            }
            (Some(target_az), []) => {
                return Err(CloudError::DiskError {
                    message: format!(
                        "existing Azure disk '{disk_rg}/{disk_name}' is non-zonal (regional) and cannot attach to a zonal VM in availability zone '{target_az}'"
                    ),
                });
            }
            (Some(target_az), [disk_az]) => {
                return Err(CloudError::DiskError {
                    message: format!(
                        "existing Azure disk '{disk_rg}/{disk_name}' is in availability zone '{disk_az}', which does not match target availability_zone '{target_az}'"
                    ),
                });
            }
            (_, many) => {
                return Err(CloudError::DiskError {
                    message: format!(
                        "existing Azure disk '{disk_rg}/{disk_name}' reports unexpected zones: {}",
                        many.join(", ")
                    ),
                });
            }
        }
    }
    Ok(observed)
}

/// Verify and record an existing operator-managed disk attached to a newly
/// created Azure VM with `createOption=Attach` and `deleteOption=Detach`.
#[allow(clippy::too_many_arguments)]
pub async fn record_vm_attached_disk(
    subscription: &str,
    group: &str,
    vm_name: &str,
    region: &str,
    availability_zone: Option<&str>,
    spec: &DiskSpec,
    runner: &dyn CommandRunner,
) -> Result<(), CloudError> {
    use crate::provisioning::{error, identity, CreateRequest};
    let (disk_rg, disk_name) = parse_existing_disk_ref(&spec.name)?;
    let expected_disk_id = resource_id(subscription, disk_rg, disk_name);
    let saved = runner
        .recorded_creation("instance")
        .await?
        .ok_or_else(|| error("Azure VM creation request is missing"))?;
    let CreateRequest::AzureVm { body, .. } = &saved.request else {
        return Err(error("Azure attached disk has no VM creation record"));
    };
    let original = saved
        .result
        .as_ref()
        .ok_or_else(|| error("Azure VM creation result is missing"))?;
    let expected_vm = identity(&original["properties"]["vmId"])?;
    let requested = body["properties"]["storageProfile"]["dataDisks"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|d| {
            d["lun"] == spec.index
                && d["createOption"] == "Attach"
                && d["deleteOption"] == "Detach"
                && d["managedDisk"]["id"]
                    .as_str()
                    .is_some_and(|v| eq_ignore_case(v, &expected_disk_id))
        });
    if !requested {
        return Err(error(
            "existing Azure disk was not requested with createOption=Attach and deleteOption=Detach",
        ));
    }
    let out = runner
        .run_capture(
            "az",
            &[
                "vm",
                "show",
                "--subscription",
                subscription,
                "--resource-group",
                group,
                "--name",
                vm_name,
                "--output",
                "json",
            ],
        )
        .await?;
    let vm: serde_json::Value = serde_json::from_str(&out.stdout)?;
    if vm["vmId"] != expected_vm {
        return Err(error("Azure VM was replaced"));
    }
    if !vm["storageProfile"]["dataDisks"]
        .as_array()
        .is_some_and(|disks| {
            disks.iter().any(|d| {
                d["lun"] == spec.index
                    && d["createOption"] == "Attach"
                    && d["deleteOption"] == "Detach"
                    && d["managedDisk"]["id"]
                        .as_str()
                        .is_some_and(|v| eq_ignore_case(v, &expected_disk_id))
            })
        })
    {
        return Err(error(
            "existing Azure disk is not attached to the recorded VM at the planned LUN with deleteOption=Detach",
        ));
    }
    let observed = validate_existing_disk(
        subscription,
        region,
        availability_zone,
        spec,
        Some((group, vm_name)),
        runner,
    )
    .await?;
    runner
        .record_attached_disk(&crate::disk_inventory::AttachedDisk {
            name: spec.name.clone(),
            device_name: spec.device_name.clone(),
            id: Some(observed.id),
            index: Some(spec.index),
        })
        .await
}

pub fn resource_id(subscription: &str, group: &str, name: &str) -> String {
    format!("/subscriptions/{subscription}/resourceGroups/{group}/providers/Microsoft.Compute/disks/{name}")
}

pub fn verify_id(
    value: &serde_json::Value,
    resource: &str,
    unique_id: &str,
) -> Result<(), CloudError> {
    let props = value.get("properties").unwrap_or(value);
    if !value["id"]
        .as_str()
        .is_some_and(|s| eq_ignore_case(s, resource))
        || props["uniqueId"] != unique_id
    {
        return Err(crate::provisioning::error(
            "Azure disk was replaced; its unique ID differs from the creation result",
        ));
    }
    Ok(())
}

pub async fn show(
    subscription: &str,
    group: &str,
    name: &str,
    runner: &dyn CommandRunner,
) -> Result<serde_json::Value, CloudError> {
    let out = runner
        .run_capture(
            "az",
            &[
                "disk",
                "show",
                "--subscription",
                subscription,
                "--resource-group",
                group,
                "--name",
                name,
                "--output",
                "json",
            ],
        )
        .await?;
    Ok(serde_json::from_str(&out.stdout)?)
}

/// Check if a managed disk exists.
pub async fn check_disk_exists(
    subscription: &str,
    rg: &str,
    name: &str,
    runner: &dyn CommandRunner,
) -> Result<bool, CloudError> {
    match runner
        .run_capture(
            "az",
            &[
                "disk",
                "show",
                "--subscription",
                subscription,
                "--resource-group",
                rg,
                "--name",
                name,
            ],
        )
        .await
    {
        Ok(_) => Ok(true),
        Err(CloudError::CommandFailed { stderr, .. }) if stderr.contains("ResourceNotFound") => {
            Ok(false)
        }
        Err(e) => Err(e),
    }
}

/// Delete a managed disk.
pub async fn delete_disk(
    subscription: &str,
    rg: &str,
    name: &str,
    runner: &dyn CommandRunner,
) -> Result<(), CloudError> {
    match runner
        .run_capture(
            "az",
            &[
                "disk",
                "delete",
                "--subscription",
                subscription,
                "--resource-group",
                rg,
                "--name",
                name,
                "--yes",
            ],
        )
        .await
    {
        Ok(_) => Ok(()),
        Err(CloudError::CommandFailed { stderr, .. })
            if stderr.contains("not found") || stderr.contains("NotFound") =>
        {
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
            name: "shared-rg/shared-models".into(),
            device_name: "models".into(),
            index: 0,
            size_gb: 80,
            disk_type: "existing".into(),
            existing: true,
        }
    }

    #[test]
    fn parse_existing_disk_ref_validates_rg_and_disk_names() {
        assert_eq!(
            parse_existing_disk_ref("old-vm-rg/old-vm-models").unwrap(),
            ("old-vm-rg", "old-vm-models")
        );
        assert_eq!(
            parse_existing_disk_ref("données/models").unwrap(),
            ("données", "models")
        );
        for bad in [
            "",
            "bare-disk",
            "/disk",
            "rg/",
            "a/b/c",
            "../disk",
            "rg/..",
            "rg./disk",
            "rg/bad name",
        ] {
            assert!(
                parse_existing_disk_ref(bad).is_err(),
                "should reject {bad:?}"
            );
        }
    }

    #[tokio::test]
    async fn validate_existing_disk_checks_region_state_size_and_zones() {
        let spec = attached_spec();
        let disk_id = resource_id("sub-1", "shared-rg", "shared-models");

        // Accepts regional unattached disk matching region (including spacing/casing).
        let ok_runner = StaticRunner {
            result: Ok(CommandOutput {
                status: 0,
                stdout: serde_json::json!({
                    "id": disk_id,
                    "location": "East US",
                    "sku": {"name": "Premium_LRS"},
                    "uniqueId": "uid-1",
                    "diskSizeGb": 128,
                    "provisioningState": "Succeeded",
                    "diskState": "Unattached"
                })
                .to_string(),
                stderr: String::new(),
            }),
        };
        let obs = validate_existing_disk("sub-1", "eastus", None, &spec, None, &ok_runner)
            .await
            .unwrap();
        assert_eq!(obs.id, "uid-1");
        assert_eq!(obs.size_gb, 128);
        assert_eq!(obs.disk_type, "Premium_LRS");

        // Rejects regional disk when target specifies a zone.
        let err = validate_existing_disk("sub-1", "eastus", Some("1"), &spec, None, &ok_runner)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("non-zonal"), "{err}");

        // Accepts zonal disk on matching zone, rejects mismatched zone or regional VM.
        let zonal_runner = StaticRunner {
            result: Ok(CommandOutput {
                status: 0,
                stdout: serde_json::json!({
                    "id": disk_id,
                    "location": "eastus",
                    "zones": ["2"],
                    "sku": {"name": "PremiumV2_LRS"},
                    "uniqueId": "uid-2",
                    "diskSizeGb": 128,
                    "provisioningState": "Succeeded",
                    "diskState": "Unattached"
                })
                .to_string(),
                stderr: String::new(),
            }),
        };
        assert!(
            validate_existing_disk("sub-1", "eastus", Some("2"), &spec, None, &zonal_runner)
                .await
                .is_ok()
        );
        assert!(
            validate_existing_disk("sub-1", "eastus", Some("1"), &spec, None, &zonal_runner)
                .await
                .is_err()
        );
        assert!(
            validate_existing_disk("sub-1", "eastus", None, &spec, None, &zonal_runner)
                .await
                .is_err()
        );

        // Accepts ZRS disk on both regional and zonal VMs.
        let zrs_runner = StaticRunner {
            result: Ok(CommandOutput {
                status: 0,
                stdout: serde_json::json!({
                    "id": disk_id,
                    "location": "eastus",
                    "sku": {"name": "Premium_ZRS"},
                    "uniqueId": "uid-3",
                    "diskSizeGb": 128,
                    "provisioningState": "Succeeded",
                    "diskState": "Unattached"
                })
                .to_string(),
                stderr: String::new(),
            }),
        };
        assert!(
            validate_existing_disk("sub-1", "eastus", None, &spec, None, &zrs_runner)
                .await
                .is_ok()
        );
        assert!(
            validate_existing_disk("sub-1", "eastus", Some("1"), &spec, None, &zrs_runner)
                .await
                .is_ok()
        );

        // Rejects wrong region, too-small disk, and attached disk.
        let wrong_region = StaticRunner {
            result: Ok(CommandOutput {
                status: 0,
                stdout: serde_json::json!({
                    "id": disk_id,
                    "location": "westus2",
                    "sku": {"name": "Premium_LRS"},
                    "uniqueId": "uid-4",
                    "diskSizeGb": 128,
                    "provisioningState": "Succeeded",
                    "diskState": "Unattached"
                })
                .to_string(),
                stderr: String::new(),
            }),
        };
        assert!(
            validate_existing_disk("sub-1", "eastus", None, &spec, None, &wrong_region)
                .await
                .is_err()
        );

        let attached_other = StaticRunner {
            result: Ok(CommandOutput {
                status: 0,
                stdout: serde_json::json!({
                    "id": disk_id,
                    "location": "eastus",
                    "sku": {"name": "Premium_LRS"},
                    "uniqueId": "uid-5",
                    "diskSizeGb": 128,
                    "provisioningState": "Succeeded",
                    "diskState": "Attached",
                    "managedBy": "/subscriptions/sub-1/resourceGroups/other-rg/providers/Microsoft.Compute/virtualMachines/other-vm"
                })
                .to_string(),
                stderr: String::new(),
            }),
        };
        assert!(
            validate_existing_disk("sub-1", "eastus", None, &spec, None, &attached_other)
                .await
                .is_err()
        );
        // Recovery accepts disk attached solely to expected_vm.
        assert!(validate_existing_disk(
            "sub-1",
            "eastus",
            None,
            &spec,
            Some(("other-rg", "other-vm")),
            &attached_other,
        )
        .await
        .is_ok());
    }

    #[tokio::test]
    async fn record_vm_attached_disk_verifies_attach_detach_and_records_unique_id() {
        use std::collections::VecDeque;
        use std::sync::Mutex;

        struct AttachRecordRunner {
            creation: crate::provisioning::Creation,
            responses: Mutex<VecDeque<CommandOutput>>,
            recorded: Mutex<Vec<crate::disk_inventory::AttachedDisk>>,
        }

        #[async_trait::async_trait]
        impl CommandRunner for AttachRecordRunner {
            async fn run_capture(
                &self,
                _program: &str,
                _args: &[&str],
            ) -> Result<CommandOutput, CloudError> {
                Ok(self.responses.lock().unwrap().pop_front().unwrap())
            }
            async fn run_stream(
                &self,
                _program: &str,
                _args: &[&str],
                _verbose: bool,
            ) -> Result<CommandOutput, CloudError> {
                unreachable!()
            }
            async fn recorded_creation(
                &self,
                key: &str,
            ) -> Result<Option<crate::provisioning::Creation>, CloudError> {
                Ok((key == "instance").then(|| self.creation.clone()))
            }
            async fn record_attached_disk(
                &self,
                disk: &crate::disk_inventory::AttachedDisk,
            ) -> Result<(), CloudError> {
                self.recorded.lock().unwrap().push(disk.clone());
                Ok(())
            }
        }

        let spec = attached_spec();
        let disk_id = resource_id("sub-1", "shared-rg", "shared-models");
        let creation = crate::provisioning::Creation {
            outcome: crate::provisioning::CreationOutcome::Succeeded,
            token: "tok".into(),
            sent: true,
            request: crate::provisioning::CreateRequest::AzureVm {
                subscription: "sub-1".into(),
                group: "vm1-rg".into(),
                name: "vm1".into(),
                body: serde_json::json!({
                    "properties": {
                        "storageProfile": {
                            "dataDisks": [{
                                "lun": 0,
                                "createOption": "Attach",
                                "deleteOption": "Detach",
                                "managedDisk": {"id": disk_id}
                            }]
                        }
                    }
                }),
            },
            receipt: None,
            result: Some(serde_json::json!({"properties": {"vmId": "vm-uid-1"}})),
        };
        let runner = AttachRecordRunner {
            creation,
            responses: Mutex::new(VecDeque::from([
                CommandOutput {
                    status: 0,
                    stdout: serde_json::json!({
                        "vmId": "vm-uid-1",
                        "storageProfile": {
                            "dataDisks": [{
                                "lun": 0,
                                "createOption": "Attach",
                                "deleteOption": "Detach",
                                "managedDisk": {"id": disk_id}
                            }]
                        }
                    })
                    .to_string(),
                    stderr: String::new(),
                },
                CommandOutput {
                    status: 0,
                    stdout: serde_json::json!({
                        "id": disk_id,
                        "location": "eastus",
                        "sku": {"name": "Premium_LRS"},
                        "uniqueId": "disk-uid-99",
                        "diskSizeGb": 128,
                        "provisioningState": "Succeeded",
                        "diskState": "Attached",
                        "managedBy": "/subscriptions/sub-1/resourceGroups/vm1-rg/providers/Microsoft.Compute/virtualMachines/vm1"
                    })
                    .to_string(),
                    stderr: String::new(),
                },
            ])),
            recorded: Mutex::new(Vec::new()),
        };

        record_vm_attached_disk("sub-1", "vm1-rg", "vm1", "eastus", None, &spec, &runner)
            .await
            .unwrap();
        let recorded = runner.recorded.lock().unwrap();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].name, "shared-rg/shared-models");
        assert_eq!(recorded[0].id.as_deref(), Some("disk-uid-99"));
        assert_eq!(recorded[0].index, Some(0));
    }
}
