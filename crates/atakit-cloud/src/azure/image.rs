use crate::error::CloudError;
use crate::exec::CommandRunner;
use crate::provisioning_cleanup::azure_error_code;
use base64::{engine::general_purpose::STANDARD, Engine as _};

/// Ensure the resource group exists.
pub async fn ensure_resource_group(
    subscription: &str,
    name: &str,
    region: &str,
    runner: &dyn CommandRunner,
) -> Result<(), CloudError> {
    runner
        .run_capture(
            "az",
            &[
                "group",
                "create",
                "--subscription",
                subscription,
                "--name",
                name,
                "--location",
                region,
            ],
        )
        .await
        .map_err(|e| CloudError::ImageUploadFailed {
            message: format!("failed to create resource group: {e}"),
        })?;
    Ok(())
}

/// Both the gallery and the staging account are shared by concurrent first
/// uploads. A conflict is never proof of ownership. Use only a scoped read.
async fn ensure_regional_resource(
    name: &str,
    show: &[&str],
    create: &[&str],
    runner: &dyn CommandRunner,
) -> Result<String, CloudError> {
    use tokio::time::{sleep, Duration};
    let mut creates = 0;
    let mut missing = 0;
    let mut conflict = None;
    for attempt in 0..60 {
        match runner.run_capture("az", show).await {
            Ok(output) => {
                missing = 0;
                conflict = None;
                let (state, id): (String, String) = serde_json::from_str(&output.stdout)?;
                match state.as_str() {
                    "Succeeded" if !id.is_empty() => return Ok(id),
                    "Creating" | "Updating" | "ResolvingDNS" => {}
                    _ => {
                        return Err(CloudError::ImageUploadFailed {
                            message: format!(
                                "Azure resource '{name}' has provisioning state '{state}'"
                            ),
                        })
                    }
                }
            }
            Err(e) if crate::provisioning_cleanup::missing(&e, crate::PlatformKind::Azure) => {
                missing += 1;
                // Allow two short visibility delays. A permanent name conflict
                // cannot be repaired by creating the same account again.
                if attempt == 0 || missing >= 3 {
                    if let Some(e) = conflict.take() {
                        if matches!(&e, CloudError::CommandFailed { stderr, .. }
                            if matches!(azure_error_code(stderr), "StorageAccountAlreadyTaken" | "StorageAccountAlreadyExists"))
                            || creates >= 2
                        {
                            return Err(e);
                        }
                    }
                    if creates >= 2 {
                        return Err(CloudError::ImageUploadFailed {
                            message: format!("Azure resource '{name}' is still absent after two creation attempts"),
                        });
                    }
                    missing = 0;
                    creates += 1;
                    if let Err(error) = runner.run_capture("az", create).await {
                        if !creation_conflict(&error) {
                            return Err(error);
                        }
                        conflict = Some(error);
                    }
                    continue;
                }
            }
            Err(e) => return Err(e),
        }
        sleep(Duration::from_secs(5)).await;
    }
    Err(conflict.unwrap_or_else(|| CloudError::ImageUploadFailed {
        message: format!("timed out waiting for Azure resource '{name}' to become ready"),
    }))
}

fn creation_conflict(error: &CloudError) -> bool {
    let CloudError::CommandFailed { stderr, .. } = error else {
        return false;
    };
    matches!(
        azure_error_code(stderr),
        "StorageAccountAlreadyTaken"
            | "StorageAccountAlreadyExists"
            | "StorageAccountOperationInProgress"
            | "AnotherOperationInProgress"
            | "Conflict"
            | "OperationNotAllowedInCurrentState"
    )
}

fn missing_gallery_resource(e: &CloudError) -> bool {
    crate::provisioning_cleanup::missing(e, crate::PlatformKind::Azure)
        || matches!(e, CloudError::CommandFailed { stderr, .. }
            if azure_error_code(stderr) == "ParentResourceNotFound")
}

pub async fn ensure_storage_account(
    subscription: &str,
    rg: &str,
    name: &str,
    region: &str,
    runner: &dyn CommandRunner,
) -> Result<String, CloudError> {
    ensure_regional_resource(
        name,
        &[
            "storage",
            "account",
            "show",
            "--subscription",
            subscription,
            "--name",
            name,
            "--resource-group",
            rg,
            "--query",
            "[provisioningState,id]",
            "-o",
            "json",
        ],
        &[
            "storage",
            "account",
            "create",
            "--subscription",
            subscription,
            "--name",
            name,
            "--resource-group",
            rg,
            "--location",
            region,
            "--sku",
            "Standard_LRS",
            "-o",
            "none",
        ],
        runner,
    )
    .await
}

/// Ensure the storage container exists.
pub async fn ensure_storage_container(
    subscription: &str,
    account: &str,
    container: &str,
    runner: &dyn CommandRunner,
) -> Result<(), CloudError> {
    runner
        .run_capture(
            "az",
            &[
                "storage",
                "container",
                "create",
                "--subscription",
                subscription,
                "--name",
                container,
                "--account-name",
                account,
                "--auth-mode",
                "login",
            ],
        )
        .await
        .map_err(|e| CloudError::ImageUploadFailed {
            message: format!("failed to create storage container: {e}"),
        })?;
    Ok(())
}

/// Upload a VHD file to blob storage as a page blob.
///
/// Consumers (like the Shared Image Gallery) read the blob via the plain
/// `https://{account}.blob.core.windows.net/{container}/{name}` URL; the
/// gallery service authenticates through Azure RBAC on the storage account
/// resource passed via `--os-vhd-storage-account`.
pub async fn upload_vhd(
    subscription: &str,
    account: &str,
    container: &str,
    blob: &str,
    source_path: &str,
    runner: &dyn CommandRunner,
    verbose: bool,
) -> Result<(), CloudError> {
    runner
        .run_stream(
            "az",
            &[
                "storage",
                "blob",
                "upload",
                "--subscription",
                subscription,
                "--account-name",
                account,
                "--container-name",
                container,
                "--name",
                blob,
                "--file",
                source_path,
                "--type",
                "page",
                "--auth-mode",
                "login",
                "--overwrite",
            ],
            verbose,
        )
        .await
        .map_err(|e| CloudError::ImageUploadFailed {
            message: format!("failed to upload VHD: {e}"),
        })?;
    Ok(())
}

/// Ensure the Compute Gallery exists.
pub async fn ensure_gallery(
    subscription: &str,
    rg: &str,
    gallery: &str,
    runner: &dyn CommandRunner,
) -> Result<(), CloudError> {
    ensure_regional_resource(
        gallery,
        &[
            "sig",
            "show",
            "--subscription",
            subscription,
            "--resource-group",
            rg,
            "--gallery-name",
            gallery,
            "--query",
            "[provisioningState,id]",
            "-o",
            "json",
        ],
        &[
            "sig",
            "create",
            "--subscription",
            subscription,
            "--resource-group",
            rg,
            "--gallery-name",
            gallery,
        ],
        runner,
    )
    .await?;
    Ok(())
}

/// Ensure the image definition exists with CVM support.
pub async fn ensure_image_definition(
    subscription: &str,
    rg: &str,
    gallery: &str,
    definition: &str,
    runner: &dyn CommandRunner,
) -> Result<(), CloudError> {
    match runner
        .run_capture(
            "az",
            &[
                "sig",
                "image-definition",
                "show",
                "--subscription",
                subscription,
                "--resource-group",
                rg,
                "--gallery-name",
                gallery,
                "--gallery-image-definition",
                definition,
            ],
        )
        .await
    {
        Ok(_) => return Ok(()),
        Err(e) if missing_gallery_resource(&e) => {}
        Err(e) => return Err(e),
    }

    runner
        .run_capture(
            "az",
            &[
                "sig",
                "image-definition",
                "create",
                "--subscription",
                subscription,
                "--resource-group",
                rg,
                "--gallery-name",
                gallery,
                "--gallery-image-definition",
                definition,
                "--publisher",
                "atakit",
                "--offer",
                "cvm",
                "--sku",
                definition,
                "--os-type",
                "Linux",
                "--os-state",
                "specialized",
                "--hyper-v-generation",
                "V2",
                "--features",
                "SecurityType=ConfidentialVMSupported",
            ],
        )
        .await
        .map_err(|e| CloudError::ImageUploadFailed {
            message: format!("failed to create image definition: {e}"),
        })?;
    Ok(())
}

/// Create an image version from a VHD blob URL. Returns the image version resource ID.
///
/// Submits the request via `az rest PUT` to the gallery images-version
/// endpoint directly, instead of the `az sig image-version create` CLI
/// wrapper. The wrapper has a long-standing bug (Azure/azure-cli#24624)
/// that silently drops the `source.uri` and `source.storageAccountId`
/// fields from the REST body — the gallery then reports the source blob
/// as "not accessible" because it has no valid source reference at all.
///
/// The direct REST path uses Azure's trusted-services authentication
/// between Compute Gallery and Storage (via the `storageAccountId`
/// reference), so the blob does NOT need public access, a SAS token, or
/// any RBAC grant.
///
/// Blocks until `provisioningState == Succeeded`.
#[allow(clippy::too_many_arguments)]
pub async fn create_image_version(
    subscription: &str,
    region: &str,
    rg: &str,
    gallery: &str,
    definition: &str,
    version: &str,
    storage_account_id: &str,
    blob_url: &str,
    certs_dir: &str,
    runner: &dyn CommandRunner,
) -> Result<String, CloudError> {
    let security_profile = load_security_profile(certs_dir)?;
    let mut properties = serde_json::json!({
        "publishingProfile": {
            "targetRegions": [{ "name": region, "regionalReplicaCount": 1 }],
        },
        "storageProfile": {
            "osDiskImage": {
                "hostCaching": "ReadOnly",
                "source": {
                    "storageAccountId": storage_account_id,
                    "uri": blob_url,
                },
            },
        },
    });
    properties["securityProfile"] = security_profile;

    let url = format!(
        "/subscriptions/{subscription}/resourceGroups/{rg}/providers/Microsoft.Compute\
         /galleries/{gallery}/images/{definition}/versions/{version}?api-version=2024-03-03"
    );
    let body = serde_json::json!({
        "location": region,
        "properties": properties,
    })
    .to_string();

    let output = runner
        .run_capture(
            "az",
            &[
                "rest",
                "--method",
                "PUT",
                "--subscription",
                subscription,
                "--url",
                &url,
                "--body",
                &body,
            ],
        )
        .await
        .map_err(|e| CloudError::ImageUploadFailed {
            message: format!("failed to PUT image version: {e}"),
        })?;

    let parsed: serde_json::Value =
        serde_json::from_str(&output.stdout).map_err(|e| CloudError::ImageUploadFailed {
            message: format!("failed to parse image version response: {e}"),
        })?;
    let id = parsed
        .get("id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| CloudError::ImageUploadFailed {
            message: "image version response missing 'id' field".to_string(),
        })?
        .to_string();

    // Post-PUT grace: the version resource is sometimes not yet queryable
    // the instant the PUT returns 201.
    tokio::time::sleep(std::time::Duration::from_secs(5)).await;

    wait_for_image_version_succeeded(subscription, rg, gallery, definition, version, runner)
        .await?;

    Ok(id)
}

/// Build the `securityProfile` block for an `az rest` image-version create
/// request. PK / KEK / db / kernel are all required; missing any of them
/// is a hard error. Azure images registered by atakit must carry custom
/// Secure Boot variables — there is no fallback to Azure's default
/// Microsoft KEK/db.
fn load_security_profile(certs_dir: &str) -> Result<serde_json::Value, CloudError> {
    let dir = std::path::Path::new(certs_dir);
    let pk_path = dir.join("PK.crt");
    let kek_path = dir.join("KEK.crt");
    let db_path = dir.join("db.crt");
    let kernel_path = dir.join("kernel.crt");

    let mut missing = Vec::new();
    if !pk_path.exists() {
        missing.push("PK.crt");
    }
    if !kek_path.exists() {
        missing.push("KEK.crt");
    }
    if !db_path.exists() {
        missing.push("db.crt");
    }
    if !kernel_path.exists() {
        missing.push("kernel.crt");
    }
    if !missing.is_empty() {
        return Err(CloudError::ImageUploadFailed {
            message: format!(
                "secure boot certs missing from '{certs_dir}': {} — \
                 Azure images registered by atakit must carry custom \
                 PK/KEK/db. Ensure the base image archive (.atabi) was \
                 imported with its secure_boot_certs/ directory intact.",
                missing.join(", "),
            ),
        });
    }

    let pk = read_cert_b64(&pk_path)?;
    let kek = read_cert_b64(&kek_path)?;
    let db = read_cert_b64(&db_path)?;
    let kernel = read_cert_b64(&kernel_path)?;

    Ok(serde_json::json!({
        "uefiSettings": {
            "signatureTemplateNames": ["NoSignatureTemplate"],
            "additionalSignatures": {
                "pk": { "type": "x509", "value": [pk] },
                "kek": [{ "type": "x509", "value": [kek] }],
                "db": [{ "type": "x509", "value": [db, kernel] }],
            }
        }
    }))
}

fn read_cert_b64(path: &std::path::Path) -> Result<String, CloudError> {
    let bytes = std::fs::read(path).map_err(CloudError::Io)?;
    Ok(STANDARD.encode(bytes))
}

/// Poll an image version's `provisioningState` until `Succeeded` (or fail
/// on `Failed` / timeout). Safe to call against a version that's already
/// `Succeeded` — returns after the first poll. Gallery image versions
/// typically take 2–5 minutes to replicate; we allow up to 15 minutes.
pub async fn wait_for_image_version_succeeded(
    subscription: &str,
    rg: &str,
    gallery: &str,
    definition: &str,
    version: &str,
    runner: &dyn CommandRunner,
) -> Result<(), CloudError> {
    use tokio::time::{sleep, Duration};

    let max_attempts = 90; // 90 × 10s = 15 minutes
    let mut transient = 0;
    let mut last_state: Option<String> = None;
    for _ in 0..max_attempts {
        let output = match runner
            .run_capture(
                "az",
                &[
                    "sig",
                    "image-version",
                    "show",
                    "--subscription",
                    subscription,
                    "--resource-group",
                    rg,
                    "--gallery-name",
                    gallery,
                    "--gallery-image-definition",
                    definition,
                    "--gallery-image-version",
                    version,
                    "--query",
                    "provisioningState",
                    "-o",
                    "tsv",
                ],
            )
            .await
        {
            Ok(o) => {
                transient = 0;
                o
            }
            Err(_) if transient < 5 => {
                transient += 1;
                sleep(Duration::from_secs(10)).await;
                continue;
            }
            Err(e) => return Err(e),
        };

        let state = output.stdout.trim();
        match state {
            "Succeeded" => return Ok(()),
            "Failed" => {
                return Err(CloudError::ImageUploadFailed {
                    message: format!(
                        "image version '{definition}:{version}' is in Failed state — \
                         rerun with --force-image to delete and recreate it"
                    ),
                });
            }
            other => {
                // Log a line the first time we see a given state so the
                // user sees the wait is intentional.
                if last_state.as_deref() != Some(other) {
                    tracing::info!(
                        "waiting for image version '{definition}:{version}' \
                         (provisioningState={other})"
                    );
                    last_state = Some(other.to_string());
                }
                sleep(Duration::from_secs(10)).await;
            }
        }
    }

    Err(CloudError::ImageUploadFailed {
        message: format!(
            "timed out after 15 min waiting for image version \
             '{definition}:{version}' to reach Succeeded \
             (last state: {})",
            last_state.as_deref().unwrap_or("unknown"),
        ),
    })
}

/// Gallery definitions normalize and truncate references. A matching name
/// alone cannot authorize reuse or deletion. Check the exact source URI.
fn matches_source(subscription: &str, region: &str, image_ref: &str, uri: &str) -> bool {
    let account = crate::naming::azure_storage_account(subscription, region);
    let blob = crate::naming::azure_vhd_blob(image_ref);
    if uri
        == format!(
            "https://{account}.blob.core.windows.net/{}/{blob}",
            super::VHD_CONTAINER
        )
    {
        return true;
    }
    // Before shared storage, the account encoded the first six digest
    // characters and up to twelve region characters. Read only that layout.
    let suffix: String = region
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .take(12)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let old = format!("atakit{}{suffix}", &blob[..6]);
    uri == format!("https://{old}.blob.core.windows.net/vhds/azure_disk.vhd")
}

/// Return None only for a confirmed missing version. A failed version may
/// still be removed or replaced if its source matches.
pub(crate) async fn checked_version(
    subscription: &str,
    region: &str,
    image_ref: &str,
    require_ready: bool,
    runner: &dyn CommandRunner,
) -> Result<Option<crate::ResourceUpdates>, CloudError> {
    super::validate_image_scope(subscription, region)?;
    let names = crate::AzureResourceNames::for_azure("", image_ref, region);
    let mut waited = false;
    loop {
        let result = runner
            .run_capture(
                "az",
                &[
                    "sig",
                    "image-version",
                    "show",
                    "--subscription",
                    subscription,
                    "--resource-group",
                    &names.gallery_rg,
                    "--gallery-name",
                    &names.gallery,
                    "--gallery-image-definition",
                    &names.image_definition,
                    "--gallery-image-version",
                    &names.image_version,
                    "-o",
                    "json",
                ],
            )
            .await;
        let output = match result {
            Ok(output) => output,
            Err(e) if !waited && missing_gallery_resource(&e) => return Ok(None),
            Err(e) => return Err(e),
        };
        let version: serde_json::Value = serde_json::from_str(&output.stdout)?;
        let source = version
            .pointer("/storageProfile/osDiskImage/source/uri")
            .and_then(|v| v.as_str());
        if !source.is_some_and(|uri| matches_source(subscription, region, image_ref, uri)) {
            return Err(CloudError::ImageUploadFailed {
                message: format!("gallery version '{}:{}' has no matching VHD source for '{image_ref}'. Choose a distinct image reference", names.image_definition, names.image_version),
            });
        }
        let id = version["id"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| CloudError::ImageUploadFailed {
                message: "gallery image version has no resource ID".into(),
            })?;
        if !require_ready || version["provisioningState"] == "Succeeded" {
            return Ok(Some(crate::ResourceUpdates {
                image: Some(id.to_owned()),
                gallery_rg: Some(names.gallery_rg),
                gallery: Some(names.gallery),
                image_definition: Some(names.image_definition),
                image_version: Some(names.image_version),
                ..Default::default()
            }));
        }
        if waited || version["provisioningState"].as_str().is_none() {
            return Err(CloudError::ImageUploadFailed {
                message: format!("gallery version for '{image_ref}' is not ready"),
            });
        }
        wait_for_image_version_succeeded(
            subscription,
            &names.gallery_rg,
            &names.gallery,
            &names.image_definition,
            &names.image_version,
            runner,
        )
        .await?;
        // Read identity and readiness together again after waiting.
        waited = true;
    }
}
/// Delete an image version.
pub(crate) async fn delete_image_version(
    subscription: &str,
    rg: &str,
    gallery: &str,
    definition: &str,
    version: &str,
    runner: &dyn CommandRunner,
) -> Result<(), CloudError> {
    match runner
        .run_capture(
            "az",
            &[
                "sig",
                "image-version",
                "delete",
                "--subscription",
                subscription,
                "--resource-group",
                rg,
                "--gallery-name",
                gallery,
                "--gallery-image-definition",
                definition,
                "--gallery-image-version",
                version,
            ],
        )
        .await
    {
        Ok(_) => {
            wait_for_image_version_deleted(subscription, rg, gallery, definition, version, runner)
                .await
        }
        Err(e) if missing_gallery_resource(&e) => {
            tracing::debug!("image version already deleted");
            Ok(())
        }
        Err(e) => Err(CloudError::DestroyFailed {
            resource: format!("image-version/{definition}:{version}"),
            message: e.to_string(),
        }),
    }
}

async fn wait_for_image_version_deleted(
    subscription: &str,
    rg: &str,
    gallery: &str,
    definition: &str,
    version: &str,
    runner: &dyn CommandRunner,
) -> Result<(), CloudError> {
    use tokio::time::{sleep, Duration};

    let max_attempts = 90; // 90 × 10s = 15 minutes
    for _ in 0..max_attempts {
        match runner
            .run_capture(
                "az",
                &[
                    "sig",
                    "image-version",
                    "show",
                    "--subscription",
                    subscription,
                    "--resource-group",
                    rg,
                    "--gallery-name",
                    gallery,
                    "--gallery-image-definition",
                    definition,
                    "--gallery-image-version",
                    version,
                ],
            )
            .await
        {
            Ok(_) => sleep(Duration::from_secs(10)).await,
            Err(e) if missing_gallery_resource(&e) => {
                return Ok(());
            }
            Err(e) => {
                return Err(CloudError::DestroyFailed {
                    resource: format!("image-version/{definition}:{version}"),
                    message: e.to_string(),
                });
            }
        }
    }

    Err(CloudError::DestroyFailed {
        resource: format!("image-version/{definition}:{version}"),
        message: "timed out waiting for image version deletion".to_string(),
    })
}
