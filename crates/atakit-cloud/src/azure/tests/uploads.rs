use super::*;
use crate::cloud_images::CloudImages;
use crate::exec::CommandOutput;
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
    Mutex,
};

#[derive(Default)]
struct Azure {
    calls: Mutex<Vec<Vec<String>>>,
    version_exists: AtomicBool,
    first_uploads: Option<tokio::sync::Barrier>,
    shows: AtomicUsize,
    creates: AtomicUsize,
    show_error: Option<&'static str>,
    create_error: Option<&'static str>,
    source_for: Option<&'static str>,
    version_error: Option<&'static str>,
    account_sequence: Mutex<std::collections::VecDeque<&'static str>>,
    gallery_barrier: Option<tokio::sync::Barrier>,
    gallery_reads: AtomicUsize,
    gallery_creates: AtomicUsize,
    versions: Mutex<std::collections::VecDeque<String>>,
}

fn failed(code: &str) -> CloudError {
    CloudError::CommandFailed {
        program: "az".into(),
        args: String::new(),
        stderr: format!("ERROR: ({code}) request failed"),
        code: Some(1),
    }
}

fn arg<'a>(args: &'a [String], name: &str) -> &'a str {
    &args[args.iter().position(|s| s == name).unwrap() + 1]
}

#[async_trait::async_trait]
impl CommandRunner for Azure {
    async fn run_capture(&self, program: &str, args: &[&str]) -> Result<CommandOutput, CloudError> {
        assert_eq!(program, "az");
        self.calls
            .lock()
            .unwrap()
            .push(args.iter().map(|s| s.to_string()).collect());
        let stdout = match args {
            ["group", "create", ..] | ["sig", "image-definition", "show", ..] => "",
            ["sig", "show", ..] => {
                if let Some(barrier) = &self.gallery_barrier {
                    if self.gallery_reads.fetch_add(1, SeqCst) < 2 {
                        barrier.wait().await;
                        return Err(failed("ResourceNotFound"));
                    }
                }
                r#"["Succeeded","gallery-id"]"#
            }
            ["sig", "create", ..] => {
                if self.gallery_creates.fetch_add(1, SeqCst) > 0 {
                    return Err(failed("Conflict"));
                }
                ""
            }
            ["sig", "image-version", "show", ..] if args.contains(&"provisioningState") => {
                "Succeeded"
            }
            ["sig", "image-version", "show", ..] if self.version_error.is_some() => {
                return Err(failed(self.version_error.unwrap()))
            }
            ["sig", "image-version", "show", ..] if !self.versions.lock().unwrap().is_empty() => {
                return Ok(output(&self.versions.lock().unwrap().pop_front().unwrap()));
            }
            ["sig", "image-version", "show", ..] if self.version_exists.load(SeqCst) => {
                let account = azure_storage_account(SUB, "eastus");
                let blob = azure_vhd_blob(self.source_for.unwrap_or("base:v1"));
                return Ok(output(&serde_json::json!({
                    "id":"version-id","provisioningState":"Succeeded",
                    "storageProfile":{"osDiskImage":{"source":{"uri":format!("https://{account}.blob.core.windows.net/vhds/{blob}")}}}
                }).to_string()));
            }
            ["sig", "image-version", "show", ..] => return Err(failed("ResourceNotFound")),
            ["sig", "image-version", "delete", ..] => {
                assert!(self.version_exists.swap(false, SeqCst));
                ""
            }
            ["storage", "account", "show", ..] => {
                if let Some(next) = self.account_sequence.lock().unwrap().pop_front() {
                    return match next {
                        "Creating" => Ok(output(r#"["Creating","storage-id"]"#)),
                        code => Err(failed(code)),
                    };
                }
                if let Some(code) = self.show_error {
                    return Err(failed(code));
                }
                if let Some(barrier) = &self.first_uploads {
                    match self.shows.fetch_add(1, SeqCst) {
                        0 | 1 => {
                            // Both checks must finish before either upload creates the account.
                            barrier.wait().await;
                            return Err(failed("ResourceNotFound"));
                        }
                        2 => return Ok(output(r#"["Creating","storage-id"]"#)),
                        _ => {}
                    }
                }
                r#"["Succeeded","storage-id"]"#
            }
            ["storage", "account", "create", ..] => {
                if self.creates.fetch_add(1, SeqCst) > 0 {
                    return Err(failed("StorageAccountOperationInProgress"));
                }
                if let Some(code) = self.create_error {
                    return Err(failed(code));
                }
                ""
            }
            ["storage", "container", "create", ..] | ["storage", "blob", "upload", ..] => "",
            ["rest", "--method", "PUT", ..] => r#"{"id":"version-id"}"#,
            _ => panic!("unexpected command {args:?}"),
        };
        Ok(output(stdout))
    }

    async fn run_stream(
        &self,
        program: &str,
        args: &[&str],
        _: bool,
    ) -> Result<CommandOutput, CloudError> {
        self.run_capture(program, args).await
    }
}

fn output(stdout: &str) -> CommandOutput {
    CommandOutput {
        status: 0,
        stdout: stdout.into(),
        stderr: String::new(),
    }
}

async fn upload(azure: &Azure, image: &str, force: bool) -> Result<StepResult, CloudError> {
    let provider = AzureProvider::new(SUB.into(), "eastus".into());
    let dir = tempfile::tempdir().unwrap();
    for name in ["PK.crt", "KEK.crt", "db.crt", "kernel.crt"] {
        std::fs::write(dir.path().join(name), b"cert").unwrap();
    }
    let mut opts = test_deploy_opts(image);
    opts.force_image = force;
    opts.source_image_certs_dir = Some(dir.path().display().to_string());
    let src = dir.path().join("same-name.vhd.zst");
    std::fs::write(&src, zstd::encode_all(image.as_bytes(), 1).unwrap()).unwrap();
    opts.source_image_path = Some(src.display().to_string());
    let plan = provider.plan_deploy(&opts).await.unwrap();
    let step = plan
        .steps
        .iter()
        .find(|s| matches!(s, DeployStep::UploadImageAzure { .. }))
        .unwrap();
    provider.execute_step(step, azure, false).await
}

#[tokio::test(start_paused = true)]
async fn concurrent_first_uploads_share_account_and_publish_their_own_blobs() {
    let azure = Azure {
        first_uploads: Some(tokio::sync::Barrier::new(2)),
        gallery_barrier: Some(tokio::sync::Barrier::new(2)),
        ..Default::default()
    };
    let refs = ["base:v1", "base:v1-debug"];
    let (a, b) = tokio::join!(
        upload(&azure, refs[0], false),
        upload(&azure, refs[1], false)
    );
    let account = azure_storage_account(SUB, "eastus");
    for result in [a, b] {
        assert_eq!(
            result.unwrap().resource_updates.storage_account.as_ref(),
            Some(&account)
        );
    }
    assert_eq!(azure.creates.load(SeqCst), 2);
    assert_eq!(azure.gallery_creates.load(SeqCst), 2);
    assert!(azure.shows.load(SeqCst) >= 5);
    let calls = azure.calls.lock().unwrap();
    for call in calls.iter().filter(|c| c[0] == "storage") {
        assert_eq!(arg(call, "--subscription"), SUB);
        match call[1].as_str() {
            "account" => {
                assert_eq!(arg(call, "--name"), account);
                assert_eq!(arg(call, "--resource-group"), "atakit-images-eastus");
            }
            "container" => {
                assert_eq!(arg(call, "--account-name"), account);
                assert_eq!(arg(call, "--name"), "vhds");
            }
            "blob" => {
                assert_eq!(arg(call, "--account-name"), account);
                assert_eq!(arg(call, "--container-name"), "vhds");
            }
            _ => unreachable!(),
        }
    }
    for image in refs {
        let blob = azure_vhd_blob(image);
        assert_eq!(
            calls
                .iter()
                .filter(|c| c[1] == "blob" && arg(c, "--name") == blob)
                .count(),
            1
        );
        let names = AzureResourceNames::for_azure("test", image, "eastus");
        let path = format!(
            "/galleries/atakit_eastus_gallery/images/{}/versions/1.0.0?",
            names.image_definition
        );
        let put = calls
            .iter()
            .find(|c| c[0] == "rest" && arg(c, "--url").contains(&path))
            .unwrap();
        let body: serde_json::Value = serde_json::from_str(arg(put, "--body")).unwrap();
        let source = &body["properties"]["storageProfile"]["osDiskImage"]["source"];
        assert_eq!(source["storageAccountId"], "storage-id");
        assert_eq!(
            source["uri"],
            format!("https://{account}.blob.core.windows.net/vhds/{blob}")
        );
    }
}

#[tokio::test(start_paused = true)]
async fn reuse_skips_storage_and_force_replaces_only_the_selected_version_and_blob() {
    let azure = Azure {
        version_exists: AtomicBool::new(true),
        ..Default::default()
    };
    let image = "base:v1";
    let reused = upload(&azure, image, false).await.unwrap().resource_updates;
    assert_eq!(reused.image.as_deref(), Some("version-id"));
    assert!(reused.storage_account.is_none());
    assert!(azure
        .calls
        .lock()
        .unwrap()
        .iter()
        .all(|c| c[0] == "group" || c[2] == "show"));

    upload(&azure, image, true).await.unwrap();
    let calls = azure.calls.lock().unwrap();
    let deletes: Vec<_> = calls.iter().filter(|c| c[2] == "delete").collect();
    assert_eq!(deletes.len(), 1);
    assert_eq!(deletes[0][1], "image-version");
    assert_eq!(arg(deletes[0], "--gallery-image-definition"), "base-v1");
    assert_eq!(arg(deletes[0], "--gallery-image-version"), "1.0.0");
    let blobs: Vec<_> = calls.iter().filter(|c| c[1] == "blob").collect();
    assert_eq!(blobs.len(), 1);
    assert_eq!(arg(blobs[0], "--name"), azure_vhd_blob(image));
    assert!(blobs[0].iter().any(|s| s == "--overwrite"));
    assert_eq!(azure.creates.load(SeqCst), 0);
}

#[tokio::test]
async fn account_lookup_denied_does_not_create_or_upload() {
    let azure = Azure {
        show_error: Some("AuthorizationFailed"),
        ..Default::default()
    };
    let error = upload(&azure, "base:v1", false).await.err().unwrap();
    assert!(error.to_string().contains("AuthorizationFailed"));
    assert!(azure
        .calls
        .lock()
        .unwrap()
        .iter()
        .all(|c| c[0] != "storage" || c[2] == "show"));
}

#[tokio::test(start_paused = true)]
async fn name_taken_outside_the_group_never_authorizes_an_upload() {
    let azure = Azure {
        show_error: Some("ResourceNotFound"),
        create_error: Some("StorageAccountAlreadyTaken"),
        ..Default::default()
    };
    let start = tokio::time::Instant::now();
    let error = upload(&azure, "base:v1", false).await.err().unwrap();
    assert!(start.elapsed() <= std::time::Duration::from_secs(10));
    assert_eq!(
        azure
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|args| args[0] == "storage" && args[2] == "show")
            .count(),
        4
    );
    assert!(error.to_string().contains("StorageAccountAlreadyTaken"));
    assert_eq!(azure.creates.load(SeqCst), 1);
    let calls = azure.calls.lock().unwrap();
    assert!(calls.iter().all(|c| c[0] != "storage" || c[1] == "account"));
    assert!(!calls.iter().any(|c| c[0] == "rest"));
}

#[tokio::test]
async fn destroy_rejects_account_even_if_saved_as_an_owned_network_resource() {
    let provider = AzureProvider::new(SUB.into(), "eastus".into());
    let azure = Azure::default();
    let step = DestroyStep::DeleteAzureResource {
        resource: crate::provisioning_cleanup::AzureResource {
            id: "/subscriptions/sub-123/resourceGroups/atakit-images-eastus/providers/Microsoft.Storage/storageAccounts/shared".into(),
            api_version: "2023-05-01".into(),
            identity_field: "resourceGuid".into(),
            identity: "saved".into(),
        },
    };
    assert!(provider
        .execute_destroy_step(&step, &azure, false)
        .await
        .is_err());
    assert!(azure.calls.lock().unwrap().is_empty());
}

fn config() -> crate::CloudProviderConfig {
    crate::CloudProviderConfig {
        platform: crate::PlatformKind::Azure,
        region: "eastus".into(),
        subscription: Some(SUB.into()),
        project: None,
        uefi: None,
    }
}

#[tokio::test(start_paused = true)]
async fn disappeared_creation_is_retried_only_after_confirmed_absence() {
    for (states, creates) in [
        (vec!["Creating", "ResourceNotFound"], 0),
        (
            vec![
                "Creating",
                "ResourceNotFound",
                "ResourceNotFound",
                "ResourceNotFound",
            ],
            1,
        ),
        (
            vec![
                "ResourceNotFound",
                "ResourceNotFound",
                "ResourceNotFound",
                "ResourceNotFound",
            ],
            2,
        ),
    ] {
        let azure = Azure {
            account_sequence: Mutex::new(states.into()),
            ..Default::default()
        };
        let id = image::ensure_storage_account(SUB, "group", "account", "eastus", &azure)
            .await
            .unwrap();
        assert_eq!(id, "storage-id");
        assert_eq!(azure.creates.load(SeqCst), creates);
    }
}

#[tokio::test(start_paused = true)]
async fn subscription_names_are_rejected_before_any_command() {
    let dir = tempfile::tempdir().unwrap();
    let azure = Azure::default();
    assert!(validate_image_scope(&SUB.to_uppercase(), "eastus").is_ok());
    for region in ["East US", "east-us", "", "eastus "] {
        assert!(validate_image_scope(SUB, region).is_err());
    }
    for sub in [
        "Azure subscription 1",
        "",
        "00000000-0000-0000-0000-000000000000",
        &SUB.replace('-', ""),
    ] {
        let provider = AzureProvider::new(sub.into(), "eastus".into());
        assert!(provider
            .plan_deploy(&test_deploy_opts("base:v1"))
            .await
            .is_err());
        let mut cfg = config();
        cfg.subscription = Some(sub.to_string());
        assert!(
            CloudImages::lock_for_upload(dir.path(), "base:v1", "azure", &cfg, false, &azure)
                .await
                .is_err()
        );
        assert!(CloudImages::lock_for_removal(dir.path(), "base:v1", "azure", &cfg).is_err());
    }
    assert!(azure.calls.lock().unwrap().is_empty());
}

#[tokio::test(start_paused = true)]
async fn shared_gallery_name_does_not_authorize_reuse_force_or_removal() {
    let dir = tempfile::tempdir().unwrap();
    let azure = Azure {
        version_exists: AtomicBool::new(true),
        source_for: Some("base:v1.2.3"),
        ..Default::default()
    };
    let alias = "base:v1-2-3";
    let names = AzureResourceNames::for_azure("a", alias, "eastus");
    assert_eq!(
        names.image_definition,
        AzureResourceNames::for_azure("b", "base:v1.2.3", "eastus").image_definition
    );
    for force in [false, true] {
        let error = upload(&azure, alias, force).await.err().unwrap();
        assert!(error.to_string().contains("matching VHD source"));
    }
    assert!(
        CloudImages::lock_for_upload(dir.path(), alias, "azure", &config(), false, &azure)
            .await
            .is_err()
    );
    let record = crate::cloud_images::CloudImage {
        platform: crate::PlatformKind::Azure,
        cloud_name: names.image_definition,
        bucket: None,
        gallery_rg: Some(names.gallery_rg),
        gallery: Some(names.gallery),
        image_version: Some(names.image_version),
        cc_types: vec![],
        uploaded_at: chrono::Utc::now(),
        removal: None,
    };
    CloudImages::record_upload(dir.path(), alias, "azure", record.clone()).unwrap();
    let plan = crate::image_removal::prepare(&record, &config(), &azure)
        .await
        .unwrap();
    assert!(
        crate::image_removal::remove(dir.path(), alias, "azure", plan, &azure)
            .await
            .is_err()
    );
    let saved = CloudImages::load(dir.path()).unwrap();
    assert!(saved.get(alias, "azure").unwrap().removal.is_none());
    assert!(azure
        .calls
        .lock()
        .unwrap()
        .iter()
        .all(|call| call[0] == "sig" && call[2] == "show"));
}

#[tokio::test(start_paused = true)]
async fn same_image_reuse_is_concurrent_and_excludes_writers_across_aliases() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = config();
    let azure = Azure {
        version_exists: AtomicBool::new(true),
        source_for: Some("base:v1.2.3"),
        ..Default::default()
    };
    let reuse = |provider| {
        CloudImages::lock_for_upload(dir.path(), "base:v1.2.3", provider, &cfg, false, &azure)
    };
    let (a, b) = tokio::join!(reuse("one"), reuse("one"));
    let (first, first_hit) = a.unwrap();
    let (second, second_hit) = b.unwrap();
    assert!(first_hit.is_some() && second_hit.is_some());
    assert!(CloudImages::lock_for_removal(dir.path(), "base:v1-2-3", "other", &cfg).is_err());
    drop(first);
    assert!(CloudImages::lock_for_removal(dir.path(), "base:v1.2.3", "one", &cfg).is_err());
    drop(second);
    let (writer, hit) =
        CloudImages::lock_for_upload(dir.path(), "base:v1.2.3", "other", &cfg, true, &azure)
            .await
            .unwrap();
    assert!(hit.is_none());
    assert!(CloudImages::lock_for_removal(dir.path(), "base:v1.2.3", "one", &cfg).is_err());
    let (reuse_result, ()) = tokio::join!(reuse("one"), async {
        tokio::time::sleep(std::time::Duration::from_secs(16 * 60)).await;
        drop(writer);
    });
    assert!(reuse_result.unwrap().1.is_some());
    assert!(CloudImages::lock_for_removal(dir.path(), "base:v1.2.3", "one", &cfg).is_ok());
}

#[tokio::test(start_paused = true)]
async fn gallery_read_errors_cannot_trigger_writes() {
    let azure = Azure {
        version_error: Some("AuthorizationFailed"),
        ..Default::default()
    };
    for force in [false, true] {
        assert!(upload(&azure, "base:v1", force).await.is_err());
    }
    assert_eq!(azure.calls.lock().unwrap().len(), 2);
}

fn gallery_version(state: &str, uri: &str) -> String {
    serde_json::json!({"id":"existing", "provisioningState":state,
        "storageProfile":{"osDiskImage":{"source":{"uri":uri}}}})
    .to_string()
}

#[tokio::test(start_paused = true)]
async fn legacy_source_is_checked_again_after_waiting_for_replication() {
    let image = "base:v1";
    let digest = azure_vhd_blob(image);
    let old = format!(
        "https://atakit{}eastus.blob.core.windows.net/vhds/azure_disk.vhd",
        &digest[..6]
    );
    let custom = old.replace("azure_disk.vhd", "unknown.vhd");
    for source in [
        old.as_str(),
        &custom,
        "https://other.blob.core.windows.net/vhds/azure_disk.vhd",
        "",
    ] {
        let azure = Azure {
            versions: Mutex::new(
                [
                    gallery_version("Creating", &old),
                    gallery_version("Succeeded", source),
                ]
                .into(),
            ),
            ..Default::default()
        };
        let result = upload(&azure, image, false).await;
        assert_eq!(result.is_ok(), source == old);
        let calls = azure.calls.lock().unwrap();
        assert_eq!(calls.len(), 3);
        assert!(calls
            .iter()
            .all(|call| call[0] == "sig" && call[2] == "show"));
    }
}

#[tokio::test(start_paused = true)]
async fn exclusive_upload_checks_for_a_version_created_while_waiting() {
    let dir = tempfile::tempdir().unwrap();
    let azure = Azure::default();
    let cfg = config();
    let (lock, hit) = CloudImages::lock_for_upload(dir.path(), "base:v1", "p", &cfg, false, &azure)
        .await
        .unwrap();
    assert!(hit.is_none());
    assert!(CloudImages::lock_for_removal(dir.path(), "base:v1", "q", &cfg).is_err());
    azure.version_exists.store(true, SeqCst);
    assert!(upload(&azure, "base:v1", false)
        .await
        .unwrap()
        .resource_updates
        .storage_account
        .is_none());
    assert!(azure
        .calls
        .lock()
        .unwrap()
        .iter()
        .all(|call| call[0] == "sig" && call[2] == "show"));
    drop(lock);
}

#[tokio::test(start_paused = true)]
async fn missing_parent_allows_initial_upload_but_other_errors_do_not() {
    let azure = Azure {
        version_error: Some("ParentResourceNotFound"),
        ..Default::default()
    };
    let uploaded = upload(&azure, "base:v1", false).await.unwrap();
    assert!(uploaded.resource_updates.storage_account.is_some());
    assert_eq!(
        azure
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c[0] == "rest")
            .count(),
        1
    );
}
