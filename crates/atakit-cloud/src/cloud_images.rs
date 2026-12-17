use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::config::{CcType, PlatformKind};
use crate::error::CloudError;
use crate::resume::DeploymentLock;
use crate::{CloudProviderConfig, CommandRunner, StepResult};

/// Persisted state of images uploaded to cloud providers.
///
/// Stored at `data_dir/cloud/images.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudImages {
    pub format: u32,
    /// image_ref -> provider_name -> upload record.
    #[serde(default)]
    pub images: BTreeMap<String, BTreeMap<String, CloudImage>>,
}

/// Record of a single image uploaded to a single provider.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudImage {
    pub platform: PlatformKind,
    /// GCE image name, Azure image definition name, or AWS AMI name.
    pub cloud_name: String,
    /// GCS or S3 upload bucket. Image removal preserves upload storage.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bucket: Option<String>,
    /// Gallery resource group (Azure only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gallery_rg: Option<String>,
    /// Gallery name (Azure only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gallery: Option<String>,
    /// Image version (Azure only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image_version: Option<String>,
    /// CC types registered on this image.
    pub cc_types: Vec<CcType>,
    /// When the image was uploaded.
    pub uploaded_at: DateTime<Utc>,
    /// Exact resources saved before removal, so interrupted cleanup can resume.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removal: Option<crate::image_removal::ImageRemoval>,
}

impl Default for CloudImages {
    fn default() -> Self {
        Self {
            format: 1,
            images: BTreeMap::new(),
        }
    }
}

impl CloudImages {
    /// Serialize upload/removal of the same tracked image and provider.
    pub fn lock(
        data_dir: &Path,
        image_ref: &str,
        provider: &str,
    ) -> Result<crate::resume::DeploymentLock, CloudError> {
        crate::resume::DeploymentLock::acquire(
            data_dir,
            &format!("cloud-image/{provider}"),
            image_ref,
        )
        .map_err(|e| CloudError::State {
            message: format!("cannot lock cloud image '{image_ref}' for '{provider}': {e}"),
        })
    }

    /// Provider aliases and references which normalize to the same definition
    /// must coordinate on the actual gallery version.
    fn azure_key(
        config: &CloudProviderConfig,
        image_ref: &str,
    ) -> Result<(String, String), CloudError> {
        let subscription = config.subscription.as_deref().unwrap_or_default();
        crate::azure::validate_image_scope(subscription, &config.region)?;
        let names = crate::AzureResourceNames::for_azure("", image_ref, &config.region);
        Ok((
            format!(
                "azure-gallery/{}/{}/{}",
                subscription.to_ascii_lowercase(),
                names.gallery_rg,
                names.gallery
            ),
            format!("{}/{}", names.image_definition, names.image_version),
        ))
    }

    /// A previous removal can outlive its lock. Check the saved Azure
    /// target even when the caller uses another provider name.
    fn check_pending_azure(
        data_dir: &Path,
        config: &CloudProviderConfig,
        image_ref: &str,
        retry_provider: Option<&str>,
    ) -> Result<(), CloudError> {
        let names = crate::AzureResourceNames::for_azure("", image_ref, &config.region);
        for (reference, provider, record) in Self::load(data_dir)?.entries() {
            if retry_provider == Some(provider) && reference == image_ref {
                continue;
            }
            if let Some(crate::image_removal::ImageRemoval::Azure {
                subscription,
                resource_group,
                gallery,
                definition,
                version,
            }) = &record.removal
            {
                if config
                    .subscription
                    .as_deref()
                    .is_some_and(|id| id.eq_ignore_ascii_case(subscription))
                    && *resource_group == names.gallery_rg
                    && *gallery == names.gallery
                    && *definition == names.image_definition
                    && *version == names.image_version
                {
                    return Err(CloudError::State {message: format!(
                        "Azure image removal is incomplete. Run `atakit cloud image rm {reference} --provider {provider}` first"
                    )});
                }
            }
        }
        Ok(())
    }

    pub fn lock_for_removal(
        data_dir: &Path,
        image_ref: &str,
        provider: &str,
        config: &CloudProviderConfig,
    ) -> Result<DeploymentLock, CloudError> {
        if config.platform != PlatformKind::Azure {
            return Self::lock(data_dir, image_ref, provider);
        }
        let (scope, version) = Self::azure_key(config, image_ref)?;
        let lock = DeploymentLock::acquire(data_dir, &scope, &version)?;
        Self::check_pending_azure(data_dir, config, image_ref, Some(provider))?;
        Ok(lock)
    }

    /// Reuse runs under shared locks. A miss must drop the read lock before
    /// acquiring an exclusive one. The executor checks again under that lock.
    pub async fn lock_for_upload(
        data_dir: &Path,
        image_ref: &str,
        provider: &str,
        config: &CloudProviderConfig,
        force: bool,
        runner: &dyn CommandRunner,
    ) -> Result<(DeploymentLock, Option<StepResult>), CloudError> {
        if config.platform != PlatformKind::Azure {
            return Ok((Self::lock(data_dir, image_ref, provider)?, None));
        }
        let (scope, version) = Self::azure_key(config, image_ref)?;
        let mut shared = !force;
        // Uploading and publishing have independent durations. Let the OS
        // release the lock when the writer exits, including after a crash.
        let mut waiting = false;
        loop {
            if let Some(lock) = DeploymentLock::try_acquire(data_dir, &scope, &version, shared)? {
                Self::check_pending_azure(data_dir, config, image_ref, None)?;
                if !shared {
                    return Ok((lock, None));
                }
                if let Some(resource_updates) = crate::azure::image::checked_version(
                    config.subscription.as_deref().unwrap_or_default(),
                    &config.region,
                    image_ref,
                    true,
                    runner,
                )
                .await?
                {
                    return Ok((lock, Some(StepResult { resource_updates })));
                }
                shared = false;
                continue;
            }
            if !waiting {
                tracing::info!("waiting for the other operation on Azure image '{image_ref}'");
                waiting = true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
    }

    pub fn ensure_not_removing(&self, image_ref: &str, provider: &str) -> Result<(), CloudError> {
        if self
            .get(image_ref, provider)
            .is_some_and(|r| r.removal.is_some())
        {
            return Err(CloudError::State { message: format!("image removal is incomplete; run `atakit cloud image rm {image_ref} --provider {provider}` before uploading") });
        }
        Ok(())
    }

    /// Path to the cloud images state file.
    fn path(data_dir: &Path) -> PathBuf {
        data_dir.join("cloud").join("images.json")
    }

    /// Load from disk. Returns default (empty) if file doesn't exist.
    pub fn load(data_dir: &Path) -> Result<Self, CloudError> {
        let path = Self::path(data_dir);
        if !path.exists() {
            return Ok(Self::default());
        }
        let content = std::fs::read_to_string(&path).map_err(|e| CloudError::State {
            message: format!("failed to read {}: {e}", path.display()),
        })?;
        serde_json::from_str(&content).map_err(|e| CloudError::State {
            message: format!("failed to parse {}: {e}", path.display()),
        })
    }

    /// Merge changes with the latest records. Different image locks allow
    /// parallel uploads, but all providers write the same images.json. Lock
    /// its directory because the file itself is replaced on each save.
    pub fn update(
        data_dir: &Path,
        change: impl FnOnce(&mut Self) -> Result<(), CloudError>,
    ) -> Result<(), CloudError> {
        let dir = data_dir.join("cloud");
        std::fs::create_dir_all(&dir)?;
        let lock = std::fs::File::open(&dir)?;
        lock.lock()?;
        let mut images = Self::load(data_dir)?;
        change(&mut images)?;
        images.save(data_dir)
    }

    pub fn record_upload(
        data_dir: &Path,
        image_ref: &str,
        provider: &str,
        record: CloudImage,
    ) -> Result<(), CloudError> {
        Self::update(data_dir, |images| {
            images.ensure_not_removing(image_ref, provider)?;
            images.record(image_ref, provider, record);
            Ok(())
        })
    }

    /// Save to disk (atomic write).
    pub(crate) fn save(&self, data_dir: &Path) -> Result<(), CloudError> {
        let path = Self::path(data_dir);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| CloudError::State {
                message: format!("failed to create {}: {e}", parent.display()),
            })?;
        }
        let json = serde_json::to_string_pretty(self).map_err(|e| CloudError::State {
            message: format!("failed to serialize cloud images: {e}"),
        })?;
        crate::resume::write_private_file(&path, json.as_bytes())?;
        Ok(())
    }

    /// Record a successful image upload.
    pub fn record(&mut self, image_ref: &str, provider_name: &str, record: CloudImage) {
        self.images
            .entry(image_ref.to_string())
            .or_default()
            .insert(provider_name.to_string(), record);
    }

    /// Remove a specific image+provider entry. Returns the removed record.
    pub fn remove(&mut self, image_ref: &str, provider_name: &str) -> Option<CloudImage> {
        let providers = self.images.get_mut(image_ref)?;
        let removed = providers.remove(provider_name);
        if providers.is_empty() {
            self.images.remove(image_ref);
        }
        removed
    }

    /// Look up an image+provider entry.
    pub fn get(&self, image_ref: &str, provider_name: &str) -> Option<&CloudImage> {
        self.images.get(image_ref)?.get(provider_name)
    }

    /// Find all entries whose image_ref is not in the referenced set.
    /// Returns (image_ref, provider_name) pairs.
    pub fn unreferenced(&self, referenced: &[String]) -> Vec<(String, String)> {
        let mut result = Vec::new();
        for (image_ref, providers) in &self.images {
            if !referenced.contains(image_ref) {
                for provider_name in providers.keys() {
                    result.push((image_ref.clone(), provider_name.clone()));
                }
            }
        }
        result
    }

    /// Flat list of all entries as (image_ref, provider_name, record) triples.
    pub fn entries(&self) -> Vec<(&str, &str, &CloudImage)> {
        let mut out = Vec::new();
        for (image_ref, providers) in &self.images {
            for (provider_name, record) in providers {
                out.push((image_ref.as_str(), provider_name.as_str(), record));
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_record() -> CloudImage {
        CloudImage {
            platform: PlatformKind::Gcp,
            cloud_name: "example-image-v0-0-1-debug".to_string(),
            bucket: Some("atakit-upload-example-image-v0-0-1-debug".to_string()),
            gallery_rg: None,
            gallery: None,
            image_version: None,
            cc_types: vec![CcType::SevSnp, CcType::Tdx],
            uploaded_at: Utc::now(),
            removal: None,
        }
    }

    #[test]
    fn parallel_uploads_retain_each_image_record() {
        let dir = tempfile::tempdir().unwrap();
        let start = std::sync::Barrier::new(8);
        std::thread::scope(|scope| {
            for i in 0..8 {
                let (start, path) = (&start, dir.path());
                scope.spawn(move || {
                    let mut record = sample_record();
                    record.platform = PlatformKind::Azure;
                    record.cloud_name = format!("base-v{i}");
                    start.wait();
                    CloudImages::record_upload(path, &format!("base:v{i}"), "azure", record)
                        .unwrap();
                });
            }
        });
        let saved = CloudImages::load(dir.path()).unwrap();
        for i in 0..8 {
            assert_eq!(
                saved
                    .get(&format!("base:v{i}"), "azure")
                    .unwrap()
                    .cloud_name,
                format!("base-v{i}")
            );
        }
    }

    #[test]
    fn record_and_get() {
        let mut ci = CloudImages::default();
        ci.record("img:v1", "gcp-sea", sample_record());
        assert!(ci.get("img:v1", "gcp-sea").is_some());
        assert!(ci.get("img:v1", "other").is_none());
    }

    #[test]
    fn remove_entry() {
        let mut ci = CloudImages::default();
        ci.record("img:v1", "gcp-sea", sample_record());
        let removed = ci.remove("img:v1", "gcp-sea");
        assert!(removed.is_some());
        assert!(ci.images.is_empty());
    }

    #[test]
    fn remove_one_provider_keeps_others() {
        let mut ci = CloudImages::default();
        ci.record("img:v1", "gcp-sea", sample_record());
        ci.record("img:v1", "azure-east", sample_record());
        ci.remove("img:v1", "gcp-sea");
        assert!(ci.get("img:v1", "azure-east").is_some());
    }

    #[test]
    fn unreferenced() {
        let mut ci = CloudImages::default();
        ci.record("img:v1", "gcp-sea", sample_record());
        ci.record("img:v2", "gcp-sea", sample_record());
        let unref = ci.unreferenced(&["img:v1".to_string()]);
        assert_eq!(unref.len(), 1);
        assert_eq!(unref[0].0, "img:v2");
    }

    #[test]
    fn round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let mut ci = CloudImages::default();
        ci.record("img:v1", "gcp-sea", sample_record());
        ci.save(dir.path()).unwrap();
        let loaded = CloudImages::load(dir.path()).unwrap();
        assert!(loaded.get("img:v1", "gcp-sea").is_some());
    }

    #[test]
    fn load_missing_returns_default() {
        let dir = tempfile::tempdir().unwrap();
        let ci = CloudImages::load(dir.path()).unwrap();
        assert!(ci.images.is_empty());
    }
}
