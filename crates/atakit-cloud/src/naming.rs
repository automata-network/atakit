/// Deterministic resource names for cloud deployments.
pub struct ResourceNames {
    /// GCS bucket name: `atakit-{instance}`.
    pub bucket: String,
    /// GCE image name: sanitized image ref (shared across instances).
    pub image: String,
    /// Firewall rule name: `{instance}-ingress`.
    pub firewall: String,
    /// VM instance name: `{instance}`.
    pub instance: String,
}

impl ResourceNames {
    /// Derive GCP resource names from instance name and image reference.
    pub fn for_gcp(instance_name: &str, image_ref: &str) -> Self {
        Self {
            bucket: format!("atakit-{}", sanitize(instance_name, 63)),
            image: sanitize_image_ref(image_ref),
            firewall: format!("{}-ingress", sanitize(instance_name, 58)),
            instance: sanitize(instance_name, 63),
        }
    }

    /// Derive AWS resource names from instance name and image reference.
    ///
    /// `bucket` is the S3 bucket, `image` is the AMI name, `firewall` is the
    /// security group name.
    pub fn for_aws(instance_name: &str, image_ref: &str) -> Self {
        Self {
            bucket: format!("atakit-{}", sanitize(instance_name, 56)),
            image: sanitize_image_ref(image_ref),
            firewall: format!("{}-secgrp", sanitize(instance_name, 56)),
            instance: sanitize(instance_name, 63),
        }
    }
}

/// Azure resource names for cloud deployments.
///
/// The gallery is regional. Image definitions are shared across deployments.
pub struct AzureResourceNames {
    /// Resource group: `{instance}-rg`.
    pub resource_group: String,
    /// Gallery resource group: `atakit-images-{region}` (shared across deployments).
    pub gallery_rg: String,
    /// Compute Gallery: `atakit_{region}_gallery` — one per region, shared
    /// across all image refs.
    pub gallery: String,
    /// Image definition: sanitized image ref.
    pub image_definition: String,
    /// Image version: always "1.0.0".
    pub image_version: String,
    /// Network security group: `{instance}-nsg`.
    pub nsg: String,
    /// VM instance name.
    pub instance: String,
}

impl AzureResourceNames {
    /// Derive Azure resource names from instance name, image reference, and
    /// region.
    pub fn for_azure(instance_name: &str, image_ref: &str, region: &str) -> Self {
        Self {
            resource_group: format!("{}-rg", sanitize(instance_name, 87)),
            gallery_rg: format!("atakit-images-{}", sanitize(region, 73)),
            gallery: format!("atakit_{}_gallery", sanitize_azure_gallery(region, 55)),
            image_definition: sanitize(image_ref, 80),
            image_version: "1.0.0".to_string(),
            nsg: format!("{}-nsg", sanitize(instance_name, 76)),
            instance: sanitize(instance_name, 64),
        }
    }
}

/// Azure storage names are globally unique and limited to 24 lowercase
/// letters and digits. Hash both full identifiers with an unambiguous separator.
pub fn azure_storage_account(subscription: &str, region: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::new()
        .chain_update(subscription.trim().to_ascii_lowercase())
        .chain_update([0])
        .chain_update(region.trim().to_ascii_lowercase())
        .finalize();
    format!("atakit{}", hex::encode(&digest[..9]))
}

/// Keep the complete, case-sensitive image reference independent of the
/// sanitized gallery name and the local (possibly decompressed) filename.
pub fn azure_vhd_blob(image_ref: &str) -> String {
    use sha2::{Digest, Sha256};
    format!("{}/azure_disk.vhd", hex::encode(Sha256::digest(image_ref)))
}

/// Sanitize for Azure gallery name: alphanum + underscores.
fn sanitize_azure_gallery(s: &str, max_len: usize) -> String {
    let mut result = String::with_capacity(s.len());
    let mut last_was_underscore = true;
    for ch in s.chars() {
        if ch.is_ascii_alphanumeric() {
            result.push(ch.to_ascii_lowercase());
            last_was_underscore = false;
        } else if !last_was_underscore {
            result.push('_');
            last_was_underscore = true;
        }
    }
    while result.ends_with('_') {
        result.pop();
    }
    if result.len() > max_len {
        result.truncate(max_len);
        while result.ends_with('_') {
            result.pop();
        }
    }
    result
}

/// Standard labels applied to all GCP resources.
pub fn resource_labels(
    instance: &str,
    workload_name: &str,
    workload_version: &str,
    image_ref: &str,
) -> Vec<(String, String)> {
    vec![
        ("managed-by".into(), "atakit".into()),
        ("atakit-instance".into(), sanitize(instance, 63)),
        ("atakit-workload".into(), sanitize(workload_name, 63)),
        ("atakit-version".into(), sanitize(workload_version, 63)),
        ("atakit-image".into(), sanitize(image_ref, 63)),
    ]
}

/// Sanitize a string for use as a GCP resource name or label value.
/// Lowercase, replace non-alphanumeric with hyphens, collapse, trim, max length.
fn sanitize(s: &str, max_len: usize) -> String {
    let mut result = String::with_capacity(s.len());
    let mut last_was_hyphen = true; // prevent leading hyphen
    for ch in s.chars() {
        if ch.is_ascii_alphanumeric() {
            result.push(ch.to_ascii_lowercase());
            last_was_hyphen = false;
        } else if !last_was_hyphen {
            result.push('-');
            last_was_hyphen = true;
        }
    }
    // Trim trailing hyphen.
    while result.ends_with('-') {
        result.pop();
    }
    if result.len() > max_len {
        result.truncate(max_len);
        while result.ends_with('-') {
            result.pop();
        }
    }
    result
}

/// Sanitize an image ref like "automata-linux:v0.1.6-debug" for use as a GCE image name.
fn sanitize_image_ref(image_ref: &str) -> String {
    sanitize(image_ref, 63)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basic_sanitize() {
        assert_eq!(sanitize("hello-world", 63), "hello-world");
        assert_eq!(sanitize("Hello_World!", 63), "hello-world");
        assert_eq!(sanitize("--leading--", 63), "leading");
    }

    #[test]
    fn truncate_with_hyphen_trim() {
        let long = "abcdefghij-";
        assert_eq!(sanitize(long, 10), "abcdefghij");
    }

    #[test]
    fn image_ref_sanitize() {
        assert_eq!(
            sanitize_image_ref("automata-linux:v0.1.6-debug"),
            "automata-linux-v0-1-6-debug"
        );
    }

    #[test]
    fn resource_names() {
        let names = ResourceNames::for_gcp("my-instance", "automata-linux:v0.1.6");
        assert_eq!(names.bucket, "atakit-my-instance");
        assert_eq!(names.image, "automata-linux-v0-1-6");
        assert_eq!(names.firewall, "my-instance-ingress");
        assert_eq!(names.instance, "my-instance");
    }

    #[test]
    fn aws_resource_names() {
        let names = ResourceNames::for_aws("my-instance", "automata-linux:v0.1.6");
        assert_eq!(names.bucket, "atakit-my-instance");
        assert_eq!(names.image, "automata-linux-v0-1-6");
        assert_eq!(names.firewall, "my-instance-secgrp");
        assert_eq!(names.instance, "my-instance");
    }

    #[test]
    fn azure_storage_account_is_subscription_and_region_scoped() {
        let name = azure_storage_account("sub-a", "eastus");
        assert_eq!(name, "atakit47e06716b599c43c2e");
        assert_eq!(name, azure_storage_account(" SUB-A ", "EastUS"));
        assert_ne!(name, azure_storage_account("sub-b", "eastus"));
        assert_ne!(name, azure_storage_account("sub-a", "westus"));
        assert_ne!(
            azure_storage_account("a", "bc"),
            azure_storage_account("ab", "c")
        );
        let long = azure_storage_account("sub-a", "a-very-long-region-name1");
        assert_ne!(
            long,
            azure_storage_account("sub-a", "a-very-long-region-name2")
        );
        assert_eq!(long.len(), 24);
        assert!(long
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()));
    }

    #[test]
    fn azure_blob_uses_exact_reference_even_when_gallery_names_match() {
        let refs = [
            "base:v1.2.3",
            "base:v1.2.4",
            "base:v1.2.3-debug",
            "base:v1-2-3",
            "Base:v1.2.3",
        ];
        assert_eq!(sanitize(refs[0], 80), sanitize(refs[3], 80));
        let blobs = refs.map(azure_vhd_blob);
        assert_eq!(
            blobs[0],
            "6f44b8dad30d09078be0f1f261ed4929fcdcc28235fd8447fa448407197029fb/azure_disk.vhd"
        );
        assert_eq!(
            blobs.iter().collect::<std::collections::HashSet<_>>().len(),
            refs.len()
        );
        let prefix = "x".repeat(80);
        assert_ne!(
            azure_vhd_blob(&prefix),
            azure_vhd_blob(&format!("{prefix}-debug"))
        );
    }

    #[test]
    fn azure_gallery_sanitize() {
        assert_eq!(sanitize_azure_gallery("my-instance", 55), "my_instance");
        assert_eq!(sanitize_azure_gallery("--leading--", 55), "leading");
    }

    #[test]
    fn azure_resource_names() {
        let names = AzureResourceNames::for_azure("my-instance", "automata-linux:v0.1.6", "eastus");
        // Per-instance fields.
        assert_eq!(names.resource_group, "my-instance-rg");
        assert_eq!(names.nsg, "my-instance-nsg");
        assert_eq!(names.instance, "my-instance");
        // Per-image / per-region fields (shared).
        assert_eq!(names.gallery_rg, "atakit-images-eastus");
        assert_eq!(names.gallery, "atakit_eastus_gallery");
        assert_eq!(names.image_definition, "automata-linux-v0-1-6");
        assert_eq!(names.image_version, "1.0.0");
    }
}
