use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::error::CloudError;

/// Cloud platform identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PlatformKind {
    Gcp,
    Azure,
    Aws,
    /// Local QEMU functional harness. Not a real TEE — boot is measured into
    /// a software TPM (swtpm), but there is no genuine TDX/SEV quote. Used
    /// for offline workload-init iteration.
    Qemu,
}

impl std::fmt::Display for PlatformKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PlatformKind::Gcp => write!(f, "gcp"),
            PlatformKind::Azure => write!(f, "azure"),
            PlatformKind::Aws => write!(f, "aws"),
            PlatformKind::Qemu => write!(f, "qemu"),
        }
    }
}

impl PlatformKind {
    /// True for platforms that run the VM on the operator's machine. Used to
    /// branch around steps that are cloud-only (image upload, firewall, etc.).
    pub fn is_local(self) -> bool {
        matches!(self, PlatformKind::Qemu)
    }
}

/// Confidential computing type.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CcType {
    #[default]
    SevSnp,
    Sev,
    Tdx,
}

impl std::fmt::Display for CcType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CcType::Sev => write!(f, "SEV"),
            CcType::SevSnp => write!(f, "SEV_SNP"),
            CcType::Tdx => write!(f, "TDX"),
        }
    }
}

impl std::str::FromStr for CcType {
    type Err = CloudError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "SEV" => Ok(CcType::Sev),
            "SEV_SNP" => Ok(CcType::SevSnp),
            "TDX" => Ok(CcType::Tdx),
            other => Err(CloudError::Config {
                message: format!("unknown CC type '{other}', expected SEV, SEV_SNP or TDX"),
            }),
        }
    }
}

impl CcType {
    /// Minimum CPU platform for instance creation, if required.
    pub fn min_cpu_platform(&self) -> Option<&str> {
        match self {
            CcType::SevSnp => Some("AMD Milan"),
            CcType::Tdx | CcType::Sev => None,
        }
    }
}

/// GCE `--guest-os-features` flag for image registration.
///
/// Keep the existing TDX and SEV-SNP image capabilities. Add plain SEV only
/// when requested, so existing registration requests retain their features.
pub fn guest_os_features_for(cc_types: &[CcType]) -> String {
    let mut features = "--guest-os-features=UEFI_COMPATIBLE,SEV_SNP_CAPABLE,TDX_CAPABLE,GVNIC,VIRTIO_SCSI_MULTIQUEUE".to_owned();
    if cc_types.contains(&CcType::Sev) {
        features.push_str(",SEV_CAPABLE");
    }
    features
}

/// Per-image registration config in `[cloud.images]`.
///
/// Supports two TOML forms:
/// ```toml
/// "img:v1" = ["SEV_SNP", "TDX"]
/// "img:v2" = { cc_types = ["SEV_SNP", "TDX"] }
/// ```
#[derive(Debug, Clone)]
pub struct CloudImageEntry {
    pub cc_types: Vec<CcType>,
}

impl<'de> Deserialize<'de> for CloudImageEntry {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Simple(Vec<CcType>),
            Extended { cc_types: Vec<CcType> },
        }
        let cc_types = match Raw::deserialize(deserializer)? {
            Raw::Simple(cc_types) => cc_types,
            Raw::Extended { cc_types } => cc_types,
        };
        if cc_types.is_empty() {
            return Err(serde::de::Error::custom("cc_types must not be empty"));
        }
        Ok(CloudImageEntry { cc_types })
    }
}

/// A named cloud provider (e.g. `[cloud.providers.gcp-sea]`).
#[derive(Debug, Clone, Deserialize)]
pub struct CloudProviderConfig {
    /// Cloud platform.
    pub platform: PlatformKind,
    /// GCP project ID.
    pub project: Option<String>,
    /// Azure subscription ID.
    pub subscription: Option<String>,
    /// Cloud region or zone. Empty for the qemu platform (no region).
    #[serde(default)]
    pub region: String,
    /// QEMU UEFI/OVMF firmware path. Only meaningful when `platform = "qemu"`.
    /// Shared by every target that references this provider; can be overridden
    /// per-target with `[cloud.targets.<name>] uefi = "..."`, or per-run via
    /// `ATAKIT_QEMU_UEFI`.
    #[serde(default)]
    pub uefi: Option<String>,
}

/// Top-level `[cloud]` configuration section.
#[derive(Debug, Default, Clone, Deserialize)]
#[serde(default)]
pub struct CloudConfig {
    pub disk_profiles: BTreeMap<String, crate::disk_profiles::DiskProfile>,
    /// Default values inherited by targets that omit a field.
    #[serde(default)]
    pub defaults: CloudTargetDefaults,
    /// Named cloud providers: `[cloud.providers]`.
    #[serde(default)]
    pub providers: BTreeMap<String, CloudProviderConfig>,
    /// Image library: `[cloud.images]`.
    #[serde(default)]
    pub images: BTreeMap<String, CloudImageEntry>,
    /// Named cloud targets.
    #[serde(default)]
    pub targets: BTreeMap<String, CloudTarget>,
}

impl CloudConfig {
    /// Fill target fields from `[cloud.defaults]` where the target omits them.
    ///
    /// A target that explicitly sets `chain = ""` (or whitespace) clears any
    /// inherited `[cloud.defaults] chain` instead of inheriting it.
    pub fn apply_defaults(&mut self) {
        // Runtime CPU inputs stay separate here to retain per-field provenance.
        // The CLI combines defaults.runtime and target.runtime with file/flags.
        if self
            .defaults
            .chain
            .as_deref()
            .is_some_and(|chain| chain.trim().is_empty())
        {
            self.defaults.chain = None;
        }
        let defaults = self.defaults.clone();
        for target in self.targets.values_mut() {
            match target.chain.as_deref() {
                None => target.chain = defaults.chain.clone(),
                Some(chain) if chain.trim().is_empty() => target.chain = None,
                Some(_) => {}
            }
            if target.registration.is_none() {
                target.registration = defaults.registration.clone();
            }
            if target.owner_key.is_none() {
                target.owner_key = defaults.owner_key.clone();
            }
            if target.gas_wallet.is_none() {
                target.gas_wallet = defaults.gas_wallet.clone();
            }
            if target.prover_credential.is_none() {
                target.prover_credential = defaults.prover_credential.clone();
            }
            if target.image.is_none() {
                target.image = defaults.image.clone();
            }
        }
    }
}

/// Default values for cloud targets: `[cloud.defaults]`.
///
/// Any field set here is inherited by targets that omit it.
/// Target-level values always take precedence.
#[derive(Debug, Default, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CloudTargetDefaults {
    pub runtime: atakit_core::runtime_config::RuntimeInputs,
    pub chain: Option<String>,
    pub registration: Option<String>,
    pub owner_key: Option<String>,
    pub gas_wallet: Option<String>,
    /// Default prover credential key name (references `[keys.<name>]`).
    pub prover_credential: Option<String>,
    pub image: Option<String>,
}

/// A named cloud deployment target (e.g. `[cloud.targets.c3-standard-4]`).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CloudTarget {
    /// Request GCP Spot provisioning for this target.
    #[serde(default)]
    pub spot: bool,
    /// Azure availability zone within the provider's region, for example "1".
    #[serde(default)]
    pub availability_zone: Option<String>,
    #[serde(default)]
    pub boot_disk: crate::disk_profiles::BootDiskConfig,
    #[serde(default)]
    pub disks: BTreeMap<String, crate::disk_profiles::WorkloadDiskConfig>,
    #[serde(default)]
    pub runtime: atakit_core::runtime_config::RuntimeInputs,
    /// Provider name (references a key in `[cloud.providers]`).
    pub provider: String,
    /// VM machine type. Optional for `qemu` (ignored — local VMs use a fixed
    /// 2 vCPU / 4 GiB shape). Required for cloud providers; `validate_target`
    /// enforces this.
    #[serde(default)]
    pub vmtype: String,
    /// Override the provider-level QEMU UEFI firmware path. Only meaningful
    /// when the target's provider is `platform = "qemu"`. Wins over
    /// `[cloud.providers.<name>] uefi`; `ATAKIT_QEMU_UEFI` wins over both.
    #[serde(default)]
    pub uefi: Option<String>,
    /// Base image reference. Falls back to `[cloud.defaults] image`.
    /// `cloud deploy` enforces that either this, the default, or
    /// the `--image` flag is set.
    #[serde(default)]
    pub image: Option<String>,
    /// Confidential computing type. Optional; inferred from vmtype if absent.
    #[serde(default)]
    pub cc_type: Option<CcType>,
    /// Custom instance name prefix.
    pub name: Option<String>,
    /// Extra metadata key-value pairs.
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
    /// Override OS boot disk size for this target (e.g. "100GB"). Falls
    /// back to the workload manifest's boot-disk-size if absent. The CLI
    /// `--boot-disk-size` flag overrides this.
    #[serde(default)]
    pub boot_disk_size: Option<String>,
    /// Existing operator-managed static public IP resource to attach during
    /// deploy. GCP expects a regional reserved address name, Azure expects a
    /// Public IP name, and AWS expects an unassociated Elastic IP allocation ID
    /// (eipalloc-...) in the provider's region.
    #[serde(default)]
    pub static_ip: Option<String>,
    /// Azure resource group containing `static_ip`. Required for Azure static
    /// IP deploys and intentionally separate from the per-instance deployment
    /// resource group, which `cloud destroy` deletes.
    #[serde(default)]
    pub static_ip_resource_group: Option<String>,
    /// Chain config name (references a key in `[chains]`).
    /// Falls back to `[cloud.defaults] chain`.
    #[serde(default)]
    pub chain: Option<String>,
    /// Portal-side chain-registration policy. One of:
    /// - `"required"`: submit registration and gate serving on confirmation.
    /// - `"optional"`: submit registration in the background.
    /// - `"off"`: skip chain interaction; `chain` may be omitted.
    ///
    /// Falls back to `[cloud.defaults] registration`; omitted means the
    /// portal default (`required`) when a chain is used.
    #[serde(default)]
    pub registration: Option<String>,
    /// Owner key name (references a key in `[keys]`; may be provisioned or
    /// self-generated depending on the registration flow).
    /// Falls back to `[cloud.defaults] owner_key`.
    #[serde(default)]
    pub owner_key: Option<String>,
    /// Gas wallet key name (references a key in `[keys]`).
    /// Falls back to `[cloud.defaults] gas_wallet`.
    #[serde(default)]
    pub gas_wallet: Option<String>,
    /// Optional backend-neutral prover credential key name (references a key
    /// in `[keys]`). Falls back to `[cloud.defaults] prover_credential`.
    #[serde(default)]
    pub prover_credential: Option<String>,
}

impl CloudTarget {
    /// Returns the CC type, either explicit or inferred from vmtype.
    pub fn resolved_cc_type(&self, platform: PlatformKind) -> Result<CcType, CloudError> {
        if let Some(cc) = self.cc_type {
            return Ok(cc);
        }
        infer_cc_type(platform, &self.vmtype)
    }
}

/// Infer the confidential computing type from the machine type.
pub fn infer_cc_type(platform: PlatformKind, vmtype: &str) -> Result<CcType, CloudError> {
    match platform {
        PlatformKind::Gcp => {
            if vmtype == "g4-standard-48" {
                Ok(CcType::Sev)
            } else if vmtype.starts_with("n2d-standard-") {
                Ok(CcType::SevSnp)
            } else if vmtype.starts_with("c3-standard-") || vmtype.starts_with("c4-standard-") {
                Ok(CcType::Tdx)
            } else {
                Err(CloudError::Config {
                    message: format!(
                        "cannot infer CC type from machine type '{vmtype}'. \
                         Use 'g4-standard-48' (SEV), 'n2d-standard-*' (SEV-SNP), 'c3-standard-*' or \
                         'c4-standard-*' (TDX)."
                    ),
                })
            }
        }
        PlatformKind::Azure => {
            if is_azure_dces_v6(vmtype) {
                Ok(CcType::Tdx)
            } else if is_azure_dcas_v5v6(vmtype) {
                Ok(CcType::SevSnp)
            } else {
                Err(CloudError::Config {
                    message: format!(
                        "cannot infer CC type from VM size '{vmtype}'. \
                         Use 'Standard_DC*es_v6'/'Standard_DC*eds_v6' (TDX) or 'Standard_DC*as_v5/v6'/'Standard_DC*ads_v5/v6' (SEV-SNP), \
                         or set cc_type explicitly."
                    ),
                })
            }
        }
        PlatformKind::Aws => {
            if is_aws_snp_instance(vmtype) {
                // AWS confidential computing is AMD SEV-SNP only; there is
                // no TDX offering.
                Ok(CcType::SevSnp)
            } else {
                Err(CloudError::Config {
                    message: format!(
                        "cannot infer CC type from instance type '{vmtype}'. \
                         AWS confidential VMs require an AMD SEV-SNP instance type \
                         (e.g. 'm6a.large', 'c6a.xlarge', 'r6a.2xlarge'), \
                         or set cc_type explicitly."
                    ),
                })
            }
        }
        // Local qemu has no TEE; cc_type is nominal and never consumed by
        // qemu steps. Return a stable default so callers that expect a
        // total mapping (validation, display) keep working.
        PlatformKind::Qemu => Ok(CcType::Tdx),
    }
}

// ── Cloud target validation ─────────────────────────────────────────

const GCP_SNP_ZONES: &[&str] = &[
    "asia-southeast1-a",
    "asia-southeast1-b",
    "asia-southeast1-c",
    "europe-west3-a",
    "europe-west3-b",
    "europe-west3-c",
    "us-central1-a",
    "europe-west4-b",
    "europe-west4-c",
    "us-central1-a",
    "us-central1-b",
    "us-central1-c",
];

const GCP_TDX_ZONES: &[&str] = &[
    "asia-southeast1-a",
    "asia-southeast1-b",
    "asia-southeast1-c",
    "us-central1-a",
    "europe-west4-b",
    "europe-west4-c",
    "us-central1-a",
    "us-central1-b",
    "us-central1-c",
];

const AWS_SNP_REGIONS: &[&str] = &["us-east-2", "eu-west-1"];

/// Exact AWS shared-tenancy instance types supporting AMD SEV-SNP.
const AWS_SNP_INSTANCE_TYPES: &[&str] = &[
    "m6a.large",
    "m6a.xlarge",
    "m6a.2xlarge",
    "m6a.4xlarge",
    "m6a.8xlarge",
    "c6a.large",
    "c6a.xlarge",
    "c6a.2xlarge",
    "c6a.4xlarge",
    "c6a.8xlarge",
    "c6a.12xlarge",
    "c6a.16xlarge",
    "r6a.large",
    "r6a.xlarge",
    "r6a.2xlarge",
    "r6a.4xlarge",
];

// Azure ARM region IDs (lowercase, no spaces). Match the format passed to
// `az --location`, which is what downstream image.rs / deploy.rs consume.
const AZURE_TDX_V6_REGIONS: &[&str] = &["eastus", "westus", "westus3"];

const AZURE_SNP_V5_REGIONS: &[&str] = &[
    "centralindia",
    "eastasia",
    "eastus",
    "germanywestcentral",
    "italynorth",
    "japaneast",
    "northeurope",
    "southeastasia",
    "switzerlandnorth",
    "uaenorth",
    "westeurope",
    "westus",
];

const AZURE_SNP_V6_REGIONS: &[&str] = &[
    "australiaeast",
    "canadacentral",
    "canadaeast",
    "francesouth",
    "germanynorth",
    "germanywestcentral",
    "italynorth",
    "koreacentral",
    "norwayeast",
    "norwaywest",
    "southafricanorth",
    "southcentralus",
    "switzerlandnorth",
    "uaenorth",
    "uksouth",
    "westeurope",
    "westus",
    "westus3",
];

/// Valid GCP C3 standard sizes for TDX.
const GCP_C3_SIZES: &[&str] = &["4", "8", "22", "44", "88", "176"];

// C3 Local SSD has a narrower TDX zone list than regular C3.
// https://docs.cloud.google.com/confidential-computing/confidential-vm/docs/supported-configurations
const GCP_C3_LSSD_TDX_ZONES: &[&str] = &[
    "asia-southeast1-a",
    "asia-southeast1-b",
    "us-central1-a",
    "europe-west4-b",
    "southamerica-east1-a",
    "us-central1-a",
    "us-central1-b",
    "us-east4-b",
    "us-east4-c",
    "us-east5-b",
    "us-east5-c",
    "us-west1-b",
];

// C4 TDX excludes local SSD/bare metal and is limited to 192 vCPUs.
// https://docs.cloud.google.com/confidential-computing/confidential-vm/docs/supported-configurations
const GCP_C4_TDX_SIZES: &[&str] = &["2", "4", "8", "16", "24", "32", "48", "96", "144", "192"];
const GCP_C4_TDX_ZONES: &[&str] = &[
    "asia-southeast1-a",
    "asia-southeast1-b",
    "asia-southeast1-c",
    "europe-west1-b",
    "europe-west3-a",
    "europe-west3-b",
    "us-central1-a",
    "europe-west4-b",
    "us-central1-a",
    "us-central1-b",
    "us-central1-f",
    "us-east4-a",
    "us-east4-b",
    "us-east4-c",
    "us-west1-a",
];

/// Valid GCP N2D standard sizes for SEV-SNP.
const GCP_N2D_SIZES: &[&str] = &[
    "2", "4", "8", "16", "32", "48", "64", "80", "96", "128", "224",
];

/// Valid Azure DC vCPU counts.
const AZURE_DC_VCPUS: &[&str] = &["2", "4", "8", "16", "32", "48", "64", "96"];

/// Validate that the target's machine type, zone/region form a supported
/// combination. If `cc_type` is set explicitly, validate it matches the
/// inferred type from vmtype.
pub fn validate_target(
    target: &CloudTarget,
    provider: &CloudProviderConfig,
    target_name: &str,
) -> Result<(), CloudError> {
    let err = |msg: String| CloudError::Config {
        message: format!("target '{target_name}': {msg}"),
    };
    if target.spot && provider.platform != PlatformKind::Gcp {
        return Err(err("spot requires a GCP target".into()));
    }
    if let Some(zone) = target.availability_zone.as_deref() {
        if provider.platform != PlatformKind::Azure || !matches!(zone, "1" | "2" | "3") {
            return Err(err(
                "availability_zone requires an Azure target and must be 1, 2 or 3".into(),
            ));
        }
    }

    // Local qemu skips zone/region/size validation entirely — there is no
    // cloud-side compatibility matrix to enforce, and vmtype is ignored.
    if matches!(provider.platform, PlatformKind::Qemu) {
        return Ok(());
    }

    // Validate explicit cc_type matches inferred.
    let inferred =
        infer_cc_type(provider.platform, &target.vmtype).map_err(|e| err(e.to_string()))?;
    if let Some(explicit) = target.cc_type {
        if explicit != inferred {
            return Err(err(format!(
                "cc_type '{}' does not match machine type '{}' (which implies {})",
                explicit, target.vmtype, inferred
            )));
        }
    }

    match provider.platform {
        PlatformKind::Gcp => {
            if target.vmtype == "g4-standard-48" {
                // GCP preflight checks availability with machineTypes.get in the target zone.
                if provider.region.is_empty() {
                    return Err(err("G4 requires a GCP zone".into()));
                }
            } else if let Some(size) = target.vmtype.strip_prefix("n2d-standard-") {
                if !GCP_N2D_SIZES.contains(&size) {
                    return Err(err(format!(
                        "unsupported GCP machine type '{}'. \
                         Valid n2d-standard sizes: {}. \
                         Reference: https://cloud.google.com/compute/docs/general-purpose-machines#n2d_machine_types",
                        target.vmtype, GCP_N2D_SIZES.join(", ")
                    )));
                }
                if !GCP_SNP_ZONES.contains(&provider.region.as_str()) {
                    return Err(err(format!(
                        "zone '{}' does not support SEV-SNP VMs. Supported zones: {}",
                        provider.region,
                        GCP_SNP_ZONES.join(", ")
                    )));
                }
            } else if let Some(size) = target.vmtype.strip_prefix("c3-standard-") {
                let (size, zones) = match size.strip_suffix("-lssd") {
                    Some(size) => (size, GCP_C3_LSSD_TDX_ZONES),
                    None => (size, GCP_TDX_ZONES),
                };
                if !GCP_C3_SIZES.contains(&size) {
                    return Err(err(format!(
                        "unsupported GCP machine type '{}'. \
                         Valid c3-standard sizes: {} (optionally followed by -lssd). \
                         Reference: https://cloud.google.com/compute/docs/general-purpose-machines#c3_machine_types",
                        target.vmtype, GCP_C3_SIZES.join(", ")
                    )));
                }
                if !zones.contains(&provider.region.as_str()) {
                    return Err(err(format!(
                        "zone '{}' does not support TDX machine type '{}'. Supported zones: {}",
                        provider.region,
                        target.vmtype,
                        zones.join(", ")
                    )));
                }
            } else if let Some(size) = target.vmtype.strip_prefix("c4-standard-") {
                if !GCP_C4_TDX_SIZES.contains(&size) {
                    return Err(err(format!(
                        "unsupported GCP TDX machine type '{}'. Valid c4-standard sizes: {}",
                        target.vmtype,
                        GCP_C4_TDX_SIZES.join(", ")
                    )));
                }
                if !GCP_C4_TDX_ZONES.contains(&provider.region.as_str()) {
                    return Err(err(format!(
                        "zone '{}' does not support C4 TDX VMs. Supported zones: {}",
                        provider.region,
                        GCP_C4_TDX_ZONES.join(", ")
                    )));
                }
            } else {
                return Err(err(format!(
                    "unsupported GCP machine type '{}'. \
                     Use 'g4-standard-48' (SEV), 'n2d-standard-*' (SEV-SNP), 'c3-standard-*' or 'c4-standard-*' (TDX). \
                     Reference: https://cloud.google.com/compute/docs/general-purpose-machines#n2d_machine_types \
                     Reference: https://cloud.google.com/compute/docs/general-purpose-machines#c3_machine_types",
                    target.vmtype
                )));
            }
        }
        PlatformKind::Azure => {
            let is_tdx_v6 = is_azure_dces_v6(&target.vmtype);
            let is_snp_v5 = is_azure_dcas_v5(&target.vmtype);
            let is_snp_v6 = is_azure_dcas_v6(&target.vmtype);

            if crate::disk_profiles::local_ssd_layout(&target.vmtype).is_some() {
                // New local-disk families use the live SKU admission check;
                // their regional availability need not match the diskless SKU.
                if provider.region.is_empty() {
                    return Err(err("Azure region is required".into()));
                }
            } else if is_tdx_v6 {
                if !AZURE_TDX_V6_REGIONS.contains(&provider.region.as_str()) {
                    return Err(err(format!(
                        "region '{}' does not support TDX DCesv6 VMs. Supported regions: {}",
                        provider.region,
                        AZURE_TDX_V6_REGIONS.join(", ")
                    )));
                }
            } else if is_snp_v5 {
                if !AZURE_SNP_V5_REGIONS.contains(&provider.region.as_str()) {
                    return Err(err(format!(
                        "region '{}' does not support SEV-SNP DCasv5 VMs. Supported regions: {}",
                        provider.region,
                        AZURE_SNP_V5_REGIONS.join(", ")
                    )));
                }
            } else if is_snp_v6 {
                if !AZURE_SNP_V6_REGIONS.contains(&provider.region.as_str()) {
                    return Err(err(format!(
                        "region '{}' does not support SEV-SNP DCasv6 VMs. Supported regions: {}",
                        provider.region,
                        AZURE_SNP_V6_REGIONS.join(", ")
                    )));
                }
            } else {
                return Err(err(format!(
                    "unsupported Azure VM size '{}'. \
                     Use 'Standard_DC*as_v5/v6' or 'Standard_DC*ads_v5/v6' (SEV-SNP) \
                     or 'Standard_DC*es_v6'/'Standard_DC*eds_v6' (TDX). \
                     Reference: https://learn.microsoft.com/en-us/azure/virtual-machines/sizes/general-purpose/dcasv5-series \
                     Reference: https://learn.microsoft.com/en-us/azure/virtual-machines/sizes/general-purpose/dcasv6-series \
                     Reference: https://learn.microsoft.com/en-us/azure/virtual-machines/sizes/general-purpose/dcesv6-series",
                    target.vmtype
                )));
            }
        }
        PlatformKind::Aws => {
            if !is_aws_snp_instance(&target.vmtype) {
                return Err(err(format!(
                    "unsupported AWS instance type '{}'. \
                     Use an AMD SEV-SNP instance type: {}. \
                     Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/sev-snp.html",
                    target.vmtype,
                    AWS_SNP_INSTANCE_TYPES.join(", ")
                )));
            }
            if !AWS_SNP_REGIONS.contains(&provider.region.as_str()) {
                return Err(err(format!(
                    "region '{}' does not support SEV-SNP VMs. Supported regions: {}",
                    provider.region,
                    AWS_SNP_REGIONS.join(", ")
                )));
            }
        }
        // Qemu was short-circuited at the top of the function.
        PlatformKind::Qemu => unreachable!("qemu validation handled by early return"),
    }
    Ok(())
}

/// Match an AWS SEV-SNP-capable instance type (e.g. `m6a.large`).
fn is_aws_snp_instance(vmtype: &str) -> bool {
    AWS_SNP_INSTANCE_TYPES.contains(&vmtype)
}

/// Match supported DCesv6 and DCedsv6 sizes, including 128 vCPUs.
fn is_azure_dces_v6(vmtype: &str) -> bool {
    let Some(rest) = vmtype.strip_prefix("Standard_DC") else {
        return false;
    };
    let Some(rest) = rest
        .strip_suffix("es_v6")
        .or_else(|| rest.strip_suffix("eds_v6"))
    else {
        return false;
    };
    AZURE_DC_VCPUS.contains(&rest) || rest == "128"
}

/// Match supported DCasv5 and DCadsv5 sizes.
fn is_azure_dcas_v5(vmtype: &str) -> bool {
    let Some(rest) = vmtype.strip_prefix("Standard_DC") else {
        return false;
    };
    let Some(rest) = rest
        .strip_suffix("as_v5")
        .or_else(|| rest.strip_suffix("ads_v5"))
    else {
        return false;
    };
    AZURE_DC_VCPUS.contains(&rest)
}

/// Match supported DCasv6 and DCadsv6 sizes.
fn is_azure_dcas_v6(vmtype: &str) -> bool {
    let Some(rest) = vmtype.strip_prefix("Standard_DC") else {
        return false;
    };
    let Some(rest) = rest
        .strip_suffix("as_v6")
        .or_else(|| rest.strip_suffix("ads_v6"))
    else {
        return false;
    };
    AZURE_DC_VCPUS.contains(&rest)
}

/// Match supported AMD confidential sizes, with or without local storage.
fn is_azure_dcas_v5v6(vmtype: &str) -> bool {
    is_azure_dcas_v5(vmtype) || is_azure_dcas_v6(vmtype)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_provider(platform: PlatformKind, region: &str) -> CloudProviderConfig {
        CloudProviderConfig {
            platform,
            project: None,
            subscription: None,
            region: region.to_string(),
            uefi: None,
        }
    }

    fn make_target(vmtype: &str) -> CloudTarget {
        CloudTarget {
            spot: false,
            availability_zone: None,
            boot_disk: Default::default(),
            disks: Default::default(),
            runtime: Default::default(),
            provider: "test-provider".to_string(),
            vmtype: vmtype.to_string(),
            uefi: None,
            image: Some("test-image:v1".to_string()),
            cc_type: None,
            name: None,
            metadata: BTreeMap::new(),
            boot_disk_size: None,
            static_ip: None,
            static_ip_resource_group: None,
            chain: Some("test-chain".to_string()),
            registration: None,
            owner_key: Some("test-owner".to_string()),
            gas_wallet: Some("test-gas".to_string()),
            prover_credential: None,
        }
    }

    fn make_target_with_cc(vmtype: &str, cc: CcType) -> CloudTarget {
        let mut t = make_target(vmtype);
        t.cc_type = Some(cc);
        t
    }

    // ── GCP SEV-SNP (n2d-standard) ──────────────────────

    #[test]
    fn gcp_snp_valid() {
        let p = make_provider(PlatformKind::Gcp, "us-central1-a");
        let t = make_target("n2d-standard-2");
        assert!(validate_target(&t, &p, "test").is_ok());
    }

    #[test]
    fn gcp_snp_all_sizes() {
        let p = make_provider(PlatformKind::Gcp, "us-central1-a");
        for size in GCP_N2D_SIZES {
            let vmtype = format!("n2d-standard-{size}");
            let t = make_target(&vmtype);
            assert!(
                validate_target(&t, &p, "test").is_ok(),
                "expected {vmtype} to be valid"
            );
        }
    }

    #[test]
    fn gcp_snp_invalid_size() {
        let p = make_provider(PlatformKind::Gcp, "us-central1-a");
        let t = make_target("n2d-standard-7");
        let err = validate_target(&t, &p, "test").unwrap_err().to_string();
        assert!(err.contains("unsupported GCP machine type"), "{err}");
        assert!(err.contains("n2d_machine_types"), "{err}");
    }

    #[test]
    fn gcp_snp_all_zones() {
        for zone in GCP_SNP_ZONES {
            let p = make_provider(PlatformKind::Gcp, zone);
            let t = make_target("n2d-standard-8");
            assert!(
                validate_target(&t, &p, "test").is_ok(),
                "expected zone {zone} to be valid"
            );
        }
    }

    #[test]
    fn gcp_snp_bad_zone() {
        let p = make_provider(PlatformKind::Gcp, "us-west1-a");
        let t = make_target("n2d-standard-2");
        let err = validate_target(&t, &p, "test").unwrap_err().to_string();
        assert!(err.contains("does not support SEV-SNP"), "{err}");
    }

    #[test]
    fn gcp_snp_wrong_cc_type() {
        let p = make_provider(PlatformKind::Gcp, "us-central1-a");
        let t = make_target_with_cc("n2d-standard-4", CcType::Tdx);
        let err = validate_target(&t, &p, "test").unwrap_err().to_string();
        assert!(err.contains("does not match"), "{err}");
    }

    // ── GCP TDX (c3-standard) ───────────────────────────

    #[test]
    fn gcp_tdx_valid() {
        let p = make_provider(PlatformKind::Gcp, "europe-west4-b");
        let t = make_target("c3-standard-4");
        assert!(validate_target(&t, &p, "test").is_ok());
    }

    #[test]
    fn gcp_tdx_all_sizes() {
        let p = make_provider(PlatformKind::Gcp, "us-central1-a");
        for size in GCP_C3_SIZES {
            let vmtype = format!("c3-standard-{size}");
            let t = make_target(&vmtype);
            assert!(
                validate_target(&t, &p, "test").is_ok(),
                "expected {vmtype} to be valid"
            );
        }
    }

    #[test]
    fn gcp_tdx_invalid_size() {
        let p = make_provider(PlatformKind::Gcp, "us-central1-a");
        let t = make_target("c3-standard-5");
        let err = validate_target(&t, &p, "test").unwrap_err().to_string();
        assert!(err.contains("unsupported GCP machine type"), "{err}");
        assert!(err.contains("c3_machine_types"), "{err}");
    }

    #[test]
    fn gcp_tdx_all_zones() {
        for zone in GCP_TDX_ZONES {
            let p = make_provider(PlatformKind::Gcp, zone);
            let t = make_target("c3-standard-4");
            assert!(
                validate_target(&t, &p, "test").is_ok(),
                "expected zone {zone} to be valid"
            );
        }
    }

    #[test]
    fn gcp_tdx_bad_zone() {
        let p = make_provider(PlatformKind::Gcp, "europe-west3-a");
        let t = make_target("c3-standard-4");
        let err = validate_target(&t, &p, "test").unwrap_err().to_string();
        assert!(err.contains("does not support TDX"), "{err}");
    }

    #[test]
    fn gcp_tdx_wrong_cc_type() {
        let p = make_provider(PlatformKind::Gcp, "us-central1-a");
        let t = make_target_with_cc("c3-standard-4", CcType::SevSnp);
        let err = validate_target(&t, &p, "test").unwrap_err().to_string();
        assert!(err.contains("does not match"), "{err}");
    }

    #[test]
    fn gcp_c3_lssd_tdx_sizes_and_zones() {
        for zone in GCP_C3_LSSD_TDX_ZONES {
            let provider = make_provider(PlatformKind::Gcp, zone);
            for size in GCP_C3_SIZES {
                let target = make_target(&format!("c3-standard-{size}-lssd"));
                assert_eq!(
                    target.resolved_cc_type(PlatformKind::Gcp).unwrap(),
                    CcType::Tdx
                );
                assert!(validate_target(&target, &provider, "test").is_ok());
            }
        }
    }

    #[test]
    fn gcp_c3_lssd_rejects_regular_only_zone_and_wrong_tee() {
        let provider = make_provider(PlatformKind::Gcp, "asia-southeast1-c");
        assert!(validate_target(&make_target("c3-standard-4"), &provider, "test").is_ok());
        let error = validate_target(&make_target("c3-standard-4-lssd"), &provider, "test")
            .unwrap_err()
            .to_string();
        assert!(error.contains("does not support TDX"), "{error}");
        let provider = make_provider(PlatformKind::Gcp, "asia-southeast1-b");
        let target = make_target_with_cc("c3-standard-4-lssd", CcType::SevSnp);
        assert!(validate_target(&target, &provider, "test")
            .unwrap_err()
            .to_string()
            .contains("does not match"));
    }

    #[test]
    fn gcp_c3_lssd_rejects_invalid_machine_names() {
        let provider = make_provider(PlatformKind::Gcp, "asia-southeast1-b");
        for machine in [
            "c3-standard-5-lssd",
            "c3-standard-4-lssd-lssd",
            "c3-standard-4-lssd-metal",
            "c3-highmem-4-lssd",
            "c4-standard-4-lssd",
        ] {
            assert!(
                validate_target(&make_target(machine), &provider, "test").is_err(),
                "{machine}"
            );
        }
    }

    // ── GCP unsupported machine type ────────────────────

    #[test]
    fn gcp_c4_tdx_validation() {
        // This C4 zone is absent from the C3 list. Do not reuse the C3
        // zone or size constraints for C4.
        let provider = make_provider(PlatformKind::Gcp, "us-central1-f");
        let target = make_target("c4-standard-4");
        assert_eq!(
            target.resolved_cc_type(PlatformKind::Gcp).unwrap(),
            CcType::Tdx
        );
        assert!(validate_target(&target, &provider, "test").is_ok());
        for size in [2, 4, 8, 16, 24, 32, 48, 96, 144, 192] {
            let machine = format!("c4-standard-{size}");
            let target = make_target_with_cc(&machine, CcType::Tdx);
            assert!(validate_target(&target, &provider, "test").is_ok());
        }
        for machine in [
            "c4-standard-5",
            "c4-standard-288",
            "c4-standard-4-lssd",
            "c4-standard-288-metal",
        ] {
            assert!(validate_target(&make_target(machine), &provider, "test").is_err());
        }
        let wrong_tee = make_target_with_cc("c4-standard-4", CcType::SevSnp);
        assert!(validate_target(&wrong_tee, &provider, "test").is_err());
        let wrong_zone = make_provider(PlatformKind::Gcp, "us-central1-c");
        assert!(validate_target(&target, &wrong_zone, "test").is_err());
    }

    #[test]
    fn gcp_unsupported_machine_type() {
        let p = make_provider(PlatformKind::Gcp, "us-central1-a");
        let t = make_target("e2-standard-4");
        let err = validate_target(&t, &p, "test").unwrap_err().to_string();
        assert!(err.contains("cannot infer CC type"), "{err}");
    }

    // ── Azure TDX (DCes_v6) ─────────────────────────────

    #[test]
    fn azure_tdx_valid() {
        let p = make_provider(PlatformKind::Azure, "westus");
        let t = make_target("Standard_DC4es_v6");
        assert!(validate_target(&t, &p, "test").is_ok());
    }

    #[test]
    fn azure_tdx_all_sizes() {
        let p = make_provider(PlatformKind::Azure, "westus3");
        for size in AZURE_DC_VCPUS {
            let vmtype = format!("Standard_DC{size}es_v6");
            let t = make_target(&vmtype);
            assert!(
                validate_target(&t, &p, "test").is_ok(),
                "expected {vmtype} to be valid"
            );
        }
    }

    #[test]
    fn azure_tdx_all_regions() {
        for region in AZURE_TDX_V6_REGIONS {
            let p = make_provider(PlatformKind::Azure, region);
            let t = make_target("Standard_DC4es_v6");
            assert!(
                validate_target(&t, &p, "test").is_ok(),
                "expected region {region} to be valid"
            );
        }
    }

    #[test]
    fn azure_tdx_bad_region() {
        let p = make_provider(PlatformKind::Azure, "japaneast");
        let t = make_target("Standard_DC4es_v6");
        let err = validate_target(&t, &p, "test").unwrap_err().to_string();
        assert!(err.contains("does not support TDX DCesv6"), "{err}");
    }

    #[test]
    fn azure_tdx_wrong_cc_type() {
        let p = make_provider(PlatformKind::Azure, "westus");
        let t = make_target_with_cc("Standard_DC4es_v6", CcType::SevSnp);
        let err = validate_target(&t, &p, "test").unwrap_err().to_string();
        assert!(err.contains("does not match"), "{err}");
    }

    // ── Azure SEV-SNP (DCas_v5/v6) ──────────────────────

    #[test]
    fn azure_snp_v5_valid() {
        let p = make_provider(PlatformKind::Azure, "eastus");
        let t = make_target("Standard_DC4as_v5");
        assert!(validate_target(&t, &p, "test").is_ok());
    }

    #[test]
    fn azure_snp_v6_valid() {
        let p = make_provider(PlatformKind::Azure, "westeurope");
        let t = make_target("Standard_DC8as_v6");
        assert!(validate_target(&t, &p, "test").is_ok());
    }

    #[test]
    fn azure_snp_v5_all_regions() {
        for region in AZURE_SNP_V5_REGIONS {
            let p = make_provider(PlatformKind::Azure, region);
            let t = make_target("Standard_DC2as_v5");
            assert!(
                validate_target(&t, &p, "test").is_ok(),
                "expected region {region} to be valid for DCasv5"
            );
        }
    }

    #[test]
    fn azure_snp_v6_all_regions() {
        for region in AZURE_SNP_V6_REGIONS {
            let p = make_provider(PlatformKind::Azure, region);
            let t = make_target("Standard_DC2as_v6");
            assert!(
                validate_target(&t, &p, "test").is_ok(),
                "expected region {region} to be valid for DCasv6"
            );
        }
    }

    #[test]
    fn azure_snp_v5_bad_region() {
        let p = make_provider(PlatformKind::Azure, "brazilsouth");
        let t = make_target("Standard_DC4as_v5");
        let err = validate_target(&t, &p, "test").unwrap_err().to_string();
        assert!(err.contains("does not support SEV-SNP DCasv5"), "{err}");
    }

    #[test]
    fn azure_snp_v6_bad_region() {
        let p = make_provider(PlatformKind::Azure, "brazilsouth");
        let t = make_target("Standard_DC4as_v6");
        let err = validate_target(&t, &p, "test").unwrap_err().to_string();
        assert!(err.contains("does not support SEV-SNP DCasv6"), "{err}");
    }

    #[test]
    fn azure_snp_v5_region_not_in_v6() {
        let p = make_provider(PlatformKind::Azure, "eastus");
        let t = make_target("Standard_DC4as_v6");
        let err = validate_target(&t, &p, "test").unwrap_err().to_string();
        assert!(err.contains("does not support SEV-SNP DCasv6"), "{err}");
    }

    #[test]
    fn azure_snp_v6_region_not_in_v5() {
        let p = make_provider(PlatformKind::Azure, "southcentralus");
        let t = make_target("Standard_DC4as_v5");
        let err = validate_target(&t, &p, "test").unwrap_err().to_string();
        assert!(err.contains("does not support SEV-SNP DCasv5"), "{err}");
    }

    #[test]
    fn azure_snp_wrong_cc_type() {
        let p = make_provider(PlatformKind::Azure, "eastus");
        let t = make_target_with_cc("Standard_DC4as_v5", CcType::Tdx);
        let err = validate_target(&t, &p, "test").unwrap_err().to_string();
        assert!(err.contains("does not match"), "{err}");
    }

    // ── Azure unsupported VM size ────────────────────────

    #[test]
    fn azure_unsupported_vm_size() {
        let p = make_provider(PlatformKind::Azure, "eastus");
        let t = make_target("Standard_D4s_v5");
        let err = validate_target(&t, &p, "test").unwrap_err().to_string();
        assert!(err.contains("cannot infer CC type"), "{err}");
    }

    #[test]
    fn azure_bad_dc_size_number() {
        let p = make_provider(PlatformKind::Azure, "eastus");
        let t = make_target("Standard_DC3es_v6");
        let err = validate_target(&t, &p, "test").unwrap_err().to_string();
        assert!(err.contains("cannot infer CC type"), "{err}");
    }

    // ── AWS SEV-SNP ─────────────────────────────────────

    #[test]
    fn aws_snp_valid() {
        let p = make_provider(PlatformKind::Aws, "us-east-2");
        let t = make_target("m6a.large");
        assert!(validate_target(&t, &p, "test").is_ok());
    }

    #[test]
    fn aws_snp_all_instance_types() {
        let p = make_provider(PlatformKind::Aws, "eu-west-1");
        for vmtype in AWS_SNP_INSTANCE_TYPES {
            let t = make_target(vmtype);
            assert!(
                validate_target(&t, &p, "test").is_ok(),
                "expected {vmtype} to be valid"
            );
        }
    }

    #[test]
    fn aws_snp_rejects_unsupported_instance_sizes() {
        for vmtype in ["m6a.12xlarge", "r6a.8xlarge", "m6a.metal"] {
            let err = infer_cc_type(PlatformKind::Aws, vmtype)
                .unwrap_err()
                .to_string();
            assert!(err.contains("cannot infer CC type"), "{vmtype}: {err}");
        }
    }

    #[test]
    fn aws_snp_rejects_unsupported_instance_families() {
        for vmtype in ["m7a.large", "c7a.large", "r7a.large"] {
            let err = infer_cc_type(PlatformKind::Aws, vmtype)
                .unwrap_err()
                .to_string();
            assert!(err.contains("cannot infer CC type"), "{vmtype}: {err}");
        }
    }

    #[test]
    fn aws_snp_bad_region() {
        let p = make_provider(PlatformKind::Aws, "us-west-2");
        let t = make_target("c6a.xlarge");
        let err = validate_target(&t, &p, "test").unwrap_err().to_string();
        assert!(err.contains("does not support SEV-SNP"), "{err}");
    }

    #[test]
    fn aws_unsupported_instance_type() {
        let p = make_provider(PlatformKind::Aws, "us-east-2");
        let t = make_target("m5.large");
        let err = validate_target(&t, &p, "test").unwrap_err().to_string();
        assert!(err.contains("cannot infer CC type"), "{err}");
    }

    #[test]
    fn aws_tdx_rejected() {
        let p = make_provider(PlatformKind::Aws, "us-east-2");
        let t = make_target_with_cc("m6a.large", CcType::Tdx);
        let err = validate_target(&t, &p, "test").unwrap_err().to_string();
        assert!(err.contains("does not match"), "{err}");
    }

    #[test]
    fn infer_aws_snp() {
        assert_eq!(
            infer_cc_type(PlatformKind::Aws, "r6a.2xlarge").unwrap(),
            CcType::SevSnp
        );
    }

    #[test]
    fn infer_aws_unknown() {
        assert!(infer_cc_type(PlatformKind::Aws, "t3.micro").is_err());
        assert!(infer_cc_type(PlatformKind::Aws, "m6a").is_err());
    }

    // ── Error messages ──────────────────────────────────

    #[test]
    fn gcp_bad_zone_mentions_sev_snp() {
        let p = make_provider(PlatformKind::Gcp, "us-west1-a");
        let t = make_target("n2d-standard-2");
        let err = validate_target(&t, &p, "test").unwrap_err().to_string();
        assert!(err.contains("SEV-SNP"), "{err}");
    }

    #[test]
    fn gcp_invalid_size_includes_doc_link() {
        let p = make_provider(PlatformKind::Gcp, "us-central1-a");
        let t = make_target("c3-standard-5");
        let err = validate_target(&t, &p, "test").unwrap_err().to_string();
        assert!(err.contains("c3_machine_types"), "{err}");
    }

    #[test]
    fn error_includes_target_name() {
        let p = make_provider(PlatformKind::Gcp, "us-central1-a");
        let t = make_target("e2-standard-4");
        let err = validate_target(&t, &p, "my-prod").unwrap_err().to_string();
        assert!(err.contains("target 'my-prod'"), "{err}");
    }

    // ── infer_cc_type ───────────────────────────────────

    #[test]
    fn infer_gcp_n2d() {
        assert_eq!(
            infer_cc_type(PlatformKind::Gcp, "n2d-standard-8").unwrap(),
            CcType::SevSnp
        );
    }

    #[test]
    fn infer_gcp_c3() {
        assert_eq!(
            infer_cc_type(PlatformKind::Gcp, "c3-standard-4").unwrap(),
            CcType::Tdx
        );
    }

    #[test]
    fn infer_gcp_unknown() {
        assert!(infer_cc_type(PlatformKind::Gcp, "e2-standard-4").is_err());
    }

    #[test]
    fn infer_azure_dces() {
        assert_eq!(
            infer_cc_type(PlatformKind::Azure, "Standard_DC4es_v6").unwrap(),
            CcType::Tdx
        );
    }

    #[test]
    fn infer_azure_dcas() {
        assert_eq!(
            infer_cc_type(PlatformKind::Azure, "Standard_DC4as_v5").unwrap(),
            CcType::SevSnp
        );
    }

    // ── resolved_cc_type ────────────────────────────────

    #[test]
    fn resolved_cc_type_inferred() {
        let t = make_target("c3-standard-4");
        assert_eq!(t.resolved_cc_type(PlatformKind::Gcp).unwrap(), CcType::Tdx);
    }

    #[test]
    fn resolved_cc_type_explicit() {
        let t = make_target_with_cc("n2d-standard-2", CcType::SevSnp);
        assert_eq!(
            t.resolved_cc_type(PlatformKind::Gcp).unwrap(),
            CcType::SevSnp
        );
    }

    // ── CloudImageEntry deserialization ──────────────────

    #[test]
    fn image_entry_simple_form() {
        let toml = r#"
            [images]
            "img:v1" = ["SEV_SNP", "TDX"]
        "#;
        #[derive(Deserialize)]
        struct W {
            #[allow(dead_code)]
            images: BTreeMap<String, CloudImageEntry>,
        }
        let w: W = toml::from_str(toml).unwrap();
        let entry = &w.images["img:v1"];
        assert_eq!(entry.cc_types, vec![CcType::SevSnp, CcType::Tdx]);
    }

    #[test]
    fn image_entry_extended_form() {
        let toml = r#"
            [images."img:v2"]
            cc_types = ["TDX"]
        "#;
        #[derive(Deserialize)]
        struct W {
            #[allow(dead_code)]
            images: BTreeMap<String, CloudImageEntry>,
        }
        let w: W = toml::from_str(toml).unwrap();
        let entry = &w.images["img:v2"];
        assert_eq!(entry.cc_types, vec![CcType::Tdx]);
    }

    #[test]
    fn image_entry_empty_cc_types_rejected() {
        let toml = r#"
            [images]
            "img:v1" = []
        "#;
        #[derive(Deserialize)]
        struct W {
            #[allow(dead_code)]
            images: BTreeMap<String, CloudImageEntry>,
        }
        assert!(toml::from_str::<W>(toml).is_err());
    }

    #[test]
    fn image_entry_both_forms_in_one() {
        let toml = r#"
            [images]
            "a:v1" = ["SEV_SNP"]
            [images."b:v1"]
            cc_types = ["SEV_SNP", "TDX"]
        "#;
        #[derive(Deserialize)]
        struct W {
            #[allow(dead_code)]
            images: BTreeMap<String, CloudImageEntry>,
        }
        let w: W = toml::from_str(toml).unwrap();
        assert_eq!(w.images["a:v1"].cc_types, vec![CcType::SevSnp]);
        assert_eq!(w.images["b:v1"].cc_types, vec![CcType::SevSnp, CcType::Tdx]);
    }

    // ── guest_os_features_for ───────────────────────────

    const EXPECTED_FEATURES: &str =
        "--guest-os-features=UEFI_COMPATIBLE,SEV_SNP_CAPABLE,TDX_CAPABLE,GVNIC,VIRTIO_SCSI_MULTIQUEUE";

    #[test]
    fn g4_selects_plain_sev_and_requires_the_confidential_shape() {
        let provider = make_provider(PlatformKind::Gcp, "us-central1-a");
        let mut target = make_target("g4-standard-48");
        target.spot = true;
        assert!(validate_target(&target, &provider, "g4").is_ok());
        assert_eq!(
            target.resolved_cc_type(PlatformKind::Gcp).unwrap(),
            CcType::Sev
        );
        target.cc_type = Some(CcType::SevSnp);
        assert!(validate_target(&target, &provider, "g4").is_err());
        target.vmtype = "g4-standard-24".into();
        target.cc_type = None;
        assert!(validate_target(&target, &provider, "g4").is_err());
    }

    #[test]
    fn guest_os_features_always_dual_capable() {
        // Every image is dual-capable regardless of configured CC types.
        assert_eq!(guest_os_features_for(&[CcType::SevSnp]), EXPECTED_FEATURES);
        assert_eq!(guest_os_features_for(&[CcType::Tdx]), EXPECTED_FEATURES);
        assert_eq!(
            guest_os_features_for(&[CcType::SevSnp, CcType::Tdx]),
            EXPECTED_FEATURES
        );
    }

    #[test]
    fn plain_sev_image_capability_requires_a_request() {
        assert!(guest_os_features_for(&[CcType::Sev]).ends_with(",SEV_CAPABLE"));
        assert!(!guest_os_features_for(&[CcType::SevSnp]).contains("SEV_CAPABLE"));
    }

    // ── Qemu ────────────────────────────────────────────

    #[test]
    fn qemu_skips_size_and_region_checks() {
        let p = make_provider(PlatformKind::Qemu, ""); // no region
        let mut t = make_target(""); // no vmtype
        t.image = None;
        assert!(validate_target(&t, &p, "qemu-local").is_ok());
    }

    #[test]
    fn qemu_infer_cc_is_total() {
        // Any vmtype (including empty) is fine; cc_type is nominal.
        assert!(infer_cc_type(PlatformKind::Qemu, "").is_ok());
        assert!(infer_cc_type(PlatformKind::Qemu, "anything").is_ok());
    }

    #[test]
    fn qemu_is_local() {
        assert!(PlatformKind::Qemu.is_local());
        assert!(!PlatformKind::Gcp.is_local());
        assert!(!PlatformKind::Azure.is_local());
        assert!(!PlatformKind::Aws.is_local());
    }

    // ── CcType FromStr ──────────────────────────────────

    #[test]
    fn cc_type_from_str_valid() {
        assert_eq!("SEV_SNP".parse::<CcType>().unwrap(), CcType::SevSnp);
        assert_eq!("TDX".parse::<CcType>().unwrap(), CcType::Tdx);
    }

    #[test]
    fn cc_type_from_str_invalid() {
        assert!("snp".parse::<CcType>().is_err());
        assert!("".parse::<CcType>().is_err());
    }

    #[test]
    fn cc_type_display_roundtrip() {
        for cc in [CcType::SevSnp, CcType::Tdx, CcType::Sev] {
            assert_eq!(cc.to_string().parse::<CcType>().unwrap(), cc);
        }
    }

    // ── CloudTarget deserialization ─────────────────────

    #[test]
    fn cloud_target_boot_disk_size_parses() {
        let toml = r#"
            [targets.my-tdx]
            provider = "my-gcp"
            vmtype = "c3-standard-4"
            boot_disk_size = "100GB"
        "#;
        #[derive(Deserialize)]
        struct W {
            targets: BTreeMap<String, CloudTarget>,
        }
        let w: W = toml::from_str(toml).unwrap();
        assert_eq!(w.targets["my-tdx"].boot_disk_size.as_deref(), Some("100GB"));
    }

    #[test]
    fn cloud_target_rejects_sp1_payer() {
        let error = toml::from_str::<CloudTarget>(
            r#"
            provider = "gcp"
            vmtype = "n2d-standard-2"
            sp1_payer = "prover-key"
            "#,
        )
        .unwrap_err();
        assert!(error.to_string().contains("sp1_payer"));
    }

    #[test]
    fn cloud_target_boot_disk_size_defaults_none() {
        let toml = r#"
            [targets.my-tdx]
            provider = "my-gcp"
            vmtype = "c3-standard-4"
        "#;
        #[derive(Deserialize)]
        struct W {
            targets: BTreeMap<String, CloudTarget>,
        }
        let w: W = toml::from_str(toml).unwrap();
        assert!(w.targets["my-tdx"].boot_disk_size.is_none());
    }

    #[test]
    fn cloud_target_static_ip_parses() {
        let toml = r#"
            [targets.my-tdx]
            provider = "my-gcp"
            vmtype = "c3-standard-4"
            static_ip = "reserved-address"
        "#;
        #[derive(Deserialize)]
        struct W {
            targets: BTreeMap<String, CloudTarget>,
        }
        let w: W = toml::from_str(toml).unwrap();
        assert_eq!(
            w.targets["my-tdx"].static_ip.as_deref(),
            Some("reserved-address")
        );
        assert!(w.targets["my-tdx"].static_ip_resource_group.is_none());
    }

    #[test]
    fn cloud_target_azure_static_ip_resource_group_parses() {
        let toml = r#"
            [targets.my-tdx]
            provider = "my-azure"
            vmtype = "Standard_DC4as_v5"
            static_ip = "portal-public-ip"
            static_ip_resource_group = "network-rg"
        "#;
        #[derive(Deserialize)]
        struct W {
            targets: BTreeMap<String, CloudTarget>,
        }
        let w: W = toml::from_str(toml).unwrap();
        assert_eq!(
            w.targets["my-tdx"].static_ip.as_deref(),
            Some("portal-public-ip")
        );
        assert_eq!(
            w.targets["my-tdx"].static_ip_resource_group.as_deref(),
            Some("network-rg")
        );
    }

    #[test]
    fn cloud_target_static_ip_defaults_none() {
        let toml = r#"
            [targets.my-tdx]
            provider = "my-gcp"
            vmtype = "c3-standard-4"
        "#;
        #[derive(Deserialize)]
        struct W {
            targets: BTreeMap<String, CloudTarget>,
        }
        let w: W = toml::from_str(toml).unwrap();
        assert!(w.targets["my-tdx"].static_ip.is_none());
        assert!(w.targets["my-tdx"].static_ip_resource_group.is_none());
    }

    #[test]
    fn apply_defaults_inherits_chain_when_omitted_and_clears_when_empty() {
        let mut cloud: CloudConfig = toml::from_str(
            r#"
            [defaults]
            chain = "hoodi"

            [targets.inherits]
            provider = "gcp"
            vmtype = "c3-standard-4"

            [targets.cleared]
            provider = "gcp"
            vmtype = "c3-standard-4"
            chain = ""

            [targets.cleared_whitespace]
            provider = "gcp"
            vmtype = "c3-standard-4"
            chain = "   "

            [targets.overridden]
            provider = "gcp"
            vmtype = "c3-standard-4"
            chain = "sepolia"
            "#,
        )
        .unwrap();

        cloud.apply_defaults();

        assert_eq!(cloud.defaults.chain.as_deref(), Some("hoodi"));
        assert_eq!(cloud.targets["inherits"].chain.as_deref(), Some("hoodi"));
        assert_eq!(cloud.targets["cleared"].chain, None);
        assert_eq!(cloud.targets["cleared_whitespace"].chain, None);
        assert_eq!(
            cloud.targets["overridden"].chain.as_deref(),
            Some("sepolia")
        );
    }

    #[test]
    fn apply_defaults_normalizes_empty_default_chain_to_none() {
        let mut cloud: CloudConfig = toml::from_str(
            r#"
            [defaults]
            chain = "  "

            [targets.t1]
            provider = "gcp"
            vmtype = "c3-standard-4"
            "#,
        )
        .unwrap();

        cloud.apply_defaults();

        assert_eq!(cloud.defaults.chain, None);
        assert_eq!(cloud.targets["t1"].chain, None);
    }
}
