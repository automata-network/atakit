use atakit_core::storage_access::{self, StorageAccess};
use std::collections::BTreeMap;

use serde::de;
use serde::Deserialize;

use crate::WorkloadError;

const CONFIG_FILENAME: &str = "atakit-workload.toml";

pub use atakit_core::tee_attributes::{AttributeRequirements, AttributeValue};

/// Top-level structure of `atakit-workload.toml`.
#[derive(Debug, Deserialize)]
pub struct WorkloadConfig {
    #[serde(default, rename = "shared-dirs", deserialize_with = "deserialize_dirs")]
    pub shared_dirs: Option<atakit_core::memory::SharedDirs>,
    pub format: u32,
    #[serde(default)]
    pub package: Option<PackageSection>,
    pub workload: WorkloadSection,
    #[serde(default)]
    pub dependencies: BTreeMap<String, DependencySection>,
    #[serde(default)]
    pub firewall: Option<FirewallSection>,
    #[serde(default, rename = "baby-container")]
    pub baby_container: Option<BabyContainerSection>,
    #[serde(default)]
    pub disks: BTreeMap<String, DiskSection>,
}

/// Package data: file lists for measured-data and unmeasured-data.
#[derive(Debug, Deserialize)]
pub struct PackageSection {
    #[serde(default, rename = "measured-data")]
    pub measured_data: Vec<String>,
    #[serde(default, rename = "unmeasured-data")]
    pub unmeasured_data: Vec<String>,
}

/// Container logging configuration. Selects the podman log driver, its
/// options, and the manifest-level allowlist of services that may read this
/// service's logs.
///
/// `driver` is restricted to drivers podman accepts natively in the minimal
/// CVM image (no journald). Remote-shipping drivers (fluentd, syslog, ...)
/// are NOT supported by podman natively and are intentionally absent --
/// remote log delivery is implemented as a shipper dependency, not as a log
/// driver. `log-readers` is the manifest-level allowlist that gates the
/// portal-emitted bind-mount; access also requires the reader to be in the
/// same `gid-group` and to opt in with `workload-logs = true`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoggingSection {
    #[serde(default = "default_log_driver")]
    pub driver: String,
    #[serde(default)]
    pub options: BTreeMap<String, String>,
    #[serde(default, rename = "log-readers")]
    pub log_readers: Vec<String>,
    /// Baby slots only: whether their parent can use the logs API.
    #[serde(default)]
    pub access: Option<String>,
}

fn default_log_driver() -> String {
    "k8s-file".to_string()
}

impl Default for LoggingSection {
    fn default() -> Self {
        Self {
            driver: default_log_driver(),
            options: BTreeMap::new(),
            log_readers: Vec::new(),
            access: None,
        }
    }
}

impl LoggingSection {
    /// Inject driver-specific option defaults after deserialization. For
    /// `k8s-file` with empty options, populate {max-size=50m, max-file=5}.
    /// Other drivers (currently only `none`) have no defaults.
    pub(crate) fn inject_defaults(&mut self) {
        if self.driver == "k8s-file" && self.options.is_empty() {
            self.options
                .insert("max-size".to_string(), "50m".to_string());
            self.options.insert("max-file".to_string(), "5".to_string());
        }
    }
}

fn deserialize_shm<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
    atakit_core::memory::parse_size(&String::deserialize(d)?)
        .map(Some)
        .map_err(de::Error::custom)
}
fn deserialize_dirs<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<atakit_core::memory::SharedDirs>, D::Error> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Dir {
        size: String,
    }
    BTreeMap::<String, Dir>::deserialize(d)?
        .into_iter()
        .map(|(name, dir)| {
            let size = atakit_core::memory::parse_size(&dir.size).map_err(de::Error::custom)?;
            Ok((name, atakit_core::memory::SharedDir { size }))
        })
        .collect::<Result<_, _>>()
        .map(Some)
}

impl WorkloadConfig {
    /// Read and parse `atakit-workload.toml` from a workload directory.
    pub fn from_dir(workload_dir: &std::path::Path) -> Result<Self, WorkloadError> {
        Self::from_file(&workload_dir.join(CONFIG_FILENAME))
    }

    /// Read and parse an explicitly selected workload config.
    pub fn from_file(path: &std::path::Path) -> Result<Self, WorkloadError> {
        let path = path.to_path_buf();
        let content = std::fs::read_to_string(&path).map_err(|e| WorkloadError::ReadFile {
            path: path.clone(),
            source: e,
        })?;
        check_legacy_fields(&content)?;
        let mut config: Self = expand_cpu_defaults(&content)
            .and_then(toml::Value::try_into)
            .map_err(|e| WorkloadError::ParseConfig { path, source: e })?;
        config.inject_defaults();
        Ok(config)
    }

    /// Parse from a TOML string. Runs legacy field checks.
    pub fn load_from_str(content: &str) -> Result<Self, WorkloadError> {
        check_legacy_fields(content)?;
        let mut config: Self = expand_cpu_defaults(content)
            .and_then(toml::Value::try_into)
            .map_err(|e| WorkloadError::ParseConfig {
                path: CONFIG_FILENAME.into(),
                source: e,
            })?;
        config.inject_defaults();
        Ok(config)
    }

    /// Apply source defaults that depend on the format or logging driver.
    fn inject_defaults(&mut self) {
        if self.format >= atakit_core::memory::FORMAT {
            self.shared_dirs.get_or_insert_default();
            for size in std::iter::once(&mut self.workload.shm_size)
                .chain(self.dependencies.values_mut().map(|dep| &mut dep.shm_size))
                .chain(
                    self.baby_container
                        .iter_mut()
                        .flat_map(|b| b.slots.values_mut().map(|slot| &mut slot.shm_size)),
                )
            {
                size.get_or_insert(atakit_core::memory::DEFAULT_SHM_SIZE);
            }
        }
        self.workload.logging.inject_defaults();
        for dep in self.dependencies.values_mut() {
            dep.logging.inject_defaults();
        }
        if self.format >= crate::BABY_LOG_POLICY_FORMAT_VERSION {
            if let Some(baby) = self.baby_container.as_mut() {
                for slot in baby.slots.values_mut() {
                    slot.logging.inject_defaults();
                    if self.format >= atakit_core::workload_manifest::BabyNetwork::FORMAT {
                        slot.network.get_or_insert_default();
                    }
                }
            }
        }
    }

    pub(crate) fn validate_gpu_format(&self) -> Result<(), WorkloadError> {
        if self.format < atakit_core::workload_manifest::GPU_FORMAT
            && (self.workload.gpu.is_some()
                || self.dependencies.values().any(|d| d.gpu.is_some())
                || self
                    .baby_container
                    .iter()
                    .flat_map(|b| b.slots.values())
                    .any(|s| s.gpu.is_some()))
        {
            return Err(WorkloadError::Validation(
                "gpu requires manifest format 17".into(),
            ));
        }
        Ok(())
    }

    /// Get package measured-data file paths (empty if no [package] section).
    pub fn measured_data_paths(&self) -> &[String] {
        self.package.as_ref().map_or(&[], |p| &p.measured_data)
    }

    /// Get package unmeasured-data file paths (empty if no [package] section).
    pub fn unmeasured_data_paths(&self) -> &[String] {
        self.package.as_ref().map_or(&[], |p| &p.unmeasured_data)
    }

    /// Resolve disk indices: auto-assign starting from 10 for disks without
    /// an explicit `index`, filling gaps around explicitly assigned indices.
    /// Returns a map of disk name -> resolved index.
    pub fn resolved_disk_indices(&self) -> BTreeMap<String, u32> {
        let mut result = BTreeMap::new();
        // Collect explicitly assigned indices.
        let mut used: std::collections::HashSet<u32> = std::collections::HashSet::new();
        for (name, disk) in &self.disks {
            if let Some(idx) = disk.index {
                result.insert(name.clone(), idx);
                used.insert(idx);
            }
        }
        // Auto-assign for disks without index (BTreeMap iterates alphabetically).
        let mut next = 10u32;
        for name in self.disks.keys() {
            if result.contains_key(name) {
                continue;
            }
            while used.contains(&next) {
                next += 1;
            }
            result.insert(name.clone(), next);
            used.insert(next);
            next += 1;
        }
        result
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadSection {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpuset: Option<String>,
    #[serde(
        default,
        rename = "cpuset-policy",
        skip_serializing_if = "Option::is_none"
    )]
    pub cpuset_policy: Option<atakit_core::cpu_config::CpusetRules>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nofile: Option<u64>,
    #[serde(
        default,
        rename = "shm-size",
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_shm"
    )]
    pub shm_size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu: Option<bool>,
    #[serde(default, rename = "cpu-idle", skip_serializing_if = "Option::is_none")]
    pub cpu_idle: Option<atakit_core::cpu_config::CpuIdleRules>,
    #[serde(
        default,
        rename = "cpu-frequency",
        skip_serializing_if = "Option::is_none"
    )]
    pub cpu_frequency: Option<atakit_core::cpu_config::CpuFrequencyRules>,

    #[serde(default)]
    pub readiness: Option<atakit_core::readiness::Readiness>,
    pub name: String,
    pub version: String,
    #[serde(rename = "base-image-mode")]
    pub base_image_mode: String,
    #[serde(default, rename = "base-image")]
    pub base_image: Vec<String>,
    #[serde(default)]
    pub attributes: AttributeRequirements,
    pub image: ImageSource,
    #[serde(default)]
    pub ports: Vec<String>,
    #[serde(default)]
    pub depends_on: Vec<String>,
    #[serde(default = "default_restart")]
    pub restart: String,
    #[serde(default)]
    pub command: Option<StringOrArray>,
    #[serde(default)]
    pub entrypoint: Option<StringOrArray>,
    #[serde(default)]
    pub environment: BTreeMap<String, String>,
    #[serde(default, rename = "env-file", alias = "env_file")]
    pub env_file: Option<StringOrArray>,
    #[serde(default, rename = "unmeasured-env-file")]
    pub unmeasured_env_file: Option<StringOrArray>,
    #[serde(default = "default_session_ttl", rename = "session-ttl")]
    pub session_ttl: u64,
    #[serde(default, rename = "atakit-portal")]
    pub atakit_portal: bool,
    /// GID sharing group. Default: workload name.
    #[serde(default, rename = "gid-group")]
    pub gid_group: Option<String>,
    #[serde(default, rename = "measured-data")]
    pub measured_data: DataMount,
    #[serde(default, rename = "unmeasured-data")]
    pub unmeasured_data: DataMount,
    /// Legacy format-2 service disk mounts. Kept as source compatibility and
    /// compiled into manifest v3 `storage`.
    #[serde(default)]
    pub disks: BTreeMap<String, String>,
    #[serde(default)]
    pub storage: BTreeMap<String, ServiceStorageSection>,
    #[serde(default, rename = "ip-env")]
    pub ip_env: bool,
    /// Minimum boot/OS disk size (e.g. "50GB"). Cloud default if omitted.
    #[serde(default, rename = "boot-disk-size")]
    pub boot_disk_size: Option<String>,
    /// Linux capabilities to add to the container. Allowlisted to a small set
    /// (currently NET_ADMIN, NET_RAW) so attestation surface stays bounded.
    #[serde(default, rename = "cap-add")]
    pub cap_add: Vec<String>,
    /// Linux capabilities to drop from the default cap set as a hardening
    /// commitment. Entries must be members of the default set.
    #[serde(default, rename = "cap-drop")]
    pub cap_drop: Vec<String>,
    /// Container logging: driver + options + log-readers allowlist.
    #[serde(default)]
    pub logging: LoggingSection,
    /// Opt-in to receive a bind-mount of `/atakit-portal/workload/logs/`,
    /// containing only the producer subdirs that grant access via their
    /// `logging.log-readers` list. The container also needs GID 0 in its
    /// process credentials to actually read the files (k8s-file logs are
    /// 0640 group-owned by the gid-group host GID).
    #[serde(default, rename = "workload-logs")]
    pub workload_logs: bool,
}

/// Default session TTL: 0 means contract default (30 days).
fn default_session_ttl() -> u64 {
    0
}

fn default_restart() -> String {
    "no".to_string()
}

/// How the workload's container image is sourced.
#[derive(Debug)]
pub enum ImageSource {
    /// Pull from a registry: `image = "name:tag"`.
    Registry(String),
    /// Build from source: `image = { build = ".", containerfile = "..." }`.
    Build {
        build: String,
        containerfile: Option<String>,
        args: BTreeMap<String, String>,
    },
    /// Load from a local tar: `image = { file = "./path.tar" }`.
    File { file: String },
}

impl<'de> Deserialize<'de> for ImageSource {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: de::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            String(String),
            Table(RawTable),
        }

        #[derive(Deserialize)]
        struct RawTable {
            build: Option<String>,
            containerfile: Option<String>,
            #[serde(default)]
            args: BTreeMap<String, String>,
            file: Option<String>,
        }

        match Raw::deserialize(deserializer)? {
            Raw::String(s) => Ok(ImageSource::Registry(s)),
            Raw::Table(t) => {
                if let Some(build) = t.build {
                    if t.file.is_some() {
                        return Err(de::Error::custom(
                            "image table cannot have both `build` and `file`",
                        ));
                    }
                    Ok(ImageSource::Build {
                        build,
                        containerfile: t.containerfile,
                        args: t.args,
                    })
                } else if let Some(file) = t.file {
                    Ok(ImageSource::File { file })
                } else {
                    Err(de::Error::custom(
                        "image table must have either `build` or `file`",
                    ))
                }
            }
        }
    }
}

/// A field that can be a single string or an array of strings.
#[derive(Debug, Clone)]
pub enum StringOrArray {
    Single(String),
    Array(Vec<String>),
}

impl StringOrArray {
    pub fn as_vec(&self) -> Vec<String> {
        match self {
            StringOrArray::Single(s) => vec![s.clone()],
            StringOrArray::Array(v) => v.clone(),
        }
    }
}

impl<'de> Deserialize<'de> for StringOrArray {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: de::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Single(String),
            Array(Vec<String>),
        }

        match Raw::deserialize(deserializer)? {
            Raw::Single(s) => Ok(StringOrArray::Single(s)),
            Raw::Array(v) => Ok(StringOrArray::Array(v)),
        }
    }
}

/// Per-service data mount selector.
///
/// `true` preserves the format-3 whole-directory opt-in. A path array is the
/// format-4 selective form and expands against the package-declared data set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DataMount {
    Bool(bool),
    Paths(Vec<String>),
}

impl Default for DataMount {
    fn default() -> Self {
        Self::Bool(false)
    }
}

impl DataMount {
    pub fn is_enabled(&self) -> bool {
        match self {
            Self::Bool(enabled) => *enabled,
            Self::Paths(paths) => !paths.is_empty(),
        }
    }

    pub fn paths(&self) -> &[String] {
        match self {
            Self::Bool(_) => &[],
            Self::Paths(paths) => paths,
        }
    }
}

impl<'de> Deserialize<'de> for DataMount {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: de::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Bool(bool),
            Paths(Vec<String>),
        }

        match Raw::deserialize(deserializer)? {
            Raw::Bool(v) => Ok(DataMount::Bool(v)),
            Raw::Paths(v) => Ok(DataMount::Paths(v)),
        }
    }
}

/// Dependency container configuration (same container fields as workload).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DependencySection {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpuset: Option<String>,
    #[serde(
        default,
        rename = "cpuset-policy",
        skip_serializing_if = "Option::is_none"
    )]
    pub cpuset_policy: Option<atakit_core::cpu_config::CpusetRules>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nofile: Option<u64>,
    #[serde(
        default,
        rename = "shm-size",
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_shm"
    )]
    pub shm_size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu: Option<bool>,

    #[serde(default)]
    pub readiness: Option<atakit_core::readiness::Readiness>,
    pub image: ImageSource,
    #[serde(default)]
    pub ports: Vec<String>,
    #[serde(default = "default_restart")]
    pub restart: String,
    #[serde(default)]
    pub command: Option<StringOrArray>,
    #[serde(default)]
    pub entrypoint: Option<StringOrArray>,
    #[serde(default)]
    pub environment: BTreeMap<String, String>,
    #[serde(default, rename = "env-file", alias = "env_file")]
    pub env_file: Option<StringOrArray>,
    #[serde(default, rename = "unmeasured-env-file")]
    pub unmeasured_env_file: Option<StringOrArray>,
    #[serde(default, rename = "atakit-portal")]
    pub atakit_portal: bool,
    /// GID sharing group. Default: workload name.
    #[serde(default, rename = "gid-group")]
    pub gid_group: Option<String>,
    #[serde(default)]
    pub depends_on: Vec<String>,
    #[serde(default, rename = "measured-data")]
    pub measured_data: DataMount,
    #[serde(default, rename = "unmeasured-data")]
    pub unmeasured_data: DataMount,
    /// Legacy format-2 service disk mounts. Kept as source compatibility and
    /// compiled into manifest v3 `storage`.
    #[serde(default)]
    pub disks: BTreeMap<String, String>,
    #[serde(default)]
    pub storage: BTreeMap<String, ServiceStorageSection>,
    #[serde(default, rename = "ip-env")]
    pub ip_env: bool,
    #[serde(default, rename = "cap-add")]
    pub cap_add: Vec<String>,
    #[serde(default, rename = "cap-drop")]
    pub cap_drop: Vec<String>,
    #[serde(default)]
    pub logging: LoggingSection,
    #[serde(default, rename = "workload-logs")]
    pub workload_logs: bool,
}

/// Parsed port specification: `host[:container][/protocol]`.
#[derive(Debug, Clone)]
pub struct ParsedPort {
    pub host: u16,
    pub container: Option<u16>,
    /// `None` means both tcp and udp.
    pub protocol: Option<String>,
}

/// Parse a port specification string.
///
/// Format: `host[:container][/protocol]`
/// - `host` is required (u16)
/// - `container` is optional (u16)
/// - `protocol` is optional ("tcp" or "udp"; absent means both)
///
/// Examples: `"3000"`, `"3000/tcp"`, `"3000:3000"`, `"8080:80/tcp"`
pub fn parse_port_spec(s: &str) -> Result<ParsedPort, String> {
    let (ports_part, protocol) = match s.split_once('/') {
        Some((p, proto)) => {
            if proto != "tcp" && proto != "udp" {
                return Err(format!(
                    "protocol must be \"tcp\" or \"udp\", got {proto:?}"
                ));
            }
            (p, Some(proto.to_string()))
        }
        None => (s, None),
    };

    let parts: Vec<&str> = ports_part.split(':').collect();
    match parts.len() {
        1 => {
            let host = parts[0]
                .parse::<u16>()
                .map_err(|_| format!("port must be a valid u16, got {:?}", parts[0]))?;
            Ok(ParsedPort {
                host,
                container: None,
                protocol,
            })
        }
        2 => {
            let host = parts[0]
                .parse::<u16>()
                .map_err(|_| format!("host port must be a valid u16, got {:?}", parts[0]))?;
            let container = parts[1]
                .parse::<u16>()
                .map_err(|_| format!("container port must be a valid u16, got {:?}", parts[1]))?;
            Ok(ParsedPort {
                host,
                container: Some(container),
                protocol,
            })
        }
        _ => Err(format!("invalid port spec: {s:?}")),
    }
}

/// VM firewall overrides.
#[derive(Debug, Deserialize)]
pub struct FirewallSection {
    #[serde(default)]
    pub allow: Vec<FirewallEntry>,
    #[serde(default)]
    pub deny: Vec<FirewallEntry>,
}

/// A firewall entry: port + optional protocol.
///
/// Accepts three TOML forms:
/// - Integer: `3000` (both tcp+udp)
/// - String: `"3000"`, `"3000/tcp"`, `"3000/udp"`
/// - Object: `{ port = 3000, protocol = "tcp" }`
#[derive(Debug)]
pub struct FirewallEntry {
    pub port: u16,
    /// `None` means both tcp and udp.
    pub protocol: Option<String>,
}

impl<'de> serde::Deserialize<'de> for FirewallEntry {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Port(u16),
            Spec(String),
            Full { port: u16, protocol: String },
        }
        match Raw::deserialize(deserializer)? {
            Raw::Port(port) => Ok(FirewallEntry {
                port,
                protocol: None,
            }),
            Raw::Spec(s) => {
                let parsed = parse_port_spec(&s).map_err(de::Error::custom)?;
                if parsed.container.is_some() {
                    return Err(de::Error::custom(
                        "firewall entry must not include a container port",
                    ));
                }
                Ok(FirewallEntry {
                    port: parsed.host,
                    protocol: parsed.protocol,
                })
            }
            Raw::Full { port, protocol } => Ok(FirewallEntry {
                port,
                protocol: Some(protocol),
            }),
        }
    }
}

/// Baby (sidecar) container runtime settings.
#[derive(Debug, Deserialize)]
pub struct BabyContainerSection {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, rename = "max-instances")]
    pub max_instances: Option<u32>,
    #[serde(default)]
    pub slots: BTreeMap<String, BabyContainerSlotSection>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BabyContainerSlotSection {
    pub network: Option<atakit_core::workload_manifest::BabyNetwork>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpuset: Option<String>,
    #[serde(
        default,
        rename = "cpuset-policy",
        skip_serializing_if = "Option::is_none"
    )]
    pub cpuset_policy: Option<atakit_core::cpu_config::CpusetRules>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nofile: Option<u64>,
    #[serde(
        default,
        rename = "shm-size",
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_shm"
    )]
    pub shm_size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu: Option<bool>,

    #[serde(default, rename = "allowed-capabilities")]
    pub allowed_capabilities: Vec<String>,
    #[serde(rename = "parent-service")]
    pub parent_service: String,
    #[serde(default, rename = "gid-group")]
    pub gid_group: Option<String>,
    #[serde(default = "default_baby_image_selection", rename = "image-selection")]
    pub image_selection: String,
    #[serde(default = "default_baby_slot_max_instances", rename = "max-instances")]
    pub max_instances: u32,
    #[serde(default, rename = "trust-policy")]
    pub trust_policy: Option<String>,
    #[serde(default)]
    pub lifecycle: BabyContainerLifecycleSection,
    #[serde(default, deserialize_with = "baby_storage")]
    pub storage: BTreeMap<String, BabyContainerStorageSection>,
    #[serde(default, rename = "ip-env")]
    pub ip_env: bool,
    #[serde(default)]
    pub logging: LoggingSection,
}

fn default_baby_image_selection() -> String {
    "single".to_string()
}

fn default_baby_slot_max_instances() -> u32 {
    1
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceStorageSection {
    #[serde(default)]
    pub access: Option<Vec<StorageAccess>>,
    #[serde(
        default,
        rename = "shared-dir",
        deserialize_with = "atakit_core::memory::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub shared_dir: Option<String>,
    #[serde(
        default,
        deserialize_with = "atakit_core::memory::nonempty",
        skip_serializing_if = "String::is_empty"
    )]
    pub disk: String,
    #[serde(rename = "base-path")]
    #[serde(
        default,
        deserialize_with = "atakit_core::memory::nonempty",
        skip_serializing_if = "String::is_empty"
    )]
    pub base_path: String,
    #[serde(rename = "mount-path")]
    pub mount_path: String,
    #[serde(default, rename = "read-only")]
    pub read_only: Option<bool>,
    #[serde(default)]
    pub executable: Option<bool>,
}
impl ServiceStorageSection {
    fn memory_mount(&self) -> atakit_core::memory::Mount<'_> {
        atakit_core::memory::Mount {
            shared: self.shared_dir.as_deref(),
            disk: &self.disk,
            base: &self.base_path,
            path: &self.mount_path,
            access: self.access.as_deref(),
            baby: None,
        }
    }
    pub fn read_only(&self) -> bool {
        storage_access::read_only(&self.access, self.read_only)
    }
    pub fn executable(&self) -> bool {
        storage_access::executable(&self.access, self.executable)
    }
    pub fn validate_access(&self, format: u32) -> Result<(), String> {
        storage_access::validate_mount_access(
            format,
            &self.access,
            self.read_only,
            self.executable,
        )?;
        Ok(())
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BabyContainerLifecycleSection {
    #[serde(default, rename = "rootfs-size-mib")]
    pub rootfs_size_mib: Option<u64>,
    #[serde(default, rename = "rootfs-disk")]
    pub rootfs_disk: Option<String>,
    #[serde(default = "default_baby_image_retention", rename = "image-retention")]
    pub image_retention: String,
    #[serde(
        default = "default_baby_instance_retention",
        rename = "instance-retention"
    )]
    pub instance_retention: String,
    #[serde(default = "default_baby_restart")]
    pub restart: String,
    #[serde(default = "default_baby_rootfs")]
    pub rootfs: String,
}

impl Default for BabyContainerLifecycleSection {
    fn default() -> Self {
        Self {
            image_retention: default_baby_image_retention(),
            instance_retention: default_baby_instance_retention(),
            restart: default_baby_restart(),
            rootfs: default_baby_rootfs(),
            rootfs_size_mib: None,
            rootfs_disk: None,
        }
    }
}

fn default_baby_image_retention() -> String {
    "session".to_string()
}

fn default_baby_instance_retention() -> String {
    "ephemeral".to_string()
}

fn default_baby_restart() -> String {
    "manual".to_string()
}

fn default_baby_rootfs() -> String {
    "read-only".to_string()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BabyContainerStorageSection {
    #[serde(default)]
    pub access: Option<Vec<StorageAccess>>,
    #[serde(
        default,
        rename = "shared-dir",
        deserialize_with = "atakit_core::memory::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub shared_dir: Option<String>,
    #[serde(
        default,
        deserialize_with = "atakit_core::memory::nonempty",
        skip_serializing_if = "String::is_empty"
    )]
    pub disk: String,
    #[serde(rename = "base-path")]
    #[serde(
        default,
        deserialize_with = "atakit_core::memory::nonempty",
        skip_serializing_if = "String::is_empty"
    )]
    pub base_path: String,
    #[serde(rename = "mount-path")]
    pub mount_path: String,
    #[serde(
        default,
        deserialize_with = "atakit_core::memory::nonempty",
        skip_serializing_if = "String::is_empty"
    )]
    pub retention: String,
    #[serde(default, rename = "parent-access")]
    pub parent_access: Option<Vec<StorageAccess>>,
    #[serde(
        default,
        deserialize_with = "atakit_core::memory::nonempty",
        skip_serializing_if = "String::is_empty"
    )]
    pub scope: String,
    #[serde(default, rename = "read-only")]
    pub read_only: Option<bool>,
    #[serde(default)]
    pub executable: Option<bool>,
    #[serde(default)]
    pub permissions: Option<BabyContainerStoragePermissionsSection>,
}
// Preserve the existing defaults on disk mounts only. A temporary
// directory never has a disk retention policy or a per-instance scope.
fn baby_storage<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<BTreeMap<String, BabyContainerStorageSection>, D::Error> {
    let mut mounts = BTreeMap::<String, BabyContainerStorageSection>::deserialize(d)?;
    for mount in mounts.values_mut().filter(|m| m.shared_dir.is_none()) {
        if mount.scope.is_empty() {
            mount.scope = default_baby_storage_scope();
        }
        if mount.retention.is_empty() {
            mount.retention = default_baby_storage_retention();
        }
    }
    Ok(mounts)
}

impl BabyContainerStorageSection {
    fn memory_mount(&self, writable_root: bool) -> atakit_core::memory::Mount<'_> {
        atakit_core::memory::Mount {
            shared: self.shared_dir.as_deref(),
            disk: &self.disk,
            base: &self.base_path,
            path: &self.mount_path,
            access: self.access.as_deref(),
            baby: Some(atakit_core::memory::BabyStorage {
                writable_root,
                scope: &self.scope,
                retention: &self.retention,
                parent_access: self.parent_access.as_deref(),
            }),
        }
    }
    pub fn read_only(&self) -> bool {
        storage_access::read_only(&self.access, self.read_only)
    }
    pub fn executable(&self) -> bool {
        storage_access::executable(&self.access, self.executable)
    }
    pub fn validate_access(&self, format: u32) -> Result<(), String> {
        storage_access::validate_mount_access(
            format,
            &self.access,
            self.read_only,
            self.executable,
        )?;
        if format >= 14 {
            if self.permissions.is_some() {
                return Err(
                    "format 14 storage requires access and parent-access instead of permissions"
                        .into(),
                );
            }
            storage_access::validate_access(self.parent_access.as_deref().unwrap_or(&[]), true)?;
        } else if self.parent_access.is_some() {
            return Err("parent-access requires format 14".into());
        }
        Ok(())
    }
    pub fn baby_permission(&self) -> &str {
        self.permissions.as_ref().map_or("rw", |p| p.baby.as_str())
    }
    pub fn parent_permission(&self) -> &str {
        self.permissions
            .as_ref()
            .map_or("none", |p| p.parent.as_str())
    }
    pub fn parent_allows(&self, read_only: bool, executable: bool) -> bool {
        if self.access.is_some() {
            storage_access::parent_allows(
                self.parent_access.as_deref().unwrap_or(&[]),
                read_only,
                executable,
            )
        } else {
            self.parent_permission() != "none" && (self.parent_permission() != "ro" || read_only)
        }
    }
}

fn default_baby_storage_retention() -> String {
    "session".to_string()
}

fn default_baby_storage_scope() -> String {
    "instance".to_string()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BabyContainerStoragePermissionsSection {
    #[serde(default = "default_baby_permission_rw")]
    pub baby: String,
    #[serde(default = "default_baby_permission_none")]
    pub parent: String,
}

impl Default for BabyContainerStoragePermissionsSection {
    fn default() -> Self {
        Self {
            baby: default_baby_permission_rw(),
            parent: default_baby_permission_none(),
        }
    }
}

fn default_baby_permission_rw() -> String {
    "rw".to_string()
}

fn default_baby_permission_none() -> String {
    "none".to_string()
}

/// Persistent disk definition.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiskSection {
    /// LUN / device index. Must be >= 10 and unique across all disks.
    /// If omitted, auto-assigned starting from 10 in alphabetical disk name order.
    pub index: Option<u32>,
    pub size: String,
    /// Required: a disk declaration must always carry an `encryption` block.
    /// Empty arrays (`unlock_method = []`, `bind = []`) are the explicit
    /// "no encryption" commitment. Omitting the block is a parse error so
    /// that the absence of encryption is always a deliberate choice.
    pub encryption: EncryptionSection,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptionSection {
    #[serde(default)]
    pub integrity: Option<String>,
    #[serde(default)]
    pub unlock_method: Vec<String>,
    #[serde(default)]
    pub bind: Vec<String>,
}

/// Reject deprecated format-1 fields before serde parsing, with migration hints.
fn check_legacy_fields(content: &str) -> Result<(), WorkloadError> {
    let value: toml::Value = match toml::from_str(content) {
        Ok(v) => v,
        Err(_) => return Ok(()), // defer to real parser for syntax errors
    };

    if value.get("network").is_some()
        || value
            .get("baby-container")
            .and_then(|v| v.get("network"))
            .is_some()
    {
        return Err(WorkloadError::Validation(
            "place network under [baby-container.slots.<name>]".into(),
        ));
    }

    if value.get("shm-size").is_some()
        || value
            .get("baby-container")
            .and_then(|v| v.get("shm-size"))
            .is_some()
    {
        return Err(WorkloadError::Validation(
            "place shm-size under [workload], [dependencies.<name>] or [baby-container.slots.<name>]".into(),
        ));
    }

    let format = value.get("format").and_then(|v| v.as_integer());
    if let Some(fmt) = format {
        if fmt == 1 {
            return Err(WorkloadError::Validation(
                "format = 1 is no longer supported. Update to format = 2 \
                 and apply the v2 migration changes (cvm_agent -> atakit-portal, \
                 encryption schema, signing removal)."
                    .into(),
            ));
        }
    }

    if let Some(workload) = value.get("workload").and_then(|v| v.as_table()) {
        if workload.contains_key("env-file") && workload.contains_key("env_file") {
            return Err(WorkloadError::Validation(
                "[workload] cannot use both `env-file` and legacy `env_file`; use `env-file`"
                    .into(),
            ));
        }
        if workload.contains_key("cvm_agent") {
            return Err(WorkloadError::Validation(
                "`cvm_agent` is no longer supported in format 2. \
                 Rename to `atakit-portal`."
                    .into(),
            ));
        }
        if workload.contains_key("ttl") {
            return Err(WorkloadError::Validation(
                "`ttl` has been renamed to `session-ttl` in format 2.".into(),
            ));
        }
        if workload.contains_key("disks") && format != Some(2) {
            return Err(WorkloadError::Validation(
                "`[workload.disks]` is only supported for format = 2 compatibility. \
                 Use `[workload.storage.<label>]` with `disk`, `base-path`, \
                 `mount-path`, and optional `read-only`."
                    .into(),
            ));
        }
    }

    if let Some(deps) = value.get("dependencies").and_then(|v| v.as_table()) {
        for (name, dep) in deps {
            if let Some(t) = dep.as_table() {
                if t.contains_key("env-file") && t.contains_key("env_file") {
                    return Err(WorkloadError::Validation(format!(
                        "dependencies.{name} cannot use both `env-file` and legacy `env_file`; use `env-file`"
                    )));
                }
                if t.contains_key("cvm_agent") {
                    return Err(WorkloadError::Validation(format!(
                        "dependencies.{name}: `cvm_agent` is no longer supported. \
                         Rename to `atakit-portal`."
                    )));
                }
                if t.contains_key("disks") && format != Some(2) {
                    return Err(WorkloadError::Validation(format!(
                        "`[dependencies.{name}.disks]` is only supported for format = 2 compatibility. \
                         Use `[dependencies.{name}.storage.<label>]` with `disk`, `base-path`, \
                         `mount-path`, and optional `read-only`."
                    )));
                }
            }
        }
    }

    if value.get("signing").is_some() {
        return Err(WorkloadError::Validation(
            "`[signing]` is no longer supported in format 2. \
             Remove the signing section."
                .into(),
        ));
    }

    if let Some(disks) = value.get("disks").and_then(|v| v.as_table()) {
        for (name, disk) in disks {
            if let Some(enc) = disk.get("encryption").and_then(|v| v.as_table()) {
                if enc.contains_key("enable") || enc.contains_key("key_security") {
                    return Err(WorkloadError::Validation(format!(
                        "disk {name:?}: encryption schema has changed in format 2. \
                         Replace {{enable, key_security}} with \
                         {{unlock_method, bind}}."
                    )));
                }
            }
            if let Some(t) = disk.as_table() {
                if t.contains_key("bind_fs") {
                    return Err(WorkloadError::Validation(format!(
                        "disk {name:?}: `bind_fs` is no longer supported. \
                         Manual `--uidmap`/`--gidmap` plus the shared GID scheme \
                         makes bindfs redundant."
                    )));
                }
            }
        }
    }

    Ok(())
}

/// Expand the source-only shorthand before typed parsing, so explicit fields
/// (including false and empty lists) always override the preset.
fn expand_cpu_defaults(content: &str) -> Result<toml::Value, toml::de::Error> {
    use serde::de::Error;
    let mut root: toml::Value = toml::from_str(content)?;
    let Some(workload) = root.get_mut("workload").and_then(toml::Value::as_table_mut) else {
        return Ok(root);
    };
    let enabled = match workload.remove("allow-operator-cpu-tuning") {
        None => false,
        Some(toml::Value::Boolean(v)) => v,
        Some(_) => {
            return Err(toml::de::Error::custom(
                "allow-operator-cpu-tuning must be a boolean",
            ))
        }
    };
    if !enabled {
        return Ok(root);
    }
    fn defaults(table: &mut toml::map::Map<String, toml::Value>, key: &str, text: &str) {
        let value: toml::Value = toml::from_str(text).expect("constant CPU preset");
        let entry = table
            .entry(key.to_string())
            .or_insert_with(|| toml::Value::Table(Default::default()));
        if let Some(entry) = entry.as_table_mut() {
            for (key, value) in value.as_table().unwrap() {
                entry.entry(key.clone()).or_insert_with(|| value.clone());
            }
        }
    }
    // A fixed publisher choice keeps its existing required=true default.
    for key in ["cpu-idle", "cpu-frequency"] {
        if let Some(policy) = workload.get_mut(key).and_then(toml::Value::as_table_mut) {
            let fixed = policy.contains_key("governor")
                || policy
                    .get("disabled-states")
                    .and_then(toml::Value::as_array)
                    .is_some_and(|v| !v.is_empty());
            if fixed {
                policy
                    .entry("required".to_string())
                    .or_insert(toml::Value::Boolean(true));
            }
        }
    }
    const SET: &str = "allow-operator = true\nallowed-cpus = 'online'\nrequired = false";
    defaults(workload, "cpu-idle", "driver = 'auto'\nallow-operator = true\nrequired = false\nallowed-governors = ['haltpoll', 'menu', 'teo']\nallowed-disabled-states = ['*']");
    defaults(
        workload,
        "cpu-frequency",
        "allow-operator = false\nrequired = false\nallowed-governors = []",
    );
    defaults(workload, "cpuset-policy", SET);
    if let Some(deps) = root
        .get_mut("dependencies")
        .and_then(toml::Value::as_table_mut)
    {
        for dep in deps.iter_mut().filter_map(|(_, v)| v.as_table_mut()) {
            defaults(dep, "cpuset-policy", SET);
        }
    }
    if let Some(slots) = root
        .get_mut("baby-container")
        .and_then(|b| b.get_mut("slots"))
        .and_then(toml::Value::as_table_mut)
    {
        for slot in slots.iter_mut().filter_map(|(_, v)| v.as_table_mut()) {
            defaults(slot, "cpuset-policy", SET);
        }
    }
    Ok(root)
}

impl WorkloadConfig {
    pub fn validate_container_settings(&self) -> Result<(), String> {
        for (name, slot) in self.baby_container.iter().flat_map(|b| &b.slots) {
            atakit_core::workload_manifest::BabyNetwork::validate_slot(
                self.format,
                slot.network,
                name,
                std::iter::once(&self.workload.name).chain(self.dependencies.keys()),
            )
            .map_err(|e| format!("baby-container.slots.{name}: {e}"))?;
        }
        self.validate_memory()
    }

    pub fn validate_memory(&self) -> Result<(), String> {
        use atakit_core::memory::{validate_dirs, validate_service};
        let format = self.format;
        let dirs = self.shared_dirs.as_ref();
        validate_dirs(format, dirs)?;
        let config = &self.workload;
        let deps = &self.dependencies;
        validate_service(
            format,
            dirs,
            config.shm_size,
            config
                .storage
                .values()
                .map(ServiceStorageSection::memory_mount),
            std::iter::empty(),
        )?;
        for (name, d) in deps {
            validate_service(
                format,
                dirs,
                d.shm_size,
                d.storage.values().map(ServiceStorageSection::memory_mount),
                std::iter::empty(),
            )
            .map_err(|e| format!("dependencies.{name}: {e}"))?;
        }
        for (name, slot) in self.baby_container.iter().flat_map(|b| &b.slots) {
            let parent = if slot.parent_service == config.name {
                Some(&config.storage)
            } else {
                deps.get(&slot.parent_service).map(|d| &d.storage)
            };
            validate_service(
                format,
                dirs,
                slot.shm_size,
                slot.storage
                    .values()
                    .map(|m| m.memory_mount(slot.lifecycle.rootfs == "writable")),
                parent
                    .into_iter()
                    .flat_map(|m| m.values())
                    .map(ServiceStorageSection::memory_mount),
            )
            .map_err(|e| format!("baby-container.slots.{name}: {e}"))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_minimal_config() {
        let toml = r#"
format = 2

[workload]
name = "my-app"
version = "v0.0.1"
base-image-mode = "blacklist"
image = "my-app:latest"
"#;
        let cfg: WorkloadConfig = toml::from_str(toml).unwrap();
        assert_eq!(cfg.workload.name, "my-app");
        assert_eq!(cfg.workload.version, "v0.0.1");
        assert!(matches!(cfg.workload.image, ImageSource::Registry(ref s) if s == "my-app:latest"));
    }

    #[test]
    fn parses_attributes() {
        let toml = r#"
format = 6

[workload]
name = "my-app"
version = "v0.0.1"
base-image-mode = "blacklist"
image = "my-app:latest"

[workload.attributes]
"atakit.attestation.v1.tee.amd-sev-snp.debug.enabled" = [false, true]
"#;
        let cfg = WorkloadConfig::load_from_str(toml).unwrap();
        assert_eq!(
            cfg.workload.attributes["atakit.attestation.v1.tee.amd-sev-snp.debug.enabled"],
            vec![
                AttributeValue::Boolean(false),
                AttributeValue::Boolean(true)
            ]
        );
    }

    #[test]
    fn parse_build_image() {
        let toml = r#"
format = 2

[workload]
name = "test"
version = "v0.0.1"
base-image-mode = "blacklist"
image = { build = ".", containerfile = "Containerfile" }
"#;
        let cfg: WorkloadConfig = toml::from_str(toml).unwrap();
        match &cfg.workload.image {
            ImageSource::Build {
                build,
                containerfile,
                ..
            } => {
                assert_eq!(build, ".");
                assert_eq!(containerfile.as_deref(), Some("Containerfile"));
            }
            other => panic!("expected Build, got {other:?}"),
        }
    }

    #[test]
    fn parse_file_image() {
        let toml = r#"
format = 2

[workload]
name = "test"
version = "v0.0.1"
base-image-mode = "blacklist"
image = { file = "./images/app.tar" }
"#;
        let cfg: WorkloadConfig = toml::from_str(toml).unwrap();
        assert!(
            matches!(cfg.workload.image, ImageSource::File { ref file } if file == "./images/app.tar")
        );
    }

    #[test]
    fn parse_full_config() {
        let toml = r#"
format = 2

[package]
measured-data = ["/config/hello", "/config/cert.pem"]
unmeasured-data = ["/additional-data/signer_key"]

[workload]
name = "secure-signer"
version = "v0.0.1"
base-image-mode = "blacklist"
base-image = ["mola-linux:v0.1.0-debug"]
image = { build = ".", containerfile = "Containerfile" }
ports = ["3000:3000"]
restart = "unless-stopped"
atakit-portal = true
gid-group = "shared"
measured-data = true
unmeasured-data = true

[workload.environment]
RUST_LOG = "info"

[workload.storage.data]
disk = "data"
base-path = "/"
mount-path = "/data"

[dependencies.redis]
image = "redis:7"

[dependencies.model-server]
image = { file = "./images/model-server.tar" }
ports = ["8080:8080"]
measured-data = true

[firewall]
allow = [{ port = 4000, protocol = "tcp" }]

[baby-container]
enabled = true
max-instances = 2

[baby-container.slots.analysis-job]
parent-service = "secure-signer"

[disks.data]
index = 10
size = "10GB"
encryption = { unlock_method = ["tpm"], bind = ["workload"] }

"#;
        let cfg: WorkloadConfig = toml::from_str(toml).unwrap();
        assert_eq!(cfg.workload.name, "secure-signer");
        assert_eq!(cfg.workload.ports, vec!["3000:3000"]);
        assert!(cfg.workload.atakit_portal);
        assert_eq!(cfg.workload.gid_group.as_deref(), Some("shared"));
        assert!(cfg.workload.measured_data.is_enabled());
        assert!(cfg.workload.unmeasured_data.is_enabled());
        assert_eq!(cfg.workload.storage["data"].disk, "data");
        assert_eq!(cfg.workload.storage["data"].base_path, "/");
        assert_eq!(cfg.workload.storage["data"].mount_path, "/data");
        let pkg = cfg.package.as_ref().unwrap();
        assert_eq!(pkg.measured_data.len(), 2);
        assert_eq!(pkg.unmeasured_data.len(), 1);
        assert!(cfg.dependencies.contains_key("redis"));
        assert!(cfg.dependencies["model-server"].measured_data.is_enabled());
        assert!(!cfg.dependencies["model-server"]
            .unmeasured_data
            .is_enabled());
        assert!(cfg.firewall.is_some());
        assert!(cfg.baby_container.is_some());
        assert!(cfg.disks.contains_key("data"));
        assert_eq!(cfg.disks["data"].index, Some(10));
        let enc = &cfg.disks["data"].encryption;
        assert_eq!(enc.unlock_method, vec!["tpm"]);
        assert_eq!(enc.bind, vec!["workload"]);
    }

    #[test]
    fn accepts_format_2_legacy_workload_disks_mounts() {
        let toml = r#"
format = 2

[workload]
name = "app"
version = "v0.0.1"
base-image-mode = "blacklist"
image = "app:latest"

[workload.disks]
data = "/data"
"#;
        let cfg = WorkloadConfig::load_from_str(toml).unwrap();
        assert_eq!(cfg.workload.disks["data"], "/data");
    }

    #[test]
    fn rejects_format_3_legacy_workload_disks_mounts() {
        let toml = r#"
format = 3

[workload]
name = "app"
version = "v0.0.1"
base-image-mode = "blacklist"
image = "app:latest"

[workload.disks]
data = "/data"
"#;
        let err = WorkloadConfig::load_from_str(toml).unwrap_err();
        assert!(err.to_string().contains("[workload.storage.<label>]"));
    }

    #[test]
    fn accepts_format_2_legacy_dependency_disks_mounts() {
        let toml = r#"
format = 2

[workload]
name = "app"
version = "v0.0.1"
base-image-mode = "blacklist"
image = "app:latest"

[dependencies.sidecar]
image = "redis:7"

[dependencies.sidecar.disks]
data = "/data"
"#;
        let cfg = WorkloadConfig::load_from_str(toml).unwrap();
        assert_eq!(cfg.dependencies["sidecar"].disks["data"], "/data");
    }

    #[test]
    fn rejects_format_3_legacy_dependency_disks_mounts() {
        let toml = r#"
format = 3

[workload]
name = "app"
version = "v0.0.1"
base-image-mode = "blacklist"
image = "app:latest"

[dependencies.sidecar]
image = "redis:7"

[dependencies.sidecar.disks]
data = "/data"
"#;
        let err = WorkloadConfig::load_from_str(toml).unwrap_err();
        assert!(err
            .to_string()
            .contains("[dependencies.sidecar.storage.<label>]"));
    }

    #[test]
    fn rejects_build_and_file_together() {
        let toml = r#"
format = 2

[workload]
name = "test"
version = "v0.0.1"
base-image-mode = "blacklist"
image = { build = ".", file = "./app.tar" }
"#;
        let err = toml::from_str::<WorkloadConfig>(toml).unwrap_err();
        assert!(err.to_string().contains("build") || err.to_string().contains("file"));
    }

    #[test]
    fn string_or_array_single() {
        let toml = r#"
format = 2

[workload]
name = "test"
version = "v0.0.1"
base-image-mode = "blacklist"
image = "test:latest"
command = "echo hello"
"#;
        let cfg: WorkloadConfig = toml::from_str(toml).unwrap();
        match &cfg.workload.command {
            Some(StringOrArray::Single(s)) => assert_eq!(s, "echo hello"),
            other => panic!("expected Single, got {other:?}"),
        }
    }

    #[test]
    fn string_or_array_array() {
        let toml = r#"
format = 2

[workload]
name = "test"
version = "v0.0.1"
base-image-mode = "blacklist"
image = "test:latest"
command = ["echo", "hello"]
"#;
        let cfg: WorkloadConfig = toml::from_str(toml).unwrap();
        match &cfg.workload.command {
            Some(StringOrArray::Array(v)) => assert_eq!(v, &["echo", "hello"]),
            other => panic!("expected Array, got {other:?}"),
        }
    }

    #[test]
    fn rejects_format_1() {
        let toml = r#"
format = 1

[workload]
name = "test"
version = "v0.0.1"
base-image-mode = "blacklist"
image = "test:latest"
"#;
        let err = check_legacy_fields(toml).unwrap_err();
        assert!(err.to_string().contains("format = 1"));
    }

    #[test]
    fn rejects_cvm_agent() {
        let toml = r#"
format = 2

[workload]
name = "test"
version = "v0.0.1"
base-image-mode = "blacklist"
image = "test:latest"
cvm_agent = true
"#;
        let err = check_legacy_fields(toml).unwrap_err();
        assert!(err.to_string().contains("cvm_agent"));
    }

    #[test]
    fn rejects_signing_section() {
        let toml = r#"
format = 2

[workload]
name = "test"
version = "v0.0.1"
base-image-mode = "blacklist"
image = "test:latest"

[signing]
enable = true
"#;
        let err = check_legacy_fields(toml).unwrap_err();
        assert!(err.to_string().contains("signing"));
    }

    #[test]
    fn rejects_old_encryption_schema() {
        let toml = r#"
format = 2

[workload]
name = "test"
version = "v0.0.1"
base-image-mode = "blacklist"
image = "test:latest"

[disks.data]
index = 10
size = "10GB"
encryption = { enable = true }
"#;
        let err = check_legacy_fields(toml).unwrap_err();
        assert!(err.to_string().contains("encryption schema"));
    }

    #[test]
    fn rejects_disk_bind_fs() {
        let toml = r#"
format = 2

[workload]
name = "test"
version = "v0.0.1"
base-image-mode = "blacklist"
image = "test:latest"

[disks.data]
index = 10
size = "10GB"
bind_fs = true
"#;
        let err = check_legacy_fields(toml).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("bind_fs"),
            "expected field name in error: {msg}"
        );
        assert!(
            msg.contains("uidmap"),
            "expected migration hint in error: {msg}"
        );
    }

    #[test]
    fn rejects_old_ttl() {
        let toml = r#"
format = 2

[workload]
name = "test"
version = "v0.0.1"
base-image-mode = "blacklist"
image = "test:latest"
ttl = 3600
"#;
        let err = check_legacy_fields(toml).unwrap_err();
        assert!(err.to_string().contains("session-ttl"));
    }

    #[test]
    fn accepts_array_measured_data_on_workload() {
        let toml = r#"
format = 2

[workload]
name = "test"
version = "v0.0.1"
base-image-mode = "blacklist"
image = "test:latest"
measured-data = ["/config/hello"]
"#;
        let cfg = WorkloadConfig::load_from_str(toml).unwrap();
        assert_eq!(cfg.workload.measured_data.paths(), &["/config/hello"]);
    }

    #[test]
    fn accepts_array_measured_data_on_dependency() {
        let toml = r#"
format = 2

[workload]
name = "test"
version = "v0.0.1"
base-image-mode = "blacklist"
image = "test:latest"

[dependencies.redis]
image = "redis:7"
measured-data = ["/config/hello"]
"#;
        let cfg = WorkloadConfig::load_from_str(toml).unwrap();
        assert_eq!(
            cfg.dependencies["redis"].measured_data.paths(),
            &["/config/hello"]
        );
    }

    #[test]
    fn parses_package_section() {
        let toml = r#"
format = 2

[package]
measured-data = ["/config/hello", "/config/cert.pem"]
unmeasured-data = ["/additional-data/key"]

[workload]
name = "test"
version = "v0.0.1"
base-image-mode = "blacklist"
image = "test:latest"
measured-data = true
"#;
        let cfg: WorkloadConfig = toml::from_str(toml).unwrap();
        assert_eq!(
            cfg.measured_data_paths(),
            &["/config/hello", "/config/cert.pem"]
        );
        assert_eq!(cfg.unmeasured_data_paths(), &["/additional-data/key"]);
        assert!(cfg.workload.measured_data.is_enabled());
        assert!(!cfg.workload.unmeasured_data.is_enabled());
    }

    #[test]
    fn parses_env_file_aliases_and_unmeasured_env_file() {
        let toml = r#"
format = 2

[workload]
name = "test"
version = "v0.0.1"
base-image-mode = "blacklist"
image = "test:latest"
env-file = ["./defaults.env"]
unmeasured-env-file = "/runtime.env"

[dependencies.sidecar]
image = "sidecar:latest"
env_file = "./legacy.env"
unmeasured-env-file = ["/sidecar.env"]
"#;
        let cfg = WorkloadConfig::load_from_str(toml).unwrap();
        assert_eq!(
            cfg.workload.env_file.unwrap().as_vec(),
            vec!["./defaults.env"]
        );
        assert_eq!(
            cfg.workload.unmeasured_env_file.unwrap().as_vec(),
            vec!["/runtime.env"]
        );
        let dep = &cfg.dependencies["sidecar"];
        assert_eq!(dep.env_file.clone().unwrap().as_vec(), vec!["./legacy.env"]);
        assert_eq!(
            dep.unmeasured_env_file.clone().unwrap().as_vec(),
            vec!["/sidecar.env"]
        );
    }

    #[test]
    fn rejects_both_env_file_spellings() {
        let toml = r#"
format = 2

[workload]
name = "test"
version = "v0.0.1"
base-image-mode = "blacklist"
image = "test:latest"
env-file = "./defaults.env"
env_file = "./legacy.env"
"#;
        let err = WorkloadConfig::load_from_str(toml).unwrap_err();
        assert!(err.to_string().contains("both `env-file`"));
    }

    #[test]
    fn parses_session_ttl() {
        let toml = r#"
format = 2

[workload]
name = "test"
version = "v0.0.1"
base-image-mode = "blacklist"
image = "test:latest"
session-ttl = 3600
"#;
        let cfg: WorkloadConfig = toml::from_str(toml).unwrap();
        assert_eq!(cfg.workload.session_ttl, 3600);
    }
}
