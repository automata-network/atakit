//! Manifest-derived per-service execution plan shared by Compose rendering
//! and baby-container parenting.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

use anyhow::{bail, Context, Result};
use atakit_core::{
    cpu::{canonical_cpuset, parse_cpuset},
    cpu_config::{resolve_cpuset, CpusetRules},
    nofile::NofilePolicy,
    storage_access::{self, StorageAccess},
};
use atakit_workload::{
    config::{DataMount, ImageSource, ServiceStorageSection, StringOrArray, WorkloadConfig},
    manifest::{Manifest, ManifestDataMount, ManifestServiceStorage, StringOrArrayOut},
};
use serde::{Deserialize, Serialize};

// Compose resolves the runtime directory before rendering. The daemon must
// use the same path even when ATAKIT_DATA_DIR contains a dot component.
pub(crate) fn runtime_hash(dir: &Path) -> Result<String> {
    use sha2::{Digest, Sha256};
    let dir = std::fs::canonicalize(dir).context("resolve emulator runtime directory")?;
    Ok(hex::encode(Sha256::digest(dir.as_os_str().as_encoded_bytes()))[..12].to_string())
}

// Compose and separately started baby containers must use the same named
// volume. Scope it to the runtime, workload, declaration and capacity.
pub(crate) fn shared_volume(runtime: &str, workload: &str, name: &str, size: u64) -> String {
    use sha2::{Digest, Sha256};
    let id = hex::encode(Sha256::digest(format!("{workload}\0{name}\0{size}")));
    format!("atakit-{runtime}-shared-{}", &id[..32])
}

pub(crate) fn workload_bridge(runtime: &str, workload: &str) -> String {
    use sha2::{Digest, Sha256};
    let id = hex::encode(Sha256::digest(workload));
    format!("atakit-{runtime}-net-{}", &id[..32])
}

pub(crate) fn shared_volume_options(size: u64) -> String {
    format!("size={size},mode=1777,noexec,nosuid,nodev")
}

/// Startup manifest format required by Portal.
pub const STARTUP_FORMAT: u32 = atakit_core::memory::FORMAT;

/// Default PID limit per container, matching Portal's orchestrator.
pub const DEFAULT_PIDS_LIMIT: u32 = 4096;

/// Enforce Portal's format-18 startup gate.
pub fn validate_startup_format(format: u32) -> Result<()> {
    if format == STARTUP_FORMAT {
        return Ok(());
    }
    bail!(
        "Portal requires workload manifest format {STARTUP_FORMAT}; got format {format}. Set format = {STARTUP_FORMAT} in atakit-workload.toml, rebuild, and publish a new workload version"
    );
}

/// Deterministic container name for a workload service, used by both Compose
/// rendering and baby-container `--network container:<parent>` attachment.
pub fn container_name(workload: &str, service: &str) -> String {
    if workload == service {
        format!("atakit-emu-{workload}")
    } else {
        format!("atakit-emu-{workload}-{service}")
    }
}

/// Network identity injected when a service declares `ip-env = true`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkIdentity {
    pub public_ip: String,
    pub internal_ip: String,
}

impl Default for NetworkIdentity {
    fn default() -> Self {
        Self::loopback()
    }
}

impl NetworkIdentity {
    pub fn loopback() -> Self {
        Self {
            public_ip: "127.0.0.1".to_string(),
            internal_ip: "127.0.0.1".to_string(),
        }
    }
}

/// Inject `ATAKIT_PUBLIC_IP` and `ATAKIT_INTERNAL_IP` LAST, matching Portal's
/// `inject_ip_env` semantics (overriding any user-specified values with a warning).
pub fn inject_ip_env(
    env: &mut BTreeMap<String, String>,
    service_name: &str,
    identity: &NetworkIdentity,
) {
    for (key, value) in [
        ("ATAKIT_PUBLIC_IP", &identity.public_ip),
        ("ATAKIT_INTERNAL_IP", &identity.internal_ip),
    ] {
        if env.insert(key.to_string(), value.clone()).is_some() {
            eprintln!(
                "warning: service `{service_name}`: overriding user-specified env var {key} with atakit network identity"
            );
        }
    }
}

/// Command or entrypoint preserving shell string vs exec array form.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum CommandPlan {
    Shell(String),
    Exec(Vec<String>),
}

impl From<&StringOrArray> for CommandPlan {
    fn from(value: &StringOrArray) -> Self {
        match value {
            StringOrArray::Single(s) => Self::Shell(s.clone()),
            StringOrArray::Array(v) => Self::Exec(v.clone()),
        }
    }
}

impl From<&StringOrArrayOut> for CommandPlan {
    fn from(value: &StringOrArrayOut) -> Self {
        match value {
            StringOrArrayOut::Single(s) => Self::Shell(s.clone()),
            StringOrArrayOut::Array(v) => Self::Exec(v.clone()),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum ImagePlan {
    Registry(String),
    LoadedTag(String),
    Build {
        context: PathBuf,
        dockerfile: Option<PathBuf>,
        args: BTreeMap<String, String>,
    },
}

/// Resolved storage mount rights derived via `atakit_core::storage_access`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct StorageAccessRights {
    pub read: bool,
    pub write: bool,
    pub execute: bool,
}

impl StorageAccessRights {
    /// Validate and resolve storage mount rights for both format 14+ `access`
    /// lists and legacy `read_only`/`executable` fields.
    pub fn resolve(
        format: u32,
        access: &Option<Vec<StorageAccess>>,
        read_only: Option<bool>,
        executable: Option<bool>,
    ) -> Result<Self> {
        storage_access::validate_mount_access(format, access, read_only, executable)
            .map_err(anyhow::Error::msg)?;
        let ro = storage_access::read_only(access, read_only);
        let exec = storage_access::executable(access, executable);
        Ok(Self {
            read: true,
            write: !ro,
            execute: exec,
        })
    }

    pub fn read_only(self) -> bool {
        !self.write
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StorageMountPlan {
    pub shared_dir: Option<String>,
    pub name: String,
    pub disk: String,
    pub base_path: String,
    pub source: PathBuf,
    pub target: String,
    pub access: StorageAccessRights,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DataMountPlan {
    pub source: PathBuf,
    pub target: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CpuPlan {
    pub cpuset: Option<String>,
    pub required: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServicePlan {
    pub workload_name: String,
    /// Original service name from the workload manifest (main workload name or dependency key).
    pub service_name: String,
    /// Compose service key (`<workload>` for main, `<workload>-<dep>` for dependencies).
    pub compose_service: String,
    /// Explicit container name for parent/baby attachment.
    pub container_name: String,
    pub is_main: bool,
    pub image: ImagePlan,
    pub command: Option<CommandPlan>,
    pub entrypoint: Option<CommandPlan>,
    pub restart: String,
    pub environment: BTreeMap<String, String>,
    pub ip_env: bool,
    pub atakit_portal: bool,
    pub portal_socket: Option<PathBuf>,
    pub ports: Vec<String>,
    pub depends_on: Vec<String>,
    pub nofile: u64,
    pub shm_size: u64,
    pub cpu: CpuPlan,
    pub gpu: bool,
    pub cap_add: Vec<String>,
    pub cap_drop: Vec<String>,
    pub storage_mounts: Vec<StorageMountPlan>,
    pub measured_mounts: Vec<DataMountPlan>,
    pub unmeasured_mounts: Vec<DataMountPlan>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WorkloadPlan {
    #[serde(default)]
    pub baby_bridge: bool,
    pub shared_dirs: atakit_core::memory::SharedDirs,
    pub workload_name: String,
    pub version: String,
    pub format: u32,
    pub services: Vec<ServicePlan>,
}

/// Source workload specification for plan compilation: either a parsed
/// `atakit-workload.toml` (`WorkloadConfig`) or a compiled `manifest.json` (`Manifest`).
pub enum WorkloadSource<'a> {
    Config(&'a WorkloadConfig),
    Manifest(&'a Manifest),
}

/// Host/runtime context needed to compile a `WorkloadPlan`.
pub struct PlanContext<'a> {
    /// Logical emulator workload name (may be an alias distinct from `workload.name`).
    pub workload_name: &'a str,
    /// Host workload directory (source project directory or extracted archive directory).
    pub workload_dir: &'a Path,
    /// Host directory containing measured-data files.
    pub measured_data_dir: &'a Path,
    /// Host directory containing unmeasured-data files.
    pub unmeasured_data_dir: &'a Path,
    /// Host root under which per-disk storage directories live (`<runtime_dir>/data/<workload>`).
    pub storage_root: &'a Path,
    /// Path to frozen unmeasured-env name allowlists JSON (used for `WorkloadConfig` sources).
    pub env_allowlists_path: &'a Path,
    /// Optional pre-loaded container image tags keyed by original service name (for `.atawl` runs).
    pub loaded_images: Option<&'a BTreeMap<String, String>>,
    /// Per-service Portal Unix sockets keyed by original service name.
    pub service_sockets: &'a BTreeMap<String, PathBuf>,
    /// Fallback Portal Unix socket for the main service when `service_sockets` omits it.
    pub portal_socket: &'a Path,
    /// Network identity injected when `ip-env = true`.
    pub network_identity: NetworkIdentity,
    /// Optional host online CPUs override (for deterministic tests); `None` detects host CPUs.
    pub host_cpus: Option<BTreeSet<u32>>,
    /// Per-container nofile policy (defaults to `NofilePolicy::default()`).
    pub nofile_policy: NofilePolicy,
}

/// Detect online host CPUs. On Linux, parses `/sys/devices/system/cpu/online`,
/// falling back to `std::thread::available_parallelism()`.
pub fn detect_host_cpus() -> BTreeSet<u32> {
    #[cfg(target_os = "linux")]
    if let Ok(text) = std::fs::read_to_string("/sys/devices/system/cpu/online") {
        if let Ok(cpus) = parse_cpuset(text.trim()) {
            if !cpus.is_empty() {
                return cpus;
            }
        }
    }
    let count = std::thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(1);
    (0..count).collect()
}

/// Compile a `WorkloadPlan` from either a `WorkloadConfig` or a compiled `Manifest`.
pub fn build_workload_plan(
    source: WorkloadSource<'_>,
    ctx: &PlanContext<'_>,
) -> Result<WorkloadPlan> {
    let host_cpus = ctx.host_cpus.clone().unwrap_or_else(detect_host_cpus);

    match source {
        WorkloadSource::Config(config) => build_from_config(config, ctx, &host_cpus),
        WorkloadSource::Manifest(manifest) => build_from_manifest(manifest, ctx, &host_cpus),
    }
}

fn build_from_config(
    config: &WorkloadConfig,
    ctx: &PlanContext<'_>,
    host_cpus: &BTreeSet<u32>,
) -> Result<WorkloadPlan> {
    validate_startup_format(config.format)?;
    crate::environment::validate_features(config)?;

    let mut service_envs =
        crate::environment::load_without_ip_env(config, ctx.workload_dir, ctx.env_allowlists_path)?;

    let mut services = Vec::with_capacity(1 + config.dependencies.len());

    // Main service
    let main_service_name = config.workload.name.clone();
    let main_env = finalize_service_env(
        service_envs.remove(&main_service_name).unwrap_or_default(),
        &main_service_name,
        config.workload.ip_env,
        &ctx.network_identity,
    );
    services.push(compile_config_service(
        ConfigServiceInput {
            workload_name: ctx.workload_name,
            service_name: &main_service_name,
            compose_service: ctx.workload_name.to_string(),
            container_name: container_name(ctx.workload_name, ctx.workload_name),
            is_main: true,
            format: config.format,
            image: &config.workload.image,
            command: config.workload.command.as_ref(),
            entrypoint: config.workload.entrypoint.as_ref(),
            restart: &config.workload.restart,
            environment: main_env,
            ip_env: config.workload.ip_env,
            atakit_portal: config.workload.atakit_portal,
            ports: &config.workload.ports,
            depends_on: &config.workload.depends_on,
            nofile: config.workload.nofile,
            shm_size: config.workload.shm_size,
            cpuset: config.workload.cpuset.as_deref(),
            cpuset_policy: config.workload.cpuset_policy.as_ref(),
            gpu: config.workload.gpu.unwrap_or(false),
            cap_add: &config.workload.cap_add,
            cap_drop: &config.workload.cap_drop,
            storage: &config.workload.storage,
            measured_data: &config.workload.measured_data,
            unmeasured_data: &config.workload.unmeasured_data,
            package_measured: config.measured_data_paths(),
            package_unmeasured: config.unmeasured_data_paths(),
        },
        ctx,
        host_cpus,
    )?);

    // Dependencies (BTreeMap iteration is deterministic)
    for (dep_name, dep) in &config.dependencies {
        let dep_env = finalize_service_env(
            service_envs.remove(dep_name).unwrap_or_default(),
            dep_name,
            dep.ip_env,
            &ctx.network_identity,
        );
        services.push(compile_config_service(
            ConfigServiceInput {
                workload_name: ctx.workload_name,
                service_name: dep_name,
                compose_service: format!("{}-{dep_name}", ctx.workload_name),
                container_name: container_name(ctx.workload_name, dep_name),
                is_main: false,
                format: config.format,
                image: &dep.image,
                command: dep.command.as_ref(),
                entrypoint: dep.entrypoint.as_ref(),
                restart: &dep.restart,
                environment: dep_env,
                ip_env: dep.ip_env,
                atakit_portal: dep.atakit_portal,
                ports: &dep.ports,
                depends_on: &dep.depends_on,
                nofile: dep.nofile,
                shm_size: dep.shm_size,
                cpuset: dep.cpuset.as_deref(),
                cpuset_policy: dep.cpuset_policy.as_ref(),
                gpu: dep.gpu.unwrap_or(false),
                cap_add: &dep.cap_add,
                cap_drop: &dep.cap_drop,
                storage: &dep.storage,
                measured_data: &dep.measured_data,
                unmeasured_data: &dep.unmeasured_data,
                package_measured: config.measured_data_paths(),
                package_unmeasured: config.unmeasured_data_paths(),
            },
            ctx,
            host_cpus,
        )?);
    }

    Ok(WorkloadPlan {
        baby_bridge: config
            .baby_container
            .iter()
            .flat_map(|b| b.slots.values())
            .any(|slot| {
                slot.network == Some(atakit_core::workload_manifest::BabyNetwork::Workload)
            }),
        shared_dirs: config.shared_dirs.clone().unwrap_or_default(),
        workload_name: ctx.workload_name.to_string(),
        version: config.workload.version.clone(),
        format: config.format,
        services,
    })
}

struct ConfigServiceInput<'a> {
    workload_name: &'a str,
    service_name: &'a str,
    compose_service: String,
    container_name: String,
    is_main: bool,
    format: u32,
    image: &'a ImageSource,
    command: Option<&'a StringOrArray>,
    entrypoint: Option<&'a StringOrArray>,
    restart: &'a str,
    environment: BTreeMap<String, String>,
    ip_env: bool,
    atakit_portal: bool,
    ports: &'a [String],
    depends_on: &'a [String],
    nofile: Option<u64>,
    shm_size: Option<u64>,
    cpuset: Option<&'a str>,
    cpuset_policy: Option<&'a CpusetRules>,
    gpu: bool,
    cap_add: &'a [String],
    cap_drop: &'a [String],
    storage: &'a BTreeMap<String, ServiceStorageSection>,
    measured_data: &'a DataMount,
    unmeasured_data: &'a DataMount,
    package_measured: &'a [String],
    package_unmeasured: &'a [String],
}

fn compile_config_service(
    input: ConfigServiceInput<'_>,
    ctx: &PlanContext<'_>,
    host_cpus: &BTreeSet<u32>,
) -> Result<ServicePlan> {
    let image = resolve_config_image(input.service_name, input.image, ctx)?;
    let nofile = ctx
        .nofile_policy
        .resolve(input.nofile)
        .map_err(|e| anyhow::anyhow!("service `{}`: {e}", input.service_name))?;
    let cpu = resolve_service_cpu(
        input.service_name,
        input.cpuset,
        input.cpuset_policy,
        host_cpus,
    )?;
    let portal_socket =
        resolve_portal_socket(input.atakit_portal, input.is_main, input.service_name, ctx);
    let storage_mounts = resolve_config_storage_mounts(
        input.service_name,
        input.format,
        input.storage,
        ctx.storage_root,
    )?;
    let measured_mounts = resolve_config_data_mounts(
        input.measured_data,
        input.package_measured,
        ctx.measured_data_dir,
        "/atakit-portal/measured-data",
        true,
    )?;
    let unmeasured_mounts = resolve_config_data_mounts(
        input.unmeasured_data,
        input.package_unmeasured,
        ctx.unmeasured_data_dir,
        "/atakit-portal/unmeasured-data",
        false,
    )?;

    Ok(ServicePlan {
        workload_name: input.workload_name.to_string(),
        service_name: input.service_name.to_string(),
        compose_service: input.compose_service,
        container_name: input.container_name,
        is_main: input.is_main,
        image,
        command: input.command.map(CommandPlan::from),
        entrypoint: input.entrypoint.map(CommandPlan::from),
        restart: input.restart.to_string(),
        environment: input.environment,
        ip_env: input.ip_env,
        atakit_portal: input.atakit_portal,
        portal_socket,
        ports: input.ports.to_vec(),
        depends_on: input.depends_on.to_vec(),
        nofile,
        shm_size: input.shm_size.context("missing shm-size")?,
        cpu,
        gpu: input.gpu,
        cap_add: sorted_unique(input.cap_add),
        cap_drop: sorted_unique(input.cap_drop),
        storage_mounts,
        measured_mounts,
        unmeasured_mounts,
    })
}

fn build_from_manifest(
    manifest: &Manifest,
    ctx: &PlanContext<'_>,
    host_cpus: &BTreeSet<u32>,
) -> Result<WorkloadPlan> {
    validate_startup_format(manifest.meta.format)?;
    manifest
        .validate_container_settings()
        .map_err(anyhow::Error::msg)?;

    let all_measured: Vec<String> = manifest
        .hashes
        .keys()
        .filter(|k| k.starts_with("measured-data/"))
        .cloned()
        .collect();
    let all_unmeasured: Vec<String> = manifest.unmeasured_data.iter().cloned().collect();

    let dep_count = manifest
        .config
        .dependencies
        .as_ref()
        .map_or(0, BTreeMap::len);
    let mut services = Vec::with_capacity(1 + dep_count);

    // Main service
    let main_name = manifest.meta.name.clone();
    services.push(compile_manifest_service(
        ManifestServiceInput {
            workload_name: ctx.workload_name,
            service_name: &main_name,
            compose_service: ctx.workload_name.to_string(),
            container_name: container_name(ctx.workload_name, ctx.workload_name),
            is_main: true,
            format: manifest.meta.format,
            image: &manifest.config.image,
            command: manifest.config.command.as_ref(),
            entrypoint: manifest.config.entrypoint.as_ref(),
            restart: &manifest.config.restart,
            measured_env: &manifest.config.environment,
            unmeasured_env_files: &manifest.config.unmeasured_env_files,
            unmeasured_allowlists: &manifest.unmeasured_env_files,
            ip_env: manifest.config.ip_env,
            atakit_portal: manifest.config.atakit_portal,
            ports: &manifest.config.ports,
            depends_on: &manifest.config.depends_on,
            nofile: manifest.config.nofile,
            shm_size: manifest.config.shm_size,
            cpuset: manifest.config.cpuset.as_deref(),
            cpuset_policy: manifest.config.cpuset_policy.as_ref(),
            gpu: manifest.config.gpu.unwrap_or(false),
            cap_add: &manifest.config.cap_add,
            cap_drop: &manifest.config.cap_drop,
            storage: &manifest.config.storage,
            measured_data: &manifest.config.measured_data,
            unmeasured_data: &manifest.config.unmeasured_data,
            all_measured: &all_measured,
            all_unmeasured: &all_unmeasured,
            manifest,
        },
        ctx,
        host_cpus,
    )?);

    // Dependencies
    if let Some(deps) = &manifest.config.dependencies {
        for (dep_name, dep) in deps {
            services.push(compile_manifest_service(
                ManifestServiceInput {
                    workload_name: ctx.workload_name,
                    service_name: dep_name,
                    compose_service: format!("{}-{dep_name}", ctx.workload_name),
                    container_name: container_name(ctx.workload_name, dep_name),
                    is_main: false,
                    format: manifest.meta.format,
                    image: &dep.image,
                    command: dep.command.as_ref(),
                    entrypoint: dep.entrypoint.as_ref(),
                    restart: &dep.restart,
                    measured_env: &dep.environment,
                    unmeasured_env_files: &dep.unmeasured_env_files,
                    unmeasured_allowlists: &manifest.unmeasured_env_files,
                    ip_env: dep.ip_env,
                    atakit_portal: dep.atakit_portal,
                    ports: &dep.ports,
                    depends_on: &dep.depends_on,
                    nofile: dep.nofile,
                    shm_size: dep.shm_size,
                    cpuset: dep.cpuset.as_deref(),
                    cpuset_policy: dep.cpuset_policy.as_ref(),
                    gpu: dep.gpu.unwrap_or(false),
                    cap_add: &dep.cap_add,
                    cap_drop: &dep.cap_drop,
                    storage: &dep.storage,
                    measured_data: &dep.measured_data,
                    unmeasured_data: &dep.unmeasured_data,
                    all_measured: &all_measured,
                    all_unmeasured: &all_unmeasured,
                    manifest,
                },
                ctx,
                host_cpus,
            )?);
        }
    }

    Ok(WorkloadPlan {
        baby_bridge: manifest.config.baby_container.slots.values().any(|slot| {
            slot.network == Some(atakit_core::workload_manifest::BabyNetwork::Workload)
        }),
        shared_dirs: manifest.shared_dirs.clone().unwrap_or_default(),
        workload_name: ctx.workload_name.to_string(),
        version: manifest.meta.version.clone(),
        format: manifest.meta.format,
        services,
    })
}

struct ManifestServiceInput<'a> {
    workload_name: &'a str,
    service_name: &'a str,
    compose_service: String,
    container_name: String,
    is_main: bool,
    format: u32,
    image: &'a str,
    command: Option<&'a StringOrArrayOut>,
    entrypoint: Option<&'a StringOrArrayOut>,
    restart: &'a str,
    measured_env: &'a BTreeMap<String, String>,
    unmeasured_env_files: &'a [String],
    unmeasured_allowlists: &'a BTreeMap<String, Vec<String>>,
    ip_env: bool,
    atakit_portal: bool,
    ports: &'a [String],
    depends_on: &'a [String],
    nofile: Option<u64>,
    shm_size: Option<u64>,
    cpuset: Option<&'a str>,
    cpuset_policy: Option<&'a CpusetRules>,
    gpu: bool,
    cap_add: &'a [String],
    cap_drop: &'a [String],
    storage: &'a BTreeMap<String, ManifestServiceStorage>,
    measured_data: &'a ManifestDataMount,
    unmeasured_data: &'a ManifestDataMount,
    all_measured: &'a [String],
    all_unmeasured: &'a [String],
    manifest: &'a Manifest,
}

fn compile_manifest_service(
    input: ManifestServiceInput<'_>,
    ctx: &PlanContext<'_>,
    host_cpus: &BTreeSet<u32>,
) -> Result<ServicePlan> {
    let image = resolve_manifest_image(input.service_name, input.image, input.manifest, ctx)?;
    let nofile = ctx
        .nofile_policy
        .resolve(input.nofile)
        .map_err(|e| anyhow::anyhow!("service `{}`: {e}", input.service_name))?;
    let cpu = resolve_service_cpu(
        input.service_name,
        input.cpuset,
        input.cpuset_policy,
        host_cpus,
    )?;
    let portal_socket =
        resolve_portal_socket(input.atakit_portal, input.is_main, input.service_name, ctx);

    let mut env = resolve_manifest_unmeasured_env(
        ctx.unmeasured_data_dir,
        input.unmeasured_env_files,
        input.unmeasured_allowlists,
    )?;
    // Measured manifest environment wins over unmeasured env files.
    env.extend(input.measured_env.clone());
    let env = finalize_service_env(env, input.service_name, input.ip_env, &ctx.network_identity);

    let storage_mounts = resolve_manifest_storage_mounts(
        input.service_name,
        input.format,
        input.storage,
        ctx.storage_root,
    )?;
    let measured_mounts = resolve_manifest_data_mounts(
        input.measured_data,
        input.all_measured,
        ctx.measured_data_dir,
        "measured-data/",
        "/atakit-portal/measured-data",
        true,
    )?;
    let unmeasured_mounts = resolve_manifest_data_mounts(
        input.unmeasured_data,
        input.all_unmeasured,
        ctx.unmeasured_data_dir,
        "unmeasured-data/",
        "/atakit-portal/unmeasured-data",
        false,
    )?;

    Ok(ServicePlan {
        workload_name: input.workload_name.to_string(),
        service_name: input.service_name.to_string(),
        compose_service: input.compose_service,
        container_name: input.container_name,
        is_main: input.is_main,
        image,
        command: input.command.map(CommandPlan::from),
        entrypoint: input.entrypoint.map(CommandPlan::from),
        restart: input.restart.to_string(),
        environment: env,
        ip_env: input.ip_env,
        atakit_portal: input.atakit_portal,
        portal_socket,
        ports: input.ports.to_vec(),
        depends_on: input.depends_on.to_vec(),
        nofile,
        shm_size: input.shm_size.context("missing shm-size")?,
        cpu,
        gpu: input.gpu,
        cap_add: sorted_unique(input.cap_add),
        cap_drop: sorted_unique(input.cap_drop),
        storage_mounts,
        measured_mounts,
        unmeasured_mounts,
    })
}

fn finalize_service_env(
    mut env: BTreeMap<String, String>,
    service_name: &str,
    ip_env: bool,
    network_identity: &NetworkIdentity,
) -> BTreeMap<String, String> {
    if ip_env {
        inject_ip_env(&mut env, service_name, network_identity);
    }
    env
}

fn resolve_manifest_unmeasured_env(
    unmeasured_data_dir: &Path,
    entries: &[String],
    allowlists: &BTreeMap<String, Vec<String>>,
) -> Result<BTreeMap<String, String>> {
    let mut merged = BTreeMap::new();
    for entry in entries {
        let allowed = allowlists.get(entry).with_context(|| {
            format!("unmeasured env file {entry:?} has no measured name allowlist")
        })?;
        let rel = entry.strip_prefix("unmeasured-data/").with_context(|| {
            format!("unmeasured env file {entry:?} must start with \"unmeasured-data/\"")
        })?;
        let Some(path) = contained_optional_path(unmeasured_data_dir, rel)? else {
            continue;
        };
        let bytes = std::fs::read(&path)
            .with_context(|| format!("read unmeasured env file {}", path.display()))?;
        let values = atakit_core::unmeasured_data::parse_env(&bytes, allowed)
            .map_err(|e| anyhow::anyhow!("env file {}: {e}", path.display()))?;
        merged.extend(values);
    }
    Ok(merged)
}

fn resolve_config_image(
    service_name: &str,
    source: &ImageSource,
    ctx: &PlanContext<'_>,
) -> Result<ImagePlan> {
    if let Some(tag) = ctx.loaded_images.and_then(|m| m.get(service_name)) {
        return Ok(ImagePlan::LoadedTag(tag.clone()));
    }
    match source {
        ImageSource::Registry(reference) => Ok(ImagePlan::Registry(reference.clone())),
        ImageSource::Build {
            build,
            containerfile,
            args,
        } => {
            if build.trim().is_empty() {
                bail!("service `{service_name}`: image.build context cannot be empty");
            }
            let context = ctx.workload_dir.join(build);
            // Resolve `containerfile` relative to `build.context`, NOT `workload_dir`,
            // matching `atakit-workload` image builder semantics, normalizing redundant `.` segments.
            let dockerfile = containerfile.as_ref().map(|file| {
                let raw = context.join(file);
                let mut clean = PathBuf::new();
                for comp in raw.components() {
                    if !matches!(comp, std::path::Component::CurDir) {
                        clean.push(comp.as_os_str());
                    }
                }
                clean
            });
            Ok(ImagePlan::Build {
                context,
                dockerfile,
                args: args.clone(),
            })
        }
        ImageSource::File { file } => {
            bail!(
                "service `{service_name}`: Compose needs a registry image, build source, or loaded image tag; load `{file}` and provide a tag first"
            );
        }
    }
}

fn resolve_manifest_image(
    service_name: &str,
    _manifest_image: &str,
    manifest: &Manifest,
    ctx: &PlanContext<'_>,
) -> Result<ImagePlan> {
    let meta = manifest.images.get(service_name).with_context(|| {
        format!(
            "service `{service_name}` is missing a verified image entry in manifest.images; refusing unverified registry fallback"
        )
    })?;
    if meta.image_id.trim().is_empty() {
        bail!("service `{service_name}` has an empty image_id in manifest.images");
    }
    if let Some(tag) = ctx.loaded_images.and_then(|m| m.get(service_name)) {
        return Ok(ImagePlan::LoadedTag(tag.clone()));
    }
    Ok(ImagePlan::LoadedTag(meta.image_id.clone()))
}

fn resolve_portal_socket(
    atakit_portal: bool,
    is_main: bool,
    service_name: &str,
    ctx: &PlanContext<'_>,
) -> Option<PathBuf> {
    if !atakit_portal {
        return None;
    }
    ctx.service_sockets
        .get(service_name)
        .cloned()
        .or_else(|| is_main.then(|| ctx.portal_socket.to_path_buf()))
}

fn resolve_service_cpu(
    service_name: &str,
    fixed: Option<&str>,
    policy: Option<&CpusetRules>,
    host_cpus: &BTreeSet<u32>,
) -> Result<CpuPlan> {
    let resolved = resolve_cpuset(fixed, policy, None)
        .map_err(|e| anyhow::anyhow!("service `{service_name}`: {e}"))?;
    let Some(canonical) = resolved else {
        return Ok(CpuPlan {
            cpuset: None,
            required: false,
        });
    };
    let required = policy.is_none_or(|r| r.required);
    let requested =
        parse_cpuset(&canonical).map_err(|e| anyhow::anyhow!("service `{service_name}`: {e}"))?;
    if !requested.is_subset(host_cpus) {
        if required {
            let available = host_cpus
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(",");
            bail!(
                "service `{service_name}`: requested cpuset {canonical:?} requires CPUs unavailable on this host (available: {available:?})"
            );
        }
        eprintln!(
            "warning: service `{service_name}`: requested cpuset {canonical:?} includes CPUs unavailable on this host; skipping cpuset"
        );
        return Ok(CpuPlan {
            cpuset: None,
            required: false,
        });
    }
    Ok(CpuPlan {
        cpuset: Some(canonical_cpuset(&canonical).map_err(anyhow::Error::msg)?),
        required,
    })
}

fn resolve_config_storage_mounts(
    service_name: &str,
    format: u32,
    storage: &BTreeMap<String, ServiceStorageSection>,
    storage_root: &Path,
) -> Result<Vec<StorageMountPlan>> {
    let mut mounts = Vec::with_capacity(storage.len());
    for (name, section) in storage {
        let access = StorageAccessRights::resolve(
            format,
            &section.access,
            section.read_only,
            section.executable,
        )
        .with_context(|| format!("service `{service_name}` storage `{name}`"))?;
        if let Some(shared_dir) = &section.shared_dir {
            mounts.push(StorageMountPlan {
                shared_dir: Some(shared_dir.clone()),
                name: name.clone(),
                disk: String::new(),
                base_path: String::new(),
                source: PathBuf::new(),
                target: section.mount_path.clone(),
                access,
            });
            continue;
        }
        mounts.push(build_storage_mount_plan(
            service_name,
            name,
            &section.disk,
            &section.base_path,
            &section.mount_path,
            access,
            storage_root,
        )?);
    }
    Ok(mounts)
}

fn resolve_manifest_storage_mounts(
    service_name: &str,
    format: u32,
    storage: &BTreeMap<String, ManifestServiceStorage>,
    storage_root: &Path,
) -> Result<Vec<StorageMountPlan>> {
    let mut mounts = Vec::with_capacity(storage.len());
    for (name, section) in storage {
        let access = StorageAccessRights::resolve(
            format,
            &section.access,
            section.read_only,
            section.executable,
        )
        .with_context(|| format!("service `{service_name}` storage `{name}`"))?;
        if let Some(shared_dir) = &section.shared_dir {
            mounts.push(StorageMountPlan {
                shared_dir: Some(shared_dir.clone()),
                name: name.clone(),
                disk: String::new(),
                base_path: String::new(),
                source: PathBuf::new(),
                target: section.mount_path.clone(),
                access,
            });
            continue;
        }
        mounts.push(build_storage_mount_plan(
            service_name,
            name,
            &section.disk,
            &section.base_path,
            &section.mount_path,
            access,
            storage_root,
        )?);
    }
    Ok(mounts)
}

fn build_storage_mount_plan(
    service_name: &str,
    mount_name: &str,
    disk: &str,
    base_path: &str,
    mount_path: &str,
    access: StorageAccessRights,
    storage_root: &Path,
) -> Result<StorageMountPlan> {
    if disk.is_empty()
        || disk.contains('/')
        || disk.contains('\\')
        || disk.contains('\0')
        || disk == "."
        || disk == ".."
    {
        bail!(
            "service `{service_name}` storage `{mount_name}`: invalid storage disk name {disk:?}"
        );
    }
    if base_path.split('/').any(|s| s == "..") {
        bail!("service `{service_name}` storage `{mount_name}`: storage base-path traversal");
    }
    let target_path = Path::new(mount_path);
    if !target_path.is_absolute()
        || target_path
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    {
        bail!(
            "service `{service_name}` storage `{mount_name}`: mount-path must be absolute without '..'"
        );
    }
    let source = storage_root
        .join(disk)
        .join(base_path.trim_start_matches('/'));
    Ok(StorageMountPlan {
        shared_dir: None,
        name: mount_name.to_string(),
        disk: disk.to_string(),
        base_path: base_path.to_string(),
        source,
        target: mount_path.to_string(),
        access,
    })
}

fn resolve_config_data_mounts(
    mount: &DataMount,
    package_paths: &[String],
    host_base: &Path,
    container_base: &str,
    required: bool,
) -> Result<Vec<DataMountPlan>> {
    let logical_paths: Vec<&str> = match mount {
        DataMount::Bool(false) => return Ok(Vec::new()),
        DataMount::Bool(true) => package_paths.iter().map(String::as_str).collect(),
        DataMount::Paths(paths) => paths.iter().map(String::as_str).collect(),
    };
    let mut mounts = Vec::new();
    for logical in logical_paths {
        let rel = validate_relative_data_path(logical.trim_start_matches('/'))?;
        let source = host_base.join(&rel);
        if let Some(resolved) = check_data_source(host_base, &source, required)? {
            mounts.push(DataMountPlan {
                source: resolved,
                target: format!("{container_base}/{rel}"),
            });
        }
    }
    Ok(mounts)
}

fn resolve_manifest_data_mounts(
    mount: &ManifestDataMount,
    all_paths: &[String],
    host_base: &Path,
    manifest_prefix: &str,
    container_base: &str,
    required: bool,
) -> Result<Vec<DataMountPlan>> {
    let entries: Vec<&str> = match mount {
        ManifestDataMount::All(false) => return Ok(Vec::new()),
        ManifestDataMount::All(true) => all_paths.iter().map(String::as_str).collect(),
        ManifestDataMount::Paths(paths) => paths.iter().map(String::as_str).collect(),
    };
    let mut mounts = Vec::new();
    for entry in entries {
        let stripped = entry
            .strip_prefix(manifest_prefix)
            .unwrap_or_else(|| entry.trim_start_matches('/'));
        let rel = validate_relative_data_path(stripped)?;
        let source = host_base.join(&rel);
        if let Some(resolved) = check_data_source(host_base, &source, required)? {
            mounts.push(DataMountPlan {
                source: resolved,
                target: format!("{container_base}/{rel}"),
            });
        }
    }
    Ok(mounts)
}

fn validate_relative_data_path(rel: &str) -> Result<String> {
    let path = Path::new(rel);
    if rel.is_empty()
        || path
            .components()
            .any(|c| !matches!(c, Component::Normal(_)))
    {
        bail!("data path traversal: {rel:?}");
    }
    Ok(rel.to_string())
}

fn check_data_source(host_base: &Path, source: &Path, required: bool) -> Result<Option<PathBuf>> {
    if !source.exists() {
        if required {
            bail!("missing service data {}", source.display());
        }
        return Ok(None);
    }
    let canonical_base = host_base.canonicalize()?;
    let canonical_source = source.canonicalize()?;
    if !canonical_source.starts_with(&canonical_base) {
        bail!(
            "data mount {} escapes root {}",
            source.display(),
            host_base.display()
        );
    }
    Ok(Some(source.to_path_buf()))
}

fn contained_optional_path(root: &Path, rel: &str) -> Result<Option<PathBuf>> {
    let rel = validate_relative_data_path(rel.trim_start_matches('/'))?;
    let path = root.join(&rel);
    let resolved = match path.canonicalize() {
        Ok(p) => p,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("resolve {}", path.display())),
    };
    let canonical_root = root.canonicalize()?;
    if !resolved.starts_with(&canonical_root) || !resolved.is_file() {
        bail!(
            "unmeasured env file {rel:?} must be a regular file inside {}",
            root.display()
        );
    }
    Ok(Some(resolved))
}

fn sorted_unique(items: &[String]) -> Vec<String> {
    let mut out = items.to_vec();
    out.sort();
    out.dedup();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_hash_matches_compose_for_dotted_data_dir() {
        let root = tempfile::tempdir().unwrap();
        let runtime = root.path().join("./data/emulator/example");
        std::fs::create_dir_all(&runtime).unwrap();
        let canonical = runtime.canonicalize().unwrap();
        assert_eq!(
            runtime_hash(&runtime).unwrap(),
            runtime_hash(&canonical).unwrap()
        );
        assert!(runtime_hash(&runtime.join("missing")).is_err());
    }

    fn test_cpus(range: std::ops::RangeInclusive<u32>) -> BTreeSet<u32> {
        range.collect()
    }

    #[test]
    fn container_name_is_deterministic_for_main_and_dependency() {
        assert_eq!(container_name("signer", "signer"), "atakit-emu-signer");
        assert_eq!(container_name("signer", "redis"), "atakit-emu-signer-redis");
    }

    #[test]
    fn validate_startup_format_enforces_format_18() {
        assert!(validate_startup_format(18).is_ok());
        for old in [7, 11, 14, 16, 17, 19] {
            let err = validate_startup_format(old).unwrap_err().to_string();
            assert!(err.contains("format 18"), "{err}");
            assert!(err.contains(&format!("got format {old}")), "{err}");
        }
    }

    #[test]
    fn storage_access_rights_never_widens_read_only_access() {
        let ro =
            StorageAccessRights::resolve(17, &Some(vec![StorageAccess::Read]), None, None).unwrap();
        assert!(ro.read);
        assert!(!ro.write);
        assert!(!ro.execute);
        assert!(ro.read_only());

        let rw = StorageAccessRights::resolve(
            17,
            &Some(vec![StorageAccess::Read, StorageAccess::Write]),
            None,
            None,
        )
        .unwrap();
        assert!(rw.read);
        assert!(rw.write);
        assert!(!rw.execute);
        assert!(!rw.read_only());

        let rwx = StorageAccessRights::resolve(
            17,
            &Some(vec![
                StorageAccess::Read,
                StorageAccess::Write,
                StorageAccess::Execute,
            ]),
            None,
            None,
        )
        .unwrap();
        assert!(rwx.write && rwx.execute);

        // Format 14+ rejects legacy read_only/executable and missing access
        assert!(StorageAccessRights::resolve(17, &None, Some(true), None).is_err());
        assert!(StorageAccessRights::resolve(17, &None, None, None).is_err());

        // Legacy format < 14 still resolves legacy read_only/executable
        let legacy_ro = StorageAccessRights::resolve(13, &None, Some(true), Some(false)).unwrap();
        assert!(legacy_ro.read_only());
        assert!(!legacy_ro.execute);
        let legacy_rw_exec =
            StorageAccessRights::resolve(13, &None, Some(false), Some(true)).unwrap();
        assert!(!legacy_rw_exec.read_only());
        assert!(legacy_rw_exec.execute);
    }

    #[test]
    fn build_plan_from_config_resolves_parity_fields_and_dockerfile_relative_to_context() {
        let tmp = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let dir = tmp.path();
        std::fs::create_dir_all(dir.join("measured-data")).unwrap();
        std::fs::write(dir.join("measured-data/cfg.json"), "{}").unwrap();
        std::fs::create_dir_all(dir.join("unmeasured-data")).unwrap();
        std::fs::write(dir.join("unmeasured-data/present.txt"), "ok").unwrap();

        let toml = r#"
format = 18
[package]
measured-data = ["/cfg.json"]
unmeasured-data = ["/present.txt", "/missing-optional.txt"]

[workload]
name = "app"
version = "1.0.0"
base-image-mode = "whitelist"
image = { build = "services/app", containerfile = "Containerfile.prod", args = { MODE = "dev" } }
gpu = true
nofile = 65536
cpuset = "0-1"
cap-add = ["NET_RAW", "NET_ADMIN"]
cap-drop = ["MKNOD"]
atakit-portal = true
ip-env = true
measured-data = true
unmeasured-data = true
[workload.environment]
ATAKIT_PUBLIC_IP = "9.9.9.9"
CUSTOM = "val"
[workload.storage.ro_data]
disk = "main"
base-path = "/sub"
mount-path = "/ro"
access = ["read"]

[dependencies.worker]
image = "worker:1"
gpu = false
atakit-portal = true
[dependencies.worker.storage.rw_data]
disk = "main"
base-path = "/work"
mount-path = "/work"
access = ["read", "write"]

[disks.main]
size = "1GB"
encryption = { unlock_method = [], bind = [] }
"#;
        let cfg = WorkloadConfig::load_from_str(toml).unwrap();
        let main_sock = dir.join("main.sock");
        let worker_sock = dir.join("worker.sock");
        let sockets = BTreeMap::from([
            ("app".into(), main_sock.clone()),
            ("worker".into(), worker_sock.clone()),
        ]);
        let ctx = PlanContext {
            workload_name: "app",
            workload_dir: dir,
            measured_data_dir: &dir.join("measured-data"),
            unmeasured_data_dir: &dir.join("unmeasured-data"),
            storage_root: &dir.join("data/app"),
            env_allowlists_path: &dir.join("env-allowlists.json"),
            loaded_images: None,
            service_sockets: &sockets,
            portal_socket: &dir.join("fallback.sock"),
            network_identity: NetworkIdentity::loopback(),
            host_cpus: Some(test_cpus(0..=3)),
            nofile_policy: NofilePolicy::default(),
        };
        let plan = build_workload_plan(WorkloadSource::Config(&cfg), &ctx).unwrap();
        assert_eq!(plan.format, 18);
        assert_eq!(plan.services.len(), 2);

        let main = &plan.services[0];
        assert_eq!(main.container_name, "atakit-emu-app");
        assert_eq!(
            main.image,
            ImagePlan::Build {
                context: dir.join("services/app"),
                dockerfile: Some(dir.join("services/app/Containerfile.prod")),
                args: BTreeMap::from([("MODE".into(), "dev".into())]),
            }
        );
        assert_eq!(main.nofile, 65536);
        assert_eq!(main.cpu.cpuset.as_deref(), Some("0,1"));
        assert!(main.gpu);
        assert_eq!(main.cap_add, vec!["NET_ADMIN", "NET_RAW"]);
        assert_eq!(main.cap_drop, vec!["MKNOD"]);
        assert_eq!(main.environment["ATAKIT_PUBLIC_IP"], "127.0.0.1");
        assert_eq!(main.environment["ATAKIT_INTERNAL_IP"], "127.0.0.1");
        assert_eq!(main.portal_socket.as_ref(), Some(&main_sock));
        assert_eq!(main.storage_mounts.len(), 1);
        assert!(!main.storage_mounts[0].access.write);
        assert_eq!(main.measured_mounts.len(), 1);
        assert_eq!(
            main.measured_mounts[0].target,
            "/atakit-portal/measured-data/cfg.json"
        );
        // Missing unmeasured-data file is skipped cleanly
        assert_eq!(main.unmeasured_mounts.len(), 1);
        assert_eq!(
            main.unmeasured_mounts[0].target,
            "/atakit-portal/unmeasured-data/present.txt"
        );

        let worker = &plan.services[1];
        assert_eq!(worker.container_name, "atakit-emu-app-worker");
        assert!(!worker.gpu);
        assert_eq!(worker.nofile, atakit_core::nofile::DEFAULT_NOFILE);
        assert_eq!(worker.portal_socket.as_ref(), Some(&worker_sock));
        assert!(worker.storage_mounts[0].access.write);
    }

    #[test]
    fn cpuset_unavailable_fails_when_required_and_skips_when_optional() {
        let tmp = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let dir = tmp.path();
        let make_cfg = |policy: &str| {
            WorkloadConfig::load_from_str(&format!(
                "format = 18\n[workload]\nname = 'app'\nversion = '1'\nbase-image-mode = 'whitelist'\nimage = 'example:1'\ngpu = false\ncpuset = '0-7'\n{policy}\n"
            ))
            .unwrap()
        };
        let sockets = BTreeMap::new();
        let ctx = PlanContext {
            workload_name: "app",
            workload_dir: dir,
            measured_data_dir: &dir.join("measured-data"),
            unmeasured_data_dir: &dir.join("unmeasured-data"),
            storage_root: &dir.join("data/app"),
            env_allowlists_path: &dir.join("env-allowlists.json"),
            loaded_images: None,
            service_sockets: &sockets,
            portal_socket: &dir.join("portal.sock"),
            network_identity: NetworkIdentity::loopback(),
            host_cpus: Some(test_cpus(0..=3)),
            nofile_policy: NofilePolicy::default(),
        };

        // Required (default when omitted or explicit required = true) -> error
        assert!(build_workload_plan(WorkloadSource::Config(&make_cfg("")), &ctx).is_err());
        assert!(build_workload_plan(
            WorkloadSource::Config(&make_cfg("cpuset-policy = { required = true }")),
            &ctx
        )
        .is_err());

        // Optional (required = false) -> warns and skips cpuset
        let plan = build_workload_plan(
            WorkloadSource::Config(&make_cfg("cpuset-policy = { required = false }")),
            &ctx,
        )
        .unwrap();
        assert_eq!(plan.services[0].cpu.cpuset, None);
        assert!(!plan.services[0].cpu.required);
    }

    #[test]
    fn build_plan_from_manifest_supports_loaded_images_and_unmeasured_env() {
        let tmp = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let dir = tmp.path();
        std::fs::create_dir_all(dir.join("unmeasured-data")).unwrap();
        std::fs::write(
            dir.join("unmeasured-data/runtime.env"),
            "RUNTIME_KEY=from-file\n",
        )
        .unwrap();

        let manifest_json = serde_json::json!({
            "meta": {
                "format": 18,
                "publisher": "0x0000000000000000000000000000000000000000000000000000000000000001",
                "name": "svc",
                "version": "2.0.0"
            },
            "config": {
                "image": "svc:2",
                "base-image-mode": "any",
                "ports": ["8080:80"],
                "depends_on": [],
                "restart": "unless-stopped",
                "atakit-portal": true,
                "gid-group": "svc",
                "environment": { "MEASURED": "yes" },
                "unmeasured-env-files": ["unmeasured-data/runtime.env"],
                "ip_env": true,
                "gpu": false,
                "shm-size": 67108864, "nofile": 32768,
                "cap-add": ["NET_ADMIN"],
                "cap-drop": [],
                "logging": { "driver": "none", "options": {}, "log-readers": [] },
                "workload-logs": false
            },
            "shared-dirs": {}, "disks": {},
            "hashes": {},
            "unmeasured-data": ["unmeasured-data/runtime.env"],
            "unmeasured-env-files": {
                "unmeasured-data/runtime.env": ["RUNTIME_KEY"]
            },
            "images": {
                "svc": {
                    "archive": "images/svc.tar",
                    "image-id": "sha256:abcdef"
                }
            }
        });
        let manifest: Manifest = serde_json::from_value(manifest_json).unwrap();
        let loaded = BTreeMap::from([("svc".into(), "atakit-loaded/svc:2".into())]);
        let sockets = BTreeMap::new();
        let ctx = PlanContext {
            workload_name: "svc",
            workload_dir: dir,
            measured_data_dir: &dir.join("measured-data"),
            unmeasured_data_dir: &dir.join("unmeasured-data"),
            storage_root: &dir.join("data/svc"),
            env_allowlists_path: &dir.join("unused.json"),
            loaded_images: Some(&loaded),
            service_sockets: &sockets,
            portal_socket: &dir.join("portal.sock"),
            network_identity: NetworkIdentity::loopback(),
            host_cpus: Some(test_cpus(0..=3)),
            nofile_policy: NofilePolicy::default(),
        };
        let plan = build_workload_plan(WorkloadSource::Manifest(&manifest), &ctx).unwrap();
        let svc = &plan.services[0];
        assert_eq!(
            svc.image,
            ImagePlan::LoadedTag("atakit-loaded/svc:2".into())
        );
        assert_eq!(svc.nofile, 32768);
        assert_eq!(svc.environment["RUNTIME_KEY"], "from-file");
        assert_eq!(svc.environment["MEASURED"], "yes");
        assert_eq!(svc.environment["ATAKIT_PUBLIC_IP"], "127.0.0.1");
        assert_eq!(svc.environment["ATAKIT_INTERNAL_IP"], "127.0.0.1");
        assert_eq!(
            svc.portal_socket.as_deref(),
            Some(dir.join("portal.sock").as_path())
        );
    }
}
