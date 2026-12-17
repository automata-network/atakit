//! Owned native daemon, private control protocol, per-service Portal sockets,
//! and paired backend/key checkpoints.
//!
//! Security invariant (S1): `LaunchSecrets` are accepted in memory (or over
//! inherited stdin for `emulator serve`) and are NEVER written to disk.

use std::{
    collections::BTreeMap,
    fs::OpenOptions,
    io::Write,
    os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use alloy_primitives::B256;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
    sync::{watch, RwLock},
};

use crate::{
    checkpoint::{
        validate_checkpoint, write_ownership_marker, BackendCheckpoint, Checkpoint, PreparedLaunch,
        CHECKPOINT_VERSION,
    },
    config::ResolvedWorkload,
    endpoints::{EndpointInfo, RegistrationMode, WorkloadEndpoint},
    fork::{AnvilFork, ForkOptions},
    lock::try_lock_exclusive,
    portal::{self, ApiState, PortalState, PublicStatus, ServiceSocketIdentity},
    session::{
        chain::{ChainBackend, RegistryContext, SessionEngine},
        local::LocalBackend,
        LaunchSecrets, SessionBackend, SessionSummary,
    },
};

pub fn private_dir(path: &Path) -> Result<()> {
    if path.as_os_str().is_empty() {
        bail!("empty runtime path");
    }
    let mut prefix = PathBuf::new();
    for c in path.components() {
        prefix.push(c);
        if let Ok(m) = std::fs::symlink_metadata(&prefix) {
            if m.file_type().is_symlink() {
                bail!("symlink directory is not allowed: {}", prefix.display());
            }
        }
    }
    std::fs::create_dir_all(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    Ok(())
}

pub fn write_private(path: &Path, value: &impl Serialize) -> Result<()> {
    write_private_bytes(path, &serde_json::to_vec_pretty(value)?)
}

/// Atomically writes private runtime data with owner-only permissions.
pub(crate) fn write_private_bytes(path: &Path, bytes: &[u8]) -> Result<()> {
    let temp = path.with_extension(format!("tmp-{}", std::process::id()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp)?;
    let result = (|| {
        file.write_all(bytes)?;
        file.sync_all()?;
        std::fs::rename(&temp, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    result
}

/// Persisted while holding the runtime lock; only exact, non-listening sockets may be recovered.
#[derive(Clone, Serialize, Deserialize)]
pub struct SocketOwnership {
    pub path: PathBuf,
    pub device: u64,
    pub inode: u64,
}

pub fn recover_stale_socket(record: &SocketOwnership) -> Result<bool> {
    let metadata = match std::fs::symlink_metadata(&record.path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    if !metadata.file_type().is_socket()
        || metadata.dev() != record.device
        || metadata.ino() != record.inode
    {
        return Ok(false);
    }
    match std::os::unix::net::UnixStream::connect(&record.path) {
        Ok(_) => return Ok(false),
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e.into()),
    }
    let current = std::fs::symlink_metadata(&record.path)?;
    if current.file_type().is_socket()
        && current.dev() == record.device
        && current.ino() == record.inode
    {
        std::fs::remove_file(&record.path)?;
        return Ok(true);
    }
    Ok(false)
}

pub struct OwnedSocket {
    pub listener: Option<UnixListener>,
    pub path: PathBuf,
    device: u64,
    inode: u64,
}

impl OwnedSocket {
    pub fn ownership(&self) -> SocketOwnership {
        SocketOwnership {
            path: self.path.clone(),
            device: self.device,
            inode: self.inode,
        }
    }

    pub fn bind(path: &Path) -> Result<Self> {
        if path.as_os_str().is_empty() {
            bail!("empty socket path");
        }
        // Inspect parents, but never change permissions on workload directories.
        for parent in path.ancestors().skip(1) {
            if std::fs::symlink_metadata(parent)?.file_type().is_symlink() {
                bail!("socket parent is a symlink");
            }
        }
        let listener = UnixListener::bind(path).with_context(|| {
            format!(
                "cannot bind {}; use --output-socket for another path",
                path.display()
            )
        })?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        let m = std::fs::symlink_metadata(path)?;
        Ok(Self {
            listener: Some(listener),
            path: path.into(),
            device: m.dev(),
            inode: m.ino(),
        })
    }
}

impl Drop for OwnedSocket {
    fn drop(&mut self) {
        if let Ok(m) = std::fs::symlink_metadata(&self.path) {
            if m.dev() == self.device && m.ino() == self.inode {
                let _ = std::fs::remove_file(&self.path);
            }
        }
    }
}

pub async fn control(dir: &Path, operation: &str, workload: Option<&str>) -> Result<Value> {
    control_with_payload(dir, operation, workload, None).await
}

pub async fn control_with_payload(
    dir: &Path,
    operation: &str,
    workload: Option<&str>,
    service: Option<&str>,
) -> Result<Value> {
    let endpoints: EndpointInfo =
        serde_json::from_slice(&std::fs::read(dir.join("endpoints.json"))?)?;
    let mut stream = UnixStream::connect(dir.join("control.sock"))
        .await
        .context("emulator is not running")?;
    let mut message = serde_json::to_vec(&json!({
        "environment_id": endpoints.environment_id,
        "operation": operation,
        "workload": workload,
        "service": service,
    }))?;
    message.push(b'\n');
    stream.write_all(&message).await?;
    let mut line = String::new();
    tokio::time::timeout(
        Duration::from_secs(180),
        BufReader::new(stream).read_line(&mut line),
    )
    .await??;
    let value: Value = serde_json::from_str(&line)?;
    if let Some(e) = value.get("error") {
        bail!("{}", e.as_str().unwrap_or("control failed"));
    }
    Ok(value)
}

fn validate_dependency_name(name: &str, main: &str, launch: &str) -> Result<()> {
    validate_service_name(name)?;
    if name == main || name == launch {
        bail!("dependency `{name}` cannot share the main workload service name or launch name");
    }
    Ok(())
}

fn validate_service_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
    {
        bail!("invalid service name `{name}`");
    }
    let mut components = Path::new(name).components();
    match (components.next(), components.next()) {
        (Some(std::path::Component::Normal(_)), None) => Ok(()),
        _ => bail!("invalid service name `{name}`"),
    }
}

fn hashes(workloads: &[ResolvedWorkload]) -> Result<BTreeMap<String, String>> {
    use sha2::{Digest, Sha256};
    workloads
        .iter()
        .map(|w| {
            Ok((w.name.clone(), {
                let measurement: [u8; 32] = if let Some(archive_path) = &w.archive_path {
                    let inspected = atakit_workload::inspect_workload_archive_file(archive_path)?;
                    let raw = inspected
                        .pcr23_sha256
                        .strip_prefix("0x")
                        .unwrap_or(&inspected.pcr23_sha256);
                    hex::decode(raw)?
                        .try_into()
                        .map_err(|_| anyhow::anyhow!("invalid archive PCR23 SHA-256"))?
                } else {
                    crate::inputs::measurement(&w.config_file, &w.workload_dir)?
                };
                if w.platform_profile.is_none() && w.measurement_variant.is_none() {
                    hex::encode(measurement)
                } else {
                    hex::encode(Sha256::digest(serde_json::to_vec(&(
                        measurement,
                        &w.platform_profile,
                        &w.measurement_variant,
                    ))?))
                }
            }))
        })
        .collect()
}

pub async fn engine(b: &AnvilFork, p: &PreparedLaunch) -> Result<SessionEngine> {
    let session_addr = p
        .session_registry
        .as_deref()
        .context("session_registry is required for chain-bound emulation")?;
    let r = RegistryContext::patch(&b.rpc, session_addr.parse()?, b.snapshot.chain_id).await?;
    if p.workload_registry
        .as_ref()
        .is_some_and(|a| a.parse().ok() != Some(r.workload))
        || p.base_image_registry
            .as_ref()
            .is_some_and(|a| a.parse().ok() != Some(r.base_image))
    {
        bail!("configured Registry addresses disagree with SessionRegistry getters");
    }
    SessionEngine::new(b.rpc.clone(), r).await
}

async fn save_checkpoint(
    dir: &Path,
    p: &PreparedLaunch,
    backend: &SessionBackend,
    config_hashes: &BTreeMap<String, String>,
) -> Result<()> {
    let state = match backend {
        SessionBackend::Local(l) => BackendCheckpoint::Local {
            sessions: l.sessions.clone(),
            disabled: l.disabled.clone(),
        },
        SessionBackend::Chain(c) => BackendCheckpoint::Chain {
            snapshot: c.fork.snapshot.clone(),
            dump: c.fork.dump().await?,
            sessions: c.sessions.clone(),
            disabled: c.disabled.clone(),
        },
    };
    write_private(
        &dir.join("checkpoint.json"),
        &Checkpoint {
            version: CHECKPOINT_VERSION,
            prepared: p.clone(),
            state,
            config_hashes: config_hashes.clone(),
        },
    )
}

pub async fn run_foreground(p: PreparedLaunch, secrets: LaunchSecrets) -> Result<()> {
    run_foreground_with_startup_lock(p, secrets, None).await
}

pub async fn run_foreground_with_startup_lock(
    p: PreparedLaunch,
    secrets: LaunchSecrets,
    startup_lock: Option<std::fs::File>,
) -> Result<()> {
    let dir = &p.launch.runtime_dir;
    private_dir(dir)?;
    write_ownership_marker(dir)?;
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(dir.join("runtime.lock"))?;
    try_lock_exclusive(&lock).context("another emulator owns this runtime directory")?;
    drop(startup_lock);

    let manifest = dir.join("sockets.private.json");
    if manifest.exists() {
        let records: Vec<SocketOwnership> = serde_json::from_slice(&std::fs::read(&manifest)?)?;
        for record in records {
            recover_stale_socket(&record)?;
        }
    }
    let workload_names: Vec<_> = p.launch.workloads.iter().map(|w| w.name.clone()).collect();
    for name in &workload_names {
        crate::config::validate_name(name)?;
    }
    write_private(&dir.join("workload-dirs.private.json"), &workload_names)?;
    let mut control_socket = OwnedSocket::bind(&dir.join("control.sock"))?;

    // Stage any `.atawl` archives and parse workload metadata once.
    enum LoadedWorkloadInput {
        Config(Box<atakit_workload::config::WorkloadConfig>),
        Archive {
            staged: Box<crate::images::StagedArchive>,
            manifest_path: PathBuf,
        },
    }
    let mut loaded_inputs: BTreeMap<String, LoadedWorkloadInput> = BTreeMap::new();
    let mut frozen = p.launch.workloads.clone();
    for w in &mut frozen {
        let target = dir.join(&w.name);
        private_dir(&target)?;
        if let Some(archive_path) = &w.archive_path {
            let archive_dir = target.join("archive");
            private_dir(&archive_dir)?;
            let staged = crate::images::stage_archive(archive_path, &archive_dir)?;
            crate::plan::validate_startup_format(staged.manifest.meta.format)?;
            staged
                .manifest
                .validate_container_settings()
                .map_err(anyhow::Error::msg)?;
            let manifest_path = archive_dir.join("manifest.json");
            loaded_inputs.insert(
                w.name.clone(),
                LoadedWorkloadInput::Archive {
                    staged: Box::new(staged),
                    manifest_path,
                },
            );
        } else {
            // Freeze once, before policy, measurement and Compose can diverge.
            let source = std::fs::read(&w.config_file)?;
            w.config_file = target.join("atakit-workload.toml");
            write_private_bytes(&w.config_file, &source)?;
            let config = atakit_workload::config::WorkloadConfig::from_file(&w.config_file)?;
            crate::environment::validate_features(&config)?;
            loaded_inputs.insert(
                w.name.clone(),
                LoadedWorkloadInput::Config(Box::new(config)),
            );
        }
    }

    // Bind one Unix socket per Portal-enabled service so each caller service has
    // its own immutable socket identity (fixing per-service authorization collapse).
    struct ServiceListenerBinding {
        identity: ServiceSocketIdentity,
        socket: OwnedSocket,
    }
    let mut workload_sockets: BTreeMap<String, Vec<ServiceListenerBinding>> = BTreeMap::new();
    let mut socket_records = vec![control_socket.ownership()];
    for w in &p.launch.workloads {
        let (main_name, main_portal, dep_portals, baby_enabled, slot_owners): (
            String,
            bool,
            Vec<String>,
            bool,
            std::collections::BTreeSet<String>,
        ) = match &loaded_inputs[&w.name] {
            LoadedWorkloadInput::Config(config) => {
                validate_service_name(&config.workload.name)?;
                for dep_name in config.dependencies.keys() {
                    validate_dependency_name(dep_name, &config.workload.name, &w.name)?;
                }
                let owners = config
                    .baby_container
                    .as_ref()
                    .filter(|b| b.enabled)
                    .map(|b| b.slots.values().map(|s| s.parent_service.clone()).collect())
                    .unwrap_or_default();
                (
                    config.workload.name.clone(),
                    config.workload.atakit_portal,
                    config
                        .dependencies
                        .iter()
                        .filter(|(_, d)| d.atakit_portal)
                        .map(|(k, _)| k.clone())
                        .collect(),
                    config.baby_container.as_ref().is_some_and(|b| b.enabled),
                    owners,
                )
            }
            LoadedWorkloadInput::Archive { staged, .. } => {
                validate_service_name(&staged.manifest.meta.name)?;
                for dep_name in staged
                    .manifest
                    .config
                    .dependencies
                    .iter()
                    .flatten()
                    .map(|(k, _)| k)
                {
                    validate_dependency_name(dep_name, &staged.manifest.meta.name, &w.name)?;
                }
                let owners = if staged.manifest.config.baby_container.enabled {
                    staged
                        .manifest
                        .config
                        .baby_container
                        .slots
                        .values()
                        .map(|s| s.parent_service.clone())
                        .collect()
                } else {
                    std::collections::BTreeSet::new()
                };
                (
                    staged.manifest.meta.name.clone(),
                    staged.manifest.config.atakit_portal,
                    staged
                        .manifest
                        .config
                        .dependencies
                        .iter()
                        .flatten()
                        .filter(|(_, d)| d.atakit_portal)
                        .map(|(k, _)| k.clone())
                        .collect(),
                    staged.manifest.config.baby_container.enabled,
                    owners,
                )
            }
        };
        let mut bindings = Vec::new();
        if main_portal {
            if w.output_socket == dir.join(&w.name).join("root/run/atakit-portal.sock") {
                private_dir(w.output_socket.parent().unwrap())?;
            }
            let sock = OwnedSocket::bind(&w.output_socket)?;
            socket_records.push(sock.ownership());
            let allow_baby = baby_enabled && slot_owners.contains(&main_name);
            bindings.push(ServiceListenerBinding {
                identity: ServiceSocketIdentity {
                    workload_name: w.name.clone(),
                    service_name: main_name,
                    allow_sign_message: true,
                    allow_baby_container: allow_baby,
                },
                socket: sock,
            });
        }
        for dep_name in dep_portals {
            validate_service_name(&dep_name)?;
            let dep_sock_path = dir
                .join(&w.name)
                .join("sockets")
                .join(&dep_name)
                .join("atakit-portal.sock");
            private_dir(dep_sock_path.parent().unwrap())?;
            let sock = OwnedSocket::bind(&dep_sock_path)?;
            socket_records.push(sock.ownership());
            let allow_baby = baby_enabled && slot_owners.contains(&dep_name);
            bindings.push(ServiceListenerBinding {
                identity: ServiceSocketIdentity {
                    workload_name: w.name.clone(),
                    service_name: dep_name,
                    allow_sign_message: true,
                    allow_baby_container: allow_baby,
                },
                socket: sock,
            });
        }
        workload_sockets.insert(w.name.clone(), bindings);
    }
    write_private(&manifest, &socket_records)?;

    let mut config_hashes = hashes(&frozen)?;
    for w in &mut frozen {
        let source = w.workload_dir.clone();
        let target = dir.join(&w.name);
        private_dir(&target)?;
        if w.archive_path.is_some() {
            // Archive was already extracted and hash-verified into `<target>/archive`.
            // Point frozen config_file at the immutable staged manifest so refreshes
            // never reread the mutable source archive on disk.
            w.config_file = target.join("archive/manifest.json");
            w.workload_dir = target;
            continue;
        }
        let LoadedWorkloadInput::Config(parsed) = &loaded_inputs[&w.name] else {
            unreachable!("archives handled above")
        };
        for relative in crate::inputs::measured_files(
            &source.join("measured-data"),
            parsed.measured_data_paths(),
        )? {
            let relative = relative.as_path();
            if relative
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
            {
                bail!("measured data traversal is not supported");
            }
            let dest = target.join("measured-data").join(relative);
            private_dir(dest.parent().unwrap())?;
            std::fs::copy(source.join("measured-data").join(relative), dest)?;
        }
        w.workload_dir = target;
    }

    let mut application_envs = BTreeMap::new();
    for w in &p.launch.workloads {
        match &loaded_inputs[&w.name] {
            LoadedWorkloadInput::Config(parsed) => {
                let all = crate::environment::load(
                    parsed,
                    &w.workload_dir,
                    &dir.join(&w.name).join("env-allowlists.json"),
                )?;
                let environment = all[&parsed.workload.name].clone();
                application_envs.insert(w.name.clone(), environment);
            }
            LoadedWorkloadInput::Archive { staged, .. } => {
                application_envs.insert(w.name.clone(), staged.manifest.config.environment.clone());
            }
        }
    }

    let saved = if dir.join("checkpoint.json").exists() {
        Some(serde_json::from_slice::<Checkpoint>(&std::fs::read(
            dir.join("checkpoint.json"),
        )?)?)
    } else {
        None
    };
    if let Some(old) = &saved {
        validate_checkpoint(old, &p, &config_hashes)?;
    }
    let mut checkpoint_prepared = p.clone();
    if let Some(old) = &saved {
        for (name, fp) in &old.prepared.owner_fingerprints {
            checkpoint_prepared
                .owner_fingerprints
                .entry(name.clone())
                .or_insert_with(|| fp.clone());
        }
        for (name, hash) in &old.config_hashes {
            config_hashes
                .entry(name.clone())
                .or_insert_with(|| hash.clone());
        }
    }

    let publisher_fp: B256 = p
        .publisher_fingerprint
        .as_deref()
        .and_then(|s| s.parse().ok())
        .unwrap_or(B256::ZERO);
    let owner_fps: BTreeMap<String, B256> = p
        .owner_fingerprints
        .iter()
        .filter_map(|(k, v)| v.parse().ok().map(|fp| (k.clone(), fp)))
        .collect();

    let mut backend = match p.registration {
        RegistrationMode::Off => {
            let (sessions, disabled) = match saved.as_ref().map(|c| &c.state) {
                Some(BackendCheckpoint::Local { sessions, disabled }) => {
                    (sessions.clone(), disabled.clone())
                }
                _ => (BTreeMap::new(), Vec::new()),
            };
            SessionBackend::Local(LocalBackend::new(
                publisher_fp,
                owner_fps,
                sessions,
                disabled,
            ))
        }
        RegistrationMode::Required => {
            let mut options = ForkOptions::from_launch(&p.launch, dir.join("anvil.log"));
            let saved_chain = match saved.as_ref() {
                Some(Checkpoint {
                    prepared,
                    state:
                        BackendCheckpoint::Chain {
                            snapshot,
                            dump,
                            sessions,
                            disabled,
                        },
                    ..
                }) => {
                    options.block_number = Some(snapshot.block_number);
                    options.hardfork.clone_from(&prepared.launch.hardfork);
                    Some((snapshot, dump, sessions, disabled))
                }
                _ => None,
            };
            let fork = AnvilFork::spawn(options).await?;
            checkpoint_prepared
                .launch
                .hardfork
                .clone_from(&fork.hardfork);
            if let Some((saved_snap, dump, _, _)) = &saved_chain {
                if saved_snap.block_hash != fork.snapshot.block_hash
                    || saved_snap.chain_id != fork.snapshot.chain_id
                    || saved_snap.upstream_instance_id != fork.snapshot.upstream_instance_id
                {
                    bail!("UpstreamSnapshotUnavailable: saved fork anchor changed");
                }
                fork.restore(dump).await?;
            }
            let engine = engine(&fork, &p).await?;
            let (sessions, disabled) = saved_chain
                .map(|(_, _, sessions, disabled)| (sessions.clone(), disabled.clone()))
                .unwrap_or_default();
            SessionBackend::Chain(Box::new(ChainBackend {
                fork,
                engine,
                rpc_url: format!("http://127.0.0.1:{}", p.launch.anvil_port),
                sessions,
                disabled,
                publisher_fp,
            }))
        }
    };

    let (anchor_number, anchor_hash, chain_id) = backend.anchor();
    let (session_registry, workload_registry, base_image_registry) = backend.registries();
    let mut endpoints = EndpointInfo {
        environment_id: format!(
            "{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos()
        ),
        registration: p.registration,
        hardfork: (p.registration == RegistrationMode::Required)
            .then(|| checkpoint_prepared.launch.hardfork.clone()),
        upstream_rpc_url: backend.upstream_rpc_url(),
        anchor_number,
        anchor_hash,
        rpc_url: backend.rpc_url(),
        chain_id,
        session_registry,
        workload_registry,
        base_image_registry,
        state: "initializing".into(),
        workloads: BTreeMap::new(),
    };

    let (shutdown, rx) = watch::channel(false);
    let mut states: BTreeMap<String, PortalState> = BTreeMap::new();
    let mut public_states: BTreeMap<String, PublicStatus> = BTreeMap::new();
    let mut baby_registries: BTreeMap<String, Arc<crate::baby::BabyRegistry>> = BTreeMap::new();
    let mut owned_sockets: Vec<OwnedSocket> = Vec::new();
    let publisher_fp_str = p
        .publisher_fingerprint
        .clone()
        .unwrap_or_else(|| B256::ZERO.to_string());
    let runtime_hash = crate::plan::runtime_hash(dir)?;

    for (w, snapshot) in p.launch.workloads.iter().zip(&frozen) {
        private_dir(&dir.join("data").join(&w.name))?;
        let state = Arc::new(RwLock::new(None));
        let (wl_meta_name, wl_version, wl_publisher_fp, staged_manifest, archive_root, baby_policy) =
            match &loaded_inputs[&w.name] {
                LoadedWorkloadInput::Config(parsed) => {
                    let host_net = if cfg!(target_os = "linux")
                        && p.registration == RegistrationMode::Required
                    {
                        let mut set = std::collections::BTreeSet::new();
                        set.insert(parsed.workload.name.clone());
                        for dep in parsed.dependencies.keys() {
                            set.insert(dep.clone());
                        }
                        set
                    } else {
                        std::collections::BTreeSet::new()
                    };
                    (
                        parsed.workload.name.clone(),
                        parsed.workload.version.clone(),
                        publisher_fp_str.clone(),
                        None,
                        None,
                        crate::baby::BabyWorkloadPolicy::from_workload_config(
                            parsed,
                            Vec::new(),
                            host_net,
                        ),
                    )
                }
                LoadedWorkloadInput::Archive {
                    staged,
                    manifest_path,
                } => {
                    let host_net = if cfg!(target_os = "linux")
                        && p.registration == RegistrationMode::Required
                    {
                        let mut set = std::collections::BTreeSet::new();
                        set.insert(staged.manifest.meta.name.clone());
                        for dep in staged
                            .manifest
                            .config
                            .dependencies
                            .iter()
                            .flatten()
                            .map(|(k, _)| k)
                        {
                            set.insert(dep.clone());
                        }
                        set
                    } else {
                        std::collections::BTreeSet::new()
                    };
                    (
                        staged.manifest.meta.name.clone(),
                        staged.manifest.meta.version.clone(),
                        staged.manifest.meta.publisher.clone(),
                        Some(manifest_path.clone()),
                        Some(staged.root_dir.clone()),
                        crate::baby::BabyWorkloadPolicy::from_manifest(&staged.manifest, host_net),
                    )
                }
            };
        if !baby_policy.host_network_services.is_empty()
            && baby_policy.slots.values().any(|slot| {
                slot.network == Some(atakit_core::workload_manifest::BabyNetwork::Workload)
            })
        {
            bail!("baby network 'workload' requires a Compose bridge, unavailable with host networking");
        }
        // Compose also advertises the launch name as a service alias.
        for (slot, policy) in &baby_policy.slots {
            atakit_core::workload_manifest::BabyNetwork::validate_slot(
                crate::plan::STARTUP_FORMAT,
                policy.network,
                slot,
                std::iter::once(&w.name),
            )
            .map_err(anyhow::Error::msg)?;
        }
        let baby_scratch = dir.join(&w.name).join("baby-scratch");
        private_dir(&baby_scratch)?;
        let baby_engine: Arc<dyn crate::baby::BabyEngine> = Arc::new(
            crate::baby::CliBabyEngine::detect(baby_scratch.clone()).unwrap_or_else(|_| {
                crate::baby::CliBabyEngine::new(PathBuf::from("docker"), baby_scratch)
            }),
        );
        let baby_cfg = crate::baby::BabyRegistryConfig::new(
            runtime_hash.clone(),
            w.name.clone(),
            dir.to_path_buf(),
        );
        let baby_registry = Arc::new(crate::baby::BabyRegistry::new(
            baby_cfg,
            baby_policy,
            baby_engine,
        ));
        let _ = baby_registry.reconcile().await;
        baby_registries.insert(w.name.clone(), baby_registry.clone());

        let machine_type = w.measurement_variant.as_deref().unwrap_or("unknown");
        let mut document =
            portal::status_document_for_mode(None, p.registration, &p.cloud, machine_type);
        document["started_at"] = json!(chrono::Utc::now().to_rfc3339());
        document["workload_ref"] = json!(format!(
            "{}/{}:{}",
            wl_publisher_fp, wl_meta_name, wl_version
        ));
        let public_status = Arc::new(RwLock::new(document));
        public_states.insert(w.name.clone(), public_status.clone());

        let mut service_sockets = BTreeMap::new();
        if let Some(bindings) = workload_sockets.remove(&w.name) {
            for mut binding in bindings {
                service_sockets.insert(
                    binding.identity.service_name.clone(),
                    binding.socket.path.clone(),
                );
                let listener = binding.socket.listener.take().unwrap();
                let baby_state = crate::baby::BabyServiceState {
                    registry: baby_registry.clone(),
                    service_name: binding.identity.service_name.clone(),
                    allow_baby_container: binding.identity.allow_baby_container,
                    native_process_mode: false,
                };
                let app = portal::router(
                    ApiState {
                        session: state.clone(),
                        public_status: Some(public_status.clone()),
                        identity: binding.identity,
                    },
                    Some(crate::baby::routes(baby_state)),
                );
                tokio::spawn(portal::serve_router(listener, app, rx.clone()));
                owned_sockets.push(binding.socket);
            }
        }
        states.insert(w.name.clone(), state);
        endpoints.workloads.insert(
            w.name.clone(),
            WorkloadEndpoint {
                version: Some(wl_version),
                // Keep relative build contexts and unmeasured data in the source
                // directory. Only the workload definition comes from the snapshot.
                config_file: if w.archive_path.is_some() {
                    w.config_file.clone()
                } else {
                    snapshot.config_file.clone()
                },
                workload_dir: w.workload_dir.clone(),
                portal_socket: w.output_socket.clone(),
                service_sockets,
                staged_manifest,
                archive_root,
                loaded_images: BTreeMap::new(),
                owner_fingerprint: None,
                publisher_fingerprint: wl_publisher_fp,
                workload_id: None,
                session_id: None,
                state: "initializing".into(),
                error: None,
                env: BTreeMap::new(),
            },
        );
    }

    let rpc_url_for_env = backend.rpc_url();
    for w in &p.launch.workloads {
        let frozen_w = frozen.iter().find(|f| f.name == w.name).unwrap();
        let exported = endpoints.workloads.get_mut(&w.name).unwrap();
        match &loaded_inputs[&w.name] {
            LoadedWorkloadInput::Config(parsed) => {
                exported.env = crate::environment::native(
                    parsed,
                    application_envs[&w.name].clone(),
                    &dir.join("data").join(&w.name),
                    &frozen_w.workload_dir,
                    &w.workload_dir,
                    &rpc_url_for_env,
                )?;
            }
            LoadedWorkloadInput::Archive { .. } => {
                let mut env = application_envs[&w.name].clone();
                if !rpc_url_for_env.is_empty() {
                    env.insert("EMULATOR_RPC_URL".to_string(), rpc_url_for_env.clone());
                }
                exported.env = env;
            }
        }
        // Local-bound sessions have no Anvil RPC; omit EMULATOR_RPC_URL when empty.
        if rpc_url_for_env.is_empty() {
            exported.env.remove("EMULATOR_RPC_URL");
        }
        let machine_type = w.measurement_variant.as_deref().unwrap_or("unknown");
        let spec_abi = p.workload_specs.get(&w.name).map(Vec::as_slice);
        let result = backend
            .start_workload(w, frozen_w, &secrets, spec_abi, &p.cloud, machine_type)
            .await;
        publish(&w.name, result, &states, &mut endpoints).await;
    }

    endpoints.state = readiness(&endpoints);
    write_endpoints(dir, &endpoints, &public_states, &backend, &p).await?;
    save_checkpoint(dir, &checkpoint_prepared, &backend, &config_hashes).await?;
    if endpoints.rpc_url.is_empty() {
        eprintln!("emulator state={} registration=off", endpoints.state);
    } else {
        eprintln!(
            "emulator state={} rpc={} hardfork={}",
            endpoints.state, endpoints.rpc_url, checkpoint_prepared.launch.hardfork
        );
    }
    if p.launch.foreground {
        println!(
            "{}",
            serde_json::to_string_pretty(&endpoints.public_status_value())?
        );
    }

    let listener = control_socket.listener.take().unwrap();
    let mut bridges: BTreeMap<String, (u16, String, tokio::task::JoinHandle<()>)> = BTreeMap::new();
    let mut checkpoint_valid = true;
    let mut clean_shutdown = false;
    let mut tick = tokio::time::interval(Duration::from_secs(2));
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            _ = term.recv() => break,
            _ = tick.tick() => {
                if !checkpoint_valid { continue; }
                if !backend.health_ok().await? {
                    for s in states.values() { *s.write().await = None; }
                    endpoints.state = "upstream_unavailable".into();
                    for w in endpoints.workloads.values_mut() { w.state = "not_ready".into(); }
                    write_endpoints(dir, &endpoints, &public_states, &backend, &p).await?;
                } else {
                    for (name, endpoint) in &mut endpoints.workloads {
                        if endpoint.state == "ready" && !backend.is_session_active(name).await {
                            *states[name].write().await = None;
                            endpoint.state = "inactive".into();
                        }
                    }
                    if !matches!(endpoints.state.as_str(), "upstream_unavailable" | "refresh_failed") {
                        endpoints.state = readiness(&endpoints);
                    }
                    write_endpoints(dir, &endpoints, &public_states, &backend, &p).await?;
                }
            },
            accepted = listener.accept() => {
                let (stream, _) = accepted?;
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                if tokio::time::timeout(Duration::from_secs(2), reader.read_line(&mut line)).await.is_err() {
                    continue;
                }
                let request: Value = serde_json::from_str(&line).unwrap_or(Value::Null);
                let op = request["operation"].as_str().unwrap_or("");
                let result = async {
                    if request["environment_id"].as_str() != Some(&endpoints.environment_id) {
                        bail!("environment identity mismatch");
                    }
                    match op {
                        "status" => Ok(serde_json::to_value(&endpoints)?),
                        "public_status" => Ok(endpoints.public_status_value()),
                        "bridge" => {
                            let (name, w) = endpoints.select(request["workload"].as_str())?;
                            let service = request["service"].as_str();
                            let socket_path = match service {
                                Some(svc) => w.service_sockets.get(svc)
                                    .cloned()
                                    .with_context(|| format!("workload `{name}` service `{svc}` has no Portal socket"))?,
                                None => {
                                    let input = frozen.iter().find(|input| &input.name == name).context("missing frozen workload")?;
                                    let has_portal = if input.archive_path.is_some() {
                                        let staged_manifest = input.workload_dir.join("archive/manifest.json");
                                        let manifest: atakit_workload::manifest::Manifest =
                                            serde_json::from_slice(&std::fs::read(&staged_manifest)?)?;
                                        manifest.config.atakit_portal
                                            || manifest
                                                .config
                                                .dependencies
                                                .iter()
                                                .flatten()
                                                .any(|(_, dep)| dep.atakit_portal)
                                    } else {
                                        let cfg = atakit_workload::config::WorkloadConfig::from_file(&input.config_file)?;
                                        cfg.workload.atakit_portal || cfg.dependencies.values().any(|dep| dep.atakit_portal)
                                    };
                                    if !has_portal {
                                        bail!("workload `{name}` has no service with atakit-portal=true");
                                    }
                                    w.portal_socket.clone()
                                }
                            };
                            let bridge_key = match service {
                                Some(svc) => format!("{name}:{svc}"),
                                None => name.clone(),
                            };
                            if !bridges.contains_key(&bridge_key) {
                                bridges.insert(bridge_key.clone(), crate::compose::start_bridge(socket_path).await?);
                            }
                            Ok(json!({"portal_port": bridges[&bridge_key].0, "token": bridges[&bridge_key].1}))
                        },
                        "cleanup_babies" => {
                            let mut removed = 0usize;
                            let target = request["workload"].as_str();
                            for (wl_name, registry) in &baby_registries {
                                if target.is_some_and(|t| t != wl_name) {
                                    continue;
                                }
                                if let Ok(summary) = registry.cleanup_compose().await {
                                    removed += summary.removed_containers;
                                }
                            }
                            Ok(json!({"removed": removed}))
                        },
                        "stop" => {
                            if checkpoint_valid {
                                save_checkpoint(dir, &checkpoint_prepared, &backend, &config_hashes)
                                    .await
                                    .context("could not save state; use emulator down to discard runtime state")?;
                            }
                            Ok(json!({"state": "stopping"}))
                        },
                        "down" => {
                            clean_shutdown = true;
                            Ok(json!({"state": "stopping"}))
                        },
                        "rotate" | "revoke" => {
                            if !checkpoint_valid || endpoints.state == "refresh_failed" {
                                bail!("refresh failed; complete refresh before session operations");
                            }
                            if endpoints.state == "upstream_unavailable" || !backend.health_ok().await? {
                                for state in states.values() { *state.write().await = None; }
                                endpoints.state = "upstream_unavailable".into();
                                for workload in endpoints.workloads.values_mut() { workload.state = "not_ready".into(); }
                                write_endpoints(dir, &endpoints, &public_states, &backend, &p).await?;
                                bail!("upstream snapshot unavailable; complete refresh before session operations");
                            }
                            let name = endpoints.select(request["workload"].as_str())?.0.clone();
                            eprintln!("workload={name} operation={op}");
                            if op == "revoke" {
                                backend.revoke(&name, &secrets).await?;
                                *states[&name].write().await = None;
                                endpoints.workloads.get_mut(&name).unwrap().state = "revoked".into();
                            } else {
                                let summary = backend.rotate(&name, &secrets).await?;
                                publish(&name, Ok(summary), &states, &mut endpoints).await;
                            }
                            save_checkpoint(dir, &checkpoint_prepared, &backend, &config_hashes).await?;
                            endpoints.state = readiness(&endpoints);
                            write_endpoints(dir, &endpoints, &public_states, &backend, &p).await?;
                            Ok(endpoints.public_status_value())
                        },
                        "refresh" => {
                            eprintln!("emulator operation=refresh");
                            for s in states.values() { *s.write().await = None; }
                            endpoints.state = "refreshing".into();
                            for w in endpoints.workloads.values_mut() { w.state = "not_ready".into(); }
                            write_endpoints(dir, &endpoints, &public_states, &backend, &p).await?;
                            if checkpoint_valid {
                                save_checkpoint(dir, &checkpoint_prepared, &backend, &config_hashes).await?;
                                std::fs::copy(dir.join("checkpoint.json"), dir.join("checkpoint.previous.json"))?;
                            }
                            checkpoint_valid = false;
                            for w in endpoints.workloads.values_mut() {
                                w.session_id = None;
                                w.workload_id = None;
                            }
                            match &mut backend {
                                SessionBackend::Local(local) => {
                                    local.reset_all();
                                }
                                SessionBackend::Chain(chain) => {
                                    chain.sessions.clear();
                                    chain.disabled.clear();
                                    chain.fork.stop().await?;
                                    chain.fork = AnvilFork::spawn(ForkOptions {
                                        block_number: None,
                                        ..ForkOptions::from_launch(&checkpoint_prepared.launch, dir.join("anvil.log"))
                                    }).await?;
                                    chain.engine = self::engine(&chain.fork, &p).await?;
                                }
                            }
                            checkpoint_valid = true;
                            for w in &p.launch.workloads {
                                let frozen_w = frozen.iter().find(|f| f.name == w.name).unwrap();
                                let machine_type = w.measurement_variant.as_deref().unwrap_or("unknown");
                                let spec_abi = p.workload_specs.get(&w.name).map(Vec::as_slice);
                                let result = backend.start_workload(w, frozen_w, &secrets, spec_abi, &p.cloud, machine_type).await;
                                publish(&w.name, result, &states, &mut endpoints).await;
                            }
                            let (anchor_number, anchor_hash, chain_id) = backend.anchor();
                            endpoints.anchor_number = anchor_number;
                            endpoints.anchor_hash = anchor_hash;
                            endpoints.chain_id = chain_id;
                            endpoints.state = readiness(&endpoints);
                            save_checkpoint(dir, &checkpoint_prepared, &backend, &config_hashes).await?;
                            write_endpoints(dir, &endpoints, &public_states, &backend, &p).await?;
                            Ok(endpoints.public_status_value())
                        },
                        _ => bail!("unknown control operation"),
                    }
                }.await;
                if op == "refresh" && result.is_err() {
                    endpoints.state = "refresh_failed".into();
                    write_endpoints(dir, &endpoints, &public_states, &backend, &p).await?;
                }
                let should_stop = matches!(op, "stop" | "down") && result.is_ok();
                let response = result.unwrap_or_else(|e| json!({"error": e.to_string()}));
                let mut bytes = serde_json::to_vec(&response)?;
                bytes.push(b'\n');
                let _ = reader.get_mut().write_all(&bytes).await;
                if should_stop { break; }
            }
        }
    }

    for registry in baby_registries.values() {
        let _ = registry.cleanup_all().await;
    }
    for s in states.values() {
        *s.write().await = None;
    }
    let saved_res = if checkpoint_valid && !clean_shutdown {
        save_checkpoint(dir, &checkpoint_prepared, &backend, &config_hashes).await
    } else {
        Ok(())
    };
    for (_, _, handle) in bridges.values() {
        handle.abort();
    }
    let _ = shutdown.send(true);
    backend.stop().await?;
    drop(listener);
    drop(control_socket);
    drop(owned_sockets);
    if clean_shutdown {
        crate::lifecycle::cleanup(dir, false)?;
    } else {
        endpoints.state = "stopped".into();
        write_endpoints(dir, &endpoints, &public_states, &backend, &p).await?;
    }
    saved_res
}

fn readiness(e: &EndpointInfo) -> String {
    if e.workloads.values().all(|w| w.state == "ready") {
        "ready"
    } else {
        "degraded"
    }
    .into()
}

async fn write_endpoints(
    dir: &Path,
    endpoints: &EndpointInfo,
    public: &BTreeMap<String, PublicStatus>,
    backend: &SessionBackend,
    prepared: &PreparedLaunch,
) -> Result<()> {
    let registration = backend.registration_mode();
    for (name, endpoint) in &endpoints.workloads {
        let mut document = public[name].write().await;
        let failed = matches!(endpoint.state.as_str(), "failed" | "inactive" | "revoked")
            || matches!(
                endpoints.state.as_str(),
                "upstream_unavailable" | "refresh_failed"
            );
        document["state"] = json!(if endpoint.state == "ready" {
            "Running"
        } else if failed {
            "Failed"
        } else {
            "InitializingWorkload"
        });
        let detail = endpoint.error.clone().or_else(|| {
            failed.then(|| {
                format!(
                    "emulator state={}, workload state={}",
                    endpoints.state, endpoint.state
                )
            })
        });
        document["detail"] = json!(detail);
        document["workload_id"] = json!(endpoint.workload_id);
        document["startup_checks"]["workload_id"] = json!(endpoint.workload_id);
        document["startup_checks"]["stage"] = json!(if endpoint.state == "ready" {
            "running"
        } else if failed {
            "failed"
        } else {
            "not_started"
        });
        document["chain"]["registration"] = json!(registration.as_str());
        document["chain"]["session_id"] = json!(endpoint.session_id);
        match registration {
            RegistrationMode::Off => {
                document["chain"]["status"] = json!("off");
                document["chain"]["registry_address"] = Value::Null;
                document["chain"]["chain_id"] = Value::Null;
                document["chain"]["tx_hash"] = Value::Null;
                document["chain"]["tee_backend"] = json!("auto");
            }
            RegistrationMode::Required => {
                document["chain"]["registry_address"] = json!(endpoints.session_registry);
                document["chain"]["chain_id"] = json!(endpoints.chain_id);
                document["chain"]["tee_backend"] = json!("solidity");
                document["chain"]["status"] = json!(if endpoint.state == "ready" {
                    "verified"
                } else if failed {
                    "failed"
                } else {
                    "pending"
                });
                document["chain"]["tx_hash"] = backend
                    .session_summary_fields(name)
                    .and_then(|(_, tx)| tx)
                    .map(|tx| json!(tx))
                    .unwrap_or(Value::Null);
            }
        }
        document["chain"]["detail"] = json!(detail);
        if let Some((base_image_id, _)) = backend.session_summary_fields(name) {
            document["base_image_id"] = json!(base_image_id);
            document["startup_checks"]["base_image_id"] = json!(base_image_id);
            let parsed_id: Option<B256> = base_image_id.parse().ok();
            let base_images: Vec<String> = {
                let staged_manifest = dir.join(name).join("archive/manifest.json");
                let toml_path = dir.join(name).join("atakit-workload.toml");
                if let Ok(bytes) = std::fs::read(&staged_manifest) {
                    serde_json::from_slice::<atakit_workload::manifest::Manifest>(&bytes)
                        .map(|m| m.config.base_image)
                        .unwrap_or_default()
                } else if let Ok(config) =
                    atakit_workload::config::WorkloadConfig::from_file(&toml_path)
                {
                    config.workload.base_image
                } else {
                    Vec::new()
                }
            };
            document["base_image_ref"] = parsed_id
                .and_then(|id| {
                    base_images.iter().find(|reference| {
                        reference
                            .parse::<atakit_cvm_types::AppRef>()
                            .ok()
                            .is_some_and(|r| atakit_cvm_encoding::base_image_id(&r) == id.0)
                    })
                })
                .map(|reference| json!(reference))
                .unwrap_or(Value::Null);
            if let Some(input) = prepared.launch.workloads.iter().find(|w| &w.name == name) {
                if let Some(variant) = &input.measurement_variant {
                    document["platform"]["machine_type"] = json!(variant);
                }
            }
        } else {
            document["base_image_id"] = Value::Null;
            document["startup_checks"]["base_image_id"] = Value::Null;
        }
    }
    write_private(&dir.join("endpoints.json"), endpoints)
}

async fn publish(
    name: &str,
    result: Result<SessionSummary>,
    states: &BTreeMap<String, PortalState>,
    e: &mut EndpointInfo,
) {
    let w = e.workloads.get_mut(name).unwrap();
    match result {
        Ok(summary) => {
            w.owner_fingerprint = Some(summary.owner_fingerprint);
            w.workload_id = Some(summary.workload_id);
            w.session_id = Some(summary.session_id.clone());
            w.state = "ready".into();
            w.error = None;
            if let Some(tx) = summary.tx_hash {
                eprintln!(
                    "workload={name} state=ready session={} transaction={tx}",
                    summary.session_id
                );
            } else {
                eprintln!(
                    "workload={name} state=ready session={} mode=local",
                    summary.session_id
                );
            }
            *states[name].write().await = Some(summary.portal_session);
        }
        Err(err) => {
            w.state = "failed".into();
            w.error = Some(format!("{err:#}"));
            eprintln!("workload={name} state=failed error={err:#}");
            *states[name].write().await = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{validate_dependency_name, validate_service_name};

    #[test]
    fn dependencies_must_be_distinct_from_both_main_names() {
        assert!(validate_dependency_name("api", "app", "example").is_ok());
        for name in ["app", "example"] {
            assert!(validate_dependency_name(name, "app", "example").is_err());
        }
    }

    #[test]
    fn service_name_rejects_path_traversal_and_absolute_paths() {
        assert!(validate_service_name("api").is_ok());
        assert!(validate_service_name("worker-1").is_ok());
        for bad in [
            "",
            ".",
            "..",
            "../escape",
            "/etc",
            "a/b",
            "a\\b",
            "bad\0name",
        ] {
            assert!(
                validate_service_name(bad).is_err(),
                "must reject unsafe service name {bad:?}"
            );
        }
    }
}
