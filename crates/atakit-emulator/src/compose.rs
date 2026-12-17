//! Optional Docker Compose projection; the Emulator itself remains a native process.
use crate::{
    cli::PortalTransport,
    endpoints::{EndpointInfo, RegistrationMode},
    plan::{
        build_workload_plan, CommandPlan, ImagePlan, NetworkIdentity, PlanContext, ServicePlan,
        WorkloadPlan, WorkloadSource, DEFAULT_PIDS_LIMIT,
    },
};
use anyhow::{bail, Context, Result};
use atakit_core::nofile::NofilePolicy;
use atakit_portal_chain::signing;
use serde_json::{json, Map, Value};
use sha2::Digest;
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};
use tokio::{
    net::{TcpListener, UnixStream},
    task::JoinHandle,
};

pub async fn start_bridge(socket: PathBuf) -> Result<(u16, String, JoinHandle<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let token = hex::encode(signing::generate_secret_key_bytes());
    let expected = token.clone();
    let task = tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            let socket = socket.clone();
            let expected = expected.clone();
            tokio::spawn(async move {
                use tokio::io::AsyncReadExt;
                let mut provided = [0; 65];
                if !matches!(
                    tokio::time::timeout(
                        std::time::Duration::from_secs(2),
                        tcp.read_exact(&mut provided)
                    )
                    .await,
                    Ok(Ok(_))
                ) {
                    return;
                }
                let mut diff = provided[64] ^ b'\n';
                for (a, b) in provided[..64].iter().zip(expected.as_bytes()) {
                    diff |= a ^ b;
                }
                if diff != 0 {
                    return;
                }
                if let Ok(mut unix) = UnixStream::connect(socket).await {
                    let _ = tokio::io::copy_bidirectional(&mut tcp, &mut unix).await;
                }
            });
        }
    });
    Ok((port, token, task))
}

fn selected_workloads(endpoints: &EndpointInfo, names: &[String]) -> Result<Vec<String>> {
    if names.is_empty() {
        Ok(vec![endpoints.select(None)?.0.clone()])
    } else {
        Ok(names.to_vec())
    }
}

fn normalized_selection(names: &[String]) -> Result<Vec<&str>> {
    if names.is_empty() {
        bail!("--workload is required to select a Compose project");
    }
    let mut selected = BTreeSet::new();
    for name in names {
        crate::config::validate_name(name)?;
        if !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            bail!("Compose workload names must contain only letters, digits, _ and -");
        }
        if !selected.insert(name.as_str()) {
            bail!("duplicate workload `{name}`");
        }
    }
    Ok(selected.into_iter().collect())
}

/// Returns the default Compose file for a workload or an order-independent group.
pub fn default_output(runtime_dir: &Path, names: &[String]) -> Result<PathBuf> {
    let names = normalized_selection(names)?;
    if names.len() == 1 {
        return Ok(runtime_dir.join(names[0]).join("compose.yaml"));
    }
    let key = hex::encode(sha2::Sha256::digest(serde_json::to_vec(&names)?));
    Ok(runtime_dir.join("compose").join(key).join("compose.yaml"))
}

/// Locates a saved Compose file without requiring a running emulator.
pub fn existing_output(
    runtime_dir: &Path,
    names: &[String],
    output: Option<&Path>,
) -> Result<PathBuf> {
    if let Some(output) = output {
        return Ok(output.to_path_buf());
    }
    let selected;
    let names = if names.is_empty() {
        let endpoints: EndpointInfo = serde_json::from_slice(
            &std::fs::read(runtime_dir.join("endpoints.json")).context(
                "cannot infer workload; specify --workload NAME or --output PATH; generate a file with `atakit emulator workload-compose up` first"
            )?
        )?;
        selected = selected_workloads(&endpoints, names)?;
        &selected
    } else {
        names
    };
    default_output(runtime_dir, names)
}

fn project_name(runtime_dir: &Path, names: &[String], project_dir: &Path) -> Result<String> {
    let runtime_dir = std::fs::canonicalize(runtime_dir)?;
    let scope = default_output(&runtime_dir, names)?;
    let digest = hex::encode(sha2::Sha256::digest(scope.as_os_str().as_encoded_bytes()));
    let raw = project_dir
        .file_name()
        .unwrap_or_default()
        .to_string_lossy();
    let slug = raw
        .to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_')
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join("-");
    let slug = slug.trim_matches(['-', '_']);
    let slug = if slug.is_empty() { "project" } else { slug };
    Ok(format!("aemu-{slug}-{}", &digest[..6]))
}

pub async fn generate(
    runtime_dir: &Path,
    names: &[String],
    output: Option<&Path>,
    transport: PortalTransport,
    platform: Option<&str>,
) -> Result<PathBuf> {
    generate_with_engine(runtime_dir, names, output, transport, platform, None).await
}

pub async fn generate_with_engine(
    runtime_dir: &Path,
    names: &[String],
    output: Option<&Path>,
    transport: PortalTransport,
    platform: Option<&str>,
    engine_override: Option<&str>,
) -> Result<PathBuf> {
    let runtime_path = std::fs::canonicalize(runtime_dir)?;
    let runtime_dir = runtime_path.as_path();
    let mut endpoints: EndpointInfo =
        serde_json::from_value(crate::runtime::control(runtime_dir, "status", None).await?)?;
    let names = selected_workloads(&endpoints, names)?;
    let mut ports = Map::new();
    for name in &names {
        let endpoint = endpoints
            .workloads
            .get_mut(name)
            .with_context(|| format!("unknown workload `{name}`"))?;
        let portal_services: Vec<(String, bool)> = if let Some(manifest_path) =
            &endpoint.staged_manifest
        {
            let manifest: atakit_workload::manifest::Manifest =
                serde_json::from_slice(&std::fs::read(manifest_path)?)?;
            crate::plan::validate_startup_format(manifest.meta.format)?;
            if endpoint.loaded_images.is_empty() {
                if let Some(archive_root) = &endpoint.archive_root {
                    let engine_bin = match engine_override {
                        Some(bin) => bin,
                        None => match atakit_workload::ContainerEngine::detect().await? {
                            atakit_workload::ContainerEngine::Docker => "docker",
                            atakit_workload::ContainerEngine::Podman => "podman",
                        },
                    };
                    let mut image_tars = std::collections::BTreeMap::new();
                    for (svc, img) in &manifest.images {
                        image_tars.insert(svc.clone(), archive_root.join(&img.archive));
                    }
                    let staged_manifest: atakit_workload::manifest::Manifest =
                        serde_json::from_slice(&std::fs::read(manifest_path)?)?;
                    let staged = crate::images::StagedArchive {
                        manifest: staged_manifest,
                        root_dir: archive_root.clone(),
                        pcr23_sha256: [0u8; 32],
                        pcr23_sha384: [0u8; 48],
                        image_tars,
                    };
                    endpoint.loaded_images = crate::images::load_and_tag_images(
                        std::ffi::OsStr::new(engine_bin),
                        &staged,
                        name,
                    )
                    .await?;
                }
            }
            let mut services = Vec::new();
            if manifest.config.atakit_portal {
                services.push((manifest.meta.name.clone(), true));
            }
            if let Some(deps) = &manifest.config.dependencies {
                for (dep_name, dep) in deps {
                    if dep.atakit_portal {
                        services.push((dep_name.clone(), false));
                    }
                }
            }
            services
        } else {
            let config = atakit_workload::config::WorkloadConfig::from_file(&endpoint.config_file)?;
            crate::environment::validate_features(&config)?;
            let mut services = Vec::new();
            if config.workload.atakit_portal {
                services.push((config.workload.name.clone(), true));
            }
            for (dep_name, dep) in &config.dependencies {
                if dep.atakit_portal {
                    services.push((dep_name.clone(), false));
                }
            }
            services
        };
        if transport == PortalTransport::Native {
            continue;
        }
        for (svc, is_main) in portal_services {
            let bridge = if endpoint.service_sockets.contains_key(&svc) {
                crate::runtime::control_with_payload(runtime_dir, "bridge", Some(name), Some(&svc))
                    .await?
            } else {
                crate::runtime::control(runtime_dir, "bridge", Some(name)).await?
            };
            ports.insert(format!("{name}:{svc}"), bridge.clone());
            if is_main {
                ports.insert(name.clone(), bridge);
            }
        }
    }
    let mut document = project_with_transport(&endpoints, &names, &ports, runtime_dir, transport)?;
    apply_platform(&mut document, platform);
    let output = match output {
        Some(path) => path.to_path_buf(),
        None => default_output(runtime_dir, &names)?,
    };
    if let Some(parent) = output.parent() {
        std::fs::create_dir_all(parent)?;
    }
    write_compose(&output, &document)?;
    Ok(output)
}

/// Writes a Compose document as pretty JSON (valid YAML 1.2 / Compose input)
/// while preserving private file permissions.
pub fn write_compose(path: &Path, document: &Value) -> Result<()> {
    let mut json = serde_json::to_vec_pretty(document)?;
    json.push(b'\n');
    crate::runtime::write_private_bytes(path, &json)
}

pub fn project(
    endpoints: &EndpointInfo,
    names: &[String],
    bridge_ports: &Map<String, Value>,
    runtime_dir: &Path,
) -> Result<Value> {
    project_with_transport(
        endpoints,
        names,
        bridge_ports,
        runtime_dir,
        PortalTransport::Bridge,
    )
}

pub fn project_with_transport(
    endpoints: &EndpointInfo,
    names: &[String],
    bridge_ports: &Map<String, Value>,
    runtime_dir: &Path,
    transport: PortalTransport,
) -> Result<Value> {
    let names = selected_workloads(endpoints, names)?;
    let mut selected = BTreeSet::new();
    let mut plans = Vec::with_capacity(names.len());
    for name in &names {
        if !selected.insert(name) {
            bail!("duplicate workload `{name}`");
        }
        if !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            bail!("Compose workload names must contain only letters, digits, _ and -");
        }
        let (_, endpoint) = endpoints.select(Some(name))?;
        let unmeasured_data_dir = endpoint.workload_dir.join("unmeasured-data");
        let storage_root = runtime_dir.join("data").join(name);
        let env_allowlists_path = runtime_dir.join(name).join("env-allowlists.json");

        let plan = if let Some(manifest_path) = &endpoint.staged_manifest {
            let manifest: atakit_workload::manifest::Manifest =
                serde_json::from_slice(&std::fs::read(manifest_path)?)?;
            let measured_data_dir = endpoint
                .archive_root
                .as_ref()
                .map(|root| root.join("measured-data"))
                .unwrap_or_else(|| endpoint.workload_dir.join("measured-data"));
            let ctx = PlanContext {
                workload_name: name,
                workload_dir: &endpoint.workload_dir,
                measured_data_dir: &measured_data_dir,
                unmeasured_data_dir: &unmeasured_data_dir,
                storage_root: &storage_root,
                env_allowlists_path: &env_allowlists_path,
                loaded_images: (!endpoint.loaded_images.is_empty())
                    .then_some(&endpoint.loaded_images),
                service_sockets: &endpoint.service_sockets,
                portal_socket: &endpoint.portal_socket,
                network_identity: NetworkIdentity::loopback(),
                host_cpus: None,
                nofile_policy: NofilePolicy::default(),
            };
            build_workload_plan(WorkloadSource::Manifest(&manifest), &ctx)?
        } else {
            let cfg = atakit_workload::config::WorkloadConfig::from_file(&endpoint.config_file)?;
            let measured_data_dir = endpoint
                .env
                .get("EMULATOR_ROOTFS")
                .map(|root| PathBuf::from(root).join("atakit-portal/measured-data"))
                .unwrap_or_else(|| endpoint.workload_dir.join("measured-data"));
            let ctx = PlanContext {
                workload_name: name,
                workload_dir: &endpoint.workload_dir,
                measured_data_dir: &measured_data_dir,
                unmeasured_data_dir: &unmeasured_data_dir,
                storage_root: &storage_root,
                env_allowlists_path: &env_allowlists_path,
                loaded_images: (!endpoint.loaded_images.is_empty())
                    .then_some(&endpoint.loaded_images),
                service_sockets: &endpoint.service_sockets,
                portal_socket: &endpoint.portal_socket,
                network_identity: NetworkIdentity::loopback(),
                host_cpus: None,
                nofile_policy: NofilePolicy::default(),
            };
            build_workload_plan(WorkloadSource::Config(&cfg), &ctx)?
        };
        plans.push(plan);
    }

    let first = names.iter().min().context("no workload selected")?;
    let project_dir = &endpoints.select(Some(first))?.1.workload_dir;
    let project_id = project_name(runtime_dir, &names, project_dir)?;

    render_workload_plans(
        &plans,
        endpoints.registration,
        &endpoints.rpc_url,
        bridge_ports,
        runtime_dir,
        transport,
        &project_id,
    )
}

/// Render one or more compiled `WorkloadPlan`s into a Docker Compose JSON document.
pub fn render_workload_plans(
    plans: &[WorkloadPlan],
    registration: RegistrationMode,
    raw_rpc_url: &str,
    bridge_ports: &Map<String, Value>,
    runtime_dir: &Path,
    transport: PortalTransport,
    project_id: &str,
) -> Result<Value> {
    let use_host_network = cfg!(target_os = "linux") && registration == RegistrationMode::Required;
    let rpc_url = if registration == RegistrationMode::Required && !raw_rpc_url.is_empty() {
        Some(container_rpc_url(raw_rpc_url, use_host_network)?)
    } else {
        None
    };

    let mut services = Map::new();
    let mut volumes = Map::new();
    let mut networks = Map::new();
    let mut host_ports: BTreeSet<(u16, String)> = BTreeSet::new();

    let runtime = crate::plan::runtime_hash(runtime_dir)?;
    for plan in plans {
        let workload = &plan.workload_name;
        for (name, dir) in &plan.shared_dirs {
            let id = crate::plan::shared_volume(&runtime, workload, name, dir.size);
            volumes.insert(
                id.clone(),
                json!({"name":id,"driver":"local","driver_opts":{
                    "type":"tmpfs","device":"tmpfs","o":crate::plan::shared_volume_options(dir.size)
                }}),
            );
        }
        if plan.baby_bridge && use_host_network {
            bail!("baby network 'workload' requires a Compose bridge, unavailable with host networking");
        }
        let network_name = (!use_host_network).then(|| {
            let net = format!("{workload}-net");
            let mut network = json!({"driver": "bridge"});
            if plan.baby_bridge {
                network["name"] = json!(crate::plan::workload_bridge(&runtime, workload));
            }
            networks.insert(net.clone(), network);
            net
        });
        let main_original_name = plan
            .services
            .iter()
            .find(|s| s.is_main)
            .map(|s| s.service_name.as_str())
            .unwrap_or(workload.as_str());

        for svc in &plan.services {
            if services.contains_key(&svc.compose_service) {
                bail!("duplicate Compose service {}", svc.compose_service);
            }

            let mut service = Map::new();
            service.insert("container_name".into(), json!(svc.container_name));
            render_image(&svc.image, &mut service);

            if let Some(cmd) = &svc.command {
                service.insert("command".into(), escape_command(cmd));
            }
            if let Some(ep) = &svc.entrypoint {
                service.insert("entrypoint".into(), escape_command(ep));
            }
            service.insert("restart".into(), json!(svc.restart));

            // Portal runtime parity controls.
            service.insert("read_only".into(), json!(true));
            service.insert("shm_size".into(), json!(svc.shm_size));
            service.insert("ipc".into(), json!("private"));
            service.insert("pids_limit".into(), json!(DEFAULT_PIDS_LIMIT));
            service.insert(
                "ulimits".into(),
                json!({
                    "nofile": {
                        "soft": svc.nofile,
                        "hard": svc.nofile,
                    }
                }),
            );
            if let Some(cpuset) = &svc.cpu.cpuset {
                service.insert("cpuset".into(), json!(cpuset));
            }
            if !svc.cap_add.is_empty() {
                service.insert("cap_add".into(), json!(svc.cap_add));
            }
            if !svc.cap_drop.is_empty() {
                service.insert("cap_drop".into(), json!(svc.cap_drop));
            }
            if svc.gpu {
                service.insert("devices".into(), json!(["nvidia.com/gpu=0"]));
            }

            // Environment: unmeasured -> measured -> ip-env (already resolved in ServicePlan)
            // -> EMULATOR_RPC_URL (only for chain-bound mode with non-empty RPC URL).
            let mut env: Map<String, Value> = svc
                .environment
                .iter()
                .map(|(k, v)| (k.clone(), json!(escape_compose_dollars(v))))
                .collect();
            if let Some(rpc) = &rpc_url {
                if env.contains_key("EMULATOR_RPC_URL") {
                    bail!(
                        "service `{}` declares reserved environment variable EMULATOR_RPC_URL; remove it so emulator can supply its fork RPC",
                        svc.compose_service
                    );
                }
                env.insert(
                    "EMULATOR_RPC_URL".into(),
                    json!(escape_compose_dollars(rpc)),
                );
            }

            let mut mounts = Vec::new();
            let mut depends = Map::new();

            if svc.atakit_portal {
                configure_portal_transport(
                    svc,
                    transport,
                    bridge_ports,
                    runtime_dir,
                    &mut services,
                    &mut volumes,
                    &mut service,
                    &mut mounts,
                    &mut depends,
                )?;
            }

            // Measured & unmeasured data mounts (read-only).
            for mount in svc
                .measured_mounts
                .iter()
                .chain(svc.unmeasured_mounts.iter())
            {
                mounts.push(json!({
                    "type": "bind",
                    "source": mount.source,
                    "target": mount.target,
                    "read_only": true,
                }));
            }

            // Storage mounts (refuse symlinks escaping storage_root).
            if !svc.storage_mounts.is_empty() {
                let storage_root = runtime_dir.join("data").join(workload);
                crate::runtime::private_dir(&storage_root)?;
                let canonical_storage_root = std::fs::canonicalize(&storage_root)?;
                for mount in &svc.storage_mounts {
                    if let Some(name) = &mount.shared_dir {
                        let dir = plan
                            .shared_dirs
                            .get(name)
                            .context("undeclared shared-dir")?;
                        let id = crate::plan::shared_volume(&runtime, workload, name, dir.size);
                        mounts.push(json!({"type":"volume","source":id,"target":escape_compose_dollars(&mount.target),
                            "read_only":mount.access.read_only(),"volume":{"nocopy":true}}));
                        continue;
                    }
                    let rel = mount.source.strip_prefix(&storage_root).with_context(|| {
                        format!(
                            "storage mount `{}` escapes workload storage root",
                            mount.name
                        )
                    })?;
                    let mut cursor = storage_root.clone();
                    for comp in rel.components() {
                        match comp {
                            std::path::Component::Normal(seg) => {
                                cursor.push(seg);
                                if let Ok(meta) = std::fs::symlink_metadata(&cursor) {
                                    if meta.file_type().is_symlink() {
                                        bail!(
                                            "storage mount `{}` path {} is a symlink",
                                            mount.name,
                                            cursor.display()
                                        );
                                    }
                                }
                            }
                            _ => bail!(
                                "storage mount `{}` contains disallowed path component",
                                mount.name
                            ),
                        }
                    }
                    std::fs::create_dir_all(&mount.source)?;
                    let canonical_source = std::fs::canonicalize(&mount.source)?;
                    if !canonical_source.starts_with(&canonical_storage_root) {
                        bail!(
                            "storage mount `{}` resolved path {} escapes storage root {}",
                            mount.name,
                            canonical_source.display(),
                            canonical_storage_root.display()
                        );
                    }
                    if !mount.access.execute {
                        eprintln!(
                            "warning: Compose bind mount for `{}` storage `{}` ({}) cannot enforce noexec/nosuid/nodev flags; Portal enforces them in production",
                            svc.compose_service, mount.name, mount.target
                        );
                    }
                    mounts.push(json!({
                        "type": "bind",
                        "source": canonical_source,
                        "target": mount.target,
                        "read_only": !mount.access.write,
                    }));
                }
            }

            for dep in &svc.depends_on {
                let target = if dep == main_original_name {
                    workload.clone()
                } else {
                    format!("{workload}-{dep}")
                };
                depends.insert(target, json!({"condition": "service_started"}));
            }

            // Ports & conflict checks.
            for port in &svc.ports {
                let parsed =
                    atakit_workload::config::parse_port_spec(port).map_err(anyhow::Error::msg)?;
                if use_host_network
                    && parsed
                        .container
                        .is_some_and(|container| container != parsed.host)
                {
                    bail!(
                        "Linux Compose uses host networking and cannot remap port `{port}` for `{}`; use equal host/container ports",
                        svc.compose_service
                    );
                }
                let protos: Vec<&str> = match parsed.protocol.as_deref() {
                    Some(p) => vec![p],
                    None => vec!["tcp", "udp"],
                };
                for proto in protos {
                    if !host_ports.insert((parsed.host, proto.to_string())) {
                        bail!("duplicate Compose host port {}", parsed.host);
                    }
                }
            }

            service.insert("environment".into(), Value::Object(env));
            service.insert("volumes".into(), json!(mounts));
            service.insert("depends_on".into(), Value::Object(depends));

            if use_host_network {
                service.insert("network_mode".into(), json!("host"));
                // Host networking has no Compose DNS; retain workload/dependency names locally.
                let mut aliases = vec![
                    format!("{workload}:127.0.0.1"),
                    "host.docker.internal:127.0.0.1".into(),
                ];
                if main_original_name != workload {
                    aliases.push(format!("{main_original_name}:127.0.0.1"));
                }
                for peer in &plan.services {
                    if !peer.is_main {
                        aliases.push(format!("{}:127.0.0.1", peer.service_name));
                        aliases.push(format!("{}:127.0.0.1", peer.compose_service));
                    }
                }
                service.insert("extra_hosts".into(), json!(aliases));
            } else {
                service.insert("ports".into(), json!(svc.ports));
                service.insert(
                    "extra_hosts".into(),
                    json!(["host.docker.internal:host-gateway"]),
                );
                if let Some(net) = &network_name {
                    let mut aliases = vec![svc.service_name.clone()];
                    if svc.compose_service != svc.service_name {
                        aliases.push(svc.compose_service.clone());
                    }
                    service.insert(
                        "networks".into(),
                        json!({
                            net: {
                                "aliases": aliases,
                            }
                        }),
                    );
                }
            }

            services.insert(svc.compose_service.clone(), Value::Object(service));
        }
    }

    let mut doc = Map::new();
    doc.insert("name".into(), json!(project_id));
    doc.insert("services".into(), Value::Object(services));
    doc.insert("volumes".into(), Value::Object(volumes));
    if !networks.is_empty() {
        doc.insert("networks".into(), Value::Object(networks));
    }
    Ok(Value::Object(doc))
}

#[allow(clippy::too_many_arguments)]
fn configure_portal_transport(
    svc: &ServicePlan,
    transport: PortalTransport,
    bridge_ports: &Map<String, Value>,
    runtime_dir: &Path,
    services: &mut Map<String, Value>,
    volumes: &mut Map<String, Value>,
    service: &mut Map<String, Value>,
    mounts: &mut Vec<Value>,
    depends: &mut Map<String, Value>,
) -> Result<()> {
    if transport == PortalTransport::Native {
        use std::os::unix::fs::FileTypeExt;
        let socket = svc.portal_socket.as_ref().with_context(|| {
            format!(
                "workload `{}` service `{}` has no Portal socket",
                svc.workload_name, svc.service_name
            )
        })?;
        if !std::fs::metadata(socket)
            .with_context(|| {
                format!(
                    "cannot access Portal socket {}; start the emulator first",
                    socket.display()
                )
            })?
            .file_type()
            .is_socket()
        {
            bail!("Portal socket {} is not a Unix socket", socket.display());
        }
        // Omitting create_host_path allows Docker Desktop to prepare its socket forwarding path.
        mounts.push(json!({
            "type": "bind",
            "source": socket,
            "target": "/run/atakit-portal.sock",
            "read_only": true,
        }));
        return Ok(());
    }

    // Per-service Portal bridge sidecar & volume so caller identity is preserved.
    let prefix = if svc.is_main {
        svc.workload_name.as_str()
    } else {
        svc.compose_service.as_str()
    };
    let volume = format!("{prefix}-portal");
    let bridge_name = format!("{prefix}-portal-bridge");
    let bridge_key = format!("{}:{}", svc.workload_name, svc.service_name);
    let bridge_entry = if svc.is_main {
        bridge_ports
            .get(&bridge_key)
            .or_else(|| bridge_ports.get(&svc.workload_name))
    } else {
        bridge_ports
            .get(&bridge_key)
            .or_else(|| bridge_ports.get(&svc.compose_service))
    }
    .with_context(|| {
        format!(
            "missing live Portal bridge port for workload `{}` service `{}`",
            svc.workload_name, svc.service_name
        )
    })?;
    let port = bridge_entry["portal_port"]
        .as_u64()
        .context("missing live Portal bridge port")?;
    let token = bridge_entry["token"]
        .as_str()
        .context("missing bridge credential")?;

    let host = if cfg!(target_os = "linux") {
        "127.0.0.1"
    } else {
        "host.docker.internal"
    };

    let scripts = runtime_dir.join("bridges");
    std::fs::create_dir_all(&scripts)?;
    let script = scripts.join(format!("{prefix}-connect.sh"));
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o700)
        .open(&script)?;
    // BusyBox cat can buffer the open request stream; socat forwards bytes immediately.
    file.write_all(
        b"#!/bin/sh\n{ printf '%s\\n' \"$PORTAL_BRIDGE_TOKEN\"; exec socat -u STDIN STDOUT; } | socat STDIO \"TCP:$PORTAL_BRIDGE_HOST:$PORTAL_BRIDGE_PORT\"\n",
    )?;

    volumes.insert(volume.clone(), json!({}));
    let mut bridge = json!({
        "image": "alpine/socat@sha256:ef6c281978dcd6927d9b3829484e4c4fdfc5d98de5acbd6312c04565d2d58cbf",
        "entrypoint": ["/bin/sh", "-c"],
        "command": ["rm -f /portal/atakit-portal.sock; exec socat UNIX-LISTEN:/portal/atakit-portal.sock,fork,mode=0660,group=65530 EXEC:/bridge/connect.sh"],
        "environment": {
            "PORTAL_BRIDGE_TOKEN": token,
            "PORTAL_BRIDGE_HOST": host,
            "PORTAL_BRIDGE_PORT": port.to_string(),
        },
        "volumes": [
            format!("{volume}:/portal"),
            format!("{}:/bridge/connect.sh:ro", script.display()),
        ],
        "extra_hosts": ["host.docker.internal:host-gateway"],
        "healthcheck": {
            "test": ["CMD-SHELL", "test -S /portal/atakit-portal.sock"],
            "interval": "1s",
            "timeout": "1s",
            "retries": 30,
        }
    });
    if cfg!(target_os = "linux") {
        bridge["network_mode"] = json!("host");
    }
    services.insert(bridge_name.clone(), bridge);

    service.insert("group_add".into(), json!(["65530"]));
    // Mount only the socket file; mounting a volume over /run would
    // hide files supplied by the workload image. Requires volume subpath.
    mounts.push(json!({
        "type": "volume",
        "source": volume,
        "target": "/run/atakit-portal.sock",
        "read_only": true,
        "volume": {
            "subpath": "atakit-portal.sock",
            "nocopy": true,
        }
    }));
    depends.insert(bridge_name, json!({"condition": "service_healthy"}));
    Ok(())
}

fn escape_compose_dollars(value: &str) -> String {
    value.replace('$', "$$")
}

fn escape_command(cmd: &CommandPlan) -> Value {
    match cmd {
        CommandPlan::Shell(s) => json!(escape_compose_dollars(s)),
        CommandPlan::Exec(args) => json!(args
            .iter()
            .map(|a| escape_compose_dollars(a))
            .collect::<Vec<_>>()),
    }
}

fn render_image(image: &ImagePlan, out: &mut Map<String, Value>) {
    match image {
        ImagePlan::Registry(reference) | ImagePlan::LoadedTag(reference) => {
            out.insert("image".into(), json!(reference));
        }
        ImagePlan::Build {
            context,
            dockerfile,
            args,
        } => {
            let mut build = Map::new();
            build.insert("context".into(), json!(context));
            if let Some(file) = dockerfile {
                build.insert("dockerfile".into(), json!(file));
            }
            if !args.is_empty() {
                build.insert("args".into(), json!(args));
            }
            out.insert("build".into(), Value::Object(build));
        }
    }
}

fn apply_platform(document: &mut Value, platform: Option<&str>) {
    if let Some(platform) = platform {
        if let Some(services) = document["services"].as_object_mut() {
            for service in services.values_mut() {
                service["platform"] = json!(platform);
            }
        }
    }
}

#[cfg(test)]
mod platform_tests {
    use super::*;

    #[test]
    fn platform_applies_to_builds_dependencies_and_bridges_only_when_selected() {
        let original = json!({"services": {
            "app": {"build": {"context": "."}},
            "dependency": {"image": "redis:7"},
            "bridge": {"image": "alpine:3"}
        }});
        let mut document = original.clone();
        apply_platform(&mut document, None);
        assert_eq!(document, original);
        apply_platform(&mut document, Some("linux/amd64"));
        for service in document["services"].as_object().unwrap().values() {
            assert_eq!(service["platform"], "linux/amd64");
        }
        assert_eq!(
            document["services"]["app"]["build"],
            original["services"]["app"]["build"]
        );
    }
}

fn container_rpc_url(raw: &str, host_network: bool) -> Result<String> {
    let mut url = url::Url::parse(raw).context("invalid emulator RPC URL")?;
    if !host_network {
        url.set_host(Some("host.docker.internal"))
            .map_err(|_| anyhow::anyhow!("cannot set container host for emulator RPC URL"))?;
    }
    Ok(url.into())
}

#[cfg(test)]
mod rpc_tests {
    use super::*;

    #[test]
    fn rpc_uses_host_network_or_container_gateway_and_preserves_port_and_path() {
        let rpc = "http://127.0.0.1:18546/rpc";
        assert_eq!(container_rpc_url(rpc, true).unwrap(), rpc);
        assert_eq!(
            container_rpc_url(rpc, false).unwrap(),
            "http://host.docker.internal:18546/rpc"
        );
        assert!(container_rpc_url("invalid", false).is_err());
    }
}

#[cfg(test)]
mod project_name_tests {
    use super::*;

    #[test]
    fn project_name_includes_sanitized_directory_and_six_hex_digits() {
        let runtime = tempfile::tempdir().unwrap();
        for (path, expected) in [
            ("/work/Validator Guardian", "validator-guardian"),
            ("/work/My_Project", "my_project"),
            ("/work/项目", "project"),
        ] {
            let name = project_name(runtime.path(), &["app".into()], Path::new(path)).unwrap();
            let prefix = format!("aemu-{expected}-");
            let hash = name.strip_prefix(&prefix).unwrap();
            assert_eq!(hash.len(), 6);
            assert!(hash.bytes().all(|c| c.is_ascii_hexdigit()));
        }
        let a = ["app".into(), "other".into()];
        let b = ["other".into(), "app".into()];
        let project = Path::new("/work/example");
        assert_eq!(
            project_name(runtime.path(), &a, project).unwrap(),
            project_name(runtime.path(), &b, project).unwrap()
        );
        assert_ne!(
            project_name(runtime.path(), &a, project).unwrap(),
            project_name(runtime.path(), &["app".into()], project).unwrap()
        );
        let second = tempfile::tempdir().unwrap();
        assert_ne!(
            project_name(runtime.path(), &a, project).unwrap(),
            project_name(second.path(), &a, project).unwrap()
        );
    }
}
