use atakit_emulator::{
    cli::PortalTransport,
    compose,
    endpoints::{EndpointInfo, RegistrationMode, WorkloadEndpoint},
};
use serde_json::json;
use std::collections::BTreeMap;
use std::path::Path;

fn make_endpoint_info(
    dir: &Path,
    config: &Path,
    registration: RegistrationMode,
    rpc_url: &str,
    service_sockets: BTreeMap<String, std::path::PathBuf>,
) -> EndpointInfo {
    EndpointInfo {
        environment_id: "test".into(),
        registration,
        hardfork: None,
        upstream_rpc_url: if registration == RegistrationMode::Required {
            "http://localhost:8545".into()
        } else {
            String::new()
        },
        anchor_number: 0,
        anchor_hash: "0x00".into(),
        rpc_url: rpc_url.into(),
        chain_id: if registration == RegistrationMode::Required {
            31337
        } else {
            0
        },
        session_registry: "".into(),
        workload_registry: "".into(),
        base_image_registry: "".into(),
        state: "ready".into(),
        workloads: BTreeMap::from([(
            "app".into(),
            WorkloadEndpoint {
                version: Some("1".into()),
                config_file: config.to_path_buf(),
                workload_dir: dir.to_path_buf(),
                portal_socket: dir.join("portal.sock"),
                service_sockets,
                staged_manifest: None,
                archive_root: None,
                loaded_images: BTreeMap::new(),
                owner_fingerprint: None,
                publisher_fingerprint: "".into(),
                workload_id: None,
                session_id: None,
                state: "ready".into(),
                error: None,
                env: BTreeMap::from([
                    (
                        "EMULATOR_ROOTFS".into(),
                        dir.join("snapshot").display().to_string(),
                    ),
                    ("MAIN_SECRET".into(), "only-main".into()),
                    ("SHARED".into(), "main".into()),
                ]),
            },
        )]),
    }
}

#[test]
fn compose_scopes_service_environment_and_file_mounts() {
    let tmp = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let dir = tmp.path();
    std::fs::create_dir(dir.join("measured-data")).unwrap();
    std::fs::write(dir.join("measured-data/main"), "secret").unwrap();
    std::fs::write(dir.join("measured-data/side"), "public").unwrap();
    let snapshot = dir.join("snapshot/atakit-portal/measured-data");
    std::fs::create_dir_all(&snapshot).unwrap();
    std::fs::write(snapshot.join("main"), "frozen-main").unwrap();
    std::fs::write(snapshot.join("side"), "frozen-side").unwrap();
    let config = dir.join("atakit-workload.toml");
    let base_toml = "format=18\n[workload]\nname='app'\nversion='1'\nbase-image-mode='whitelist'\ngpu=false\nimage={build='.'}\natakit-portal=true\nmeasured-data=['/main']\n[workload.environment]\nMAIN_SECRET='only-main'\nPORTAL_SOCKET='/run/atakit-portal.sock'\nRPC_URL='http://business-chain:8545'\nDATA_DIR='/custom-data'\nMEASURED_DATA_DIR='/custom-measured'\nUNMEASURED_DATA_DIR='/custom-unmeasured'\nSHARED='main'\nLITERAL='a${NOT_AN_ENV}b$tail'\n[dependencies.side]\nimage='example:2'\ngpu=false\nmeasured-data=['/side']\n[dependencies.side.environment]\nSHARED='side'\n";
    std::fs::write(&config, base_toml).unwrap();

    let e = make_endpoint_info(
        dir,
        &config,
        RegistrationMode::Required,
        "http://127.0.0.1:8546",
        BTreeMap::new(),
    );
    let native = compose::project_with_transport;
    let no_ports = serde_json::Map::new();
    assert!(native(&e, &["app".into()], &no_ports, dir, PortalTransport::Native).is_err());

    let socket = dir.join("portal.sock");
    std::fs::write(&socket, "not a socket").unwrap();
    assert!(
        native(&e, &["app".into()], &no_ports, dir, PortalTransport::Native)
            .unwrap_err()
            .to_string()
            .contains("not a Unix socket")
    );
    std::fs::remove_file(&socket).unwrap();
    let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    let direct = native(&e, &["app".into()], &no_ports, dir, PortalTransport::Native).unwrap();
    assert!(direct["services"].get("app-portal-bridge").is_none());
    assert!(!dir.join("bridges").exists());
    assert!(direct["volumes"].as_object().unwrap().is_empty());
    let mount = direct["services"]["app"]["volumes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|mount| mount["target"] == "/run/atakit-portal.sock")
        .unwrap();
    assert_eq!(
        mount,
        &json!({"type":"bind","source":socket,"target":"/run/atakit-portal.sock","read_only":true})
    );
    assert!(mount.get("bind").is_none());
    assert!(!direct["services"]["app-side"]["volumes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|mount| mount["target"] == "/run/atakit-portal.sock"));

    let mut two = e.clone();
    two.workloads
        .insert("api".into(), e.workloads["app"].clone());
    let api = native(
        &two,
        &["api".into()],
        &no_ports,
        dir,
        PortalTransport::Native,
    )
    .unwrap();
    let together = native(
        &two,
        &["app".into(), "api".into()],
        &no_ports,
        dir,
        PortalTransport::Native,
    )
    .unwrap();
    let reversed = native(
        &two,
        &["api".into(), "app".into()],
        &no_ports,
        dir,
        PortalTransport::Native,
    )
    .unwrap();
    assert_ne!(direct["name"], api["name"]);
    assert_ne!(direct["name"], together["name"]);
    assert_eq!(together["name"], reversed["name"]);
    // Distinct workload aliases produce distinct deterministic container names.
    assert_eq!(
        together["services"]["app"]["container_name"],
        "atakit-emu-app"
    );
    assert_eq!(
        together["services"]["api"]["container_name"],
        "atakit-emu-api"
    );

    let ports =
        serde_json::from_value(json!({"app":{"portal_port":9999,"token":"test-token"}})).unwrap();
    let doc = compose::project(&e, &["app".into()], &ports, dir).unwrap();
    assert!(doc["services"]["app"]["volumes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|mount| mount["source"].as_str() == Some(snapshot.join("main").to_str().unwrap())));
    let main_env = &doc["services"]["app"]["environment"];
    assert!(main_env.get("EMULATOR_ROOTFS").is_none());
    let expected_rpc = if cfg!(target_os = "linux") {
        "http://127.0.0.1:8546/"
    } else {
        "http://host.docker.internal:8546/"
    };
    assert_eq!(main_env["EMULATOR_RPC_URL"], expected_rpc);
    assert_eq!(
        doc["services"]["app-side"]["environment"]["EMULATOR_RPC_URL"],
        expected_rpc
    );
    assert_eq!(
        direct["services"]["app"]["environment"]["EMULATOR_RPC_URL"],
        expected_rpc
    );

    assert_eq!(main_env["PORTAL_SOCKET"], "/run/atakit-portal.sock");
    assert_eq!(main_env["RPC_URL"], "http://business-chain:8545");
    assert_eq!(main_env["DATA_DIR"], "/custom-data");
    assert_eq!(main_env["MEASURED_DATA_DIR"], "/custom-measured");
    assert_eq!(main_env["UNMEASURED_DATA_DIR"], "/custom-unmeasured");
    for key in [
        "RPC_URL",
        "DATA_DIR",
        "MEASURED_DATA_DIR",
        "UNMEASURED_DATA_DIR",
        "PORTAL_SOCKET",
    ] {
        assert!(doc["services"]["app-side"]["environment"]
            .get(key)
            .is_none());
    }
    assert_eq!(main_env["LITERAL"], "a$${NOT_AN_ENV}b$$tail");
    let socket_mount = doc["services"]["app"]["volumes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|mount| mount["target"] == "/run/atakit-portal.sock")
        .expect("Portal socket at canonical path");
    assert_eq!(socket_mount["volume"]["subpath"], "atakit-portal.sock");
    assert_eq!(socket_mount["read_only"], true);
    let implicit = compose::project(&e, &[], &ports, dir).unwrap();
    assert_eq!(implicit, doc);
    let mut multiple = e.clone();
    multiple
        .workloads
        .insert("another".into(), e.workloads["app"].clone());
    assert!(compose::project(&multiple, &[], &ports, dir)
        .unwrap_err()
        .to_string()
        .contains("--workload is required"));
    let script = std::fs::read_to_string(dir.join("bridges/app-connect.sh")).unwrap();
    assert!(script.contains("exec socat -u STDIN STDOUT"));
    assert!(!script.contains("ignoreeof"));
    assert_eq!(doc["services"]["app"]["group_add"], json!(["65530"]));
    assert!(doc["services"]["app-portal-bridge"]["command"][0]
        .as_str()
        .unwrap()
        .contains("mode=0660,group=65530"));
    assert_eq!(doc["services"]["app-side"]["environment"]["SHARED"], "side");
    assert!(doc["services"]["app-side"]["environment"]
        .get("MAIN_SECRET")
        .is_none());
    let mounts = doc["services"]["app-side"]["volumes"].as_array().unwrap();
    assert_eq!(mounts.len(), 1);
    assert_eq!(mounts[0]["target"], "/atakit-portal/measured-data/side");
    assert!(!doc["services"]["app-side"]
        .to_string()
        .contains("test-token"));
    assert!(doc["services"]["app-side"]["environment"]
        .get("PORTAL_SOCKET")
        .is_none());

    // Reserved EMULATOR_RPC_URL rejected in chain-bound mode
    std::fs::write(
        &config,
        base_toml.replace(
            "SHARED='main'",
            "SHARED='main'\nEMULATOR_RPC_URL='http://wrong-chain'",
        ),
    )
    .unwrap();
    assert!(compose::project(&e, &["app".into()], &ports, dir)
        .unwrap_err()
        .to_string()
        .contains("reserved environment variable EMULATOR_RPC_URL"));
    std::fs::write(&config, base_toml).unwrap();

    // atakit-portal = false omits bridge and socket mount
    std::fs::write(
        &config,
        base_toml.replace("atakit-portal=true", "atakit-portal=false"),
    )
    .unwrap();
    let no_portal = compose::project(&e, &[], &serde_json::Map::new(), dir).unwrap();
    assert!(no_portal["services"].get("app-portal-bridge").is_none());
    assert_eq!(
        no_portal["services"]["app"]["environment"]["PORTAL_SOCKET"],
        "/run/atakit-portal.sock"
    );
    assert!(!no_portal["services"]["app"]["volumes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|mount| mount["target"] == "/run/atakit-portal.sock"));
    std::fs::write(&config, base_toml).unwrap();

    // Baby-container workloads are now supported by Compose emulation!
    for declaration in [
        "[baby-container]\nenabled=true\n",
        "[baby-container]\nenabled=true\n[baby-container.slots.job]\nparent-service='app'\ngpu=false\n",
    ] {
        std::fs::write(&config, format!("{base_toml}\n{declaration}")).unwrap();
        let projected = compose::project(&e, &["app".into()], &ports, dir).unwrap();
        assert_eq!(
            projected["services"]["app"]["container_name"],
            "atakit-emu-app"
        );
    }

    // Format 14+ storage `access = ["read"]` vs `["read", "write"]` with disk encryption policy preserved
    for policy in [
        "unlock_method=['tpm'],bind=['platform','baseimage','workload']",
        "unlock_method=[],bind=['workload']",
    ] {
        let source = format!("{base_toml}\n[workload.storage.data]\ndisk='data'\nbase-path='/shared'\nmount-path='/data'\naccess=['read']\n[dependencies.side.storage.data]\ndisk='data'\nbase-path='/shared'\nmount-path='/side-data'\naccess=['read','write']\n[disks.data]\nsize='1GB'\nencryption={{{policy}}}\n");
        std::fs::write(&config, &source).unwrap();
        let data = dir.join("data/app/data/shared");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::write(data.join("retained"), "existing data").unwrap();
        let projected = compose::project(&e, &["app".into()], &ports, dir).unwrap();
        for (service, target, read_only) in
            [("app", "/data", true), ("app-side", "/side-data", false)]
        {
            let mount = projected["services"][service]["volumes"]
                .as_array()
                .unwrap()
                .iter()
                .find(|mount| mount["target"] == target)
                .unwrap();
            assert_eq!(mount["type"], "bind");
            assert_eq!(mount["source"], data.display().to_string());
            assert_eq!(mount["read_only"], read_only);
        }
        assert_eq!(
            std::fs::read_to_string(data.join("retained")).unwrap(),
            "existing data"
        );
        assert_eq!(std::fs::read_to_string(&config).unwrap(), source);
    }
}

#[test]
fn compose_emits_portal_runtime_parity_fields_and_escapes_dollars() {
    let tmp = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let dir = tmp.path();
    std::fs::create_dir_all(dir.join("unmeasured-data")).unwrap();
    std::fs::write(dir.join("unmeasured-data/present.conf"), "hello").unwrap();

    let config = dir.join("atakit-workload.toml");
    let toml = r#"
format = 18

[package]
unmeasured-data = ["/present.conf", "/absent-optional.conf"]

[workload]
name = "app"
version = "1.0.0"
base-image-mode = "whitelist"
image = { build = "services/api", containerfile = "Containerfile.dev", args = { FOO = "bar" } }
gpu = true
nofile = 65536
cpuset = "0"
cap-add = ["NET_RAW", "NET_ADMIN"]
cap-drop = ["MKNOD", "CHOWN"]
command = "echo $HOME ${USER}"
entrypoint = ["/bin/sh", "-c", "exec $APP_BIN ${ARG}"]
ip-env = true
unmeasured-data = true
[workload.environment]
ATAKIT_PUBLIC_IP = "203.0.113.1"
ATAKIT_INTERNAL_IP = "10.0.0.1"
PRICE = "$100"

[dependencies.worker]
image = "worker:latest"
gpu = false
cpuset = "9999"
cpuset-policy = { required = false }
ip-env = true
command = ["run", "$ITEM", "${OPT}"]
entrypoint = "sh -c $BOOT"
"#;
    std::fs::write(&config, toml).unwrap();

    let e = make_endpoint_info(dir, &config, RegistrationMode::Off, "", BTreeMap::new());
    let doc = compose::project_with_transport(
        &e,
        &["app".into()],
        &serde_json::Map::new(),
        dir,
        PortalTransport::Native,
    )
    .unwrap();

    let app = &doc["services"]["app"];
    assert_eq!(app["container_name"], "atakit-emu-app");
    assert_eq!(app["read_only"], true);
    assert_eq!(app["pids_limit"], 4096);
    assert_eq!(
        app["ulimits"],
        json!({ "nofile": { "soft": 65536, "hard": 65536 } })
    );
    assert_eq!(app["cpuset"], "0");
    assert_eq!(app["cap_add"], json!(["NET_ADMIN", "NET_RAW"]));
    assert_eq!(app["cap_drop"], json!(["CHOWN", "MKNOD"]));
    assert_eq!(app["devices"], json!(["nvidia.com/gpu=0"]));

    // Dockerfile resolved relative to build.context, NOT workload_dir!
    assert_eq!(
        app["build"]["context"],
        dir.join("services/api").display().to_string()
    );
    assert_eq!(
        app["build"]["dockerfile"],
        dir.join("services/api/Containerfile.dev")
            .display()
            .to_string()
    );
    assert_eq!(app["build"]["args"], json!({"FOO": "bar"}));

    // `$` escaped as `$$` in command & entrypoint (string & array forms) and env
    assert_eq!(app["command"], "echo $$HOME $${USER}");
    assert_eq!(
        app["entrypoint"],
        json!(["/bin/sh", "-c", "exec $$APP_BIN $${ARG}"])
    );
    assert_eq!(app["environment"]["PRICE"], "$$100");
    // ip-env overrides supplied ATAKIT_PUBLIC_IP / ATAKIT_INTERNAL_IP last
    assert_eq!(app["environment"]["ATAKIT_PUBLIC_IP"], "127.0.0.1");
    assert_eq!(app["environment"]["ATAKIT_INTERNAL_IP"], "127.0.0.1");
    // Local-bound (RegistrationMode::Off) omits EMULATOR_RPC_URL
    assert!(app["environment"].get("EMULATOR_RPC_URL").is_none());

    // Unmeasured data: present file mounted read-only, missing file skipped cleanly
    let app_mounts = app["volumes"].as_array().unwrap();
    assert_eq!(app_mounts.len(), 1);
    assert_eq!(
        app_mounts[0]["target"],
        "/atakit-portal/unmeasured-data/present.conf"
    );
    assert_eq!(app_mounts[0]["read_only"], true);

    let worker = &doc["services"]["app-worker"];
    assert_eq!(worker["container_name"], "atakit-emu-app-worker");
    assert_eq!(worker["read_only"], true);
    assert_eq!(worker["pids_limit"], 4096);
    assert_eq!(
        worker["ulimits"],
        json!({ "nofile": { "soft": 1048576, "hard": 1048576 } })
    );
    // Unavailable cpuset with required=false skipped cleanly
    assert!(worker.get("cpuset").is_none());
    // gpu=false omits devices
    assert!(worker.get("devices").is_none());
    assert!(worker.get("cap_add").is_none());
    assert!(worker.get("cap_drop").is_none());
    assert_eq!(worker["command"], json!(["run", "$$ITEM", "$${OPT}"]));
    assert_eq!(worker["entrypoint"], "sh -c $$BOOT");
    assert_eq!(worker["environment"]["ATAKIT_PUBLIC_IP"], "127.0.0.1");
    assert_eq!(worker["environment"]["ATAKIT_INTERNAL_IP"], "127.0.0.1");
    assert!(worker["environment"].get("EMULATOR_RPC_URL").is_none());
}

#[test]
fn compose_rejects_unavailable_required_cpuset_and_non_format_18() {
    let tmp = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let dir = tmp.path();
    let config = dir.join("atakit-workload.toml");
    let e = make_endpoint_info(dir, &config, RegistrationMode::Off, "", BTreeMap::new());

    // Required cpuset with unavailable CPU fails
    std::fs::write(
        &config,
        "format=18\n[workload]\nname='app'\nversion='1'\nbase-image-mode='whitelist'\ngpu=false\nimage='example:1'\ncpuset='9999'\ncpuset-policy={required=true}\n",
    )
    .unwrap();
    let cpu_err = compose::project_with_transport(
        &e,
        &["app".into()],
        &serde_json::Map::new(),
        dir,
        PortalTransport::Native,
    )
    .unwrap_err()
    .to_string();
    assert!(cpu_err.contains("unavailable on this host"), "{cpu_err}");

    // Non-format-18 fails startup format gate
    std::fs::write(
        &config,
        "format=16\n[workload]\nname='app'\nversion='1'\nbase-image-mode='whitelist'\nimage='example:1'\n",
    )
    .unwrap();
    let err = compose::project_with_transport(
        &e,
        &["app".into()],
        &serde_json::Map::new(),
        dir,
        PortalTransport::Native,
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("format 18"), "{err}");
}

#[test]
fn compose_uses_per_service_portal_sockets_and_bridges() {
    let tmp = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let dir = tmp.path();
    let config = dir.join("atakit-workload.toml");
    std::fs::write(
        &config,
        r#"
format = 18
[workload]
name = "app"
version = "1"
base-image-mode = "whitelist"
gpu = false
image = "app:1"
atakit-portal = true

[dependencies.signer]
image = "signer:1"
gpu = false
atakit-portal = true
"#,
    )
    .unwrap();

    let main_sock = dir.join("main.sock");
    let signer_sock = dir.join("signer.sock");
    let _main_listener = std::os::unix::net::UnixListener::bind(&main_sock).unwrap();
    let _signer_listener = std::os::unix::net::UnixListener::bind(&signer_sock).unwrap();

    let e = make_endpoint_info(
        dir,
        &config,
        RegistrationMode::Off,
        "",
        BTreeMap::from([
            ("app".into(), main_sock.clone()),
            ("signer".into(), signer_sock.clone()),
        ]),
    );

    // Native transport mounts distinct per-service Unix sockets
    let native = compose::project_with_transport(
        &e,
        &["app".into()],
        &serde_json::Map::new(),
        dir,
        PortalTransport::Native,
    )
    .unwrap();
    let app_sock_mount = native["services"]["app"]["volumes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["target"] == "/run/atakit-portal.sock")
        .unwrap();
    assert_eq!(app_sock_mount["source"], main_sock.display().to_string());
    let signer_sock_mount = native["services"]["app-signer"]["volumes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["target"] == "/run/atakit-portal.sock")
        .unwrap();
    assert_eq!(
        signer_sock_mount["source"],
        signer_sock.display().to_string()
    );

    // Bridge transport creates separate sidecars, volumes, and credentials per service
    let bridge_ports = serde_json::from_value(json!({
        "app:app": { "portal_port": 10001, "token": "main-token" },
        "app:signer": { "portal_port": 10002, "token": "signer-token" },
    }))
    .unwrap();
    let bridged = compose::project_with_transport(
        &e,
        &["app".into()],
        &bridge_ports,
        dir,
        PortalTransport::Bridge,
    )
    .unwrap();
    assert_eq!(
        bridged["services"]["app-portal-bridge"]["environment"]["PORTAL_BRIDGE_TOKEN"],
        "main-token"
    );
    assert_eq!(
        bridged["services"]["app-signer-portal-bridge"]["environment"]["PORTAL_BRIDGE_TOKEN"],
        "signer-token"
    );
    assert!(bridged["volumes"].get("app-portal").is_some());
    assert!(bridged["volumes"].get("app-signer-portal").is_some());
    assert!(bridged["services"]["app"]["depends_on"]
        .get("app-portal-bridge")
        .is_some());
    assert!(bridged["services"]["app-signer"]["depends_on"]
        .get("app-signer-portal-bridge")
        .is_some());
}

#[test]
fn compose_network_mode_switches_between_local_bridge_and_chain_host() {
    let tmp = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let dir = tmp.path();
    let config = dir.join("atakit-workload.toml");
    std::fs::write(
        &config,
        r#"
format = 18
[workload]
name = "app"
version = "1"
base-image-mode = "whitelist"
gpu = false
image = "app:1"
ports = ["18080:80/tcp"]

[dependencies.redis]
image = "redis:7"
gpu = false
ports = ["16379:6379"]
"#,
    )
    .unwrap();

    // Local-bound (RegistrationMode::Off): bridge network with service-name aliases, port remaps allowed on all OSes!
    let local = make_endpoint_info(dir, &config, RegistrationMode::Off, "", BTreeMap::new());
    let doc = compose::project_with_transport(
        &local,
        &["app".into()],
        &serde_json::Map::new(),
        dir,
        PortalTransport::Native,
    )
    .unwrap();
    assert_eq!(doc["networks"]["app-net"], json!({"driver": "bridge"}));
    assert!(doc["services"]["app"].get("network_mode").is_none());
    assert_eq!(doc["services"]["app"]["ports"], json!(["18080:80/tcp"]));
    assert_eq!(
        doc["services"]["app"]["networks"]["app-net"]["aliases"],
        json!(["app"])
    );
    assert_eq!(
        doc["services"]["app-redis"]["networks"]["app-net"]["aliases"],
        json!(["redis", "app-redis"])
    );
    assert!(doc["services"]["app"]["environment"]
        .get("EMULATOR_RPC_URL")
        .is_none());

    // Chain-bound (RegistrationMode::Required): on Linux uses network_mode=host and rejects port remaps
    let chain = make_endpoint_info(
        dir,
        &config,
        RegistrationMode::Required,
        "http://127.0.0.1:8546",
        BTreeMap::new(),
    );
    if cfg!(target_os = "linux") {
        let err = compose::project_with_transport(
            &chain,
            &["app".into()],
            &serde_json::Map::new(),
            dir,
            PortalTransport::Native,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("cannot remap port"), "{err}");

        // Equal host/container ports succeed with network_mode: host
        std::fs::write(
            &config,
            r#"
format = 18
[workload]
name = "app"
version = "1"
base-image-mode = "whitelist"
gpu = false
image = "app:1"
ports = ["8080:8080/tcp"]
"#,
        )
        .unwrap();
        let host_doc = compose::project_with_transport(
            &chain,
            &["app".into()],
            &serde_json::Map::new(),
            dir,
            PortalTransport::Native,
        )
        .unwrap();
        assert_eq!(host_doc["services"]["app"]["network_mode"], "host");
        assert!(host_doc["services"]["app"].get("ports").is_none());
        assert_eq!(
            host_doc["services"]["app"]["environment"]["EMULATOR_RPC_URL"],
            "http://127.0.0.1:8546/"
        );
    }
}

#[tokio::test]
async fn bridge_requires_credential_before_reaching_private_socket() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpStream, UnixListener};
    let tmp = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let path = tmp.path().join("private.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let (port, token, task) = compose::start_bridge(path).await.unwrap();
    let mut denied = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    denied.write_all(&[b'x'; 65]).await.unwrap();
    let mut byte = [0];
    assert_eq!(denied.read(&mut byte).await.unwrap(), 0);
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(20), listener.accept())
            .await
            .is_err()
    );
    let mut allowed = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    allowed
        .write_all(format!("{token}\nhello").as_bytes())
        .await
        .unwrap();
    let (mut socket, _) = listener.accept().await.unwrap();
    let mut body = [0; 5];
    socket.read_exact(&mut body).await.unwrap();
    assert_eq!(&body, b"hello");
    // HTTP clients await a response while keeping their request stream open.
    socket.write_all(b"response").await.unwrap();
    let mut response = [0; 8];
    tokio::time::timeout(
        std::time::Duration::from_secs(1),
        allowed.read_exact(&mut response),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(&response, b"response");
    task.abort();
}

#[test]
fn compose_file_is_yaml_and_preserves_string_values_and_permissions() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("compose.yaml");
    let document = json!({"services":{"app":{
        "image":"example:1",
        "environment":{"BOOLEAN":"true","NUMBER":"123","EMPTY":"", "NULL":"null", "LITERAL":"a$${NOT_AN_ENV}", "MULTILINE":"first\nsecond"},
        "ports":["3000:3000"],
        "command":["/bin/sh","-c","printf '%s\\n' \"hello: world\""]
    }}});
    compose::write_compose(&path, &document).unwrap();
    let content = std::fs::read_to_string(&path).unwrap();
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&content).unwrap(),
        document
    );
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    compose::write_compose(&path, &document).unwrap();
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
fn compose_paths_are_scoped_and_group_order_is_irrelevant() {
    let dir = tempfile::tempdir().unwrap();
    let a = vec!["app".to_string()];
    let b = vec!["api".to_string()];
    let ab = vec!["app".to_string(), "api".to_string()];
    let ba = vec!["api".to_string(), "app".to_string()];
    let path = |names: &[String]| compose::default_output(dir.path(), names).unwrap();
    assert_eq!(path(&a), dir.path().join("app/compose.yaml"));
    assert_ne!(path(&a), path(&b));
    assert_ne!(path(&a), path(&ab));
    assert_eq!(path(&ab), path(&ba));
    for invalid in [
        vec![],
        vec!["../escape".into()],
        vec!["app".into(), "app".into()],
        vec!["compose".into()],
    ] {
        assert!(compose::default_output(dir.path(), &invalid).is_err());
    }
}

#[test]
fn private_memory_and_one_named_volume_per_directory() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().canonicalize().unwrap();
    let config = dir.join("atakit-workload.toml");
    std::fs::write(
        &config,
        r#"
format = 18
[shared-dirs.bus]
size = "2MB"
[workload]
name = "app"
version = "1"
base-image-mode = "blacklist"
image = "app:latest"
atakit-portal = false
[workload.storage.client]
shared-dir = "bus"
mount-path = "/run/${CLIENT_DIR}"
access = ["read"]
[dependencies.side]
image = "worker:latest"
shm-size = "1GB"
[dependencies.side.storage.listener]
shared-dir = "bus"
mount-path = "/run/server"
access = ["read","write"]
"#,
    )
    .unwrap();
    let endpoint = make_endpoint_info(
        &dir,
        &config,
        RegistrationMode::Required,
        "http://127.0.0.1:8546",
        BTreeMap::new(),
    );
    let doc = compose::project_with_transport(
        &endpoint,
        &["app".into()],
        &serde_json::Map::new(),
        &dir,
        PortalTransport::Native,
    )
    .unwrap();
    let volumes = doc["volumes"].as_object().unwrap();
    assert_eq!(volumes.len(), 1);
    let (id, volume) = volumes.iter().next().unwrap();
    assert_eq!(volume["driver_opts"]["type"], "tmpfs");
    assert_eq!(
        volume["driver_opts"]["o"],
        "size=2097152,mode=1777,noexec,nosuid,nodev"
    );
    for (service, size, target, ro) in [
        ("app", 67108864, "/run/$${CLIENT_DIR}", true),
        ("app-side", 1073741824, "/run/server", false),
    ] {
        let s = &doc["services"][service];
        assert_eq!(s["ipc"], "private");
        assert_eq!(s["shm_size"], size);
        let m = s["volumes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["target"] == target)
            .unwrap();
        assert_eq!(m["type"], "volume");
        assert_eq!(m["source"], id.as_str());
        assert_eq!(m["read_only"], ro);
        assert_eq!(m["volume"]["nocopy"], true);
    }
}
