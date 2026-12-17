//! Integration tests for all 11 `/baby-container/*` Portal socket endpoints,
//! served through `portal::router(..., Some(baby::routes(...)))` over Unix sockets.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use atakit_emulator::baby::{
    self, BabyInstanceStatus, BabyRegistry, BabyRegistryConfig, BabyServiceState,
    BabySlotLifecycle, BabySlotPolicy, BabySlotStorage, BabyWorkloadPolicy, MockBabyEngine,
    MockStep, MAX_BABY_CONTROL_BODY_BYTES,
};
use atakit_emulator::portal::{self, ApiState, ServiceSocketIdentity};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::sync::{watch, RwLock};

fn append_tar(tar: &mut tar::Builder<Vec<u8>>, name: &str, data: &[u8]) {
    let mut header = tar::Header::new_gnu();
    header.set_size(data.len() as u64);
    header.set_mode(0o644);
    header.set_cksum();
    tar.append_data(&mut header, name, data).unwrap();
}

/// Build a valid single-image Docker archive tar with a hashed config filename
/// (compatible with both Portal's archive validator and `atakit_workload::image_meta::read_image_id`).
fn make_docker_archive(marker: &str, layer_payload: &[u8]) -> (Vec<u8>, String) {
    let mut layer = tar::Builder::new(Vec::new());
    append_tar(&mut layer, "marker.txt", layer_payload);
    let layer_bytes = layer.into_inner().unwrap();

    let config = json!({
        "architecture": "amd64",
        "os": "linux",
        "config": { "Env": [format!("MARKER={marker}")] },
        "rootfs": {
            "type": "layers",
            "diff_ids": [format!("sha256:{:x}", Sha256::digest(&layer_bytes))]
        }
    });
    let config_bytes = serde_json::to_vec(&config).unwrap();
    let config_hex = format!("{:x}", Sha256::digest(&config_bytes));
    let config_path = format!("blobs/sha256/{config_hex}");

    let manifest = json!([{
        "Config": config_path,
        "RepoTags": ["embedded/test:v1"],
        "Layers": ["layer.tar"]
    }]);
    let manifest_bytes = serde_json::to_vec(&manifest).unwrap();

    let mut tar = tar::Builder::new(Vec::new());
    append_tar(&mut tar, "manifest.json", &manifest_bytes);
    append_tar(&mut tar, &config_path, &config_bytes);
    append_tar(&mut tar, "layer.tar", &layer_bytes);
    (tar.into_inner().unwrap(), format!("sha256:{config_hex}"))
}

fn make_simple_archive(marker: &str) -> (Vec<u8>, String) {
    make_docker_archive(marker, marker.as_bytes())
}

struct TestHarness {
    _dir: tempfile::TempDir,
    engine: Arc<MockBabyEngine>,
    registry: Arc<BabyRegistry>,
    api_client: reqwest::Client,
    other_client: reqwest::Client,
    native_client: reqwest::Client,
    disabled_client: reqwest::Client,
    _shutdown: watch::Sender<bool>,
}

impl TestHarness {
    async fn new(
        policy: BabyWorkloadPolicy,
        mut config_tweak: impl FnMut(&mut BabyRegistryConfig),
    ) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let runtime_dir = dir.path().join("runtime");
        std::fs::create_dir_all(&runtime_dir).unwrap();
        let mut config =
            BabyRegistryConfig::new("deadbeef1234", &policy.workload_name, runtime_dir);
        config.max_concurrent = 4;
        config_tweak(&mut config);

        let engine = Arc::new(MockBabyEngine::new());
        let registry = Arc::new(BabyRegistry::new(config, policy.clone(), engine.clone()));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let api_client = spawn_socket(
            dir.path().join("api.sock"),
            &policy.workload_name,
            "api",
            true,
            false,
            registry.clone(),
            shutdown_rx.clone(),
        );
        let other_client = spawn_socket(
            dir.path().join("other.sock"),
            &policy.workload_name,
            "other",
            true,
            false,
            registry.clone(),
            shutdown_rx.clone(),
        );
        let native_client = spawn_socket(
            dir.path().join("native.sock"),
            &policy.workload_name,
            "api",
            true,
            true,
            registry.clone(),
            shutdown_rx.clone(),
        );
        let disabled_client = spawn_socket(
            dir.path().join("disabled.sock"),
            &policy.workload_name,
            "api",
            false,
            false,
            registry.clone(),
            shutdown_rx,
        );

        Self {
            _dir: dir,
            engine,
            registry,
            api_client,
            other_client,
            native_client,
            disabled_client,
            _shutdown: shutdown_tx,
        }
    }
}

fn spawn_socket(
    sock_path: std::path::PathBuf,
    workload_name: &str,
    service_name: &str,
    allow_baby_container: bool,
    native_process_mode: bool,
    registry: Arc<BabyRegistry>,
    shutdown: watch::Receiver<bool>,
) -> reqwest::Client {
    let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
    let api_state = ApiState {
        session: Arc::new(RwLock::new(None)),
        public_status: None,
        identity: ServiceSocketIdentity {
            workload_name: workload_name.to_string(),
            service_name: service_name.to_string(),
            allow_sign_message: true,
            allow_baby_container,
        },
    };
    let baby_state = BabyServiceState {
        registry,
        service_name: service_name.to_string(),
        allow_baby_container,
        native_process_mode,
    };
    let app = portal::router(api_state, Some(baby::routes(baby_state)));
    tokio::spawn(async move {
        let _ = portal::serve_router(listener, app, shutdown).await;
    });
    reqwest::Client::builder()
        .unix_socket(sock_path)
        .build()
        .unwrap()
}

fn default_policy() -> BabyWorkloadPolicy {
    let mut single_slot = BabySlotPolicy::minimal("api");
    single_slot.image_selection = "single".to_string();
    single_slot.max_instances = 2;
    single_slot.cpuset = Some("0-3".to_string());
    single_slot.allowed_capabilities = vec![
        "CHOWN".into(),
        "SETUID".into(),
        "SETGID".into(),
        "SYS_CHROOT".into(),
    ];
    single_slot.gpu = true;
    single_slot.ip_env = true;
    single_slot.nofile = Some(65536);
    single_slot.shm_size = 1 << 30;
    single_slot.storage.insert(
        "sockets".into(),
        BabySlotStorage {
            shared_dir: Some(("rpc".into(), 1 << 20)),
            disk: String::new(),
            base_path: String::new(),
            mount_path: "/run/rpc".into(),
            scope: String::new(),
            read_only: true,
            executable: false,
            baby_permission: "ro".into(),
        },
    );
    single_slot.lifecycle = BabySlotLifecycle {
        image_retention: "session".into(),
        instance_retention: "ephemeral".into(),
        restart: "manual".into(),
        rootfs: "read-only".into(),
    };
    single_slot.storage.insert(
        "work".into(),
        BabySlotStorage {
            shared_dir: None,
            disk: "data".into(),
            base_path: "/jobs".into(),
            mount_path: "/work".into(),
            scope: "instance".into(),
            read_only: false,
            executable: false,
            baby_permission: "rw".into(),
        },
    );

    let mut multi_slot = BabySlotPolicy::minimal("api");
    multi_slot.image_selection = "multiple".to_string();
    multi_slot.max_instances = 3;
    multi_slot.lifecycle.image_retention = "disk".to_string();

    let mut writable_slot = BabySlotPolicy::minimal("api");
    writable_slot.image_selection = "single".to_string();
    writable_slot.max_instances = 1;
    writable_slot.lifecycle = BabySlotLifecycle {
        image_retention: "disk".into(),
        instance_retention: "disk".into(),
        restart: "on-workload-start".into(),
        rootfs: "writable".into(),
    };

    let mut other_slot = BabySlotPolicy::minimal("other");
    other_slot.image_selection = "single".to_string();
    other_slot.max_instances = 1;

    let mut slots = BTreeMap::new();
    slots.insert("analysis-job".into(), single_slot);
    slots.insert("multi-job".into(), multi_slot);
    slots.insert("writable-job".into(), writable_slot);
    slots.insert("other-job".into(), other_slot);

    BabyWorkloadPolicy {
        workload_name: "app".into(),
        enabled: true,
        max_instances: 3,
        slots,
        workload_image_ids: Vec::new(),
        host_network_services: BTreeSet::new(),
    }
}

#[tokio::test]
async fn workload_mode_reserves_a_stable_instance_alias_across_replacements() {
    use atakit_core::workload_manifest::BabyNetwork;
    let mut policy = default_policy();
    policy.slots.get_mut("analysis-job").unwrap().network = Some(BabyNetwork::Workload);
    let h = TestHarness::new(policy, |config| config.workload_name = "example".into()).await;
    let send = |id: &str| {
        h.api_client
            .post("http://localhost/baby-container/create")
            .json(&json!({"slot":"analysis-job","instance_id":id}))
            .send()
    };
    for bad in ["Alice", "with_underscore", "tail-", &"a".repeat(64)] {
        assert_eq!(send(bad).await.unwrap().status(), 400);
    }
    let (a, _) = make_simple_archive("a");
    assert_eq!(
        h.api_client
            .post("http://localhost/baby-container/image/upload?slot=analysis-job")
            .body(a)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(send("alice").await.unwrap().status(), 200);
    let (b, _) = make_simple_archive("b");
    assert_eq!(
        h.api_client
            .post("http://localhost/baby-container/replace?slot=analysis-job&instance_id=alice")
            .body(b)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let specs = h.engine.launch_specs();
    assert_eq!(specs.len(), 2);
    for spec in specs {
        assert_eq!(spec.network, BabyNetwork::Workload);
        assert_eq!(spec.workload_name, "example");
        assert_eq!(spec.parent_container_name, "atakit-emu-example-api");
        let workload = hex::encode(Sha256::digest("example"));
        let bridge = format!("atakit-deadbeef1234-net-{}", &workload[..32]);
        let args = baby::build_cli_run_args(&spec);
        assert!(args
            .windows(2)
            .any(|p| p[0] == "--network" && p[1] == bridge));
        assert_eq!(
            BabyNetwork::alias(&spec.instance_id, &spec.slot_name),
            "alice.analysis-job.baby"
        );
    }
}

#[tokio::test]
async fn parent_network_uses_the_launch_name_of_the_main_service() {
    let mut policy = default_policy();
    policy.workload_name = "api".into();
    let h = TestHarness::new(policy, |config| config.workload_name = "example".into()).await;
    let (archive, _) = make_simple_archive("main");
    h.api_client
        .post("http://localhost/baby-container/image/upload?slot=analysis-job")
        .body(archive)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    h.api_client
        .post("http://localhost/baby-container/create")
        .json(&json!({"slot":"analysis-job","instance_id":"worker"}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    let args = atakit_emulator::baby::build_cli_run_args(&h.engine.launch_specs()[0]);
    assert!(args
        .windows(2)
        .any(|p| p == ["--network", "container:atakit-emu-example"]));
}

#[tokio::test]
async fn all_11_endpoints_happy_path_and_portal_status_codes() {
    use atakit_core::workload_manifest::BabyNetwork;
    let mut policy = default_policy();
    policy.slots.get_mut("analysis-job").unwrap().network = Some(BabyNetwork::None);
    let h = TestHarness::new(policy, |_| {}).await;
    let res = h
        .api_client
        .post("http://localhost/baby-container/create")
        .json(&json!({"slot":"analysis-job","network":"parent"}))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 400);
    h.engine.set_default_logs(b"hello from baby\nline two\n");

    // Existing Portal routes remain mounted alongside baby routes.
    let status = h
        .api_client
        .get("http://localhost/portal-external-api/status")
        .send()
        .await
        .unwrap();
    assert_eq!(status.status(), 200);

    // 1. POST /baby-container/image/upload -> 200 OK (not 201)
    let (tar_a, expected_id_a) = make_simple_archive("img-a");
    let res = h
        .api_client
        .post("http://localhost/baby-container/image/upload?slot=analysis-job")
        .body(tar_a.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    let body: Value = res.json().await.unwrap();
    assert_eq!(body, json!({"image_id": expected_id_a}));

    // Idempotent re-upload succeeds without calling engine.load_image again.
    let load_calls_before = h
        .engine
        .calls()
        .iter()
        .filter(|c| c.starts_with("load:"))
        .count();
    let res = h
        .api_client
        .post("http://localhost/baby-container/image/upload?slot=analysis-job")
        .body(tar_a)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    let load_calls_after = h
        .engine
        .calls()
        .iter()
        .filter(|c| c.starts_with("load:"))
        .count();
    assert_eq!(load_calls_before, load_calls_after);

    // 2. GET /baby-container/image/list -> 200 OK
    let res = h
        .api_client
        .get("http://localhost/baby-container/image/list?slot=analysis-job")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    let img_list: Value = res.json().await.unwrap();
    assert_eq!(
        img_list,
        json!({
            "images": [{
                "image_id": expected_id_a,
                "slot": "analysis-job",
                "uploaded_by": "api",
                "retention": "session"
            }]
        })
    );

    // 3. POST /baby-container/create -> 200 OK (not 201); supports both cap-add and cap_add,
    // omits image_id on single-image slot, auto-generates <slot>-<seq> ID.
    let res = h
        .api_client
        .post("http://localhost/baby-container/create")
        .json(&json!({
            "slot": "analysis-job",
            "cpuset": "1-2",
            "cap-add": ["CHOWN", "SETUID", "CHOWN"]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    let created: Value = res.json().await.unwrap();
    let inst = &created["instance"];
    let inst_id = inst["instance_id"].as_str().unwrap().to_string();
    assert!(inst_id.starts_with("analysis-job-"), "{inst_id}");
    assert_eq!(inst["slot"], "analysis-job");
    assert_eq!(inst["image_id"], expected_id_a);
    assert_eq!(inst["parent_service"], "api");
    assert_eq!(inst["cpuset"], "1,2");
    assert_eq!(inst["cap_add"], json!(["CHOWN", "SETUID"]));
    assert_eq!(inst["status"], "running");
    assert_eq!(inst["uid_slot"], 0);
    assert!(inst.get("root_generation").is_none());

    // Verify launch spec details passed to the engine.
    let specs = h.engine.launch_specs();
    assert_eq!(specs.len(), 1);
    assert_eq!(specs[0].parent_container_name, "atakit-emu-app-api");
    assert!(!specs[0].parent_host_network);
    assert!(specs[0].read_only_rootfs);
    assert!(specs[0].gpu);
    assert!(specs[0].ip_env);
    assert_eq!(specs[0].nofile, Some(65536));
    assert_eq!(specs[0].shm_size, 1 << 30);
    assert_eq!(specs[0].storage_mounts.len(), 2);
    let rpc = &specs[0].storage_mounts[0];
    assert_eq!(rpc.container_path, "/run/rpc");
    assert_eq!(rpc.shared_size, Some(1 << 20));
    assert!(rpc.read_only);
    assert!(rpc.host_path.to_str().unwrap().contains("-shared-"));
    assert_eq!(specs[0].storage_mounts[1].container_path, "/work");
    assert_eq!(
        specs[0].labels.get("io.atakit.managed").map(String::as_str),
        Some("true")
    );
    assert_eq!(
        specs[0]
            .labels
            .get("io.atakit.baby-slot")
            .map(String::as_str),
        Some("analysis-job")
    );

    // 4. GET /baby-container/list -> 200 OK
    let res = h
        .api_client
        .get("http://localhost/baby-container/list")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    let listed: Value = res.json().await.unwrap();
    assert_eq!(listed["images"].as_array().unwrap().len(), 1);
    assert_eq!(listed["instances"].as_array().unwrap().len(), 1);

    // 5. GET /baby-container/logs -> 200 OK
    let res = h
        .api_client
        .get(format!(
            "http://localhost/baby-container/logs?instance_id={inst_id}"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    let logs: Value = res.json().await.unwrap();
    assert_eq!(logs, json!({"logs": "hello from baby\nline two\n"}));

    // 6. POST /baby-container/stop -> 204 No Content (and idempotent)
    for _ in 0..2 {
        let res = h
            .api_client
            .post("http://localhost/baby-container/stop")
            .json(&json!({"instance_id": inst_id}))
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 204);
    }

    // 7. POST /baby-container/start -> 204 No Content (and idempotent while running)
    for _ in 0..2 {
        let res = h
            .api_client
            .post("http://localhost/baby-container/start")
            .json(&json!({"instance_id": inst_id}))
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 204);
    }

    // 8. POST /baby-container/replace -> 200 OK
    let (tar_b, expected_id_b) = make_simple_archive("img-b");
    let res = h
        .api_client
        .post(format!(
            "http://localhost/baby-container/replace?slot=analysis-job&instance_id={inst_id}"
        ))
        .body(tar_b)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    let replaced: Value = res.json().await.unwrap();
    assert_eq!(replaced["image_id"], expected_id_b);
    assert_eq!(replaced["instance"]["instance_id"], inst_id);
    assert_eq!(replaced["instance"]["uid_slot"], 0);
    assert_eq!(replaced["instance"]["cpuset"], "1,2");
    assert_eq!(replaced["instance"]["cap_add"], json!(["CHOWN", "SETUID"]));
    assert_eq!(replaced["instance"]["status"], "running");

    // 9. POST /baby-container/replace-all -> 200 OK
    let (tar_c, expected_id_c) = make_simple_archive("img-c");
    let res = h
        .api_client
        .post("http://localhost/baby-container/replace-all?slot=analysis-job")
        .body(tar_c)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    let replaced_all: Value = res.json().await.unwrap();
    assert_eq!(replaced_all["image_id"], expected_id_c);
    assert_eq!(replaced_all["instances"].as_array().unwrap().len(), 1);
    assert_eq!(replaced_all["instances"][0]["image_id"], expected_id_c);

    let launched = h.engine.launch_specs();
    assert_eq!(launched.len(), 4); // create, start, replace, replace-all
    assert!(launched.iter().all(|s| s.network == BabyNetwork::None));

    // 10. POST /baby-container/remove -> 204 No Content
    let res = h
        .api_client
        .post("http://localhost/baby-container/remove")
        .json(&json!({"instance_id": inst_id}))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 204);

    // 11. POST /baby-container/image/remove -> 204 No Content
    let res = h
        .api_client
        .post("http://localhost/baby-container/image/remove")
        .json(&json!({"image_id": expected_id_c}))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 204);
}

#[tokio::test]
async fn authorization_check_order_and_foreign_isolation() {
    let h = TestHarness::new(default_policy(), |_| {}).await;
    let (tar_a, id_a) = make_simple_archive("auth-a");

    // 1) 400 bad slot takes priority even on native/disabled/stopping sockets.
    for client in [&h.api_client, &h.native_client, &h.disabled_client] {
        let res = client
            .post("http://localhost/baby-container/create")
            .json(&json!({"slot": "-bad"}))
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 400);
        let body: Value = res.json().await.unwrap();
        assert!(body["error"]
            .as_str()
            .unwrap()
            .contains("stable identifier"));
    }

    // 2) 403 disabled for service & native_process_mode across routes.
    for client in [&h.native_client, &h.disabled_client] {
        for (method, path, json_body) in [
            ("GET", "/baby-container/list", None),
            ("GET", "/baby-container/image/list", None),
            (
                "POST",
                "/baby-container/create",
                Some(json!({"slot": "analysis-job"})),
            ),
            (
                "POST",
                "/baby-container/stop",
                Some(json!({"instance_id": "x"})),
            ),
            (
                "POST",
                "/baby-container/start",
                Some(json!({"instance_id": "x"})),
            ),
            (
                "POST",
                "/baby-container/remove",
                Some(json!({"instance_id": "x"})),
            ),
        ] {
            let req = match method {
                "GET" => client.get(format!("http://localhost{path}")),
                _ => client
                    .post(format!("http://localhost{path}"))
                    .json(&json_body.unwrap()),
            };
            let res = req.send().await.unwrap();
            assert_eq!(res.status(), 403, "{method} {path}");
            let v: Value = res.json().await.unwrap();
            assert_eq!(v["error"], "baby-container is disabled for this service");
        }
    }

    // 3) 404 unknown slot & 403 foreign slot ownership.
    let res = h
        .api_client
        .post("http://localhost/baby-container/create")
        .json(&json!({"slot": "does-not-exist"}))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 404);

    let res = h
        .other_client
        .post("http://localhost/baby-container/image/upload?slot=analysis-job")
        .body(tar_a.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 403);
    assert_eq!(
        res.json::<Value>().await.unwrap()["error"],
        "baby-container slot is owned by another service"
    );

    // 4) Foreign instance lookup -> 404 (not 403).
    assert_eq!(
        h.api_client
            .post("http://localhost/baby-container/image/upload?slot=analysis-job")
            .body(tar_a)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        h.api_client
            .post("http://localhost/baby-container/create")
            .json(&json!({"slot": "analysis-job", "instance_id": "owned-by-api", "image_id": id_a}))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    for path in [
        "/baby-container/start",
        "/baby-container/stop",
        "/baby-container/remove",
    ] {
        let res = h
            .other_client
            .post(format!("http://localhost{path}"))
            .json(&json!({"instance_id": "owned-by-api"}))
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 404, "{path}");
    }
    let res = h
        .other_client
        .get("http://localhost/baby-container/logs?instance_id=owned-by-api")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 404);

    // 5) 403 disabled by manifest.
    let mut disabled_policy = default_policy();
    disabled_policy.enabled = false;
    h.registry.set_policy(Ok(disabled_policy)).await;
    let res = h
        .api_client
        .post("http://localhost/baby-container/create")
        .json(&json!({"slot": "analysis-job"}))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 403);
    assert_eq!(
        res.json::<Value>().await.unwrap()["error"],
        "baby-container is disabled by the workload manifest"
    );

    // 6) 409 manifest error.
    h.registry
        .set_policy(Err("parse manifest.json: corrupt".into()))
        .await;
    let res = h
        .api_client
        .post("http://localhost/baby-container/create")
        .json(&json!({"slot": "analysis-job"}))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 409);
    assert!(res.json::<Value>().await.unwrap()["error"]
        .as_str()
        .unwrap()
        .contains("parse manifest.json"));

    // 7) 409 workload is stopping beats 403 disabled for service, but loses to 400 bad slot.
    h.registry.mark_stopping();
    let res = h
        .disabled_client
        .post("http://localhost/baby-container/create")
        .json(&json!({"slot": "analysis-job"}))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 409);
    assert_eq!(
        res.json::<Value>().await.unwrap()["error"],
        "workload is stopping"
    );
    let res = h
        .disabled_client
        .post("http://localhost/baby-container/create")
        .json(&json!({"slot": "bad.slot"}))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 400);
}

#[tokio::test]
async fn single_vs_multiple_slot_rules_blocking_instances_and_collision() {
    let (tar_workload, workload_img_id) = make_simple_archive("workload-owned");
    let mut policy = default_policy();
    policy.workload_image_ids = vec![workload_img_id.clone()];
    let h = TestHarness::new(policy, |_| {}).await;

    // Workload/dependency image ID collision -> 409 on upload and create.
    let res = h
        .api_client
        .post("http://localhost/baby-container/image/upload?slot=analysis-job")
        .body(tar_workload.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 409);
    assert!(res.json::<Value>().await.unwrap()["error"]
        .as_str()
        .unwrap()
        .contains("workload or a dependency"));

    let res = h
        .api_client
        .post("http://localhost/baby-container/create")
        .json(&json!({"slot": "analysis-job", "image_id": workload_img_id}))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 409);

    // Single slot with 0 images staged rejects create without image_id.
    let res = h
        .api_client
        .post("http://localhost/baby-container/create")
        .json(&json!({"slot": "analysis-job"}))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 400);

    // Stage image A in single slot and launch two instances a & b.
    let (tar_a, id_a) = make_simple_archive("single-a");
    let (tar_b, id_b) = make_simple_archive("single-b");
    assert_eq!(
        h.api_client
            .post("http://localhost/baby-container/image/upload?slot=analysis-job")
            .body(tar_a.clone())
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    for id in ["b", "a"] {
        assert_eq!(
            h.api_client
                .post("http://localhost/baby-container/create")
                .json(&json!({"slot": "analysis-job", "instance_id": id}))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
    }

    // Uploading image B while instances use A -> 409 with sorted blocking_instances.
    let res = h
        .api_client
        .post("http://localhost/baby-container/image/upload?slot=analysis-job")
        .body(tar_b.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 409);
    let conflict: Value = res.json().await.unwrap();
    assert_eq!(conflict["blocking_instances"], json!(["a", "b"]));

    // Replacing only instance `a` with image B in a single-image slot -> 409 with blocking_instances: ["b"].
    let res = h
        .api_client
        .post("http://localhost/baby-container/replace?slot=analysis-job&instance_id=a")
        .body(tar_b.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 409);
    let conflict: Value = res.json().await.unwrap();
    assert_eq!(conflict["blocking_instances"], json!(["b"]));

    // Replacing `a` with the SAME image A succeeds.
    let res = h
        .api_client
        .post("http://localhost/baby-container/replace?slot=analysis-job&instance_id=a")
        .body(tar_a.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);

    // Removing image with active instances -> 409.
    let res = h
        .api_client
        .post("http://localhost/baby-container/image/remove")
        .json(&json!({"image_id": id_a}))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 409);

    // Multiple-image slot: requires explicit image_id, allows staging A & B simultaneously.
    assert_eq!(
        h.api_client
            .post("http://localhost/baby-container/image/upload?slot=multi-job")
            .body(tar_a.clone())
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        h.api_client
            .post("http://localhost/baby-container/image/upload?slot=multi-job")
            .body(tar_b.clone())
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    // Omitting image_id on multiple-image slot -> 400.
    let res = h
        .api_client
        .post("http://localhost/baby-container/create")
        .json(&json!({"slot": "multi-job", "instance_id": "m1"}))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 400);

    // Removing image A without specifying slot -> 409 (staged in both analysis-job & multi-job).
    let res = h
        .api_client
        .post("http://localhost/baby-container/image/remove")
        .json(&json!({"image_id": id_a}))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 409);
    assert!(res.json::<Value>().await.unwrap()["error"]
        .as_str()
        .unwrap()
        .contains("multiple slots"));

    // Specifying slot removes from multi-job -> 204.
    let res = h
        .api_client
        .post("http://localhost/baby-container/image/remove")
        .json(&json!({"image_id": id_a, "slot": "multi-job"}))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 204);

    // Multiple slot allows creating with id_b cleanly.
    let res = h
        .api_client
        .post("http://localhost/baby-container/create")
        .json(&json!({"slot": "multi-job", "instance_id": "m1", "image_id": id_b}))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
}

#[tokio::test]
async fn limits_capabilities_cpuset_and_body_size_enforcement() {
    let h = TestHarness::new(default_policy(), |cfg| {
        cfg.max_concurrent = 3;
        cfg.max_image_upload_bytes = MAX_BABY_CONTROL_BODY_BYTES + 64 * 1024;
    })
    .await;

    let (tar_a, id_a) = make_simple_archive("limits-a");
    assert_eq!(
        h.api_client
            .post("http://localhost/baby-container/image/upload?slot=analysis-job")
            .body(tar_a.clone())
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    // Disallowed global cap -> 400; cap not in slot grant -> 400.
    for caps in [json!(["NET_RAW"]), json!(["FOWNER"])] {
        let res = h
            .api_client
            .post("http://localhost/baby-container/create")
            .json(&json!({"slot": "analysis-job", "cap_add": caps}))
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 400, "caps={caps}");
    }

    // cpuset exceeding slot allowance (0-3) -> 400.
    let res = h
        .api_client
        .post("http://localhost/baby-container/create")
        .json(&json!({"slot": "analysis-job", "cpuset": "4"}))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 400);

    // Slot limit (2 for analysis-job) -> 409 (NOT 429).
    for id in ["s1", "s2"] {
        assert_eq!(
            h.api_client
                .post("http://localhost/baby-container/create")
                .json(&json!({"slot": "analysis-job", "instance_id": id}))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
    }
    let res = h
        .api_client
        .post("http://localhost/baby-container/create")
        .json(&json!({"slot": "analysis-job", "instance_id": "s3"}))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 409);
    assert!(res.json::<Value>().await.unwrap()["error"]
        .as_str()
        .unwrap()
        .contains("slot limit"));

    // Writable slot retained limit (max_instances=1) enforces limit even when stopped.
    assert_eq!(
        h.api_client
            .post("http://localhost/baby-container/image/upload?slot=writable-job")
            .body(tar_a.clone())
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let res = h
        .api_client
        .post("http://localhost/baby-container/create")
        .json(&json!({"slot": "writable-job", "instance_id": "w1", "image_id": id_a}))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    let w1: Value = res.json().await.unwrap();
    assert!(w1["instance"]["root_generation"].as_str().is_some());

    // Global concurrency limit (3) is now reached -> 409 on multi-job.
    assert_eq!(
        h.api_client
            .post("http://localhost/baby-container/image/upload?slot=multi-job")
            .body(tar_a)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let res = h
        .api_client
        .post("http://localhost/baby-container/create")
        .json(&json!({"slot": "multi-job", "instance_id": "m1", "image_id": id_a}))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 409);
    assert!(res.json::<Value>().await.unwrap()["error"]
        .as_str()
        .unwrap()
        .contains("concurrency limit"));

    // Stop writable instance w1; retained slot limit STILL blocks a 2nd writable instance.
    assert_eq!(
        h.api_client
            .post("http://localhost/baby-container/stop")
            .json(&json!({"instance_id": "w1"}))
            .send()
            .await
            .unwrap()
            .status(),
        204
    );
    let res = h
        .api_client
        .post("http://localhost/baby-container/create")
        .json(&json!({"slot": "writable-job", "instance_id": "w2", "image_id": id_a}))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 409);
    assert!(res.json::<Value>().await.unwrap()["error"]
        .as_str()
        .unwrap()
        .contains("retained slot limit"));

    // Body limit: > 3 MiB rejected with 413 on JSON control route.
    let huge_json = vec![b' '; MAX_BABY_CONTROL_BODY_BYTES + 16];
    let res = h
        .api_client
        .post("http://localhost/baby-container/create")
        .header("content-type", "application/json")
        .body(huge_json)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 413);

    // Upload route accepts > 3 MiB (up to max_image_upload_bytes) and rejects > max_image_upload_bytes with 413.
    let (mut padded_tar, _) = make_simple_archive("big-upload");
    padded_tar.resize(MAX_BABY_CONTROL_BODY_BYTES + 4096, 0);
    let res = h
        .api_client
        .post("http://localhost/baby-container/image/upload?slot=multi-job")
        .body(padded_tar)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);

    let too_big_upload = vec![0u8; MAX_BABY_CONTROL_BODY_BYTES + 128 * 1024];
    let res = h
        .api_client
        .post("http://localhost/baby-container/image/upload?slot=multi-job")
        .body(too_big_upload)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 413);
}

#[tokio::test]
async fn replace_query_validation_partial_failures_and_state_preservation() {
    let h = TestHarness::new(default_policy(), |_| {}).await;
    let (tar_a, id_a) = make_simple_archive("rep-a");
    let (tar_b, id_b) = make_simple_archive("rep-b");

    // Empty slot replace-all -> 409; missing instance replace -> 404.
    let res = h
        .api_client
        .post("http://localhost/baby-container/replace-all?slot=analysis-job")
        .body(tar_a.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 409);

    let res = h
        .api_client
        .post("http://localhost/baby-container/replace?slot=analysis-job&instance_id=missing")
        .body(tar_a.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 404);

    // Unknown / missing / duplicate query parameters -> 400 {"error": "..."}.
    for uri in [
        "/baby-container/replace?slot=analysis-job",
        "/baby-container/replace?slot=&instance_id=a",
        "/baby-container/replace?slot=analysis-job&instance_id=a&extra=1",
        "/baby-container/replace?slot=analysis-job&instance_id=a&instance_id=b",
        "/baby-container/replace-all?slot=analysis-job&instance_id=a",
        "/baby-container/replace-all?slot=analysis-job&unknown=true",
    ] {
        let res = h
            .api_client
            .post(format!("http://localhost{uri}"))
            .body(tar_a.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 400, "{uri}");
        let v: Value = res.json().await.unwrap();
        assert!(v["error"].as_str().is_some(), "{uri}: {v}");
    }

    // Upload A and create instances a (running) and b (running).
    assert_eq!(
        h.api_client
            .post("http://localhost/baby-container/image/upload?slot=analysis-job")
            .body(tar_a)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    for id in ["a", "b"] {
        assert_eq!(
            h.api_client
                .post("http://localhost/baby-container/create")
                .json(&json!({"slot": "analysis-job", "instance_id": id, "cap_add": ["CHOWN"]}))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
    }

    // Scripted failure on LoadImage leaves both instances running on image A untouched.
    h.engine.fail_next(MockStep::LoadImage, "disk full");
    let res = h
        .api_client
        .post("http://localhost/baby-container/replace-all?slot=analysis-job")
        .body(tar_b.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 500);
    let snap = h.registry.snapshot_instances().await;
    assert_eq!(snap["a"].image_id, id_a);
    assert_eq!(snap["a"].status, BabyInstanceStatus::Running);
    assert_eq!(snap["b"].image_id, id_a);
    assert_eq!(snap["b"].status, BabyInstanceStatus::Running);

    // Scripted failure on RemoveContainer of 1st instance during single-slot switch:
    // image_published == false, failed_step == "remove", a == "uncertain", b == "untouched".
    h.engine.fail_next(MockStep::RemoveContainer, "rm failed");
    let res = h
        .api_client
        .post("http://localhost/baby-container/replace-all?slot=analysis-job")
        .body(tar_b.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 500);
    let err: Value = res.json().await.unwrap();
    assert_eq!(err["failed_step"], "remove");
    assert_eq!(err["image_id"], id_b);
    assert_eq!(err["image_published"], false);
    assert_eq!(err["results"][0]["instance_id"], "a");
    assert_eq!(err["results"][0]["outcome"], "uncertain");
    assert_eq!(err["results"][1]["instance_id"], "b");
    assert_eq!(err["results"][1]["outcome"], "untouched");

    // Note: `a` was stopped before remove failed, while `b` stayed running.
    // Now inject a failure on the 1st RunContainer call (for `b`, since `a` is stopped and won't launch!):
    // `a` is recreated stopped, then `b` fails during create -> image_published == true, failed_step == "create",
    // a == "recreated" (stopped), b == "uncertain" with status == "starting"!
    h.engine.clear_faults();
    h.engine.fail_next(MockStep::RunContainer, "launch timeout");
    let res = h
        .api_client
        .post("http://localhost/baby-container/replace-all?slot=analysis-job")
        .body(tar_b)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 500);
    let err: Value = res.json().await.unwrap();
    assert_eq!(err["failed_step"], "create");
    assert_eq!(err["image_id"], id_b);
    assert_eq!(err["image_published"], true);
    assert_eq!(err["results"][0]["instance_id"], "a");
    assert_eq!(err["results"][0]["outcome"], "recreated");
    assert_eq!(err["results"][0]["instance"]["status"], "stopped");
    assert_eq!(err["results"][1]["instance_id"], "b");
    assert_eq!(err["results"][1]["outcome"], "uncertain");
    assert_eq!(err["results"][1]["instance"]["status"], "starting");
}

#[tokio::test]
async fn logs_caps_policy_disconnect_safety_reconcile_and_cleanup_all() {
    let h = TestHarness::new(default_policy(), |_| {}).await;
    let (tar_a, id_a) = make_simple_archive("ops-a");
    let (tar_b, id_b) = make_simple_archive("ops-b");

    // Upload to both a session-retained slot (analysis-job) and a disk-retained slot (multi-job).
    assert_eq!(
        h.api_client
            .post("http://localhost/baby-container/image/upload?slot=analysis-job")
            .body(tar_a.clone())
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        h.api_client
            .post("http://localhost/baby-container/image/upload?slot=multi-job")
            .body(tar_a)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let created: Value = h
        .api_client
        .post("http://localhost/baby-container/create")
        .json(&json!({"slot": "analysis-job", "instance_id": "log-inst"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let cid = created["instance"]["container_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Logs default cap (64 KiB) and hard cap (1 MiB).
    let mut big_log = vec![b'X'; 1_500_000];
    big_log.extend_from_slice(b"TAIL_MARKER");
    h.engine
        .set_container_logs(&cid, big_log, vec!["truncated".into()]);

    let res: Value = h
        .api_client
        .get("http://localhost/baby-container/logs?instance_id=log-inst")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(res["logs"].as_str().unwrap().len(), 64 * 1024);
    assert!(res["logs"].as_str().unwrap().ends_with("TAIL_MARKER"));
    assert_eq!(res["warnings"], json!(["truncated"]));

    let res: Value = h
        .api_client
        .get("http://localhost/baby-container/logs?instance_id=log-inst&max_bytes=5000000")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(res["logs"].as_str().unwrap().len(), 1024 * 1024);
    assert!(res["logs"].as_str().unwrap().ends_with("TAIL_MARKER"));

    // Logs disabled by slot policy -> 403.
    let mut no_logs_policy = default_policy();
    no_logs_policy
        .slots
        .get_mut("analysis-job")
        .unwrap()
        .logging_access = Some("none".into());
    h.registry.set_policy(Ok(no_logs_policy)).await;
    let res = h
        .api_client
        .get("http://localhost/baby-container/logs?instance_id=log-inst")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 403);
    h.registry.set_policy(Ok(default_policy())).await;

    // Disconnect safety: abort HTTP client during replace-all while load_image is blocked;
    // verify an ensuing stop waits for replace-all to finish and replace-all completes cleanly.
    let (entered_rx, release_tx) = h.engine.block_next_load();
    let client_for_replace = h.api_client.clone();
    let replace_req = tokio::spawn(async move {
        let _ = client_for_replace
            .post("http://localhost/baby-container/replace-all?slot=analysis-job")
            .body(tar_b)
            .send()
            .await;
    });
    tokio::time::timeout(Duration::from_secs(3), entered_rx)
        .await
        .unwrap()
        .unwrap();
    replace_req.abort();
    let _ = replace_req.await;

    let client_for_stop = h.api_client.clone();
    let mut stop_req = tokio::spawn(async move {
        client_for_stop
            .post("http://localhost/baby-container/stop")
            .json(&json!({"instance_id": "log-inst"}))
            .send()
            .await
            .unwrap()
            .status()
    });
    assert!(
        tokio::time::timeout(Duration::from_millis(80), &mut stop_req)
            .await
            .is_err(),
        "stop must serialize behind disconnected in-flight replace-all"
    );
    release_tx.send(()).unwrap();
    assert_eq!(stop_req.await.unwrap(), 204);
    let snap = h.registry.snapshot_instances().await;
    assert_eq!(snap["log-inst"].image_id, id_b);
    assert_eq!(snap["log-inst"].status, BabyInstanceStatus::Stopped);

    // Reconcile on a fresh registry recovers labeled containers from the engine.
    let fresh_reg = BabyRegistry::new(
        BabyRegistryConfig::new("deadbeef1234", "app", h._dir.path().join("runtime")),
        default_policy(),
        h.engine.clone(),
    );
    let discovered = fresh_reg.reconcile().await.unwrap();
    assert_eq!(discovered, 1);
    assert_eq!(
        fresh_reg.snapshot_instances().await["log-inst"].image_id,
        id_b
    );

    // cleanup_all marks workload stopping, removes all baby containers & session images,
    // and keeps disk-retained images (multi-job's id_a).
    let summary = h.registry.cleanup_all().await.unwrap();
    assert!(h.registry.is_stopping());
    assert_eq!(summary.removed_containers, 1);
    assert_eq!(summary.removed_images, 1);
    assert_eq!(h.engine.container_count(), 0);
    assert!(h.registry.snapshot_instances().await.is_empty());
    let remaining_images = h.registry.snapshot_images().await;
    assert_eq!(remaining_images.len(), 1);
    assert_eq!(remaining_images[0].slot, "multi-job");
    assert_eq!(remaining_images[0].image_id, id_a);
    assert_eq!(remaining_images[0].retention, "disk");

    let res = h
        .api_client
        .get("http://localhost/baby-container/list")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 409);
    assert_eq!(
        res.json::<Value>().await.unwrap()["error"],
        "workload is stopping"
    );
}

#[tokio::test]
async fn per_service_list_auth_disk_containment_container_scoping_and_compose_cleanup() {
    let mut policy = default_policy();
    policy.slots.remove("other-job");
    assert!(policy.service_has_baby_slots("api"));
    assert!(!policy.service_has_baby_slots("other"));
    let h = TestHarness::new(policy, |_| {}).await;

    // 1) A service that owns NO baby slot gets 403 on list / image/list even if its socket
    //    had allow_baby_container enabled (defense-in-depth matching Portal workload.rs:610).
    for path in ["/baby-container/list", "/baby-container/image/list"] {
        let res = h
            .other_client
            .get(format!("http://localhost{path}"))
            .send()
            .await
            .unwrap();
        assert_eq!(
            res.status(),
            403,
            "{path} must deny non-slot-owning service"
        );
    }

    // 2) Upload + create on `api`, verify container_name is scoped by runtime_hash and workload_name.
    let (tar_a, id_a) = make_simple_archive("scoped-a");
    assert_eq!(
        h.api_client
            .post("http://localhost/baby-container/image/upload?slot=analysis-job")
            .body(tar_a)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let res = h
        .api_client
        .post("http://localhost/baby-container/create")
        .json(&json!({"slot": "analysis-job", "instance_id": "scoped-1", "image_id": id_a}))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    let created: Value = res.json().await.unwrap();
    let cname = created["instance"]["container_name"].as_str().unwrap();
    assert!(
        cname.starts_with("aemu-deadbeef1234-app-baby-"),
        "container name must include runtime hash and workload: {cname}"
    );

    // 3) Non-terminal Compose teardown (`cleanup_compose`) removes baby containers
    //    WITHOUT locking the registry in the `stopping` state (subsequent list -> 200).
    let summary = h.registry.cleanup_compose().await.unwrap();
    assert_eq!(summary.removed_containers, 1);
    assert!(!h.registry.is_stopping());
    let res = h
        .api_client
        .get("http://localhost/baby-container/list")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);

    // 4) Baby storage rejects traversal or absolute disk names (path containment).
    for bad_disk in ["../escape", "/etc", "sub/disk", "..", "."] {
        let mut bad_policy = default_policy();
        bad_policy
            .slots
            .get_mut("analysis-job")
            .unwrap()
            .storage
            .insert(
                "evil".into(),
                BabySlotStorage {
                    shared_dir: None,
                    disk: bad_disk.into(),
                    base_path: "/sub".into(),
                    mount_path: "/data".into(),
                    scope: "shared".into(),
                    read_only: false,
                    executable: false,
                    baby_permission: "rw".into(),
                },
            );
        h.registry.set_policy(Ok(bad_policy)).await;
        let (tar_b, id_b) = make_simple_archive("disk-check");
        assert_eq!(
            h.api_client
                .post("http://localhost/baby-container/image/upload?slot=analysis-job")
                .body(tar_b)
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        let res = h
            .api_client
            .post("http://localhost/baby-container/create")
            .json(&json!({"slot": "analysis-job", "instance_id": "bad-disk", "image_id": id_b}))
            .send()
            .await
            .unwrap();
        assert_eq!(
            res.status(),
            500,
            "bad disk `{bad_disk}` must be rejected before creating host path"
        );
    }
}
