use atakit_workload::inspect::inspect_manifest_json;
use atakit_workload::{
    config::WorkloadConfig,
    manifest::{build_manifest, serialize_canonical_json},
};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

const SOURCE: &str = r#"
format = 18
[workload]
name = "app"
version = "v1"
image = "app:latest"
base-image-mode = "blacklist"
atakit-portal = true

[workload.storage.client]
shared-dir = "socket"
mount-path = "/run/client"
access = ["read"]

[dependencies.worker]
image = "worker:latest"
shm-size = "1GB"

[dependencies.worker.storage.listener]
shared-dir = "socket"
mount-path = "/run/listener"
access = ["read","write"]

[shared-dirs.socket]
size = "1MB"

[baby-container]
enabled = true
max-instances = 2
[baby-container.slots.dev]
parent-service = "app"
shm-size = "128GB"
[baby-container.slots.dev.storage.bus]
shared-dir = "socket"
mount-path = "/run/bus"
access = ["read"]
parent-access = ["read"]
"#;
fn bytes(c: &WorkloadConfig) -> Result<String, String> {
    atakit_workload::validate::validate_config(c, Path::new(env!("CARGO_MANIFEST_DIR")))
        .map_err(|e| e.to_string())?;
    let m = build_manifest(
        c,
        &format!("0x{}", "11".repeat(32)),
        "app:latest",
        BTreeMap::new(),
        BTreeMap::new(),
        BTreeMap::new(),
        BTreeSet::new(),
        BTreeMap::new(),
        BTreeMap::new(),
    )
    .map_err(|e| e.to_string())?;
    serialize_canonical_json(&m).map_err(|e| e.to_string())
}

fn compile(src: &str) -> Result<String, String> {
    bytes(&WorkloadConfig::load_from_str(src).map_err(|e| e.to_string())?)
}

#[test]
fn capacities_grants_and_defaults_are_measured() {
    let raw = compile(SOURCE).unwrap();
    let v: Value = serde_json::from_str(&raw).unwrap();
    let c = &v["config"];
    assert_eq!(c["shm-size"], 67108864);
    assert_eq!(c["dependencies"]["worker"]["shm-size"], 1073741824);
    let slot = &c["baby-container"]["slots"]["dev"];
    assert_eq!(slot["shm-size"], 137438953472_u64);
    assert_eq!(v["shared-dirs"]["socket"], json!({"size":1048576}));
    assert_eq!(
        c["storage"]["client"],
        json!({"shared_dir":"socket","mount_path":"/run/client","access":["read"]})
    );
    for key in ["scope", "retention", "disk", "base_path"] {
        assert!(slot["storage"]["bus"].get(key).is_none());
    }
    for (a, b) in [
        ("1GB", "1024MB"),
        ("128GB", "131072MB"),
        ("[workload]", "[workload]\nshm-size = '64MB'"),
    ] {
        assert_eq!(compile(&SOURCE.replace(a, b)).unwrap(), raw);
    }
    let base = inspect_manifest_json(raw).unwrap();
    for (a, b) in [
        ("1GB", "2GB"),
        ("128GB", "127GB"),
        ("[workload]", "[workload]\nshm-size = '256MB'"),
        ("1MB", "2MB"),
        ("/run/client", "/run/other"),
        ("socket", "other"),
        ("read\",\"write", "read"),
    ] {
        let changed = inspect_manifest_json(compile(&SOURCE.replace(a, b)).unwrap()).unwrap();
        assert_ne!(base.pcr23_sha256, changed.pcr23_sha256, "{a}");
        assert_ne!(base.pcr23_sha384, changed.pcr23_sha384, "{a}");
    }
}
#[test]
fn slot_network_is_explicit_measured_and_format_gated() {
    let with = |mode| {
        SOURCE.replace(
            "[baby-container.slots.dev]",
            &format!("[baby-container.slots.dev]\nnetwork = '{mode}'"),
        )
    };
    let parent = compile(SOURCE).unwrap();
    assert_eq!(compile(&with("parent")).unwrap(), parent);
    let mut v: Value = serde_json::from_str(&parent).unwrap();
    let slot = &mut v["config"]["baby-container"]["slots"]["dev"];
    assert_eq!(slot["network"], "parent");
    slot.as_object_mut().unwrap().remove("network");
    assert!(inspect_manifest_json(v.to_string()).is_err());
    for bad in [
        json!("host"),
        json!("container:app"),
        json!("None"),
        json!(""),
        json!(null),
        json!(false),
        json!({"none": null}),
    ] {
        v["config"]["baby-container"]["slots"]["dev"]["network"] = bad;
        assert!(inspect_manifest_json(v.to_string()).is_err());
    }
    for mode in ["host", "container:app", "None", ""] {
        assert!(compile(&with(mode)).is_err());
    }
    for section in [
        "",
        "[workload]",
        "[dependencies.worker]",
        "[baby-container]",
    ] {
        let wrong = if section.is_empty() {
            format!("network = 'none'\n{SOURCE}")
        } else {
            SOURCE.replace(section, &format!("{section}\nnetwork = 'none'"))
        };
        assert!(compile(&wrong).is_err(), "{section}");
    }
    let none = compile(&with("none")).unwrap();
    let parent = inspect_manifest_json(parent).unwrap();
    let isolated = inspect_manifest_json(none).unwrap();
    assert_ne!(parent.pcr23_sha256, isolated.pcr23_sha256);
    assert_ne!(parent.pcr23_sha384, isolated.pcr23_sha384);

    let simple = format!("{}\n[baby-container]\nenabled=true\nmax-instances=2\n[baby-container.slots.one]\nparent-service='app'\n", SOURCE.split("[workload.storage").next().unwrap());
    let old = simple.replace("format = 18", "format = 17");
    let raw = compile(&old).unwrap();
    assert!(!raw.contains("\"network\""));
    inspect_manifest_json(raw).unwrap();
    assert!(compile(&format!("{old}network='parent'")).is_err());
    let both = compile(&format!(
        "{simple}network='none'\nip-env=true\n[baby-container.slots.two]\nparent-service='app'"
    ))
    .unwrap();
    let v: Value = serde_json::from_str(&both).unwrap();
    let slots = &v["config"]["baby-container"]["slots"];
    assert_eq!(slots["one"]["network"], "none");
    assert_eq!(slots["two"]["network"], "parent");
}

#[test]
fn workload_network_reserves_dns_names_only_for_granted_slots() {
    let granted = SOURCE.replace(
        "[baby-container.slots.dev]",
        "[baby-container.slots.dev]\nnetwork='workload'",
    );
    let raw = compile(&granted).unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&raw).unwrap()["config"]["baby-container"]["slots"]["dev"]
            ["network"],
        "workload"
    );
    let grant = inspect_manifest_json(raw).unwrap();
    let parent = inspect_manifest_json(compile(SOURCE).unwrap()).unwrap();
    assert_ne!(grant.pcr23_sha256, parent.pcr23_sha256);
    assert_ne!(grant.pcr23_sha384, parent.pcr23_sha384);
    for name in ["A", "invalid_id", "a-", &"x".repeat(64)] {
        assert!(compile(&granted.replace("slots.dev", &format!("slots.{name}"))).is_err());
    }
    let mut v: Value = serde_json::from_str(&compile(&granted).unwrap()).unwrap();
    let deps = v["config"]["dependencies"].as_object_mut().unwrap();
    let worker = deps.remove("worker").unwrap();
    deps.insert("Alice.Dev.BABY.dns.podman".into(), worker);
    assert!(
        matches!(inspect_manifest_json(v.to_string()), Err(err) if err.to_string().contains("conflicts"))
    );
}

#[test]
fn reject_invalid_sources_paths_and_grants() {
    for (a, b) in [
        ("format = 18", "format = 17"),
        ("1GB", "0MB"),
        ("128GB", "129GB"),
        ("1MB", "-1MB"),
        ("1MB", "131073MB"),
        ("1GB", "18446744073709551615GB"),
        ("[shared-dirs.socket]", "[shared-dirs.other]"),
        ("[shared-dirs.socket]", "[shared-dirs.\"../escape\"]"),
        (
            "[workload.storage.client]",
            "[workload.storage.client]\ndisk='data'\nbase-path='/'",
        ),
        (
            "[workload.storage.client]",
            "[workload.storage.client]\noptions='exec'",
        ),
        (
            "[workload.storage.client]",
            "[workload.storage.client]\nbase-path='/'",
        ),
        (
            "[baby-container.slots.dev.storage.bus]",
            "[baby-container.slots.dev.storage.bus]\nscope='slot'",
        ),
        (
            "[baby-container.slots.dev.storage.bus]",
            "[baby-container.slots.dev.storage.bus]\nretention='session'",
        ),
        ("parent-access = [\"read\"]", ""),
        ("read\",\"write", "read\",\"execute"),
        ("/run/client", "/dev/shm"),
        ("/run/client", "/dev"),
        ("/run/client", "/atakit-portal/data"),
        ("/run/client", "/run"),
        ("/run/client", "/x/../run"),
        ("/run/client", "/x:exec"),
    ] {
        assert!(
            compile(&SOURCE.replace(a, b)).is_err(),
            "accepted {a} -> {b}"
        );
    }
    let mixed = format!(
        "{SOURCE}{}",
        r#"
[disks.data]
size = "10GB"
encryption = { unlock_method = [], bind = [] }
[workload.storage.data]
disk = "data"
base-path = "/app"
mount-path = "/data"
access = ["read"]
"#
    );
    inspect_manifest_json(compile(&mixed).unwrap()).unwrap();
    assert!(compile(&mixed.replace("/data", "/run/client/sub")).is_err());
}
#[test]
fn archive_reader_checks_sizes_and_old_formats_preserve_their_shape() {
    let base: Value = serde_json::from_str(&compile(SOURCE).unwrap()).unwrap();
    for pointer in [
        "/config/shm-size",
        "/config/dependencies/worker/shm-size",
        "/config/baby-container/slots/dev/shm-size",
        "/shared-dirs/socket/size",
    ] {
        for bad in [
            json!(0),
            json!(-1),
            json!(null),
            json!("1MB"),
            json!(1048577),
            json!(137440002048_u64),
        ] {
            let mut v = base.clone();
            *v.pointer_mut(pointer).unwrap() = bad;
            assert!(inspect_manifest_json(v.to_string()).is_err(), "{pointer}");
        }
    }
    let simple = SOURCE.split("[workload.storage").next().unwrap();
    for format in 11..=18 {
        let raw = compile(&simple.replace("18", &format.to_string())).unwrap();
        let v: Value = serde_json::from_str(&raw).unwrap();
        // Format 12 without disk integrity compiles to format 11.
        assert_eq!(v["meta"]["format"], if format == 12 { 11 } else { format });
        if format == 18 {
            assert_eq!(v["shared-dirs"], json!({}));
        } else {
            assert!(!raw.contains("shared-dirs") && !raw.contains("shm-size"));
        }
        inspect_manifest_json(raw).unwrap();
    }
}

#[test]
fn misplaced_shm_size_is_never_silently_defaulted() {
    for src in [
        format!("shm-size = '0MB'\n{SOURCE}"),
        SOURCE.replace("[baby-container]", "[baby-container]\nshm-size = '1GB'"),
    ] {
        let err = compile(&src).unwrap_err();
        assert!(err.contains("place shm-size under"), "{err}");
    }
}

#[test]
fn writable_baby_reserves_only_the_tmp_mount_itself() {
    let source = SOURCE.replace("/run/bus", "/tmp");
    compile(&source).unwrap();
    let writable = format!(
        "{source}\n[baby-container.slots.dev.lifecycle]\nrootfs='writable'\nrootfs-size-mib=32"
    );
    let disk = writable.replace(
        "[baby-container.slots.dev.storage.bus]\nshared-dir = \"socket\"",
        "[disks.data]\nsize='10GB'\nencryption={unlock_method=[],bind=[]}\n\
         [baby-container.slots.dev.storage.bus]\ndisk='data'\nbase-path='/jobs'",
    );
    assert_ne!(disk, writable);
    for src in [writable, disk] {
        assert!(compile(&src).unwrap_err().contains("/tmp"));
        let valid = compile(&src.replace("/tmp", "/tmp/jobs")).unwrap();
        inspect_manifest_json(valid.clone()).unwrap();
        let err = inspect_manifest_json(valid.replace("/tmp/jobs", "/tmp"))
            .err()
            .expect("reserved destination");
        assert!(err.to_string().contains("/tmp"), "{err}");
    }
}

#[test]
fn disk_mounts_can_nest_but_cannot_repeat_destinations() {
    let simple = SOURCE.split("[workload.storage").next().unwrap();
    let src = format!(
        r#"{simple}
[disks.data]
size = "10GB"
encryption = {{ unlock_method = [], bind = [] }}
[workload.storage.data]
disk = "data"
base-path = "/files"
mount-path = "/data"
access = ["read"]
[workload.storage.cache]
disk = "data"
base-path = "/cache"
mount-path = "/data/cache"
access = ["read","write"]
"#
    );
    for format in [17, 18] {
        let raw = compile(&src.replace("format = 18", &format!("format = {format}"))).unwrap();
        inspect_manifest_json(raw).unwrap();
    }
    assert!(compile(&src.replace("/data/cache", "/data")).is_err());
}
