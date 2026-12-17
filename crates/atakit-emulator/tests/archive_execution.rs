use std::collections::BTreeMap;
use std::fs;
use std::io::Cursor;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use atakit_core::{ArchiveCompression, NullReporter};
use atakit_emulator::{
    cli::{EmulatorCli, EmulatorCommand},
    config::resolve_up,
    images::{load_and_tag_images, stage_archive},
};
use atakit_workload::{build_workload, inspect_workload_archive_bytes, BuildOptions};
use clap::Parser;
use sha2::{Digest, Sha256, Sha384};
use tempfile::TempDir;

const TEST_PUBLISHER: &str = "0x1111111111111111111111111111111111111111111111111111111111111111";

fn temp_dir() -> TempDir {
    tempfile::Builder::new()
        .tempdir_in(std::env::temp_dir().canonicalize().unwrap())
        .unwrap()
}

fn up(args: &[&str]) -> atakit_emulator::cli::UpArgs {
    let cli =
        EmulatorCli::try_parse_from(std::iter::once("atakit-emulator").chain(args.iter().copied()))
            .unwrap();
    let EmulatorCommand::Up(args) = cli.command else {
        panic!("expected up");
    };
    args
}

/// Build a valid minimal docker-archive image tar whose config blob hashes to its declared digest.
fn build_docker_image_tar(tag: &str, seed: &str) -> (Vec<u8>, String) {
    let config_blob = format!(
        r#"{{"architecture":"amd64","os":"linux","config":{{"Labels":{{"seed":"{seed}"}}}},"rootfs":{{"type":"layers","diff_ids":[]}}}}"#
    );
    let hex = format!("{:x}", Sha256::digest(config_blob.as_bytes()));
    let manifest =
        format!(r#"[{{"Config":"blobs/sha256/{hex}","RepoTags":["{tag}"],"Layers":[]}}]"#);

    let mut out = Vec::new();
    {
        let mut tar = tar::Builder::new(&mut out);
        for (name, content) in [
            ("manifest.json".to_string(), manifest.as_bytes()),
            (format!("blobs/sha256/{hex}"), config_blob.as_bytes()),
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_size(content.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            tar.append_data(&mut header, name, content).unwrap();
        }
        tar.finish().unwrap();
    }
    (out, format!("sha256:{hex}"))
}

struct BuiltFixture {
    _dir: TempDir,
    archive_path: PathBuf,
    app_image_id: String,
    sidecar_image_id: String,
}

async fn build_real_atawl_fixture() -> BuiltFixture {
    let dir = temp_dir();
    let src_dir = dir.path().join("src");
    let out_dir = dir.path().join("out");
    fs::create_dir_all(src_dir.join("measured-data/config")).unwrap();
    fs::create_dir_all(&out_dir).unwrap();

    let (app_tar, app_image_id) = build_docker_image_tar("demo-app:1.0.0", "app-v1");
    let (sidecar_tar, sidecar_image_id) =
        build_docker_image_tar("demo-sidecar:1.0.0", "sidecar-v1");
    fs::write(src_dir.join("app.tar"), &app_tar).unwrap();
    fs::write(src_dir.join("sidecar.tar"), &sidecar_tar).unwrap();
    fs::write(src_dir.join("measured-data/config/app.conf"), "mode=prod\n").unwrap();

    fs::write(
        src_dir.join("atakit-workload.toml"),
        r#"format = 18

[package]
measured-data = ["/config/app.conf"]

[workload]
name = "demo-app"
version = "v1.0.0"
base-image-mode = "blacklist"
gpu = false
image = { file = "app.tar" }
measured-data = true

[dependencies.sidecar]
image = { file = "sidecar.tar" }
gpu = false
"#,
    )
    .unwrap();

    let opts = BuildOptions {
        workload_dir: src_dir,
        config_file: None,
        publisher: TEST_PUBLISHER.to_string(),
        output_dir: Some(out_dir),
        engine: None,
        verbose: false,
        compression: ArchiveCompression::default(),
        measured_data_root: None,
        unmeasured_data_root: None,
    };
    let built = build_workload(&opts, &NullReporter).await.unwrap();
    assert_eq!(built.name, "demo-app");
    assert_eq!(built.image_count, 2);
    assert_eq!(built.measured_file_count, 1);

    BuiltFixture {
        _dir: dir,
        archive_path: built.archive_path,
        app_image_id,
        sidecar_image_id,
    }
}

/// Rewrite a `.atawl` archive by replacing the contents of one archive-relative path.
fn rewrite_atawl_entry(src: &Path, dst: &Path, target_path: &str, new_contents: &[u8]) {
    let raw = fs::read(src).unwrap();
    let dec = zstd::Decoder::new(Cursor::new(&raw)).unwrap();
    let mut reader = tar::Archive::new(dec);

    let out_file = fs::File::create(dst).unwrap();
    let enc = zstd::Encoder::new(out_file, 0).unwrap();
    let mut writer = tar::Builder::new(enc);

    let mut replaced = false;
    for entry in reader.entries().unwrap() {
        let mut entry = entry.unwrap();
        let path = entry.path().unwrap().into_owned();
        let entry_type = entry.header().entry_type();
        let mut buf = Vec::new();
        if entry_type.is_file() {
            std::io::Read::read_to_end(&mut entry, &mut buf).unwrap();
        }
        let payload: &[u8] = if path == Path::new(target_path) {
            replaced = true;
            new_contents
        } else {
            &buf
        };
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(entry_type);
        header.set_mode(if entry_type.is_dir() { 0o755 } else { 0o644 });
        header.set_size(if entry_type.is_file() {
            payload.len() as u64
        } else {
            0
        });
        header.set_cksum();
        writer
            .append_data(&mut header, &path, Cursor::new(payload))
            .unwrap();
    }
    assert!(replaced, "entry {target_path} not found in archive");
    writer.into_inner().unwrap().finish().unwrap();
}

#[tokio::test]
async fn resolve_up_accepts_built_atawl_via_cli_and_emulator_toml() {
    let fixture = build_real_atawl_fixture().await;
    let cwd = temp_dir();
    let canonical_archive = fs::canonicalize(&fixture.archive_path).unwrap();

    // 1. CLI `--workload <archive.atawl>` derives default name from manifest.meta.name.
    let resolved = resolve_up(
        &up(&["up", "--workload", fixture.archive_path.to_str().unwrap()]),
        cwd.path(),
    )
    .unwrap();
    assert_eq!(resolved.workloads.len(), 1);
    let wl = &resolved.workloads[0];
    assert_eq!(wl.name, "demo-app");
    assert_eq!(
        wl.archive_path.as_deref(),
        Some(canonical_archive.as_path())
    );
    assert_eq!(wl.config_file, canonical_archive);
    assert_eq!(wl.workload_dir, cwd.path());

    // 2. CLI `--workload alias=<archive.atawl>` overrides the instance name.
    let aliased = resolve_up(
        &up(&[
            "up",
            "--workload",
            &format!("custom-instance={}", fixture.archive_path.display()),
        ]),
        cwd.path(),
    )
    .unwrap();
    assert_eq!(aliased.workloads[0].name, "custom-instance");
    assert_eq!(
        aliased.workloads[0].archive_path.as_deref(),
        Some(canonical_archive.as_path())
    );

    // 3. `atakit-emulator.toml` accepts a `.atawl` file path directly.
    fs::write(
        cwd.path().join("atakit-emulator.toml"),
        format!(
            "[[workloads]]\nfile = {:?}\n",
            fixture.archive_path.to_str().unwrap()
        ),
    )
    .unwrap();
    let from_toml = resolve_up(&up(&["up"]), cwd.path()).unwrap();
    assert_eq!(from_toml.workloads.len(), 1);
    assert_eq!(from_toml.workloads[0].name, "demo-app");
    assert_eq!(
        from_toml.workloads[0].archive_path.as_deref(),
        Some(canonical_archive.as_path())
    );
}

#[tokio::test]
async fn stage_archive_extracts_verifies_hashes_image_ids_and_pcr23() {
    let fixture = build_real_atawl_fixture().await;
    let dest = temp_dir();

    let staged = stage_archive(&fixture.archive_path, dest.path()).unwrap();
    assert_eq!(staged.root_dir, dest.path());
    assert_eq!(staged.manifest.meta.name, "demo-app");
    assert_eq!(staged.manifest.meta.version, "v1.0.0");

    // Verify extracted files on disk.
    assert_eq!(
        fs::read_to_string(dest.path().join("measured-data/config/app.conf")).unwrap(),
        "mode=prod\n"
    );
    assert_eq!(staged.image_tars.len(), 2);
    assert_eq!(
        staged.image_tars["demo-app"],
        dest.path().join("images/demo-app.tar")
    );
    assert_eq!(
        staged.image_tars["sidecar"],
        dest.path().join("images/sidecar.tar")
    );
    assert_eq!(
        staged.manifest.images["demo-app"].image_id,
        fixture.app_image_id
    );
    assert_eq!(
        staged.manifest.images["sidecar"].image_id,
        fixture.sidecar_image_id
    );

    // Verify PCR23 matches both inspect_workload_archive_bytes and direct manifest hashing.
    let raw_archive = fs::read(&fixture.archive_path).unwrap();
    let inspected = inspect_workload_archive_bytes(&raw_archive).unwrap();
    assert_eq!(
        format!("0x{}", hex::encode(staged.pcr23_sha256)),
        inspected.pcr23_sha256
    );
    assert_eq!(
        format!("0x{}", hex::encode(staged.pcr23_sha384)),
        inspected.pcr23_sha384
    );

    let manifest_disk = fs::read(dest.path().join("manifest.json")).unwrap();
    let mut h256 = Sha256::new();
    h256.update([0u8; 32]);
    h256.update(Sha256::digest(&manifest_disk));
    assert_eq!(staged.pcr23_sha256, <[u8; 32]>::from(h256.finalize()));

    let mut h384 = Sha384::new();
    h384.update([0u8; 48]);
    h384.update(Sha384::digest(&manifest_disk));
    assert_eq!(staged.pcr23_sha384, <[u8; 48]>::from(h384.finalize()));
}

#[tokio::test]
async fn stage_archive_rejects_tampered_measured_file_or_image_tar() {
    let fixture = build_real_atawl_fixture().await;
    let work = temp_dir();

    // 1. Tamper measured-data file inside `.atawl`.
    let tampered_data = work.path().join("tampered-data.atawl");
    rewrite_atawl_entry(
        &fixture.archive_path,
        &tampered_data,
        "demo-app/measured-data/config/app.conf",
        b"mode=evil\n",
    );
    let err = stage_archive(&tampered_data, &work.path().join("stage1")).unwrap_err();
    assert!(
        format!("{err:#}").contains("hash mismatch"),
        "expected hash mismatch for tampered measured file, got: {err:#}"
    );

    // 2. Tamper image tar inside `.atawl`.
    let (other_tar, _) = build_docker_image_tar("demo-app:1.0.0", "tampered-image");
    let tampered_image = work.path().join("tampered-image.atawl");
    rewrite_atawl_entry(
        &fixture.archive_path,
        &tampered_image,
        "demo-app/images/demo-app.tar",
        &other_tar,
    );
    let err = stage_archive(&tampered_image, &work.path().join("stage2")).unwrap_err();
    assert!(
        format!("{err:#}").contains("hash mismatch"),
        "expected hash mismatch for tampered image tar, got: {err:#}"
    );

    // 3. Replace image tar AND update manifest.hashes to match, leaving manifest.images[].image-id stale.
    let inspected =
        inspect_workload_archive_bytes(&fs::read(&fixture.archive_path).unwrap()).unwrap();
    let mut manifest_val: serde_json::Value =
        serde_json::from_str(&inspected.manifest_raw).unwrap();
    manifest_val["hashes"]["images/demo-app.tar"] =
        serde_json::Value::String(format!("sha256:{:x}", Sha256::digest(&other_tar)));
    let updated_manifest = serde_json::to_vec(&manifest_val).unwrap();
    let mismatch_id_archive = work.path().join("mismatch-id.atawl");
    rewrite_atawl_entry(
        &tampered_image,
        &mismatch_id_archive,
        "demo-app/manifest.json",
        &updated_manifest,
    );
    let err = stage_archive(&mismatch_id_archive, &work.path().join("stage3")).unwrap_err();
    assert!(
        format!("{err:#}").contains("image ID mismatch"),
        "expected image ID mismatch, got: {err:#}"
    );
}

#[tokio::test]
async fn load_and_tag_images_handles_docker_and_podman_outputs() {
    let fixture = build_real_atawl_fixture().await;
    let dest = temp_dir();
    let staged = stage_archive(&fixture.archive_path, dest.path()).unwrap();

    let app_short = &fixture.app_image_id["sha256:".len()..][..12];
    let sidecar_short = &fixture.sidecar_image_id["sha256:".len()..][..12];

    let bin_dir = temp_dir();
    let log_file = bin_dir.path().join("engine.log");
    let fake_engine = bin_dir.path().join("fake-engine.sh");

    // Fake engine that simulates:
    // - Docker containerd image store returning a DIFFERENT image ID on `load` for demo-app.tar
    // - Podman multi-line output with `Loaded image(s):` on `load` for sidecar.tar
    // - Recording every invocation to `engine.log`.
    let script = format!(
        r#"#!/bin/sh
set -eu
echo "$*" >> "{log}"
case "$1" in
  load)
    if [ "$2" != "-i" ]; then
      echo "expected -i" >&2
      exit 1
    fi
    case "$3" in
      *demo-app.tar)
        echo "4f4fb700ef54: Loading layer [===>] 32 B/32 B"
        echo "Loaded image ID: sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        ;;
      *sidecar.tar)
        echo "Getting image source signatures" >&2
        echo "Loaded image(s): localhost/demo-sidecar:1.0.0, localhost/demo-sidecar:latest"
        ;;
      *)
        echo "unexpected tar: $3" >&2
        exit 1
        ;;
    esac
    ;;
  tag)
    if [ "$#" -ne 3 ]; then
      echo "expected 3 args to tag" >&2
      exit 1
    fi
    ;;
  *)
    echo "unexpected subcommand: $1" >&2
    exit 1
    ;;
esac
"#,
        log = log_file.display()
    );
    fs::write(&fake_engine, script).unwrap();
    let mut perms = fs::metadata(&fake_engine).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&fake_engine, perms).unwrap();

    let tags = load_and_tag_images(fake_engine.as_os_str(), &staged, "my-instance")
        .await
        .unwrap();

    let expected = BTreeMap::from([
        (
            "demo-app".to_string(),
            format!("localhost/atakit-emu/my-instance/demo-app:{app_short}"),
        ),
        (
            "sidecar".to_string(),
            format!("localhost/atakit-emu/my-instance/sidecar:{sidecar_short}"),
        ),
    ]);
    assert_eq!(tags, expected);

    let log = fs::read_to_string(&log_file).unwrap();
    let lines: Vec<&str> = log.lines().collect();
    assert_eq!(lines.len(), 4, "expected 2 loads + 2 tags, got:\n{log}");
    assert_eq!(
        lines[0],
        format!(
            "load -i {}",
            dest.path().join("images/demo-app.tar").display()
        )
    );
    assert_eq!(
        lines[1],
        format!(
            "tag sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff localhost/atakit-emu/my-instance/demo-app:{app_short}"
        )
    );
    assert_eq!(
        lines[2],
        format!(
            "load -i {}",
            dest.path().join("images/sidecar.tar").display()
        )
    );
    assert_eq!(
        lines[3],
        format!(
            "tag localhost/demo-sidecar:1.0.0 localhost/atakit-emu/my-instance/sidecar:{sidecar_short}"
        )
    );
}

#[test]
fn manifest_plan_refuses_unverified_registry_fallback_when_manifest_image_missing() {
    let cfg: atakit_workload::config::WorkloadConfig = atakit_workload::config::WorkloadConfig::load_from_str(
        "format = 18\n[workload]\nname = \"missing-img-app\"\nversion = \"1.0.0\"\nbase-image-mode = \"any\"\ngpu = false\natakit-portal = true\nimage = \"registry.example.com/unverified:latest\"\n",
    )
    .unwrap();
    let manifest = atakit_workload::manifest::build_manifest(
        &cfg,
        "0x1111111111111111111111111111111111111111111111111111111111111111",
        "registry.example.com/unverified:latest",
        BTreeMap::new(),
        BTreeMap::new(),
        BTreeMap::new(),
        std::collections::BTreeSet::new(),
        BTreeMap::new(),
        BTreeMap::new(),
    )
    .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let sockets = BTreeMap::new();
    let ctx = atakit_emulator::plan::PlanContext {
        workload_name: "missing-img-app",
        workload_dir: dir.path(),
        measured_data_dir: dir.path(),
        unmeasured_data_dir: dir.path(),
        storage_root: dir.path(),
        env_allowlists_path: &dir.path().join("env-allowlists.json"),
        loaded_images: None,
        service_sockets: &sockets,
        portal_socket: &dir.path().join("portal.sock"),
        network_identity: atakit_emulator::plan::NetworkIdentity::loopback(),
        host_cpus: None,
        nofile_policy: atakit_core::nofile::NofilePolicy::default(),
    };
    let err = atakit_emulator::plan::build_workload_plan(
        atakit_emulator::plan::WorkloadSource::Manifest(&manifest),
        &ctx,
    )
    .unwrap_err()
    .to_string();
    assert!(
        err.contains("missing a verified image entry"),
        "expected unverified registry fallback refusal, got: {err}"
    );
}
