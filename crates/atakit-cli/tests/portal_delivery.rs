//! Exercise all three secret-delivery commands against a loopback Portal.
//! The test CA signs a plain-SEV AK. Every quote signs the fresh TLS challenge.
use atakit_attestation::{
    compute_base_image_id, compute_platform_profile_id, compute_tls_bootstrap_qualifying_data,
    compute_variant_id, MeasurementPackArtifact, BASE_IMAGE_MEASUREMENT_PACK_SCHEMA,
};
use atakit_cloud::state::{DeployState, NewDeployParams, QemuResources};
use atakit_core::{tee_attributes::PLATFORM_PROFILES_ALLOWED, ProgressReporter};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use p256::{
    ecdsa::{signature::Signer, Signature, SigningKey},
    pkcs8::DecodePrivateKey,
};
use rcgen::{BasicConstraints, CertificateParams, CustomExtension, IsCa, KeyPair, KeyUsagePurpose};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
};
use tokio_rustls::{rustls, TlsAcceptor};

const PCR0: [u8; 32] = [0x42; 32];
const REQUIRED: &str = "publisher.release-channel";

fn signed_measurements(dir: &Path, pcr23: &str) -> MeasurementPackArtifact {
    let id = compute_base_image_id(&[2; 32], "base", "v1");
    let profile = compute_platform_profile_id(&id, "gcp-sev");
    let rule = |index, value| {
        let comparison = atakit_cvm_encoding::pcr_comparison::encode_static256(value);
        json!({"pcr_index": index, "comparison": hex::encode(comparison)})
    };
    let workload_pcr = hex::decode(pcr23.trim_start_matches("0x"))
        .unwrap()
        .try_into()
        .unwrap();
    let pack = serde_json::from_value(json!({
        "schema": BASE_IMAGE_MEASUREMENT_PACK_SCHEMA,
        "revision": 1,
        "published_at": 1,
        "subject": {
            "name": "base", "version": "v1", "publisher": hex::encode([2; 32]), "id": hex::encode(id)
        },
        "measurements": {"profiles": [{
            "name": "gcp-sev",
            "id": hex::encode(profile),
            "cloud": "gcp",
            "tee": "sev",
            "pcr_bank_selection": "sha256",
            "invariant_pcrs256": [rule(0, PCR0), rule(23, workload_pcr)],
            "attributes": [{"name": PLATFORM_PROFILES_ALLOWED, "value": "gcp-sev"}],
            "variants": [{
                "name": "machine",
                "id": hex::encode(compute_variant_id(&profile, "machine")),
                "machine_types": ["machine"]
            }]
        }]}
    })).unwrap();
    let key = k256::ecdsa::SigningKey::from_slice(&[5; 32]).unwrap();
    let artifact = MeasurementPackArtifact::sign(&pack, &key).unwrap();
    fs::write(dir.join("measurement-pack.json"), &artifact.json).unwrap();
    fs::write(dir.join("measurement-pack.sig"), &artifact.signature).unwrap();
    artifact
}

fn workload(dir: &Path) -> (PathBuf, atakit_workload::InspectResult) {
    let template = atakit_workload::inspect_workload_archive_bytes(include_bytes!(
        "../testdata/resume-no-gcp-sev.atawl"
    ))
    .unwrap();
    let mut manifest: Value = serde_json::from_str(&template.manifest_raw).unwrap();
    manifest["config"]["attributes"] =
        json!({PLATFORM_PROFILES_ALLOWED:["gcp-sev"], REQUIRED:["stable"]});
    let staging = atakit_workload::archive::StagingDir::create(dir, "test-service").unwrap();
    staging.write_manifest(&manifest.to_string()).unwrap();
    let progress = atakit_core::NullReporter.create("test", 0);
    let path = atakit_workload::archive::create_archive(
        &staging.root,
        "test-service",
        "v1",
        dir,
        progress.as_ref(),
        Default::default(),
    )
    .unwrap();
    let inspected =
        atakit_workload::inspect_workload_archive_bytes(&fs::read(&path).unwrap()).unwrap();
    (path, inspected)
}

struct QuoteSigner {
    key: SigningKey,
    public: Vec<u8>,
    chain: String,
}

impl QuoteSigner {
    fn new(dir: &Path) -> Self {
        let mut ca = CertificateParams::new(vec![]).unwrap();
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca_key = KeyPair::generate().unwrap();
        let root = ca.self_signed(&ca_key).unwrap();
        fs::write(dir.join("root.der"), root.der()).unwrap();
        let mut ak = CertificateParams::new(vec![]).unwrap();
        ak.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        // Zone z, project number 1, project p, instance 1, name n, IsProduction true.
        ak.custom_extensions.push(CustomExtension::from_oid_content(
            &[1, 3, 6, 1, 4, 1, 11129, 2, 1, 21],
            hex::decode("30180c017a0201010c01700201010c016ea0073005a1030101ff").unwrap(),
        ));
        let ak_key = KeyPair::generate().unwrap();
        let leaf = ak.signed_by(&ak_key, &root, &ca_key).unwrap();
        let key = SigningKey::from_pkcs8_der(&ak_key.serialize_der()).unwrap();
        let point = key.verifying_key().to_encoded_point(false);
        // TPMT_PUBLIC header for an ECDSA P-256 attestation key, followed by X and Y.
        let mut public = hex::decode("0023000b00060072000000100018000b00030010").unwrap();
        public.extend(sized(point.x().unwrap()));
        public.extend(sized(point.y().unwrap()));
        let chain = B64.encode(json!([B64.encode(leaf.der()), B64.encode(root.der())]).to_string());
        Self { key, public, chain }
    }

    fn response(&self, nonce: &str, cert: &[u8], pcr23: &str) -> Value {
        let cert_hash = Sha256::digest(cert).into();
        let challenge = compute_tls_bootstrap_qualifying_data(
            &B64.decode(nonce).unwrap().try_into().unwrap(),
            &cert_hash,
        );
        // TPMS_ATTEST quote with empty qualifiedSigner, clockInfo and firmwareVersion.
        let mut quote = hex::decode("ff54434780180000").unwrap();
        quote.extend(sized(&challenge));
        quote.extend([0; 25]);
        // One SHA-256 PCR selection with bits 0 and 23 set.
        quote.extend(hex::decode("00000001000b03010080").unwrap());
        let mut hash = Sha256::new();
        hash.update(PCR0);
        hash.update(hex::decode(pcr23.trim_start_matches("0x")).unwrap());
        quote.extend(sized(&hash.finalize()));
        let signature: Signature = self.key.sign(&quote);
        let mut signature_bytes = hex::decode("0018000b").unwrap(); // ECDSA, SHA-256
        signature_bytes.extend(sized(&signature.r().to_bytes()));
        signature_bytes.extend(sized(&signature.s().to_bytes()));
        json!({
            "format": 2, "nonce": nonce, "tlsCertDer": B64.encode(cert),
            "tlsCertSha256": hex::encode(cert_hash), "qualifyingData": hex::encode(challenge),
            "platform": {"cloud": "gcp", "tee": "sev", "machineType": "machine"},
            "teeEvidence": {"kind": "gcp-sev", "report": ""},
            "akBinding": {"kind": "gcp-cert-chain", "data": self.chain},
            "tpm": {
                "akPublic": B64.encode(&self.public),
                "quote": B64.encode(sized(&quote)),
                "signature": B64.encode(signature_bytes),
                "pcr0StartupLocality": 0,
                "pcrs": [{"index": 0, "sha256": hex::encode(PCR0)}, {"index": 23, "sha256": pcr23}]
            }
        })
    }
}

fn sized(bytes: &[u8]) -> Vec<u8> {
    [
        u16::try_from(bytes.len()).unwrap().to_be_bytes().as_slice(),
        bytes,
    ]
    .concat()
}

fn serve(
    listener: TcpListener,
    dir: &Path,
    manifest: &atakit_workload::InspectResult,
) -> Arc<Mutex<Vec<String>>> {
    let tls = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
    let cert = tls.cert.der().clone();
    let server = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![cert.clone()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(tls.key_pair.serialize_der()).into(),
    )
    .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(server));
    let signer = QuoteSigner::new(dir);
    let sha256 = manifest.pcr23_sha256.clone();
    let measurements =
        json!({"pcrs":[{"index":23,"sha256":sha256,"sha384":manifest.pcr23_sha384}]}).to_string();
    let manifest = manifest.manifest_raw.clone();
    let id = atakit_cvm_encoding::workload_id(&atakit_cvm_types::AppRef::new(
        [0x11; 32],
        "test-service",
        "v1",
    ));
    let status = json!({"state":"Running","workload_id":hex::encode(id),"disks":{"data":{"state":"awaiting_passphrase"}}}).to_string();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let log = requests.clone();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = BufReader::new(acceptor.accept(tcp).await.unwrap());
            let mut line = String::new();
            tls.read_line(&mut line).await.unwrap();
            let path = line.split_whitespace().nth(1).unwrap();
            log.lock().unwrap().push(line.trim_end().to_string());
            let body = if let Some(nonce) = path.strip_prefix("/tls-attestation?nonce=") {
                signer.response(nonce, &cert, &sha256).to_string()
            } else {
                match path {
                    "/workload/manifest" => manifest.clone(),
                    "/status" => status.clone(),
                    "/platform-measurements" => measurements.clone(),
                    _ => "{}".into(),
                }
            };
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            tls.write_all(response.as_bytes()).await.unwrap();
            tls.shutdown().await.unwrap();
        }
    });
    requests
}

#[tokio::test]
async fn missing_publisher_attribute_blocks_disk_unlock_and_unmeasured_data_upload() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let (archive, manifest) = workload(root);
    let signed = signed_measurements(root, &manifest.pcr23_sha256);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let requests = serve(listener, root, &manifest);
    fs::create_dir(root.join("config")).unwrap();
    fs::write(root.join("owner.key"), hex::encode([1; 32])).unwrap();
    fs::write(
        root.join("config/config.toml"),
        format!(
            r#"
[cloud.providers.local]
platform="qemu"
[cloud.targets.local]
provider="local"
registration="off"
owner_key="owner"
[keys.owner]
type="es256k"
mode="provisioned"
file="{}"
"#,
            root.join("owner.key").display()
        ),
    )
    .unwrap();
    // QEMU port mappings select loopback without a cloud VM lookup.
    let mut state = DeployState::new(NewDeployParams {
        instance_name: "vm".into(),
        target_name: "local".into(),
        provider_name: "local".into(),
        platform: atakit_cloud::PlatformKind::Qemu,
        workload_publisher: format!("0x{}", hex::encode([0x11; 32])),
        workload_name: "test-service".into(),
        workload_version: "v1".into(),
        image_ref: "base:v1".into(),
        base_image_ref: None,
        archive_path: archive.display().to_string(),
        archive_hash: hex::encode(Sha256::digest(fs::read(&archive).unwrap())),
        init_env: Default::default(),
        portal_ports: Default::default(),
        total_steps: 1,
    });
    state.resources.qemu = Some(QemuResources {
        host_status_port: port,
        host_init_port: port,
        ..Default::default()
    });
    state.save(&root.join("data")).unwrap();

    for args in [
        vec!["cloud", "disk", "unlock", "local/vm", "--disk", "data"],
        vec![
            "workload",
            "disk",
            "unlock",
            "127.0.0.1",
            "--port",
            &port.to_string(),
            "--disk",
            "data",
            "--workload",
            archive.to_str().unwrap(),
            "--owner-key",
            "owner",
        ],
        vec![
            "cloud",
            "unmeasured-data",
            "update",
            "local/vm",
            "--trusted-workload-pcr23-sha256",
            &manifest.pcr23_sha256,
            "--trusted-workload-pcr23-sha384",
            &manifest.pcr23_sha384,
        ],
    ] {
        requests.lock().unwrap().clear();
        let is_upload = args.contains(&"update");
        if is_upload {
            fs::remove_file(&archive).unwrap(); // Explicit PCR pins authenticate the fetched manifest.
        }
        let output = tokio::time::timeout(
            Duration::from_secs(20),
            tokio::process::Command::new(env!("CARGO_BIN_EXE_atakit"))
                .args(&args)
                .arg("--measurements")
                .arg(root)
                .arg("--measurement-publisher-key")
                .arg(signed.publisher_key_text())
                .arg("--gcp-ak-root-cert")
                .arg(root.join("root.der"))
                .env("ATAKIT_CONFIG_DIR", root.join("config"))
                .env("ATAKIT_DATA_DIR", root.join("data"))
                .env("ATAKIT_CACHE_DIR", root.join("cache"))
                .env("NO_PROXY", "127.0.0.1")
                .kill_on_drop(true)
                .output(),
        )
        .await
        .unwrap()
        .unwrap();
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(
            !output.status.success()
                && error.contains("base image does not declare required attribute"),
            "{args:?}: {error}"
        );
        let report_path = if args[0] == "workload" {
            atakit_cloud::init::workload_tls_attestation_report_path(
                &root.join("cache"),
                "127.0.0.1",
                port,
            )
        } else {
            atakit_cloud::init::cloud_tls_attestation_report_path(&root.join("data"), "local", "vm")
        };
        let report: atakit_attestation::VerificationReport =
            serde_json::from_slice(&fs::read(report_path).unwrap()).unwrap();
        let failures: Vec<_> = report
            .checks
            .iter()
            .filter(|c| c.result == atakit_attestation::CheckResult::Fail)
            .map(|c| c.name.as_str())
            .collect();
        assert_eq!(failures, ["workload-attribute"]);
        assert!(
            error.contains(&hex::encode(atakit_core::tee_attributes::attribute_key(
                REQUIRED
            )))
        );
        assert!(report
            .checks
            .iter()
            .any(|c| c.name == "workload-platform-profile"
                && c.result == atakit_attestation::CheckResult::Pass));
        let requests = requests.lock().unwrap();
        assert!(
            requests.iter().all(|r| r.starts_with("GET ")),
            "{requests:?}"
        );
        assert_eq!(
            requests
                .iter()
                .filter(|r| r.starts_with("GET /tls-attestation?"))
                .count(),
            if is_upload { 2 } else { 1 }
        );
    }
}
