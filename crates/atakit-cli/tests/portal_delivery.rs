//! Exercise all three secret-delivery commands against a loopback Portal.
//! The test CA signs a plain-SEV AK. Every quote signs the fresh TLS challenge.
use atakit_attestation::{
    compute_base_image_id, compute_platform_profile_id, compute_tls_bootstrap_qualifying_data_v3,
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
use tokio::net::TcpListener;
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

    fn response(&self, nonce: &str, cert: &[u8], ekm: &[u8; 32], pcr23: &str) -> Value {
        let cert_hash = Sha256::digest(cert).into();
        let challenge = compute_tls_bootstrap_qualifying_data_v3(
            &B64.decode(nonce).unwrap().try_into().unwrap(),
            &cert_hash,
            ekm,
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
            "format": 3, "nonce": nonce, "tlsCertDer": B64.encode(cert),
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

fn test_identity() -> (TlsAcceptor, rustls::pki_types::CertificateDer<'static>) {
    let tls = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
    let cert = tls.cert.der().clone();
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
    let mut server = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(tls.key_pair.serialize_der()).into(),
        )
        .unwrap();
    server.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    (TlsAcceptor::from(Arc::new(server)), cert)
}

#[derive(Clone, Copy)]
enum AttestationReply {
    Verified,
    OtherConnection([u8; 32]),
    FormatTwo,
    Unavailable,
}

fn serve(
    listener: TcpListener,
    (acceptor, cert): (TlsAcceptor, rustls::pki_types::CertificateDer<'static>),
    signer: Arc<QuoteSigner>,
    manifest: &atakit_workload::InspectResult,
    evidence: AttestationReply,
) -> (Arc<Mutex<Vec<String>>>, tokio::sync::broadcast::Sender<()>) {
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
    let handler = Arc::new(move |path: &str, method: &hyper::Method, ekm: &[u8; 32]| {
        log.lock().unwrap().push(format!("{method} {path}"));
        if let Some(nonce) = path.strip_prefix("/tls-attestation?nonce=") {
            let signed_ekm = match &evidence {
                AttestationReply::OtherConnection(other) => other,
                _ => ekm,
            };
            let mut quote = signer.response(nonce, &cert, signed_ekm, &sha256);
            if matches!(evidence, AttestationReply::FormatTwo) {
                quote["format"] = 2.into();
            }
            quote.to_string()
        } else {
            match path {
                "/workload/manifest" => manifest.clone(),
                "/status" => status.clone(),
                "/platform-measurements" => measurements.clone(),
                _ => "{}".into(),
            }
        }
    });
    let (disconnect, _) = tokio::sync::broadcast::channel(1);
    let control = disconnect.clone();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut shutdown = control.subscribe();
            let acceptor = acceptor.clone();
            let handler = handler.clone();
            tokio::spawn(async move {
                let tls = acceptor.accept(tcp).await.unwrap();
                let ekm = tls
                    .get_ref()
                    .1
                    .export_keying_material([0; 32], b"EXPORTER-Channel-Binding", Some(&[]))
                    .unwrap();
                let service = hyper::service::service_fn(
                    move |req: hyper::Request<hyper::body::Incoming>| {
                        let body = handler(
                            req.uri().path_and_query().unwrap().as_str(),
                            req.method(),
                            &ekm,
                        );
                        let mut response = hyper::Response::new(reqwest::Body::from(body));
                        if req.uri().path() == "/tls-attestation"
                            && matches!(evidence, AttestationReply::Unavailable)
                        {
                            *response.status_mut() = hyper::StatusCode::SERVICE_UNAVAILABLE;
                        }
                        std::future::ready(Ok::<_, std::convert::Infallible>(response))
                    },
                );
                let http = hyper_util::server::conn::auto::Builder::new(
                    hyper_util::rt::TokioExecutor::new(),
                );
                tokio::select! {
                    _ = shutdown.recv() => (),
                    _ = http.serve_connection(hyper_util::rt::TokioIo::new(tls), service) => (),
                }
            });
        }
    });
    (requests, disconnect)
}

#[tokio::test]
async fn missing_publisher_attribute_blocks_disk_unlock_and_unmeasured_data_upload() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let (archive, manifest) = workload(root);
    let signed = signed_measurements(root, &manifest.pcr23_sha256);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (requests, _disconnect) = serve(
        listener,
        test_identity(),
        Arc::new(QuoteSigner::new(root)),
        &manifest,
        AttestationReply::Verified,
    );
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

async fn test_connection_exporter(
    acceptor: &TlsAcceptor,
    cert: &rustls::pki_types::CertificateDer<'static>,
) -> [u8; 32] {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.clone()).unwrap();
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    config.resumption = rustls::client::Resumption::disabled();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let (a, b) = tokio::io::duplex(65536);
    let (client, server) = tokio::join!(
        connector.connect("127.0.0.1".try_into().unwrap(), a),
        acceptor.accept(b)
    );
    let label = b"EXPORTER-Channel-Binding";
    let ekm = server
        .unwrap()
        .get_ref()
        .1
        .export_keying_material([0; 32], label, Some(&[]))
        .unwrap();
    assert_eq!(
        ekm,
        client
            .unwrap()
            .get_ref()
            .1
            .export_keying_material([0; 32], label, Some(&[]))
            .unwrap()
    );
    ekm
}

#[tokio::test]
async fn copied_tls_key_cannot_reuse_a_signed_quote_on_a_second_handshake() {
    use atakit_attestation::{
        verify_gcp_sev_tls_attestation, GcpInstanceIdentity, MeasurementPolicy, TrustAnchors,
        VerificationInputs,
    };
    let dir = tempfile::tempdir().unwrap();
    let signer = QuoteSigner::new(dir.path());
    let (acceptor, cert) = test_identity();
    let ekm1 = test_connection_exporter(&acceptor, &cert).await;
    let ekm2 = test_connection_exporter(&acceptor, &cert).await;
    assert_ne!(ekm1, ekm2);
    let pcr = "11".repeat(32);
    let pack = signed_measurements(dir.path(), &pcr);
    let nonce = [42; 32];
    let mut inputs = VerificationInputs {
        nonce,
        tls_ekm: ekm2,
        live_peer_cert_der: cert.to_vec(),
        response: serde_json::from_value(signer.response(&B64.encode(nonce), &cert, &ekm2, &pcr))
            .unwrap(),
        trust_anchors: TrustAnchors {
            gcp_roots: vec![fs::read(dir.path().join("root.der")).unwrap()],
            ..Default::default()
        },
        measurement_policy: Some(MeasurementPolicy {
            source: "test".into(),
            pack: serde_json::from_slice(&pack.json).unwrap(),
        }),
        intel_tdx_dcap_collateral: None,
        amd_snp_collateral: None,
    };
    let expected = GcpInstanceIdentity {
        project: "p".into(),
        zone: "z".into(),
        instance_id: 1,
    };
    verify_gcp_sev_tls_attestation(inputs.clone(), &expected).unwrap();
    inputs.tls_ekm = ekm1;
    let failure = verify_gcp_sev_tls_attestation(inputs, &expected).unwrap_err();
    for check in ["qualifying-data", "tpm-quote-challenge"] {
        assert!(failure.errors.iter().any(|e| e.check == check));
    }
}

fn verification_mode(
    dir: &Path,
    signed: &MeasurementPackArtifact,
) -> atakit_attestation_client::portal::tls::PortalTlsVerificationMode {
    use atakit_attestation_client::{
        portal::tls::PortalTlsVerificationMode,
        trust::{files::TlsVerificationTrust, source::ExplicitTrustSource},
    };
    let mut trust = TlsVerificationTrust::default();
    trust
        .trust_anchors
        .gcp_roots
        .push(fs::read(dir.join("root.der")).unwrap());
    PortalTlsVerificationMode::Explicit {
        source: ExplicitTrustSource::new(trust, Default::default()).unwrap(),
        measurement_policy: Box::new(atakit_attestation::MeasurementPolicy {
            source: "test".into(),
            pack: serde_json::from_slice(&signed.json).unwrap(),
        }),
    }
}

#[tokio::test]
async fn bootstrap_rejects_evidence_bound_to_another_live_tls_connection() {
    use atakit_attestation_client::portal::tls::bootstrap_portal_tls_with_target;
    let dir = tempfile::tempdir().unwrap();
    let (_, manifest) = workload(dir.path());
    let signer = Arc::new(QuoteSigner::new(dir.path()));
    let mode = verification_mode(
        dir.path(),
        &signed_measurements(dir.path(), &manifest.pcr23_sha256),
    );
    let identity = test_identity();
    let other_ekm = test_connection_exporter(&identity.0, &identity.1).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (requests, _) = serve(
        listener,
        identity,
        signer,
        &manifest,
        AttestationReply::OtherConnection(other_ekm),
    );
    let error = bootstrap_portal_tls_with_target("127.0.0.1", port, &mode, None, None, None, None)
        .await
        .expect_err("bootstrap must reject a quote from another connection")
        .to_string();
    for check in ["qualifying-data", "tpm-quote-challenge"] {
        assert!(error.contains(check), "{error}");
    }
    let requests = requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert!(requests[0].starts_with("GET /tls-attestation?nonce="));
}

#[tokio::test]
async fn clean_status_attestation_with_pin_rejects_init_exporter_mismatch() {
    use atakit_attestation_client::portal::tls::bootstrap_portal_tls_with_target;
    let dir = tempfile::tempdir().unwrap();
    let (_, manifest) = workload(dir.path());
    let signer = Arc::new(QuoteSigner::new(dir.path()));
    let mode = verification_mode(
        dir.path(),
        &signed_measurements(dir.path(), &manifest.pcr23_sha256),
    );
    let identity = test_identity();
    let pin = format!("0x{}", hex::encode_upper(Sha256::digest(&identity.1)));
    let status = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let status_port = status.local_addr().unwrap().port();
    let _ = serve(
        status,
        identity.clone(),
        signer.clone(),
        &manifest,
        AttestationReply::Verified,
    );
    let status_report = dir.path().join("report.json");
    fs::write(&status_report, b"original status report").unwrap();
    let verified = bootstrap_portal_tls_with_target(
        "127.0.0.1",
        status_port,
        &mode,
        None,
        None,
        Some(&pin),
        Some(&status_report),
    )
    .await
    .unwrap();
    assert!(verified.manual_override().is_none());
    let other_ekm = test_connection_exporter(&identity.0, &identity.1).await;
    let init = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let init_port = init.local_addr().unwrap().port();
    let (requests, _) = serve(
        init,
        identity,
        signer,
        &manifest,
        AttestationReply::OtherConnection(other_ekm),
    );
    let error = verified
        .attest_init_port(init_port)
        .await
        .expect_err("init attestation must reject a quote from another connection")
        .to_string();
    assert!(error.contains("qualifying-data"), "{error}");
    assert_eq!(fs::read(status_report).unwrap(), b"original status report");
    let init_report = fs::read_to_string(dir.path().join("report-init.json")).unwrap();
    assert!(init_report.contains("tpm-quote-challenge"));
    let requests = requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert!(requests[0].starts_with("GET /tls-attestation?nonce="));
}

#[tokio::test]
async fn disconnected_sender_stays_closed_while_polling_attests_a_new_connection() {
    use atakit_attestation_client::portal::{
        channel::PortalConnectionClosed, tls::bootstrap_portal_tls_with_target,
    };
    let dir = tempfile::tempdir().unwrap();
    let (_, manifest) = workload(dir.path());
    let signed = signed_measurements(dir.path(), &manifest.pcr23_sha256);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let signer = Arc::new(QuoteSigner::new(dir.path()));
    let identity = test_identity();
    let (requests, disconnect) = serve(
        listener,
        identity.clone(),
        signer.clone(),
        &manifest,
        AttestationReply::Verified,
    );
    let mode = verification_mode(dir.path(), &signed);
    let expected = atakit_attestation::GcpInstanceIdentity {
        project: "p".into(),
        zone: "z".into(),
        instance_id: 1,
    };
    let verified = bootstrap_portal_tls_with_target(
        "127.0.0.1",
        port,
        &mode,
        None,
        Some(expected),
        None,
        None,
    )
    .await
    .unwrap();
    let init = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let init_port = init.local_addr().unwrap().port();
    let (init_log, _) = serve(
        init,
        identity.clone(),
        signer.clone(),
        &manifest,
        AttestationReply::Verified,
    );
    let delivery = verified.attest_init_port(init_port).await.unwrap();
    let init_url = format!("https://127.0.0.1:{init_port}/init");
    assert!(verified.transport().post(&init_url).send().await.is_err());
    delivery
        .transport()
        .get(format!("{init_url}/challenge"))
        .send()
        .await
        .unwrap();
    delivery
        .transport()
        .post(&init_url)
        .body("test")
        .send()
        .await
        .unwrap();
    assert_eq!(
        &init_log.lock().unwrap()[1..],
        ["GET /init/challenge", "POST /init"]
    );

    // Targeted verification cannot override. Non-targeted init requires the same
    // pinned leaf even if either endpoint fails before it can return a valid AK.
    let pin = format!(
        "0x{}",
        hex::encode_upper(Sha256::digest(identity.1.as_ref()))
    );
    for reply in [AttestationReply::Unavailable, AttestationReply::FormatTwo] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (log, _) = serve(listener, identity.clone(), signer.clone(), &manifest, reply);
        let overridden = bootstrap_portal_tls_with_target(
            "127.0.0.1",
            port,
            &mode,
            None,
            None,
            Some(&pin),
            None,
        )
        .await
        .unwrap();
        assert!(overridden.manual_override().is_some());
        let delivery = overridden.attest_init_port(port).await.unwrap();
        assert!(delivery.manual_override().is_some());
        delivery
            .transport()
            .post(format!("https://127.0.0.1:{port}/init"))
            .send()
            .await
            .unwrap();
        assert_eq!(log.lock().unwrap().len(), 3);
        let replacement = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let replacement_port = replacement.local_addr().unwrap().port();
        let _ = serve(
            replacement,
            test_identity(),
            signer.clone(),
            &manifest,
            reply,
        );
        assert!(overridden.attest_init_port(replacement_port).await.is_err());
    }
    let client = verified.transport();
    disconnect.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        while !client.is_closed() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let url = format!("https://127.0.0.1:{port}/status");
    assert!(client
        .post(&url)
        .send()
        .await
        .unwrap_err()
        .is::<PortalConnectionClosed>());
    assert!(client
        .poll_get(&url, Duration::from_secs(5))
        .await
        .unwrap()
        .status()
        .is_success());
    assert!(client
        .post(&url)
        .send()
        .await
        .unwrap_err()
        .is::<PortalConnectionClosed>());
    let requests = requests.lock().unwrap();
    assert_eq!(requests.len(), 3);
    assert!(requests[0].starts_with("GET /tls-attestation?nonce="));
    assert!(requests[1].starts_with("GET /tls-attestation?nonce="));
    assert_ne!(requests[0], requests[1]);
    assert_eq!(requests[2], "GET /status");
}
