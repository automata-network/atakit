//! Run the production HTTP router with signed evidence and a local registry.
use alloy::primitives::{keccak256, B256};
use alloy::sol_types::{SolCall, SolValue};
use atakit_core::tee_attributes::{
    attribute_key, attribute_string_value, PLATFORM_PROFILES_ALLOWED,
};
use atakit_cvm_encoding::pcr_comparison::{encode_static256, encode_static384};
use atakit_verifierd::{config, server::Verifierd};
use automata_tee_workload_measurement::stubs::{
    BaseImageRegistry as image, WorkloadRegistry as workload,
};
use axum::{
    body::{to_bytes, Body},
    http::{Request, StatusCode},
    routing::post,
    Json, Router,
};
use serde_json::{json, Value};
use tower::ServiceExt;

fn fixture() -> Value {
    serde_json::from_str(include_str!(
        "../../atakit-attestation-client/testdata/synthetic-g4-sessions.json"
    ))
    .unwrap()
}

// Return the registered policy matching the public signed G4 fixture. The
// verifier still has to check the actual session, TPM and request signatures.
fn registry_call(input: &[u8]) -> Vec<u8> {
    let fixture = fixture();
    let profile = &fixture["measurements"]["measurements"]["profiles"][0];
    let base_id = fixture["measurements"]["subject"]["id"]
        .as_str()
        .unwrap()
        .parse::<B256>()
        .unwrap();
    let profile_id = profile["id"].as_str().unwrap().parse::<B256>().unwrap();
    let variant_id = profile["variants"][0]["id"]
        .as_str()
        .unwrap()
        .parse::<B256>()
        .unwrap();
    let key = attribute_key(PLATFORM_PROFILES_ALLOWED).into();
    let allowed = attribute_string_value("gcp-sev").into();
    match input[..4].try_into().unwrap() {
        image::getBaseImageCall::SELECTOR => {
            assert_eq!(&input[4..], base_id.as_slice());
            image::BaseImageSpec {
                name: "base".into(),
                version: "v1".into(),
                uri: String::new(),
            }
            .abi_encode()
        }
        image::getBaseImageOwnerCall::SELECTOR => B256::repeat_byte(0x31).abi_encode(),
        image::getPlatformProfileIdsCall::SELECTOR => vec![profile_id].abi_encode(),
        image::getPlatformProfileCall::SELECTOR => image::PlatformProfile {
            name: "gcp-sev".into(),
            pcrBankSelection: 0,
            invariantPcrPolicy: image::PcrPolicyBlock {
                pcrSpecs256: vec![image::PcrSpec256 {
                    pcrIndex: 0,
                    comparison: encode_static256([0x44; 32]).into(),
                }],
                pcrSpecs384: vec![],
            },
            attributes: vec![image::Attribute {
                key,
                value: allowed,
            }],
        }
        .abi_encode(),
        image::getMeasurementVariantIdsCall::SELECTOR => vec![variant_id].abi_encode(),
        image::getMeasurementVariantCall::SELECTOR => image::MeasurementVariant {
            name: "g4-standard-48".into(),
            variantPcrPolicy: image::PcrPolicyBlock {
                pcrSpecs256: vec![],
                pcrSpecs384: vec![],
            },
            attributes: vec![],
        }
        .abi_encode(),
        workload::getWorkloadCall::SELECTOR => workload::WorkloadSpec {
            name: "workload".into(),
            version: "v1".into(),
            sessionTtl: 0,
            baseImageMode: 2,
            baseImageIds: vec![base_id],
            requirements: vec![workload::AttributeRequirement {
                key,
                allowedValues: vec![allowed],
            }],
            workloadPcrPolicy: workload::PcrPolicyBlock {
                pcrSpecs256: vec![workload::PcrSpec256 {
                    pcrIndex: 23,
                    comparison: encode_static256([0x55; 32]).into(),
                }],
                pcrSpecs384: vec![workload::PcrSpec384 {
                    pcrIndex: 23,
                    comparison: encode_static384([0x66; 48]).into(),
                }],
            },
        }
        .abi_encode(),
        _ if input[..4] == keccak256("verifiedCA(bytes32)")[..4] => {
            use base64::{engine::general_purpose::STANDARD, Engine};
            let root = fixture["root"]
                .as_str()
                .unwrap()
                .lines()
                .filter(|l| !l.starts_with("---"))
                .collect::<String>();
            (input[4..] == keccak256(STANDARD.decode(root).unwrap())[..]).abi_encode()
        }
        _ => {
            assert_eq!(input.len(), 4, "expected a registry address lookup");
            B256::with_last_byte(1).abi_encode()
        }
    }
}

async fn rpc(Json(request): Json<Value>) -> Json<Value> {
    let result = match request["method"].as_str().unwrap() {
        "eth_chainId" => "0x2a".to_owned(),
        "eth_call" => {
            let call = &request["params"][0];
            let data = call["input"]
                .as_str()
                .or_else(|| call["data"].as_str())
                .unwrap();
            format!(
                "0x{}",
                hex::encode(registry_call(&hex::decode(&data[2..]).unwrap()))
            )
        }
        method => panic!("unexpected method {method}"),
    };
    Json(json!({"jsonrpc":"2.0","id":request["id"],"result":result}))
}

async fn verify(router: &Router, route: &str, body: &Value, expected: StatusCode) -> Value {
    let request = Request::post(route)
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(body).unwrap()))
        .unwrap();
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let result: Value =
        serde_json::from_slice(&to_bytes(response.into_body(), 1024 * 1024).await.unwrap())
            .unwrap();
    assert_eq!(status, expected, "{route}: {result}");
    result
}

#[tokio::test]
async fn supplied_chain_verifies_signed_sessions_and_checks_each_instance_pin() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        axum::serve(listener, Router::new().route("/", post(rpc)))
            .await
            .unwrap()
    });
    let router = Verifierd::from_config(config::load(&Default::default(), None).unwrap()).router();
    let fixture = fixture();
    let registry = "0xabcdefabcdefabcdefabcdefabcdefabcdefabcd";
    let route = "/v1/verify/session-bundle/chain";
    for sample in fixture["samples"].as_array().unwrap() {
        let mut body = json!({
            "chain":{"rpc_url":url,"chain_id":42,"session_registry":registry},
            "base_image":fixture["base"],"workload":fixture["workload"],
            "session_evidence":{"evidence_bundle":sample["session"],"request_binding":sample["request_binding"]},
            "expected_challenge":sample["request_binding"]["challenge"],
            "expected_gcp_instance":{"project":"p","zone":"z","instance_id":sample["id"]}
        });
        let result = verify(&router, route, &body, StatusCode::OK).await;
        assert_eq!(result["verified"], true);
        assert_eq!(result["session_id"], sample["session"]["session_id"]);
        assert_eq!(
            result["session_key_fingerprint"],
            sample["session"]["session_key"]["fingerprint"]
        );
        assert_eq!(result["binding_mode"], "local");
        assert!(result.get("trust_packs").is_none());
        assert!(!result.to_string().contains(&url));
        assert!(result["sources"]["inputs"]
            .as_object()
            .unwrap()
            .values()
            .any(|v| v["registry"] == registry));
        body["expected_gcp_instance"]["instance_id"] = json!(999);
        let failed = verify(&router, route, &body, StatusCode::UNPROCESSABLE_ENTITY).await;
        assert!(failed.get("session_public_key").is_none());
        assert!(failed["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|check| check["name"] == "gcp-sev-instance" && check["valid"] == false));
    }
    task.abort();
}

fn check_summary(input: &Value, summary: &Value, kind: atakit_attestation_client::TrustPackKind) {
    use atakit_attestation_client::{read_trust_pack, TrustPackReadOptions};
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    let key = hex::decode(
        input["publisher_pubkey"]
            .as_str()
            .unwrap()
            .strip_prefix("0x")
            .unwrap(),
    )
    .unwrap();
    let data = URL_SAFE_NO_PAD
        .decode(input["data"].as_str().unwrap())
        .unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let fingerprint = atakit_cvm_encoding::key_fingerprint(3, &key);
    let pack = read_trust_pack(&data, &TrustPackReadOptions::new(kind, key, now)).unwrap();
    assert_eq!(summary["digest"], pack.digest_hex());
    assert_eq!(summary["publisher_pubkey"], input["publisher_pubkey"]);
    assert_eq!(
        summary["publisher_key_fingerprint"],
        format!("0x{}", hex::encode(fingerprint))
    );
    assert_eq!(summary["kind"], kind.as_str());
    assert_eq!(summary["revision"], pack.index.revision);
}

// The public fixture contains one synthetic G4 session signed for the test
// publishers below. The AK, TPM and session private keys were discarded.
fn signed_pack_request() -> Value {
    use atakit_attestation_client::{TrustPackBuilder, TrustPackKind::*};
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use k256::ecdsa::{signature::Signer, Signature, SigningKey};

    fn public(key: &SigningKey) -> Vec<u8> {
        key.verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec()
    }
    fn sign(key: &SigningKey, data: &[u8]) -> Vec<u8> {
        let sig: Signature = key.sign(data);
        sig.to_bytes().to_vec()
    }
    fn pack(b: TrustPackBuilder, key: &SigningKey) -> Value {
        let archive = b
            .build(|data| Ok::<_, std::convert::Infallible>(sign(key, data)))
            .unwrap();
        json!({"publisher_pubkey":format!("0x{}",hex::encode(public(key))),"data":URL_SAFE_NO_PAD.encode(archive)})
    }

    let test: Value =
        serde_json::from_str(include_str!("data/synthetic-g4-pack-session.json")).unwrap();
    let policy = &test["session_evidence"]["evidence_bundle"]["policy"];
    let publisher = |seed| SigningKey::from_slice(&[seed; 32]).unwrap();
    let fingerprint = |key: &SigningKey| {
        format!(
            "0x{}",
            hex::encode(atakit_cvm_encoding::key_fingerprint(3, &public(key)))
        )
    };
    let (app, base) = (publisher(0x31), publisher(0x32));
    let mut measurements = fixture()["measurements"].take();
    measurements["subject"]["publisher"] = fingerprint(&base).into();
    measurements["subject"]["id"] = policy["base_image_id"].clone();
    let profile = &mut measurements["measurements"]["profiles"][0];
    profile["id"] = policy["platform_profile_id"].clone();
    profile["variants"][0]["id"] = policy["measurement_variant_id"].clone();
    let measurements = serde_json::to_vec(&measurements).unwrap();
    let spec = json!({
        "publisher":fingerprint(&app),"name":"workload","version":"v1",
        "base_image_mode":"whitelist","base_image_ids":[policy["base_image_id"]],
        "requirements":[{"key":format!("0x{}",hex::encode(attribute_key(PLATFORM_PROFILES_ALLOWED))),
        "allowed_values":[format!("0x{}",hex::encode(attribute_string_value("gcp-sev")))]}],
        "workload_pcrs256":policy["workload_pcr_policy"]["pcr_specs256"],
        "workload_pcrs384":policy["workload_pcr_policy"]["pcr_specs384"]
    });
    let builder = |kind, issuer| TrustPackBuilder::new(kind, issuer, 1, 100, 4_070_908_800);
    let mut w = builder(WorkloadTrust, "app");
    w.insert(
        "payload/workload-spec.json",
        serde_json::to_vec(&spec).unwrap(),
    )
    .unwrap();
    w.insert(
        "payload/measurement-packs/base.sig",
        sign(&base, &measurements),
    )
    .unwrap();
    w.insert(
        "payload/measurement-packs/base.pubkey",
        format!("0x{}", hex::encode(public(&base))).into_bytes(),
    )
    .unwrap();
    w.insert("payload/measurement-packs/base.json", measurements)
        .unwrap();
    let mut gcp = builder(CollateralTrust, "gcp");
    gcp.insert(
        "payload/roots/gcp-ak-root.pem",
        test["root"].as_str().unwrap().as_bytes().to_vec(),
    )
    .unwrap();
    let mut aws = builder(CollateralTrust, "aws");
    aws.insert(
        "payload/aws-document-limits.json",
        br#"{"maximum_age_seconds":300,"allowed_future_clock_difference_seconds":60}"#.to_vec(),
    )
    .unwrap();
    json!({
        "trust_packs":{"workload":pack(w,&app),"collateral":[pack(aws,&publisher(0x33)),pack(gcp,&publisher(0x34))]},
        "base_image":format!("{}/base:v1",fingerprint(&base)),"workload":format!("{}/workload:v1",fingerprint(&app)),
        "expected_gcp_instance":{"project":"p","zone":"z","instance_id":1},
        "expected_challenge":test["session_evidence"]["request_binding"]["challenge"],
        "session_evidence":test["session_evidence"]
    })
}

#[tokio::test]
async fn supplied_packs_verify_offline_and_report_only_contributing_inputs() {
    use atakit_attestation_client::TrustPackKind::*;
    let router = Verifierd::from_config(config::load(&Default::default(), None).unwrap()).router();
    let route = "/v1/verify/session-bundle/trust-packs";
    let mut body = signed_pack_request();
    body["offline"] = true.into();
    let result = verify(&router, route, &body, StatusCode::OK).await;
    assert_eq!(result["verified"], true);
    assert_eq!(
        result["session_id"],
        body["session_evidence"]["evidence_bundle"]["session_id"]
    );
    let packs = &result["trust_packs"];
    check_summary(
        &body["trust_packs"]["workload"],
        &packs["workload"],
        WorkloadTrust,
    );
    assert_eq!(packs["collateral"].as_array().unwrap().len(), 2);
    for i in 0..2 {
        check_summary(
            &body["trust_packs"]["collateral"][i],
            &packs["collateral"][i],
            CollateralTrust,
        );
    }
    let root = &result["sources"]["inputs"]["gcp-ak-root"];
    assert_eq!(root["issuers"], json!(["gcp"]), "{root}");
    assert_eq!(root["digests"], json!([packs["collateral"][1]["digest"]]));
    body["trust_packs"]["collateral"][1]["publisher_pubkey"] =
        body["trust_packs"]["collateral"][0]["publisher_pubkey"].clone();
    let error = verify(&router, route, &body, StatusCode::UNPROCESSABLE_ENTITY).await;
    assert!(error["errors"][0]
        .as_str()
        .unwrap()
        .contains("trust_packs.collateral[1]"));
    assert!(error.get("session_public_key").is_none());
}

#[tokio::test]
async fn supplied_packs_contact_pccs_unless_offline_is_true() {
    let pccs = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", pccs.local_addr().unwrap());
    let env = [("VERIFIERD_PCCS_URL".into(), url)].into();
    let router = Verifierd::from_config(config::load(&env, None).unwrap()).router();
    let route = "/v1/verify/session-bundle/trust-packs";
    let mut body = signed_pack_request();
    // Exercise selection with a real quote. This modified bundle must fail
    // during collateral resolution, before session signature verification.
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    let quote = hex::decode(
        include_str!("../../atakit-attestation-client/testdata/automata-dcap/quotev4.hex").trim(),
    )
    .unwrap();
    // The public sample includes zero padding after the TDX v4 signature.
    let signature_size = u32::from_le_bytes(quote[632..636].try_into().unwrap()) as usize;
    let (quote, padding) = quote.split_at(636 + signature_size);
    assert!(padding.iter().all(|byte| *byte == 0));
    body.as_object_mut()
        .unwrap()
        .remove("expected_gcp_instance");
    let bundle = &mut body["session_evidence"]["evidence_bundle"];
    bundle["platform"]["tee"] = "tdx".into();
    bundle["tee_evidence"]["report"] = URL_SAFE_NO_PAD.encode(quote).into();
    for setting in [None, Some(false)] {
        if let Some(value) = setting {
            body["offline"] = value.into();
        }
        let (failure, ()) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::join!(
                verify(&router, route, &body, StatusCode::UNPROCESSABLE_ENTITY),
                async { drop(pccs.accept().await.unwrap()) }
            )
        })
        .await
        .expect("online request did not contact the configured PCCS");
        assert!(failure.get("session_public_key").is_none());
    }
    body["offline"] = true.into();
    let error = tokio::select! {
        _ = pccs.accept() => panic!("offline verification contacted PCCS"),
        result = verify(&router, route, &body, StatusCode::UNPROCESSABLE_ENTITY) => result,
    };
    assert_eq!(
        error["errors"][0],
        "trust packs lack matching Intel TDX DCAP collateral"
    );
    assert!(error.get("session_public_key").is_none());
}

#[tokio::test]
async fn offline_requests_require_local_amd_and_nvidia_collateral() {
    let router = Verifierd::from_config(config::load(&Default::default(), None).unwrap()).router();
    let route = "/v1/verify/session-bundle/trust-packs";
    let mut body = signed_pack_request();
    body["require_gpu"] = true.into();
    let online = verify(&router, route, &body, StatusCode::UNPROCESSABLE_ENTITY).await;
    assert_eq!(
        online["checks"].as_array().unwrap().last().unwrap()["name"],
        "gpu-verification"
    );
    body["offline"] = true.into();
    let error = verify(&router, route, &body, StatusCode::UNPROCESSABLE_ENTITY).await;
    assert_eq!(
        error["errors"][0],
        "offline GPU verification requires nvidia_collateral"
    );
    body["require_gpu"] = false.into();
    body.as_object_mut()
        .unwrap()
        .remove("expected_gcp_instance");
    let bundle = &mut body["session_evidence"]["evidence_bundle"];
    bundle["platform"]["tee"] = "sev-snp".into();
    for (cloud, expected) in [
        (
            "gcp",
            "trust packs lack AMD SEV-SNP certificate revocation lists",
        ),
        (
            "azure",
            "offline SEV-SNP verification requires GCP evidence with a certificate table",
        ),
        (
            "aws",
            "offline SEV-SNP verification requires GCP evidence with a certificate table",
        ),
    ] {
        body["session_evidence"]["evidence_bundle"]["platform"]["cloud"] = cloud.into();
        let error = verify(&router, route, &body, StatusCode::UNPROCESSABLE_ENTITY).await;
        assert_eq!(error["errors"][0], expected);
        assert!(error.get("session_public_key").is_none());
    }
}

// The live routes request a new challenge on the attested TLS connection.
// They need a running Portal for the same session as the supplied bundle.
#[tokio::test]
#[ignore = "requires ATAKIT_VERIFIERD_TEST_DIR, a live Portal and matching RPC and pack inputs"]
async fn same_local_session_on_all_four_routes() {
    use atakit_attestation_client::TrustPackKind;
    let dir = std::path::PathBuf::from(
        std::env::var_os("ATAKIT_VERIFIERD_TEST_DIR").expect("see verifierd README"),
    );
    let read = |name| -> Value {
        serde_json::from_slice(&std::fs::read(dir.join(name)).unwrap()).unwrap()
    };
    let mut live = read("portal-chain.json");
    let mut bundle = read("session-bundle-trust-packs.json");
    for key in ["base_image", "workload"] {
        assert_eq!(live[key], bundle[key]);
    }
    let settings = config::load(&std::env::vars().collect(), None).unwrap();
    let router = Verifierd::from_config(settings).router();
    let bundle_packs = verify(
        &router,
        "/v1/verify/session-bundle/trust-packs",
        &bundle,
        StatusCode::OK,
    )
    .await;
    bundle.as_object_mut().unwrap().remove("offline");
    let live_chain = verify(&router, "/v1/verify/portal/chain", &live, StatusCode::OK).await;
    let chain = live.as_object_mut().unwrap().remove("chain").unwrap();
    live["trust_packs"] = bundle
        .as_object_mut()
        .unwrap()
        .remove("trust_packs")
        .unwrap();
    bundle["chain"] = chain;
    let live_packs = verify(
        &router,
        "/v1/verify/portal/trust-packs",
        &live,
        StatusCode::OK,
    )
    .await;
    let bundle_chain = verify(
        &router,
        "/v1/verify/session-bundle/chain",
        &bundle,
        StatusCode::OK,
    )
    .await;
    for result in [&live_chain, &bundle_chain, &live_packs, &bundle_packs] {
        assert_eq!(result["verified"], true);
        assert_eq!(result["binding_mode"], "local");
        for field in [
            "session_id",
            "session_public_key",
            "session_key_fingerprint",
            "base_image_id",
            "workload_id",
        ] {
            assert_eq!(result[field], bundle_packs[field], "{field}");
        }
    }
    assert!(live_chain.get("trust_packs").is_none());
    assert!(bundle_chain.get("trust_packs").is_none());
    assert_eq!(bundle_packs["trust_packs"], live_packs["trust_packs"]);
    for (a, b) in [(&live_chain, &bundle_chain), (&live_packs, &bundle_packs)] {
        assert_eq!(a["sources"]["inputs"], b["sources"]["inputs"]);
    }
    let input = &live["trust_packs"];
    let summaries = &bundle_packs["trust_packs"];
    check_summary(
        &input["workload"],
        &summaries["workload"],
        TrustPackKind::WorkloadTrust,
    );
    let inputs = input["collateral"].as_array().unwrap();
    let outputs = summaries["collateral"].as_array().unwrap();
    assert_eq!(inputs.len(), outputs.len());
    for (pack, summary) in inputs.iter().zip(outputs) {
        check_summary(pack, summary, TrustPackKind::CollateralTrust);
    }
}
