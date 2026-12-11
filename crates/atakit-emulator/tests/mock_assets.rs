use std::path::Path;

use serde_json::Value;
use sha2::{Digest, Sha256};

fn crate_root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[test]
fn mock_assets_and_sources_match_manifest() {
    let root = crate_root();
    let manifest_path = root.join("assets/mocks-manifest.json");
    let manifest: Value = serde_json::from_slice(
        &std::fs::read(&manifest_path).expect("mocks-manifest.json must exist"),
    )
    .expect("mocks-manifest.json must be valid JSON");

    for name in ["EmulatorDcapAttestation", "EmulatorTpmAttestation"] {
        let entry = manifest
            .get(name)
            .unwrap_or_else(|| panic!("manifest missing entry for {name}"));

        let source_path = root.join(format!("contracts/{name}.sol"));
        assert!(
            source_path.is_file(),
            "missing Solidity source {}",
            source_path.display()
        );
        let source_bytes = std::fs::read(&source_path).expect("read .sol source");
        assert!(!source_bytes.is_empty(), "{name}.sol must be non-empty");
        assert_eq!(
            entry["source_sha256"].as_str(),
            Some(sha256_hex(&source_bytes).as_str()),
            "{name} source_sha256 mismatch"
        );

        let runtime_path = root.join(format!("assets/{name}.runtime.hex"));
        assert!(
            runtime_path.is_file(),
            "missing runtime hex {}",
            runtime_path.display()
        );
        let runtime_text = std::fs::read_to_string(&runtime_path).expect("read .runtime.hex");
        let runtime_hex = runtime_text.trim().trim_start_matches("0x");
        let runtime_bytes = hex::decode(runtime_hex)
            .unwrap_or_else(|e| panic!("{name}.runtime.hex is invalid hex: {e}"));
        assert!(
            !runtime_bytes.is_empty(),
            "{name}.runtime.hex must decode to non-empty bytecode"
        );
        assert_eq!(
            entry["runtime_sha256"].as_str(),
            Some(sha256_hex(&runtime_bytes).as_str()),
            "{name} runtime_sha256 mismatch"
        );
    }
}

#[test]
fn dcap_mock_bytecode_exposes_v2_selector() {
    let runtime_text =
        std::fs::read_to_string(crate_root().join("assets/EmulatorDcapAttestation.runtime.hex"))
            .expect("read EmulatorDcapAttestation.runtime.hex");
    let bytecode = hex::decode(runtime_text.trim().trim_start_matches("0x"))
        .expect("decode EmulatorDcapAttestation bytecode");
    // verifyAndAttestOnChainV2(bytes,uint32,bool) => 0xcaf3ffa9
    let v2_selector = [0xca, 0xf3, 0xff, 0xa9];
    assert!(
        bytecode.windows(4).any(|w| w == v2_selector),
        "EmulatorDcapAttestation.runtime.hex missing verifyAndAttestOnChainV2 selector 0xcaf3ffa9"
    );
}

#[test]
fn tpm_mock_bytecode_exposes_required_verifier_selectors() {
    let runtime_text =
        std::fs::read_to_string(crate_root().join("assets/EmulatorTpmAttestation.runtime.hex"))
            .expect("read EmulatorTpmAttestation.runtime.hex");
    let bytecode = hex::decode(runtime_text.trim().trim_start_matches("0x"))
        .expect("decode EmulatorTpmAttestation bytecode");
    for (name, selector) in [
        ("verifyTpmQuoteWithTrustedAkPub", [0x4f, 0x44, 0x7a, 0x19]),
        ("verifyTpmKeyCertification", [0xfc, 0x91, 0xf8, 0x68]),
        ("verifyCertChain", [0xff, 0xf2, 0x67, 0x89]),
    ] {
        assert!(
            bytecode.windows(4).any(|w| w == selector),
            "EmulatorTpmAttestation.runtime.hex missing {name} selector 0x{}",
            hex::encode(selector)
        );
    }
}
