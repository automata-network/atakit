//! Typed format-3 `SessionEvidenceBundle` constructors for chain-bound and
//! local-bound emulated sessions.
//!
//! Emulated bundles conform strictly to the format-3 wire schema so that the
//! production verifier parses them cleanly and rejects them specifically at
//! the `attestation-mode` check (never due to malformed JSON).

use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::{keccak256, Address, B256, U256};
use alloy_sol_types::SolValue;
use anyhow::Result;
use atakit_attestation::{
    AkEvidence, BindingMode, PcrBankSelection, RawEvidence, SessionAttestationMode, SessionBinding,
    SessionCloudDetectionObservation, SessionCloudProvenance, SessionCloudProvider,
    SessionCloudSource, SessionContractAuthorization, SessionDmiCloudObservation,
    SessionEventHashes, SessionEvidenceBundle, SessionKeyDelegation,
    SessionMetadataCloudObservation, SessionMetadataProbeObservation, SessionOwner,
    SessionPcrPolicy, SessionPcrPolicy384, SessionPcrPolicyBlock, SessionPcrValue, SessionPlatform,
    SessionPolicy, SessionProviderBindingEvidence, SessionPublicKey, TpmCertifyEvidence,
    TpmQuoteEvidence,
};
use atakit_portal_chain::{
    hashes::{compute_delegation_digest, compute_qualifying_data, AlgoId},
    signing, TpmCertifyEvidence as ChainTpmCertifyEvidence,
};
use automata_tee_workload_measurement::stubs::{
    Bytes48, SessionRegistry, TpmQuoteEvidence as ChainTpmQuoteEvidence,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};

pub fn hexbytes(bytes: impl AsRef<[u8]>) -> String {
    format!("0x{}", hex::encode(bytes))
}

fn empty_probe() -> SessionMetadataProbeObservation {
    SessionMetadataProbeObservation {
        attempted: false,
        matched: false,
        http_status: None,
        response_headers: BTreeMap::new(),
        response_body: None,
        error: None,
    }
}

pub fn emulated_cloud_provenance(cloud: &str) -> SessionCloudProvenance {
    let probe = empty_probe();
    SessionCloudProvenance {
        source: SessionCloudSource::UserProvided,
        user_provided: Some(cloud.to_string()),
        detection: SessionCloudDetectionObservation {
            dmi: SessionDmiCloudObservation {
                sys_vendor: None,
                product_name: None,
                bios_vendor: None,
                detected_cloud: SessionCloudProvider::Unknown,
            },
            metadata: SessionMetadataCloudObservation {
                gcp: probe.clone(),
                azure: probe.clone(),
                aws: probe,
                detected_cloud: SessionCloudProvider::Unknown,
                conflict: false,
            },
        },
    }
}

pub fn emulated_platform(cloud: &str, machine_type: &str) -> SessionPlatform {
    SessionPlatform {
        cloud: cloud.to_string(),
        cloud_provenance: emulated_cloud_provenance(cloud),
        attestation_mode: SessionAttestationMode::Emulation,
        tee: "emulation".to_string(),
        machine_type: machine_type.to_string(),
    }
}

fn convert_pcr_block(block: &SessionRegistry::PcrPolicyBlock) -> SessionPcrPolicyBlock {
    SessionPcrPolicyBlock {
        pcr_specs256: block
            .pcrSpecs256
            .iter()
            .map(|spec| SessionPcrPolicy {
                pcr_index: spec.pcrIndex,
                comparison: hexbytes(&spec.comparison),
            })
            .collect(),
        pcr_specs384: block
            .pcrSpecs384
            .iter()
            .map(|spec| SessionPcrPolicy384 {
                pcr_index: spec.pcrIndex,
                comparison: hexbytes(&spec.comparison),
            })
            .collect(),
    }
}

fn bytes48_hex(v: &Bytes48) -> String {
    let mut out = [0u8; 48];
    out[..32].copy_from_slice(v.first.as_slice());
    out[32..].copy_from_slice(v.second.as_slice());
    hexbytes(out)
}

fn extract_pcr_values_and_events(
    quote: &ChainTpmQuoteEvidence,
) -> (Vec<SessionPcrValue>, Vec<SessionEventHashes>) {
    let indexes: BTreeSet<u8> = quote
        .pcrValues256
        .iter()
        .map(|p| p.pcrIndex)
        .chain(quote.pcrValues384.iter().map(|p| p.pcrIndex))
        .collect();
    let pcr_values = indexes
        .iter()
        .map(|idx| SessionPcrValue {
            index: *idx,
            sha256: quote
                .pcrValues256
                .iter()
                .find(|p| p.pcrIndex == *idx)
                .map(|p| hexbytes(p.value)),
            sha384: quote
                .pcrValues384
                .iter()
                .find(|p| p.pcrIndex == *idx)
                .map(|p| bytes48_hex(&p.value)),
        })
        .collect();
    let event_log_hashes = indexes
        .iter()
        .map(|idx| SessionEventHashes {
            pcr_index: *idx,
            sha256: quote
                .pcrValues256
                .iter()
                .find(|p| p.pcrIndex == *idx)
                .map(|p| p.eventLogHashes.iter().map(hexbytes).collect())
                .unwrap_or_default(),
            sha384: quote
                .pcrValues384
                .iter()
                .find(|p| p.pcrIndex == *idx)
                .map(|p| p.eventLogHashes.iter().map(bytes48_hex).collect())
                .unwrap_or_default(),
        })
        .collect();
    (pcr_values, event_log_hashes)
}

fn bank_selection_from_u8(raw: u8) -> PcrBankSelection {
    match raw {
        1 => PcrBankSelection::Sha384,
        2 => PcrBankSelection::Sha256AndSha384,
        _ => PcrBankSelection::Sha256,
    }
}

pub struct ChainBundleInput<'a> {
    pub chain_id: u64,
    pub session_registry: Address,
    pub owner_nonce: U256,
    pub op_expires_at: u64,
    pub session_id: B256,
    pub session_secret: &'a [u8; 32],
    pub tpm_secret: &'a [u8; 32],
    pub workload_id: B256,
    pub base_image_id: B256,
    pub profile_id: B256,
    pub variant_id: B256,
    pub owner_fp: B256,
    pub owner_payload: [u8; 32],
    pub owner_signature: &'a [u8],
    pub evidence_abi: &'a [u8],
    pub policy_abi: &'a [u8],
    pub rotated: bool,
    pub cloud: &'a str,
    pub machine_type: &'a str,
    pub provider_binding: Option<SessionProviderBindingEvidence>,
}

/// Capture launch-time provider binding evidence before a rotation occurs.
pub fn build_provider_binding(
    input: &ChainBundleInput<'_>,
) -> Result<SessionProviderBindingEvidence> {
    let bundle = build_chain_bundle(input)?;
    Ok(SessionProviderBindingEvidence {
        binding: bundle.binding,
        tpm_quote: bundle.tpm_quote,
        tpm_certify: bundle.tpm_certify,
        pcr_values: bundle.pcr_values,
        event_log_hashes: bundle.event_log_hashes,
        tpm_signing_key: bundle.session_key_delegation.tpm_signing_key,
        session_id: bundle.session_id,
        policy: bundle.policy,
    })
}

/// Build a typed format-3 `SessionEvidenceBundle` for a chain-bound emulated session.
pub fn build_chain_bundle(input: &ChainBundleInput<'_>) -> Result<SessionEvidenceBundle> {
    let evidence = SessionRegistry::AttestationEvidence::abi_decode(input.evidence_abi)?;
    let quote = ChainTpmQuoteEvidence::abi_decode(&evidence.tpmQuoteReport.data)?;
    let certify = ChainTpmCertifyEvidence::abi_decode(&evidence.tpmCertifyReport.data)?;
    let pubkey = signing::derive_public_key_uncompressed(input.session_secret)?;
    let fp = B256::from(atakit_cvm_encoding::key_fingerprint(
        AlgoId::Es256k.as_u8(),
        &pubkey,
    ));
    let tpm = p256::ecdsa::SigningKey::from_slice(input.tpm_secret)?;
    let tpm_public = tpm.verifying_key().to_encoded_point(false);
    let tpm_fingerprint = B256::from(atakit_cvm_encoding::key_fingerprint(
        AlgoId::Es256.as_u8(),
        tpm_public.as_bytes(),
    ));
    let signatures = <(alloy_primitives::Bytes, alloy_primitives::Bytes)>::abi_decode_params(
        &evidence.sessionKeySignature,
    )?;
    let policy = SessionRegistry::ResolvedPcrPolicy::abi_decode(input.policy_abi)?;
    let (pcr_values, event_log_hashes) = extract_pcr_values_and_events(&quote);

    let mut provider_pcr_policy = SessionPcrPolicyBlock::default();
    if !input.rotated && evidence.teeReport.data.len() >= 48 + 536 {
        let mut binding = [0u8; 32];
        binding[16..].copy_from_slice(&evidence.teeReport.data[48 + 520..48 + 536]);
        provider_pcr_policy.pcr_specs256.push(SessionPcrPolicy {
            pcr_index: 15,
            comparison: hexbytes(
                atakit_cvm_encoding::pcr_comparison::encode_extend_from_zero256(binding),
            ),
        });
    }

    let qualifying_data = compute_qualifying_data(
        input.chain_id,
        input.session_registry,
        input.owner_fp,
        input.owner_nonce,
    );
    let delegation_digest = compute_delegation_digest(
        input.chain_id,
        input.session_registry,
        input.base_image_id,
        input.workload_id,
        input.session_id,
        fp,
    );
    let pcr_bank_selection = bank_selection_from_u8(policy.pcrBankSelection);

    Ok(SessionEvidenceBundle {
        format: 3,
        binding: SessionBinding {
            mode: BindingMode::Chain,
            chain_id: input.chain_id,
            registry: hexbytes(input.session_registry.as_slice()),
            owner_nonce: hexbytes(input.owner_nonce.to_be_bytes::<32>()),
            qualifying_data: hexbytes(qualifying_data.as_slice()),
        },
        platform: emulated_platform(input.cloud, input.machine_type),
        tee_evidence: RawEvidence {
            kind: "emulation".to_string(),
            report: B64.encode(&evidence.teeReport.data),
            auxiliary: None,
        },
        ak_evidence: AkEvidence {
            kind: "emulation".to_string(),
            ak_public: B64.encode(&evidence.akPub.key),
            collateral: B64.encode(&evidence.akPubCollateral.data),
        },
        tpm_quote: TpmQuoteEvidence {
            tpms_attest: B64.encode(&quote.tpmsAttest),
            tpm_signature: B64.encode(&quote.tpmSignature),
            signature_hash: hexbytes(keccak256(&quote.tpmSignature).as_slice()),
            pcr0_startup_locality: quote.pcr0StartupLocality,
        },
        tpm_certify: TpmCertifyEvidence {
            tpms_attest: B64.encode(&certify.tpmsAttest),
            tpm_signature: B64.encode(&certify.tpmSignature),
            tpmt_public: B64.encode(&certify.tpmtPublic),
        },
        pcr_values,
        event_log_hashes,
        session_key: SessionPublicKey {
            type_id: AlgoId::Es256k.as_u8(),
            bytes: hexbytes(pubkey),
            fingerprint: hexbytes(fp.as_slice()),
        },
        session_key_delegation: SessionKeyDelegation {
            tpm_signing_key: SessionPublicKey {
                type_id: AlgoId::Es256.as_u8(),
                bytes: hexbytes(tpm_public.as_bytes()),
                fingerprint: hexbytes(tpm_fingerprint.as_slice()),
            },
            digest: hexbytes(delegation_digest.as_slice()),
            signature: hexbytes(signatures.0),
            session_key_possession_signature: hexbytes(signatures.1),
        },
        session_id: hexbytes(input.session_id.as_slice()),
        policy: SessionPolicy {
            workload_id: hexbytes(input.workload_id.as_slice()),
            base_image_id: hexbytes(input.base_image_id.as_slice()),
            platform_profile_id: hexbytes(input.profile_id.as_slice()),
            measurement_variant_id: hexbytes(input.variant_id.as_slice()),
            pcr_bank_selection,
            invariant_pcr_policy: convert_pcr_block(&policy.invariantPcrPolicy),
            variant_pcr_policy: convert_pcr_block(&policy.variantPcrPolicy),
            workload_pcr_policy: convert_pcr_block(&policy.workloadPcrPolicy),
            provider_pcr_policy,
        },
        owner: SessionOwner {
            fingerprint: hexbytes(input.owner_fp.as_slice()),
            contract_authorization: Some(SessionContractAuthorization {
                op_expires_at: input.op_expires_at,
                payload: hexbytes(input.owner_payload),
                signature: hexbytes(input.owner_signature),
                calldata_hash: None,
            }),
        },
        gpu_attestation: None,
        provider_binding: input.provider_binding.clone(),
    })
}

pub struct LocalBundleInput<'a> {
    pub owner_nonce: U256,
    pub session_id: B256,
    pub session_secret: &'a [u8; 32],
    pub owner_fp: B256,
    pub workload_id: B256,
    pub base_image_id: B256,
    pub profile_id: B256,
    pub variant_id: B256,
    pub cloud: &'a str,
    pub machine_type: &'a str,
}

/// Build a typed format-3 `SessionEvidenceBundle` for a local-bound emulated
/// session (`--registration off`, no Anvil).
pub fn build_local_bundle(input: &LocalBundleInput<'_>) -> Result<SessionEvidenceBundle> {
    let pubkey = signing::derive_public_key_uncompressed(input.session_secret)?;
    let fp = B256::from(atakit_cvm_encoding::key_fingerprint(
        AlgoId::Es256k.as_u8(),
        &pubkey,
    ));
    let qualifying_data =
        compute_qualifying_data(0, Address::ZERO, input.owner_fp, input.owner_nonce);
    let synthetic_tpm_signature = fp.as_slice();
    let tpm_signature_hash = keccak256(synthetic_tpm_signature);

    Ok(SessionEvidenceBundle {
        format: 3,
        binding: SessionBinding {
            mode: BindingMode::Local,
            chain_id: 0,
            registry: hexbytes(Address::ZERO.as_slice()),
            owner_nonce: hexbytes(input.owner_nonce.to_be_bytes::<32>()),
            qualifying_data: hexbytes(qualifying_data.as_slice()),
        },
        platform: emulated_platform(input.cloud, input.machine_type),
        tee_evidence: RawEvidence {
            kind: "emulation".to_string(),
            report: String::new(),
            auxiliary: None,
        },
        ak_evidence: AkEvidence {
            kind: "emulation".to_string(),
            ak_public: String::new(),
            collateral: String::new(),
        },
        tpm_quote: TpmQuoteEvidence {
            tpms_attest: String::new(),
            tpm_signature: B64.encode(synthetic_tpm_signature),
            signature_hash: hexbytes(tpm_signature_hash.as_slice()),
            pcr0_startup_locality: 0,
        },
        tpm_certify: TpmCertifyEvidence {
            tpms_attest: String::new(),
            tpm_signature: String::new(),
            tpmt_public: String::new(),
        },
        pcr_values: vec![],
        event_log_hashes: vec![],
        session_key: SessionPublicKey {
            type_id: AlgoId::Es256k.as_u8(),
            bytes: hexbytes(pubkey),
            fingerprint: hexbytes(fp.as_slice()),
        },
        session_key_delegation: SessionKeyDelegation {
            tpm_signing_key: SessionPublicKey {
                type_id: 0,
                bytes: "0x".to_string(),
                fingerprint: hexbytes(B256::ZERO.as_slice()),
            },
            digest: hexbytes(B256::ZERO.as_slice()),
            signature: "0x".to_string(),
            session_key_possession_signature: "0x".to_string(),
        },
        session_id: hexbytes(input.session_id.as_slice()),
        policy: SessionPolicy {
            workload_id: hexbytes(input.workload_id.as_slice()),
            base_image_id: hexbytes(input.base_image_id.as_slice()),
            platform_profile_id: hexbytes(input.profile_id.as_slice()),
            measurement_variant_id: hexbytes(input.variant_id.as_slice()),
            pcr_bank_selection: PcrBankSelection::Sha256,
            invariant_pcr_policy: SessionPcrPolicyBlock::default(),
            variant_pcr_policy: SessionPcrPolicyBlock::default(),
            workload_pcr_policy: SessionPcrPolicyBlock::default(),
            provider_pcr_policy: SessionPcrPolicyBlock::default(),
        },
        owner: SessionOwner {
            fingerprint: hexbytes(input.owner_fp.as_slice()),
            contract_authorization: None,
        },
        gpu_attestation: None,
        provider_binding: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use atakit_attestation::{
        verify_session_bundle, CertificateTrust, SessionPlatformTrust, SessionRequestBinding,
        SessionTrust, SessionVerificationInputs, TrustedSessionBinding, TrustedSessionPolicy,
    };
    use atakit_portal_chain::hashes::compute_session_id;

    fn assert_decodes_and_rejects_at_attestation_mode(
        bundle: &SessionEvidenceBundle,
        secret: &[u8; 32],
        binding: Option<TrustedSessionBinding>,
    ) {
        let value = serde_json::to_value(bundle).expect("serialize bundle");
        let parsed: SessionEvidenceBundle =
            serde_json::from_value(value.clone()).expect("strict format-3 decoder must parse");
        assert_eq!(parsed.format, 3);
        assert_eq!(
            parsed.platform.attestation_mode,
            SessionAttestationMode::Emulation
        );

        let challenge = [0x42u8; 32];
        let canonical = serde_json_canonicalizer::to_vec(&value).unwrap();
        let digest = atakit_attestation::request_binding_digest(
            "ATAKIT_PORTAL_SESSION_REQUEST_BINDING_EVIDENCE_BUNDLE_V1",
            challenge,
            &canonical,
        );
        let sig = signing::sign_secp256k1_recoverable(
            secret,
            digest,
            signing::SigEncoding::EthereumLegacyV,
        )
        .unwrap();

        let failure = verify_session_bundle(SessionVerificationInputs {
            bundle: value,
            request_binding: SessionRequestBinding {
                challenge: B64.encode(challenge),
                signature: hexbytes(sig),
            },
            expected_challenge: challenge,
            trust: SessionTrust {
                platform: SessionPlatformTrust::GcpSev {
                    gcp_ak_roots: CertificateTrust::default(),
                    expected_instance: None,
                    tls_ak_leaf_sha256: None,
                },
                policy: TrustedSessionPolicy {
                    workload_id: [0u8; 32],
                    base_image_id: [0u8; 32],
                    platform_profile_id: [0u8; 32],
                    measurement_variant_id: [0u8; 32],
                    pcr_bank_selection: PcrBankSelection::Sha256,
                    invariant_pcr_policy: SessionPcrPolicyBlock::default(),
                    variant_pcr_policy: SessionPcrPolicyBlock::default(),
                    workload_pcr_policy: SessionPcrPolicyBlock::default(),
                    provider_pcr_policy: SessionPcrPolicyBlock::default(),
                    effective_attributes: vec![],
                    attribute_requirements: vec![],
                    amd_snp_security_policies: vec![],
                },
                binding,
            },
        })
        .expect_err("production verifier must reject emulated bundle");

        assert!(
            !failure.checks.iter().any(|c| c.name == "bundle-json"),
            "bundle must parse cleanly; checks={:?}",
            failure.checks
        );
        assert!(
            failure.checks.iter().any(|c| c.name == "format" && c.valid),
            "format check must pass; checks={:?}",
            failure.checks
        );
        assert!(
            failure
                .checks
                .iter()
                .any(|c| c.name == "attestation-mode" && !c.valid),
            "production verifier must fail at attestation-mode; checks={:?}",
            failure.checks
        );
    }

    #[test]
    fn local_bundle_decodes_strictly_and_fails_at_attestation_mode() {
        let secret = [0x11u8; 32];
        let pubkey = signing::derive_public_key_uncompressed(&secret).unwrap();
        let fp = B256::from(atakit_cvm_encoding::key_fingerprint(
            AlgoId::Es256k.as_u8(),
            &pubkey,
        ));
        let session_id = compute_session_id(keccak256(fp.as_slice()), B256::ZERO);
        let bundle = build_local_bundle(&LocalBundleInput {
            owner_nonce: U256::from(7u64),
            session_id,
            session_secret: &secret,
            owner_fp: B256::repeat_byte(0x22),
            workload_id: B256::repeat_byte(0x33),
            base_image_id: B256::repeat_byte(0x44),
            profile_id: B256::repeat_byte(0x55),
            variant_id: B256::repeat_byte(0x66),
            cloud: "gcp",
            machine_type: "c3-standard-4",
        })
        .unwrap();
        assert_decodes_and_rejects_at_attestation_mode(&bundle, &secret, None);
    }

    #[test]
    fn chain_bundle_decodes_strictly_and_fails_at_attestation_mode() {
        let secret = [0x12u8; 32];
        let policy = SessionRegistry::ResolvedPcrPolicy {
            workloadId: B256::repeat_byte(0x33),
            baseImageId: B256::repeat_byte(0x44),
            platformProfileId: B256::repeat_byte(0x55),
            measurementVariantId: B256::repeat_byte(0x66),
            pcrBankSelection: 2, // sha256-and-sha384
            invariantPcrPolicy: SessionRegistry::PcrPolicyBlock {
                pcrSpecs256: vec![],
                pcrSpecs384: vec![],
            },
            variantPcrPolicy: SessionRegistry::PcrPolicyBlock {
                pcrSpecs256: vec![],
                pcrSpecs384: vec![],
            },
            workloadPcrPolicy: SessionRegistry::PcrPolicyBlock {
                pcrSpecs256: vec![],
                pcrSpecs384: vec![],
            },
        };
        let registry = Address::repeat_byte(0xaa);
        let owner_fp = B256::repeat_byte(0x22);
        let synthetic = crate::evidence::build(
            31337,
            registry,
            owner_fp,
            U256::from(1u64),
            &policy,
            &secret,
        )
        .unwrap();
        let evidence_abi = synthetic.evidence.abi_encode();
        let policy_abi = policy.abi_encode();
        let bundle = build_chain_bundle(&ChainBundleInput {
            chain_id: 31337,
            session_registry: registry,
            owner_nonce: U256::from(1u64),
            op_expires_at: 999_999,
            session_id: synthetic.session_id,
            session_secret: &secret,
            tpm_secret: &synthetic.tpm_secret,
            workload_id: policy.workloadId,
            base_image_id: policy.baseImageId,
            profile_id: policy.platformProfileId,
            variant_id: policy.measurementVariantId,
            owner_fp,
            owner_payload: [0x99u8; 32],
            owner_signature: &[0x88u8; 65],
            evidence_abi: &evidence_abi,
            policy_abi: &policy_abi,
            rotated: false,
            cloud: "gcp",
            machine_type: "c3-standard-4",
            provider_binding: None,
        })
        .unwrap();
        let raw_json = serde_json::to_value(&bundle).unwrap();
        assert_eq!(
            raw_json["policy"]["pcr_bank_selection"],
            "sha256-and-sha384"
        );
        assert!(raw_json.get("gpu_attestation").is_some());
        assert!(raw_json.get("provider_binding").is_some());
        assert_decodes_and_rejects_at_attestation_mode(
            &bundle,
            &secret,
            Some(TrustedSessionBinding {
                chain_id: 31337,
                registry: registry.into(),
            }),
        );
    }
}
