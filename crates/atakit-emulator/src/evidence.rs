//! Current evidence framing with synthetic hardware and real software signatures.
use crate::abi::SessionRegistry::{
    AkPubCollateral, AttestationEvidence, ResolvedPcrPolicy, TeeReport, TpmReport,
};
use alloy_primitives::{keccak256, Address, B256, U256};
use alloy_sol_types::SolValue;
use anyhow::{Context, Result};
use atakit_portal_chain::{
    evidence::{encode_session_key_authorization, tpm_certify_evidence},
    hashes::{compute_delegation_digest, compute_qualifying_data, compute_session_id, AlgoId},
    signing::{
        derive_public_key_uncompressed, generate_secret_key_bytes, sign_secp256k1_recoverable,
        SigEncoding,
    },
    AkPubCollateralType, PcrBankSelection, TEEType, TpmReportType, VerificationBackendType,
};
use automata_tee_workload_measurement::stubs::TpmQuoteEvidence;
use p256::ecdsa::{signature::hazmat::PrehashSigner, Signature, SigningKey};
use sha2::{Digest, Sha256, Sha384};

pub struct SyntheticEvidence {
    pub evidence: AttestationEvidence,
    pub session_id: B256,
    pub tpm_secret: [u8; 32],
    pub tee_hash: B256,
}

pub fn build(
    chain_id: u64,
    registry: Address,
    owner_fp: B256,
    nonce: U256,
    policy: &ResolvedPcrPolicy,
    session_secret: &[u8; 32],
) -> Result<SyntheticEvidence> {
    build_with_quote(
        chain_id,
        registry,
        owner_fp,
        nonce,
        policy,
        session_secret,
        None,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn build_with_quote(
    chain_id: u64,
    registry: Address,
    owner_fp: B256,
    nonce: U256,
    policy: &ResolvedPcrPolicy,
    session_secret: &[u8; 32],
    retained_quote: Option<&[u8]>,
    rotation: bool,
) -> Result<SyntheticEvidence> {
    let tpm_secret = generate_secret_key_bytes();
    let tpm = SigningKey::from_slice(&tpm_secret)?;
    let tpm_pub = tpm.verifying_key().to_encoded_point(false);
    let uuid = generate_secret_key_bytes();
    let mut binding = [0u8; 32];
    binding[16..].copy_from_slice(&uuid[..16]);

    let mut quote = vec![0; 636];
    quote[..2].copy_from_slice(&4u16.to_le_bytes());
    quote[4..8].copy_from_slice(&0x81u32.to_le_bytes());
    quote[48 + 123] = 0x10;
    quote[48 + 520..48 + 536].copy_from_slice(&uuid[..16]);
    let rtmr = Sha384::digest([vec![0; 48], vec![0; 32], uuid[..16].to_vec()].concat());
    quote[48 + 472..48 + 520].copy_from_slice(&rtmr);
    if let Some(retained) = retained_quote {
        anyhow::ensure!(retained.len() == 636, "invalid retained emulator TDX quote");
        quote = retained.to_vec();
        binding[16..].copy_from_slice(&quote[48 + 520..48 + 536]);
    }
    let bank = match policy.pcrBankSelection {
        0 => PcrBankSelection::Sha256,
        1 => anyhow::bail!("GCP/TDX emulation requires the SHA256 bank for provider binding"),
        2 => PcrBankSelection::Sha256AndSha384,
        other => anyhow::bail!("unsupported PCR bank selection {other}"),
    };
    // Provider binding (PCR15) is only checked during initial registration; rotateKey
    // verifies only the named policy blocks.
    let provider_binding = if rotation { None } else { Some(binding) };
    let (pcr256, pcr384) = crate::pcr::synthesize_for_bank(
        &[
            &policy.invariantPcrPolicy,
            &policy.variantPcrPolicy,
            &policy.workloadPcrPolicy,
        ],
        provider_binding,
        bank,
    )?;
    let tee_hash = keccak256(&quote);
    let qualifying = compute_qualifying_data(chain_id, registry, owner_fp, nonce);
    let mut attest = attest_header(0x8018, qualifying.as_slice());
    let banks = usize::from(!pcr256.is_empty()) + usize::from(!pcr384.is_empty());
    anyhow::ensure!(banks > 0, "TPM quote must select at least one PCR bank");
    attest.extend_from_slice(&(banks as u32).to_be_bytes());
    let mut digest_input = vec![];
    if !pcr256.is_empty() {
        selection(&mut attest, 0x000b, pcr256.iter().map(|p| p.pcrIndex));
        for p in &pcr256 {
            digest_input.extend_from_slice(p.value.as_slice());
        }
    }
    if !pcr384.is_empty() {
        selection(&mut attest, 0x000c, pcr384.iter().map(|p| p.pcrIndex));
        for p in &pcr384 {
            digest_input.extend_from_slice(p.value.first.as_slice());
            digest_input.extend_from_slice(p.value.second.as_slice());
        }
    }
    sized(&mut attest, &Sha256::digest(&digest_input));
    let tpm_signature = fake_hardware_signature();
    let session_id = compute_session_id(keccak256(&tpm_signature), tee_hash);
    let mut public = hex::decode("0023000b0004007200000010001000030010")?;
    sized(&mut public, &tpm_pub.as_bytes()[1..33]);
    sized(&mut public, &tpm_pub.as_bytes()[33..65]);
    let mut certify = attest_header(0x8017, &[0; 32]);
    sized(
        &mut certify,
        &[vec![0, 11], Sha256::digest(&public).to_vec()].concat(),
    );
    sized(&mut certify, &[]);
    let session_pub = derive_public_key_uncompressed(session_secret)?;
    let session_fp = B256::from(atakit_cvm_encoding::key_fingerprint(
        AlgoId::Es256k.as_u8(),
        &session_pub,
    ));
    let delegation = compute_delegation_digest(
        chain_id,
        registry,
        policy.baseImageId,
        policy.workloadId,
        session_id,
        session_fp,
    );
    let sig: Signature = tpm.sign_prehash(delegation.as_slice())?;
    let sig = sig.normalize_s().unwrap_or(sig);
    let possession =
        sign_secp256k1_recoverable(session_secret, delegation.0, SigEncoding::EthereumLegacyV)?;
    let cert_hex: Vec<String> = serde_json::from_str(include_str!("../assets/gcp-ak-certs.json"))?;
    let certs: Vec<alloy_primitives::Bytes> = cert_hex
        .iter()
        .map(|s| hex::decode(s.trim_start_matches("0x")).map(Into::into))
        .collect::<Result<Vec<_>, _>>()?;
    let ak = hex::decode(include_str!("../assets/gcp-ak-pub.hex").trim())
        .context("invalid packaged AK public key")?;
    let evidence = AttestationEvidence {
        teeReport: TeeReport {
            verificationBackendType: VerificationBackendType::Solidity as u8,
            teeType: TEEType::IntelTDX as u8,
            data: quote.into(),
        },
        akPub: public_identity(AlgoId::Es256, ak),
        tpmQuoteReport: TpmReport {
            verificationBackendType: VerificationBackendType::Solidity as u8,
            tpmReportType: TpmReportType::TpmQuote as u8,
            data: TpmQuoteEvidence {
                tpmsAttest: attest.into(),
                tpmSignature: tpm_signature.into(),
                pcr0StartupLocality: 0xff,
                pcrValues256: pcr256,
                pcrValues384: pcr384,
            }
            .abi_encode()
            .into(),
        },
        tpmCertifyReport: TpmReport {
            verificationBackendType: VerificationBackendType::Solidity as u8,
            tpmReportType: TpmReportType::TpmCertify as u8,
            data: tpm_certify_evidence(certify, fake_hardware_signature(), public)
                .abi_encode()
                .into(),
        },
        akPubCollateral: AkPubCollateral {
            akPubCollateralType: AkPubCollateralType::GcpCertChain as u8,
            verificationBackendType: VerificationBackendType::Solidity as u8,
            data: certs.abi_encode().into(),
        },
        sessionKeySignature: encode_session_key_authorization(sig.to_der().as_bytes(), &possession)
            .into(),
        sessionKey: public_identity(AlgoId::Es256k, session_pub.to_vec()),
    };
    Ok(SyntheticEvidence {
        evidence,
        session_id,
        tpm_secret,
        tee_hash,
    })
}

fn sized(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn attest_header(kind: u16, extra: &[u8]) -> Vec<u8> {
    let mut out = 0xff544347u32.to_be_bytes().to_vec();
    out.extend_from_slice(&kind.to_be_bytes());
    sized(&mut out, &[]);
    sized(&mut out, extra);
    out.extend_from_slice(&[0; 16]);
    out.push(1);
    out.extend_from_slice(&[0; 8]);
    out
}

fn selection(out: &mut Vec<u8>, algo: u16, indices: impl Iterator<Item = u8>) {
    out.extend_from_slice(&algo.to_be_bytes());
    out.push(3);
    let mut bitmap = [0; 3];
    for i in indices {
        bitmap[(i / 8) as usize] |= 1 << (i % 8);
    }
    out.extend_from_slice(&bitmap);
}

fn fake_hardware_signature() -> Vec<u8> {
    let mut out = vec![0, 24, 0, 11];
    sized(&mut out, &generate_secret_key_bytes());
    sized(&mut out, &generate_secret_key_bytes());
    out
}

pub(crate) fn public_identity(
    algo: AlgoId,
    key: Vec<u8>,
) -> crate::abi::SessionRegistry::PublicIdentity {
    crate::abi::SessionRegistry::PublicIdentity {
        typeId: algo.as_u8(),
        key: key.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abi::SessionRegistry::{PcrPolicyBlock, PcrSpec384};
    use atakit_cvm_encoding::pcr_comparison::encode_static384;

    #[test]
    fn dual_bank_rotation_omits_empty_sha256_selection() {
        let empty = PcrPolicyBlock {
            pcrSpecs256: vec![],
            pcrSpecs384: vec![],
        };
        let policy = ResolvedPcrPolicy {
            workloadId: B256::ZERO,
            baseImageId: B256::ZERO,
            platformProfileId: B256::ZERO,
            measurementVariantId: B256::ZERO,
            pcrBankSelection: PcrBankSelection::Sha256AndSha384 as u8,
            invariantPcrPolicy: empty.clone(),
            variantPcrPolicy: empty,
            workloadPcrPolicy: PcrPolicyBlock {
                pcrSpecs256: vec![],
                pcrSpecs384: vec![PcrSpec384 {
                    pcrIndex: 23,
                    comparison: encode_static384([0x33; 48]).into(),
                }],
            },
        };
        let initial = build(
            31337,
            Address::ZERO,
            B256::ZERO,
            U256::ZERO,
            &policy,
            &[0x11; 32],
        )
        .unwrap();
        let initial_quote =
            TpmQuoteEvidence::abi_decode(&initial.evidence.tpmQuoteReport.data).unwrap();
        assert_eq!(initial_quote.pcrValues256.len(), 1);
        assert_eq!(initial_quote.pcrValues256[0].pcrIndex, 15);
        assert_eq!(initial_quote.pcrValues384.len(), 1);
        assert_eq!(initial_quote.pcrValues384[0].pcrIndex, 23);

        let rotated = build_with_quote(
            31337,
            Address::ZERO,
            B256::ZERO,
            U256::from(1u64),
            &policy,
            &[0x22; 32],
            Some(&initial.evidence.teeReport.data),
            true,
        )
        .unwrap();
        let rotated_quote =
            TpmQuoteEvidence::abi_decode(&rotated.evidence.tpmQuoteReport.data).unwrap();
        assert!(rotated_quote.pcrValues256.is_empty());
        assert_eq!(rotated_quote.pcrValues384.len(), 1);
        // TPMS_ATTEST bank count sits at offset 35 + qLen(0) + extraLen(32) = 67.
        let bank_count = u32::from_be_bytes(rotated_quote.tpmsAttest[67..71].try_into().unwrap());
        assert_eq!(bank_count, 1);
        let first_alg = u16::from_be_bytes(rotated_quote.tpmsAttest[71..73].try_into().unwrap());
        assert_eq!(first_alg, 0x000c);
    }
}
