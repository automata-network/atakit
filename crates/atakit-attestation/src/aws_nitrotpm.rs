use std::collections::BTreeMap;
use std::io::Cursor;
use std::time::{SystemTime, UNIX_EPOCH};

use alloy_primitives::{keccak256, B256};
use alloy_sol_types::{sol_data, SolType};
use ciborium::value::Value;
use p256::pkcs8::DecodePublicKey;

use super::*;

const PROTECTED_HEADER: &[u8] = &[0xa1, 0x01, 0x38, 0x22];
const PCR_COUNT: usize = 24;
const SNP_REPORT_DATA_OFFSET: usize = 0x50;
const MAX_NITROTPM_DOCUMENT_BYTES: usize = 256 * 1024;

#[derive(Debug)]
struct CoseDocument {
    payload: Vec<u8>,
    signature: [u8; 96],
}

#[derive(Debug)]
struct NitroPayload {
    timestamp_millis: u64,
    certificate: Vec<u8>,
    cabundle: Vec<Vec<u8>>,
    public_key: Vec<u8>,
    nonce: [u8; 32],
    pcrs: [[u8; 48]; PCR_COUNT],
}

pub fn aws_nitro_root_certificate(binding: &AkBinding) -> std::result::Result<Vec<u8>, String> {
    let document = decode_binding(binding)?;
    let cose = parse_cose_document(&document)?;
    let payload = parse_payload(&cose.payload)?;
    Ok(payload.cabundle[0].clone())
}

#[allow(clippy::too_many_arguments)]
pub(super) fn verify_aws_tls_attestation(
    report: &mut VerificationReport,
    errors: &mut Vec<VerificationError>,
    binding: &AkBinding,
    evidence: &TeeEvidence,
    ak_public: &[u8],
    tpms_attest: &[u8],
    authenticated_pcrs: &[PcrEvidence],
    expected_qualifying_data: &[u8; 32],
    report_data_binds_pcr_commitment: bool,
    trust: &TrustAnchors,
    verification_time: SystemTime,
) {
    let result = verify_aws_tls_attestation_inner(
        binding,
        evidence,
        ak_public,
        tpms_attest,
        authenticated_pcrs,
        expected_qualifying_data,
        report_data_binds_pcr_commitment,
        trust,
        verification_time,
    );
    match result {
        Ok(()) => pass(report, "aws-nitrotpm-binding"),
        Err(detail) => fail(report, errors, "aws-nitrotpm-binding", detail),
    }
}

#[allow(clippy::too_many_arguments)]
fn verify_aws_tls_attestation_inner(
    binding: &AkBinding,
    evidence: &TeeEvidence,
    ak_public: &[u8],
    tpms_attest: &[u8],
    authenticated_pcrs: &[PcrEvidence],
    expected_qualifying_data: &[u8; 32],
    report_data_binds_pcr_commitment: bool,
    trust: &TrustAnchors,
    verification_time: SystemTime,
) -> std::result::Result<(), String> {
    if evidence.kind != "configfs-tsm" {
        return Err(format!(
            "AWS NitroTPM verification requires teeEvidence.kind=configfs-tsm, got {}",
            evidence.kind
        ));
    }
    let snp_report =
        decode_b64("teeEvidence.report", &evidence.report).map_err(|error| error.to_string())?;
    if snp_report.len() != SNP_REPORT_SIZE {
        return Err(format!(
            "AWS AMD SEV-SNP report has {} bytes, expected {SNP_REPORT_SIZE}",
            snp_report.len()
        ));
    }

    let document = decode_binding(binding)?;
    let cose = parse_cose_document(&document)?;
    let payload = parse_payload(&cose.payload)?;
    verify_certificate_chain(&payload, trust)?;
    verify_cose_signature(&payload.certificate, &cose)?;
    verify_document_freshness(payload.timestamp_millis, trust, verification_time)?;

    if payload.nonce != *expected_qualifying_data {
        return Err("NitroTPM document nonce does not match TLS qualifyingData".to_string());
    }

    let document_key = P256VerifyingKey::from_public_key_der(&payload.public_key)
        .map_err(|error| format!("parse NitroTPM doc.public_key as P-256 SPKI: {error}"))?;
    let tpm_key = verification_core::parse_tpmt_public_ecc_p256(ak_public)?;
    let document_sec1 = document_key.to_encoded_point(false);
    let tpm_sec1 = tpm_key.to_encoded_point(false);
    if document_sec1.as_bytes() != tpm_sec1.as_bytes() {
        return Err("NitroTPM doc.public_key does not match tpm.akPublic".to_string());
    }

    let ak_fingerprint = compute_key_fingerprint(2, document_sec1.as_bytes());
    if snp_report[SNP_REPORT_DATA_OFFSET..SNP_REPORT_DATA_OFFSET + 32] != ak_fingerprint {
        return Err(
            "AMD SEV-SNP REPORT_DATA does not contain the NitroTPM Attestation Key fingerprint"
                .to_string(),
        );
    }
    let report_id = &snp_report
        [SNP_REPORT_REPORT_ID_OFFSET..SNP_REPORT_REPORT_ID_OFFSET + SNP_REPORT_REPORT_ID_LEN];
    let mut pcr15_extend = [0u8; 96];
    pcr15_extend[64..].copy_from_slice(report_id);
    let expected_pcr15: [u8; 48] = Sha384::digest(pcr15_extend).into();
    if payload.pcrs[15] != expected_pcr15 {
        return Err("NitroTPM SHA-384 PCR15 does not bind AMD SEV-SNP REPORT_ID".to_string());
    }

    if report_data_binds_pcr_commitment {
        let pcr_commitment =
            nitrotpm_pcr_commitment(tpms_attest, authenticated_pcrs, &payload.pcrs)?;
        let expected_hash = aws_report_data_pcr_commitment_hash(
            pcr_commitment.pcr_select,
            pcr_commitment.pcr_digest,
        );
        if &snp_report[SNP_REPORT_DATA_OFFSET + 32..SNP_REPORT_DATA_OFFSET + 64]
            != expected_hash.as_slice()
        {
            return Err(
                "AMD SEV-SNP REPORT_DATA does not contain the PcrCommitment hash".to_string(),
            );
        }
    } else if snp_report[SNP_REPORT_DATA_OFFSET + 32..SNP_REPORT_DATA_OFFSET + 64] != [0u8; 32] {
        return Err("AWS TLS AMD SEV-SNP REPORT_DATA suffix is not zero".to_string());
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PcrCommitment {
    pcr_select: [u8; 32],
    pcr_digest: [u8; 32],
}

fn nitrotpm_pcr_commitment(
    tpms_attest: &[u8],
    authenticated_pcrs: &[PcrEvidence],
    nitrotpm_pcrs384: &[[u8; 48]; PCR_COUNT],
) -> std::result::Result<PcrCommitment, String> {
    let parsed = verification_core::parse_tpm_quote(tpms_attest)?;
    let canonical_bank_order = match parsed.pcr_selections.as_slice() {
        [selection] => matches!(selection.hash_alg, TPM_ALG_SHA256 | TPM_ALG_SHA384),
        [first, second] => first.hash_alg == TPM_ALG_SHA256 && second.hash_alg == TPM_ALG_SHA384,
        _ => false,
    };
    if !canonical_bank_order {
        return Err("TPM Quote must select one bank or select SHA-256 before SHA-384".to_string());
    }

    let mut pcr_select = [0u8; 32];
    let mut digest_input = Vec::new();
    let mut saw_sha384_pcr15 = false;
    for (bank_index, selection) in parsed.pcr_selections.iter().enumerate() {
        let offset = bank_index * 5;
        pcr_select[offset..offset + 2].copy_from_slice(&selection.hash_alg.to_be_bytes());
        pcr_select[offset + 2..offset + 5].copy_from_slice(&selection.select);
        for index in &selection.indices {
            let evidence = authenticated_pcrs
                .iter()
                .find(|pcr| pcr.index == *index)
                .ok_or_else(|| format!("authenticated TPM Quote omits PCR{index}"))?;
            match selection.hash_alg {
                TPM_ALG_SHA256 => {
                    let value = evidence.sha256.as_deref().ok_or_else(|| {
                        format!("authenticated TPM Quote omits SHA-256 PCR{index}")
                    })?;
                    digest_input.extend_from_slice(
                        &decode_hex_array::<32>("tpm.pcrs.sha256", value)
                            .map_err(|error| error.to_string())?,
                    );
                }
                TPM_ALG_SHA384 => {
                    let evidence_value = evidence.sha384.as_deref().ok_or_else(|| {
                        format!("authenticated TPM Quote omits SHA-384 PCR{index}")
                    })?;
                    let evidence_value = decode_hex_array::<48>("tpm.pcrs.sha384", evidence_value)
                        .map_err(|error| error.to_string())?;
                    let nitrotpm_value = nitrotpm_pcrs384[usize::from(*index)];
                    if nitrotpm_value != evidence_value {
                        return Err(format!(
                            "NitroTPM document SHA-384 PCR{index} does not match the authenticated TPM Quote value"
                        ));
                    }
                    digest_input.extend_from_slice(&nitrotpm_value);
                    saw_sha384_pcr15 |= *index == 15;
                }
                other => {
                    return Err(format!(
                        "TPM Quote selects unsupported PCR bank algorithm 0x{other:04x}"
                    ));
                }
            }
        }
    }
    if !saw_sha384_pcr15 {
        return Err("authenticated TPM Quote does not select SHA-384 PCR15".to_string());
    }

    let pcr_digest: [u8; 32] = Sha256::digest(digest_input).into();
    if parsed.pcr_digest != pcr_digest {
        return Err(
            "NitroTPM PcrCommitment does not equal the signed TPM Quote PcrCommitment".to_string(),
        );
    }
    Ok(PcrCommitment {
        pcr_select,
        pcr_digest,
    })
}

fn aws_report_data_pcr_commitment_hash(pcr_select: [u8; 32], pcr_digest: [u8; 32]) -> B256 {
    type Input = (
        sol_data::FixedBytes<32>,
        sol_data::FixedBytes<32>,
        sol_data::FixedBytes<32>,
    );
    keccak256(Input::abi_encode_params(&(
        keccak256(b"CVM_AWS_REPORT_DATA_PCR_COMMITMENT_V1"),
        B256::from(pcr_select),
        B256::from(pcr_digest),
    )))
}

fn decode_binding(binding: &AkBinding) -> std::result::Result<Vec<u8>, String> {
    if binding.kind != "aws-nitro-doc" {
        return Err(format!(
            "AWS NitroTPM verification requires akBinding.kind=aws-nitro-doc, got {}",
            binding.kind
        ));
    }
    let maximum_encoded_length = MAX_NITROTPM_DOCUMENT_BYTES
        .checked_mul(4)
        .map(|length| length.div_ceil(3))
        .unwrap_or(usize::MAX);
    if binding.data.len() > maximum_encoded_length {
        return Err(format!(
            "akBinding.data exceeds the {MAX_NITROTPM_DOCUMENT_BYTES}-byte decoded limit"
        ));
    }
    let document =
        decode_b64("akBinding.data", &binding.data).map_err(|error| error.to_string())?;
    if document.len() > MAX_NITROTPM_DOCUMENT_BYTES {
        return Err(format!(
            "akBinding.data exceeds the {MAX_NITROTPM_DOCUMENT_BYTES}-byte decoded limit"
        ));
    }
    Ok(document)
}

fn parse_cose_document(document: &[u8]) -> std::result::Result<CoseDocument, String> {
    let outer = decode_one(document).map_err(|error| format!("decode COSE_Sign1: {error}"))?;
    let Value::Array(mut fields) = outer else {
        return Err("COSE_Sign1 must be an untagged array".to_string());
    };
    if fields.len() != 4 {
        return Err("COSE_Sign1 must contain four fields".to_string());
    }
    let signature = expect_bytes(fields.pop().expect("four fields"), "signature")?;
    if signature.len() != 96 {
        return Err("COSE ES384 signature must be 96 bytes".to_string());
    }
    let payload = expect_bytes(fields.pop().expect("four fields"), "payload")?;
    let Value::Map(unprotected) = fields.pop().expect("four fields") else {
        return Err("COSE unprotected header must be a map".to_string());
    };
    if !unprotected.is_empty() {
        return Err("COSE unprotected header must be empty".to_string());
    }
    let protected = expect_bytes(fields.pop().expect("four fields"), "protected header")?;
    if protected != PROTECTED_HEADER {
        return Err("COSE protected header is not canonical ES384".to_string());
    }
    Ok(CoseDocument {
        payload,
        signature: signature.try_into().expect("checked signature length"),
    })
}

fn parse_payload(payload_bytes: &[u8]) -> std::result::Result<NitroPayload, String> {
    let payload =
        decode_one(payload_bytes).map_err(|error| format!("decode NitroTPM payload: {error}"))?;
    let Value::Map(fields) = payload else {
        return Err("NitroTPM payload must be a map".to_string());
    };
    let allowed = [
        "module_id",
        "digest",
        "timestamp",
        "certificate",
        "cabundle",
        "public_key",
        "user_data",
        "nitrotpm_pcrs",
        "nonce",
    ];
    let mut values = BTreeMap::new();
    for (key, value) in fields {
        let Value::Text(key) = key else {
            return Err("NitroTPM payload keys must be text".to_string());
        };
        if !allowed.contains(&key.as_str()) {
            return Err(format!("unknown NitroTPM payload key {key}"));
        }
        if values.insert(key.clone(), value).is_some() {
            return Err(format!("duplicate NitroTPM payload key {key}"));
        }
    }

    expect_text(take_required(&mut values, "module_id")?, "module_id")?;
    if expect_text(take_required(&mut values, "digest")?, "digest")? != "SHA384" {
        return Err("NitroTPM digest must equal SHA384".to_string());
    }
    let timestamp_millis = expect_u64(take_required(&mut values, "timestamp")?, "timestamp")?;
    let certificate = expect_bytes(take_required(&mut values, "certificate")?, "certificate")?;
    if certificate.is_empty() {
        return Err("NitroTPM leaf certificate is empty".to_string());
    }

    let Value::Array(bundle_values) = take_required(&mut values, "cabundle")? else {
        return Err("cabundle must be an array".to_string());
    };
    if bundle_values.is_empty() {
        return Err("cabundle must contain a root certificate".to_string());
    }
    let cabundle = bundle_values
        .into_iter()
        .map(|value| expect_bytes(value, "cabundle certificate"))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    if cabundle.iter().any(Vec::is_empty) {
        return Err("cabundle contains an empty certificate".to_string());
    }

    let public_key = expect_bytes(take_required(&mut values, "public_key")?, "public_key")?;
    let nonce = expect_bytes(take_required(&mut values, "nonce")?, "nonce")?;
    if nonce.len() != 32 {
        return Err("NitroTPM nonce must be exactly 32 bytes".to_string());
    }
    if let Some(user_data) = values.remove("user_data") {
        if !matches!(user_data, Value::Bytes(_) | Value::Null) {
            return Err("user_data must be a byte string or null".to_string());
        }
    }

    let Value::Map(pcr_values) = take_required(&mut values, "nitrotpm_pcrs")? else {
        return Err("nitrotpm_pcrs must be a map".to_string());
    };
    if pcr_values.len() != PCR_COUNT {
        return Err("nitrotpm_pcrs must contain PCR0 through PCR23".to_string());
    }
    let mut pcrs = [[0u8; 48]; PCR_COUNT];
    let mut seen = [false; PCR_COUNT];
    for (key, value) in pcr_values {
        let index = expect_u64(key, "nitrotpm_pcrs key")?;
        if index >= PCR_COUNT as u64 {
            return Err(format!("NitroTPM PCR index {index} is unsupported"));
        }
        let index = index as usize;
        if seen[index] {
            return Err(format!("duplicate NitroTPM PCR index {index}"));
        }
        let bytes = expect_bytes(value, "nitrotpm_pcrs value")?;
        if bytes.len() != 48 {
            return Err(format!("NitroTPM PCR{index} must contain 48 bytes"));
        }
        pcrs[index].copy_from_slice(&bytes);
        seen[index] = true;
    }
    if seen.iter().any(|seen| !seen) {
        return Err("nitrotpm_pcrs is incomplete".to_string());
    }
    if !values.is_empty() {
        return Err("unconsumed NitroTPM payload fields".to_string());
    }
    Ok(NitroPayload {
        timestamp_millis,
        certificate,
        cabundle,
        public_key,
        nonce: nonce.try_into().expect("checked nonce length"),
        pcrs,
    })
}

fn verify_certificate_chain(
    payload: &NitroPayload,
    trust: &TrustAnchors,
) -> std::result::Result<(), String> {
    let timestamp_seconds = payload.timestamp_millis / 1_000;
    let timestamp = ASN1Time::from_timestamp(timestamp_seconds as i64)
        .map_err(|error| format!("NitroTPM document timestamp is invalid: {error}"))?;
    let root_der = &payload.cabundle[0];
    let root_hash: [u8; 32] = Keccak256::digest(root_der).into();
    if !trust.aws_nitro_roots.iter().any(|root| root == root_der)
        && !trust
            .aws_nitro_root_hashes
            .iter()
            .any(|trusted| trusted == &root_hash)
    {
        return Err(format!(
            "AWS Nitro root is not trusted; keccak256(root_der)=0x{}",
            hex::encode(root_hash)
        ));
    }

    let mut certificates = payload.cabundle.iter().collect::<Vec<_>>();
    certificates.push(&payload.certificate);
    let mut parsed = Vec::with_capacity(certificates.len());
    for (index, certificate) in certificates.iter().enumerate() {
        let (remaining, certificate) = X509Certificate::from_der(certificate)
            .map_err(|error| format!("NitroTPM certificate {index} did not parse: {error}"))?;
        if !remaining.is_empty() {
            return Err(format!("NitroTPM certificate {index} has trailing bytes"));
        }
        if !certificate.validity().is_valid_at(timestamp) {
            return Err(format!(
                "NitroTPM certificate {index} is not valid at the signed document timestamp"
            ));
        }
        parsed.push(certificate);
    }

    for index in 0..parsed.len() - 1 {
        let parent = &parsed[index];
        let child = &parsed[index + 1];
        if child.issuer() != parent.subject() {
            return Err(format!(
                "NitroTPM certificate issuer and subject do not link at certificate {index}"
            ));
        }
        let ca_certificates_below = parsed.len().saturating_sub(index + 2);
        verification_core::verify_ca_certificate_role(
            parent,
            "NitroTPM CA",
            ca_certificates_below,
        )?;
        child
            .verify_signature(Some(&parent.tbs_certificate.subject_pki))
            .map_err(|error| format!("NitroTPM certificate signature failed: {error}"))?;
    }
    let root = &parsed[0];
    if root.subject() != root.issuer() {
        return Err("NitroTPM root certificate is not self-issued".to_string());
    }
    root.verify_signature(None)
        .map_err(|error| format!("NitroTPM root self-signature failed: {error}"))?;
    verification_core::verify_end_entity_certificate_role(
        parsed.last().expect("leaf certificate exists"),
        "NitroTPM leaf",
    )?;
    Ok(())
}

fn verify_cose_signature(
    leaf_der: &[u8],
    document: &CoseDocument,
) -> std::result::Result<(), String> {
    let (_, leaf) = X509Certificate::from_der(leaf_der)
        .map_err(|error| format!("NitroTPM leaf certificate did not parse: {error}"))?;
    let public_key = P384VerifyingKey::from_sec1_bytes(
        leaf.tbs_certificate
            .subject_pki
            .subject_public_key
            .data
            .as_ref(),
    )
    .map_err(|error| format!("NitroTPM leaf public key is not P-384: {error}"))?;
    let signature = P384Signature::from_slice(&document.signature)
        .map_err(|error| format!("NitroTPM COSE signature is invalid: {error}"))?;
    public_key
        .verify(&signature_structure(&document.payload), &signature)
        .map_err(|error| format!("NitroTPM COSE signature did not verify: {error}"))
}

fn verify_document_freshness(
    timestamp_millis: u64,
    trust: &TrustAnchors,
    verification_time: SystemTime,
) -> std::result::Result<(), String> {
    let maximum_age = trust.aws_document_maximum_age_seconds.ok_or_else(|| {
        "AWS NitroTPM document maximum age is not configured by the verifier".to_string()
    })?;
    let allowed_future = trust
        .aws_document_allowed_future_clock_difference_seconds
        .ok_or_else(|| {
            "AWS NitroTPM allowed future clock difference is not configured by the verifier"
                .to_string()
        })?;
    let document_time = timestamp_millis / 1_000;
    let current_time = verification_time
        .duration_since(UNIX_EPOCH)
        .map_err(|error| format!("verification time is before Unix epoch: {error}"))?
        .as_secs();
    if document_time > current_time.saturating_add(allowed_future) {
        return Err(format!(
            "NitroTPM document timestamp {document_time} is more than {allowed_future} seconds in the future"
        ));
    }
    if current_time > document_time.saturating_add(maximum_age) {
        return Err(format!(
            "NitroTPM document timestamp {document_time} is more than {maximum_age} seconds old"
        ));
    }
    Ok(())
}

fn signature_structure(payload: &[u8]) -> Vec<u8> {
    let mut output = Vec::with_capacity(payload.len() + 24);
    output.extend_from_slice(&[0x84, 0x6a]);
    output.extend_from_slice(b"Signature1");
    output.push(0x44);
    output.extend_from_slice(PROTECTED_HEADER);
    output.push(0x40);
    encode_byte_string(payload, &mut output);
    output
}

fn encode_byte_string(bytes: &[u8], output: &mut Vec<u8>) {
    match bytes.len() {
        length @ 0..=23 => output.push(0x40 | length as u8),
        length @ 24..=0xff => output.extend_from_slice(&[0x58, length as u8]),
        length @ 0x100..=0xffff => {
            output.push(0x59);
            output.extend_from_slice(&(length as u16).to_be_bytes());
        }
        length @ 0x1_0000..=0xffff_ffff => {
            output.push(0x5a);
            output.extend_from_slice(&(length as u32).to_be_bytes());
        }
        length => {
            output.push(0x5b);
            output.extend_from_slice(&(length as u64).to_be_bytes());
        }
    }
    output.extend_from_slice(bytes);
}

fn decode_one(bytes: &[u8]) -> std::result::Result<Value, String> {
    let mut cursor = Cursor::new(bytes);
    let value: Value = ciborium::de::from_reader(&mut cursor)
        .map_err(|error| format!("CBOR decode failed: {error}"))?;
    if cursor.position() != bytes.len() as u64 {
        return Err("CBOR value has trailing bytes".to_string());
    }
    Ok(value)
}

fn take_required(
    values: &mut BTreeMap<String, Value>,
    name: &str,
) -> std::result::Result<Value, String> {
    values
        .remove(name)
        .ok_or_else(|| format!("NitroTPM payload lacks {name}"))
}

fn expect_bytes(value: Value, name: &str) -> std::result::Result<Vec<u8>, String> {
    let Value::Bytes(bytes) = value else {
        return Err(format!("{name} must be a byte string"));
    };
    Ok(bytes)
}

fn expect_text(value: Value, name: &str) -> std::result::Result<String, String> {
    let Value::Text(text) = value else {
        return Err(format!("{name} must be a text string"));
    };
    Ok(text)
}

fn expect_u64(value: Value, name: &str) -> std::result::Result<u64, String> {
    let Value::Integer(integer) = value else {
        return Err(format!("{name} must be an integer"));
    };
    u64::try_from(integer).map_err(|_| format!("{name} is outside uint64"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_three_checks_the_same_exporter_in_quote_and_signed_document() {
        use p256::pkcs8::{DecodePrivateKey, EncodePublicKey};
        use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, KeyUsagePurpose};
        use signature::Signer;
        let nonce = [1; 32];
        let mut response = crate::tests::response_for(nonce, b"cert", "aws");
        response.platform.tee = "sev-snp".into();
        let ak = verification_core::parse_tpmt_public_ecc_p256(
            &URL_SAFE_NO_PAD.decode(&response.tpm.ak_public).unwrap(),
        )
        .unwrap();
        let mut snp = vec![0; SNP_REPORT_SIZE];
        snp[SNP_REPORT_DATA_OFFSET..SNP_REPORT_DATA_OFFSET + 32].copy_from_slice(
            &compute_key_fingerprint(2, ak.to_encoded_point(false).as_bytes()),
        );
        let tee = response.tee_evidence.as_mut().unwrap();
        tee.kind = "configfs-tsm".into();
        tee.report = URL_SAFE_NO_PAD.encode(snp);

        let mut ca = CertificateParams::new(vec![]).unwrap();
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let ca_key = KeyPair::generate().unwrap();
        let root = ca.self_signed(&ca_key).unwrap();
        let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let leaf = CertificateParams::new(vec![])
            .unwrap()
            .signed_by(&leaf_key, &root, &ca_key)
            .unwrap();
        let signer = p384::ecdsa::SigningKey::from_pkcs8_der(&leaf_key.serialize_der()).unwrap();
        let pcrs = (0..24u8)
            .map(|i| {
                let value = if i == 15 {
                    Sha384::digest([0; 96]).to_vec()
                } else {
                    vec![0; 48]
                };
                (Value::from(i), Value::Bytes(value))
            })
            .collect();
        let payload = Value::Map(vec![
            ("module_id".into(), "test".into()),
            ("digest".into(), "SHA384".into()),
            ("timestamp".into(), 1_800_000_000_000u64.into()),
            ("certificate".into(), Value::Bytes(leaf.der().to_vec())),
            (
                "cabundle".into(),
                Value::Array(vec![Value::Bytes(root.der().to_vec())]),
            ),
            (
                "public_key".into(),
                Value::Bytes(ak.to_public_key_der().unwrap().as_bytes().to_vec()),
            ),
            ("nitrotpm_pcrs".into(), Value::Map(pcrs)),
            (
                "nonce".into(),
                Value::Bytes(
                    decode_hex_32("qualifyingData", &response.qualifying_data)
                        .unwrap()
                        .to_vec(),
                ),
            ),
        ]);
        let encode = |v: &Value| {
            let mut bytes = vec![];
            ciborium::ser::into_writer(v, &mut bytes).unwrap();
            bytes
        };
        let bytes = encode(&payload);
        let signature: P384Signature = signer.sign(&signature_structure(&bytes));
        let document = Value::Array(vec![
            Value::Bytes(PROTECTED_HEADER.to_vec()),
            Value::Map(vec![]),
            Value::Bytes(bytes),
            Value::Bytes(signature.to_bytes().to_vec()),
        ]);
        response.ak_binding = Some(AkBinding {
            kind: "aws-nitro-doc".into(),
            data: URL_SAFE_NO_PAD.encode(encode(&document)),
        });
        let mut inputs = VerificationInputs {
            nonce,
            tls_ekm: [0; 32],
            response,
            live_peer_cert_der: b"cert".to_vec(),
            measurement_policy: None,
            intel_tdx_dcap_collateral: None,
            amd_snp_collateral: None,
            trust_anchors: TrustAnchors {
                aws_nitro_roots: vec![root.der().to_vec()],
                aws_document_maximum_age_seconds: Some(60),
                aws_document_allowed_future_clock_difference_seconds: Some(0),
                ..Default::default()
            },
        };
        // Isolate the two authenticated challenges. The synthetic SNP report has no vendor signature.
        for valid in [true, false] {
            let failure = verify_tls_attestation_at(
                inputs.clone(),
                UNIX_EPOCH + std::time::Duration::from_secs(1_800_000_000),
            )
            .unwrap_err();
            for check in [
                "qualifying-data",
                "tpm-quote-challenge",
                "aws-nitrotpm-binding",
            ] {
                let checked = failure
                    .report
                    .checks
                    .iter()
                    .find(|c| c.name == check)
                    .unwrap();
                assert_eq!(checked.result == CheckResult::Pass, valid, "{checked:?}");
            }
            inputs.tls_ekm[0] ^= 1;
        }
    }

    #[test]
    fn offline_pcr_commitment_matches_dual_bank_quote_and_rejects_swapped_quote() {
        let pcrs = vec![
            PcrEvidence {
                index: 1,
                sha256: Some(format!("0x{}", hex::encode([0x11; 32]))),
                sha384: Some(format!("0x{}", hex::encode([0x33; 48]))),
            },
            PcrEvidence {
                index: 15,
                sha256: Some(format!("0x{}", hex::encode([0x22; 32]))),
                sha384: Some(format!("0x{}", hex::encode([0x44; 48]))),
            },
        ];
        let mut nitrotpm_pcrs384 = [[0u8; 48]; PCR_COUNT];
        nitrotpm_pcrs384[1] = [0x33; 48];
        nitrotpm_pcrs384[15] = [0x44; 48];
        let digest: [u8; 32] = Sha256::digest(
            [
                [0x11; 32].as_slice(),
                [0x22; 32].as_slice(),
                [0x33; 48].as_slice(),
                [0x44; 48].as_slice(),
            ]
            .concat(),
        )
        .into();
        let quote = quote_attest(
            &[
                (TPM_ALG_SHA256, [0x02, 0x80, 0]),
                (TPM_ALG_SHA384, [0x02, 0x80, 0]),
            ],
            digest,
        );
        let commitment = nitrotpm_pcr_commitment(&quote, &pcrs, &nitrotpm_pcrs384)
            .expect("matching Quote and NitroTPM values");
        assert_eq!(
            &commitment.pcr_select[..10],
            &[0x00, 0x0b, 0x02, 0x80, 0x00, 0x00, 0x0c, 0x02, 0x80, 0x00]
        );
        assert_eq!(commitment.pcr_digest, digest);

        let swapped_quote = quote_attest(
            &[
                (TPM_ALG_SHA256, [0x02, 0x80, 0]),
                (TPM_ALG_SHA384, [0x02, 0x80, 0]),
            ],
            [0x55; 32],
        );
        assert!(nitrotpm_pcr_commitment(&swapped_quote, &pcrs, &nitrotpm_pcrs384).is_err());
    }

    #[test]
    fn aws_report_data_hash_binds_selection_and_digest() {
        let expected = aws_report_data_pcr_commitment_hash([0x11; 32], [0x22; 32]);
        assert_ne!(
            aws_report_data_pcr_commitment_hash([0x12; 32], [0x22; 32]),
            expected
        );
        assert_ne!(
            aws_report_data_pcr_commitment_hash([0x11; 32], [0x23; 32]),
            expected
        );
    }

    fn quote_attest(selections: &[(u16, [u8; 3])], pcr_digest: [u8; 32]) -> Vec<u8> {
        let mut output = Vec::new();
        output.extend_from_slice(&TPM_GENERATED_VALUE.to_be_bytes());
        output.extend_from_slice(&TPM_ST_ATTEST_QUOTE.to_be_bytes());
        output.extend_from_slice(&0u16.to_be_bytes());
        output.extend_from_slice(&32u16.to_be_bytes());
        output.extend_from_slice(&[0x77; 32]);
        output.extend_from_slice(&[0u8; 17]);
        output.extend_from_slice(&[0u8; 8]);
        output.extend_from_slice(&(selections.len() as u32).to_be_bytes());
        for (bank_id, bitmap) in selections {
            output.extend_from_slice(&bank_id.to_be_bytes());
            output.push(3);
            output.extend_from_slice(bitmap);
        }
        output.extend_from_slice(&32u16.to_be_bytes());
        output.extend_from_slice(&pcr_digest);
        output
    }
}
