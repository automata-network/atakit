use super::certs::cert;
use anyhow::{ensure, Context, Result};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use x509_cert::{
    der::{
        asn1::{Any, ObjectIdentifier, OctetString},
        Decode, Encode,
    },
    spki::AlgorithmIdentifierOwned,
    Certificate,
};
use x509_ocsp::{
    BasicOcspResponse, CertId, CertStatus, OcspRequest, OcspResponse, OcspResponseStatus, Request,
    ResponderId, TbsRequest,
};

// Both requests and response matching use SHA-256 for the OCSP CertId.
const SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
pub(super) type Required = BTreeMap<Vec<u8>, (CertId, Vec<u8>)>;

pub(super) fn required(chains: &[Vec<Vec<u8>>]) -> Result<Required> {
    let mut map = BTreeMap::new();
    for (index, chain) in chains.iter().enumerate() {
        // NVIDIA excludes the device leaf. Both reference file signers carry OCSP.
        for pair in chain.windows(2).skip(usize::from(index == 0)) {
            let target = Certificate::from_der(&pair[0])?;
            let issuer = Certificate::from_der(&pair[1])?.tbs_certificate;
            let id = CertId {
                hash_algorithm: AlgorithmIdentifierOwned {
                    oid: SHA256,
                    parameters: Some(Any::null()),
                },
                issuer_name_hash: OctetString::new(
                    Sha256::digest(issuer.subject.to_der()?).to_vec(),
                )?,
                issuer_key_hash: OctetString::new(
                    Sha256::digest(
                        issuer
                            .subject_public_key_info
                            .subject_public_key
                            .as_bytes()
                            .context("invalid NVIDIA issuer key")?,
                    )
                    .to_vec(),
                )?,
                serial_number: target.tbs_certificate.serial_number,
            };
            let req = OcspRequest {
                tbs_request: TbsRequest {
                    request_list: vec![Request {
                        req_cert: id.clone(),
                        single_request_extensions: None,
                    }],
                    ..Default::default()
                },
                optional_signature: None,
            };
            map.insert(req.to_der()?, (id, pair[1].clone()));
        }
    }
    ensure!(
        map.len() <= super::MAX_RESPONSES,
        "too many required OCSP responses"
    );
    Ok(map)
}

fn signature(response: &BasicOcspResponse, tbs: &[u8], issuer: &[u8], now: u64) -> Result<()> {
    use p384::ecdsa::{Signature, VerifyingKey};
    use signature::Verifier;
    let issuer_cert = cert(issuer)?;
    let data = &response.tbs_response_data;
    ensure!(
        response.signature_algorithm.oid == ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3")
            && response.signature_algorithm.parameters.is_none(),
        "unsupported OCSP signature algorithm"
    );
    let signature = Signature::from_der(
        response
            .signature
            .as_bytes()
            .context("invalid OCSP signature")?,
    )?;
    let mut signers = vec![issuer.to_vec()];
    for signer in response.certs.iter().flatten() {
        signers.push(signer.to_der()?);
    }
    for der in signers {
        let signer = cert(&der)?;
        let bits = &signer.public_key().subject_public_key.data;
        let matches = match &data.responder_id {
            ResponderId::ByName(name) => name.to_der()? == signer.subject().as_raw(),
            ResponderId::ByKey(hash) => {
                aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA1_FOR_LEGACY_USE_ONLY, bits)
                    .as_ref()
                    == hash.as_bytes()
            }
        };
        if !matches {
            continue;
        }
        if der != issuer {
            ensure!(
                signer.issuer() == issuer_cert.subject(),
                "unauthorized OCSP signer"
            );
            let signer_der = rustls_pki_types::CertificateDer::from(der.as_slice());
            let issuer_der = rustls_pki_types::CertificateDer::from(issuer);
            let anchors = [webpki::anchor_from_trusted_cert(&issuer_der)?];
            webpki::EndEntityCert::try_from(&signer_der)?.verify_for_usage(
                &[
                    webpki::ring::ECDSA_P384_SHA384,
                    webpki::ring::ECDSA_P384_SHA256,
                ],
                &anchors,
                &[],
                rustls_pki_types::UnixTime::since_unix_epoch(std::time::Duration::from_secs(now)),
                webpki::KeyUsage::required(&[0x2b, 6, 1, 5, 5, 7, 3, 9]),
                None,
                None,
            )?;
            ensure!(
                signer
                    .extended_key_usage()?
                    .is_some_and(|e| e.value.ocsp_signing)
                    && signer
                        .key_usage()?
                        .is_none_or(|e| e.value.digital_signature())
                    && !signer.is_ca(),
                "unauthorized OCSP signing certificate"
            );
            ensure!(
                signer
                    .validity()
                    .is_valid_at(x509_parser::time::ASN1Time::from_timestamp(
                        now.try_into()?
                    )?),
                "expired OCSP signer"
            );
        }
        VerifyingKey::from_sec1_bytes(bits)?.verify(tbs, &signature)?;
        return Ok(());
    }
    anyhow::bail!("missing authorized OCSP responder")
}

fn good(status: &CertStatus) -> Result<()> {
    ensure!(
        matches!(status, CertStatus::Good(_)),
        "NVIDIA certificate is revoked or unknown"
    );
    Ok(())
}
fn fresh(now: u64, start: u64, end: u64) -> Result<bool> {
    ensure!(
        start < end && start <= now.saturating_add(300),
        "OCSP response outside validity window"
    );
    Ok(now < end)
}

pub(super) fn verify(
    required: Required,
    supplied: &[Vec<u8>],
    now: u64,
) -> Result<BTreeSet<usize>> {
    let mut responses = Vec::new();
    for der in supplied {
        let response = OcspResponse::from_der(der)?;
        ensure!(
            response.response_status == OcspResponseStatus::Successful,
            "unsuccessful OCSP response"
        );
        let body = response
            .response_bytes
            .context("missing OCSP response data")?;
        ensure!(
            body.response_type == ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1.1"),
            "unsupported OCSP response type"
        );
        use x509_cert::der::{asn1::AnyRef, Reader, SliceReader};
        let bytes = body.response.as_bytes();
        let basic = BasicOcspResponse::from_der(bytes)?;
        let sequence = AnyRef::from_der(bytes)?;
        let tbs = SliceReader::new(sequence.value())?.tlv_bytes()?.to_vec();
        responses.push((basic, tbs));
    }
    let mut checked = BTreeSet::new();
    for (_, (id, issuer)) in required {
        let mut found = false;
        for (index, (response, tbs)) in responses.iter().enumerate() {
            let data = &response.tbs_response_data;
            for single in &data.responses {
                let supplied = &single.cert_id;
                if supplied.serial_number != id.serial_number
                    || supplied.hash_algorithm.oid != SHA256
                    || supplied.issuer_name_hash != id.issuer_name_hash
                    || supplied.issuer_key_hash != id.issuer_key_hash
                {
                    continue;
                }
                ensure!(
                    data.response_extensions
                        .iter()
                        .flatten()
                        .chain(single.single_extensions.iter().flatten())
                        .all(|e| !e.critical),
                    "unsupported critical OCSP extension"
                );
                signature(response, tbs, &issuer, now)?;
                good(&single.cert_status)?;
                if fresh(
                    now,
                    single.this_update.0.to_unix_duration().as_secs(),
                    single
                        .next_update
                        .context("missing OCSP nextUpdate")?
                        .0
                        .to_unix_duration()
                        .as_secs(),
                )? {
                    checked.insert(index);
                    found = true;
                }
            }
        }
        ensure!(
            found,
            "missing OCSP response in the validity window for NVIDIA certificate {}",
            id.serial_number
        );
    }
    Ok(checked)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn revoked_unknown_and_certificate_hold_fail() {
        let t = x509_cert::der::asn1::GeneralizedTime::from_unix_duration(
            std::time::Duration::from_secs(1796220000),
        )
        .unwrap();
        for reason in [None, Some(x509_cert::ext::pkix::CrlReason::CertificateHold)] {
            assert!(good(&CertStatus::revoked(x509_ocsp::RevokedInfo {
                revocation_time: x509_ocsp::OcspGeneralizedTime(t),
                revocation_reason: reason
            }))
            .is_err());
        }
        assert!(good(&CertStatus::unknown()).is_err());
        assert!(good(&CertStatus::good()).is_ok());
    }
    #[test]
    fn skew_applies_only_to_this_update() {
        assert!(fresh(1000, 1299, 2000).unwrap());
        assert!(fresh(1000, 1300, 2000).unwrap());
        assert!(fresh(1000, 1301, 2000).is_err());
        assert!(!fresh(1000, 100, 1000).unwrap());
    }
}
