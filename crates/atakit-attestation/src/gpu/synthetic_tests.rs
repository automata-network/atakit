//! Synthetic NVIDIA inputs. The test roots are never installed in the verifier.
use super::*;
use base64::engine::general_purpose::STANDARD;
use p384::ecdsa::{signature::Signer, Signature, SigningKey};
use p384::pkcs8::DecodePrivateKey;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, PKCS_ECDSA_P384_SHA384,
};
use sha2::{Digest, Sha384};
use x509_cert::der::{
    asn1::{BitString, GeneralizedTime, ObjectIdentifier},
    Decode, Encode,
};
use x509_ocsp::{
    BasicOcspResponse, CertStatus, OcspGeneralizedTime, OcspResponse, ResponderId, ResponseData,
    SingleResponse,
};

const NOW: u64 = 1_796_220_000;
struct SignerCert {
    key: KeyPair,
    cert: Certificate,
}
impl SignerCert {
    fn new(name: &str, ca: bool, ocsp: bool, fwid: Option<Vec<u8>>, issuer: Option<&Self>) -> Self {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
        let mut p = CertificateParams::new(vec![]).unwrap();
        p.distinguished_name.push(DnType::CommonName, name);
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        if ca {
            p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            p.key_usages.push(KeyUsagePurpose::KeyCertSign);
        }
        if !ca {
            p.is_ca = IsCa::ExplicitNoCa;
        }
        if ocsp {
            p.extended_key_usages
                .push(ExtendedKeyUsagePurpose::OcspSigning);
        }
        if let Some(bytes) = fwid {
            p.custom_extensions
                .push(rcgen::CustomExtension::from_oid_content(
                    &[2, 23, 133, 5, 4, 1, 1],
                    bytes,
                ));
        }
        let cert = match issuer {
            Some(i) => p.signed_by(&key, &i.cert, &i.key),
            None => p.self_signed(&key),
        }
        .unwrap();
        Self { key, cert }
    }
    fn der(&self) -> Vec<u8> {
        self.cert.der().to_vec()
    }
    fn sign(&self, message: &[u8]) -> Signature {
        SigningKey::from_pkcs8_der(&self.key.serialize_der())
            .unwrap()
            .sign(message)
    }
}

fn transcript() -> Vec<u8> {
    let mut signed = vec![0x11, 0xe0, 1, 0xff];
    signed.extend([0x32; 32]);
    signed.extend([0, 0x11, 0x60, 0, 0, 1, 55, 0, 0, 1, 1, 51, 0, 1, 48, 0]);
    signed.extend([0xab; 48]);
    signed.extend([0; 32]);
    let mut opaque = b"NVDAOD\0\0\x02\0\0\0".to_vec();
    for (id, format, value) in [
        (35u16, 0x82u16, &b"GB202"[..]),
        (3, 0x86, b"123.45"),
        (6, 0x86, &[1, 2, 3, 4, 5, 0, 0, 0]),
        (17, 0x82, b"P1"),
        (18, 0x82, b"S2"),
        (15, 0x82, b"3"),
        (20, 1, &[7; 48]),
    ] {
        opaque.extend(id.to_le_bytes());
        opaque.extend(format.to_le_bytes());
        opaque.extend((value.len() as u16).to_le_bytes());
        opaque.extend(value);
    }
    signed.extend((opaque.len() as u16).to_le_bytes());
    signed.extend(opaque);
    signed
}

fn tcb_info(second: Option<[u8; 48]>) -> Vec<u8> {
    let mut ids = Vec::new();
    for digest in std::iter::once([7; 48]).chain(second) {
        ids.extend(hex::decode("303d06096086480165030402020430").unwrap());
        ids.extend(digest);
    }
    let mut der = vec![0x30];
    if ids.len() + 2 >= 128 {
        der.push(0x81);
    }
    der.extend([(ids.len() + 2) as u8, 0xa6, ids.len() as u8]);
    der.extend(ids);
    der
}

#[test]
fn synthetic_spdm_nonce_signature_and_firmware_identity() {
    let root = SignerCert::new("Test device root", true, false, None, None);
    let leaf = SignerCert::new(
        "Test device",
        false,
        false,
        Some(tcb_info(Some([0; 48]))),
        Some(&root),
    );
    let mut bytes = transcript();
    bytes.extend(leaf.sign(&bytes).to_bytes());
    let verify = |bytes: &[u8], nonce: &[u8; 32]| -> Result<()> {
        let report = spdm::Report::parse(bytes)?;
        authenticate_report(&report, nonce, &[leaf.der(), root.der()], NOW)
    };
    verify(&bytes, &[0x32; 32]).unwrap();
    assert!(verify(&bytes, &[0; 32])
        .unwrap_err()
        .to_string()
        .contains("nonce"));
    bytes[52] ^= 1;
    assert!(verify(&bytes, &[0x32; 32])
        .unwrap_err()
        .to_string()
        .contains("signature"));
    assert!(spdm::Report::parse(&bytes[..60]).is_err());
    assert!(certs::match_fwid(&leaf.der(), &[8; 48]).is_err());
    let other = SignerCert::new(
        "Unexpected second FWID",
        false,
        false,
        Some(tcb_info(Some([1; 48]))),
        Some(&root),
    );
    assert!(certs::match_fwid(&other.der(), &[7; 48]).is_err());
}

#[test]
fn signed_swid_verifies_and_rejects_wrapping_tampering_and_non_cc_authority() {
    const DS: &str = "http://www.w3.org/2000/09/xmldsig#";
    let root = SignerCert::new("Test reference root", true, false, None, None);
    let cc = SignerCert::new(
        "NVIDIA Reference Value L3 GB202-CC 001",
        true,
        false,
        None,
        Some(&root),
    );
    let leaf = SignerCert::new("RIM L4 Signer", false, false, None, Some(&cc));
    let chain = [leaf.der(), cc.der(), root.der()];
    let other = SignerCert::new(
        "NVIDIA Reference Value L3 GB202 001",
        true,
        false,
        None,
        Some(&root),
    );
    assert!(certs::check_cc_issuer(&[leaf.der(), other.der(), root.der()], "GB202").is_err());
    let signed_info = format!(
        r#"<ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2006/12/xml-c14n11"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384"/><ds:Reference URI=""><ds:Transforms><ds:Transform Algorithm="{DS}enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2006/12/xml-c14n11"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#sha384"/><ds:DigestValue>DIGEST</ds:DigestValue></ds:Reference></ds:SignedInfo>"#
    );
    let payload = format!(
        r#"<Payload><Resource active="True" type="Measurement" index="0" size="48" alternatives="1" h:Hash0="{}"/></Payload>"#,
        "ab".repeat(48)
    );
    let template = format!(
        r#"<SoftwareIdentity xmlns="http://standards.iso.org/iso/19770/-2/2015/schema.xsd" xmlns:ds="{DS}" xmlns:h="http://www.w3.org/2001/04/xmlenc#sha384" name="GB202" tagId="test-tag"><Meta product="GB202" colloquialVersion="123.45"/>{payload}<ds:Signature>{signed_info}<ds:SignatureValue>SIGNATURE</ds:SignatureValue></ds:Signature></SoftwareIdentity>"#
    );
    let doc = xml::parse(template.as_bytes()).unwrap();
    let digest = Sha384::digest(doc.canonical(Some(doc.one(DS, "Signature").unwrap())));
    let template = template.replace("DIGEST", &STANDARD.encode(digest));
    let doc = xml::parse(template.as_bytes()).unwrap();
    let signed_info = doc
        .one(DS, "Signature")
        .unwrap()
        .one(DS, "SignedInfo")
        .unwrap()
        .canonical(None);
    let xml = template.replace(
        "SIGNATURE",
        &STANDARD.encode(leaf.sign(&signed_info).to_bytes()),
    );
    let mut bytes = transcript();
    bytes.extend([0; 96]);
    let report = spdm::Report::parse(&bytes).unwrap();
    let verify = |s: &str| {
        rim::verify(
            &xml::parse(s.as_bytes())?,
            &chain,
            &report,
            report.driver,
            NOW,
        )
    };
    verify(&xml).unwrap();
    for changed in [
        xml.replace("<Meta ", "<ds:Signature/><Meta "),
        xml.replace("URI=\"\"", "URI=\"#partial\""),
        xml.replace("<Resource ", "<Payload/><Resource "),
        xml.replace(&payload, &format!("<Wrapper>{payload}</Wrapper>")),
        xml.replace("test-tag", "other-tag"),
        xml.replace("abababab", "abababac"),
    ] {
        assert!(verify(&changed).is_err());
    }
}

fn ocsp_time(seconds: u64) -> OcspGeneralizedTime {
    OcspGeneralizedTime(
        GeneralizedTime::from_unix_duration(std::time::Duration::from_secs(seconds)).unwrap(),
    )
}

fn ocsp_entry(id: &x509_ocsp::CertId, status: CertStatus, start: u64, end: u64) -> SingleResponse {
    SingleResponse {
        cert_id: id.clone(),
        cert_status: status,
        this_update: ocsp_time(start),
        next_update: Some(ocsp_time(end)),
        single_extensions: None,
    }
}

fn sign_ocsp(
    signer: &SignerCert,
    include_signer: bool,
    responses: Vec<SingleResponse>,
) -> BasicOcspResponse {
    let cert = x509_cert::Certificate::from_der(&signer.der()).unwrap();
    let data = ResponseData {
        version: Default::default(),
        responder_id: ResponderId::ByName(cert.tbs_certificate.subject.clone()),
        produced_at: ocsp_time(NOW),
        responses,
        response_extensions: None,
    };
    let sig = signer.sign(&data.to_der().unwrap()).to_der();
    BasicOcspResponse {
        tbs_response_data: data,
        signature_algorithm: x509_cert::spki::AlgorithmIdentifierOwned {
            oid: ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3"),
            parameters: None,
        },
        signature: BitString::from_bytes(sig.as_bytes()).unwrap(),
        certs: include_signer.then(|| vec![cert]),
    }
}

#[test]
fn fresh_good_can_replace_expired_good_but_never_a_signed_negative_status() {
    let issuer = SignerCert::new("Issuer", true, false, None, None);
    let target = SignerCert::new("Target", false, false, None, Some(&issuer));
    let required = ocsp::required(&[vec![], vec![target.der(), issuer.der()]]).unwrap();
    let id = &required.values().next().unwrap().0;
    let wire = |entries| {
        OcspResponse::successful(sign_ocsp(&issuer, false, entries))
            .unwrap()
            .to_der()
            .unwrap()
    };
    let fresh = ocsp_entry(id, CertStatus::good(), NOW, NOW + 600);
    let revoked = |reason| {
        CertStatus::revoked(x509_ocsp::RevokedInfo {
            revocation_time: ocsp_time(NOW - 600),
            revocation_reason: reason,
        })
    };
    for (status, pass) in [
        (CertStatus::good(), true),
        (CertStatus::unknown(), false),
        (revoked(None), false),
        (
            revoked(Some(x509_cert::ext::pkix::CrlReason::CertificateHold)),
            false,
        ),
    ] {
        let expired = ocsp_entry(id, status, NOW - 600, NOW);
        for pair in [[expired.clone(), fresh.clone()], [fresh.clone(), expired]] {
            let separate = pair.each_ref().map(|entry| wire(vec![entry.clone()]));
            let together = wire(pair.to_vec());
            assert_eq!(ocsp::verify(required.clone(), &separate, NOW).is_ok(), pass);
            assert_eq!(
                ocsp::verify(required.clone(), &[together], NOW).is_ok(),
                pass
            );
        }
    }
    let malformed = ocsp_entry(id, CertStatus::good(), NOW, NOW - 1);
    assert!(ocsp::verify(required, &[wire(vec![fresh, malformed])], NOW).is_err());
}

#[test]
fn signed_ocsp_accepts_the_issuer_or_authorized_delegate_only() {
    let issuer = SignerCert::new("Issuer", true, false, None, None);
    let target = SignerCert::new("Target", false, false, None, Some(&issuer));
    let delegate = SignerCert::new("Responder", false, true, None, Some(&issuer));
    let unauthorized = SignerCert::new("Other", false, false, None, Some(&issuer));
    let required = ocsp::required(&[vec![], vec![target.der(), issuer.der()]]).unwrap();
    let id = &required.values().next().unwrap().0;
    for (signer, permitted) in [(&issuer, true), (&delegate, true), (&unauthorized, false)] {
        let delegated = !std::ptr::eq(signer, &issuer);
        let basic = sign_ocsp(
            signer,
            delegated,
            vec![ocsp_entry(id, CertStatus::good(), NOW, NOW + 600)],
        );
        if !delegated {
            let check = |status, start, end| {
                let basic = sign_ocsp(signer, false, vec![ocsp_entry(id, status, start, end)]);
                let wire = OcspResponse::successful(basic).unwrap().to_der().unwrap();
                ocsp::verify(required.clone(), &[wire], NOW).is_ok()
            };
            assert!(check(CertStatus::good(), NOW + 299, NOW + 600));
            assert!(!check(CertStatus::good(), NOW + 301, NOW + 600));
            assert!(!check(CertStatus::good(), NOW - 60, NOW));
            assert!(!check(CertStatus::unknown(), NOW, NOW + 600));
            for reason in [None, Some(x509_cert::ext::pkix::CrlReason::CertificateHold)] {
                assert!(!check(
                    CertStatus::revoked(x509_ocsp::RevokedInfo {
                        revocation_time: ocsp_time(NOW - 60),
                        revocation_reason: reason,
                    }),
                    NOW,
                    NOW + 600
                ));
            }
            // An explicit DEFAULT version and an omitted one decode to the same
            // fields. A signature for the latter must not authenticate the former.
            use x509_cert::der::{
                asn1::{AnyRef, OctetString},
                Tag,
            };
            let canonical = basic.tbs_response_data.to_der().unwrap();
            let mut fields = vec![0xa0, 3, 2, 1, 0];
            fields.extend(AnyRef::from_der(&canonical).unwrap().value());
            let mut body = AnyRef::new(Tag::Sequence, &fields)
                .unwrap()
                .to_der()
                .unwrap();
            body.extend(basic.signature_algorithm.to_der().unwrap());
            body.extend(basic.signature.to_der().unwrap());
            let mut altered = OcspResponse::successful(basic.clone()).unwrap();
            altered.response_bytes.as_mut().unwrap().response =
                OctetString::new(AnyRef::new(Tag::Sequence, &body).unwrap().to_der().unwrap())
                    .unwrap();
            assert!(ocsp::verify(required.clone(), &[altered.to_der().unwrap()], NOW).is_err());
        }
        let response = OcspResponse::successful(basic).unwrap().to_der().unwrap();
        assert_eq!(
            ocsp::verify(required.clone(), &[response], NOW).is_ok(),
            permitted
        );
    }
}
