use anyhow::{ensure, Context, Result};
use rustls_pki_types::{CertificateDer, UnixTime};
use std::time::Duration;
use x509_parser::prelude::{FromDer, X509Certificate};

// NVIDIA Attestation SDK, src/internal/certs.h, DEVICE_ROOT_CERT and RIM_ROOT_CERT.
pub(super) const DEVICE_ROOT: &[u8] = include_bytes!("device-root.der");
pub(super) const REFERENCE_ROOT: &[u8] = include_bytes!("reference-root.der");

pub(super) fn cert(der: &[u8]) -> Result<X509Certificate<'_>> {
    let (rest, c) = X509Certificate::from_der(der)
        .map_err(|_| anyhow::anyhow!("invalid NVIDIA X.509 certificate"))?;
    ensure!(rest.is_empty(), "trailing X.509 data");
    Ok(c)
}

pub(super) fn anchored(mut chain: Vec<Vec<u8>>, pin: &[u8]) -> Result<Vec<Vec<u8>>> {
    ensure!(
        (1..=8).contains(&chain.len()),
        "invalid NVIDIA certificate count"
    );
    let last = cert(chain.last().unwrap())?;
    if last.subject() == last.issuer() {
        chain.pop();
    }
    ensure!(!chain.is_empty(), "missing NVIDIA leaf certificate");
    chain.push(pin.to_vec());
    Ok(chain)
}

pub(super) fn verify_chain(chain: &[Vec<u8>], now: u64) -> Result<()> {
    let ders: Vec<_> = chain
        .iter()
        .map(|x| CertificateDer::from(x.as_slice()))
        .collect();
    let root = ders.last().context("missing NVIDIA root")?;
    ensure!(
        cert(root.as_ref())?
            .validity()
            .is_valid_at(x509_parser::time::ASN1Time::from_timestamp(
                now.try_into()?
            )?),
        "NVIDIA root outside validity period"
    );
    let anchors = [webpki::anchor_from_trusted_cert(root)?];
    let leaf = webpki::EndEntityCert::try_from(&ders[0])?;
    leaf.verify_for_usage(
        &[webpki::ring::ECDSA_P384_SHA384],
        &anchors,
        &ders[1..ders.len() - 1],
        UnixTime::since_unix_epoch(Duration::from_secs(now)),
        webpki::KeyUsage::required_if_present(&[0x2b, 6, 1, 5, 5, 7, 3, 3]),
        None,
        None,
    )?;
    for pair in chain.windows(2) {
        let subject = cert(&pair[0])?;
        let issuer = cert(&pair[1])?;
        ensure!(
            subject.issuer() == issuer.subject(),
            "unordered NVIDIA certificate chain"
        );
        subject.verify_signature(Some(issuer.public_key()))?;
    }
    ensure!(
        cert(&chain[0])?
            .key_usage()?
            .context("missing NVIDIA signing key usage")?
            .value
            .digital_signature(),
        "invalid NVIDIA signing key usage"
    );
    Ok(())
}

pub(super) fn verify_raw(der: &[u8], message: &[u8], signature: &[u8]) -> Result<()> {
    use p384::ecdsa::{Signature, VerifyingKey};
    use signature::Verifier;
    let cert = cert(der)?;
    let key = VerifyingKey::from_sec1_bytes(&cert.public_key().subject_public_key.data)?;
    key.verify(message, &Signature::from_slice(signature)?)?;
    Ok(())
}

pub(super) fn match_fwid(der: &[u8], expected: &[u8]) -> Result<()> {
    use x509_cert::der::{
        asn1::{AnyRef, ObjectIdentifier, OctetStringRef},
        Decode, Reader, Tag, TagNumber, Tagged,
    };
    let cert = cert(der)?;
    let mut extensions = cert
        .extensions()
        .iter()
        .filter(|e| e.oid.to_id_string() == "2.23.133.5.4.1.1");
    let info = AnyRef::from_der(extensions.next().context("missing GPU TCB info")?.value)?;
    ensure!(extensions.next().is_none(), "duplicate GPU TCB info");
    let fields = info.sequence(|r| {
        let mut a = Vec::new();
        while !r.is_finished() {
            a.push(r.decode::<AnyRef>()?);
        }
        Ok(a)
    })?;
    let tag = Tag::ContextSpecific {
        constructed: true,
        number: TagNumber::N6,
    };
    let mut entries = fields.iter().filter(|f| f.tag() == tag);
    let mut reader =
        x509_cert::der::SliceReader::new(entries.next().context("missing GPU FWID")?.value())?;
    ensure!(entries.next().is_none(), "duplicate GPU FWID");
    let decode_fwid = |entry: AnyRef<'_>| {
        entry.sequence(|r| {
            let oid = r.decode::<ObjectIdentifier>()?;
            let digest = r.decode::<OctetStringRef>()?;
            Ok((oid, digest.as_bytes().to_vec()))
        })
    };
    let (algorithm, digest) = decode_fwid(reader.decode::<AnyRef>()?)?;
    ensure!(
        algorithm == ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.2") && digest == expected,
        "GPU firmware identity differs from certificate"
    );
    if !reader.is_finished() {
        // The captured leaf has a second SHA-384 FWID slot filled with zeroes.
        let (second_algorithm, second) = decode_fwid(reader.decode::<AnyRef>()?)?;
        ensure!(
            second_algorithm == algorithm && second == [0; 48] && reader.is_finished(),
            "unexpected additional GPU FWID"
        );
    }
    Ok(())
}

// The two Blackwell RIMs use generic L4 leaves. Their direct L3 issuer
// identifies both the chip and the confidential-computing signing hierarchy.
pub(super) fn check_cc_issuer(chain: &[Vec<u8>], chip: &str) -> Result<()> {
    ensure!(chain.len() >= 3, "missing NVIDIA CC signing authority");
    let issuer = cert(&chain[1])?;
    let mut names = issuer.subject().iter_common_name();
    let cn = names
        .next()
        .context("missing NVIDIA CC issuer name")?
        .as_str()?;
    let prefix = format!("NVIDIA Reference Value L3 {chip}-CC ");
    ensure!(
        names.next().is_none()
            && cn.strip_prefix(&prefix).is_some_and(
                |serial| !serial.is_empty() && serial.bytes().all(|b| b.is_ascii_digit())
            ),
        "wrong NVIDIA CC signing authority"
    );
    Ok(())
}
#[test]
fn nvidia_root_fingerprints() {
    use sha2::{Digest, Sha256};
    assert_eq!(
        hex::encode(Sha256::digest(DEVICE_ROOT)),
        "102bf659d5419614c9d8e6aecebc80454eb26b1df6a769ac720b9a690b167b48"
    );
    assert_eq!(
        hex::encode(Sha256::digest(REFERENCE_ROOT)),
        "12977b5115acb0381179279fffeb5a8c4d264971ebb32298023a465fa41df5d1"
    );
}
