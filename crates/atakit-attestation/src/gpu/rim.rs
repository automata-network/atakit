use super::{certs, spdm::Report, xml};
use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use sha2::{Digest, Sha384};
use std::collections::BTreeSet;
const SWID: &str = "http://standards.iso.org/iso/19770/-2/2015/schema.xsd";
const DS: &str = "http://www.w3.org/2000/09/xmldsig#";
const C14N: &str = "http://www.w3.org/2006/12/xml-c14n11";
const HASH: &str = "http://www.w3.org/2001/04/xmlenc#sha384";
const OPAQUE: &str = "https://docs.nvidia.com/attestation/specs/latest/opaque-data.html";
fn decode(node: &xml::Node) -> Result<Vec<u8>> {
    Ok(STANDARD.decode(node.text()?.split_ascii_whitespace().collect::<String>())?)
}

pub(super) fn chain(root: &xml::Node) -> Result<Vec<Vec<u8>>> {
    let data = root
        .one(DS, "Signature")?
        .one(DS, "KeyInfo")?
        .one(DS, "X509Data")?;
    let mut certs = Vec::new();
    for n in data.children() {
        ensure!(
            n.named(DS, "X509Certificate") && certs.len() < 8,
            "invalid XML signing chain"
        );
        certs.push(decode(n)?);
    }
    certs::anchored(certs, certs::REFERENCE_ROOT)
}

pub(super) fn verify(
    root: &xml::Node,
    chain: &[Vec<u8>],
    report: &Report,
    version: &str,
    now: u64,
) -> Result<BTreeSet<usize>> {
    ensure!(
        root.named(SWID, "SoftwareIdentity") && root.attr("", "name") == Some(report.chip),
        "GPU reference chip mismatch"
    );
    ensure!(
        root.count(DS, "Signature") == 1 && root.count(SWID, "Payload") == 1,
        "unexpected XML signature or payload count"
    );
    root.one(SWID, "Payload")?;
    let sig = root.one(DS, "Signature")?;
    let info = sig.one(DS, "SignedInfo")?;
    let reference = info.one(DS, "Reference")?;
    ensure!(
        info.children().count() == 3
            && reference.children().count() == 3
            && reference.attr("", "URI") == Some(""),
        "invalid XML signature reference"
    );
    for (node, method) in [
        (info.one(DS, "CanonicalizationMethod")?, C14N),
        (
            info.one(DS, "SignatureMethod")?,
            "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384",
        ),
        (
            reference.one(DS, "DigestMethod")?,
            "http://www.w3.org/2001/04/xmldsig-more#sha384",
        ),
    ] {
        ensure!(
            node.attr("", "Algorithm") == Some(method) && node.children().count() == 0,
            "unsupported XML signature algorithm"
        );
    }
    let transforms: Vec<_> = reference.one(DS, "Transforms")?.children().collect();
    ensure!(transforms.len() == 2, "invalid XML signature transforms");
    for (n, expected) in transforms.into_iter().zip([
        "http://www.w3.org/2000/09/xmldsig#enveloped-signature",
        C14N,
    ]) {
        ensure!(
            n.named(DS, "Transform")
                && n.attr("", "Algorithm") == Some(expected)
                && n.children().count() == 0,
            "invalid XML signature transform"
        );
    }
    ensure!(
        Sha384::digest(root.canonical(Some(sig))).as_slice()
            == decode(reference.one(DS, "DigestValue")?)?,
        "NVIDIA XML reference digest mismatch"
    );
    certs::verify_chain(chain, now)?;
    certs::check_cc_issuer(chain, report.chip)?;
    certs::verify_raw(
        &chain[0],
        &info.canonical(None),
        &decode(sig.one(DS, "SignatureValue")?)?,
    )?;
    let meta = root.one(SWID, "Meta")?;
    ensure!(
        meta.attr("", "product") == Some(report.chip)
            && meta.attr("", "colloquialVersion") == Some(version),
        "NVIDIA reference version mismatch"
    );
    let mut indices = BTreeSet::new();
    let mut hashes = 0;
    for entry in root.one(SWID, "Payload")?.children() {
        ensure!(
            entry.named(SWID, "Resource") && entry.attr("", "type") == Some("Measurement"),
            "unsupported NVIDIA reference entry"
        );
        match entry.attr("", "active") {
            Some("True") => {}
            Some("False") => continue,
            _ => anyhow::bail!("invalid NVIDIA reference active flag"),
        }
        let index: usize = entry
            .attr("", "index")
            .context("missing measurement index")?
            .parse()?;
        ensure!(
            indices.insert(index),
            "duplicate active measurement index {index}"
        );
        if let Some(min) = entry.attr(OPAQUE, "minSvn") {
            let field = u16::try_from(index.checked_sub(4096).context("invalid SVN index")?)?;
            let &(fmt, value) = report
                .fields
                .get(&field)
                .context("missing GPU security version")?;
            check_svn(fmt, value, min.parse()?)?;
        } else {
            let digest = report
                .measurements
                .get(index)
                .context("missing GPU measurement")?;
            let count: usize = entry
                .attr("", "alternatives")
                .context("missing hash alternatives")?
                .parse()?;
            ensure!(
                (1..=32).contains(&count) && entry.attr("", "size") == Some("48"),
                "unsupported NVIDIA measurement"
            );
            let mut matched = false;
            for i in 0..count {
                let hash = entry
                    .attr(HASH, &format!("Hash{i}"))
                    .context("missing reference hash")?;
                let mut raw = [0; 48];
                hex::decode_to_slice(hash, &mut raw)?;
                matched |= raw.as_slice() == *digest;
            }
            ensure!(
                matched,
                "GPU measurement {index} differs from NVIDIA reference"
            );
            hashes += 1;
        }
    }
    ensure!(hashes > 0, "empty NVIDIA reference measurements");
    Ok(indices)
}

fn check_svn(format: u16, bytes: &[u8], minimum: u16) -> Result<()> {
    ensure!(
        format == 0x87 && bytes.len() == 2,
        "invalid GPU security version"
    );
    ensure!(
        u16::from_le_bytes(bytes.try_into()?) >= minimum,
        "GPU security version below minimum"
    );
    Ok(())
}
#[test]
fn svn_is_exactly_one_little_endian_u16() {
    assert!(check_svn(0x87, &[0, 1], 256).is_ok());
    assert!(check_svn(0x87, &[255], 1).is_err());
    assert!(check_svn(0x87, &[0, 1, 0, 0], 1).is_err());
}
