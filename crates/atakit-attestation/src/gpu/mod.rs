//! Offline NVIDIA SPDM 1.1 verification. All files are provided by the caller.
mod certs;
mod ocsp;
mod rim;
mod spdm;
#[cfg(test)]
mod synthetic_tests;
mod xml;

use anyhow::{ensure, Context, Result};
use atakit_core::gpu::GpuAttestation;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde::{Deserialize, Serialize};

pub const MAX_REFERENCE: usize = 65536;
pub const MAX_RESPONSE: usize = 8192;
pub const MAX_RESPONSES: usize = 16;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NvidiaCollateral {
    #[serde(deserialize_with = "reference_string")]
    pub driver_reference: String,
    #[serde(deserialize_with = "reference_string")]
    pub vbios_reference: String,
    #[serde(deserialize_with = "response_list")]
    pub revocation_responses: Vec<String>,
}

// Limit each encoded file before copying the string.
struct EncodedFile<const MAX: usize>(String);

impl<'de, const MAX: usize> Deserialize<'de> for EncodedFile<MAX> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct FileVisitor<const MAX: usize>;
        impl<'de, const MAX: usize> serde::de::Visitor<'de> for FileVisitor<MAX> {
            type Value = EncodedFile<MAX>;
            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(
                    formatter,
                    "a nonempty base64url file of at most {MAX} decoded bytes"
                )
            }
            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
                if value.is_empty() || value.len() > (MAX * 4).div_ceil(3) {
                    return Err(E::custom("invalid NVIDIA collateral size"));
                }
                Ok(EncodedFile(value.to_owned()))
            }
        }
        deserializer.deserialize_str(FileVisitor::<MAX>)
    }
}
fn reference_string<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    Ok(EncodedFile::<MAX_REFERENCE>::deserialize(d)?.0)
}
fn response_list<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    struct Responses;
    impl<'de> serde::de::Visitor<'de> for Responses {
        type Value = Vec<String>;
        fn expecting(&self, fmt: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(fmt, "at most {MAX_RESPONSES} NVIDIA OCSP responses")
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> Result<Self::Value, A::Error> {
            let mut responses = Vec::new();
            while responses.len() < MAX_RESPONSES {
                match seq.next_element::<EncodedFile<MAX_RESPONSE>>()? {
                    Some(entry) => responses.push(entry.0),
                    None => return Ok(responses),
                }
            }
            // Reject the first extra entry without copying it.
            if seq.next_element::<serde::de::IgnoredAny>()?.is_some() {
                return Err(serde::de::Error::custom("too many NVIDIA OCSP responses"));
            }
            Ok(responses)
        }
    }
    d.deserialize_seq(Responses)
}

#[derive(Debug)]
pub struct CollateralBytes {
    pub driver: Vec<u8>,
    pub vbios: Vec<u8>,
    pub responses: Vec<Vec<u8>>,
}
impl NvidiaCollateral {
    pub fn decode(&self) -> Result<CollateralBytes> {
        fn bytes(s: &str, max: usize) -> Result<Vec<u8>> {
            ensure!(
                !s.is_empty() && s.len() <= (max * 4).div_ceil(3),
                "invalid NVIDIA collateral size"
            );
            Ok(URL_SAFE_NO_PAD.decode(s)?)
        }
        ensure!(
            self.revocation_responses.len() <= MAX_RESPONSES,
            "too many NVIDIA OCSP responses"
        );
        Ok(CollateralBytes {
            driver: bytes(&self.driver_reference, MAX_REFERENCE).context("driver_reference")?,
            vbios: bytes(&self.vbios_reference, MAX_REFERENCE).context("vbios_reference")?,
            responses: self
                .revocation_responses
                .iter()
                .enumerate()
                .map(|(i, s)| {
                    bytes(s, MAX_RESPONSE).with_context(|| format!("revocation_responses[{i}]"))
                })
                .collect::<Result<_>>()?,
        })
    }
}
impl CollateralBytes {
    pub fn encode(&self) -> NvidiaCollateral {
        NvidiaCollateral {
            driver_reference: URL_SAFE_NO_PAD.encode(&self.driver),
            vbios_reference: URL_SAFE_NO_PAD.encode(&self.vbios),
            revocation_responses: self
                .responses
                .iter()
                .map(|r| URL_SAFE_NO_PAD.encode(r))
                .collect(),
        }
    }
}

pub fn reference_ids(evidence: &GpuAttestation) -> Result<(String, String)> {
    let report = spdm::Report::parse(&evidence.report)?;
    Ok((report.driver_id, report.vbios_id))
}
fn device_chain(evidence: &GpuAttestation) -> Result<Vec<Vec<u8>>> {
    ensure!(
        evidence.certificate_chain.len() <= atakit_core::gpu::MAX_CERTIFICATE_CHAIN,
        "oversized device chain"
    );
    let certs = pem::parse_many(&evidence.certificate_chain)?;
    ensure!(
        certs.iter().all(|c| c.tag() == "CERTIFICATE"),
        "invalid GPU certificate chain PEM"
    );
    certs::anchored(
        certs.into_iter().map(|c| c.into_contents()).collect(),
        certs::DEVICE_ROOT,
    )
}
/// Construct one nonce-free SHA-256 CertId request for every required certificate.
pub fn ocsp_requests(
    evidence: &GpuAttestation,
    driver: &[u8],
    vbios: &[u8],
) -> Result<Vec<Vec<u8>>> {
    Ok(ocsp::required(&[
        device_chain(evidence)?,
        rim::chain(&xml::parse(driver)?)?,
        rim::chain(&xml::parse(vbios)?)?,
    ])?
    .into_keys()
    .collect())
}
#[derive(Debug)]
pub struct VerifiedGpu {
    pub driver_reference: String,
    pub vbios_reference: String,
    pub driver_reference_tag_id: String,
    pub vbios_reference_tag_id: String,
    /// Entries authenticated for this report across its three certificate chains.
    pub checked_responses: std::collections::BTreeSet<usize>,
}

pub fn verify(
    evidence: &GpuAttestation,
    nonce: &[u8; 32],
    collateral: &CollateralBytes,
    now: u64,
) -> Result<VerifiedGpu> {
    verify_report_local(evidence, nonce, now)?.verify_collateral(collateral)
}

/// Device-signed measurements authenticated locally before any collateral download.
pub struct AuthenticatedReport<'a> {
    report: spdm::Report<'a>,
    device: Vec<Vec<u8>>,
    verification_time: u64,
}

/// Authenticate the report nonce, device chain, signature, and certificate firmware ID.
pub fn verify_report_local<'a>(
    evidence: &'a GpuAttestation,
    nonce: &[u8; 32],
    now: u64,
) -> Result<AuthenticatedReport<'a>> {
    let report = spdm::Report::parse(&evidence.report)?;
    let device = device_chain(evidence)?;
    authenticate_report(&report, nonce, &device, now)?;
    Ok(AuthenticatedReport {
        report,
        device,
        verification_time: now,
    })
}

fn authenticate_report(
    report: &spdm::Report,
    nonce: &[u8; 32],
    device: &[Vec<u8>],
    now: u64,
) -> Result<()> {
    ensure!(report.nonce == nonce, "GPU nonce does not match session");
    certs::verify_chain(device, now).context("NVIDIA device certificate chain")?;
    certs::verify_raw(&device[0], report.signed, report.signature)
        .context("GPU report signature")?;
    certs::match_fwid(&device[0], report.fwid)?;
    Ok(())
}

impl AuthenticatedReport<'_> {
    pub fn verify_collateral(self, collateral: &CollateralBytes) -> Result<VerifiedGpu> {
        let Self {
            report,
            device,
            verification_time: now,
        } = self;
        ensure!(
            collateral.responses.len() <= MAX_RESPONSES
                && collateral
                    .responses
                    .iter()
                    .all(|b| !b.is_empty() && b.len() <= MAX_RESPONSE),
            "invalid OCSP input size"
        );
        let driver = xml::parse(&collateral.driver)?;
        let vbios = xml::parse(&collateral.vbios)?;
        let d = rim::chain(&driver)?;
        let v = rim::chain(&vbios)?;
        let driver_indices = rim::verify(&driver, &d, &report, report.driver, now)
            .context("NVIDIA driver reference")?;
        let vbios_indices = rim::verify(&vbios, &v, &report, &report.vbios, now)
            .context("NVIDIA VBIOS reference")?;
        ensure!(
            driver_indices.is_disjoint(&vbios_indices),
            "driver and VBIOS reference indices overlap"
        );
        let checked_responses =
            ocsp::verify(ocsp::required(&[device, d, v])?, &collateral.responses, now)?;
        fn signed_tag(root: &xml::Node) -> Result<String> {
            Ok(root
                .attr("", "tagId")
                .filter(|id| !id.trim().is_empty())
                .context("missing NVIDIA SoftwareIdentity tagId")?
                .to_owned())
        }
        Ok(VerifiedGpu {
            driver_reference: report.driver_id,
            vbios_reference: report.vbios_id,
            driver_reference_tag_id: signed_tag(&driver)?,
            vbios_reference_tag_id: signed_tag(&vbios)?,
            checked_responses,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nonce_binds_the_challenge_and_the_verified_session_key() {
        let challenge = std::array::from_fn(|i| i as u8);
        let fingerprint = std::array::from_fn(|i| 32 + i as u8);
        assert_eq!(
            hex::encode(atakit_core::gpu::report_nonce(&challenge, &fingerprint)),
            "222e7ddb25c62ac796b2e7fa0c52591b663ab411af318594828b773b9978b8f1"
        );
        assert_ne!(
            atakit_core::gpu::report_nonce(&challenge, &fingerprint),
            atakit_core::gpu::report_nonce(&fingerprint, &challenge)
        );
    }

    #[test]
    fn supplied_files_enforce_decoded_limits_and_canonical_base64url() {
        let mut wire = NvidiaCollateral {
            driver_reference: String::new(),
            vbios_reference: "AA".into(),
            revocation_responses: vec![],
        };
        wire.driver_reference = URL_SAFE_NO_PAD.encode(vec![0; MAX_REFERENCE]);
        wire.revocation_responses =
            vec![URL_SAFE_NO_PAD.encode(vec![0; MAX_RESPONSE]); MAX_RESPONSES];
        assert!(wire.decode().is_ok());
        wire.revocation_responses.push("AA".into());
        assert!(wire.decode().is_err());
        wire.revocation_responses = vec![URL_SAFE_NO_PAD.encode(vec![0; MAX_RESPONSE + 1])];
        assert!(wire.decode().is_err());
        wire.revocation_responses.clear();
        wire.driver_reference = URL_SAFE_NO_PAD.encode(vec![0; MAX_REFERENCE + 1]);
        assert!(wire.decode().is_err());
        wire.driver_reference = "AA==".into();
        assert!(wire.decode().is_err());
    }
}
