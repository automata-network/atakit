//! Per-request collection and verification of NVIDIA collateral.
use crate::{TrustInputSource, TrustProvenance};
use anyhow::{ensure, Context, Result};
use atakit_attestation::{
    gpu::{self, CollateralBytes, NvidiaCollateral},
    SessionVerificationCheck, SessionVerificationFailure, VerifiedSession,
};
use atakit_core::gpu::GpuAttestation;
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use reqwest::{Client, RequestBuilder};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::time::Instant;
const RIM: &str = "https://rim.attestation.nvidia.com/v1/rim";
const OCSP: &str = "https://ocsp.ndis.nvidia.com";

async fn read(request: RequestBuilder, limit: usize, deadline: Instant) -> Result<Vec<u8>> {
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .context("NVIDIA collateral deadline exceeded")?;
    let response = request
        .timeout(remaining)
        .send()
        .await?
        .error_for_status()?;
    read_body(response, limit, deadline).await
}
async fn read_body(
    response: reqwest::Response,
    limit: usize,
    deadline: Instant,
) -> Result<Vec<u8>> {
    ensure!(
        response.status().is_success()
            && response.content_length().is_none_or(|n| n <= limit as u64),
        "invalid NVIDIA response status or length"
    );
    tokio::time::timeout_at(
        deadline,
        crate::http::read_response_bytes_limited(response, limit, "NVIDIA collateral"),
    )
    .await
    .context("NVIDIA collateral deadline exceeded")?
    .map_err(anyhow::Error::msg)
}
async fn reference(client: &Client, id: &str, deadline: Instant) -> Result<Vec<u8>> {
    #[derive(Deserialize)]
    struct Envelope {
        id: String,
        rim: String,
    }
    let bytes = read(
        client.get(format!("{RIM}/{id}")),
        4 * (gpu::MAX_REFERENCE.div_ceil(3)) + 2048,
        deadline,
    )
    .await?;
    let envelope: Envelope = serde_json::from_slice(&bytes)?;
    ensure!(
        envelope.id == id,
        "NVIDIA reference service returned a different identifier"
    );
    let file = STANDARD.decode(envelope.rim)?;
    ensure!(
        !file.is_empty() && file.len() <= gpu::MAX_REFERENCE,
        "invalid NVIDIA reference length"
    );
    Ok(file)
}
pub async fn fetch(evidence: &GpuAttestation, deadline: Instant) -> Result<CollateralBytes> {
    let client = Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let (driver_id, vbios_id) = gpu::reference_ids(evidence)?;
    let (driver, vbios) = tokio::try_join!(
        reference(&client, &driver_id, deadline),
        reference(&client, &vbios_id, deadline)
    )?;
    let mut responses = Vec::new();
    for request in gpu::ocsp_requests(evidence, &driver, &vbios)? {
        responses.push(
            read(
                client
                    .post(OCSP)
                    .header("Content-Type", "application/ocsp-request")
                    .header("Accept", "application/ocsp-response")
                    .body(request),
                gpu::MAX_RESPONSE,
                deadline,
            )
            .await?,
        );
    }
    Ok(CollateralBytes {
        driver,
        vbios,
        responses,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct GpuResult {
    pub status: &'static str,
    pub driver_reference: Option<String>,
    pub vbios_reference: Option<String>,
    pub driver_reference_tag_id: Option<String>,
    pub vbios_reference_tag_id: Option<String>,
}

/// Keep the completed session checks when the required GPU verification fails.
pub fn verification_failure(
    mut checks: Vec<SessionVerificationCheck>,
    error: &anyhow::Error,
) -> SessionVerificationFailure {
    let message = format!("{error:#}");
    checks.push(SessionVerificationCheck {
        name: "gpu-verification".into(),
        valid: false,
        detail: Some(message.clone()),
    });
    SessionVerificationFailure {
        checks,
        errors: vec![message],
    }
}

pub async fn verify_session_gpu(
    session: &mut VerifiedSession,
    sources: &mut TrustProvenance,
    required: bool,
    supplied: Option<&CollateralBytes>,
    deadline: Instant,
) -> Result<GpuResult> {
    verify_session_gpu_at(
        session,
        sources,
        required,
        supplied,
        deadline,
        SystemTime::now(),
    )
    .await
}

/// Verify at a caller-selected time, including certificate and OCSP validity.
/// The daemon supplies its own clock. Capture replay tests use the capture time.
pub async fn verify_session_gpu_at(
    session: &mut VerifiedSession,
    sources: &mut TrustProvenance,
    required: bool,
    supplied: Option<&CollateralBytes>,
    deadline: Instant,
    verification_time: SystemTime,
) -> Result<GpuResult> {
    ensure!(
        required || supplied.is_none(),
        "nvidia_collateral requires require_gpu: true"
    );
    let evidence = session.gpu_evidence.as_ref();
    if !required {
        return Ok(GpuResult {
            status: if evidence.is_some() {
                "not_checked"
            } else {
                "not_supplied"
            },
            driver_reference: None,
            vbios_reference: None,
            driver_reference_tag_id: None,
            vbios_reference_tag_id: None,
        });
    }
    let (evidence, nonce) = evidence.context("GPU evidence required but not supplied")?;
    let now = verification_time.duration_since(UNIX_EPOCH)?.as_secs();
    let authenticated = gpu::verify_report_local(evidence, nonce, now)?;
    let fetched;
    let files = match supplied {
        Some(files) => files,
        None => {
            fetched = fetch(evidence, deadline).await?;
            &fetched
        }
    };
    let gpu::VerifiedGpu {
        driver_reference: driver,
        vbios_reference: vbios,
        driver_reference_tag_id,
        vbios_reference_tag_id,
        checked_responses,
    } = authenticated.verify_collateral(files)?;
    ensure!(
        Instant::now() < deadline,
        "GPU verification deadline exceeded"
    );
    let mut record = |name: String, data: &[u8], endpoint: String| {
        let source = if supplied.is_some() {
            TrustInputSource::Request {
                sha256: hex::encode(Sha256::digest(data)),
            }
        } else {
            TrustInputSource::Vendor { endpoint }
        };
        sources.record(name, source);
    };
    record(
        "nvidia-driver-reference".into(),
        &files.driver,
        format!("{RIM}/{driver}"),
    );
    record(
        "nvidia-vbios-reference".into(),
        &files.vbios,
        format!("{RIM}/{vbios}"),
    );
    for index in checked_responses {
        let bytes = &files.responses[index];
        record(
            format!("nvidia-ocsp-{}", hex::encode(Sha256::digest(bytes))),
            bytes,
            OCSP.into(),
        );
    }
    for name in [
        "gpu-nonce",
        "gpu-device-chain",
        "gpu-report-signature",
        "gpu-firmware-identity",
        "gpu-driver-reference",
        "gpu-vbios-reference",
        "gpu-ocsp",
    ] {
        session.checks.push(SessionVerificationCheck {
            name: name.into(),
            valid: true,
            detail: None,
        });
    }
    Ok(GpuResult {
        status: "verified",
        driver_reference: Some(driver),
        vbios_reference: Some(vbios),
        driver_reference_tag_id: Some(driver_reference_tag_id),
        vbios_reference_tag_id: Some(vbios_reference_tag_id),
    })
}

/// Read public evidence for collateral collection. This path sends no secrets and
/// makes no claims about the peer. NVIDIA requests use a separate, authenticated client.
pub async fn collect_from_portal(
    host: &str,
    port: u16,
    deadline: Instant,
) -> Result<NvidiaCollateral> {
    let client = crate::portal::channel::probe_builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let challenge = URL_SAFE_NO_PAD.encode(crate::portal::session::random_challenge()?);
    let mut url = reqwest::Url::parse("https://localhost/session/evidence-bundle")?;
    let hostname = match host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V6(v)) => format!("[{v}]"),
        _ => host.to_owned(),
    };
    ensure!(
        !host.is_empty() && !host.contains(['@', '/', '?', '#', '\\']) && port != 0,
        "invalid Portal host or port"
    );
    url.set_host(Some(&hostname))?;
    url.set_port(Some(port))
        .map_err(|_| anyhow::anyhow!("invalid Portal port"))?;
    url.query_pairs_mut().append_pair("challenge", &challenge);
    let body = read(client.get(url), 8 * 1024 * 1024, deadline)
        .await
        .map_err(|error| {
            if error
                .downcast_ref::<reqwest::Error>()
                .is_some_and(crate::portal::channel::probe_handshake_failed)
            {
                error.context(crate::portal::channel::PORTAL_TLS_REQUIREMENTS)
            } else {
                error
            }
        })?;
    let envelope: crate::ChallengeBoundSessionEvidence = serde_json::from_slice(&body)?;
    let evidence = envelope
        .into_parts()
        .0
        .gpu_attestation
        .context("no GPU evidence in session bundle")?;
    Ok(fetch(&evidence, deadline).await?.encode())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    fn session() -> VerifiedSession {
        VerifiedSession {
            gpu_evidence: None,
            session_id: [0; 32],
            session_key_fingerprint: [0; 32],
            session_key_type_id: 3,
            session_public_key: vec![],
            binding_mode: atakit_attestation::BindingMode::Local,
            binding_chain_id: 0,
            binding_registry: [0; 20],
            attestation_mode: atakit_attestation::SessionAttestationMode::Hardware,
            checks: vec![],
        }
    }
    fn assert_empty_references(result: &GpuResult) {
        let json = serde_json::to_value(result).unwrap();
        for field in [
            "driver_reference",
            "driver_reference_tag_id",
            "vbios_reference",
            "vbios_reference_tag_id",
        ] {
            assert_eq!(json.get(field), Some(&serde_json::Value::Null));
        }
    }
    #[tokio::test]
    async fn optional_reports_and_supplied_files_never_need_network() {
        let mut session = session();
        let mut sources = TrustProvenance::default();
        let deadline = Instant::now();
        let absent = verify_session_gpu(&mut session, &mut sources, false, None, deadline)
            .await
            .unwrap();
        assert_eq!(absent.status, "not_supplied");
        assert_empty_references(&absent);
        assert!(
            verify_session_gpu(&mut session, &mut sources, true, None, deadline,)
                .await
                .is_err()
        );
        session.gpu_evidence = Some((
            GpuAttestation {
                kind: atakit_core::gpu::GpuKind::NvidiaSpdm11,
                report: vec![0],
                certificate_chain: vec![0],
                auxiliary: (),
            },
            [0; 32],
        ));
        let present = verify_session_gpu(&mut session, &mut sources, false, None, deadline)
            .await
            .unwrap();
        assert_eq!(present.status, "not_checked");
        assert_empty_references(&present);
        let error = verify_session_gpu(&mut session, &mut sources, true, None, deadline)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("SPDM signature"));
        assert!(sources.inputs.is_empty());
    }
    #[tokio::test]
    async fn chunked_and_stalled_responses_are_bounded_without_content_length() {
        use futures_util::stream;
        let chunks = stream::iter([
            Ok::<_, std::io::Error>(vec![0u8; gpu::MAX_RESPONSE]),
            Ok(vec![0]),
        ]);
        let response = axum::http::Response::new(reqwest::Body::wrap_stream(chunks));
        assert!(read_body(
            response.into(),
            gpu::MAX_RESPONSE,
            Instant::now() + Duration::from_secs(5)
        )
        .await
        .unwrap_err()
        .to_string()
        .contains("limit"));
        let stalled = stream::pending::<Result<Vec<u8>, std::io::Error>>();
        let response = axum::http::Response::new(reqwest::Body::wrap_stream(stalled));
        assert!(read_body(
            response.into(),
            gpu::MAX_RESPONSE,
            Instant::now() + Duration::from_millis(5)
        )
        .await
        .unwrap_err()
        .to_string()
        .contains("deadline"));
    }

    #[tokio::test]
    async fn expired_deadline_prevents_sending_a_request() {
        let result = read(
            Client::new().get(OCSP),
            gpu::MAX_RESPONSE,
            Instant::now() - Duration::from_secs(1),
        )
        .await
        .unwrap_err();
        assert!(result.to_string().contains("deadline"));
    }
}
