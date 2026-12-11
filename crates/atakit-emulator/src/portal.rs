//! Workload-only Portal API. The runtime owns listener permissions and lifecycle.
use crate::abi::isSessionActiveCall;
use crate::endpoints::RegistrationMode;
use alloy_primitives::{keccak256, Address, B256};
use alloy_sol_types::SolCall;
use atakit_portal_chain::{hashes::AlgoId, signing};
use axum::{
    extract::{
        rejection::{JsonRejection, QueryRejection},
        DefaultBodyLimit, Query, State,
    },
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use tokio::sync::{watch, RwLock};

/// Backend-specific session liveness check used by `/sign-message` and
/// `/portal-external-api/session/evidence-bundle` without coupling `portal.rs`
/// directly to Anvil RPC URLs.
#[derive(Clone)]
pub enum SessionLiveness {
    Local(Arc<AtomicBool>),
    Chain {
        rpc_url: String,
        session_registry: Address,
        session_id: B256,
    },
}

impl SessionLiveness {
    pub async fn is_active(&self) -> bool {
        match self {
            Self::Local(flag) => flag.load(Ordering::Acquire),
            Self::Chain {
                rpc_url,
                session_registry,
                session_id,
            } => {
                let Ok(rpc) = crate::rpc::ReadRpc::new(rpc_url) else {
                    return false;
                };
                let call = isSessionActiveCall {
                    sessionId: *session_id,
                };
                let Ok(result) = rpc
                    .call(
                        &session_registry.to_string(),
                        &format!("0x{}", hex::encode(call.abi_encode())),
                    )
                    .await
                else {
                    return false;
                };
                let Ok(bytes) = hex::decode(result.strip_prefix("0x").unwrap_or("")) else {
                    return false;
                };
                matches!(isSessionActiveCall::abi_decode_returns(&bytes), Ok(true))
            }
        }
    }
}

/// Per-service socket identity and authorization capabilities bound when the
/// Unix listener is created.
#[derive(Clone, Debug)]
pub struct ServiceSocketIdentity {
    pub workload_name: String,
    pub service_name: String,
    pub allow_sign_message: bool,
    pub allow_baby_container: bool,
}

#[derive(Clone)]
pub struct PortalSession {
    pub session_id: B256,
    pub secret_key: [u8; 32],
    pub owner_fingerprint: B256,
    pub workload_id: B256,
    pub session_registry: Address,
    pub chain_id: u64,
    pub evidence_bundle: Value,
    pub liveness: SessionLiveness,
}

impl std::fmt::Debug for PortalSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PortalSession")
            .field("session_id", &self.session_id)
            .field("owner_fingerprint", &self.owner_fingerprint)
            .field("workload_id", &self.workload_id)
            .field("session_registry", &self.session_registry)
            .field("chain_id", &self.chain_id)
            .finish_non_exhaustive()
    }
}

pub type PortalState = Arc<RwLock<Option<PortalSession>>>;
pub type PublicStatus = Arc<RwLock<Value>>;

#[derive(Clone)]
pub struct ApiState {
    pub session: PortalState,
    pub public_status: Option<PublicStatus>,
    pub identity: ServiceSocketIdentity,
}

const MAX_MESSAGE: usize = 1024 * 1024;
const DEFAULT_SOCKET_BODY_LIMIT: usize = 3 * 1024 * 1024;

pub fn core_routes(state: ApiState) -> Router {
    Router::new()
        .route("/portal-external-api/status", get(status))
        .route("/sign-message", post(sign_message))
        .route(
            "/portal-external-api/session/evidence-bundle",
            get(evidence),
        )
        .layer(DefaultBodyLimit::max(DEFAULT_SOCKET_BODY_LIMIT))
        .with_state(state)
}

pub fn router(state: ApiState, extra_routes: Option<Router>) -> Router {
    let base = core_routes(state);
    match extra_routes {
        Some(extra) => base.merge(extra),
        None => base,
    }
}

pub async fn serve(
    listener: tokio::net::UnixListener,
    state: PortalState,
    shutdown: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    serve_configured(listener, state, None, true, shutdown).await
}

pub async fn serve_configured(
    listener: tokio::net::UnixListener,
    state: PortalState,
    public_status: Option<PublicStatus>,
    allow_sign_message: bool,
    shutdown: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    let identity = ServiceSocketIdentity {
        workload_name: "workload".to_string(),
        service_name: "workload".to_string(),
        allow_sign_message,
        allow_baby_container: false,
    };
    serve_router(
        listener,
        router(
            ApiState {
                session: state,
                public_status,
                identity,
            },
            None,
        ),
        shutdown,
    )
    .await
}

pub async fn serve_router(
    listener: tokio::net::UnixListener,
    app: Router,
    mut shutdown: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            while !*shutdown.borrow_and_update() {
                if shutdown.changed().await.is_err() {
                    break;
                }
            }
        })
        .await?;
    Ok(())
}

fn error(code: StatusCode, msg: &str) -> Response {
    (code, Json(json!({"error": msg}))).into_response()
}

fn not_ready() -> Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        [(header::RETRY_AFTER, "1")],
        Json(json!({"code":"session_not_ready","state":"initializing_session","retryable":true})),
    )
        .into_response()
}

/// Build the `/portal-external-api/status` schema-4 document matching Portal.
pub fn status_document(session: Option<&PortalSession>) -> Value {
    status_document_for_mode(session, RegistrationMode::Required, "gcp", "unknown")
}

pub fn status_document_for_mode(
    session: Option<&PortalSession>,
    registration: RegistrationMode,
    cloud: &str,
    machine_type: &str,
) -> Value {
    let chain_status = match registration {
        RegistrationMode::Off => "off",
        RegistrationMode::Required => {
            if session.is_some() {
                "verified"
            } else {
                "pending"
            }
        }
    };
    let tee_backend = match registration {
        RegistrationMode::Off => "auto",
        RegistrationMode::Required => "solidity",
    };
    let provenance = crate::bundle::emulated_cloud_provenance(cloud);
    let base_image_id = session.and_then(|s| {
        s.evidence_bundle
            .get("policy")
            .and_then(|p| p.get("base_image_id"))
            .cloned()
    });
    json!({
        "runtime": {
            "publisher": { "cpu": null },
            "manifest_hash": null,
            "active": null,
            "pending": null,
            "activation": {
                "cpu_at_ms": null,
                "boot_selected_id": null,
                "boot_applied_id": null,
                "disks_verified_this_boot": null
            },
            "observed": {
                "cpu": {
                    "idle": null,
                    "frequency": null,
                    "cpusets": {}
                },
                "disks": null,
                "thp": null
            },
            "observed_at_ms": null,
            "error": null
        },
        "cpu_idle": null,
        "cpu_frequency": null,
        "storage": {
            "sampled_at_ms": null,
            "entries": [],
            "truncated": false,
            "error": null,
            "refreshing": false,
            "stale": false,
            "low_space_percent": 10
        },
        "startup_checks": {
            "scope": "portal_local_startup",
            "status": "not_run",
            "source": "not_selected",
            "stage": if session.is_some() { "running" } else { "not_started" },
            "workload_id": session.map(|s| s.workload_id),
            "base_image_id": base_image_id,
            "platform_profile_id": null,
            "variant_id": null,
            "workload_publisher": null,
            "base_image_publisher": null,
            "workload_policy_digest": null,
            "base_image_policy_digest": null,
            "workload_signature": "not_checked",
            "base_image_signature": "not_checked",
            "pcr_checks": [],
            "detail": null,
            "hardware_verification": "not_performed",
            "secret_provisioning": "requires_independent_verification"
        },
        "readiness": {},
        "containers": {
            "services": [],
            "error": null
        },
        "disks": {},
        "init_auth": null,
        "init_schema_version": 4,
        "init_timeout_mode": "portal-enforced-non-transfer-v1",
        "atawl_part_content_types": [
            "application/octet-stream",
            "application/vnd.atakit.atawl-source+json"
        ],
        "state": if session.is_some() { "Running" } else { "InitializingWorkload" },
        "step": null,
        "atawl_transfer": null,
        "emulated": true,
        "workload_id": session.map(|s| s.workload_id),
        "base_image_id": base_image_id,
        "base_image_ref": null,
        "workload_ref": null,
        "gas_wallet_address": null,
        "started_at": "",
        "detail": null,
        "prover": null,
        "platform": {
            "build_profile": "tee_emulation",
            "cloud_type": cloud,
            "cloud_provenance": provenance,
            "attestation_mode": "emulation",
            "tee_type": "emulation",
            "machine_type": machine_type,
        },
        "chain": {
            "registration": registration.as_str(),
            "tee_backend": tee_backend,
            "status": chain_status,
            "registry_address": session.filter(|_| registration == RegistrationMode::Required).map(|s| s.session_registry),
            "chain_id": session.filter(|_| registration == RegistrationMode::Required).map(|s| s.chain_id),
            "session_id": session.map(|s| s.session_id),
            "tx_hash": null,
            "block_number": null,
            "submitted_at": null,
            "verified_at": null,
            "detail": null,
        }
    })
}

async fn status(State(state): State<ApiState>) -> Response {
    // Like Portal, status is a cached lifecycle snapshot, available even while
    // signing is gated or the chain RPC is unavailable.
    if let Some(status) = &state.public_status {
        return Json(status.read().await.clone()).into_response();
    }
    Json(status_document(state.session.read().await.as_ref())).into_response()
}

#[derive(Deserialize)]
struct SignRequest {
    message: String,
    hash_fn: Option<String>,
    #[serde(default, deserialize_with = "expected_id")]
    expected_session_id: Option<B256>,
}

fn expected_id<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<B256>, D::Error> {
    let value = String::deserialize(d)?;
    if value.len() != 66
        || !value.starts_with("0x")
        || !value[2..]
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        return Err(serde::de::Error::custom(
            "expected_session_id must be canonical 0x-prefixed 32-byte lowercase hex",
        ));
    }
    value.parse().map(Some).map_err(serde::de::Error::custom)
}

fn signature(s: &PortalSession, digest: [u8; 32]) -> anyhow::Result<String> {
    Ok(format!(
        "0x{}",
        hex::encode(signing::sign_secp256k1_recoverable(
            &s.secret_key,
            digest,
            signing::SigEncoding::EthereumLegacyV
        )?)
    ))
}

async fn sign_message(
    State(state): State<ApiState>,
    body: Result<Json<SignRequest>, JsonRejection>,
) -> Response {
    if !state.identity.allow_sign_message {
        return error(
            StatusCode::FORBIDDEN,
            "sign-message is disabled for this service",
        );
    }
    let req = match body {
        Ok(Json(r)) => r,
        Err(e) => {
            return error(
                if e.status() == StatusCode::PAYLOAD_TOO_LARGE {
                    e.status()
                } else {
                    StatusCode::BAD_REQUEST
                },
                "invalid signing request",
            )
        }
    };
    let Some(raw) = req
        .message
        .strip_prefix("0x")
        .or_else(|| req.message.strip_prefix("0X"))
    else {
        return error(StatusCode::BAD_REQUEST, "message must be 0x-prefixed hex");
    };
    if raw.len() > MAX_MESSAGE * 2 {
        return error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "message exceeds 1048576 bytes",
        );
    }
    let Ok(message) = hex::decode(raw) else {
        return error(StatusCode::BAD_REQUEST, "invalid message hex");
    };
    let hash_fn = req.hash_fn.as_deref().unwrap_or("keccak256");
    let data = [b"ATAKIT_SESSION_SIGN_V1".as_slice(), &message].concat();
    let digest = match hash_fn {
        "sha256" => Sha256::digest(&data).into(),
        "keccak256" => keccak256(&data).0,
        _ => return error(StatusCode::BAD_REQUEST, "unsupported hash_fn"),
    };
    // Keep the read guard through the liveness check and signing: rotation cannot
    // publish a replacement snapshot while this request signs the current key.
    let guard = state.session.read().await;
    let Some(s) = guard.as_ref() else {
        return not_ready();
    };
    if req.expected_session_id.is_some_and(|id| id != s.session_id) {
        return error(StatusCode::CONFLICT, "session_id_mismatch");
    }
    if !s.liveness.is_active().await {
        return not_ready();
    }
    let Ok(sig) = signature(s, digest) else {
        return not_ready();
    };
    let Ok(key) = k256::ecdsa::SigningKey::from_slice(&s.secret_key) else {
        return not_ready();
    };
    let key = key.verifying_key().to_encoded_point(false);
    let fp = B256::from(atakit_cvm_encoding::key_fingerprint(
        AlgoId::Es256k.as_u8(),
        key.as_bytes(),
    ));
    Json(json!({
        "hash_fn": hash_fn,
        "message_hash": format!("0x{}", hex::encode(digest)),
        "signature": sig,
        "session_id": s.session_id,
        "session_pubkey": {
            "type_id": AlgoId::Es256k.as_u8(),
            "key": format!("0x{}", hex::encode(key.as_bytes())),
            "fingerprint": fp
        }
    }))
    .into_response()
}

#[derive(Deserialize)]
struct Challenge {
    challenge: String,
}

async fn evidence(
    State(state): State<ApiState>,
    query: Result<Query<Challenge>, QueryRejection>,
) -> Response {
    let Ok(Query(query)) = query else {
        return error(StatusCode::BAD_REQUEST, "missing challenge");
    };
    let Ok(challenge) = URL_SAFE_NO_PAD.decode(&query.challenge) else {
        return error(
            StatusCode::BAD_REQUEST,
            "challenge must be unpadded base64url",
        );
    };
    let Ok(challenge) = <[u8; 32]>::try_from(challenge) else {
        return error(
            StatusCode::BAD_REQUEST,
            "challenge must decode to exactly 32 bytes",
        );
    };
    let guard = state.session.read().await;
    let Some(s) = guard.as_ref() else {
        return not_ready();
    };
    if !s.liveness.is_active().await {
        return not_ready();
    }
    let Ok(canonical) = serde_json_canonicalizer::to_vec(&s.evidence_bundle) else {
        return error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "canonicalize evidence bundle failed",
        );
    };
    let digest = atakit_attestation::request_binding_digest(
        "ATAKIT_PORTAL_SESSION_REQUEST_BINDING_EVIDENCE_BUNDLE_V1",
        challenge,
        &canonical,
    );
    let Ok(sig) = signature(s, digest) else {
        return not_ready();
    };
    Json(json!({
        "evidence_bundle": s.evidence_bundle,
        "request_binding": {
            "challenge": query.challenge,
            "signature": sig
        }
    }))
    .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_schema_4_includes_portal_fields() {
        let doc = status_document_for_mode(None, RegistrationMode::Off, "gcp", "c3-standard-4");
        assert_eq!(doc["init_schema_version"], 4);
        assert_eq!(doc["init_timeout_mode"], "portal-enforced-non-transfer-v1");
        assert!(doc["atawl_part_content_types"].is_array());
        for key in [
            "runtime",
            "cpu_idle",
            "cpu_frequency",
            "storage",
            "startup_checks",
            "readiness",
            "containers",
            "disks",
            "init_auth",
            "step",
            "atawl_transfer",
            "platform",
            "chain",
        ] {
            assert!(
                doc.get(key).is_some(),
                "status schema 4 missing Portal key `{key}`"
            );
        }
        assert_eq!(doc["chain"]["tee_backend"], "auto");
        assert_eq!(doc["startup_checks"]["scope"], "portal_local_startup");
    }
}
