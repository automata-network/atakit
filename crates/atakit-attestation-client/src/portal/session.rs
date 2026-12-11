use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::PathBuf;

pub use crate::TrustedWorkloadSessionPolicy;
use atakit_attestation::{
    azure_maa_binding_from_session_bundle, select_azure_maa_manual_trust_key,
    verify_session_bundle_at, AmdSnpVerificationCollateral, AzureMaaTrustCertificate,
    AzureMaaTrustKey, BindingMode, CertificateTrust, IntelTdxDcapCollateral, SessionAttribute,
    SessionEvidenceBundle, SessionPcrPolicy, SessionPcrPolicy384, SessionPcrPolicyBlock,
    SessionPlatformTrust, SessionRequestBinding, SessionTrust, SessionVerificationInputs,
    TrustedSessionBinding, TrustedSessionPolicy, VerificationReport, VerifiedSession,
    VerifiedTlsIdentity,
};
use atakit_attestation::{
    BaseImageMeasurements, MeasurementPolicy, MeasurementProfile, MeasurementVariant,
    PcrBankSelection, PlatformEvidence, TrustAnchors, BASE_IMAGE_MEASUREMENT_PACK_SCHEMA,
};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;

use crate::http::read_response_bytes_limited;
use crate::session_bundle::ChallengeBoundSessionEvidence;
use crate::{AttestationClient, AttestationClientError};

const MAX_SESSION_EVIDENCE_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
const MAX_PORTAL_ERROR_RESPONSE_BYTES: usize = 64 * 1024;

/// The authority a session verification runs under, carried from portal TLS.
///
/// One choice, rather than an optional chain client beside a list of keys.
/// With both, the key list was populated in every mode from the TLS-resolved
/// anchors and the committed-session branch consulted it first, so chain mode
/// never reached the registry lookup and silently reused the key that signed
/// the *TLS* token.
///
/// `docs/specs/session-attestation-spec.md` requires the opposite: the TLS and
/// committed-session tokens may be signed by different registered keys, the
/// committed-session key must be resolved independently, and the TLS key must
/// never stand in for it. A committed session signed by a different valid key
/// failed, and a key revoked between the two checks was never re-examined.
#[derive(Debug, Clone)]
pub(crate) enum SessionAuthority {
    /// Chain mode: resolve the committed token's own `kid` and `iss` against
    /// the registry, at session verification time.
    Chain(AttestationClient),
    /// Explicit mode: the operator supplied both the keys and the workload
    /// policy. There is no registry to ask.
    Explicit {
        azure_maa_keys: Vec<AzureMaaTrustCertificate>,
    },
    /// Trust-pack mode: the pack publishers supplied the keys, and the
    /// `workload-trust` pack resolves the workload policy.
    ///
    /// Kept distinct from `Explicit` rather than folded into one offline
    /// variant. Merging them made an operator policy and a packed policy
    /// interchangeable, so trust-pack TLS could take an operator's policy and
    /// explicit TLS could take one lifted out of an unrelated pack — the same
    /// crossing as chain-to-offline, one level down.
    Packs {
        source: crate::trust::source::PackTrustSource,
        azure_maa_keys: Vec<AzureMaaTrustCertificate>,
    },
}

impl SessionAuthority {
    fn azure_maa_keys(&self) -> &[AzureMaaTrustCertificate] {
        match self {
            Self::Chain(_) => &[],
            Self::Explicit { azure_maa_keys } | Self::Packs { azure_maa_keys, .. } => {
                azure_maa_keys
            }
        }
    }

    pub fn name(&self) -> &'static str {
        self.kind().name()
    }

    pub fn kind(&self) -> SessionAuthorityKind {
        match self {
            Self::Chain(_) => SessionAuthorityKind::Chain,
            Self::Explicit { .. } => SessionAuthorityKind::Explicit,
            Self::Packs { .. } => SessionAuthorityKind::Packs,
        }
    }
}

/// Which authority verified a portal connection, without exposing the client,
/// keys, or packs behind it.
///
/// This is what a caller outside the crate is allowed to know. It is enough to
/// choose the right [`SessionWorkloadSelector`] and nothing else.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionAuthorityKind {
    Chain,
    Explicit,
    Packs,
}

impl SessionAuthorityKind {
    pub fn name(self) -> &'static str {
        match self {
            Self::Chain => "chain",
            Self::Explicit => "explicit",
            Self::Packs => "trust-pack",
        }
    }
}

/// What identifies the workload, for the authority to resolve a policy from.
///
/// Not a `TrustedWorkloadSessionPolicy`. A bare policy is source-agnostic: it
/// carries no evidence of which authority produced it, so accepting one let a
/// caller hand chain-verified TLS an operator policy, or hand explicit TLS a
/// policy lifted from a pack. Only the operator, who *is* the authority in
/// explicit mode, may supply a policy directly for general session verification.
/// Deployment management may supply an archive policy only with a required local
/// binding; it does not replace the platform authority or authorize a chain session.
#[derive(Debug, Clone)]
pub enum SessionWorkloadSelector {
    /// Chain and trust-pack authorities resolve the policy themselves.
    Reference(atakit_cvm_types::AppRef),
    /// Policy from the deployment archive, permitted only for local sessions.
    /// Platform trust still comes from the authority that verified portal TLS.
    LocalArchivePolicy(TrustedWorkloadSessionPolicy),
    /// Explicit authority: the operator is the source, so the policy is the
    /// input.
    OperatorPolicy(TrustedWorkloadSessionPolicy),
}

#[derive(Debug, Clone)]
/// Inputs carried from portal TLS into session verification.
///
/// Every field is crate-private, and the type is not exported. It records what
/// *was verified*, so a caller able to write to it could replace the authority
/// after the fact — swapping `Chain` for `Explicit` and then supplying an
/// operator policy passes every check downstream, which is the crossing this
/// design exists to prevent. Read-only accessors expose what callers need.
pub(crate) struct PortalSessionVerificationContext {
    pub(crate) platform: PlatformEvidence,
    pub(crate) measurement_policy: MeasurementPolicy,
    pub(crate) trust_anchors: TrustAnchors,
    /// The authority portal TLS ran under. Session verification runs under the
    /// same one, and nothing outside this crate can change it.
    pub(crate) authority: SessionAuthority,
    /// Collateral resolved during this portal TLS bootstrap. Session
    /// verification rechecks its certificate and revocation validity against
    /// the session verification time. No process-wide cache stores this value.
    pub(crate) amd_snp_collateral: Option<AmdSnpVerificationCollateral>,
    pub(crate) intel_tdx_dcap_collateral: Option<IntelTdxDcapCollateral>,
}

/// Portal TLS connection and the independently verified identity bound to it.
#[derive(Debug, Clone)]
/// Every field is crate-private. None of these is only a result: session
/// verification consumes all of them afterwards, so a writable field here is a
/// security input in disguise. Replacing `client` would fetch session evidence
/// outside the attested HTTP/2 connection portal TLS established, and
/// replacing `identity` would select a different workload and measurement
/// policy than the one that was verified.
pub struct VerifiedPortalTls {
    pub(crate) bootstrap: Option<std::sync::Arc<super::tls::BootstrapOptions>>,
    pub(crate) expected_gcp_instance: Option<atakit_attestation::GcpInstanceIdentity>,
    pub(crate) client: super::channel::PortalHttpClient,
    pub(crate) identity: VerifiedTlsIdentity,
    pub(crate) manual_override: Option<TlsManualOverride>,
    /// Crate-private: this is the record of what was verified, not an input.
    /// See [`VerifiedPortalTls::authority_kind`] for the read-only view.
    pub(crate) session_verification: Option<PortalSessionVerificationContext>,
    /// Where each trust input for this verification came from.
    pub(crate) trust_provenance: crate::trust::source::TrustProvenance,
}

impl VerifiedPortalTls {
    /// The transport for the connection that carried the TLS evidence.
    pub fn transport(&self) -> &super::channel::PortalHttpClient {
        &self.client
    }

    /// The independently verified TLS identity.
    pub fn identity(&self) -> &VerifiedTlsIdentity {
        &self.identity
    }

    pub fn manual_override(&self) -> Option<&TlsManualOverride> {
        self.manual_override.as_ref()
    }

    /// Where each trust input for this verification came from.
    pub fn trust_provenance(&self) -> &crate::trust::source::TrustProvenance {
        &self.trust_provenance
    }

    /// Which authority verified this connection, if session verification
    /// inputs were collected.
    ///
    /// The only view of the authority available outside this crate: enough to
    /// choose a [`SessionWorkloadSelector`], and not enough to substitute one
    /// authority for another.
    pub fn authority_kind(&self) -> Option<SessionAuthorityKind> {
        self.session_verification
            .as_ref()
            .map(|context| context.authority.kind())
    }

    /// When this connection was verified with trust packs, require the signed
    /// workload trust pack to authorize `expected_workload`, the verified base
    /// image, the workload's SHA-256 and SHA-384 PCR23 measurements, and no
    /// additional PCR or attribute restrictions beyond those already enforced
    /// during TLS attestation.
    ///
    /// Non-pack verification modes return `Ok(())`.
    pub fn enforce_packed_workload_policy(
        &self,
        expected_workload: &atakit_cvm_types::AppRef,
        pcr23_sha256: [u8; 32],
        pcr23_sha384: [u8; 48],
        manifest_sha256: [u8; 32],
        manifest_sha384: [u8; 48],
        verified_manifest_attributes: &atakit_core::tee_attributes::AttributeRequirements,
    ) -> Result<(), crate::PortalVerificationError> {
        let Some(context) = self.session_verification.as_ref() else {
            return Ok(());
        };
        let SessionAuthority::Packs { source, .. } = &context.authority else {
            return Ok(());
        };
        let base_image_id = self.identity.base_image_id.ok_or_else(|| {
            crate::PortalVerificationError::PortalTlsAttestationFailed {
                message: "verified portal TLS identity has no base-image ID".to_string(),
            }
        })?;
        let policy = crate::pack::workload::packed_workload_policy(
            source.workload_pack()?,
            expected_workload,
            base_image_id,
        )?;
        let mut saw_pcr23_256 = false;
        for spec in &policy.pcr_specs256 {
            if spec.pcr_index != 23 {
                return Err(crate::pack::TrustPackError::Authority {
                    message: format!(
                        "workload trust pack specifies non-PCR23 SHA-256 register {} which disk unlock does not evaluate",
                        spec.pcr_index
                    ),
                }
                .into());
            }
            saw_pcr23_256 = true;
            atakit_attestation::evaluate_session_pcr_policy(spec, pcr23_sha256, &[manifest_sha256])
                .map_err(|message| crate::pack::TrustPackError::Authority {
                    message: format!("workload trust pack PCR23 SHA-256 mismatch: {message}"),
                })?;
        }
        let mut saw_pcr23_384 = false;
        for spec in &policy.pcr_specs384 {
            if spec.pcr_index != 23 {
                return Err(crate::pack::TrustPackError::Authority {
                    message: format!(
                        "workload trust pack specifies non-PCR23 SHA-384 register {} which disk unlock does not evaluate",
                        spec.pcr_index
                    ),
                }
                .into());
            }
            saw_pcr23_384 = true;
            atakit_attestation::evaluate_session_pcr_policy384(
                spec,
                pcr23_sha384,
                &[manifest_sha384],
                0xff,
            )
            .map_err(|message| crate::pack::TrustPackError::Authority {
                message: format!("workload trust pack PCR23 SHA-384 mismatch: {message}"),
            })?;
        }
        if !saw_pcr23_256 || !saw_pcr23_384 {
            return Err(crate::pack::TrustPackError::Authority {
                message: "workload trust pack must specify both SHA-256 and SHA-384 PCR23 policies"
                    .to_string(),
            }
            .into());
        }
        // TLS attestation already evaluated `verified_manifest_attributes`
        // against the live TEE report and base-image policy. Fail closed if
        // the signed workload trust pack introduces any duplicate key, extra
        // attribute requirement, or differing allowed-values set.
        let mut manifest_reqs = std::collections::HashMap::new();
        for (name, allowed_values) in verified_manifest_attributes {
            let (key, values) =
                atakit_core::tee_attributes::encode_requirement(name, allowed_values).map_err(
                    |message| crate::pack::TrustPackError::Authority {
                        message: format!("encode workload manifest attribute '{name}': {message}"),
                    },
                )?;
            manifest_reqs.insert(key, values);
        }
        let mut seen_keys = std::collections::HashSet::new();
        for req in &policy.attribute_requirements {
            if !seen_keys.insert(req.key) {
                return Err(crate::pack::TrustPackError::Authority {
                    message: "workload trust pack contains duplicate attribute requirement keys"
                        .to_string(),
                }
                .into());
            }
            if manifest_reqs.get(&req.key) != Some(&req.allowed_values) {
                return Err(crate::pack::TrustPackError::Authority {
                    message: format!(
                        "workload trust pack attribute requirement 0x{} is not satisfied by the verified workload manifest",
                        hex::encode(req.key)
                    ),
                }
                .into());
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct TlsManualOverride {
    pub live_cert_sha256: String,
    pub report: VerificationReport,
    pub report_path: Option<PathBuf>,
}

#[derive(Debug)]
pub(crate) struct PreparedCurrentSessionVerification {
    verification_inputs: SessionVerificationInputs,
    required_binding: Option<BindingMode>,
}

/// A bounded portal response whose JSON has not yet been parsed.
///
/// Parsing remains synchronous and must run on a blocking worker. Keeping this
/// phase explicit lets services move their resource permit into that worker.
#[derive(Debug)]
pub(crate) struct FetchedCurrentSessionVerification {
    response_body: Vec<u8>,
    expected_challenge: [u8; 32],
    workload: TrustedWorkloadSessionPolicy,
    required_binding: Option<BindingMode>,
    trusted_binding: Option<TrustedSessionBinding>,
}

/// A portal response parsed through the bounded typed bundle before retaining
/// the exact JSON value covered by `request_binding.signature`.
#[derive(Debug)]
pub(crate) struct ParsedCurrentSessionVerification {
    bundle: SessionEvidenceBundle,
    signed_bundle: serde_json::Value,
    request_binding: SessionRequestBinding,
    expected_challenge: [u8; 32],
    workload: TrustedWorkloadSessionPolicy,
    required_binding: Option<BindingMode>,
    trusted_binding: Option<TrustedSessionBinding>,
}

impl FetchedCurrentSessionVerification {
    pub(crate) fn parse(self) -> Result<ParsedCurrentSessionVerification, AttestationClientError> {
        let response = serde_json::from_slice::<ChallengeBoundSessionEvidence>(&self.response_body);
        let response = response
            .map_err(|error| session_error(format!("decode evidence bundle response: {error}")))?;
        let (bundle, signed_bundle, request_binding) = response.into_parts();
        Ok(ParsedCurrentSessionVerification {
            bundle,
            signed_bundle,
            request_binding,
            expected_challenge: self.expected_challenge,
            workload: self.workload,
            required_binding: self.required_binding,
            trusted_binding: self.trusted_binding,
        })
    }
}

impl ParsedCurrentSessionVerification {
    pub(crate) async fn prepare(
        self,
        verified_tls: &VerifiedPortalTls,
    ) -> Result<PreparedCurrentSessionVerification, AttestationClientError> {
        let context = verified_tls.session_verification.as_ref().ok_or_else(|| {
            session_error("verified TLS context did not retain session trust inputs")
        })?;
        let committed_maa_keys = committed_session_maa_keys(context, &self.bundle).await?;
        let trust = build_session_trust(
            context,
            &verified_tls.identity,
            verified_tls.expected_gcp_instance.as_ref(),
            &self.bundle,
            self.workload,
            committed_maa_keys,
            self.trusted_binding,
        )?;
        Ok(PreparedCurrentSessionVerification {
            verification_inputs: SessionVerificationInputs {
                bundle: self.signed_bundle,
                request_binding: self.request_binding,
                expected_challenge: self.expected_challenge,
                trust,
            },
            required_binding: self.required_binding,
        })
    }
}

impl PreparedCurrentSessionVerification {
    pub(crate) fn verify(self) -> Result<VerifiedSession, AttestationClientError> {
        self.verify_at(std::time::SystemTime::now())
    }

    pub(crate) fn verify_at(
        self,
        verification_time: std::time::SystemTime,
    ) -> Result<VerifiedSession, AttestationClientError> {
        let verified = verify_session_bundle_at(self.verification_inputs, verification_time)
            .map_err(|failure| AttestationClientError::SessionVerification(Box::new(failure)))?;
        enforce_required_binding(verified.binding_mode, self.required_binding)?;
        Ok(verified)
    }
}

/// Whether this workload selector is one the authority can act on.
///
/// Named and separate so its tests drive what the entry point runs. Every
/// mismatch here is a crossing: an operator policy under chain or trust-pack
/// authority, or a reference under explicit authority where nothing exists to
/// resolve it from.
pub(crate) fn authority_accepts(
    authority: &SessionAuthority,
    workload: &SessionWorkloadSelector,
) -> Result<(), AttestationClientError> {
    match (authority, workload) {
        (_, SessionWorkloadSelector::LocalArchivePolicy(_)) => Ok(()),
        (SessionAuthority::Chain(_), SessionWorkloadSelector::Reference(_))
        | (SessionAuthority::Packs { .. }, SessionWorkloadSelector::Reference(_))
        | (SessionAuthority::Explicit { .. }, SessionWorkloadSelector::OperatorPolicy(_)) => Ok(()),
        (authority, SessionWorkloadSelector::OperatorPolicy(_)) => {
            Err(AttestationClientError::Verification(format!(
                "portal TLS was verified under {} authority, which resolves the workload policy \
                 itself; an operator-supplied policy belongs to explicit verification only",
                authority.name()
            )))
        }
        (authority, SessionWorkloadSelector::Reference(_)) => {
            Err(AttestationClientError::Verification(format!(
                "portal TLS was verified under {} authority, which has no registry or pack to \
                 resolve a workload reference from; supply the policy instead",
                authority.name()
            )))
        }
    }
}

/// Fetch and verify the current portal session under the authority portal TLS
/// ran under.
///
/// The single entry point. There is no variant taking a bare
/// `TrustedWorkloadSessionPolicy` beside an optional chain client: a bare
/// policy carries no evidence of which authority produced it, which is how
/// chain-verified TLS could take an operator policy, and how explicit TLS could
/// take a policy lifted from an unrelated trust pack. The authority recorded on
/// the verified TLS context decides, and resolves its own policy.
pub async fn verify_current_session(
    verified_tls: &VerifiedPortalTls,
    host: &str,
    status_port: u16,
    workload: &SessionWorkloadSelector,
    required_binding: Option<BindingMode>,
) -> Result<VerifiedSession, AttestationClientError> {
    let prepared =
        prepare_current_session(verified_tls, host, status_port, workload, required_binding)
            .await?;
    tokio::task::spawn_blocking(move || prepared.verify())
        .await
        .map_err(|error| {
            session_error(format!(
                "current-session verification worker failed: {error}"
            ))
        })?
}

pub(crate) async fn prepare_current_session(
    verified_tls: &VerifiedPortalTls,
    host: &str,
    status_port: u16,
    workload: &SessionWorkloadSelector,
    required_binding: Option<BindingMode>,
) -> Result<PreparedCurrentSessionVerification, AttestationClientError> {
    let fetched =
        fetch_current_session(verified_tls, host, status_port, workload, required_binding).await?;
    let parsed = tokio::task::spawn_blocking(move || fetched.parse())
        .await
        .map_err(|error| {
            session_error(format!("session response JSON worker failed: {error}"))
        })??;
    parsed.prepare(verified_tls).await
}

pub(crate) async fn fetch_current_session(
    verified_tls: &VerifiedPortalTls,
    host: &str,
    status_port: u16,
    workload: &SessionWorkloadSelector,
    required_binding: Option<BindingMode>,
) -> Result<FetchedCurrentSessionVerification, AttestationClientError> {
    let context = verified_tls.session_verification.as_ref().ok_or_else(|| {
        AttestationClientError::Verification(
            "verified portal TLS context has no session verification inputs".to_string(),
        )
    })?;

    let (policy, binding) = resolve_session_workload_policy(
        &context.authority,
        workload,
        verified_tls.identity.base_image_id,
        required_binding,
    )
    .await?;

    fetch_current_session_bound(
        verified_tls,
        host,
        status_port,
        policy,
        required_binding,
        binding,
    )
    .await
}

/// Resolve workload policy without changing the platform verification authority.
pub(crate) async fn resolve_session_workload_policy(
    authority: &SessionAuthority,
    workload: &SessionWorkloadSelector,
    base_image_id: Option<[u8; 32]>,
    required_binding: Option<BindingMode>,
) -> Result<(TrustedWorkloadSessionPolicy, Option<TrustedSessionBinding>), AttestationClientError> {
    authority_accepts(authority, workload)?;
    if let SessionWorkloadSelector::LocalArchivePolicy(policy) = workload {
        if required_binding != Some(BindingMode::Local) {
            return Err(session_error(
                "archive workload policy requires a local session",
            ));
        }
        return Ok((policy.clone(), None));
    }
    let (policy, binding) = match (authority, workload) {
        (SessionAuthority::Chain(client), SessionWorkloadSelector::Reference(reference)) => (
            client
                .resolve_workload_policy(
                    &reference.to_string(),
                    base_image_id.ok_or_else(|| {
                        session_error("verified portal TLS identity has no base-image ID")
                    })?,
                )
                .await?,
            Some(client.trusted_session_binding()),
        ),
        (SessionAuthority::Packs { source, .. }, SessionWorkloadSelector::Reference(reference)) => {
            let pack = source
                .workload_pack()
                .map_err(|error| AttestationClientError::Verification(error.to_string()))?;
            (
                crate::pack::workload::packed_workload_policy(
                    pack,
                    reference,
                    base_image_id.ok_or_else(|| {
                        session_error("verified portal TLS identity has no base-image ID")
                    })?,
                )
                .map_err(|error| AttestationClientError::WorkloadPolicy(error.to_string()))?,
                None,
            )
        }
        (SessionAuthority::Explicit { .. }, SessionWorkloadSelector::OperatorPolicy(policy)) => {
            (policy.clone(), None)
        }
        _ => unreachable!("the pairing is checked above"),
    };

    Ok((policy, binding))
}

/// Verification with optional verifier-selected chain coordinates. A
/// chain-bound session is checked against them; a local-bound session ignores
/// them. Crate-private so callers cannot supply untrusted coordinates.
async fn fetch_current_session_bound(
    verified_tls: &VerifiedPortalTls,
    host: &str,
    status_port: u16,
    workload: TrustedWorkloadSessionPolicy,
    required_binding: Option<BindingMode>,
    trusted_binding: Option<TrustedSessionBinding>,
) -> Result<FetchedCurrentSessionVerification, AttestationClientError> {
    if verified_tls.manual_override.is_some() {
        return Err(session_error(
            "session verification is unavailable after a manual TLS certificate override",
        ));
    }
    let challenge = random_challenge()?;
    let challenge_text = URL_SAFE_NO_PAD.encode(challenge);
    let url = crate::portal::portal_url(
        host,
        status_port,
        &format!("/session/evidence-bundle?challenge={challenge_text}"),
    );
    let response = verified_tls
        .client
        .get(url)
        .send()
        .await
        .map_err(|error| session_error(format!("request evidence bundle: {error}")))?;
    let status = response.status();
    if !status.is_success() {
        let body = read_response_bytes_limited(
            response,
            MAX_PORTAL_ERROR_RESPONSE_BYTES,
            "portal session evidence error response",
        )
        .await
        .map(|body| String::from_utf8_lossy(&body).into_owned())
        .unwrap_or_else(|error| format!("<could not read response body: {error}>"));
        return Err(session_error(format!(
            "evidence bundle endpoint returned {status}: {body}"
        )));
    }
    let response_body = read_response_bytes_limited(
        response,
        MAX_SESSION_EVIDENCE_RESPONSE_BYTES,
        "portal session evidence response",
    )
    .await
    .map_err(session_error)?;
    Ok(FetchedCurrentSessionVerification {
        response_body,
        expected_challenge: challenge,
        workload,
        required_binding,
        trusted_binding,
    })
}

pub(crate) async fn committed_session_maa_keys(
    context: &PortalSessionVerificationContext,
    bundle: &SessionEvidenceBundle,
) -> Result<Vec<AzureMaaTrustKey>, AttestationClientError> {
    if bundle.platform.cloud != "azure" {
        return Ok(Vec::new());
    }
    let binding = azure_maa_binding_from_session_bundle(bundle).map_err(|detail| {
        session_error(format!("committed_session_maa_signature_invalid: {detail}"))
    })?;
    // The binding here is the *committed session's* token, not the TLS one, so
    // chain mode resolves that token's own kid and issuer rather than reusing
    // anything established during the TLS handshake.
    match &context.authority {
        SessionAuthority::Chain(client) => client
            .resolve_azure_maa_signing_key_from_binding(&binding)
            .await
            .map(|key| vec![key])
            .map_err(committed_session_maa_error),
        SessionAuthority::Explicit { .. } | SessionAuthority::Packs { .. } => {
            select_azure_maa_manual_trust_key(&binding, context.authority.azure_maa_keys())
                .map(|key| vec![key])
                .map_err(|detail| {
                    session_error(format!("committed_session_maa_signature_invalid: {detail}"))
                })
        }
    }
}

fn committed_session_maa_error(error: AttestationClientError) -> AttestationClientError {
    let code = match &error {
        AttestationClientError::AzureMaaKeyNotRegistered { .. } => {
            "committed_session_maa_key_not_registered"
        }
        AttestationClientError::AzureMaaKeyRevoked { .. } => "committed_session_maa_key_revoked",
        AttestationClientError::AzureMaaKeyExpired { .. } => "committed_session_maa_key_expired",
        AttestationClientError::AzureMaaIssuerMismatch { .. } => {
            "committed_session_maa_issuer_mismatch"
        }
        _ => "committed_session_maa_key_resolution_failed",
    };
    session_error(format!("{code}: {error}"))
}

pub(crate) fn enforce_required_binding(
    actual: BindingMode,
    required: Option<BindingMode>,
) -> Result<(), AttestationClientError> {
    if let Some(required) = required {
        if actual != required {
            return Err(session_error(format!(
                "expected {required:?} binding, got {actual:?}"
            )));
        }
    }
    Ok(())
}

fn build_session_trust(
    context: &PortalSessionVerificationContext,
    identity: &atakit_attestation::VerifiedTlsIdentity,
    expected_instance: Option<&atakit_attestation::GcpInstanceIdentity>,
    bundle: &SessionEvidenceBundle,
    workload: TrustedWorkloadSessionPolicy,
    committed_maa_keys: Vec<AzureMaaTrustKey>,
    binding: Option<TrustedSessionBinding>,
) -> Result<SessionTrust, AttestationClientError> {
    if context.platform.cloud != bundle.platform.cloud
        || context.platform.tee != bundle.platform.tee
        || context.platform.machine_type != bundle.platform.machine_type
    {
        return Err(session_error(format!(
            "session platform differs from the TLS-attested platform: TLS={}/{}/{} session={}/{}/{}",
            context.platform.cloud,
            context.platform.tee,
            context.platform.machine_type,
            bundle.platform.cloud,
            bundle.platform.tee,
            bundle.platform.machine_type,
        )));
    }

    verify_session_ak(identity.ak_fingerprint, bundle)?;
    let base_image_id = required_identity_id(identity.base_image_id, "base image")?;
    let platform_profile_id =
        required_identity_id(identity.platform_profile_id, "platform profile")?;
    let measurement_variant_id = required_identity_id(identity.variant_id, "measurement variant")?;
    build_session_trust_with_ids(
        context,
        bundle,
        workload,
        committed_maa_keys,
        binding,
        base_image_id,
        platform_profile_id,
        measurement_variant_id,
        expected_instance,
        if context.platform.cloud == "gcp" && context.platform.tee == "sev" {
            Some(
                identity
                    .gcp_instance
                    .as_ref()
                    .ok_or_else(|| session_error("missing TLS-attested Google AK leaf"))?
                    .ak_leaf_sha256,
            )
        } else {
            None
        },
    )
}

fn verify_session_ak(
    expected: Option<[u8; 32]>,
    bundle: &SessionEvidenceBundle,
) -> Result<(), AttestationClientError> {
    let fingerprint = atakit_attestation::session_ak_fingerprint(bundle).map_err(session_error)?;
    if expected != Some(fingerprint) {
        return Err(session_error(
            "session attestation key differs from the TLS-attested key",
        ));
    }
    Ok(())
}

/// Build session trust without a portal TLS identity.
///
/// The trusted measurement policy selects one profile by `cloud` and `tee`,
/// then one complete variant by machine type and PCR policy. This is candidate
/// selection only; full session verification authenticates the PCR values.
/// The submitted profile and variant IDs
/// never select policy; the full session verifier compares them with these
/// independently derived IDs afterwards.
pub(crate) fn build_supplied_session_trust(
    context: &PortalSessionVerificationContext,
    bundle: &SessionEvidenceBundle,
    workload: TrustedWorkloadSessionPolicy,
    committed_maa_keys: Vec<AzureMaaTrustKey>,
    binding: Option<TrustedSessionBinding>,
    base_image_id: [u8; 32],
    expected_instance: Option<&atakit_attestation::GcpInstanceIdentity>,
) -> Result<SessionTrust, AttestationClientError> {
    let (platform_profile_id, measurement_variant_id) =
        select_measurement_ids_for_platform(&context.measurement_policy, base_image_id, bundle)?;
    build_session_trust_with_ids(
        context,
        bundle,
        workload,
        committed_maa_keys,
        binding,
        base_image_id,
        platform_profile_id,
        measurement_variant_id,
        expected_instance,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_session_trust_with_ids(
    context: &PortalSessionVerificationContext,
    bundle: &SessionEvidenceBundle,
    workload: TrustedWorkloadSessionPolicy,
    committed_maa_keys: Vec<AzureMaaTrustKey>,
    binding: Option<TrustedSessionBinding>,
    base_image_id: [u8; 32],
    platform_profile_id: [u8; 32],
    measurement_variant_id: [u8; 32],
    expected_instance: Option<&atakit_attestation::GcpInstanceIdentity>,
    tls_ak_leaf_sha256: Option<[u8; 32]>,
) -> Result<SessionTrust, AttestationClientError> {
    let platform = match (bundle.platform.cloud.as_str(), bundle.platform.tee.as_str()) {
        ("gcp", "sev") => SessionPlatformTrust::GcpSev {
            gcp_ak_roots: certificate_trust(
                &context.trust_anchors.gcp_roots,
                &context.trust_anchors.gcp_root_hashes,
            ),
            expected_instance: expected_instance.cloned(),
            tls_ak_leaf_sha256,
        },
        ("gcp", "tdx") => SessionPlatformTrust::GcpTdx {
            gcp_ak_roots: certificate_trust(
                &context.trust_anchors.gcp_roots,
                &context.trust_anchors.gcp_root_hashes,
            ),
            dcap_collateral: context
                .intel_tdx_dcap_collateral
                .clone()
                .ok_or_else(|| session_error("session trust has no GCP TDX DCAP collateral"))?,
        },
        ("gcp", "sev-snp") => SessionPlatformTrust::GcpSnp {
            gcp_ak_roots: certificate_trust(
                &context.trust_anchors.gcp_roots,
                &context.trust_anchors.gcp_root_hashes,
            ),
            amd_ark_roots: certificate_trust(
                &context.trust_anchors.amd_ark_roots,
                &context.trust_anchors.amd_ark_root_hashes,
            ),
            amd_snp_collateral: context.amd_snp_collateral.clone().ok_or_else(|| {
                session_error("session trust has no GCP SNP verification collateral")
            })?,
        },
        ("azure", "tdx") => SessionPlatformTrust::AzureTdx {
            maa_signing_keys: committed_maa_keys,
            dcap_collateral: context
                .intel_tdx_dcap_collateral
                .clone()
                .ok_or_else(|| session_error("session trust has no Azure TDX DCAP collateral"))?,
        },
        ("azure", "sev-snp") => SessionPlatformTrust::AzureSnp {
            maa_signing_keys: committed_maa_keys,
            amd_ark_roots: certificate_trust(
                &context.trust_anchors.amd_ark_roots,
                &context.trust_anchors.amd_ark_root_hashes,
            ),
            amd_snp_collateral: context.amd_snp_collateral.clone().ok_or_else(|| {
                session_error("session trust has no Azure SNP verification collateral")
            })?,
        },
        ("aws", "sev-snp") => SessionPlatformTrust::AwsSnp {
            aws_nitro_roots: certificate_trust(
                &context.trust_anchors.aws_nitro_roots,
                &context.trust_anchors.aws_nitro_root_hashes,
            ),
            aws_document_maximum_age_seconds: context
                .trust_anchors
                .aws_document_maximum_age_seconds
                .ok_or_else(|| {
                    session_error("session trust has no AWS NitroTPM document maximum age")
                })?,
            aws_document_allowed_future_clock_difference_seconds: context
                .trust_anchors
                .aws_document_allowed_future_clock_difference_seconds
                .ok_or_else(|| {
                    session_error(
                        "session trust has no AWS NitroTPM allowed future clock difference",
                    )
                })?,
            amd_ark_roots: certificate_trust(
                &context.trust_anchors.amd_ark_roots,
                &context.trust_anchors.amd_ark_root_hashes,
            ),
            amd_snp_collateral: context.amd_snp_collateral.clone().ok_or_else(|| {
                session_error("session trust has no AWS SNP verification collateral")
            })?,
        },
        (cloud, tee) => {
            return Err(session_error(format!(
                "CLI session verification is not yet wired for cloud={cloud}, tee={tee}"
            )))
        }
    };

    Ok(SessionTrust {
        platform,
        policy: trusted_policy(
            context,
            bundle,
            workload,
            base_image_id,
            platform_profile_id,
            measurement_variant_id,
        )?,
        binding,
    })
}

fn select_measurement_ids_for_platform(
    policy: &MeasurementPolicy,
    base_image_id: [u8; 32],
    bundle: &SessionEvidenceBundle,
) -> Result<([u8; 32], [u8; 32]), AttestationClientError> {
    let body: BaseImageMeasurements = policy
        .pack
        .body(BASE_IMAGE_MEASUREMENT_PACK_SCHEMA)
        .map_err(|error| session_error(error.to_string()))?;
    let profiles = body
        .profiles
        .iter()
        .filter(|profile| {
            profile.cloud == bundle.platform.cloud && profile.tee == bundle.platform.tee
        })
        .collect::<Vec<_>>();
    let profile = match profiles.as_slice() {
        [profile] => *profile,
        [] => {
            return Err(session_error(format!(
                "trusted measurement policy has no profile for cloud={} tee={}",
                bundle.platform.cloud, bundle.platform.tee
            )))
        }
        profiles => {
            return Err(session_error(format!(
                "trusted measurement policy has ambiguous profiles for cloud={} tee={}: {}",
                bundle.platform.cloud,
                bundle.platform.tee,
                profiles
                    .iter()
                    .map(|profile| profile.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )))
        }
    };
    let expected_profile_id =
        atakit_cvm_encoding::platform_profile_id(base_image_id, &profile.name);
    let declared_profile_id = decode_hex_32(&profile.id)?;
    if declared_profile_id != expected_profile_id {
        return Err(session_error(format!(
            "trusted measurement profile {} has id {}, expected 0x{}",
            profile.name,
            profile.id,
            hex::encode(expected_profile_id)
        )));
    }

    // These values select a candidate only. build_supplied_session_trust is
    // followed by full session verification, which authenticates this exact
    // PCR set and compares the submitted IDs to the independently derived IDs.
    let pcrs = bundle
        .pcr_values
        .iter()
        .map(|pcr| atakit_attestation::PcrEvidence {
            index: pcr.index,
            sha256: pcr.sha256.clone(),
            sha384: pcr.sha384.clone(),
        })
        .collect::<Vec<_>>();
    let events = bundle
        .event_log_hashes
        .iter()
        .map(|event| atakit_attestation::PcrEventHashes {
            pcr_index: event.pcr_index,
            sha256: event.sha256.clone(),
            sha384: event.sha384.clone(),
        })
        .collect::<Vec<_>>();
    let variant = atakit_attestation::select_measurement_variant(
        profile,
        &bundle.platform.machine_type,
        &pcrs,
        &events,
        bundle.tpm_quote.pcr0_startup_locality,
    )
    .map_err(session_error)?;
    let expected_variant_id = atakit_cvm_encoding::variant_id(expected_profile_id, &variant.name);
    let declared_variant_id = decode_hex_32(&variant.id)?;
    if declared_variant_id != expected_variant_id {
        return Err(session_error(format!(
            "trusted measurement variant {} has id {}, expected 0x{}",
            variant.name,
            variant.id,
            hex::encode(expected_variant_id)
        )));
    }
    Ok((expected_profile_id, expected_variant_id))
}

fn trusted_policy(
    context: &PortalSessionVerificationContext,
    bundle: &SessionEvidenceBundle,
    workload: TrustedWorkloadSessionPolicy,
    base_image_id: [u8; 32],
    platform_profile_id: [u8; 32],
    measurement_variant_id: [u8; 32],
) -> Result<TrustedSessionPolicy, AttestationClientError> {
    let profile = select_profile(&context.measurement_policy, platform_profile_id)?;
    let profile = &profile;
    let variant = select_variant(
        profile,
        measurement_variant_id,
        &bundle.platform.machine_type,
    )?;

    // Validate the same base-image policy invariants as portal TLS
    // verification before adding the separate workload policy. Checking only
    // the combined policy would let a workload PCR rule hide an empty
    // base-image policy.
    let effective_pcrs256 = effective_pcr_specs256(profile, variant)?;
    let effective_pcrs384 = effective_pcr_specs384(profile, variant)?;
    validate_base_image_pcr_banks(
        &bundle.platform.cloud,
        profile.pcr_bank_selection,
        effective_pcrs256.is_empty(),
        effective_pcrs384.is_empty(),
    )?;

    let invariant_pcr_policy = policy_block(
        profile
            .invariant_pcrs256
            .iter()
            .map(measurement_pcr_spec256)
            .collect(),
        profile
            .invariant_pcrs384
            .iter()
            .map(measurement_pcr_spec384)
            .collect(),
    );
    let variant_pcr_policy = policy_block(
        variant
            .variant_pcrs256
            .iter()
            .map(measurement_pcr_spec256)
            .collect(),
        variant
            .variant_pcrs384
            .iter()
            .map(measurement_pcr_spec384)
            .collect(),
    );
    let workload_pcr_policy = policy_block(workload.pcr_specs256, workload.pcr_specs384);

    Ok(TrustedSessionPolicy {
        workload_id: workload.workload_id,
        base_image_id,
        platform_profile_id,
        measurement_variant_id,
        pcr_bank_selection: profile.pcr_bank_selection,
        invariant_pcr_policy,
        variant_pcr_policy,
        workload_pcr_policy,
        provider_pcr_policy: SessionPcrPolicyBlock::default(),
        effective_attributes: effective_attributes(profile, variant)?,
        attribute_requirements: workload.attribute_requirements,
        amd_snp_security_policies: context.trust_anchors.amd_snp_security_policies.clone(),
    })
}

fn validate_base_image_pcr_banks(
    cloud: &str,
    selection: PcrBankSelection,
    sha256_is_empty: bool,
    sha384_is_empty: bool,
) -> Result<(), AttestationClientError> {
    match (cloud, selection) {
        ("aws", PcrBankSelection::Sha256) => {
            return Err(session_error("AWS pcrBankSelection must include SHA-384"))
        }
        ("gcp", PcrBankSelection::Sha384) => {
            return Err(session_error("GCP pcrBankSelection must include SHA-256"))
        }
        _ => {}
    }
    if matches!(
        selection,
        PcrBankSelection::Sha256 | PcrBankSelection::Sha256AndSha384
    ) && sha256_is_empty
    {
        return Err(session_error(
            "selected SHA-256 profile/variant has no PCR specs",
        ));
    }
    if matches!(
        selection,
        PcrBankSelection::Sha384 | PcrBankSelection::Sha256AndSha384
    ) && sha384_is_empty
    {
        return Err(session_error(
            "selected SHA-384 profile/variant has no PCR specs",
        ));
    }
    Ok(())
}

fn measurement_pcr_spec256(spec: &atakit_attestation::PcrSpec256) -> SessionPcrPolicy {
    SessionPcrPolicy {
        pcr_index: spec.pcr_index,
        comparison: spec.comparison.clone(),
    }
}

fn measurement_pcr_spec384(spec: &atakit_attestation::PcrSpec384) -> SessionPcrPolicy384 {
    SessionPcrPolicy384 {
        pcr_index: spec.pcr_index,
        comparison: spec.comparison.clone(),
    }
}

fn policy_block(
    pcr_specs256: Vec<SessionPcrPolicy>,
    pcr_specs384: Vec<SessionPcrPolicy384>,
) -> SessionPcrPolicyBlock {
    SessionPcrPolicyBlock {
        pcr_specs256,
        pcr_specs384,
    }
}

fn required_identity_id(
    value: Option<[u8; 32]>,
    label: &str,
) -> Result<[u8; 32], AttestationClientError> {
    value.ok_or_else(|| session_error(format!("TLS verification did not select a {label} ID")))
}

/// The pack body is owned, so the selected profile is returned by value rather
/// than borrowed from a temporary.
fn select_profile(
    policy: &MeasurementPolicy,
    expected_id: [u8; 32],
) -> Result<MeasurementProfile, AttestationClientError> {
    let body: atakit_attestation::BaseImageMeasurements = policy
        .pack
        .body(atakit_attestation::BASE_IMAGE_MEASUREMENT_PACK_SCHEMA)
        .map_err(|e| AttestationClientError::Rpc(e.to_string()))?;
    let mut matches = body
        .profiles
        .into_iter()
        .filter(|profile| decode_hex_32(&profile.id).ok() == Some(expected_id))
        .collect::<Vec<_>>();
    match matches.len() {
        1 => Ok(matches.remove(0)),
        0 => Err(session_error(
            "signed measurement policy has no TLS-selected profile",
        )),
        _ => Err(session_error(
            "signed measurement policy has duplicate TLS-selected profiles",
        )),
    }
}

fn select_variant<'a>(
    profile: &'a MeasurementProfile,
    expected_id: [u8; 32],
    machine_type: &str,
) -> Result<&'a MeasurementVariant, AttestationClientError> {
    let matches = profile
        .variants
        .iter()
        .filter(|variant| {
            decode_hex_32(&variant.id).ok() == Some(expected_id)
                && variant
                    .machine_types
                    .iter()
                    .any(|value| value == machine_type)
        })
        .collect::<Vec<_>>();
    match matches.as_slice() {
        [variant] => Ok(*variant),
        [] => Err(session_error(format!(
            "signed measurement policy has no TLS-selected variant for machine type {machine_type}"
        ))),
        _ => Err(session_error(
            "signed measurement policy has duplicate TLS-selected variants",
        )),
    }
}

fn effective_pcr_specs256(
    profile: &MeasurementProfile,
    variant: &MeasurementVariant,
) -> Result<Vec<SessionPcrPolicy>, AttestationClientError> {
    let mut specs = BTreeMap::new();
    for spec in &profile.invariant_pcrs256 {
        if specs.insert(spec.pcr_index, spec).is_some() {
            return Err(session_error(format!(
                "duplicate PCR {} in profile {}",
                spec.pcr_index, profile.name
            )));
        }
    }
    let mut overrides = BTreeSet::new();
    for spec in &variant.variant_pcrs256 {
        if !overrides.insert(spec.pcr_index) {
            return Err(session_error(format!(
                "duplicate PCR {} in variant {}",
                spec.pcr_index, variant.name
            )));
        }
        // A profile invariant always holds. `variant_pcrs256` is a historical field name: its
        // entries must be disjoint from `profile.invariant_pcrs256`. Overwriting here would accept a
        // committed session that on-chain registration rejects
        // (SessionRegistry.PcrVariantOverridesInvariant).
        if specs.contains_key(&spec.pcr_index) {
            return Err(session_error(format!(
                "variant {} pins PCR {} that profile {} declares invariant; \
                 profile invariants always hold and cannot be overridden",
                variant.name, spec.pcr_index, profile.name
            )));
        }
        specs.insert(spec.pcr_index, spec);
    }
    Ok(specs
        .into_values()
        .map(|spec| SessionPcrPolicy {
            pcr_index: spec.pcr_index,
            comparison: spec.comparison.clone(),
        })
        .collect())
}

fn effective_pcr_specs384(
    profile: &MeasurementProfile,
    variant: &MeasurementVariant,
) -> Result<Vec<SessionPcrPolicy384>, AttestationClientError> {
    let mut specs = BTreeMap::new();
    for spec in &profile.invariant_pcrs384 {
        if specs.insert(spec.pcr_index, spec).is_some() {
            return Err(session_error(format!(
                "duplicate SHA-384 PCR {} in profile {}",
                spec.pcr_index, profile.name
            )));
        }
    }
    let mut variant_indexes = BTreeSet::new();
    for spec in &variant.variant_pcrs384 {
        if !variant_indexes.insert(spec.pcr_index) {
            return Err(session_error(format!(
                "duplicate SHA-384 PCR {} in variant {}",
                spec.pcr_index, variant.name
            )));
        }
        if specs.contains_key(&spec.pcr_index) {
            return Err(session_error(format!(
                "variant {} pins SHA-384 PCR {} that profile {} declares invariant",
                variant.name, spec.pcr_index, profile.name
            )));
        }
        specs.insert(spec.pcr_index, spec);
    }
    Ok(specs
        .into_values()
        .map(|spec| SessionPcrPolicy384 {
            pcr_index: spec.pcr_index,
            comparison: spec.comparison.clone(),
        })
        .collect())
}

fn effective_attributes(
    profile: &MeasurementProfile,
    variant: &MeasurementVariant,
) -> Result<Vec<SessionAttribute>, AttestationClientError> {
    let profile = parse_attributes(&profile.attributes, "profile")?;
    let variant = parse_attributes(&variant.attributes, "variant")?;
    let variant_keys = variant.iter().map(|item| item.key).collect::<BTreeSet<_>>();
    Ok(profile
        .into_iter()
        .filter(|item| !variant_keys.contains(&item.key))
        .chain(variant)
        .collect())
}

fn parse_attributes(
    values: &[serde_json::Value],
    owner: &str,
) -> Result<Vec<SessionAttribute>, AttestationClientError> {
    let mut out = Vec::with_capacity(values.len());
    let mut keys = BTreeSet::new();
    for value in values {
        let item = if let Some(name) = value.get("name").and_then(serde_json::Value::as_str) {
            use atakit_core::tee_attributes::{
                ReservedAttributeValueKind, VerifiedTeeAttribute, PLATFORM_PROFILES_ALLOWED,
                TEE_ATTRIBUTE_NAMESPACE,
            };
            if atakit_core::tee_attributes::amd_sev_snp_tcb_minimum_cpuid(name).is_some() {
                let packed = value
                    .get("value")
                    .and_then(serde_json::Value::as_str)
                    .and_then(atakit_core::tee_attributes::parse_bytes32_hex)
                    .filter(atakit_core::tee_attributes::valid_amd_sev_snp_tcb)
                    .ok_or_else(|| {
                        session_error(format!(
                            "{owner} CPUID-specific AMD SEV-SNP TCB minimum {name} is invalid"
                        ))
                    })?;
                SessionAttribute {
                    key: atakit_core::tee_attributes::attribute_key(name),
                    value: packed,
                }
            } else {
                match VerifiedTeeAttribute::from_name(name) {
                    Some(attribute)
                        if attribute.value_kind() == ReservedAttributeValueKind::Boolean =>
                    {
                        let enabled = value
                        .get("value")
                        .and_then(serde_json::Value::as_bool)
                        .ok_or_else(|| {
                            session_error(format!(
                                "{owner} readable reserved attribute {name} is missing Boolean value"
                            ))
                        })?;
                        SessionAttribute {
                            key: attribute.key(),
                            value: atakit_core::tee_attributes::bool_value(enabled),
                        }
                    }
                    Some(VerifiedTeeAttribute::IntelTdxTcbStatusAllowed) => {
                        let names = value
                        .get("value")
                        .and_then(serde_json::Value::as_array)
                        .ok_or_else(|| {
                            session_error(format!(
                                "{owner} readable reserved attribute {name} value must be a status-name array"
                            ))
                        })?
                        .iter()
                        .map(|value| {
                            value.as_str().ok_or_else(|| {
                                session_error(format!(
                                    "{owner} readable reserved attribute {name} status names must be strings"
                                ))
                            })
                        })
                        .collect::<Result<Vec<_>, _>>()?;
                        let mask = atakit_core::tee_attributes::tdx_tcb_status_mask(names)
                        .ok_or_else(|| {
                            session_error(format!(
                                "{owner} readable reserved attribute {name} must contain unique supported status names and include ok"
                            ))
                        })?;
                        SessionAttribute {
                            key: atakit_core::tee_attributes::INTEL_TDX_TCB_STATUS_ALLOWED_KEY,
                            value: atakit_core::tee_attributes::u16_value(mask),
                        }
                    }
                    Some(attribute) => {
                        let packed = value
                        .get("value")
                        .and_then(serde_json::Value::as_str)
                        .and_then(atakit_core::tee_attributes::parse_bytes32_hex)
                        .ok_or_else(|| {
                            session_error(format!(
                                "{owner} readable reserved attribute {name} value must be a 0x-prefixed bytes32 string"
                            ))
                        })?;
                        let valid = match attribute.value_kind() {
                            ReservedAttributeValueKind::AmdSevSnpTcb => {
                                atakit_core::tee_attributes::valid_amd_sev_snp_tcb(&packed)
                            }
                            ReservedAttributeValueKind::AmdSevSnpPlatformInfoPolicy => {
                                atakit_core::tee_attributes::valid_amd_sev_snp_platform_info_policy(
                                    &packed,
                                )
                            }
                            _ => unreachable!("Boolean and Intel TDX TCB values handled above"),
                        };
                        if !valid {
                            return Err(session_error(format!(
                                "{owner} readable reserved attribute {name} value is invalid"
                            )));
                        }
                        SessionAttribute {
                            key: attribute.key(),
                            value: packed,
                        }
                    }
                    None if name.starts_with(TEE_ATTRIBUTE_NAMESPACE)
                        && name != PLATFORM_PROFILES_ALLOWED =>
                    {
                        return Err(session_error(format!(
                            "{owner} attribute has unknown reserved name {name}"
                        )));
                    }
                    None => {
                        let string_value = value
                            .get("value")
                            .and_then(serde_json::Value::as_str)
                            .ok_or_else(|| {
                            session_error(format!(
                                "{owner} custom readable attribute {name} value must be a string"
                            ))
                        })?;
                        SessionAttribute {
                            key: atakit_core::tee_attributes::attribute_key(name),
                            value: atakit_core::tee_attributes::attribute_string_value(
                                string_value,
                            ),
                        }
                    }
                }
            }
        } else {
            let key = value
                .get("key")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| session_error(format!("{owner} attribute is missing string key")))?;
            let item = SessionAttribute {
                key: decode_hex_32(key)?,
                value: decode_hex_32(
                    value
                        .get("value")
                        .and_then(serde_json::Value::as_str)
                        .ok_or_else(|| {
                            session_error(format!("{owner} attribute is missing string value"))
                        })?,
                )?,
            };
            if let Some(attribute) =
                atakit_core::tee_attributes::VerifiedTeeAttribute::from_key(&item.key)
            {
                use atakit_core::tee_attributes::ReservedAttributeValueKind;
                match attribute.value_kind() {
                    ReservedAttributeValueKind::Boolean
                        if item.value != atakit_core::tee_attributes::ATTRIBUTE_FALSE
                            && item.value != atakit_core::tee_attributes::ATTRIBUTE_TRUE =>
                    {
                        return Err(session_error(format!(
                            "{owner} reserved Boolean attribute {} has invalid value",
                            attribute.name()
                        )));
                    }
                    ReservedAttributeValueKind::IntelTdxTcbStatusMask => {
                        let mask = u16::from_be_bytes([item.value[30], item.value[31]]);
                        if item.value[..30].iter().any(|byte| *byte != 0)
                            || atakit_core::tee_attributes::tdx_tcb_status_names(mask).is_none()
                        {
                            return Err(session_error(format!(
                                "{owner} Intel TDX TCB status mask is invalid"
                            )));
                        }
                    }
                    ReservedAttributeValueKind::AmdSevSnpTcb
                        if !atakit_core::tee_attributes::valid_amd_sev_snp_tcb(&item.value) =>
                    {
                        return Err(session_error(format!(
                            "{owner} AMD SEV-SNP TCB minimum is invalid"
                        )));
                    }
                    ReservedAttributeValueKind::AmdSevSnpPlatformInfoPolicy
                        if !atakit_core::tee_attributes::valid_amd_sev_snp_platform_info_policy(
                            &item.value,
                        ) =>
                    {
                        return Err(session_error(format!(
                            "{owner} AMD SEV-SNP PLATFORM_INFO policy is invalid"
                        )));
                    }
                    _ => {}
                }
            }
            item
        };
        if !keys.insert(item.key) {
            return Err(session_error(format!(
                "{owner} attributes contain a duplicate key 0x{}",
                hex::encode(item.key)
            )));
        }
        out.push(item);
    }
    Ok(out)
}

fn certificate_trust(certificates: &[Vec<u8>], hashes: &[[u8; 32]]) -> CertificateTrust {
    CertificateTrust {
        certificates: certificates.to_vec(),
        hashes: hashes.to_vec(),
    }
}

fn decode_hex_32(value: &str) -> Result<[u8; 32], AttestationClientError> {
    let raw = value.strip_prefix("0x").unwrap_or(value);
    let bytes = hex::decode(raw)
        .map_err(|error| session_error(format!("invalid bytes32 hex {value:?}: {error}")))?;
    bytes.try_into().map_err(|bytes: Vec<u8>| {
        session_error(format!("expected 32-byte hex, got {} bytes", bytes.len()))
    })
}

fn session_error(message: impl Into<String>) -> AttestationClientError {
    AttestationClientError::Verification(message.into())
}

pub(crate) fn random_challenge() -> Result<[u8; 32], AttestationClientError> {
    let mut challenge = [0u8; 32];
    let mut source = std::fs::File::open("/dev/urandom")
        .map_err(|error| AttestationClientError::Challenge(error.to_string()))?;
    source
        .read_exact(&mut challenge)
        .map_err(|error| AttestationClientError::Challenge(error.to_string()))?;
    Ok(challenge)
}

#[cfg(test)]
mod tests {
    use super::*;
    use atakit_attestation::{MeasurementPack, PcrBankSelection, PcrSpec256, Subject};
    use atakit_cvm_encoding::pcr_comparison::{
        encode_dynamic256, encode_static256, DYNAMIC_SUBSEQUENCE,
    };

    fn dynamic_subsequence_comparison(value: [u8; 32]) -> String {
        format!(
            "0x{}",
            hex::encode(encode_dynamic256(DYNAMIC_SUBSEQUENCE, vec![value]).unwrap())
        )
    }

    fn static_comparison(value: [u8; 32]) -> String {
        format!("0x{}", hex::encode(encode_static256(value)))
    }

    #[test]
    fn portal_session_response_limits_reject_the_first_excess_byte() {
        for (maximum, label) in [
            (
                MAX_SESSION_EVIDENCE_RESPONSE_BYTES,
                "portal session evidence response",
            ),
            (
                MAX_PORTAL_ERROR_RESPONSE_BYTES,
                "portal session evidence error response",
            ),
        ] {
            let mut body = vec![0; maximum];
            let error = crate::http::append_response_chunk_limited(&mut body, &[0], maximum, label)
                .expect_err("the first byte over the response limit must fail");
            assert_eq!(body.len(), maximum);
            assert!(error.contains(&format!("{maximum}-byte limit")), "{error}");
        }
    }

    #[test]
    fn portal_session_response_uses_the_bounded_typed_bundle_parser() {
        let mut bundle =
            serde_json::to_value(bundle_for_platform("gcp", "sev-snp", "n2d-standard-4"))
                .expect("serialize test bundle");
        bundle["event_log_hashes"] = serde_json::json!([{
            "pcr_index": 10,
            "sha256": [""],
            "sha384": []
        }]);
        let response_body = serde_json::to_vec(&serde_json::json!({
            "evidence_bundle": bundle,
            "request_binding": {
                "challenge": URL_SAFE_NO_PAD.encode([0x55; 32]),
                "signature": "0x"
            }
        }))
        .expect("serialize portal response");
        let fetched = FetchedCurrentSessionVerification {
            response_body,
            expected_challenge: [0x55; 32],
            workload: TrustedWorkloadSessionPolicy {
                workload_id: [0; 32],
                pcr_specs256: Vec::new(),
                pcr_specs384: Vec::new(),
                attribute_requirements: Vec::new(),
            },
            required_binding: None,
            trusted_binding: None,
        };

        let error = fetched
            .parse()
            .expect_err("the bounded parser must reject an empty event hash");
        assert!(
            error
                .to_string()
                .contains("event hash must be 0x-prefixed and encode exactly 32 bytes"),
            "{error}"
        );
    }

    fn profile() -> MeasurementProfile {
        MeasurementProfile {
            name: "gcp-tdx".into(),
            id: format!("0x{}", "11".repeat(32)),
            cloud: "gcp".into(),
            tee: "tdx".into(),
            pcr_bank_selection: PcrBankSelection::Sha256,
            invariant_pcrs256: vec![PcrSpec256 {
                pcr_index: 4,
                comparison: dynamic_subsequence_comparison([0xaa; 32]),
            }],
            variants: vec![MeasurementVariant {
                name: "c3-standard-4".into(),
                id: format!("0x{}", "22".repeat(32)),
                machine_types: vec!["c3-standard-4".into()],
                variant_pcrs256: Vec::new(),
                variant_pcrs384: Vec::new(),
                attributes: Vec::new(),
            }],
            invariant_pcrs384: Vec::new(),
            attributes: Vec::new(),
        }
    }

    fn bundle_for_platform(cloud: &str, tee: &str, machine_type: &str) -> SessionEvidenceBundle {
        serde_json::from_value(serde_json::json!({
            "format": 3,
        "gpu_attestation": null,
        "provider_binding": null,
            "binding": {
                "mode": "local",
                "chain_id": 0,
                "registry": format!("0x{}", "00".repeat(20)),
                "owner_nonce": format!("0x{}", "00".repeat(32)),
                "qualifying_data": format!("0x{}", "00".repeat(32))
            },
            "platform": {
                "cloud": cloud,
                "cloud_provenance": {
                    "source": "dmi",
                    "detection": {
                        "dmi": {
                            "sys_vendor": null,
                            "product_name": null,
                            "bios_vendor": null,
                            "detected_cloud": cloud
                        },
                        "metadata": {
                            "gcp": {
                                "attempted": false,
                                "matched": false,
                                "http_status": null,
                                "response_headers": {},
                                "response_body": null,
                                "error": null
                            },
                            "azure": {
                                "attempted": false,
                                "matched": false,
                                "http_status": null,
                                "response_headers": {},
                                "response_body": null,
                                "error": null
                            },
                            "aws": {
                                "attempted": false,
                                "matched": false,
                                "http_status": null,
                                "response_headers": {},
                                "response_body": null,
                                "error": null
                            },
                            "detected_cloud": "unknown",
                            "conflict": false
                        }
                    },
                    "user_provided": null
                },
                "attestation_mode": "hardware",
                "tee": tee,
                "machine_type": machine_type
            },
            "tee_evidence": {"kind": "test", "report": "", "auxiliary": null},
            "ak_evidence": {"kind": "test", "ak_public": "", "collateral": ""},
            "tpm_quote": {
                "tpms_attest": "",
                "tpm_signature": "",
                "signature_hash": format!("0x{}", "00".repeat(32)),
                "pcr0_startup_locality": 0
            },
            "tpm_certify": {"tpms_attest": "", "tpm_signature": "", "tpmt_public": ""},
            "pcr_values": [],
            "event_log_hashes": [],
            "session_key": {"type_id": 3, "bytes": "0x", "fingerprint": "0x"},
            "session_key_delegation": {
                "tpm_signing_key": {"type_id": 2, "bytes": "0x", "fingerprint": "0x"},
                "digest": "0x",
                "signature": "0x",
                "session_key_possession_signature": "0x"
            },
            "session_id": format!("0x{}", "00".repeat(32)),
            "policy": {
                "workload_id": format!("0x{}", "00".repeat(32)),
                "base_image_id": format!("0x{}", "00".repeat(32)),
                "platform_profile_id": format!("0x{}", "ff".repeat(32)),
                "measurement_variant_id": format!("0x{}", "ee".repeat(32)),
                "pcr_bank_selection": "sha256",
                "invariant_pcr_policy": {"pcr_specs256": [], "pcr_specs384": []},
                "variant_pcr_policy": {"pcr_specs256": [], "pcr_specs384": []},
                "workload_pcr_policy": {"pcr_specs256": [], "pcr_specs384": []},
                "provider_pcr_policy": {"pcr_specs256": [], "pcr_specs384": []}
            },
            "owner": {"fingerprint": format!("0x{}", "00".repeat(32)), "contract_authorization": null}
        }))
        .unwrap()
    }

    #[test]
    fn live_attestation_key_continuity_on_all_six_platforms() {
        use alloy::{primitives::Bytes, sol_types::SolValue};
        let gcp: serde_json::Value = serde_json::from_str(include_str!(
            "../../testdata/supplied-session-bundle-gcp-snp.json"
        ))
        .unwrap();
        let hcl = serde_json::to_vec(&serde_json::json!({
            "keys": [{
                "kid": "HCLAkPub",
                "kty": "RSA",
                "n": URL_SAFE_NO_PAD.encode([0x81u8; 256]),
                "e": URL_SAFE_NO_PAD.encode([0x01u8, 0x00, 0x01]),
            }]
        }))
        .unwrap();
        let collateral = (
            Bytes::from_static(b"synthetic.azure.jwt"),
            Bytes::from(hcl.clone()),
        )
            .abi_encode_params();
        for (cloud, tee) in [
            ("gcp", "tdx"),
            ("gcp", "sev"),
            ("gcp", "sev-snp"),
            ("azure", "tdx"),
            ("azure", "sev-snp"),
            ("aws", "sev-snp"),
        ] {
            let mut bundle = bundle_for_platform(cloud, tee, "test");
            if cloud == "azure" {
                bundle.tee_evidence.auxiliary = Some(URL_SAFE_NO_PAD.encode(&hcl));
                bundle.ak_evidence.kind = "azure_maa_jwt".into();
                bundle.ak_evidence.collateral = URL_SAFE_NO_PAD.encode(&collateral);
            } else {
                bundle.ak_evidence.ak_public = gcp["evidence_bundle"]["ak_evidence"]["ak_public"]
                    .as_str()
                    .unwrap()
                    .into();
            }
            let mut expected = atakit_attestation::session_ak_fingerprint(&bundle).unwrap();
            verify_session_ak(Some(expected), &bundle).unwrap();
            expected[0] ^= 1;
            assert!(
                verify_session_ak(Some(expected), &bundle).is_err(),
                "{cloud}/{tee}"
            );
            assert!(verify_session_ak(None, &bundle).is_err());
        }
    }

    #[test]
    fn supplied_bundle_policy_selection_ignores_submitted_profile_and_variant_ids() {
        let base_image_id = [0x33; 32];
        let mut profile = profile();
        let expected_profile_id =
            atakit_cvm_encoding::platform_profile_id(base_image_id, &profile.name);
        profile.id = format!("0x{}", hex::encode(expected_profile_id));
        let expected_variant_id =
            atakit_cvm_encoding::variant_id(expected_profile_id, &profile.variants[0].name);
        profile.variants[0].id = format!("0x{}", hex::encode(expected_variant_id));
        let policy = MeasurementPolicy {
            source: "test".into(),
            pack: MeasurementPack {
                schema: atakit_attestation::BASE_IMAGE_MEASUREMENT_PACK_SCHEMA.into(),
                revision: 1,
                published_at: 1_786_000_000,
                subject: Subject {
                    publisher: format!("0x{}", "aa".repeat(32)),
                    name: "automata-linux".into(),
                    version: "v1".into(),
                    id: format!("0x{}", hex::encode(base_image_id)),
                    uri: None,
                    archive_sha256: None,
                },
                measurements: serde_json::to_value(BaseImageMeasurements {
                    profiles: vec![profile],
                })
                .unwrap(),
            },
        };
        let bundle = bundle_for_platform("gcp", "tdx", "c3-standard-4");

        let selected = select_measurement_ids_for_platform(&policy, base_image_id, &bundle)
            .expect("trusted policy selects by platform, not submitted IDs");

        assert_eq!(selected, (expected_profile_id, expected_variant_id));
        assert_ne!(
            bundle.policy.platform_profile_id,
            profile_id_text(selected.0)
        );
        assert_ne!(
            bundle.policy.measurement_variant_id,
            profile_id_text(selected.1)
        );

        // A supplied session can select a firmware alternative by its complete
        // PCR values, while its claimed IDs remain unable to select policy.
        let mut alternatives = policy.clone();
        let mut body: BaseImageMeasurements = alternatives
            .pack
            .body(BASE_IMAGE_MEASUREMENT_PACK_SCHEMA)
            .unwrap();
        let first = &mut body.profiles[0].variants[0];
        first.variant_pcrs256 = vec![PcrSpec256 {
            pcr_index: 0,
            comparison: format!(
                "0x{}",
                hex::encode(atakit_cvm_encoding::pcr_comparison::encode_static256(
                    [1; 32]
                ))
            ),
        }];
        let mut second = first.clone();
        second.name = "other-firmware".into();
        second.id = profile_id_text(atakit_cvm_encoding::variant_id(
            expected_profile_id,
            &second.name,
        ));
        second.variant_pcrs256[0].comparison = format!(
            "0x{}",
            hex::encode(atakit_cvm_encoding::pcr_comparison::encode_static256(
                [2; 32]
            ))
        );
        let second_id = decode_hex_32(&second.id).unwrap();
        body.profiles[0].variants.push(second);
        body.profiles[0].invariant_pcrs256.clear();
        body.profiles[0].invariant_pcrs384.clear();
        body.profiles[0].pcr_bank_selection = PcrBankSelection::Sha256;
        alternatives.pack.measurements = serde_json::to_value(body).unwrap();
        let mut bundle = bundle;
        bundle.pcr_values = vec![atakit_attestation::SessionPcrValue {
            index: 0,
            sha256: Some(profile_id_text([2; 32])),
            sha384: None,
        }];
        assert_eq!(
            select_measurement_ids_for_platform(&alternatives, base_image_id, &bundle).unwrap(),
            (expected_profile_id, second_id)
        );
        bundle.pcr_values[0].sha256 = Some(profile_id_text([9; 32]));
        assert!(
            select_measurement_ids_for_platform(&alternatives, base_image_id, &bundle).is_err()
        );
    }

    fn profile_id_text(id: [u8; 32]) -> String {
        format!("0x{}", hex::encode(id))
    }

    #[test]
    fn supplied_bundle_rejects_empty_base_image_policy_even_with_a_workload_rule() {
        let base_image_id = [0x33; 32];
        let mut profile = profile();
        profile.invariant_pcrs256.clear();
        let profile_id = atakit_cvm_encoding::platform_profile_id(base_image_id, &profile.name);
        profile.id = profile_id_text(profile_id);
        let variant_id = atakit_cvm_encoding::variant_id(profile_id, &profile.variants[0].name);
        profile.variants[0].id = profile_id_text(variant_id);
        let measurement_policy = MeasurementPolicy {
            source: "test".into(),
            pack: MeasurementPack {
                schema: atakit_attestation::BASE_IMAGE_MEASUREMENT_PACK_SCHEMA.into(),
                revision: 1,
                published_at: 1_786_000_000,
                subject: Subject {
                    publisher: format!("0x{}", "aa".repeat(32)),
                    name: "automata-linux".into(),
                    version: "v1".into(),
                    id: profile_id_text(base_image_id),
                    uri: None,
                    archive_sha256: None,
                },
                measurements: serde_json::to_value(BaseImageMeasurements {
                    profiles: vec![profile],
                })
                .unwrap(),
            },
        };
        let bundle = bundle_for_platform("gcp", "tdx", "c3-standard-4");
        let context = PortalSessionVerificationContext {
            platform: PlatformEvidence {
                cloud: "gcp".into(),
                tee: "tdx".into(),
                machine_type: "c3-standard-4".into(),
            },
            measurement_policy,
            trust_anchors: TrustAnchors::default(),
            authority: SessionAuthority::Explicit {
                azure_maa_keys: Vec::new(),
            },
            amd_snp_collateral: None,
            intel_tdx_dcap_collateral: None,
        };
        let workload = TrustedWorkloadSessionPolicy {
            workload_id: [0x44; 32],
            pcr_specs256: vec![SessionPcrPolicy {
                pcr_index: 23,
                comparison: static_comparison([0x55; 32]),
            }],
            pcr_specs384: Vec::new(),
            attribute_requirements: Vec::new(),
        };

        let error = trusted_policy(
            &context,
            &bundle,
            workload,
            base_image_id,
            profile_id,
            variant_id,
        )
        .expect_err("a workload rule must not hide an empty base-image policy");

        assert!(
            error
                .to_string()
                .contains("selected SHA-256 profile/variant has no PCR specs"),
            "got: {error}"
        );
    }

    #[test]
    fn supplied_bundle_enforces_platform_pcr_bank_requirements() {
        for (cloud, selection, message) in [
            (
                "aws",
                PcrBankSelection::Sha256,
                "AWS pcrBankSelection must include SHA-384",
            ),
            (
                "gcp",
                PcrBankSelection::Sha384,
                "GCP pcrBankSelection must include SHA-256",
            ),
        ] {
            let error = validate_base_image_pcr_banks(cloud, selection, false, false)
                .expect_err("the platform-specific PCR bank rule must reject");
            assert!(error.to_string().contains(message), "got: {error}");
        }
        let error =
            validate_base_image_pcr_banks("azure", PcrBankSelection::Sha256AndSha384, false, true)
                .expect_err("every selected bank must carry base-image PCR rules");
        assert!(
            error
                .to_string()
                .contains("selected SHA-384 profile/variant has no PCR specs"),
            "got: {error}"
        );
    }

    #[test]
    fn session_policy_uses_tls_selected_profile_and_variant() {
        let profile = profile();
        let policy = MeasurementPolicy {
            source: "test".into(),
            pack: MeasurementPack {
                schema: atakit_attestation::BASE_IMAGE_MEASUREMENT_PACK_SCHEMA.into(),
                revision: 1,
                published_at: 1_786_000_000,
                subject: Subject {
                    publisher: format!("0x{}", "aa".repeat(32)),
                    name: "automata-linux".into(),
                    version: "v0.2.7-debug".into(),
                    id: format!("0x{}", "33".repeat(32)),
                    uri: None,
                    archive_sha256: None,
                },
                measurements: serde_json::to_value(atakit_attestation::BaseImageMeasurements {
                    profiles: vec![profile],
                })
                .unwrap(),
            },
        };
        let selected = select_profile(&policy, [0x11; 32]).unwrap();
        let selected = &selected;
        let variant = select_variant(selected, [0x22; 32], "c3-standard-4").unwrap();
        let pcrs = effective_pcr_specs256(selected, variant).unwrap();
        assert_eq!(pcrs.len(), 1);
        assert_eq!(
            pcrs[0].comparison,
            dynamic_subsequence_comparison([0xaa; 32])
        );
    }

    /// A profile invariant always holds. A committed-session policy whose variant pins an index
    /// the profile declares invariant must fail closed here, otherwise offline verification would
    /// accept a session that on-chain `registerSession` rejects with
    /// `PcrVariantOverridesInvariant`.
    #[test]
    fn effective_pcr_specs_rejects_variant_pinning_an_invariant() {
        let mut profile = profile();
        profile.variants[0].variant_pcrs256 = vec![PcrSpec256 {
            pcr_index: 4,
            comparison: static_comparison([0xbb; 32]),
        }];

        let error = effective_pcr_specs256(&profile, &profile.variants[0])
            .expect_err("overlap with a profile invariant must be rejected");
        assert!(
            error.to_string().contains("declares invariant"),
            "unexpected: {error}"
        );
    }

    /// A variant pinning an index the profile leaves unpinned still resolves.
    #[test]
    fn effective_pcr_specs_allows_disjoint_variant() {
        let mut profile = profile();
        profile.variants[0].variant_pcrs256 = vec![PcrSpec256 {
            pcr_index: 10,
            comparison: static_comparison([0xcc; 32]),
        }];

        let pcrs = effective_pcr_specs256(&profile, &profile.variants[0])
            .expect("disjoint variant is allowed");
        let indices: Vec<u8> = pcrs.iter().map(|spec| spec.pcr_index).collect();
        assert_eq!(indices, vec![4, 10]);
    }

    #[test]
    fn effective_pcr_specs256_allows_sha384_only_profile() {
        let mut profile = profile();
        profile.pcr_bank_selection = PcrBankSelection::Sha384;
        profile.invariant_pcrs256.clear();

        let pcrs = effective_pcr_specs256(&profile, &profile.variants[0])
            .expect("a SHA-384-only profile has no SHA-256 base-image PCR rules");
        assert!(pcrs.is_empty());
    }

    #[test]
    fn effective_pcr_specs_preserves_the_opaque_comparison() {
        let mut profile = profile();
        profile.invariant_pcrs256[0].comparison = "0x1234".into();

        let pcrs = effective_pcr_specs256(&profile, &profile.variants[0]).unwrap();
        assert_eq!(pcrs[0].comparison, "0x1234");
    }

    #[test]
    fn readable_reserved_attributes_merge_with_variant_override() {
        let mut profile = profile();
        profile.attributes = vec![
            serde_json::json!({
                "name": atakit_core::tee_attributes::INTEL_TDX_DEBUG_NAME,
                "value": false
            }),
            serde_json::json!({
                "key": format!("0x{}", "44".repeat(32)),
                "value": format!("0x{}", "55".repeat(32))
            }),
            serde_json::json!({
                "name": atakit_core::tee_attributes::AMD_SEV_SNP_TCB_MINIMUM_NAME,
                "value": "0x00000000de1d000400000000de1d000400000000de1d000400000000de1d0004"
            }),
        ];
        profile.variants[0].attributes = vec![serde_json::json!({
            "name": atakit_core::tee_attributes::INTEL_TDX_DEBUG_NAME,
            "value": true
        })];

        let attributes = effective_attributes(&profile, &profile.variants[0]).unwrap();

        assert_eq!(
            attributes,
            [
                SessionAttribute {
                    key: [0x44; 32],
                    value: [0x55; 32]
                },
                SessionAttribute {
                    key: atakit_core::tee_attributes::AMD_SEV_SNP_TCB_MINIMUM_KEY,
                    value: atakit_core::tee_attributes::parse_bytes32_hex(
                        "0x00000000de1d000400000000de1d000400000000de1d000400000000de1d0004"
                    )
                    .unwrap()
                },
                SessionAttribute {
                    key: atakit_core::tee_attributes::INTEL_TDX_DEBUG_KEY,
                    value: atakit_core::tee_attributes::ATTRIBUTE_TRUE
                }
            ]
        );
    }

    #[test]
    fn reserved_policies_are_measurement_variant_overrides() {
        let mut value = profile();
        value.attributes = vec![
            serde_json::json!({
                "name": atakit_core::tee_attributes::INTEL_TDX_TCB_STATUS_ALLOWED_NAME,
                "value": ["ok"],
            }),
            serde_json::json!({
                "name": atakit_core::tee_attributes::AMD_SEV_SNP_TCB_MINIMUM_NAME,
                "value": "0x00000000de1d000400000000de1d000400000000de1d000400000000de1d0004",
            }),
            serde_json::json!({
                "name": atakit_core::tee_attributes::AMD_SEV_SNP_PLATFORM_INFO_POLICY_NAME,
                "value": "0x0000000000000000000000000000000000000000000000010000000000000000",
            }),
        ];
        let stronger = "0x00000000df1e000500000000de1d000400000000de1d000400000000de1d0004";
        let platform_info = "0x0000000000000000000000000000000000000000000000000000000000000020";
        value.variants[0].attributes = vec![
            serde_json::json!({
                "name": atakit_core::tee_attributes::INTEL_TDX_TCB_STATUS_ALLOWED_NAME,
                "value": ["ok", "configuration-needed"],
            }),
            serde_json::json!({
                "name": atakit_core::tee_attributes::AMD_SEV_SNP_TCB_MINIMUM_NAME,
                "value": stronger,
            }),
            serde_json::json!({
                "name": atakit_core::tee_attributes::AMD_SEV_SNP_PLATFORM_INFO_POLICY_NAME,
                "value": platform_info,
            }),
        ];
        let attributes = effective_attributes(&value, &value.variants[0]).unwrap();
        assert_eq!(
            attributes
                .iter()
                .find(|attribute| {
                    attribute.key == atakit_core::tee_attributes::INTEL_TDX_TCB_STATUS_ALLOWED_KEY
                })
                .unwrap()
                .value,
            atakit_core::tee_attributes::u16_value(0x9)
        );
        assert_eq!(
            attributes
                .iter()
                .find(|attribute| {
                    attribute.key == atakit_core::tee_attributes::AMD_SEV_SNP_TCB_MINIMUM_KEY
                })
                .unwrap()
                .value,
            atakit_core::tee_attributes::parse_bytes32_hex(stronger).unwrap()
        );
        assert_eq!(
            attributes
                .iter()
                .find(|attribute| {
                    attribute.key
                        == atakit_core::tee_attributes::AMD_SEV_SNP_PLATFORM_INFO_POLICY_KEY
                })
                .unwrap()
                .value,
            atakit_core::tee_attributes::parse_bytes32_hex(platform_info).unwrap()
        );

        let hexadecimal = serde_json::json!({
            "key": format!(
                "0x{}",
                hex::encode(atakit_core::tee_attributes::AMD_SEV_SNP_TCB_MINIMUM_KEY)
            ),
            "value": stronger,
        });
        value.variants[0].attributes = vec![hexadecimal];
        assert_eq!(
            effective_attributes(&value, &value.variants[0])
                .unwrap()
                .iter()
                .find(|attribute| {
                    attribute.key == atakit_core::tee_attributes::AMD_SEV_SNP_TCB_MINIMUM_KEY
                })
                .unwrap()
                .value,
            atakit_core::tee_attributes::parse_bytes32_hex(stronger).unwrap()
        );
    }

    #[test]
    fn caller_binding_policies_reject_the_opposite_binding() {
        assert!(enforce_required_binding(BindingMode::Local, Some(BindingMode::Chain)).is_err());
        assert!(enforce_required_binding(BindingMode::Chain, Some(BindingMode::Local)).is_err());
        enforce_required_binding(BindingMode::Chain, Some(BindingMode::Chain)).unwrap();
        enforce_required_binding(BindingMode::Local, Some(BindingMode::Local)).unwrap();
    }

    #[test]
    fn no_caller_binding_policy_accepts_local_and_chain() {
        enforce_required_binding(BindingMode::Local, None).unwrap();
        enforce_required_binding(BindingMode::Chain, None).unwrap();
    }

    #[test]
    fn committed_maa_registry_errors_keep_stable_verification_codes() {
        let cases = [
            (
                AttestationClientError::AzureMaaKeyNotRegistered { kid: "key".into() },
                "committed_session_maa_key_not_registered",
            ),
            (
                AttestationClientError::AzureMaaKeyRevoked { kid: "key".into() },
                "committed_session_maa_key_revoked",
            ),
            (
                AttestationClientError::AzureMaaKeyExpired {
                    kid: "key".into(),
                    not_after: 1,
                },
                "committed_session_maa_key_expired",
            ),
            (
                AttestationClientError::AzureMaaIssuerMismatch { kid: "key".into() },
                "committed_session_maa_issuer_mismatch",
            ),
        ];

        for (error, expected_code) in cases {
            let mapped = committed_session_maa_error(error).to_string();
            assert!(mapped.contains(expected_code), "{mapped}");
        }
    }

    #[test]
    fn workload_pcr_rule_remains_in_its_named_policy_block() {
        let base_image_rule = SessionPcrPolicy {
            pcr_index: 23,
            comparison: dynamic_subsequence_comparison([0x11; 32]),
        };
        let workload_rule = SessionPcrPolicy {
            pcr_index: 23,
            comparison: static_comparison([0x22; 32]),
        };
        let invariant = policy_block(vec![base_image_rule.clone()], Vec::new());
        let workload = policy_block(vec![workload_rule.clone()], Vec::new());

        assert_eq!(invariant.pcr_specs256, [base_image_rule]);
        assert_eq!(workload.pcr_specs256, [workload_rule]);
    }

    #[test]
    fn trusted_policy_blocks_preserve_rules_from_both_pcr_banks() {
        let sha256_rules = vec![SessionPcrPolicy {
            pcr_index: 4,
            comparison: static_comparison([0x11; 32]),
        }];
        let sha384_rules = vec![SessionPcrPolicy384 {
            pcr_index: 4,
            comparison: "0x1234".into(),
        }];

        let block = policy_block(sha256_rules.clone(), sha384_rules.clone());
        assert_eq!(block.pcr_specs256, sha256_rules);
        assert_eq!(block.pcr_specs384, sha384_rules);
    }

    #[test]
    fn azure_policy_blocks_do_not_gain_a_global_pcr_index_order() {
        let rules = |indices: &[u8]| {
            indices
                .iter()
                .map(|index| SessionPcrPolicy {
                    pcr_index: *index,
                    comparison: static_comparison([*index; 32]),
                })
                .collect::<Vec<_>>()
        };

        let invariant = policy_block(rules(&[4, 9, 11]), Vec::new());
        let variant = policy_block(rules(&[0, 2, 3, 7]), Vec::new());
        let workload = policy_block(rules(&[23]), Vec::new());

        assert_eq!(
            invariant
                .pcr_specs256
                .iter()
                .map(|rule| rule.pcr_index)
                .collect::<Vec<_>>(),
            [4, 9, 11]
        );
        assert_eq!(
            variant
                .pcr_specs256
                .iter()
                .map(|rule| rule.pcr_index)
                .collect::<Vec<_>>(),
            [0, 2, 3, 7]
        );
        assert_eq!(workload.pcr_specs256[0].pcr_index, 23);
    }
}
