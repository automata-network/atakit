//! Verification of a caller-supplied, challenge-bound session evidence bundle.
//!
//! This path performs no portal network request. The caller owns the transport
//! and supplies the exact response returned by `GET /session/evidence-bundle`.
//! The selected verification mode still owns every trust anchor and policy.

use atakit_attestation::{
    verify_session_bundle_at, BindingMode, SessionEvidenceBundle, SessionRequestBinding,
    SessionVerificationInputs, VerifiedSession,
};
use serde::de::Error as _;
use serde::ser::SerializeStruct;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::value::RawValue;

use crate::collateral::amd_snp::{
    gcp_snp_collateral, resolve_amd_snp_collateral_for_session_bundle,
};
use crate::collateral::intel_tdx::tdx_collateral_quote_from_session_bundle;
use crate::portal::session::{
    build_supplied_session_trust, committed_session_maa_keys, enforce_required_binding,
    PortalSessionVerificationContext,
};
use crate::portal::tls::{resolve_tdx_dcap_for_source_quote, session_authority};
use crate::trust::builder::TrustAnchorsBuilder;
use crate::trust::request::CollateralRequest;
use crate::trust::source::{PackCollateralPolicy, PackTrustSource, TrustProvenance, TrustSource};
use crate::{AttestationClientError, PortalVerificationError, SessionVerificationMode};

/// The exact response returned by `GET /session/evidence-bundle`.
#[derive(Debug, Clone)]
pub struct ChallengeBoundSessionEvidence {
    evidence_bundle: SessionEvidenceBundle,
    signed_evidence_bundle: serde_json::Value,
    request_binding: SessionRequestBinding,
}

// Serde accepts positional arrays for derived structs. Walk the signed
// value after typed decoding, which already checks field names, bounds and
// hash strings. Format 3 uses arrays only for PCR records and event hashes.
fn check_bundle_objects(value: &serde_json::Value) -> Result<(), serde_json::Error> {
    use serde_json::Value;
    let fields = value
        .as_object()
        .ok_or_else(|| serde_json::Error::custom("expected evidence object"))?;
    for (key, field) in fields {
        match field {
            Value::Object(_) => check_bundle_objects(field)?,
            Value::Array(items) => match key.as_str() {
                "pcr_values" | "event_log_hashes" | "pcr_specs256" | "pcr_specs384" => {
                    for item in items {
                        check_bundle_objects(item)?;
                    }
                }
                "sha256" | "sha384" => {}
                _ => {
                    return Err(serde_json::Error::custom(
                        "unexpected positional array in evidence",
                    ))
                }
            },
            _ => {}
        }
    }
    Ok(())
}

impl ChallengeBoundSessionEvidence {
    /// Validate an exact portal evidence-bundle value without changing the
    /// value that `request_binding.signature` covers.
    pub fn from_parts(
        evidence_bundle: serde_json::Value,
        request_binding: SessionRequestBinding,
    ) -> Result<Self, serde_json::Error> {
        let typed_bundle = serde_json::from_value(evidence_bundle.clone())?;
        check_bundle_objects(&evidence_bundle)?;
        Ok(Self {
            evidence_bundle: typed_bundle,
            signed_evidence_bundle: evidence_bundle,
            request_binding,
        })
    }

    pub(crate) fn into_parts(
        self,
    ) -> (
        SessionEvidenceBundle,
        serde_json::Value,
        SessionRequestBinding,
    ) {
        (
            self.evidence_bundle,
            self.signed_evidence_bundle,
            self.request_binding,
        )
    }
}

impl<'de> Deserialize<'de> for ChallengeBoundSessionEvidence {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct WireEvidence {
            evidence_bundle: Box<RawValue>,
            request_binding: Box<RawValue>,
        }

        // Also require a map when a caller uses the library directly.
        struct EvidenceVisitor;
        impl<'de> serde::de::Visitor<'de> for EvidenceVisitor {
            type Value = WireEvidence;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a session evidence object")
            }
            fn visit_map<M: serde::de::MapAccess<'de>>(
                self,
                map: M,
            ) -> Result<WireEvidence, M::Error> {
                WireEvidence::deserialize(serde::de::value::MapAccessDeserializer::new(map))
            }
        }
        let wire = deserializer.deserialize_map(EvidenceVisitor)?;
        // RawValue starts at the first JSON token. Parse the original
        // bytes so duplicate field checks still run.
        if !wire.request_binding.get().starts_with('{') {
            return Err(D::Error::custom("expected request_binding object"));
        }
        let request_binding =
            serde_json::from_str(wire.request_binding.get()).map_err(D::Error::custom)?;
        let evidence_bundle =
            serde_json::from_str::<SessionEvidenceBundle>(wire.evidence_bundle.get())
                .map_err(D::Error::custom)?;
        let signed_evidence_bundle =
            serde_json::from_str(wire.evidence_bundle.get()).map_err(D::Error::custom)?;
        check_bundle_objects(&signed_evidence_bundle).map_err(D::Error::custom)?;
        Ok(Self {
            evidence_bundle,
            signed_evidence_bundle,
            request_binding,
        })
    }
}

impl Serialize for ChallengeBoundSessionEvidence {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut state = serializer.serialize_struct("ChallengeBoundSessionEvidence", 2)?;
        state.serialize_field("evidence_bundle", &self.signed_evidence_bundle)?;
        state.serialize_field("request_binding", &self.request_binding)?;
        state.end()
    }
}

/// Inputs for verifying a session evidence bundle supplied over a transport
/// owned by the caller.
#[derive(Debug, Clone)]
pub struct SuppliedSessionBundleVerificationRequest {
    pub session_evidence: ChallengeBoundSessionEvidence,
    pub expected_challenge: [u8; 32],
    pub mode: SessionVerificationMode,
    /// Optional caller policy for the verified session's actual binding mode.
    /// This is independent of the selected trust authority.
    pub required_binding: Option<BindingMode>,
}

/// A verified session plus the source of every trust input used.
#[derive(Debug, Clone)]
pub struct VerifiedSuppliedSessionBundle {
    pub session: VerifiedSession,
    pub trust_provenance: TrustProvenance,
}

/// A supplied session bundle with every policy, trust anchor, and collateral
/// input resolved. The remaining work is synchronous cryptographic
/// verification and can run on a bounded blocking worker.
#[derive(Debug)]
pub struct PreparedSuppliedSessionBundleVerification {
    signed_bundle: serde_json::Value,
    request_binding: SessionRequestBinding,
    expected_challenge: [u8; 32],
    trust: atakit_attestation::SessionTrust,
    required_binding: Option<BindingMode>,
    trust_provenance: TrustProvenance,
}

impl PreparedSuppliedSessionBundleVerification {
    /// Complete synchronous cryptographic and policy verification.
    pub fn verify(self) -> Result<VerifiedSuppliedSessionBundle, PortalVerificationError> {
        self.verify_at(std::time::SystemTime::now())
    }

    /// Complete synchronous cryptographic and policy verification at a caller-chosen instant.
    pub fn verify_at(
        self,
        verification_time: std::time::SystemTime,
    ) -> Result<VerifiedSuppliedSessionBundle, PortalVerificationError> {
        let verified = verify_session_bundle_at(
            SessionVerificationInputs {
                bundle: self.signed_bundle,
                request_binding: self.request_binding,
                expected_challenge: self.expected_challenge,
                trust: self.trust,
            },
            verification_time,
        )
        .map_err(|failure| PortalVerificationError::SessionVerification {
            failure: Box::new(failure),
        })?;
        enforce_required_binding(verified.binding_mode, self.required_binding)
            .map_err(client_error)?;

        Ok(VerifiedSuppliedSessionBundle {
            session: verified,
            trust_provenance: self.trust_provenance,
        })
    }
}

/// Resolve every asynchronous input for a caller-supplied session bundle
/// without contacting a peer portal. Pack callers can require offline
/// verification with [`PackCollateralPolicy::Offline`].
pub async fn prepare_supplied_session_bundle(
    request: SuppliedSessionBundleVerificationRequest,
) -> Result<PreparedSuppliedSessionBundleVerification, PortalVerificationError> {
    prepare_bundle(request, None).await
}

/// Verify supplied evidence for a specific GCP plain-SEV deployment. The
/// expected identity must come from the caller's independent deployment record.
pub async fn prepare_gcp_sev_session_bundle(
    request: SuppliedSessionBundleVerificationRequest,
    expected: &atakit_attestation::GcpInstanceIdentity,
) -> Result<PreparedSuppliedSessionBundleVerification, PortalVerificationError> {
    let platform = &request.session_evidence.evidence_bundle.platform;
    if platform.cloud != "gcp" || platform.tee != "sev" {
        return Err(bundle_resolution_error("expected GCP plain SEV"));
    }
    prepare_bundle(request, Some(expected)).await
}

async fn prepare_bundle(
    request: SuppliedSessionBundleVerificationRequest,
    expected: Option<&atakit_attestation::GcpInstanceIdentity>,
) -> Result<PreparedSuppliedSessionBundleVerification, PortalVerificationError> {
    let SuppliedSessionBundleVerificationRequest {
        session_evidence,
        expected_challenge,
        mode,
        required_binding,
    } = request;
    let (typed_bundle, signed_bundle, request_binding) = session_evidence.into_parts();

    let measurement_policy = mode.measurement_policy().await?;
    let base_image_id = decode_bytes32(&measurement_policy.pack.subject.id).map_err(|message| {
        PortalVerificationError::Config {
            message: format!("trusted measurement policy subject.id: {message}"),
        }
    })?;
    let workload_policy = resolve_workload_policy(&mode, base_image_id).await?;
    let trusted_binding = trusted_binding(&mode);
    let trust_source = mode.trust_source();
    if let TrustSource::Packs(source) = &trust_source {
        source.ensure_valid_now()?;
    }
    let tdx_quote =
        tdx_collateral_quote_from_session_bundle(&typed_bundle).map_err(bundle_resolution_error)?;
    // Keep the offline path separate from every network-capable resolver.
    let (intel_tdx_dcap_collateral, amd_snp_collateral) = match &trust_source {
        TrustSource::Packs(packs) if packs.collateral_policy == PackCollateralPolicy::Offline => {
            match tdx_quote {
                Some(quote) => (Some(packed_tdx_collateral(packs, &quote)?), None),
                None => (None, packed_snp_collateral(packs, &typed_bundle)?),
            }
        }
        _ => (
            resolve_tdx_dcap_for_source_quote(tdx_quote, &trust_source)
                .await
                .map_err(bundle_resolution_error)?,
            resolve_amd_snp_collateral_for_session_bundle(
                &typed_bundle,
                trust_source.amd_snp_crls(),
            )
            .await
            .map_err(bundle_resolution_error)?,
        ),
    };
    let collateral_request =
        CollateralRequest::from_session_bundle(&typed_bundle, amd_snp_collateral.as_ref())
            .map_err(bundle_resolution_error)?;
    let (trust_anchors, trust_provenance) = TrustAnchorsBuilder::new(trust_source.clone())
        .resolve(&collateral_request)
        .await?;
    let authority = session_authority(&trust_source, &trust_anchors);
    let context = PortalSessionVerificationContext {
        platform: atakit_attestation::PlatformEvidence {
            cloud: typed_bundle.platform.cloud.clone(),
            tee: typed_bundle.platform.tee.clone(),
            machine_type: typed_bundle.platform.machine_type.clone(),
        },
        measurement_policy,
        trust_anchors,
        authority,
        amd_snp_collateral,
        intel_tdx_dcap_collateral,
    };
    let committed_maa_keys = committed_session_maa_keys(&context, &typed_bundle)
        .await
        .map_err(client_error)?;
    let trust = build_supplied_session_trust(
        &context,
        &typed_bundle,
        workload_policy,
        committed_maa_keys,
        trusted_binding,
        base_image_id,
        expected,
    )
    .map_err(client_error)?;

    Ok(PreparedSuppliedSessionBundleVerification {
        signed_bundle,
        request_binding,
        expected_challenge,
        trust,
        required_binding,
        trust_provenance,
    })
}

/// Verify a caller-supplied session bundle without contacting a peer portal.
pub async fn verify_supplied_session_bundle(
    request: SuppliedSessionBundleVerificationRequest,
) -> Result<VerifiedSuppliedSessionBundle, PortalVerificationError> {
    let prepared = prepare_supplied_session_bundle(request).await?;
    tokio::task::spawn_blocking(move || prepared.verify())
        .await
        .map_err(
            |error| PortalVerificationError::PortalSessionVerificationFailed {
                message: format!("session bundle verification worker failed: {error}"),
            },
        )?
}

async fn resolve_workload_policy(
    mode: &SessionVerificationMode,
    base_image_id: [u8; 32],
) -> Result<crate::TrustedWorkloadSessionPolicy, PortalVerificationError> {
    match mode {
        SessionVerificationMode::Chain {
            source, workload, ..
        } => source
            .client()
            .resolve_workload_policy(&workload.to_string(), base_image_id)
            .await
            .map_err(client_error),
        SessionVerificationMode::Packs {
            source, workload, ..
        } => crate::pack::workload::packed_workload_policy(
            source.workload_pack()?,
            workload,
            base_image_id,
        )
        .map_err(|error| bundle_resolution_error(error.to_string())),
        SessionVerificationMode::Explicit {
            workload_policy, ..
        } => Ok(workload_policy.clone()),
    }
}

fn trusted_binding(
    mode: &SessionVerificationMode,
) -> Option<atakit_attestation::TrustedSessionBinding> {
    match mode {
        SessionVerificationMode::Chain { source, .. } => Some(source.binding()),
        SessionVerificationMode::Packs { .. } | SessionVerificationMode::Explicit { .. } => None,
    }
}

fn decode_bytes32(value: &str) -> Result<[u8; 32], String> {
    let raw = value
        .strip_prefix("0x")
        .ok_or_else(|| "missing 0x prefix".to_string())?;
    let bytes = hex::decode(raw).map_err(|error| error.to_string())?;
    bytes
        .try_into()
        .map_err(|bytes: Vec<u8>| format!("expected 32 bytes, got {}", bytes.len()))
}

fn client_error(error: AttestationClientError) -> PortalVerificationError {
    match error {
        AttestationClientError::SessionVerification(failure) => {
            PortalVerificationError::SessionVerification { failure }
        }
        error => bundle_resolution_error(error.to_string()),
    }
}

fn packed_tdx_collateral(
    packs: &PackTrustSource,
    quote: &[u8],
) -> Result<atakit_attestation::IntelTdxDcapCollateral, PortalVerificationError> {
    packs
        .select_tdx_dcap_collateral(quote)?
        .ok_or_else(|| missing_collateral("trust packs lack matching Intel TDX DCAP collateral"))
}

fn packed_snp_collateral(
    packs: &PackTrustSource,
    bundle: &SessionEvidenceBundle,
) -> Result<Option<atakit_attestation::AmdSnpVerificationCollateral>, PortalVerificationError> {
    if !bundle.platform.tee.eq_ignore_ascii_case("sev-snp") {
        return Ok(None);
    }
    // AWS and Azure need additional certificates from AMD's key service.
    if !bundle.platform.cloud.eq_ignore_ascii_case("gcp") {
        return Err(missing_collateral(
            "offline SEV-SNP verification requires GCP evidence with a certificate table",
        ));
    }
    let crls = packs.amd_snp_crls();
    if crls.is_empty() {
        return Err(missing_collateral(
            "trust packs lack AMD SEV-SNP certificate revocation lists",
        ));
    }
    gcp_snp_collateral(bundle.tee_evidence.auxiliary.as_deref(), crls.to_vec())
        .map(Some)
        .map_err(bundle_resolution_error)
}

fn missing_collateral(message: &'static str) -> PortalVerificationError {
    PortalVerificationError::SessionVerification {
        failure: Box::new(atakit_attestation::SessionVerificationFailure {
            checks: Vec::new(),
            errors: vec![message.to_owned()],
        }),
    }
}

fn bundle_resolution_error(message: impl Into<String>) -> PortalVerificationError {
    PortalVerificationError::PortalSessionVerificationFailed {
        message: message.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use atakit_attestation::{
        amd_snp_security_state, AmdSnpSecurityPolicy, BaseImageMeasurements, MeasurementPack,
        MeasurementPolicy, MeasurementProfile, MeasurementVariant, PcrBankSelection, PcrSpec256,
        Subject, TrustAnchors,
    };
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    use base64::Engine;

    use crate::collateral::intel_tdx::IntelTdxDcapCollateralConfig;
    use crate::trust::files::TlsVerificationTrust;
    use crate::trust::source::{ExplicitTrustSource, TrustInputSource};

    // Both public fixtures have synthetic Google AK chains and independent TPM and
    // request signatures over complete format-3 local sessions for one workload.
    #[tokio::test]
    async fn synthetic_two_g4_sessions_verify_unpinned_and_enforce_independent_identity_checks() {
        use atakit_attestation::{GcpInstanceIdentity, SessionPlatformTrust};
        use atakit_core::tee_attributes::{
            encode_requirement, AttributeValue, PLATFORM_PROFILES_ALLOWED,
        };
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../testdata/synthetic-g4-sessions.json")).unwrap();
        let root = pem::parse(fixture["root"].as_str().unwrap())
            .unwrap()
            .into_contents();
        let source = ExplicitTrustSource::new(
            TlsVerificationTrust {
                trust_anchors: TrustAnchors {
                    gcp_roots: vec![root],
                    ..Default::default()
                },
                ..Default::default()
            },
            Default::default(),
        )
        .unwrap();
        let pcr_only = crate::TrustedWorkloadSessionPolicy::from_manifest_pcr23(
            fixture["workload"].as_str().unwrap(),
            [0x55; 32],
            [0x66; 48],
        )
        .unwrap();
        let (key, allowed_values) = encode_requirement(
            PLATFORM_PROFILES_ALLOWED,
            &[AttributeValue::String("gcp-sev".into())],
        )
        .unwrap();
        let mut workload = pcr_only.clone();
        workload
            .attribute_requirements
            .push(atakit_attestation::SessionAttributeRequirement {
                key,
                allowed_values,
            });
        let vm_a = GcpInstanceIdentity {
            project: "p".into(),
            zone: "z".into(),
            instance_id: 1,
        };
        let tls_a: [u8; 32] = hex::decode(fixture["samples"][0]["ak"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        for sample in fixture["samples"].as_array().unwrap() {
            let is_a = sample["id"] == 1;
            for (policy, pin, tls, failure) in [
                (&pcr_only, None, None, Some("workload-platform-profile")),
                (&workload, None, None, None),
                (
                    &workload,
                    Some(&vm_a),
                    None,
                    (!is_a).then_some("gcp-sev-instance"),
                ),
                (
                    &workload,
                    None,
                    Some(tls_a),
                    (!is_a).then_some("gcp-sev-tls-ak"),
                ),
            ] {
                let request = SuppliedSessionBundleVerificationRequest {
                    session_evidence: ChallengeBoundSessionEvidence::from_parts(
                        sample["session"].clone(),
                        serde_json::from_value(sample["request_binding"].clone()).unwrap(),
                    )
                    .unwrap(),
                    expected_challenge: [0x55; 32],
                    required_binding: None,
                    mode: SessionVerificationMode::Explicit {
                        source: source.clone(),
                        measurement_policy: Box::new(MeasurementPolicy {
                            source: "synthetic".into(),
                            pack: serde_json::from_value(fixture["measurements"].clone()).unwrap(),
                        }),
                        workload_policy: policy.clone(),
                    },
                };
                let mut prepared = prepare_bundle(request, pin).await.unwrap();
                let SessionPlatformTrust::GcpSev {
                    tls_ak_leaf_sha256, ..
                } = &mut prepared.trust.platform
                else {
                    panic!("expected G4")
                };
                *tls_ak_leaf_sha256 = tls;
                let result = prepared
                    .verify_at(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1796220000));
                match failure {
                    None => {
                        let verified = result.unwrap();
                        assert!(verified
                            .session
                            .checks
                            .iter()
                            .any(|c| c.valid && c.name == "request-binding"));
                    }
                    Some(name) => {
                        let Err(PortalVerificationError::SessionVerification { failure }) = result
                        else {
                            panic!("expected verification failure")
                        };
                        assert_eq!(
                            failure
                                .checks
                                .iter()
                                .filter(|c| !c.valid)
                                .map(|c| c.name.as_str())
                                .collect::<Vec<_>>(),
                            [name]
                        );
                    }
                }
            }
        }
    }

    fn fixture(encoded: &str) -> Vec<u8> {
        STANDARD
            .decode(encoded.lines().collect::<String>())
            .expect("embedded fixture must be valid base64")
    }

    #[derive(Deserialize)]
    struct SuppliedBundleFixture {
        evidence_bundle: serde_json::Value,
        request_binding: SessionRequestBinding,
        gcp_ak_roots: Vec<String>,
    }

    #[test]
    fn normal_chain_bound_portal_shape_preserves_the_exact_signed_bundle() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../testdata/supplied-session-bundle-gcp-snp.json"
        ))
        .expect("parse supplied-session fixture");
        let mut evidence_bundle = fixture["evidence_bundle"].clone();
        evidence_bundle["format"] = serde_json::json!(3);
        evidence_bundle["gpu_attestation"] = serde_json::Value::Null;
        evidence_bundle["provider_binding"] = serde_json::Value::Null;
        evidence_bundle["binding"]["mode"] = serde_json::json!("chain");
        evidence_bundle["binding"]["chain_id"] = serde_json::json!(1);
        evidence_bundle["binding"]["registry"] =
            serde_json::json!(format!("0x{}", "22".repeat(20)));
        evidence_bundle["owner"]["contract_authorization"] = serde_json::json!({
            "op_expires_at": 1_900_000_000u64,
            "payload": format!("0x{}", "33".repeat(32)),
            "signature": format!("0x{}", "44".repeat(65))
        });
        let canonical_signed = serde_json_canonicalizer::to_vec(&evidence_bundle)
            .expect("canonicalize exact portal bundle");

        let positional = serde_json::json!([evidence_bundle, fixture["request_binding"]]);
        assert!(serde_json::from_value::<ChallengeBoundSessionEvidence>(positional).is_err());

        let parsed: ChallengeBoundSessionEvidence = serde_json::from_value(serde_json::json!({
            "evidence_bundle": evidence_bundle,
            "request_binding": fixture["request_binding"].clone()
        }))
        .expect("parse normal chain-bound portal response");
        let (_, preserved, _) = parsed.into_parts();

        assert!(preserved["owner"]["contract_authorization"]
            .get("calldata_hash")
            .is_none());
        assert_eq!(
            serde_json_canonicalizer::to_vec(&preserved)
                .expect("canonicalize preserved portal bundle"),
            canonical_signed
        );
    }

    #[tokio::test]
    async fn supplied_bundle_carries_optional_binding_policy_without_skipping_verification() {
        let mut supplied_fixture: SuppliedBundleFixture = serde_json::from_str(include_str!(
            "../testdata/supplied-session-bundle-gcp-snp.json"
        ))
        .expect("parse supplied-session fixture");
        let report = fixture(include_str!(
            "../../atakit-attestation/testdata/fedora-oci-gcp-n2d-standard-4/report.bin.b64"
        ));
        let ark = fixture(include_str!(
            "../../atakit-attestation/testdata/fedora-oci-gcp-n2d-standard-4/ark.der.b64"
        ));
        let crl = fixture(include_str!(
            "../../atakit-attestation/testdata/fedora-oci-gcp-n2d-standard-4/milan.crl.der.b64"
        ));
        let security_state = amd_snp_security_state(&report).expect("read SNP security state");
        supplied_fixture.evidence_bundle["format"] = serde_json::json!(3);
        supplied_fixture.evidence_bundle["gpu_attestation"] = serde_json::Value::Null;
        supplied_fixture.evidence_bundle["provider_binding"] = serde_json::Value::Null;
        let gcp_ak_roots = supplied_fixture
            .gcp_ak_roots
            .iter()
            .map(|root| URL_SAFE_NO_PAD.decode(root).expect("decode GCP AK root"))
            .collect::<Vec<_>>();
        let base_image_id = [0x32; 32];
        let workload_id = [0x31; 32];
        let profile_name = "gcp-sev-snp";
        let variant_name = "n2d-standard-4";
        let profile_id = atakit_cvm_encoding::platform_profile_id(base_image_id, profile_name);
        let variant_id = atakit_cvm_encoding::variant_id(profile_id, variant_name);
        let comparison = format!(
            "0x{}",
            hex::encode(atakit_cvm_encoding::pcr_comparison::encode_static256(
                [0xaa; 32]
            ))
        );
        let measurement_policy = MeasurementPolicy {
            source: "test explicit policy".to_string(),
            pack: MeasurementPack {
                schema: atakit_attestation::BASE_IMAGE_MEASUREMENT_PACK_SCHEMA.to_string(),
                revision: 1,
                published_at: 1_786_000_000,
                subject: Subject {
                    publisher: format!("0x{}", "11".repeat(32)),
                    name: "automata-linux".to_string(),
                    version: "v1".to_string(),
                    id: format!("0x{}", hex::encode(base_image_id)),
                    uri: None,
                    archive_sha256: None,
                },
                measurements: serde_json::to_value(BaseImageMeasurements {
                    profiles: vec![MeasurementProfile {
                        name: profile_name.to_string(),
                        id: format!("0x{}", hex::encode(profile_id)),
                        cloud: "gcp".to_string(),
                        tee: "sev-snp".to_string(),
                        pcr_bank_selection: PcrBankSelection::Sha256,
                        invariant_pcrs256: vec![PcrSpec256 {
                            pcr_index: 4,
                            comparison,
                        }],
                        invariant_pcrs384: Vec::new(),
                        variants: vec![MeasurementVariant {
                            name: variant_name.to_string(),
                            id: format!("0x{}", hex::encode(variant_id)),
                            machine_types: vec![variant_name.to_string()],
                            variant_pcrs256: Vec::new(),
                            variant_pcrs384: Vec::new(),
                            attributes: Vec::new(),
                        }],
                        attributes: Vec::new(),
                    }],
                })
                .expect("serialize measurement policy"),
            },
        };
        let anchors = TrustAnchors {
            gcp_roots: gcp_ak_roots,
            amd_ark_roots: vec![ark],
            amd_snp_security_policies: vec![AmdSnpSecurityPolicy {
                cpuid: security_state.cpuid,
                minimum_tcb: [0; 32],
                platform_info_policy: [0; 32],
                required_launch_mitigation_vector: 0,
                required_current_mitigation_vector: 0,
            }],
            ..TrustAnchors::default()
        };
        let mode = SessionVerificationMode::Explicit {
            source: ExplicitTrustSource::new(
                TlsVerificationTrust {
                    trust_anchors: anchors,
                    amd_snp_crls: vec![crl],
                    sources: Default::default(),
                },
                IntelTdxDcapCollateralConfig::default(),
            )
            .expect("construct explicit trust source"),
            measurement_policy: Box::new(measurement_policy),
            workload_policy: crate::TrustedWorkloadSessionPolicy {
                workload_id,
                pcr_specs256: Vec::new(),
                pcr_specs384: Vec::new(),
                attribute_requirements: Vec::new(),
            },
        };
        let expected_challenge = [0x55; 32];
        let session_evidence = ChallengeBoundSessionEvidence::from_parts(
            supplied_fixture.evidence_bundle,
            supplied_fixture.request_binding,
        )
        .expect("validate supplied session evidence");

        for required_binding in [Some(BindingMode::Local), Some(BindingMode::Chain)] {
            let prepared =
                prepare_supplied_session_bundle(SuppliedSessionBundleVerificationRequest {
                    session_evidence: session_evidence.clone(),
                    expected_challenge,
                    mode: mode.clone(),
                    required_binding,
                })
                .await
                .expect("prepare supplied bundle with a caller binding policy");
            assert_eq!(prepared.required_binding, required_binding);
        }

        let prepared = prepare_supplied_session_bundle(SuppliedSessionBundleVerificationRequest {
            session_evidence,
            expected_challenge,
            mode,
            required_binding: None,
        })
        .await
        .expect("prepare the supplied GCP SNP bundle");

        assert_eq!(prepared.required_binding, None);
        assert!(!prepared.trust_provenance.inputs.is_empty());
        assert!(prepared
            .trust_provenance
            .inputs
            .values()
            .all(|source| matches!(source, TrustInputSource::File { .. })));
        let error = prepared
            .verify_at(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_784_851_200))
            .expect_err("no binding policy must not skip normal bundle verification");
        let PortalVerificationError::SessionVerification { failure } = error else {
            panic!("expected a session verification failure, got {error:?}");
        };
        assert_eq!(
            failure.errors,
            ["request-binding: request-binding signature mismatch"]
        );
        assert!(failure
            .checks
            .iter()
            .filter(|check| check.name != "request-binding")
            .all(|check| check.valid));
    }
}
