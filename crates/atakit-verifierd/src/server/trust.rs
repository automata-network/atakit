//! Trust material is local to one HTTP request.
use super::{hex0x, request::Object, ApiError};
use atakit_attestation_client::{
    pack::read::read_trust_pack_with_budget, ArchiveLimits, AttestationClient,
    AttestationClientConfig, ChainTrustSource, IntelTdxDcapCollateralConfig, PackCollateralPolicy,
    PackTrustSource, SessionVerificationMode, TrustPack, TrustPackError, TrustPackKind,
    TrustPackReadOptions,
};
use atakit_cvm_types::AppRef;
use axum::http::StatusCode;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ChainInput {
    rpc_url: String,
    chain_id: u64,
    session_registry: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PackInput {
    #[serde(deserialize_with = "publisher_key")]
    publisher_pubkey: Vec<u8>,
    #[serde(deserialize_with = "archive_bytes")]
    data: Vec<u8>,
}

#[derive(Deserialize, Serialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct Packs<T> {
    pub workload: T,
    pub collateral: Vec<T>,
}

#[derive(Clone, Debug, Serialize)]
pub struct PackSummary {
    pub kind: &'static str,
    pub issuer: String,
    pub revision: u64,
    pub publisher_pubkey: String,
    pub publisher_key_fingerprint: String,
    pub digest: String,
    pub not_before: u64,
    pub not_after: u64,
}

impl From<&TrustPack> for PackSummary {
    fn from(pack: &TrustPack) -> Self {
        Self {
            kind: pack.kind.as_str(),
            issuer: pack.index.issuer.clone(),
            revision: pack.index.revision,
            publisher_pubkey: hex0x(&pack.publisher_key),
            publisher_key_fingerprint: hex0x(&atakit_cvm_encoding::key_fingerprint(
                3,
                &pack.publisher_key,
            )),
            digest: hex0x(&pack.digest),
            not_before: pack.index.not_before,
            not_after: pack.index.not_after,
        }
    }
}

pub(super) enum Trust {
    Chain(ChainInput),
    Packs {
        inputs: Packs<PackInput>,
        offline: bool,
    },
}

impl From<ChainInput> for Trust {
    fn from(c: ChainInput) -> Self {
        Self::Chain(c)
    }
}
impl From<Packs<Object<PackInput>>> for Trust {
    fn from(p: Packs<Object<PackInput>>) -> Self {
        Self::from((p, false))
    }
}
impl From<(Packs<Object<PackInput>>, bool)> for Trust {
    fn from((p, offline): (Packs<Object<PackInput>>, bool)) -> Self {
        Self::Packs {
            inputs: Packs {
                workload: p.workload.0,
                collateral: p.collateral.into_iter().map(|input| input.0).collect(),
            },
            offline,
        }
    }
}

fn parse_hex<const N: usize>(s: &str) -> Option<[u8; N]> {
    let s = s.strip_prefix("0x")?;
    if s.bytes().any(|b| b.is_ascii_uppercase()) {
        return None;
    }
    let mut buf = [0; N];
    hex::decode_to_slice(s, &mut buf).ok()?;
    Some(buf)
}

fn publisher_key<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
    let text = String::deserialize(d)?;
    parse_hex::<65>(&text)
        .filter(|k| k[0] == 4)
        .map(Vec::from)
        .ok_or_else(|| serde::de::Error::custom("expected uncompressed publisher key"))
}

fn archive_bytes<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
    let text = String::deserialize(d)?;
    if text.is_empty() {
        return Err(serde::de::Error::custom("empty archive"));
    }
    URL_SAFE_NO_PAD
        .decode(text)
        .map_err(serde::de::Error::custom)
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn validity_error(path: &str, at: u64, start: u64, end: u64) -> ApiError {
    let reason = if start >= end {
        "invalid validity window"
    } else if at < start {
        "not yet valid"
    } else {
        "expired"
    };
    ApiError::verification_message(&format!("{path} trust pack {reason}"))
}

impl PackInput {
    fn read(
        self,
        path: &str,
        kind: TrustPackKind,
        limits: &mut ArchiveLimits,
        at: u64,
    ) -> Result<TrustPack, ApiError> {
        let opts = TrustPackReadOptions::new(kind, self.publisher_pubkey, at);
        read_trust_pack_with_budget(&self.data, &opts, limits).map_err(|e| match e {
            TrustPackError::LimitExceeded { .. } => ApiError::request_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                format!("{path} trust pack limit exceeded"),
            ),
            TrustPackError::OutsideValidity {
                not_before,
                not_after,
                now,
            } => validity_error(path, now, not_before, not_after),
            TrustPackError::EmptyValidity {
                not_before,
                not_after,
            } => validity_error(path, at, not_before, not_after),
            _ => ApiError::verification_message(&format!("{path} trust pack verification failed")),
        })
    }
}

impl Trust {
    pub(super) fn validate(&self) -> Result<(), ApiError> {
        match self {
            Self::Chain(c) => {
                if !crate::config::http_url(&c.rpc_url) {
                    return Err(ApiError::bad_request("invalid chain.rpc_url"));
                }
                if !parse_hex::<20>(&c.session_registry).is_some_and(|a| a != [0; 20]) {
                    return Err(ApiError::bad_request("invalid chain.session_registry"));
                }
            }
            Self::Packs { inputs, .. } if inputs.collateral.is_empty() => {
                return Err(ApiError::bad_request(
                    "trust_packs.collateral must not be empty",
                ))
            }
            _ => {}
        }
        Ok(())
    }
    pub(super) async fn resolve(
        self,
        base_image: AppRef,
        workload: AppRef,
        tdx: IntelTdxDcapCollateralConfig,
    ) -> Result<(SessionVerificationMode, Option<Packs<PackSummary>>), ApiError> {
        match self {
            Self::Chain(c) => {
                let client = AttestationClient::connect(AttestationClientConfig {
                    rpc_url: c.rpc_url,
                    session_registry: c.session_registry,
                    expected_chain_id: Some(c.chain_id),
                    expected_base_image_registry: None,
                    expected_workload_registry: None,
                })
                .await
                .map_err(|_| ApiError::verification_message("chain authority check failed"))?;
                Ok((
                    SessionVerificationMode::Chain {
                        source: ChainTrustSource::from_client(client, tdx),
                        base_image,
                        workload,
                    },
                    None,
                ))
            }
            Self::Packs { inputs: p, offline } => {
                let mut budget = ArchiveLimits::default();
                let at = now();
                let primary = p.workload.read(
                    "trust_packs.workload",
                    TrustPackKind::WorkloadTrust,
                    &mut budget,
                    at,
                )?;
                if atakit_cvm_encoding::key_fingerprint(3, &primary.publisher_key)
                    != workload.publisher
                {
                    return Err(ApiError::verification_message(
                        "trust_packs.workload wrong workload publisher",
                    ));
                }
                let mut digests = BTreeSet::from([primary.digest]);
                let mut collateral = Vec::new();
                for (i, input) in p.collateral.into_iter().enumerate() {
                    let path = format!("trust_packs.collateral[{i}]");
                    let pack =
                        input.read(&path, TrustPackKind::CollateralTrust, &mut budget, at)?;
                    if !digests.insert(pack.digest) {
                        return Err(ApiError::verification_message(&format!(
                            "{path} duplicate trust pack"
                        )));
                    }
                    collateral.push(pack);
                }
                let summaries = Packs {
                    workload: PackSummary::from(&primary),
                    collateral: collateral.iter().map(PackSummary::from).collect(),
                };
                let source =
                    PackTrustSource::new(collateral, vec![primary], tdx).map_err(|_| {
                        ApiError::verification_message("invalid or conflicting trust packs")
                    })?;
                let base_image_id = atakit_cvm_encoding::base_image_id(&base_image);
                let source = source.with_collateral_policy(if offline {
                    PackCollateralPolicy::Offline
                } else {
                    PackCollateralPolicy::Online
                });
                Ok((
                    SessionVerificationMode::Packs {
                        source,
                        base_image_id,
                        workload,
                    },
                    Some(summaries),
                ))
            }
        }
    }
}
impl Packs<PackSummary> {
    pub(super) fn ensure_current(&self) -> Result<(), ApiError> {
        self.ensure_valid_at(now())
    }
    fn ensure_valid_at(&self, at: u64) -> Result<(), ApiError> {
        let invalid = |p: &PackSummary| at < p.not_before || at >= p.not_after;
        if invalid(&self.workload) {
            return Err(validity_error(
                "trust_packs.workload",
                at,
                self.workload.not_before,
                self.workload.not_after,
            ));
        }
        if let Some((i, p)) = self.collateral.iter().enumerate().find(|(_, p)| invalid(p)) {
            return Err(validity_error(
                &format!("trust_packs.collateral[{i}]"),
                at,
                p.not_before,
                p.not_after,
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use atakit_attestation_client::TrustPackBuilder;
    use k256::ecdsa::{signature::Signer, Signature, SigningKey};
    use serde_json::{json, Value};

    fn signed(seed: u8, kind: TrustPackKind, revision: u64, at: u64) -> Value {
        let key = SigningKey::from_bytes(&[seed; 32].into()).unwrap();
        let mut builder = TrustPackBuilder::new(kind, "issuer", revision, at - 100, at + 100);
        match kind{
            TrustPackKind::WorkloadTrust=>builder.insert("payload/workload-spec.json",b"{}".to_vec()),
            TrustPackKind::CollateralTrust if seed==3=>builder.insert("payload/amd-snp-security-policy/example.json",serde_json::to_vec(&json!({
                "schema":"atakit.amd-sev-snp-security-policy","version":1,
                "policies":[{"cpuid":"0x191101","minimumTcb":format!("0x{}","00000000de1d0004".repeat(4)),
                "platformInfoPolicy":format!("0x{:064x}",32),"requiredLaunchMitigationVector":"0x0000000000000000",
                "requiredCurrentMitigationVector":"0x0000000000000000"}]
            })).unwrap()),
            TrustPackKind::CollateralTrust=>builder.insert("payload/aws-document-limits.json",br#"{"maximum_age_seconds":300,"allowed_future_clock_difference_seconds":60}"#.to_vec())
        }.unwrap();
        let data = builder
            .build(|msg| {
                let sig: Signature = key.sign(msg);
                Ok::<_, std::convert::Infallible>(sig.to_bytes().to_vec())
            })
            .unwrap();
        json!({"publisher_pubkey":hex0x(key.verifying_key().to_encoded_point(false).as_bytes()),"data":URL_SAFE_NO_PAD.encode(data)})
    }

    // These are signed envelopes. The session verifier separately checks the
    // workload policy, which the minimal envelope fixture does not supply.
    async fn resolve(value: Value) -> Result<Packs<PackSummary>, ApiError> {
        let p: Packs<PackInput> = serde_json::from_value(value).unwrap();
        let publisher = atakit_cvm_encoding::key_fingerprint(3, &p.workload.publisher_pubkey);
        let tdx = crate::config::load(&Default::default(), None)
            .unwrap()
            .tdx_dcap_collateral;
        let (_, summaries) = Trust::Packs {
            inputs: p,
            offline: false,
        }
        .resolve(
            AppRef::new([1; 32], "image", "v1"),
            AppRef::new(publisher, "app", "v1"),
            tdx,
        )
        .await?;
        Ok(summaries.unwrap())
    }

    #[tokio::test]
    async fn signatures_order_rotation_and_expiry() {
        let at = now();
        let w = signed(1, TrustPackKind::WorkloadTrust, 4, at);
        let a = signed(2, TrustPackKind::CollateralTrust, 5, at);
        let b = signed(3, TrustPackKind::CollateralTrust, 6, at);
        let first = json!({"workload":w,"collateral":[a,b]});
        let second =
            json!({"workload":signed(1,TrustPackKind::WorkloadTrust,7,at),"collateral":[b,a]});
        let (old, new) = tokio::join!(
            tokio::spawn(resolve(first.clone())),
            tokio::spawn(resolve(second))
        );
        let old = old.unwrap().unwrap();
        let new = new.unwrap().unwrap();
        assert_ne!(old.workload.digest, new.workload.digest);
        assert_eq!(old.collateral[0].publisher_pubkey, a["publisher_pubkey"]);
        assert_eq!(old.collateral[0].digest, new.collateral[1].digest);
        assert_eq!(new.collateral[0].publisher_pubkey, b["publisher_pubkey"]);
        assert_eq!(old.workload.revision, 4);
        assert!(old.ensure_valid_at(at + 99).is_ok());
        assert!(old.ensure_valid_at(at + 100).is_err());
        for (pack, message) in [
            (
                json!({"workload":w,"collateral":[a,signed(3,TrustPackKind::CollateralTrust,7,at-200)]}),
                "trust_packs.collateral[1] trust pack expired",
            ),
            (
                json!({"workload":signed(1,TrustPackKind::WorkloadTrust,7,at+200),"collateral":[a]}),
                "trust_packs.workload trust pack not yet valid",
            ),
        ] {
            let err = resolve(pack).await.unwrap_err();
            assert_eq!(err.status, StatusCode::UNPROCESSABLE_ENTITY);
            assert_eq!(err.failure.errors[0], message);
        }
        let mut wrong = first.clone();
        wrong["collateral"][0]["publisher_pubkey"] = b["publisher_pubkey"].clone();
        for invalid in [
            wrong,
            json!({"workload":a,"collateral":[w]}),
            json!({"workload":w,"collateral":[a,a]}),
            json!({"workload":w,"collateral":[a,signed(2,TrustPackKind::CollateralTrust,6,at)]}),
            json!({"workload":w,"collateral":[signed(2,TrustPackKind::CollateralTrust,7,at-200)]}),
        ] {
            assert_eq!(
                resolve(invalid).await.unwrap_err().status,
                StatusCode::UNPROCESSABLE_ENTITY
            );
        }
    }

    #[tokio::test]
    async fn response_uses_this_requests_summaries_and_rechecks_expiry_at_completion() {
        use crate::server::{tests::verified_session, GpuRequest};
        use tokio::time::{Duration, Instant};
        let at = now();
        let w = signed(1, TrustPackKind::WorkloadTrust, 4, at);
        let c = signed(2, TrustPackKind::CollateralTrust, 5, at);
        let mut summaries = resolve(json!({"workload":w,"collateral":[c]}))
            .await
            .unwrap();
        let finish = |packs| async move {
            let mut session = verified_session();
            session.binding_mode = atakit_attestation::BindingMode::Local;
            session.binding_chain_id = 0;
            session.binding_registry = [0; 20];
            GpuRequest::new(false, None, Instant::now() + Duration::from_secs(5))
                .unwrap()
                .finish(
                    SystemTime::now(),
                    session,
                    Default::default(),
                    [0; 32],
                    [0; 32],
                    Some(packs),
                )
                .await
        };
        let result = serde_json::to_value(finish(summaries.clone()).await.unwrap()).unwrap();
        for (entry, request) in [
            (&result["trust_packs"]["workload"], w),
            (&result["trust_packs"]["collateral"][0], c),
        ] {
            let key = hex::decode(&request["publisher_pubkey"].as_str().unwrap()[2..]).unwrap();
            assert_eq!(entry["publisher_pubkey"], request["publisher_pubkey"]);
            assert_eq!(
                entry["publisher_key_fingerprint"],
                hex0x(&atakit_cvm_encoding::key_fingerprint(3, &key))
            );
            assert!(entry.get("data").is_none());
        }
        assert_eq!(
            result["trust_packs"]["workload"]["digest"],
            summaries.workload.digest
        );
        // Simulate a validity window ending between selection and completion.
        summaries.collateral[0].not_after = at;
        // Intermediate checks in the library return a configuration error.
        // Both routes should still point to the expired archive.
        for fallback in [ApiError::verification, ApiError::bundle_verification] {
            let error = ApiError::peer_error(
                TrustPackError::OutsideValidity {
                    not_before: at - 100,
                    not_after: at,
                    now: at,
                }
                .into(),
                Some(&summaries),
                fallback,
            );
            assert_eq!(error.status, StatusCode::UNPROCESSABLE_ENTITY);
            assert_eq!(
                error.failure.errors[0],
                "trust_packs.collateral[0] trust pack expired"
            );
        }
        let failure = finish(summaries).await.unwrap_err();
        assert_eq!(failure.status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(
            failure.failure.errors[0],
            "trust_packs.collateral[0] trust pack expired"
        );
    }

    #[test]
    fn combined_archive_budgets_include_headers_index_and_signature() {
        let at = now();
        let pack = signed(2, TrustPackKind::CollateralTrust, 5, at);
        let read = |budget: &mut ArchiveLimits| {
            serde_json::from_value::<PackInput>(pack.clone())
                .unwrap()
                .read(
                    "trust_packs.collateral[0]",
                    TrustPackKind::CollateralTrust,
                    budget,
                    at,
                )
        };
        let mut remaining = ArchiveLimits::default();
        read(&mut remaining).unwrap();
        let bytes = ArchiveLimits::default().max_total_bytes - remaining.max_total_bytes;
        assert_eq!(remaining.max_entries, 1024 - 3);
        for (max_entries, max_total_bytes) in [(5, bytes * 2), (6, bytes * 2 - 1)] {
            let mut b = ArchiveLimits {
                max_entries,
                max_total_bytes,
                ..Default::default()
            };
            read(&mut b).unwrap();
            assert_eq!(
                read(&mut b).unwrap_err().status,
                StatusCode::PAYLOAD_TOO_LARGE
            );
        }
    }
}
