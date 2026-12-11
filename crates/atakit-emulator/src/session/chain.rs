//! Chain-bound emulated session backend (forked Anvil + Solidity registries).
//!
//! Uses `atakit_portal_chain` for all signing, hashing, and ABI encoding and
//! `crate::bundle` for typed format-3 `SessionEvidenceBundle` projection.

use std::collections::BTreeMap;

use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use alloy_sol_types::{SolCall, SolError, SolValue};
use anyhow::{anyhow, bail, Context, Result};
use atakit_attestation::SessionProviderBindingEvidence;
use atakit_core::tee_attributes::{
    attribute_key, workload_allows_platform_profile, PLATFORM_PROFILES_ALLOWED,
};
use atakit_cvm_types::AppRef;
use atakit_portal_chain::{
    hashes::{
        compute_owner_signature_payload, compute_platform_profile_id,
        compute_rotate_key_owner_payload, compute_rotate_key_tpm_payload, compute_variant_id,
        AlgoId,
    },
    revert::decode_revert,
    signing, PcrBankSelection,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::{
    abi::*,
    bundle::{build_chain_bundle, build_provider_binding, ChainBundleInput},
    config::ResolvedWorkload,
    endpoints::RegistrationMode,
    fork::AnvilFork,
    portal::{PortalSession, SessionLiveness},
    rpc::LocalRpc,
    session::{LaunchSecrets, SessionSummary},
};

pub fn hexbytes(bytes: impl AsRef<[u8]>) -> String {
    format!("0x{}", hex::encode(bytes))
}

pub async fn read<C: SolCall>(rpc: &LocalRpc, address: Address, call: C) -> Result<C::Return> {
    let raw = rpc
        .call(&address.to_string(), &hexbytes(call.abi_encode()))
        .await?;
    let data = hex::decode(raw.trim_start_matches("0x"))?;
    C::abi_decode_returns(&data).context("Registry ABI mismatch")
}

/// Extract raw ABI-encoded revert bytes from an `eth_call: RPC error {...}` failure.
/// Returns `None` for transport, HTTP, JSON, or ABI-decoding errors so callers never
/// misclassify infrastructure failures as contract reverts.
fn extract_revert_data(err: &anyhow::Error) -> Option<Vec<u8>> {
    let msg = err.to_string();
    let json_str = msg.strip_prefix("eth_call: RPC error ")?;
    let error_val: Value = serde_json::from_str(json_str).ok()?;
    let hex_str = error_val
        .get("data")
        .and_then(|d| d.as_str().or_else(|| d.get("data").and_then(Value::as_str)))?;
    let stripped = hex_str.strip_prefix("0x").unwrap_or(hex_str);
    if stripped.len() < 8 {
        return None;
    }
    hex::decode(stripped).ok()
}

fn revert_selector(err: &anyhow::Error) -> Option<[u8; 4]> {
    let data = extract_revert_data(err)?;
    data.get(..4)?.try_into().ok()
}

fn enrich_revert_error(err: anyhow::Error, context: &str) -> anyhow::Error {
    if let Some(data) = extract_revert_data(&err) {
        if let Some(decoded) = decode_revert(&data) {
            return anyhow!("{context}: {decoded} ({err})");
        }
    }
    err.context(context.to_string())
}

fn is_policy_mismatch_revert(err: &anyhow::Error) -> bool {
    let Some(sel) = revert_selector(err) else {
        return false;
    };
    sel == SessionRegistry::BaseImageNotAllowed::SELECTOR
        || sel == BaseImageRegistry::BaseImageNotActive::SELECTOR
        || sel == BaseImageRegistry::BaseImageNotFound::SELECTOR
        || sel == BaseImageRegistry::PlatformProfileNotFound::SELECTOR
        || sel == BaseImageRegistry::MeasurementVariantNotFound::SELECTOR
        || sel == BaseImageRegistry::HierarchyMismatch::SELECTOR
        || sel == atakit_portal_chain::revert::AttributeNotFound::SELECTOR
        || sel == atakit_portal_chain::revert::AttributeValueNotAllowed::SELECTOR
        || sel == atakit_portal_chain::revert::TeeAttributePolicyConflict::SELECTOR
        || sel == atakit_portal_chain::revert::TeeAttributeValueNotAllowed::SELECTOR
}

fn infer_profile_tee(profile_name: &str) -> &'static str {
    if profile_name.contains("sev-snp") {
        "sev-snp"
    } else if profile_name.contains("tdx") {
        "tdx"
    } else if profile_name.contains("sev") {
        "sev"
    } else {
        ""
    }
}

fn allowed_platform_profiles(spec: &WorkloadSpec) -> Vec<[u8; 32]> {
    let key = B256::from(attribute_key(PLATFORM_PROFILES_ALLOWED));
    spec.requirements
        .iter()
        .find(|r| r.key == key)
        .map(|r| r.allowedValues.iter().map(|v| v.0).collect())
        .unwrap_or_default()
}

fn workload_spec_diffs(existing: &WorkloadSpec, desired: &WorkloadSpec) -> Vec<&'static str> {
    let mut diffs = Vec::new();
    if existing.name != desired.name {
        diffs.push("name");
    }
    if existing.version != desired.version {
        diffs.push("version");
    }
    if existing.sessionTtl != desired.sessionTtl {
        diffs.push("sessionTtl");
    }
    if existing.baseImageMode != desired.baseImageMode {
        diffs.push("baseImageMode");
    }
    if existing.baseImageIds != desired.baseImageIds {
        diffs.push("baseImageIds");
    }
    if existing.requirements.abi_encode() != desired.requirements.abi_encode() {
        diffs.push("requirements");
    }
    if existing.workloadPcrPolicy.pcrSpecs256.abi_encode()
        != desired.workloadPcrPolicy.pcrSpecs256.abi_encode()
    {
        diffs.push("workloadPcrPolicy.pcrSpecs256");
    }
    if existing.workloadPcrPolicy.pcrSpecs384.abi_encode()
        != desired.workloadPcrPolicy.pcrSpecs384.abi_encode()
    {
        diffs.push("workloadPcrPolicy.pcrSpecs384");
    }
    diffs
}

fn load_archive_inspect(input: &ResolvedWorkload) -> Result<atakit_workload::InspectResult> {
    if input
        .config_file
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n == "manifest.json")
    {
        // Once frozen into `<runtime>/<workload>/archive/manifest.json`, fail closed if
        // missing — never reopen the mutable source `.atawl` archive on disk.
        let raw = std::fs::read_to_string(&input.config_file).with_context(|| {
            format!(
                "failed to read frozen staged archive manifest {}",
                input.config_file.display()
            )
        })?;
        return atakit_workload::inspect::inspect_manifest_json(raw).map_err(Into::into);
    }
    let staged_manifest = input.workload_dir.join("archive/manifest.json");
    if staged_manifest.is_file() {
        let raw = std::fs::read_to_string(&staged_manifest).with_context(|| {
            format!(
                "failed to read staged archive manifest {}",
                staged_manifest.display()
            )
        })?;
        return atakit_workload::inspect::inspect_manifest_json(raw).map_err(Into::into);
    }
    let archive_path = input
        .archive_path
        .as_deref()
        .context("missing archive_path for archive workload")?;
    atakit_workload::inspect_workload_archive_file(archive_path).map_err(Into::into)
}

fn decode_fixed_hex<const N: usize>(value: &str, label: &str) -> Result<[u8; N]> {
    let raw = value.strip_prefix("0x").unwrap_or(value);
    hex::decode(raw)
        .with_context(|| format!("invalid hex for {label}: {value:?}"))?
        .try_into()
        .map_err(|_| anyhow!("expected {N} bytes for {label}"))
}

fn build_manifest_workload_spec(
    inspected: &atakit_workload::InspectResult,
    base_ids: &[B256],
) -> Result<WorkloadSpec> {
    let manifest = &inspected.manifest;
    let base_image_mode = match manifest.config.base_image_mode.as_str() {
        "any" => 0u8,
        "blacklist" => 1u8,
        "whitelist" => 2u8,
        other => bail!("unknown base-image-mode: {other}"),
    };
    if base_image_mode == 2 && base_ids.is_empty() {
        bail!(
            "base-image-mode is \"whitelist\" but no base images are listed; add entries to the workload manifest"
        );
    }
    let pcr23_sha256 = decode_fixed_hex::<32>(&inspected.pcr23_sha256, "pcr23_sha256")?;
    let pcr23_sha384 = decode_fixed_hex::<48>(&inspected.pcr23_sha384, "pcr23_sha384")?;
    let mut requirements = Vec::new();
    for (name, values) in &manifest.config.attributes {
        let (key, values) = atakit_core::tee_attributes::encode_requirement(name, values)
            .map_err(anyhow::Error::msg)?;
        requirements.push(AttributeRequirement {
            key: key.into(),
            allowedValues: values.into_iter().map(Into::into).collect(),
        });
    }
    Ok(WorkloadSpec {
        name: manifest.meta.name.clone(),
        version: manifest.meta.version.clone(),
        sessionTtl: manifest.config.session_ttl,
        baseImageMode: base_image_mode,
        baseImageIds: base_ids.to_vec(),
        requirements,
        workloadPcrPolicy: PcrPolicyBlock {
            pcrSpecs256: vec![PcrSpec256 {
                pcrIndex: 23,
                comparison: atakit_cvm_encoding::pcr_comparison::encode_static256(pcr23_sha256)
                    .into(),
            }],
            pcrSpecs384: vec![PcrSpec384 {
                pcrIndex: 23,
                comparison: atakit_cvm_encoding::pcr_comparison::encode_static384(pcr23_sha384)
                    .into(),
            }],
        },
    })
}

fn build_fallback_workload_spec(
    input: &ResolvedWorkload,
    config: &atakit_workload::config::WorkloadConfig,
    config_base_ids: &[B256],
) -> Result<WorkloadSpec> {
    let base_image_mode = match config.workload.base_image_mode.as_str() {
        "any" => 0u8,
        "blacklist" => 1u8,
        "whitelist" => 2u8,
        other => bail!("unknown base-image-mode: {other}"),
    };
    if base_image_mode == 2 && config_base_ids.is_empty() {
        bail!(
            "base-image-mode is \"whitelist\" but no base images are listed; add entries to the workload TOML"
        );
    }
    let emulated_measurement = B256::from(crate::inputs::measurement(
        &input.config_file,
        &input.workload_dir,
    )?);
    let mut requirements = Vec::new();
    for (name, values) in &config.workload.attributes {
        let (key, values) = atakit_core::tee_attributes::encode_requirement(name, values)
            .map_err(anyhow::Error::msg)?;
        requirements.push(AttributeRequirement {
            key: key.into(),
            allowedValues: values.into_iter().map(Into::into).collect(),
        });
    }
    Ok(WorkloadSpec {
        name: config.workload.name.clone(),
        version: config.workload.version.clone(),
        sessionTtl: config.workload.session_ttl,
        baseImageMode: base_image_mode,
        baseImageIds: config_base_ids.to_vec(),
        requirements,
        workloadPcrPolicy: PcrPolicyBlock {
            pcrSpecs256: vec![PcrSpec256 {
                pcrIndex: 23,
                comparison: atakit_cvm_encoding::pcr_comparison::encode_extend_from_zero256(
                    emulated_measurement.0,
                )
                .into(),
            }],
            pcrSpecs384: vec![],
        },
    })
}

fn resolve_candidate_base_images(
    spec: &WorkloadSpec,
    config_base_ids: &[B256],
) -> Result<Vec<B256>> {
    match spec.baseImageMode {
        2 => {
            if spec.baseImageIds.is_empty() {
                bail!(
                    "base-image-mode is \"whitelist\" but no base images are listed; add entries to the workload TOML"
                );
            }
            Ok(spec.baseImageIds.clone())
        }
        0 => {
            let candidates = if !spec.baseImageIds.is_empty() {
                spec.baseImageIds.clone()
            } else {
                config_base_ids.to_vec()
            };
            if candidates.is_empty() {
                bail!(
                    "chain-bound emulation in \"any\" base-image mode needs at least one base-image reference in workload TOML to select a base image on chain"
                );
            }
            Ok(candidates)
        }
        1 => {
            let candidates: Vec<B256> = config_base_ids
                .iter()
                .copied()
                .filter(|id| !spec.baseImageIds.contains(id))
                .collect();
            if candidates.is_empty() {
                bail!(
                    "chain-bound emulation in \"blacklist\" base-image mode has no non-blacklisted base-image reference to select a base image on chain"
                );
            }
            Ok(candidates)
        }
        other => bail!("unsupported baseImageMode {other}"),
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RegistryContext {
    pub session: Address,
    pub workload: Address,
    pub base_image: Address,
    pub chain_id: u64,
    pub patched: Vec<Address>,
}

impl RegistryContext {
    pub async fn patch(rpc: &LocalRpc, session: Address, expected_chain: u64) -> Result<Self> {
        let chain_id = rpc.reads().chain_id().await?;
        if chain_id != expected_chain {
            bail!("configured chain ID {expected_chain} does not match Anvil {chain_id}");
        }
        let workload = read(rpc, session, workloadRegistryCall {}).await?;
        let base_image = read(rpc, session, baseImageRegistryCall {}).await?;
        let tee = read(rpc, session, teeVerifierCall {}).await?;
        let tpm = read(rpc, session, tpmVerifierCall {}).await?;
        let ak = read(rpc, session, akCollateralVerifierCall {}).await?;
        let signature = read(rpc, session, signatureVerifierCall {}).await?;
        let security = read(rpc, session, teeSecurityPolicyVerifierCall {}).await?;
        let dcap = read(rpc, tee, dcapAttestationCall {}).await?;
        let t1 = read(rpc, tpm, tpmAttestationCall {}).await?;
        let t2 = read(rpc, ak, tpmAttestationCall {}).await?;
        let protected = [
            session, workload, base_image, tee, tpm, ak, signature, security,
        ];
        for addr in protected.iter().chain([dcap, t1, t2].iter()) {
            if addr.is_zero() || rpc.request("eth_getCode", json!([addr, "latest"])).await? == "0x"
            {
                bail!("required contract missing at {addr}");
            }
        }
        let mut patched = vec![];
        for (addr, code) in [
            (
                dcap,
                include_str!("../../assets/EmulatorDcapAttestation.runtime.hex"),
            ),
            (
                t1,
                include_str!("../../assets/EmulatorTpmAttestation.runtime.hex"),
            ),
            (
                t2,
                include_str!("../../assets/EmulatorTpmAttestation.runtime.hex"),
            ),
        ] {
            if protected.contains(&addr) || (addr == dcap && (addr == t1 || addr == t2)) {
                bail!("unsupported aliased hardware verifier dependency");
            }
            if patched.contains(&addr) {
                continue;
            }
            rpc.request(
                "anvil_setCode",
                json!([addr, format!("0x{}", code.trim().trim_start_matches("0x"))]),
            )
            .await?;
            patched.push(addr);
        }
        Ok(Self {
            session,
            workload,
            base_image,
            chain_id,
            patched,
        })
    }
}

/// Private checkpoint data for a chain-bound session (holds only emulator-generated
/// ephemeral session/TPM keys; never stores production owner/publisher signing keys).
#[derive(Clone, Serialize, Deserialize)]
pub struct RegisteredSession {
    pub owner_nonce: U256,
    pub op_expires_at: u64,
    pub policy_abi: Vec<u8>,
    pub rotated: bool,
    pub session_id: B256,
    pub session_secret: [u8; 32],
    pub tpm_secret: [u8; 32],
    pub tee_hash: B256,
    pub workload_id: B256,
    pub base_image_id: B256,
    pub profile_id: B256,
    pub variant_id: B256,
    pub owner_fp: B256,
    pub owner_public: Vec<u8>,
    pub owner_payload: [u8; 32],
    pub owner_signature: Vec<u8>,
    pub registration_tx: String,
    pub expires_at: u64,
    pub evidence_abi: Vec<u8>,
    pub emulated_measurement: B256,
    #[serde(default = "default_cloud")]
    pub cloud: String,
    #[serde(default = "default_machine_type")]
    pub machine_type: String,
    #[serde(default)]
    pub provider_binding: Option<SessionProviderBindingEvidence>,
}

fn default_cloud() -> String {
    "gcp".to_string()
}

fn default_machine_type() -> String {
    "unknown".to_string()
}

pub struct SessionEngine {
    pub rpc: LocalRpc,
    pub registry: RegistryContext,
    pub sender: String,
}

impl SessionEngine {
    pub async fn new(rpc: LocalRpc, registry: RegistryContext) -> Result<Self> {
        let sender = "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266".to_string();
        rpc.request("anvil_setBalance", json!([sender, "0x3635c9adc5dea00000"]))
            .await?;
        rpc.request("anvil_impersonateAccount", json!([sender]))
            .await?;
        Ok(Self {
            rpc,
            registry,
            sender,
        })
    }

    pub async fn send<C: SolCall>(&self, to: Address, call: C) -> Result<Value> {
        self.rpc
            .send(
                &self.sender,
                Some(&to.to_string()),
                &hexbytes(call.abi_encode()),
            )
            .await
    }

    pub async fn timestamp(&self) -> Result<u64> {
        crate::rpc::quantity(
            &self
                .rpc
                .request("eth_getBlockByNumber", json!(["latest", false]))
                .await?["timestamp"],
        )
    }

    pub async fn active(&self, sid: B256) -> Result<bool> {
        read(
            &self.rpc,
            self.registry.session,
            isSessionActiveCall { sessionId: sid },
        )
        .await
    }

    async fn whitelist(&self, fp: B256) -> Result<()> {
        let wr = self.registry.workload;
        if !read(&self.rpc, wr, pausedCall {}).await?
            || read(&self.rpc, wr, isWhitelistedCall { fingerprint: fp }).await?
        {
            return Ok(());
        }
        let admin = read(&self.rpc, wr, ownerCall {}).await?;
        self.rpc
            .request("anvil_setBalance", json!([admin, "0x3635c9adc5dea00000"]))
            .await?;
        self.rpc
            .request("anvil_impersonateAccount", json!([admin]))
            .await?;
        let result = self
            .rpc
            .send(
                &admin.to_string(),
                Some(&wr.to_string()),
                &hexbytes(
                    addToWhitelistCall {
                        fingerprints: vec![fp],
                    }
                    .abi_encode(),
                ),
            )
            .await;
        self.rpc
            .request("anvil_stopImpersonatingAccount", json!([admin]))
            .await?;
        result?;
        Ok(())
    }

    pub async fn register(
        &self,
        input: &ResolvedWorkload,
        owner: &[u8; 32],
    ) -> Result<RegisteredSession> {
        self.register_with_publisher(input, owner, owner).await
    }

    pub async fn register_with_publisher(
        &self,
        input: &ResolvedWorkload,
        publisher: &[u8; 32],
        owner: &[u8; 32],
    ) -> Result<RegisteredSession> {
        self.register_with_publisher_and_spec(input, publisher, owner, None)
            .await
    }

    pub async fn register_with_publisher_and_spec(
        &self,
        input: &ResolvedWorkload,
        publisher: &[u8; 32],
        owner: &[u8; 32],
        workload_spec_abi: Option<&[u8]>,
    ) -> Result<RegisteredSession> {
        let mut choices = self
            .policy_candidates_with_spec(input, publisher, workload_spec_abi)
            .await?;
        let owner_public = signing::derive_public_key_uncompressed(owner)?.to_vec();
        let owner_fp = B256::from(atakit_cvm_encoding::key_fingerprint(
            AlgoId::Es256k.as_u8(),
            &owner_public,
        ));
        let emulated_measurement = if input.archive_path.is_some() {
            let inspected = load_archive_inspect(input)?;
            B256::from(decode_fixed_hex::<32>(
                &inspected.pcr23_sha256,
                "archive pcr23_sha256",
            )?)
        } else {
            B256::from(crate::inputs::measurement(
                &input.config_file,
                &input.workload_dir,
            )?)
        };
        if choices.len() != 1 {
            let candidates = choices
                .iter()
                .map(|(policy, profile, variant)| {
                    format!("{} / {profile} / {variant}", policy.baseImageId)
                })
                .collect::<Vec<_>>()
                .join(", ");
            bail!(
                "expected one compatible GCP/TDX base image/profile/variant, found {}; select --target <cloud-target> or --platform-profile and --measurement-variant (NAME=VALUE for multiple workloads); selected profile={:?}, variant={:?}; candidates: [{candidates}]",
                choices.len(),
                input.platform_profile,
                input.measurement_variant
            );
        }
        let (policy, _profile, variant) = choices.remove(0);
        let mut session = self
            .register_policy(owner, owner_fp, owner_public, policy, emulated_measurement)
            .await?;
        session.machine_type = variant;
        Ok(session)
    }

    /// Prepare the development workload on an owned fork and resolve its actual
    /// Registry policies, without creating sessions or binding Portal sockets.
    pub async fn policy_candidates(
        &self,
        input: &ResolvedWorkload,
        publisher: &[u8; 32],
    ) -> Result<Vec<(SessionRegistry::ResolvedPcrPolicy, String, String)>> {
        self.policy_candidates_with_spec(input, publisher, None)
            .await
    }

    /// Same as [`Self::policy_candidates`], optionally using a precomputed ABI-encoded
    /// `WorkloadSpec` (e.g. from CLI `workload/policy.rs::resolve`) for exact V2 parity.
    pub async fn policy_candidates_with_spec(
        &self,
        input: &ResolvedWorkload,
        publisher: &[u8; 32],
        workload_spec_abi: Option<&[u8]>,
    ) -> Result<Vec<(SessionRegistry::ResolvedPcrPolicy, String, String)>> {
        let publisher_public = signing::derive_public_key_uncompressed(publisher)?.to_vec();
        let publisher_fp = B256::from(atakit_cvm_encoding::key_fingerprint(
            AlgoId::Es256k.as_u8(),
            &publisher_public,
        ));
        let (config_base_ids, spec) = if input.archive_path.is_some() {
            let inspected = load_archive_inspect(input)?;
            let expected_pub = format!("0x{}", hex::encode(publisher_fp.0));
            if inspected.manifest.meta.publisher != expected_pub {
                bail!(
                    "workload archive publisher {} does not match signing key publisher {}; rebuild the workload with the same signing key",
                    inspected.manifest.meta.publisher,
                    expected_pub
                );
            }
            let manifest_base_ids: Vec<B256> = inspected
                .manifest
                .config
                .base_image
                .iter()
                .map(|r| {
                    let app_ref = r.parse::<AppRef>()?;
                    Ok(B256::from(atakit_cvm_encoding::base_image_id(&app_ref)))
                })
                .collect::<Result<Vec<_>>>()?;
            let staged_spec = build_manifest_workload_spec(&inspected, &manifest_base_ids)?;
            if let Some(raw) = workload_spec_abi {
                let precomputed = WorkloadSpec::abi_decode(raw)
                    .context("invalid precomputed WorkloadSpec ABI")?;
                let diffs = workload_spec_diffs(&staged_spec, &precomputed);
                if !diffs.is_empty() {
                    bail!(
                        "precomputed WorkloadSpec disagrees with staged archive manifest ({})",
                        diffs.join(", ")
                    );
                }
            }
            (manifest_base_ids, staged_spec)
        } else {
            let config = atakit_workload::config::WorkloadConfig::from_file(&input.config_file)?;
            let config_base_ids: Vec<B256> = config
                .workload
                .base_image
                .iter()
                .map(|r| {
                    let app_ref = r.parse::<AppRef>()?;
                    Ok(B256::from(atakit_cvm_encoding::base_image_id(&app_ref)))
                })
                .collect::<Result<Vec<_>>>()?;
            let spec = match workload_spec_abi {
                Some(raw) => {
                    WorkloadSpec::abi_decode(raw).context("invalid precomputed WorkloadSpec ABI")?
                }
                None => build_fallback_workload_spec(input, &config, &config_base_ids)?,
            };
            (config_base_ids, spec)
        };
        let candidate_base_ids = resolve_candidate_base_images(&spec, &config_base_ids)?;
        let wid = B256::from(atakit_cvm_encoding::workload_id(&AppRef::new(
            publisher_fp.0,
            &spec.name,
            &spec.version,
        )));

        match read(
            &self.rpc,
            self.registry.workload,
            getSignedWorkloadCall { workloadId: wid },
        )
        .await
        {
            Ok(existing) => {
                let diffs = workload_spec_diffs(&existing.spec, &spec);
                if !diffs.is_empty() {
                    bail!(
                        "published workload {wid} conflicts with local workload spec ({}); choose a new version",
                        diffs.join(", ")
                    );
                }
            }
            Err(err)
                if revert_selector(&err) == Some(WorkloadRegistry::WorkloadNotFound::SELECTOR) =>
            {
                self.whitelist(publisher_fp).await?;
                let expires = self.timestamp().await? + 3600;
                let policy_digest: [u8; 32] = Sha256::digest(
                    (
                        keccak256("CVM_WORKLOAD_POLICY_SIGNATURE_V1"),
                        wid,
                        spec.clone(),
                    )
                        .abi_encode_params(),
                )
                .into();
                let workload_signature = signing::sign_secp256k1_recoverable(
                    publisher,
                    policy_digest,
                    signing::SigEncoding::EthereumLegacyV,
                )?;
                let register_digest: [u8; 32] = Sha256::digest(
                    (
                        keccak256("CVM_MSG_WORKLOAD_REGISTER_V2"),
                        U256::from(self.registry.chain_id),
                        self.registry.workload,
                        expires,
                        spec.clone(),
                        Bytes::from(workload_signature.to_vec()),
                    )
                        .abi_encode_params(),
                )
                .into();
                let owner_signature = signing::sign_secp256k1_recoverable(
                    publisher,
                    register_digest,
                    signing::SigEncoding::EthereumLegacyV,
                )?;
                self.send(
                    self.registry.workload,
                    registerWorkloadV2Call {
                        spec: spec.clone(),
                        workloadSignature: workload_signature.to_vec().into(),
                        opExpiresAt: expires,
                        ownerIdentity: PublicIdentity {
                            typeId: AlgoId::Es256k.as_u8(),
                            key: publisher_public.into(),
                        },
                        ownerSignature: owner_signature.to_vec().into(),
                    },
                )
                .await
                .context("register development workload (V2) on B")?;
            }
            Err(err)
                if revert_selector(&err)
                    == Some(WorkloadRegistry::WorkloadSignatureUnavailable::SELECTOR) =>
            {
                bail!(
                    "published workload {wid} has no V2 publisher signature (WorkloadSignatureUnavailable); choose a new version"
                );
            }
            Err(err) => {
                return Err(enrich_revert_error(
                    err,
                    &format!("query signed workload {wid} on WorkloadRegistry"),
                ));
            }
        }

        if read(
            &self.rpc,
            self.registry.workload,
            isWorkloadRevokedCall { workloadId: wid },
        )
        .await?
        {
            bail!("workload is revoked; choose a new version");
        }

        let allowed_profiles = allowed_platform_profiles(&spec);
        let mut choices = vec![];
        let mut non_tdx_matches = vec![];
        for base in candidate_base_ids {
            if read(
                &self.rpc,
                self.registry.base_image,
                isBaseImageRevokedCall { baseImageId: base },
            )
            .await?
            {
                continue;
            }
            let profiles = read(
                &self.rpc,
                self.registry.base_image,
                getPlatformProfileIdsCall { baseImageId: base },
            )
            .await?;
            let expected_profile_id = input
                .platform_profile
                .as_deref()
                .map(|name| compute_platform_profile_id(base, name));
            for profile in profiles {
                if expected_profile_id.is_some_and(|expected| profile != expected) {
                    continue;
                }
                let variants = read(
                    &self.rpc,
                    self.registry.base_image,
                    getMeasurementVariantIdsCall {
                        platformProfileId: profile,
                    },
                )
                .await?;
                let expected_variant_id = input
                    .measurement_variant
                    .as_deref()
                    .map(|name| compute_variant_id(profile, name));
                for variant in variants {
                    if expected_variant_id.is_some_and(|expected| variant != expected) {
                        continue;
                    }
                    let signed_variant = match read(
                        &self.rpc,
                        self.registry.base_image,
                        getSignedVariantCall {
                            baseImageId: base,
                            platformProfileId: profile,
                            variantId: variant,
                        },
                    )
                    .await
                    {
                        Ok(v) => v,
                        Err(err)
                            if revert_selector(&err)
                                == Some(
                                    BaseImageRegistry::VariantSignatureUnavailable::SELECTOR,
                                ) =>
                        {
                            continue;
                        }
                        Err(err) => {
                            return Err(enrich_revert_error(
                                err,
                                &format!(
                                    "query signed base-image variant ({base} / {profile} / {variant})"
                                ),
                            ));
                        }
                    };
                    let p = signed_variant.platformProfile;
                    let variant_spec = signed_variant.measurementVariant;
                    if input
                        .platform_profile
                        .as_ref()
                        .is_some_and(|name| name != &p.name)
                        || input
                            .measurement_variant
                            .as_ref()
                            .is_some_and(|name| name != &variant_spec.name)
                    {
                        continue;
                    }
                    let tee = infer_profile_tee(&p.name);
                    if !workload_allows_platform_profile(tee, &p.name, &allowed_profiles) {
                        continue;
                    }
                    match read(
                        &self.rpc,
                        self.registry.session,
                        getPcrPolicyCall {
                            workloadId: wid,
                            baseImageId: base,
                            platformProfileId: profile,
                            measurementVariantId: variant,
                        },
                    )
                    .await
                    {
                        Ok(policy) => {
                            if p.name.starts_with("gcp-tdx")
                                && p.pcrBankSelection != PcrBankSelection::Sha384 as u8
                            {
                                choices.push((policy, p.name, variant_spec.name));
                            } else {
                                non_tdx_matches
                                    .push(format!("{base} / {} / {}", p.name, variant_spec.name));
                            }
                        }
                        Err(err) if is_policy_mismatch_revert(&err) => {
                            continue;
                        }
                        Err(err) => {
                            return Err(enrich_revert_error(
                                err,
                                &format!(
                                    "query PCR policy ({wid} / {base} / {} / {})",
                                    p.name, variant_spec.name
                                ),
                            ));
                        }
                    }
                }
            }
        }
        if choices.is_empty() && !non_tdx_matches.is_empty() {
            bail!(
                "chain-bound emulation only supports GCP/TDX profiles with a SHA-256 PCR bank; matched non-TDX or SHA-384-only profiles: [{}]; use local-bound mode (--registration off) for SNP/AWS/Azure emulation",
                non_tdx_matches.join(", ")
            );
        }
        Ok(choices)
    }

    async fn register_policy(
        &self,
        owner: &[u8; 32],
        owner_fp: B256,
        owner_public: Vec<u8>,
        policy: SessionRegistry::ResolvedPcrPolicy,
        emulated_measurement: B256,
    ) -> Result<RegisteredSession> {
        let nonce = read(
            &self.rpc,
            self.registry.session,
            getNonceCall {
                ownerFingerprint: owner_fp,
            },
        )
        .await?;
        let secret = signing::generate_secret_key_bytes();
        let evidence = crate::evidence::build(
            self.registry.chain_id,
            self.registry.session,
            owner_fp,
            nonce,
            &policy,
            &secret,
        )?;
        let fp = B256::from(atakit_cvm_encoding::key_fingerprint(
            AlgoId::Es256k.as_u8(),
            &evidence.evidence.sessionKey.key,
        ));
        let expires = self.timestamp().await? + 3600;
        let payload = compute_owner_signature_payload(
            self.registry.chain_id,
            self.registry.session,
            expires,
            evidence.session_id,
            policy.workloadId,
            policy.baseImageId,
            policy.platformProfileId,
            policy.measurementVariantId,
            fp,
        );
        let signature = signing::sign_secp256k1_recoverable(
            owner,
            payload,
            signing::SigEncoding::EthereumLegacyV,
        )?
        .to_vec();
        let call = registerSessionCall {
            evidence: evidence.evidence.clone(),
            workloadId: policy.workloadId,
            baseImageId: policy.baseImageId,
            platformProfileId: policy.platformProfileId,
            variantId: policy.measurementVariantId,
            opExpiresAt: expires,
            ownerIdentity: crate::evidence::public_identity(AlgoId::Es256k, owner_public.clone()),
            ownerSignature: signature.clone().into(),
        };
        // Simulate through the same real Registry first to surface precise reverts.
        read(&self.rpc, self.registry.session, call.clone())
            .await
            .context("session registration preflight")?;
        let receipt = self
            .send(self.registry.session, call)
            .await
            .context("register session on B")?;
        if !self.active(evidence.session_id).await? {
            bail!("registration receipt succeeded but session is inactive");
        }
        let session = read(
            &self.rpc,
            self.registry.session,
            getSessionCall {
                sessionId: evidence.session_id,
            },
        )
        .await?;
        if session.sessionKeyFingerprint != fp || session.workloadId != policy.workloadId {
            bail!("registered session identity mismatch");
        }
        Ok(RegisteredSession {
            owner_nonce: nonce,
            op_expires_at: expires,
            policy_abi: policy.abi_encode(),
            rotated: false,
            session_id: evidence.session_id,
            session_secret: secret,
            tpm_secret: evidence.tpm_secret,
            tee_hash: evidence.tee_hash,
            workload_id: policy.workloadId,
            base_image_id: policy.baseImageId,
            profile_id: policy.platformProfileId,
            variant_id: policy.measurementVariantId,
            owner_fp,
            owner_public,
            owner_payload: payload,
            owner_signature: signature,
            registration_tx: receipt["transactionHash"]
                .as_str()
                .context("receipt missing hash")?
                .into(),
            expires_at: session.sessionExpiresAt,
            evidence_abi: evidence.evidence.abi_encode(),
            emulated_measurement,
            cloud: "gcp".to_string(),
            machine_type: "unknown".to_string(),
            provider_binding: None,
        })
    }

    pub async fn rotate(
        &self,
        old: &RegisteredSession,
        owner: &[u8; 32],
    ) -> Result<RegisteredSession> {
        use p256::ecdsa::{signature::hazmat::PrehashSigner, Signature, SigningKey};
        let policy = read(
            &self.rpc,
            self.registry.session,
            getPcrPolicyCall {
                workloadId: old.workload_id,
                baseImageId: old.base_image_id,
                platformProfileId: old.profile_id,
                measurementVariantId: old.variant_id,
            },
        )
        .await?;
        let nonce = read(
            &self.rpc,
            self.registry.session,
            getNonceCall {
                ownerFingerprint: old.owner_fp,
            },
        )
        .await?;
        let secret = signing::generate_secret_key_bytes();
        let previous_evidence =
            SessionRegistry::AttestationEvidence::abi_decode(&old.evidence_abi)?;
        let retained_provider_binding = match &old.provider_binding {
            Some(existing) => Some(existing.clone()),
            None => Some(build_provider_binding(&old.bundle_input(&self.registry))?),
        };
        let next = crate::evidence::build_with_quote(
            self.registry.chain_id,
            self.registry.session,
            old.owner_fp,
            nonce,
            &policy,
            &secret,
            Some(&previous_evidence.teeReport.data),
            true,
        )?;
        let old_tpm = SigningKey::from_slice(&old.tpm_secret)?;
        let new_tpm = SigningKey::from_slice(&next.tpm_secret)?;
        let new_tpm_pub = new_tpm.verifying_key().to_encoded_point(false);
        let fp = B256::from(atakit_cvm_encoding::key_fingerprint(
            AlgoId::Es256k.as_u8(),
            &next.evidence.sessionKey.key,
        ));
        let rotation_digest = compute_rotate_key_tpm_payload(
            self.registry.chain_id,
            self.registry.session,
            old.session_id,
            B256::from(atakit_cvm_encoding::key_fingerprint(
                AlgoId::Es256.as_u8(),
                new_tpm_pub.as_bytes(),
            )),
            fp,
            next.tee_hash,
        );
        let proof: Signature = old_tpm.sign_prehash(rotation_digest.as_slice())?;
        let proof = proof.normalize_s().unwrap_or(proof);
        let expires = self.timestamp().await? + 3600;
        let payload = compute_rotate_key_owner_payload(
            self.registry.chain_id,
            self.registry.session,
            expires,
            old.session_id,
            next.session_id,
        );
        let signature = signing::sign_secp256k1_recoverable(
            owner,
            payload,
            signing::SigEncoding::EthereumLegacyV,
        )?
        .to_vec();
        let rotation = SessionRegistry::SessionKeyRotationEvidence {
            tpmQuoteReport: next.evidence.tpmQuoteReport.clone(),
            tpmCertifyReport: next.evidence.tpmCertifyReport.clone(),
            sessionKeySignature: next.evidence.sessionKeySignature.clone(),
            sessionKey: next.evidence.sessionKey.clone(),
            rotationSignature: proof.to_der().as_bytes().to_vec().into(),
            oldTpmSigningKey: crate::evidence::public_identity(
                AlgoId::Es256,
                old_tpm
                    .verifying_key()
                    .to_encoded_point(false)
                    .as_bytes()
                    .to_vec(),
            ),
            akPub: next.evidence.akPub.clone(),
        };
        let call = rotateKeyCall {
            oldSessionId: old.session_id,
            teeReportBytesHash: next.tee_hash,
            rotationEvidence: rotation,
            opExpiresAt: expires,
            ownerIdentity: crate::evidence::public_identity(
                AlgoId::Es256k,
                old.owner_public.clone(),
            ),
            ownerSignature: signature.clone().into(),
        };
        read(&self.rpc, self.registry.session, call.clone())
            .await
            .context("rotate preflight")?;
        let receipt = self.send(self.registry.session, call).await?;
        anyhow::ensure!(
            !self.active(old.session_id).await? && self.active(next.session_id).await?,
            "rotation session state mismatch"
        );
        let registered = read(
            &self.rpc,
            self.registry.session,
            getSessionCall {
                sessionId: next.session_id,
            },
        )
        .await?;
        let mut result = old.clone();
        result.owner_nonce = nonce;
        result.op_expires_at = expires;
        result.policy_abi = policy.abi_encode();
        result.rotated = true;
        result.session_id = next.session_id;
        result.session_secret = secret;
        result.tpm_secret = next.tpm_secret;
        result.tee_hash = next.tee_hash;
        result.owner_payload = payload;
        result.owner_signature = signature;
        result.registration_tx = receipt["transactionHash"]
            .as_str()
            .context("receipt missing hash")?
            .into();
        result.expires_at = registered.sessionExpiresAt;
        result.evidence_abi = next.evidence.abi_encode();
        result.provider_binding = retained_provider_binding;
        Ok(result)
    }

    pub async fn revoke(&self, session: &RegisteredSession, owner: &[u8; 32]) -> Result<()> {
        let expires = self.timestamp().await? + 3600;
        let digest: [u8; 32] = Sha256::digest(
            (
                keccak256("CVM_MSG_SESSION_REVOKE_V1"),
                U256::from(self.registry.chain_id),
                self.registry.session,
                expires,
                session.session_id,
            )
                .abi_encode_params(),
        )
        .into();
        let signature = signing::sign_secp256k1_recoverable(
            owner,
            digest,
            signing::SigEncoding::EthereumLegacyV,
        )?;
        self.send(
            self.registry.session,
            revokeSessionCall {
                sessionId: session.session_id,
                opExpiresAt: expires,
                ownerIdentity: SessionRegistry::PublicIdentity {
                    typeId: 3,
                    key: session.owner_public.clone().into(),
                },
                ownerSignature: signature.to_vec().into(),
            },
        )
        .await?;
        if self.active(session.session_id).await? {
            bail!("session still active after revoke");
        }
        Ok(())
    }
}

impl RegisteredSession {
    fn bundle_input(&self, registry: &RegistryContext) -> ChainBundleInput<'_> {
        ChainBundleInput {
            chain_id: registry.chain_id,
            session_registry: registry.session,
            owner_nonce: self.owner_nonce,
            op_expires_at: self.op_expires_at,
            session_id: self.session_id,
            session_secret: &self.session_secret,
            tpm_secret: &self.tpm_secret,
            workload_id: self.workload_id,
            base_image_id: self.base_image_id,
            profile_id: self.profile_id,
            variant_id: self.variant_id,
            owner_fp: self.owner_fp,
            owner_payload: self.owner_payload,
            owner_signature: &self.owner_signature,
            evidence_abi: &self.evidence_abi,
            policy_abi: &self.policy_abi,
            rotated: self.rotated,
            cloud: &self.cloud,
            machine_type: &self.machine_type,
            provider_binding: self.provider_binding.clone(),
        }
    }

    pub fn portal_session(
        &self,
        registry: &RegistryContext,
        rpc_url: &str,
    ) -> Result<PortalSession> {
        let bundle = build_chain_bundle(&self.bundle_input(registry))?;
        Ok(PortalSession {
            session_id: self.session_id,
            secret_key: self.session_secret,
            owner_fingerprint: self.owner_fp,
            workload_id: self.workload_id,
            session_registry: registry.session,
            chain_id: registry.chain_id,
            evidence_bundle: serde_json::to_value(bundle)?,
            liveness: SessionLiveness::Chain {
                rpc_url: rpc_url.to_string(),
                session_registry: registry.session,
                session_id: self.session_id,
            },
        })
    }

    pub fn summary(&self, registry: &RegistryContext, rpc_url: &str) -> Result<SessionSummary> {
        let portal_session = self.portal_session(registry, rpc_url)?;
        Ok(SessionSummary {
            registration: RegistrationMode::Required,
            session_id: self.session_id.to_string(),
            workload_id: self.workload_id.to_string(),
            base_image_id: self.base_image_id.to_string(),
            owner_fingerprint: self.owner_fp.to_string(),
            tx_hash: Some(self.registration_tx.clone()),
            cloud: self.cloud.clone(),
            machine_type: self.machine_type.clone(),
            portal_session,
        })
    }
}

pub struct ChainBackend {
    pub fork: AnvilFork,
    pub engine: SessionEngine,
    pub rpc_url: String,
    pub sessions: BTreeMap<String, RegisteredSession>,
    pub disabled: Vec<String>,
    pub publisher_fp: B256,
}

impl ChainBackend {
    pub async fn is_active(&self, workload: &str) -> bool {
        let Some(session) = self.sessions.get(workload) else {
            return false;
        };
        if self.disabled.contains(&workload.to_string()) {
            return false;
        }
        self.engine
            .active(session.session_id)
            .await
            .unwrap_or(false)
    }

    pub async fn start_workload(
        &mut self,
        workload: &ResolvedWorkload,
        frozen: &ResolvedWorkload,
        secrets: &LaunchSecrets,
        workload_spec_abi: Option<&[u8]>,
        cloud: &str,
        machine_type: &str,
    ) -> Result<SessionSummary> {
        if self.disabled.contains(&workload.name) {
            bail!("session is revoked; refresh creates fresh sessions");
        }
        let owner_secret = secrets.owners.get(&workload.name).with_context(|| {
            format!("missing owner signing key for workload `{}`", workload.name)
        })?;
        if let Some(s) = self.sessions.get(&workload.name).cloned() {
            if !self.engine.active(s.session_id).await? {
                bail!("saved session is inactive; rotate explicitly");
            }
            let owner_public = signing::derive_public_key_uncompressed(owner_secret)?;
            if B256::from(atakit_cvm_encoding::key_fingerprint(
                AlgoId::Es256k.as_u8(),
                &owner_public,
            )) != s.owner_fp
            {
                bail!("saved session owner differs from selected signing source");
            }
            let (expected_name, expected_version) = if frozen.archive_path.is_some() {
                // Always verify the frozen staged archive manifest exists and agrees with
                // any precomputed WorkloadSpec even when resuming a saved chain session.
                let inspected = load_archive_inspect(frozen)?;
                if let Some(raw) = workload_spec_abi {
                    let precomputed = WorkloadSpec::abi_decode(raw)
                        .context("invalid precomputed WorkloadSpec ABI")?;
                    let manifest_base_ids: Vec<B256> = inspected
                        .manifest
                        .config
                        .base_image
                        .iter()
                        .map(|r| {
                            let app_ref = r.parse::<AppRef>()?;
                            Ok(B256::from(atakit_cvm_encoding::base_image_id(&app_ref)))
                        })
                        .collect::<Result<Vec<_>>>()?;
                    let staged_spec = build_manifest_workload_spec(&inspected, &manifest_base_ids)?;
                    let diffs = workload_spec_diffs(&staged_spec, &precomputed);
                    if !diffs.is_empty() {
                        bail!(
                            "precomputed WorkloadSpec disagrees with staged archive manifest ({})",
                            diffs.join(", ")
                        );
                    }
                }
                (
                    inspected.manifest.meta.name,
                    inspected.manifest.meta.version,
                )
            } else {
                match workload_spec_abi {
                    Some(raw) => {
                        let spec = WorkloadSpec::abi_decode(raw)
                            .context("invalid precomputed WorkloadSpec ABI")?;
                        (spec.name, spec.version)
                    }
                    None => {
                        let config = atakit_workload::config::WorkloadConfig::from_file(
                            &frozen.config_file,
                        )?;
                        (config.workload.name, config.workload.version)
                    }
                }
            };
            let expected = atakit_cvm_encoding::workload_id(&AppRef::new(
                self.publisher_fp.0,
                &expected_name,
                &expected_version,
            ));
            if s.workload_id.0 != expected {
                bail!("saved session workload differs from launch input");
            }
            validate_saved(&self.engine, &s).await?;
            return s.summary(&self.engine.registry, &self.rpc_url);
        }
        let publisher_secret = secrets
            .publisher_secret
            .as_ref()
            .context("missing publisher signing key for chain-bound session registration")?;
        let mut s = self
            .engine
            .register_with_publisher_and_spec(
                frozen,
                publisher_secret,
                owner_secret,
                workload_spec_abi,
            )
            .await?;
        s.cloud = cloud.to_string();
        if s.machine_type == "unknown" {
            s.machine_type = machine_type.to_string();
        }
        let summary = s.summary(&self.engine.registry, &self.rpc_url)?;
        self.sessions.insert(workload.name.clone(), s);
        Ok(summary)
    }

    pub async fn rotate(
        &mut self,
        workload: &str,
        secrets: &LaunchSecrets,
    ) -> Result<SessionSummary> {
        if self.disabled.contains(&workload.to_string()) {
            bail!("revoked sessions cannot rotate; refresh creates fresh sessions");
        }
        let owner_secret = secrets
            .owners
            .get(workload)
            .with_context(|| format!("missing owner signing key for workload `{workload}`"))?;
        let old = self
            .sessions
            .get(workload)
            .context("instance has no committed session")?
            .clone();
        let next = self.engine.rotate(&old, owner_secret).await?;
        let summary = next.summary(&self.engine.registry, &self.rpc_url)?;
        self.sessions.insert(workload.to_string(), next);
        self.disabled.retain(|n| n != workload);
        Ok(summary)
    }

    pub async fn revoke(&mut self, workload: &str, secrets: &LaunchSecrets) -> Result<()> {
        let owner_secret = secrets
            .owners
            .get(workload)
            .with_context(|| format!("missing owner signing key for workload `{workload}`"))?;
        let old = self
            .sessions
            .get(workload)
            .context("instance has no committed session")?
            .clone();
        self.engine.revoke(&old, owner_secret).await?;
        if !self.disabled.contains(&workload.to_string()) {
            self.disabled.push(workload.to_string());
        }
        Ok(())
    }
}

pub async fn validate_saved(engine: &SessionEngine, s: &RegisteredSession) -> Result<()> {
    let actual = read(
        &engine.rpc,
        engine.registry.session,
        getSessionCall {
            sessionId: s.session_id,
        },
    )
    .await?;
    let public = signing::derive_public_key_uncompressed(&s.session_secret)?;
    let fp = B256::from(atakit_cvm_encoding::key_fingerprint(
        AlgoId::Es256k.as_u8(),
        &public,
    ));
    let evidence = SessionRegistry::AttestationEvidence::abi_decode(&s.evidence_abi)?;
    if evidence.sessionKey.key.as_ref() != public.as_slice() {
        bail!("checkpoint evidence session key mismatch");
    }
    let tpm = p256::ecdsa::SigningKey::from_slice(&s.tpm_secret)?;
    let tpm_public = tpm.verifying_key().to_encoded_point(false);
    let tpm_fp = B256::from(atakit_cvm_encoding::key_fingerprint(
        AlgoId::Es256.as_u8(),
        tpm_public.as_bytes(),
    ));
    let owner = read(
        &engine.rpc,
        engine.registry.session,
        getSessionOwnerCall {
            sessionId: s.session_id,
        },
    )
    .await?;
    if actual.sessionKeyFingerprint != fp
        || actual.tpmSigningKeyFingerprint != tpm_fp
        || owner != s.owner_fp
        || actual.workloadId != s.workload_id
        || actual.baseImageId != s.base_image_id
        || actual.platformProfileId != s.profile_id
        || actual.measurementVariantId != s.variant_id
    {
        bail!("checkpoint key or session identity does not match B");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use atakit_cvm_encoding::pcr_comparison::{encode_static256, encode_static384};

    fn sample_spec() -> WorkloadSpec {
        WorkloadSpec {
            name: "demo".into(),
            version: "v1".into(),
            sessionTtl: 3600,
            baseImageMode: 2,
            baseImageIds: vec![B256::repeat_byte(0x11)],
            requirements: vec![],
            workloadPcrPolicy: PcrPolicyBlock {
                pcrSpecs256: vec![PcrSpec256 {
                    pcrIndex: 23,
                    comparison: encode_static256([0x22; 32]).into(),
                }],
                pcrSpecs384: vec![PcrSpec384 {
                    pcrIndex: 23,
                    comparison: encode_static384([0x33; 48]).into(),
                }],
            },
        }
    }

    #[test]
    fn revert_extraction_distinguishes_reverts_from_transport_errors() {
        let not_found_hex = format!(
            "0x{}{}",
            hex::encode(WorkloadRegistry::WorkloadNotFound::SELECTOR),
            hex::encode(B256::repeat_byte(0xaa))
        );
        let anvil_err = anyhow!(
            "eth_call: RPC error {}",
            json!({"code": 3, "message": "execution reverted", "data": not_found_hex})
        );
        assert_eq!(
            revert_selector(&anvil_err),
            Some(WorkloadRegistry::WorkloadNotFound::SELECTOR)
        );
        assert!(!is_policy_mismatch_revert(&anvil_err));

        let nested_err = anyhow!(
            "eth_call: RPC error {}",
            json!({"code": 3, "data": {"data": not_found_hex}})
        );
        assert_eq!(
            revert_selector(&nested_err),
            Some(WorkloadRegistry::WorkloadNotFound::SELECTOR)
        );

        let mismatch_hex = format!(
            "0x{}{}",
            hex::encode(SessionRegistry::BaseImageNotAllowed::SELECTOR),
            hex::encode(B256::repeat_byte(0xbb))
        );
        let mismatch_err = anyhow!(
            "eth_call: RPC error {}",
            json!({"code": 3, "data": mismatch_hex})
        );
        assert!(is_policy_mismatch_revert(&mismatch_err));

        for transport_err in [
            anyhow!("eth_call: RPC connection failed"),
            anyhow!("eth_call: RPC request timed out"),
            anyhow!("eth_call: RPC HTTP 502 Bad Gateway"),
            anyhow!("Registry ABI mismatch"),
        ] {
            assert_eq!(revert_selector(&transport_err), None);
            assert!(!is_policy_mismatch_revert(&transport_err));
        }
    }

    #[test]
    fn workload_spec_diff_detects_sha256_and_sha384_pcr_changes() {
        let base = sample_spec();
        assert!(workload_spec_diffs(&base, &base).is_empty());

        let mut diff256 = base.clone();
        diff256.workloadPcrPolicy.pcrSpecs256[0].comparison = encode_static256([0x44; 32]).into();
        assert_eq!(
            workload_spec_diffs(&base, &diff256),
            vec!["workloadPcrPolicy.pcrSpecs256"]
        );

        let mut diff384 = base.clone();
        diff384.workloadPcrPolicy.pcrSpecs384[0].comparison = encode_static384([0x55; 48]).into();
        assert_eq!(
            workload_spec_diffs(&base, &diff384),
            vec!["workloadPcrPolicy.pcrSpecs384"]
        );
    }

    #[test]
    fn candidate_base_image_resolution_supports_all_modes() {
        let a = B256::repeat_byte(0x01);
        let b = B256::repeat_byte(0x02);

        let mut spec = sample_spec();
        spec.baseImageMode = 2;
        spec.baseImageIds = vec![a];
        assert_eq!(resolve_candidate_base_images(&spec, &[b]).unwrap(), vec![a]);

        spec.baseImageMode = 0; // any
        spec.baseImageIds = vec![];
        assert_eq!(resolve_candidate_base_images(&spec, &[b]).unwrap(), vec![b]);
        assert!(resolve_candidate_base_images(&spec, &[]).is_err());

        spec.baseImageMode = 1; // blacklist
        spec.baseImageIds = vec![a];
        assert_eq!(
            resolve_candidate_base_images(&spec, &[a, b]).unwrap(),
            vec![b]
        );
        assert!(resolve_candidate_base_images(&spec, &[a]).is_err());
    }

    #[test]
    fn v2_policy_signature_verifies_with_portal_chain_verifier() {
        let secret = signing::generate_secret_key_bytes();
        let pubkey = signing::derive_public_key_uncompressed(&secret).unwrap();
        let fp = B256::from(atakit_cvm_encoding::key_fingerprint(
            AlgoId::Es256k.as_u8(),
            &pubkey,
        ));
        let spec = sample_spec();
        let wid = B256::from(atakit_cvm_encoding::workload_id(&AppRef::new(
            fp.0,
            &spec.name,
            &spec.version,
        )));
        let policy_digest: [u8; 32] = Sha256::digest(
            (
                keccak256("CVM_WORKLOAD_POLICY_SIGNATURE_V1"),
                wid,
                spec.clone(),
            )
                .abi_encode_params(),
        )
        .into();
        let sig = signing::sign_secp256k1_recoverable(
            &secret,
            policy_digest,
            signing::SigEncoding::EthereumLegacyV,
        )
        .unwrap();

        let decoded_spec =
            atakit_portal_chain::publisher_policy::WorkloadSpec::abi_decode(&spec.abi_encode())
                .unwrap();
        let signed = atakit_portal_chain::publisher_policy::SignedWorkload {
            spec: decoded_spec,
            ownerFingerprint: fp,
            ownerIdentity: atakit_portal_chain::PublicIdentity {
                typeId: AlgoId::Es256k.as_u8(),
                key: pubkey.to_vec().into(),
            },
            workloadSignature: sig.to_vec().into(),
        };
        atakit_portal_chain::publisher_policy::verify_workload(wid, &signed).unwrap();
    }
}
