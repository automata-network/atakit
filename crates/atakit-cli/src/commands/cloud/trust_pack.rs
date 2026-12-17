use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use atakit_attestation_client::{
    read_trust_pack_file, tdx_dcap_automata_read_strategy,
    tdx_dcap_collateral_config_with_read_strategy, PackTrustSource, PortalTlsVerificationMode,
    TrustPack, TrustPackKind, TrustPackReadOptions,
};
use atakit_cloud::cli::SessionVerificationArgs;
use automata_tee_workload_measurement::types::AppRef;

pub(super) fn check_chain(args: &SessionVerificationArgs, has_chain: bool) -> Result<()> {
    if has_chain && args.trust_pack.collateral_trust_pack.is_some() {
        bail!("trust packs cannot be combined with a configured chain; remove the target/default chain and --chain (or pass --no-chain / set chain = \"\" on the target) to use trust-pack verification");
    }
    Ok(())
}

pub(super) fn load(
    args: &SessionVerificationArgs,
    has_chain: bool,
) -> Result<Option<PackTrustSource>> {
    let packs = &args.trust_pack;
    if packs.collateral_trust_pack.is_none()
        && packs.collateral_publisher_key.is_none()
        && packs.workload_trust_pack.is_none()
        && packs.workload_publisher_key.is_none()
    {
        return Ok(None);
    }
    let (Some(collateral), Some(collateral_key), Some(workload), Some(workload_key)) = (
        packs.collateral_trust_pack.as_deref(),
        packs.collateral_publisher_key.as_deref(),
        packs.workload_trust_pack.as_deref(),
        packs.workload_publisher_key.as_deref(),
    ) else {
        bail!("trust-pack verification requires --collateral-trust-pack, --collateral-publisher-key, --workload-trust-pack and --workload-publisher-key");
    };
    check_chain(args, has_chain)?;
    if args.measurements.is_some()
        || !args.measurement_publisher_key.is_empty()
        || !args.gcp_ak_root_cert.is_empty()
        || !args.azure_maa_cert.is_empty()
        || !args.aws_nitro_root_cert.is_empty()
        || !args.amd_ark_root_cert.is_empty()
        || !args.amd_snp_crl.is_empty()
        || args.amd_snp_security_policy.is_some()
        || args.aws_document_maximum_age_seconds.is_some()
        || args
            .aws_document_allowed_future_clock_difference_seconds
            .is_some()
        || args.trusted_workload_pcr23_sha256.is_some()
        || args.trusted_workload_pcr23_sha384.is_some()
    {
        bail!("trust packs supply certificates and measurement/workload policies; do not combine them with explicit certificate, policy, measurement or workload PCR flags");
    }
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let collateral = read(
        collateral,
        collateral_key,
        TrustPackKind::CollateralTrust,
        now,
    )?;
    let workload = read(workload, workload_key, TrustPackKind::WorkloadTrust, now)?;
    let strategy = tdx_dcap_automata_read_strategy(
        &args.tdx_dcap_automata_read_strategy,
        args.tdx_dcap_automata_multicall3_address.clone(),
    )?;
    // Use the same source selection and defaults as every existing cloud path.
    let tdx = tdx_dcap_collateral_config_with_read_strategy(
        args.tdx_dcap_collateral.clone(),
        args.tdx_dcap_pccs_url.clone(),
        args.tdx_dcap_automata_collateral_rpc_url.clone(),
        args.tdx_dcap_automata_pcs_dao.clone(),
        strategy,
    )?;
    Ok(Some(PackTrustSource::new(
        vec![collateral],
        vec![workload],
        tdx,
    )?))
}

fn read(path: &Path, key: &str, kind: TrustPackKind, now: u64) -> Result<TrustPack> {
    let key = hex::decode(key.strip_prefix("0x").unwrap_or(key))
        .context("trust-pack publisher key must be SEC1 ES256K hex")?;
    read_trust_pack_file(path, &TrustPackReadOptions::new(kind, key, now))
        .with_context(|| format!("verify {} trust pack {}", kind.as_str(), path.display()))
}

pub(super) fn tls_mode(
    source: PackTrustSource,
    expected_base_image: Option<&str>,
    reported_id: Option<[u8; 32]>,
) -> Result<PortalTlsVerificationMode> {
    let expected_id = expected_base_image
        .map(|reference| -> Result<[u8; 32]> {
            let reference: AppRef = reference.parse()?;
            Ok(atakit_cvm_encoding::base_image_id(
                &atakit_cvm_types::AppRef::new(
                    reference.publisher.into(),
                    reference.name,
                    reference.version,
                ),
            ))
        })
        .transpose()?;
    if let (Some(expected), Some(reported)) = (expected_id, reported_id) {
        if expected != reported {
            bail!("portal base_image_id does not match the expected base image");
        }
    }
    let base_image_id = expected_id
        .or(reported_id)
        .context("trust-pack verification requires an expected or portal-reported base image")?;
    Ok(PortalTlsVerificationMode::Packs {
        source,
        base_image_id,
    })
}

fn decode_fixed_hex<const N: usize>(value: &str, label: &str) -> Result<[u8; N]> {
    let bytes = hex::decode(value.trim().trim_start_matches("0x"))
        .with_context(|| format!("invalid {label} hex"))?;
    bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("{label} must be {N} bytes"))
}

/// Check the exact archive before sending an initialization request.
pub(super) fn check_initialization(
    verified: &atakit_cloud::init::VerifiedPortalTls,
    state: &atakit_cloud::state::DeployState,
) -> Result<()> {
    if verified.authority_kind() == Some(atakit_attestation_client::SessionAuthorityKind::Packs) {
        let archive =
            super::disk::saved_archive(Path::new(&state.archive_path), &state.archive_hash)?;
        check_workload_policy(verified, &archive)?;
    }
    Ok(())
}

fn manifest_measurements(
    inspected: &atakit_workload::InspectResult,
) -> Result<(
    atakit_cvm_types::AppRef,
    atakit_attestation_client::WorkloadManifestMeasurements<'_>,
)> {
    let publisher =
        decode_fixed_hex::<32>(&inspected.manifest.meta.publisher, "workload publisher")?;
    let expected_workload = atakit_cvm_types::AppRef::new(
        publisher,
        inspected.manifest.meta.name.clone(),
        inspected.manifest.meta.version.clone(),
    );
    let pcr23_sha256 = decode_fixed_hex::<32>(&inspected.pcr23_sha256, "workload PCR23 SHA-256")?;
    let pcr23_sha384 = decode_fixed_hex::<48>(&inspected.pcr23_sha384, "workload PCR23 SHA-384")?;
    let manifest_sha256 = decode_fixed_hex::<32>(&inspected.sha256, "workload manifest SHA-256")?;
    let manifest_sha384 = decode_fixed_hex::<48>(&inspected.sha384, "workload manifest SHA-384")?;
    Ok((
        expected_workload,
        atakit_attestation_client::WorkloadManifestMeasurements {
            pcr23_sha256,
            pcr23_sha384,
            manifest_sha256,
            manifest_sha384,
            attributes: &inspected.manifest.config.attributes,
        },
    ))
}

pub(super) fn preflight(
    source: &PackTrustSource,
    inspected: &atakit_workload::InspectResult,
) -> Result<()> {
    let (workload, measurements) = manifest_measurements(inspected)?;
    measurements.validate_pack(source, &workload)?;
    Ok(())
}

pub(super) fn check_workload_policy(
    verified: &atakit_cloud::init::VerifiedPortalTls,
    inspected: &atakit_workload::InspectResult,
) -> Result<()> {
    let (workload, measurements) = manifest_measurements(inspected)?;
    verified.enforce_packed_workload_policy(
        &workload,
        measurements.pcr23_sha256,
        measurements.pcr23_sha384,
        measurements.manifest_sha256,
        measurements.manifest_sha384,
        measurements.attributes,
    )?;
    Ok(())
}
