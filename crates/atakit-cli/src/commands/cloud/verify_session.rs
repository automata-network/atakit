use atakit_attestation::gpu::{CollateralBytes, NvidiaCollateral};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use atakit_attestation_client::TrustedWorkloadSessionPolicy;
use atakit_cloud::cli::{SessionVerificationArgs, VerifySessionArgs};
use atakit_cloud::init;
use atakit_cloud::init::{ChainTrustSource, ExplicitTrustSource};
use atakit_cloud::session::{
    verify_portal_session, PortalSessionVerificationRequest, SessionVerificationMode,
};
use atakit_cloud::state::{DeployState, DeployStatus};
use atakit_cloud::DEFAULT_PORTAL_STATUS_PORT;
use atakit_core::Env;
use atakit_cvm_types::AppRef;
use owo_colors::OwoColorize;

use super::session_access::{connect_attestation_client, decode_hex_32, decode_hex_48};
use super::{resolve_instance, resolve_verifier_tls_measurement_policy};
use crate::config::Config;

/// Parse a canonical `<publisher>/<name>:<version>` reference.
///
/// Chain and signed-pack modes select policies by the expected subject identity.
fn parse_ref(value: &str, what: &str) -> Result<AppRef> {
    value
        .parse()
        .with_context(|| format!("invalid {what} reference '{value}'"))
}

struct VerificationSubject {
    expected_gcp_instance: Option<atakit_attestation::GcpInstanceIdentity>,
    host: String,
    status_port: u16,
    base_image_ref: String,
    workload_ref: String,
}

fn read_collateral(path: &Path) -> Result<CollateralBytes> {
    use std::io::Read;
    let mut bytes = Vec::new();
    let limit = 1024 * 1024;
    std::fs::File::open(path)
        .with_context(|| format!("open {}", path.display()))?
        .take(limit + 1)
        .read_to_end(&mut bytes)?;
    anyhow::ensure!(
        bytes.len() <= limit as usize,
        "NVIDIA collateral file exceeds 1 MiB"
    );
    serde_json::from_slice::<NvidiaCollateral>(&bytes)?.decode()
}

pub async fn run(args: VerifySessionArgs, env: &Env, config: &Config) -> Result<()> {
    if args.instance.is_none() && args.target.is_some() {
        bail!("--target requires a local deployment instance");
    }
    let local = args
        .instance
        .as_ref()
        .map(|instance| resolve_instance(&env.data_dir, instance, args.target.as_deref()))
        .transpose()?;
    let state = local
        .as_ref()
        .map(|(target, name)| atakit_cloud::state::state_path(&env.data_dir, target, name));
    let report_path = if let Some(path) = &args.report {
        path.clone()
    } else if let Some((target, name)) = &local {
        session_report_path(&env.data_dir, target, name)
    } else {
        PathBuf::from("session-verification-report.json")
    };
    check_report_inputs(
        &report_path,
        &args,
        &env.config_dir.join("config.toml"),
        state.as_deref(),
    )?;
    match std::fs::remove_file(&report_path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error).context(format!("clear previous report {}", report_path.display()))
        }
    }
    let supplied = args
        .nvidia_collateral
        .as_deref()
        .map(read_collateral)
        .transpose()?;
    let subject = resolve_subject_with_local(
        &args,
        local
            .as_ref()
            .map(|(target, name)| (target.as_str(), name.as_str())),
        env,
        &atakit_cloud::diagnose::DiagnosticRunner,
    )
    .await?;
    let verification = SessionVerificationArgs {
        trust_pack: args.trust_pack,
        ..args.verification
    };
    let mode = verification_mode(&verification, &subject, env, config).await?;

    eprintln!("Verify portal TLS and current session...");
    let outcome = verify_portal_session(PortalSessionVerificationRequest {
        expected_gcp_instance: subject.expected_gcp_instance,
        host: subject.host.clone(),
        status_port: subject.status_port,
        resolved_address: None,
        mode,
        report_path: None,
        required_binding: None,
    })
    .await
    .map_err(|error| anyhow::anyhow!("{error}"))?;
    let mut verified = outcome.session;
    let mut provenance = outcome.portal_tls.trust_provenance().clone();
    let gpu = atakit_attestation_client::gpu::verify_session_gpu(
        &mut verified,
        &mut provenance,
        args.require_gpu,
        supplied.as_ref(),
        tokio::time::Instant::now() + std::time::Duration::from_secs(360),
    )
    .await
    .or_else(|error| {
        write_gpu_failure(&report_path, std::mem::take(&mut verified.checks), error)
    })?;
    if let Some(path) = args.nvidia_collateral.as_deref() {
        for source in provenance.inputs.values_mut() {
            if matches!(
                source,
                atakit_attestation_client::TrustInputSource::Request { .. }
            ) {
                *source = atakit_attestation_client::TrustInputSource::File {
                    flag: "--nvidia-collateral".into(),
                    paths: vec![path.display().to_string()],
                };
            }
        }
    }

    // Provenance is reported alongside the verified session so an operator can
    // see which authority supplied each trust input. `flatten` keeps every
    // field the report already carried at the top level.
    #[derive(serde::Serialize)]
    struct SessionVerificationReport<'a> {
        #[serde(flatten)]
        session: &'a atakit_attestation::VerifiedSession,
        gpu: atakit_attestation_client::gpu::GpuResult,
        trust_provenance: &'a atakit_cloud::init::TrustProvenance,
    }
    let report = SessionVerificationReport {
        session: &verified,
        gpu,
        trust_provenance: &provenance,
    };
    write_session_report(&report_path, &report)?;

    println!();
    println!("{}", "==> Session verified off-chain".green().bold());
    println!("    Session:  0x{}", hex::encode(verified.session_id));
    println!("    Binding:  {:?}", verified.binding_mode);
    println!("    Checks:   {}", verified.checks.len());
    if report.gpu.status == "not_checked" {
        println!("    GPU:      not_checked (GPU evidence present; pass --require-gpu to verify)");
    } else {
        println!("    GPU:      {}", report.gpu.status);
    }
    if let (Some(driver), Some(driver_tag), Some(vbios), Some(vbios_tag)) = (
        &report.gpu.driver_reference,
        &report.gpu.driver_reference_tag_id,
        &report.gpu.vbios_reference,
        &report.gpu.vbios_reference_tag_id,
    ) {
        println!("    Driver reference: {driver} (tagId {driver_tag})");
        println!("    VBIOS reference: {vbios} (tagId {vbios_tag})");
    }
    println!("    Report:   {}", report_path.display());
    Ok(())
}

fn check_report_inputs(
    report: &Path,
    args: &VerifySessionArgs,
    config: &Path,
    state: Option<&Path>,
) -> Result<()> {
    let verification = &args.verification;
    let pack = verification
        .measurements
        .as_deref()
        .map(atakit_attestation_client::trust::measurement::measurement_pack_paths);
    let inputs = [
        Some(config),
        state,
        args.nvidia_collateral.as_deref(),
        args.trust_pack.workload_trust_pack.as_deref(),
        args.trust_pack.collateral_trust_pack.as_deref(),
        verification.measurements.as_deref(),
        pack.as_ref().map(|paths| paths.0.as_path()),
        pack.as_ref().map(|paths| paths.1.as_path()),
        verification.amd_snp_security_policy.as_deref(),
        verification.tdx_dcap_collateral.as_deref(),
    ]
    .into_iter()
    .flatten()
    .chain(
        [
            &verification.azure_maa_cert,
            &verification.gcp_ak_root_cert,
            &verification.aws_nitro_root_cert,
            &verification.amd_ark_root_cert,
            &verification.amd_snp_crl,
        ]
        .into_iter()
        .flatten()
        .map(PathBuf::as_path),
    );
    // Device and inode identify a file across relative paths, symlinks and hard links.
    use std::os::unix::fs::MetadataExt;
    let identity =
        |path: &Path| std::fs::metadata(path).map(|metadata| (metadata.dev(), metadata.ino()));
    let report_id = identity(report).ok();
    for input in inputs {
        if report == input || report_id.is_some_and(|id| identity(input).ok() == Some(id)) {
            bail!(
                "report {} conflicts with input file {}",
                report.display(),
                input.display()
            );
        }
    }
    Ok(())
}

async fn verification_mode(
    verification: &SessionVerificationArgs,
    subject: &VerificationSubject,
    env: &Env,
    config: &Config,
) -> Result<SessionVerificationMode> {
    if let Some(source) = super::trust_pack::load(verification, verification.chain.is_some())? {
        let base_image = parse_ref(&subject.base_image_ref, "base image")?;
        return Ok(SessionVerificationMode::Packs {
            source,
            base_image_id: atakit_cvm_encoding::base_image_id(&base_image),
            workload: parse_ref(&subject.workload_ref, "workload")?,
        });
    }
    let chain_client = match verification.chain.as_deref() {
        Some(chain_name) => {
            let chain = config
                .chains
                .get(chain_name)
                .ok_or_else(|| anyhow::anyhow!("chain '{chain_name}' not found in config"))?;
            Some(connect_attestation_client(chain_name, chain).await?)
        }
        None => None,
    };

    let tls_verification_trust =
        init::load_tls_verification_trust(init::TlsVerificationTrustFiles {
            gcp_ak_root_certs: &verification.gcp_ak_root_cert,
            azure_maa_certs: &verification.azure_maa_cert,
            aws_nitro_root_certs: &verification.aws_nitro_root_cert,
            amd_ark_root_certs: &verification.amd_ark_root_cert,
            amd_snp_crls: &verification.amd_snp_crl,
            amd_snp_security_policy: verification.amd_snp_security_policy.as_deref(),
            aws_document_maximum_age_seconds: verification.aws_document_maximum_age_seconds,
            aws_document_allowed_future_clock_difference_seconds: verification
                .aws_document_allowed_future_clock_difference_seconds,
        })
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    let automata_read_strategy = init::tdx_dcap_automata_read_strategy(
        &verification.tdx_dcap_automata_read_strategy,
        verification.tdx_dcap_automata_multicall3_address.clone(),
    )
    .map_err(|error| anyhow::anyhow!("{error}"))?;
    let tdx_dcap = init::tdx_dcap_collateral_config_with_read_strategy(
        verification.tdx_dcap_collateral.clone(),
        verification.tdx_dcap_pccs_url.clone(),
        verification.tdx_dcap_automata_collateral_rpc_url.clone(),
        verification.tdx_dcap_automata_pcs_dao.clone(),
        automata_read_strategy,
    )
    .map_err(|error| anyhow::anyhow!("{error}"))?;

    // One authority per verification, chosen once. Each mode carries only the
    // policies its own authority supplies, so there is no combination left to
    // validate afterwards.
    Ok(match &chain_client {
        Some(client) => {
            let mut conflicting: Vec<&str> = tls_verification_trust
                .sources
                .keys()
                .map(String::as_str)
                .collect();
            // `--measurements` is an operator-supplied base-image policy, which
            // belongs to explicit mode. Chain mode reads that policy from the
            // registry, so accepting both would be the mixed trust the
            // exclusive-source rule forbids.
            if verification.measurements.is_some() {
                conflicting.push("--measurements");
            }
            if !conflicting.is_empty() {
                bail!(
                    "--chain resolves every trust input from the registry, so {} cannot also be supplied; drop them, or drop --chain to verify explicitly",
                    conflicting.join(", ")
                );
            }
            if verification.trusted_workload_pcr23_sha256.is_some()
                || verification.trusted_workload_pcr23_sha384.is_some()
            {
                bail!(
                    "--chain resolves the registered workload policy from the registry, so --trusted-workload-pcr23-sha256 and --trusted-workload-pcr23-sha384 cannot also be supplied"
                );
            }
            SessionVerificationMode::Chain {
                source: ChainTrustSource::from_client(client.clone(), tdx_dcap),
                base_image: parse_ref(&subject.base_image_ref, "base image")?,
                workload: parse_ref(&subject.workload_ref, "workload")?,
            }
        }
        None => {
            let workload_policy = match (
                verification.trusted_workload_pcr23_sha256.as_deref(),
                verification.trusted_workload_pcr23_sha384.as_deref(),
            ) {
                (Some(sha256), Some(sha384)) => TrustedWorkloadSessionPolicy::from_manifest_pcr23(
                    &subject.workload_ref,
                    decode_hex_32(sha256, "--trusted-workload-pcr23-sha256")?,
                    decode_hex_48(sha384, "--trusted-workload-pcr23-sha384")?,
                )?,
                (None, None) => bail!(
                    "no trusted workload collateral is available; supply signed trust packs, select a verifier chain with --chain or provide both --trusted-workload-pcr23-sha256 and --trusted-workload-pcr23-sha384"
                ),
                _ => bail!(
                    "--trusted-workload-pcr23-sha256 and --trusted-workload-pcr23-sha384 must be supplied together"
                ),
            };
            let measurement_policy = resolve_verifier_tls_measurement_policy(
                verification.measurements.as_deref(),
                &subject.base_image_ref,
                &verification.measurement_publisher_key,
                &env.data_dir,
                None,
            )
            .await?;
            SessionVerificationMode::Explicit {
                source: ExplicitTrustSource::new(tls_verification_trust, tdx_dcap)
                    .map_err(|error| anyhow::anyhow!("{error}"))?,
                measurement_policy: Box::new(measurement_policy),
                workload_policy,
            }
        }
    })
}

fn write_session_report(path: &Path, report: &impl serde::Serialize) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("create report directory {}", parent.display()))?;
    }
    std::fs::write(path, serde_json::to_vec_pretty(report)?)
        .with_context(|| format!("write session report {}", path.display()))
}

fn write_gpu_failure(
    path: &Path,
    checks: Vec<atakit_attestation::SessionVerificationCheck>,
    error: anyhow::Error,
) -> Result<atakit_attestation_client::gpu::GpuResult> {
    let failure = atakit_attestation_client::gpu::verification_failure(checks, &error);
    write_session_report(path, &failure)
        .with_context(|| format!("GPU verification failed: {error:#}"))?;
    Err(error)
}

pub async fn collect(args: atakit_cloud::cli::NvidiaCollateralArgs, env: &Env) -> Result<()> {
    anyhow::ensure!(
        !args.out.try_exists()?,
        "output already exists: {}",
        args.out.display()
    );
    let (host, port) = match (args.instance, args.host) {
        (Some(instance), None) => {
            let (target, instance) =
                resolve_instance(&env.data_dir, &instance, args.target.as_deref())?;
            let state = DeployState::load(&env.data_dir, &target, &instance)?;
            let (host, port, _) = super::session_access::current_portal_endpoints(
                &state,
                &atakit_cloud::diagnose::DiagnosticRunner,
            )
            .await?;
            (host, port)
        }
        (None, Some(host)) => (host, DEFAULT_PORTAL_STATUS_PORT),
        _ => bail!("choose one instance or --host"),
    };
    let files = atakit_attestation_client::gpu::collect_from_portal(
        &host,
        args.status_port.unwrap_or(port),
        tokio::time::Instant::now() + std::time::Duration::from_secs(360),
    )
    .await?;
    write_new_collateral(&args.out, &files)?;
    println!("Saved NVIDIA collateral to {}", args.out.display());
    Ok(())
}

fn write_new_collateral(path: &Path, files: &NvidiaCollateral) -> Result<()> {
    let parent = path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(std::path::Path::new("."));
    let mut output = tempfile::NamedTempFile::new_in(parent)?;
    serde_json::to_writer_pretty(output.as_file_mut(), files)?;
    output
        .persist_noclobber(path)
        .with_context(|| format!("write {}", path.display()))?;
    Ok(())
}

async fn resolve_subject_with_local(
    args: &VerifySessionArgs,
    resolved_local: Option<(&str, &str)>,
    env: &Env,
    runner: &dyn atakit_cloud::CommandRunner,
) -> Result<VerificationSubject> {
    if args.instance.is_none() && args.target.is_some() {
        bail!("--target requires a local deployment instance");
    }
    let local = match resolved_local {
        Some((target_name, instance_name)) => Some(
            load_resolved_local_subject(
                target_name,
                instance_name,
                env,
                args.host.as_deref(),
                runner,
            )
            .await?,
        ),
        None => None,
    };

    let host = args
        .host
        .clone()
        .or_else(|| local.as_ref().map(|value| value.host.clone()))
        .ok_or_else(|| {
            anyhow::anyhow!(
                "instance identity is required; provide --host or a local target/instance shortcut"
            )
        })?;
    let status_port = args
        .status_port
        .or_else(|| local.as_ref().map(|value| value.status_port))
        .unwrap_or(DEFAULT_PORTAL_STATUS_PORT);
    let base_image_ref = args
        .verification
        .base_image
        .clone()
        .or_else(|| {
            local
                .as_ref()
                .and_then(|value| value.base_image_ref.clone())
        })
        .ok_or_else(|| {
            anyhow::anyhow!(
                "canonical base-image reference is required; provide --base-image because the local deployment has no unambiguous base_image_ref"
            )
        })?;
    let workload_ref = args
        .workload_ref
        .clone()
        .or_else(|| local.as_ref().map(|value| value.workload_ref.clone()))
        .ok_or_else(|| {
            anyhow::anyhow!(
                "canonical workload reference is required; provide --workload-ref or a local deployment shortcut"
            )
        })?;
    validate_name_version(&base_image_ref, "--base-image")?;
    validate_name_version(&workload_ref, "--workload-ref")?;

    Ok(VerificationSubject {
        expected_gcp_instance: local.and_then(|s| s.expected_gcp_instance),
        host,
        status_port,
        base_image_ref,
        workload_ref,
    })
}

struct LocalSubjectDefaults {
    expected_gcp_instance: Option<atakit_attestation::GcpInstanceIdentity>,
    host: String,
    status_port: u16,
    base_image_ref: Option<String>,
    workload_ref: String,
}

#[cfg(test)]
async fn load_local_subject(
    instance: &str,
    target_filter: Option<&str>,
    env: &Env,
    host_override: Option<&str>,
    runner: &dyn atakit_cloud::CommandRunner,
) -> Result<LocalSubjectDefaults> {
    let (target_name, instance_name) = resolve_instance(&env.data_dir, instance, target_filter)?;
    load_resolved_local_subject(&target_name, &instance_name, env, host_override, runner).await
}

async fn load_resolved_local_subject(
    target_name: &str,
    instance_name: &str,
    env: &Env,
    host_override: Option<&str>,
    runner: &dyn atakit_cloud::CommandRunner,
) -> Result<LocalSubjectDefaults> {
    let state = DeployState::load(&env.data_dir, target_name, instance_name)
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    if !matches!(state.status, DeployStatus::Deployed { .. }) {
        bail!("deployment {target_name}/{instance_name} is not deployed");
    }
    if state.workload_name.is_empty() || state.workload_version.is_empty() {
        bail!("deployment {target_name}/{instance_name} has no initialized workload");
    }
    let (host, status_port) = match host_override {
        Some(host) => {
            let status_port = if state.platform == atakit_cloud::PlatformKind::Qemu {
                super::portal_endpoints(&state)?.1
            } else {
                state.portal_ports.status
            };
            (host.to_owned(), status_port)
        }
        None => {
            let (host, status_port, _) =
                super::session_access::current_portal_endpoints(&state, runner).await?;
            (host, status_port)
        }
    };
    Ok(LocalSubjectDefaults {
        expected_gcp_instance: super::session_access::saved_gcp_sev_instance(&state)?,
        host,
        status_port,
        base_image_ref: state.base_image_ref,
        workload_ref: format!(
            "{}/{}:{}",
            state.workload_publisher, state.workload_name, state.workload_version
        ),
    })
}

fn validate_name_version(value: &str, flag: &str) -> Result<()> {
    let Some((name, version)) = value.split_once(':') else {
        bail!("{flag} requires NAME:VERSION, got {value:?}");
    };
    if name.is_empty() || version.is_empty() {
        bail!("{flag} requires NAME:VERSION, got {value:?}");
    }
    Ok(())
}

fn session_report_path(data_dir: &std::path::Path, target: &str, instance: &str) -> PathBuf {
    data_dir
        .join("cloud")
        .join("deployments")
        .join(target)
        .join(format!("{instance}.session-verification-report.json"))
}

#[cfg(test)]
mod tests {
    use super::*;

    use clap::Parser;

    #[derive(Parser)]
    struct Command {
        #[command(flatten)]
        args: VerifySessionArgs,
    }

    #[tokio::test]
    async fn verify_session_refuses_packs_mixed_with_another_policy_authority() {
        let publisher = format!("0x{}", "11".repeat(32));
        let base = format!("{publisher}/automata-linux:v1");
        let workload = format!("{publisher}/test:v1");
        let pack_args = [
            "verify-session",
            "--host",
            "127.0.0.1",
            "--base-image",
            &base,
            "--workload-ref",
            &workload,
            "--workload-trust-pack",
            "workload.atatp",
            "--workload-publisher-key",
            "11",
            "--collateral-trust-pack",
            "collateral.atatp",
            "--collateral-publisher-key",
            "22",
        ];
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("report.json");
        for (extra, expected) in [
            (
                vec!["--measurements", "file"],
                "do not combine them with explicit",
            ),
            (
                vec!["--gcp-ak-root-cert", "file"],
                "do not combine them with explicit",
            ),
            (
                vec!["--amd-snp-crl", "file"],
                "do not combine them with explicit",
            ),
            (
                vec!["--amd-snp-security-policy", "file"],
                "do not combine them with explicit",
            ),
            (vec!["--chain", "test"], "trust packs cannot be combined"),
            (
                vec![
                    "--trusted-workload-pcr23-sha256",
                    "00",
                    "--trusted-workload-pcr23-sha384",
                    "00",
                ],
                "do not combine them with explicit",
            ),
        ] {
            let command = Command::try_parse_from(
                pack_args
                    .iter()
                    .copied()
                    .chain(["--report", path.to_str().unwrap()])
                    .chain(extra),
            )
            .unwrap();
            let error = run(command.args, &Env::from_env(), &Config::default())
                .await
                .unwrap_err();
            assert!(error.to_string().contains(expected), "{error:#}");
        }
    }

    #[tokio::test]
    async fn invalid_collateral_clears_previous_success_report() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("report.json");
        let invalid = directory.path().join("invalid.json");
        std::fs::write(&invalid, "{").unwrap();
        std::fs::write(&path, r#"{"gpu":{"status":"verified"}}"#).unwrap();
        let command = Command::try_parse_from([
            "verify-session",
            "--host",
            "127.0.0.1",
            "--base-image",
            "base:v1",
            "--workload-ref",
            "workload:v1",
            "--report",
            path.to_str().unwrap(),
            "--require-gpu",
            "--nvidia-collateral",
            invalid.to_str().unwrap(),
        ])
        .unwrap();
        assert!(run(command.args, &Env::from_env(), &Config::default())
            .await
            .is_err());
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn report_collision_preserves_collateral_and_measurement_pack_inputs() {
        let directory = tempfile::tempdir().unwrap();
        let input = directory.path().join("measurement-pack.json");
        std::fs::write(&input, b"original").unwrap();
        let alias = directory.path().join("report");
        std::os::unix::fs::symlink(&input, &alias).unwrap();
        let hard_link = directory.path().join("hard-link");
        std::fs::hard_link(&input, &hard_link).unwrap();
        for flags in [
            vec![
                "--require-gpu",
                "--nvidia-collateral",
                input.to_str().unwrap(),
            ],
            vec!["--measurements", directory.path().to_str().unwrap()],
            vec!["--gcp-ak-root-cert", input.to_str().unwrap()],
        ] {
            for report in [&input, &alias, &hard_link] {
                let command = Command::try_parse_from(
                    ["verify-session", "--report", report.to_str().unwrap()]
                        .into_iter()
                        .chain(flags.iter().copied()),
                )
                .unwrap();
                let error = run(command.args, &Env::from_env(), &Config::default())
                    .await
                    .unwrap_err();
                assert!(
                    error.to_string().contains("conflicts with input"),
                    "{error}"
                );
                assert_eq!(std::fs::read(report).unwrap(), b"original");
            }
        }
    }

    #[tokio::test]
    async fn ambiguous_instance_fails_before_removing_report_or_state_files() {
        let directory = tempfile::tempdir().unwrap();
        let env = Env {
            config_dir: directory.path().join("config"),
            data_dir: directory.path().join("data"),
            cache_dir: directory.path().join("cache"),
            image_dir: directory.path().join("images"),
            workload_dir: directory.path().join("workloads"),
        };
        let mut state_paths = Vec::new();
        for target in ["target-a", "target-b"] {
            let path = atakit_cloud::state::state_path(&env.data_dir, target, "shared-vm");
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, format!("{target}-state")).unwrap();
            state_paths.push(path);
        }
        let command = Command::try_parse_from([
            "verify-session",
            "shared-vm",
            "--report",
            state_paths[0].to_str().unwrap(),
        ])
        .unwrap();
        let error = run(command.args, &env, &Config::default())
            .await
            .unwrap_err();
        assert!(
            error.to_string().to_lowercase().contains("multiple")
                || error.to_string().to_lowercase().contains("ambiguous"),
            "{error:#}"
        );
        assert_eq!(
            std::fs::read_to_string(&state_paths[0]).unwrap(),
            "target-a-state"
        );
        assert_eq!(
            std::fs::read_to_string(&state_paths[1]).unwrap(),
            "target-b-state"
        );
    }

    #[test]
    fn gpu_failure_writes_completed_checks_and_the_error_before_returning() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("reports/session.json");
        let passed = atakit_attestation::SessionVerificationCheck {
            name: "session-key-possession".into(),
            valid: true,
            detail: None,
        };
        let error = anyhow::anyhow!("missing OCSP response").context("verify NVIDIA certificate");
        let detail = format!("{error:#}");
        assert_eq!(
            format!(
                "{:#}",
                write_gpu_failure(&path, vec![passed], error).unwrap_err()
            ),
            detail
        );
        let report: atakit_attestation::SessionVerificationFailure =
            serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        assert_eq!(report.checks.len(), 2);
        assert_eq!(report.checks[0].name, "session-key-possession");
        assert!(report.checks[0].valid);
        assert_eq!(report.checks[1].name, "gpu-verification");
        assert!(!report.checks[1].valid);
        assert_eq!(report.checks[1].detail.as_deref(), Some(detail.as_str()));
        assert_eq!(report.errors, [detail]);
    }

    #[test]
    fn collateral_file_is_validated_and_never_overwrites_existing_output() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("files.json");
        let bytes = CollateralBytes {
            driver: vec![1],
            vbios: vec![2],
            responses: vec![vec![3]],
        };
        write_new_collateral(&path, &bytes.encode()).unwrap();
        assert_eq!(read_collateral(&path).unwrap().responses, bytes.responses);
        let original = std::fs::read(&path).unwrap();
        assert!(write_new_collateral(&path, &bytes.encode()).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), original);
        let mut invalid = bytes.encode();
        invalid.driver_reference = "bad==".into();
        std::fs::write(&path, serde_json::to_vec(&invalid).unwrap()).unwrap();
        assert!(read_collateral(&path).is_err());
    }

    struct LiveAddressRunner {
        id: &'static str,
    }

    #[async_trait::async_trait]
    impl atakit_cloud::CommandRunner for LiveAddressRunner {
        async fn run_capture(
            &self,
            program: &str,
            _: &[&str],
        ) -> std::result::Result<atakit_cloud::CommandOutput, atakit_cloud::CloudError> {
            assert_ne!(self.id, "must-not-query");
            assert_eq!(program, "gcloud");
            Ok(atakit_cloud::CommandOutput {
                status: 0,
                stdout: serde_json::json!({"id": self.id, "status": "RUNNING",
                    "networkInterfaces": [{"accessConfigs": [{"natIP": "192.0.2.20"}]}]})
                .to_string(),
                stderr: String::new(),
            })
        }
        async fn run_stream(
            &self,
            _: &str,
            _: &[&str],
            _: bool,
        ) -> std::result::Result<atakit_cloud::CommandOutput, atakit_cloud::CloudError> {
            panic!("address lookup must be read-only")
        }
    }

    #[test]
    fn canonical_references_require_name_and_version() {
        assert!(validate_name_version("automata-linux:v1", "--base-image").is_ok());
        assert!(validate_name_version("automata-linux", "--base-image").is_err());
        assert!(validate_name_version(":v1", "--base-image").is_err());
    }

    #[tokio::test]
    async fn local_deployment_subject_uses_live_address_and_workload_publisher() {
        use atakit_cloud::{
            GcpResources, NewDeployParams, PersistedInitEnv, PlatformKind, PortalPorts,
        };

        let publisher = "0x9f2c1d3e4a5b6c7d8e9f0a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f";
        let root = tempfile::tempdir().unwrap();
        let data_dir = root.path().join("data");
        let env = Env {
            data_dir: data_dir.clone(),
            config_dir: root.path().join("config"),
            cache_dir: root.path().join("cache"),
            image_dir: data_dir.join("images"),
            workload_dir: data_dir.join("workloads"),
        };
        let mut state = DeployState::new(NewDeployParams {
            instance_name: "test-instance".to_string(),
            workload_publisher: publisher.to_string(),
            workload_name: "fedora-oci".to_string(),
            workload_version: "v0.0.16".to_string(),
            target_name: "test-target".to_string(),
            provider_name: "test-provider".to_string(),
            platform: PlatformKind::Gcp,
            image_ref: "automata-linux:v0.2.8-debug".to_string(),
            base_image_ref: Some(format!("{publisher}/automata-linux:v0.2.8-debug")),
            archive_path: "/tmp/fedora-oci-v0.0.16.atawl".to_string(),
            archive_hash: "unused".to_string(),
            init_env: PersistedInitEnv::default(),
            portal_ports: PortalPorts::default(),
            total_steps: 7,
        });
        state.status = DeployStatus::Deployed {
            ip: "192.0.2.10".to_string(),
        };
        state.cloud_instance_id = Some("original".into());
        state.resources.gcp = Some(GcpResources {
            instance: Some("vm".into()),
            external_ip: Some("192.0.2.10".to_string()),
            ..Default::default()
        });
        state.save(&env.data_dir).unwrap();

        let runner = LiveAddressRunner { id: "original" };
        let subject = load_local_subject("test-instance", Some("test-target"), &env, None, &runner)
            .await
            .unwrap();
        assert_eq!(subject.host, "192.0.2.20");
        assert_eq!(subject.status_port, state.portal_ports.status);
        assert!(load_local_subject(
            "test-instance",
            Some("test-target"),
            &env,
            None,
            &LiveAddressRunner { id: "replacement" }
        )
        .await
        .is_err());
        let explicit = load_local_subject(
            "test-instance",
            Some("test-target"),
            &env,
            Some("192.0.2.30"),
            &LiveAddressRunner {
                id: "must-not-query",
            },
        )
        .await
        .unwrap();
        assert_eq!(explicit.host, "192.0.2.30");
        state.platform = PlatformKind::Qemu;
        state.resources.qemu = Some(atakit_cloud::state::QemuResources {
            host_status_port: 12024,
            host_init_port: 11024,
            ..Default::default()
        });
        state.save(&env.data_dir).unwrap();
        for host_override in [None, Some("192.0.2.30")] {
            let local = load_local_subject(
                "test-instance",
                Some("test-target"),
                &env,
                host_override,
                &LiveAddressRunner {
                    id: "must-not-query",
                },
            )
            .await
            .unwrap();
            assert_eq!(local.host, host_override.unwrap_or("127.0.0.1"));
            assert_eq!(local.status_port, 12024);
        }

        assert_eq!(
            subject.workload_ref,
            format!("{publisher}/fedora-oci:v0.0.16")
        );
    }
}
