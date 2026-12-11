use std::collections::BTreeMap;

use anyhow::{bail, Result};
use atakit_cloud::init::{self, InitConfig, PortalTerminalState};
use atakit_core::Env;
use atakit_workload::cli::InitArgs;
use owo_colors::OwoColorize;

use crate::commands::cloud::{
    effective_prover_credential, init_chain_from_config, init_key_from_config, registration_is_off,
    resolve_explicit_tls_measurement_policy, resolve_init_pcr_policy, resolve_remote_atawl_source,
    resolve_unmeasured_tar, resolve_workload, synthesize_off_init_chain,
    synthesize_self_generated_key,
};
use crate::config::Config;
use crate::progress::IndicatifReporter;

pub async fn run(args: InitArgs, env: &Env, config: &Config) -> Result<()> {
    crate::commands::cloud::disk::protect_named_passphrase_fds(&args.disk_passphrase_fd);
    // 1. Parse address into (host, init_port). Default port 1024; status = init + 1000.
    let (host, init_port) = parse_address(&args.address)?;
    let status_port = init_port
        .checked_add(1000)
        .ok_or_else(|| anyhow::anyhow!("init port {init_port} + 1000 overflows u16"))?;

    // 2. Resolve workload.
    let resolved = resolve_workload(
        &args.source,
        &args.dir,
        env,
        config,
        args.skip_freshness_check,
        args.unmeasured_data_root
            .as_deref()
            .or(args.unmeasured_data_dir.as_deref()),
    )?;
    let archive_path = resolved.archive_path;
    let archive_sha256 = resolved.archive_sha256;
    let archive_size_bytes = resolved.archive_size_bytes;
    let workload_publisher = format!("{:#x}", resolved.publisher);
    let workload_name = resolved.name;
    let workload_version = resolved.version;
    let workload_attributes = resolved.attributes;
    let workload_app_ref = automata_tee_workload_measurement::types::AppRef::new(
        workload_publisher
            .parse()
            .map_err(|error| anyhow::anyhow!("invalid workload publisher: {error}"))?,
        workload_name.clone(),
        workload_version.clone(),
    );
    let remote_atawl_source = resolve_remote_atawl_source(
        args.atawl_uri.as_deref(),
        args.atawl_sha256.as_deref(),
        archive_size_bytes,
        &archive_sha256,
        &workload_app_ref,
    )?;

    // Collect unmeasured-data files. Explicit root flags take precedence over
    // the default <workload-dir>/unmeasured-data root.
    let unmeasured_tar = resolve_unmeasured_tar(
        &env.cache_dir,
        &resolved.unmeasured_data_paths,
        &resolved.manifest.unmeasured_env_files,
        args.unmeasured_data_root.as_ref(),
        args.unmeasured_data_dir.as_ref(),
        resolved.workload_dir.as_ref(),
        args.no_unmeasured_data,
    )?;

    // 3. Validate and load operator-supplied disk passphrases before resolving
    //    keys (which may spawn `[keys]` command subprocesses) or touching the portal.
    let declared: BTreeMap<String, Vec<String>> = resolved
        .disks
        .iter()
        .map(|(name, (_, _, methods))| (name.clone(), methods.clone()))
        .collect();
    init::disk_init_without_passphrases(&args.disk_passphrase)?;
    let disk_passphrases = crate::commands::cloud::disk::load_named_passphrases(
        &args.disk_passphrase_file,
        &args.disk_passphrase_fd,
        &declared,
        args.yes,
    )?;

    // Display the hash of the exact archive snapshot inspected above.
    let archive_hash = hex::encode(archive_sha256);

    // 4. Resolve init env. No target available, so fall back to [cloud.defaults] only.
    let defaults = &config.cloud.defaults;
    let chain_name = if args.no_chain {
        None
    } else {
        args.chain.clone().or_else(|| defaults.chain.clone())
    };
    let owner_key_name = args
        .owner_key
        .clone()
        .or_else(|| defaults.owner_key.clone());
    let gas_wallet_name = args
        .gas_wallet
        .clone()
        .or_else(|| defaults.gas_wallet.clone());

    let registration = defaults.registration.as_deref();
    if args.no_chain && !registration_is_off(registration) {
        bail!(
            "--no-chain requires [cloud.defaults] registration = \"off\"; \
             on-chain registration needs a chain"
        );
    }
    let init_chain = match chain_name.as_deref() {
        Some(name) => match config.chains.get(name) {
            Some(chain) => {
                let prover = chain
                    .prover
                    .as_ref()
                    .and_then(|name| config.provers.get(name));
                init_chain_from_config(name, chain, registration, prover).await?
            }
            None if registration_is_off(registration) => synthesize_off_init_chain(),
            None => bail!("chain '{name}' not found in [chains]"),
        },
        None if registration_is_off(registration) => synthesize_off_init_chain(),
        None => {
            bail!(
                "chain required: pass --chain or set [cloud.defaults] chain \
                 (or set [cloud.defaults] registration = \"off\" to disable on-chain registration)"
            )
        }
    };
    let registration_off = registration_is_off(registration);
    let owner_init = match owner_key_name.as_deref() {
        Some(name) => match config.keys.get(name) {
            Some(spec) => init_key_from_config(name, spec, false)?,
            None if registration_off => synthesize_self_generated_key(),
            None => bail!("key '{name}' not found in [keys]"),
        },
        None if registration_off => synthesize_self_generated_key(),
        None => bail!("owner key required: pass --owner-key or set [cloud.defaults] owner_key"),
    };
    let gas_init = match gas_wallet_name.as_deref() {
        Some(name) => match config.keys.get(name) {
            Some(spec) => init_key_from_config(name, spec, false)?,
            None if registration_off => synthesize_self_generated_key(),
            None => bail!("key '{name}' not found in [keys]"),
        },
        None => synthesize_self_generated_key(),
    };
    // The prover credential must be separate from the gas wallet.
    let prover_credential_name = effective_prover_credential(
        config,
        chain_name.as_deref(),
        defaults.prover_credential.clone(),
        registration_off,
    )?;
    let prover_init = if registration_off {
        None
    } else {
        match prover_credential_name.as_deref() {
            Some(name) => match config.keys.get(name) {
                Some(spec) => Some(init_key_from_config(name, spec, false)?),
                None => bail!("key '{name}' not found in [keys]"),
            },
            None => None,
        }
    };

    let mut init_config = InitConfig {
        runtime_cpu: Default::default(),
        runtime_disks: Default::default(),
        thp: None,
        local_ssd: None,
        disk_setup: init::resolve_disk_setup(
            &args.disk_setup,
            &declared,
            args.overwrite_all_disks,
        )?,
        init_auth: None,
        submission: None,
        platform: args.platform.clone(),
        chain: init_chain,
        owner_operations: config.owner_operations.clone(),
        owner_key: owner_init,
        gas_wallet: gas_init,
        prover_credential: prover_init,
        pcr_policy: None,
    };
    if !registration_off && args.pcr_policy.is_some() {
        bail!("--pcr-policy requires effective chain registration = \"off\"");
    }
    let initialization_timeout_secs = init::initialization_timeout_seconds(
        args.init_timeout,
        init_config.owner_operations.op_expiry_seconds,
    );

    // 5. Show plan and confirm.
    eprintln!("{}", "Plan:".dimmed());
    eprintln!("  1. Wait for CVM portal");
    eprintln!("  2. Initialize workload");
    if !registration_off {
        eprintln!("  3. Wait for session registration by atakit-portal");
    } else {
        eprintln!("  3. Wait for portal Running");
    }
    eprintln!();
    eprintln!("{}", "Configuration:".dimmed());
    eprintln!("  {:<18}{}", "Host:".dimmed(), host.bold());
    eprintln!(
        "  {:<18}{} (init), {} (status)",
        "Ports:".dimmed(),
        init_port,
        status_port
    );
    eprintln!("  {:<18}{}", "Platform:".dimmed(), args.platform);
    eprintln!(
        "  {:<18}{}:{}",
        "Workload:".dimmed(),
        workload_name,
        workload_version
    );
    eprintln!("  {:<18}{}", "Archive:".dimmed(), archive_path.display());
    eprintln!("  {:<18}{}", "SHA-256:".dimmed(), &archive_hash[..16]);
    eprintln!(
        "  {:<18}{}",
        "ATAWL transfer:".dimmed(),
        if remote_atawl_source.is_some() {
            "portal download"
        } else {
            "client upload"
        }
    );
    eprintln!(
        "  {:<18}{}s",
        "Initialization timeout:".dimmed(),
        initialization_timeout_secs
    );
    eprintln!();

    if !args.yes {
        eprint!("Proceed? [y/N] ");
        let mut input = String::new();
        std::io::stdin().read_line(&mut input)?;
        if !input.trim().eq_ignore_ascii_case("y") {
            eprintln!("Aborted.");
            return Ok(());
        }
    }

    // 6. Wait for portal.
    let step_count = 4;
    eprint!("  [1/{step_count}] Wait for CVM portal... ");
    init::wait_for_portal(&host, status_port, init::PORTAL_READINESS_TIMEOUT_SECONDS)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    eprintln!("{}", "done".green());

    eprint!("  [2/{step_count}] Verify portal TLS... ");
    let verified_tls = if args.unsafe_skip_tls_attestation {
        eprintln!("{}", "unsafe bypass".yellow());
        crate::commands::cloud::warn_unsafe_skip_tls_attestation();
        None
    } else {
        let untrusted_portal_base_image_id = if args.measurements.is_none() {
            Some(
                init::read_untrusted_portal_base_image_id(&host, status_port)
                    .await
                    .map_err(|error| anyhow::anyhow!("{error}"))?,
            )
        } else {
            None
        };
        let measurement_policy = resolve_explicit_tls_measurement_policy(
            args.measurements.as_deref(),
            args.base_image.as_deref(),
            untrusted_portal_base_image_id,
            &args.measurement_publisher_key,
            &env.data_dir,
            &init_config.chain,
        )
        .await?;
        let tls_verification_trust =
            init::load_tls_verification_trust(init::TlsVerificationTrustFiles {
                gcp_ak_root_certs: &args.gcp_ak_root_cert,
                azure_maa_certs: &args.azure_maa_cert,
                aws_nitro_root_certs: &args.aws_nitro_root_cert,
                amd_ark_root_certs: &args.amd_ark_root_cert,
                amd_snp_crls: &args.amd_snp_crl,
                amd_snp_security_policy: args.amd_snp_security_policy.as_deref(),
                aws_document_maximum_age_seconds: args.aws_document_maximum_age_seconds,
                aws_document_allowed_future_clock_difference_seconds: args
                    .aws_document_allowed_future_clock_difference_seconds,
            })
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        let automata_read_strategy = init::tdx_dcap_automata_read_strategy(
            &args.tdx_dcap_automata_read_strategy,
            args.tdx_dcap_automata_multicall3_address.clone(),
        )
        .map_err(|e| anyhow::anyhow!("{e}"))?;
        let tdx_dcap_collateral = init::tdx_dcap_collateral_config_with_read_strategy(
            args.tdx_dcap_collateral.clone(),
            args.tdx_dcap_pccs_url.clone(),
            args.tdx_dcap_automata_collateral_rpc_url.clone(),
            args.tdx_dcap_automata_pcs_dao.clone(),
            automata_read_strategy,
        )
        .map_err(|e| anyhow::anyhow!("{e}"))?;
        let tls_mode = init::portal_tls_mode_for_init_chain(
            &init_config.chain,
            tls_verification_trust,
            tdx_dcap_collateral,
            measurement_policy,
            untrusted_portal_base_image_id,
        )
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
        let verified_tls = init::bootstrap_portal_tls(
            &host,
            status_port,
            &tls_mode,
            Some(workload_attributes),
            args.trust_tls_cert_sha256.as_deref(),
            Some(&init::workload_tls_attestation_report_path(
                &env.cache_dir,
                &host,
                status_port,
            )),
        )
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
        if let Some(message) = init::tls_manual_override_message(&verified_tls) {
            eprintln!("{}", "overridden".yellow());
            eprintln!("{message}");
        } else {
            eprintln!("{}", "done".green());
        }
        Some(verified_tls)
    };
    let portal_client = match &verified_tls {
        Some(verified) => verified.transport().clone(),
        None => init::unsafe_portal_client(std::time::Duration::from_secs(
            init::PORTAL_READINESS_TIMEOUT_SECONDS,
        ))
        .map_err(|e| anyhow::anyhow!("{e}"))?,
    };
    let init_tls = match &verified_tls {
        Some(verified) => Some(verified.attest_init_port(init_port).await?),
        None => None,
    };
    let init_client = init_tls
        .as_ref()
        .map_or(&portal_client, |tls| tls.transport());
    init_config.pcr_policy = resolve_init_pcr_policy(
        args.pcr_policy.as_deref(),
        &init_config,
        registration_off,
        verified_tls.as_ref(),
        &workload_app_ref,
    )
    .await?;

    // 7. Initialize workload.
    if let Some(key_file) = &args.init_auth_key_file {
        let verified = verified_tls
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("authenticated init requires verified portal TLS"))?;
        init_config.init_auth = Some(atakit_cloud::init_auth::ClientAuth {
            key_file: key_file.clone(),
            workload_id: format!(
                "{:#x}",
                crate::commands::workload::compute_workload_id(&workload_app_ref)
            ),
            tls_fingerprint: hex::encode(verified.identity().cert_sha256),
        });
    }
    eprintln!("  [3/{step_count}] Initialize workload...");
    let _disk_progress =
        crate::commands::cloud::disk_progress::start(&portal_client, &host, status_port);
    let init_result = if let Some(source) = &remote_atawl_source {
        init::post_portal_init_remote_with_client(
            &portal_client,
            init_client,
            &host,
            status_port,
            init_port,
            source,
            unmeasured_tar.as_ref(),
            &init_config,
            std::time::Duration::from_secs(args.init_upload_timeout),
            std::time::Duration::from_secs(initialization_timeout_secs),
            &IndicatifReporter,
        )
        .await
    } else {
        init::post_portal_init_with_client(
            &portal_client,
            init_client,
            &host,
            status_port,
            init_port,
            &archive_path.display().to_string(),
            &archive_sha256,
            unmeasured_tar.as_ref(),
            &init_config,
            std::time::Duration::from_secs(args.init_upload_timeout),
            std::time::Duration::from_secs(initialization_timeout_secs),
            &IndicatifReporter,
        )
        .await
    };
    let init_deadline = init_result.map_err(|e| anyhow::anyhow!("{e}"))?;
    eprintln!("  {}", "done".green());

    eprint!("  [4/{step_count}] Wait for portal Running... ");
    match crate::commands::cloud::disk::wait_for_running(
        &portal_client,
        &host,
        status_port,
        init_deadline,
        verified_tls.as_ref().filter(|_| {
            init_tls
                .as_ref()
                .is_some_and(|tls| tls.manual_override().is_none())
        }),
        &init_config,
        &archive_path,
        &archive_sha256,
        &disk_passphrases,
        |_| {},
    )
    .await
    .map_err(|error| anyhow::anyhow!("{error}"))?
    {
        PortalTerminalState::Running => eprintln!("{}", "done".green()),
        PortalTerminalState::Failed { detail } | PortalTerminalState::CleanHalt { detail } => {
            bail!("portal did not reach Running: {detail}")
        }
    }

    // 8. Summary.
    eprintln!();
    eprintln!("{}", "==> Workload initialized!".green().bold());
    eprintln!();
    eprintln!("    {:<12}{}:{}", "Portal:".dimmed(), host, init_port);
    eprintln!(
        "    {:<12}{}:{}",
        "Workload:".dimmed(),
        workload_name,
        workload_version
    );
    eprintln!();

    Ok(())
}

/// Parse `host` or `host:port` into `(host, port)`. Default port is 1024.
fn parse_address(s: &str) -> Result<(String, u16)> {
    if s.is_empty() {
        bail!("address cannot be empty");
    }
    match s.split_once(':') {
        None => Ok((s.to_string(), 1024)),
        Some((host, port_str)) => {
            if host.is_empty() {
                bail!("host cannot be empty in address '{s}'");
            }
            let port: u16 = port_str
                .parse()
                .map_err(|e| anyhow::anyhow!("invalid port '{port_str}' in address '{s}': {e}"))?;
            Ok((host.to_string(), port))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_address_default_port() {
        let (host, port) = parse_address("127.0.0.1").unwrap();
        assert_eq!(host, "127.0.0.1");
        assert_eq!(port, 1024);
    }

    #[test]
    fn parse_address_explicit_port() {
        let (host, port) = parse_address("localhost:5024").unwrap();
        assert_eq!(host, "localhost");
        assert_eq!(port, 5024);
    }

    #[test]
    fn parse_address_rejects_empty() {
        assert!(parse_address("").is_err());
        assert!(parse_address(":1024").is_err());
    }

    #[test]
    fn parse_address_rejects_bad_port() {
        assert!(parse_address("host:notaport").is_err());
        assert!(parse_address("host:99999").is_err());
    }
}
