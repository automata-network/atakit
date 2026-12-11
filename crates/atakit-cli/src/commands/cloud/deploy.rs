mod preflight;

use std::collections::BTreeMap;

use anyhow::{bail, Context, Result};
use atakit_cloud::aws::AwsProvider;
use atakit_cloud::azure::AzureProvider;
use atakit_cloud::cli::DeployArgs;
use atakit_cloud::gcp::GcpProvider;
use atakit_cloud::init::{self, InitConfig, PortalTerminalState};
use atakit_cloud::plan::DeployStep;
use atakit_cloud::provider::{CloudProvider, DeployOptions};
use atakit_cloud::qemu::QemuProvider;
use atakit_cloud::state::{DeployState, DeployStatus};
use atakit_cloud::{
    AwsResources, AzureResourceNames, AzureResources, GcpResources, PlatformKind, PortalPorts,
    ProcessRunner, QemuResources,
};
use atakit_core::Env;
use owo_colors::OwoColorize;

use super::{
    ensure_cloud_image, init_chain_from_config, init_key_from_config, parse_metadata,
    portal_endpoints, registration_is_off, resolve_explicit_tls_measurement_policy, resolve_image,
    resolve_remote_atawl_source, resolve_unmeasured_tar, resolve_workload,
    synthesize_off_init_chain, synthesize_self_generated_key, validate_base_image, InitEnvResolver,
};
use crate::config::Config;
use crate::progress::IndicatifReporter;

/// Per-(provider, image_ref) upload metadata kept while fanning out
/// multi-target deploys. Boxed under a type alias so clippy does not flag
/// the inline expression as a `type_complexity` violation.
type UploadEntry = (
    atakit_cloud::config::CloudProviderConfig,
    String,
    Option<String>,
    Vec<atakit_cloud::CcType>,
);

/// Multi-target dispatcher. Single target → forward to `run_one`. Multiple
/// targets → fan out into a concurrent deploy (one async future per target,
/// joined via `join_all`).
pub async fn run(mut args: DeployArgs, env: &Env, config: &Config, verbose: bool) -> Result<()> {
    super::disk::protect_named_passphrase_fds(&args.disk_passphrase_fd);
    let targets = std::mem::take(&mut args.target);
    match targets.len() {
        0 => bail!("--target is required (specify a target from [cloud.targets] in config)"),
        1 => {
            args.target = targets;
            run_one(
                args,
                env,
                config,
                verbose,
                false,
                std::sync::Arc::new(super::disk::DiskPassphrases::default()),
            )
            .await
        }
        _ => {
            if args.name.is_some() {
                bail!(
                    "--name cannot be combined with multiple --target (instance names \
					 are auto-generated per target in multi-target mode)"
                );
            }
            if !args.attach_disk.is_empty() {
                bail!("--attach-disk cannot be combined with multiple --target");
            }
            let mut preloaded_passphrases =
                std::sync::Arc::new(super::disk::DiskPassphrases::default());
            // Select operator input once, before checks and concurrent deploys.
            if !args.image_only {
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
                let declared: BTreeMap<String, Vec<String>> = resolved
                    .disks
                    .iter()
                    .map(|(name, (_, _, methods))| (name.clone(), methods.clone()))
                    .collect();
                if !args.skip_init {
                    if args.check_only {
                        super::disk::validate_named_passphrase_specs(
                            &args.disk_passphrase_file,
                            &args.disk_passphrase_fd,
                            &declared,
                            args.yes,
                            true,
                        )?;
                    } else {
                        preloaded_passphrases = std::sync::Arc::new(
                            super::disk::load_named_passphrases(
                                &args.disk_passphrase_file,
                                &args.disk_passphrase_fd,
                                &declared,
                                args.yes,
                            )?
                            .with_expected_archive_sha256(resolved.archive_sha256),
                        );
                    }
                    args.disk_passphrase_file.clear();
                    args.disk_passphrase_fd.clear();
                }
                let source = super::unmeasured::resolve_source(
                    &resolved.unmeasured_data_paths,
                    args.unmeasured_data_root.as_ref(),
                    args.unmeasured_data_dir.as_ref(),
                    resolved.workload_dir.as_ref(),
                    args.no_unmeasured_data,
                )?;
                args.no_unmeasured_data = source.is_none();
                args.unmeasured_data_root = source;
                args.unmeasured_data_dir = None;
            }
            // Validate every target before shared uploads can create cloud resources.
            for target_name in &targets {
                let mut check = args.clone();
                check.check_only = true;
                check.target = vec![target_name.clone()];
                if check.image_only {
                    check.name = Some(format!("measure-{target_name}"));
                }
                run_one(
                    check,
                    env,
                    config,
                    verbose,
                    !args.check_only && !args.yes,
                    std::sync::Arc::clone(&preloaded_passphrases),
                )
                .await?;
            }
            if args.check_only {
                return Ok(());
            }

            // Signature warnings were confirmed serially before cloud writes.
            // Concurrent deploys must not interleave interactive prompts.
            args.yes = true;

            // Phase 1: pre-upload images for unique (provider, image_ref)
            // pairs SERIALLY. The per-deploy `UploadImage` step is
            // check-then-act (check_image_exists -> upload+register), so two
            // concurrent deploys racing the same image both pass the check
            // and both try to register, and the second register fails. Doing
            // the upload once up front lets every per-target deploy's
            // `UploadImage` step short-circuit on existence.
            let mut upload_pairs: std::collections::BTreeMap<(String, String), UploadEntry> =
                std::collections::BTreeMap::new();
            for target_name in &targets {
                let target = config.cloud.targets.get(target_name).ok_or_else(|| {
                    anyhow::anyhow!("target '{target_name}' not found in [cloud.targets]")
                })?;
                let provider_config =
                    config
                        .cloud
                        .providers
                        .get(&target.provider)
                        .ok_or_else(|| {
                            anyhow::anyhow!(
                                "provider '{}' not found in [cloud.providers]",
                                target.provider
                            )
                        })?;
                let image_arg = args
                    .image
                    .as_deref()
                    .or(target.image.as_deref())
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "target '{target_name}' has no image (set --image or \
							 `image = \"...\"` on the target)"
                        )
                    })?;
                // Qemu has no cloud-side image; the local qcow2 is consumed
                // directly by StartLocalVm. Skip it from the pre-upload phase.
                if matches!(provider_config.platform, PlatformKind::Qemu) {
                    continue;
                }
                let resolved = resolve_image(image_arg, &provider_config.platform, env)?;
                // If the image ref points at an existing cloud image (no local
                // source), no upload is needed -- the cloud image already exists
                // by definition.
                let Some(source_path) = resolved.source_path else {
                    continue;
                };
                let resolved_cc = target.resolved_cc_type(provider_config.platform)?;
                let cc_types: Vec<atakit_cloud::CcType> = if !args.cc_types.is_empty() {
                    args.cc_types
                        .iter()
                        .map(|s| s.parse::<atakit_cloud::CcType>())
                        .collect::<Result<Vec<_>, _>>()?
                } else if let Some(entry) = config.cloud.images.get(&resolved.display_name) {
                    entry.cc_types.clone()
                } else {
                    vec![resolved_cc]
                };
                upload_pairs
                    .entry((target.provider.clone(), resolved.display_name.clone()))
                    .and_modify(|(_, _, _, registered_types)| {
                        for cc in &cc_types {
                            if !registered_types.contains(cc) {
                                registered_types.push(*cc);
                            }
                        }
                    })
                    .or_insert((
                        provider_config.clone(),
                        source_path,
                        resolved.certs_dir,
                        cc_types,
                    ));
            }

            if !upload_pairs.is_empty() {
                eprintln!(
                    "{} {} unique image/provider pair(s) before fan-out...",
                    "Pre-uploading".dimmed(),
                    upload_pairs.len().to_string().bold(),
                );
                for (
                    (provider_name, image_ref),
                    (provider_config, source_path, certs_dir, cc_types),
                ) in &upload_pairs
                {
                    eprintln!("  {} {} -> {}", "→".dimmed(), image_ref, provider_name,);
                    ensure_cloud_image(
						image_ref,
						provider_name,
						provider_config,
						source_path,
						certs_dir.as_deref(),
						cc_types,
						args.force_image,
						env,
						verbose,
					)
					.await
					.with_context(|| {
						format!("pre-upload of image '{image_ref}' to provider '{provider_name}' failed")
					})?;
                }
                // Subsequent per-target deploys must see the cached image; do
                // not let them attempt a re-upload (they'd just check existence
                // and skip, but force_image would delete + re-upload N times).
            }
            // Phase 2: per-target deploys fan out concurrently. Each one's
            // UploadImage step will check_image_exists -> true -> skip.
            eprintln!();
            eprintln!(
                "{} {} target(s)...",
                "Deploying to".dimmed(),
                targets.len().to_string().bold(),
            );
            // force_image was already honored by the pre-upload phase; clear
            // it for per-target deploys so they don't delete what we just
            // uploaded.
            args.force_image = false;
            let futures = targets.iter().cloned().map(|t| {
                let mut single = args.clone();
                let passphrases = std::sync::Arc::clone(&preloaded_passphrases);
                single.target = vec![t.clone()];
                // Image-only requires --name in single-target mode (no
                // workload-name default). Auto-generate per target here so
                // multi-target image-only deploys (the measurement workflow)
                // don't need per-target --name flags.
                if single.image_only && single.name.is_none() {
                    single.name = Some(format!("measure-{t}"));
                }
                async move {
                    let res = run_one(single, env, config, verbose, false, passphrases).await;
                    (t, res)
                }
            });
            let results = futures_util::future::join_all(futures).await;
            let n_ok = results.iter().filter(|(_, r)| r.is_ok()).count();
            let n_err = results.len() - n_ok;
            eprintln!();
            eprintln!("{}", "Parallel deploy summary:".bold());
            for (target, r) in &results {
                match r {
                    Ok(()) => eprintln!("  {} {}", "✓".green(), target),
                    Err(e) => eprintln!("  {} {}: {:#}", "✗".red(), target, e),
                }
            }
            eprintln!();
            eprintln!("  {n_ok} ok / {n_err} failed");
            if n_err > 0 {
                bail!("{n_err} target(s) failed to deploy");
            }
            Ok(())
        }
    }
}

async fn run_one(
    args: DeployArgs,
    env: &Env,
    config: &Config,
    verbose: bool,
    confirm_policy_warnings: bool,
    preloaded_passphrases: std::sync::Arc<super::disk::DiskPassphrases>,
) -> Result<()> {
    let image_only = args.image_only;
    if args.unsafe_skip_tls_attestation {
        bail!("cloud deploy requires verified portal TLS; remove --unsafe-skip-tls-attestation");
    }
    if image_only && (args.atawl_uri.is_some() || args.atawl_sha256.is_some()) {
        bail!("--atawl-uri and --atawl-sha256 cannot be used with --image-only");
    }
    if args.skip_init && (args.atawl_uri.is_some() || args.atawl_sha256.is_some()) {
        bail!("--atawl-uri and --atawl-sha256 cannot be used with --skip-init");
    }
    if (image_only || args.skip_init)
        && (!args.disk_passphrase_file.is_empty() || !args.disk_passphrase_fd.is_empty())
    {
        bail!("--disk-passphrase-file and --disk-passphrase-fd cannot be used with --image-only or --skip-init");
    }
    let portal_ports = resolve_portal_ports(args.status_port, args.init_port)?;

    // 1. Resolve workload source (unless --image-only).
    // `workload_boot_min` carries the raw workload manifest boot-disk-size string
    // (if any); the effective size is resolved later once the target is known.
    let workload_attributes: atakit_core::tee_attributes::AttributeRequirements;
    let archive_sha256: Option<[u8; 32]>;
    let archive_size_bytes: Option<u64>;
    let workload_manifest;
    let attached_disks: BTreeMap<String, String>;
    let mut disk_passphrases = preloaded_passphrases;
    let (
        archive_path,
        workload_publisher,
        workload_name,
        workload_version,
        archive_hash,
        workload_ports,
        workload_disks,
        workload_boot_min,
        base_image_mode,
        base_image_list,
        unmeasured_tar,
        unmeasured_data_paths,
        disk_setup,
    ): (
        _,
        _,
        _,
        _,
        _,
        _,
        _,
        Option<String>,
        _,
        _,
        _,
        Vec<String>,
        BTreeMap<String, String>,
    );
    if image_only {
        workload_manifest = None;
        archive_path = String::new();
        workload_publisher = String::new();
        workload_name = String::new();
        workload_version = String::new();
        archive_hash = String::new();
        archive_sha256 = None;
        archive_size_bytes = None;
        workload_ports = Vec::new();
        workload_disks = Vec::new();
        workload_boot_min = None;
        base_image_mode = String::new();
        base_image_list = Vec::new();
        workload_attributes = BTreeMap::new();
        unmeasured_tar = None;
        unmeasured_data_paths = Vec::<String>::new();
        // No workload in image-only mode; reject any stray --disk-passphrase.
        init::disk_init_without_passphrases(&args.disk_passphrase)?;
        disk_setup =
            init::resolve_disk_setup(&args.disk_setup, &BTreeMap::new(), args.overwrite_all_disks)?;
        attached_disks = init::parse_attach_disks(&args.attach_disk, &BTreeMap::new())?;
    } else {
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
        workload_publisher = format!("{:#x}", resolved.publisher);
        workload_manifest = Some(resolved.manifest);
        workload_name = resolved.name;
        workload_version = resolved.version;
        archive_sha256 = Some(resolved.archive_sha256);
        archive_size_bytes = Some(resolved.archive_size_bytes);
        workload_ports = resolved.ports;
        workload_disks = resolved
            .disks
            .iter()
            .map(|(name, (index, size, _unlock))| {
                let gb = parse_size_gb(size).ok_or_else(|| {
                    anyhow::anyhow!("invalid disk size '{size}' for disk '{name}'")
                })?;
                Ok((name.clone(), *index, gb))
            })
            .collect::<Result<Vec<_>>>()?;
        // Validate --disk-passphrase against the manifest's declared disks
        // (unknown / orphan / missing) up front, before provisioning anything.
        let declared: BTreeMap<String, Vec<String>> = resolved
            .disks
            .iter()
            .map(|(name, (_, _, methods))| (name.clone(), methods.clone()))
            .collect();
        init::disk_init_without_passphrases(&args.disk_passphrase)?;
        disk_passphrases.verify_archive_sha256(&resolved.archive_sha256)?;
        if disk_passphrases.is_empty()
            && (!args.disk_passphrase_file.is_empty() || !args.disk_passphrase_fd.is_empty())
        {
            if args.check_only {
                super::disk::validate_named_passphrase_specs(
                    &args.disk_passphrase_file,
                    &args.disk_passphrase_fd,
                    &declared,
                    args.yes,
                    true,
                )?;
            } else {
                disk_passphrases = std::sync::Arc::new(
                    super::disk::load_named_passphrases(
                        &args.disk_passphrase_file,
                        &args.disk_passphrase_fd,
                        &declared,
                        args.yes,
                    )?
                    .with_expected_archive_sha256(resolved.archive_sha256),
                );
            }
        }
        disk_setup =
            init::resolve_disk_setup(&args.disk_setup, &declared, args.overwrite_all_disks)?;
        attached_disks = init::parse_attach_disks(&args.attach_disk, &declared)?;
        if !attached_disks.is_empty() && args.overwrite_all_disks {
            bail!("--attach-disk cannot be combined with --overwrite-all-disks");
        }
        workload_boot_min = resolved.boot_disk_size.clone();
        base_image_mode = resolved.base_image_mode;
        base_image_list = resolved.base_image;
        workload_attributes = resolved.attributes;
        // Collect unmeasured-data files. Explicit root flags take precedence over
        // the default <workload-dir>/unmeasured-data root.
        unmeasured_tar = resolve_unmeasured_tar(
            &env.cache_dir,
            &resolved.unmeasured_data_paths,
            &workload_manifest
                .as_ref()
                .expect("resolved manifest")
                .unmeasured_env_files,
            args.unmeasured_data_root.as_ref(),
            args.unmeasured_data_dir.as_ref(),
            resolved.workload_dir.as_ref(),
            args.no_unmeasured_data,
        )?;
        unmeasured_data_paths = resolved.unmeasured_data_paths;
        let ap = resolved.archive_path;
        archive_hash = hex::encode(resolved.archive_sha256);
        archive_path = ap.display().to_string();
    }
    let workload_app_ref = if image_only {
        None
    } else {
        Some(automata_tee_workload_measurement::types::AppRef::new(
            workload_publisher
                .parse()
                .context("invalid workload publisher")?,
            workload_name.clone(),
            workload_version.clone(),
        ))
    };
    let remote_atawl_source = match (&archive_sha256, archive_size_bytes, &workload_app_ref) {
        (Some(expected_archive_sha256), Some(archive_size_bytes), Some(workload_app_ref)) => {
            resolve_remote_atawl_source(
                args.atawl_uri.as_deref(),
                args.atawl_sha256.as_deref(),
                archive_size_bytes,
                expected_archive_sha256,
                workload_app_ref,
            )?
        }
        _ => None,
    };

    // 2. Resolve target. The dispatcher (`run`) guarantees exactly one entry here.
    let target_name = args.target.first().map(|s| s.as_str()).ok_or_else(|| {
        anyhow::anyhow!("--target is required (specify a target from [cloud.targets] in config)")
    })?;
    let target = config
        .cloud
        .targets
        .get(target_name)
        .ok_or_else(|| anyhow::anyhow!("target '{target_name}' not found in config"))?
        .clone();
    let provider_config = config
        .cloud
        .providers
        .get(&target.provider)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "provider '{}' not found in [cloud.providers]",
                target.provider
            )
        })?;

    // 3. Validate platform-specific requirements.
    atakit_cloud::validate_target(&target, provider_config, target_name)?;
    match provider_config.platform {
        PlatformKind::Gcp => {
            if provider_config.project.is_none() {
                bail!("GCP target '{target_name}' requires 'project' (set in config or ATAKIT_GCP_PROJECT)");
            }
        }
        PlatformKind::Azure => {
            if provider_config.subscription.is_none() {
                bail!("Azure target '{target_name}' requires 'subscription' (set in config)");
            }
        }
        PlatformKind::Aws => {
            // AWS targets need only a region, which is always present.
        }
        PlatformKind::Qemu => {
            // Local qemu has no cloud-side prerequisites. Firmware (the one
            // path-based requirement) is resolved during plan_deploy so the
            // error has full target/provider context.
        }
    }

    // 3b. Resolve effective OS boot disk size.
    // Precedence: CLI --boot-disk-size > target.boot_disk_size > workload
    // manifest boot-disk-size > DEFAULT_BOOT_DISK_GB. Errors if the operator's
    // chosen size is below the workload's declared minimum, or below the
    // absolute floor (MIN_BOOT_DISK_GB). Wrapped in Some() to preserve the
    // downstream Option<u64> API.
    let resolved_boot_disk_size_gb = resolve_boot_disk_size(
        args.boot_disk_size.as_deref(),
        target.selected_boot_disk_size()?,
        workload_boot_min.as_deref(),
    )?;
    let boot_disk_size_gb = Some(resolved_boot_disk_size_gb);

    // 4. Instance name.
    atakit_cloud::init::validate_attach_disks_for_platform(
        provider_config.platform,
        &attached_disks,
    )?;
    for (logical, cloud_disk) in &attached_disks {
        if target
            .disks
            .get(logical)
            .and_then(|disk| disk.profile.as_ref())
            .is_some()
        {
            bail!(
                "disk '{logical}' uses --attach-disk={logical}={cloud_disk} and cannot also set a creation-only disk profile on target '{target_name}'"
            );
        }
    }
    let disk_configuration = atakit_cloud::disk_profiles::ResolvedDiskConfiguration::resolve(
        &config.cloud.disk_profiles,
        &target,
        provider_config.platform,
        &workload_disks,
        resolved_boot_disk_size_gb,
    )?;
    if let Some(manifest) = &workload_manifest {
        super::configure::resolve_disks(&target, manifest)?;
    }
    let instance_name = match args.name.clone() {
        Some(name) => name,
        None if image_only => bail!("--name is required with --image-only"),
        None => format!("{workload_name}-{target_name}"),
    };
    let static_ip = resolve_static_ip_selection(
        provider_config.platform,
        &instance_name,
        &target,
        args.static_ip.as_deref(),
        args.static_ip_resource_group.as_deref(),
    )?;

    let _deployment_lock = if args.check_only {
        None
    } else {
        Some(atakit_cloud::resume::DeploymentLock::acquire(
            &env.data_dir,
            target_name,
            &instance_name,
        )?)
    };

    // 5. Check for existing deployment.
    let deployment_exists = if args.check_only {
        // find_instance can move the older state directory. Checks must only read it.
        ["cloud/deployments", "deployments"]
            .iter()
            .any(|directory| {
                env.data_dir
                    .join(directory)
                    .join(target_name)
                    .join(format!("{instance_name}.state.json"))
                    .exists()
            })
    } else {
        atakit_cloud::state::find_instance(&env.data_dir, &instance_name, Some(target_name)).is_ok()
    };
    if deployment_exists {
        bail!(
            "deployment '{target_name}/{instance_name}' already exists. \
			 Use 'cloud destroy' first, or choose a different --name."
        );
    }

    // 6. Build init env references into [chains] and [keys]. Registration is
    // target-owned: chain is required only when registration is active.
    let init_env_resolver = InitEnvResolver {
        cli_chain: args.chain.as_deref(),
        cli_no_chain: args.no_chain,
        cli_owner_key: args.owner_key.as_deref(),
        cli_gas_wallet: args.gas_wallet.as_deref(),
        target: &target,
    };
    let mut init_env = init_env_resolver.build_optional();
    let is_qemu = matches!(provider_config.platform, PlatformKind::Qemu);
    let effective_registration = if is_qemu {
        Some("off".to_string())
    } else {
        target.registration.clone()
    };
    let registration_off = registration_is_off(effective_registration.as_deref());
    let pack_verification: atakit_cloud::cli::SessionVerificationArgs =
        serde_json::from_value(serde_json::to_value(&args)?)?;
    let pack_source = super::trust_pack::load(&pack_verification, !init_env.chain.is_empty())?;
    if pack_source.is_some() {
        if !registration_off {
            bail!("trust-pack deployment requires registration = \"off\"; registration defaults are unchanged");
        }
        if image_only || args.skip_init {
            bail!("trust-pack deployment cannot skip workload initialization or TLS attestation");
        }
    }
    init_env.prover_credential = super::effective_prover_credential(
        config,
        (!init_env.chain.is_empty()).then_some(init_env.chain.as_str()),
        init_env.prover_credential.take(),
        registration_off,
    )?;
    if !image_only && !args.skip_init && !matches!(provider_config.platform, PlatformKind::Qemu) {
        if init_env.chain.is_empty() && !registration_off {
            if args.no_chain {
                bail!(
                    "--no-chain requires target registration = \"off\"; \
                     on-chain registration needs a chain"
                );
            }
            bail!(
                "chain must be set on target or via --chain when /init is sent \
                 (set registration = \"off\" on the target to disable on-chain registration)"
            );
        }
        if !init_env.chain.is_empty()
            && !registration_off
            && !config.chains.contains_key(&init_env.chain)
        {
            bail!("chain '{}' not found in [chains]", init_env.chain);
        }
        if init_env.owner_key.is_empty() && !registration_off {
            bail!("owner_key must be set on target or via --owner-key");
        }
        super::validate_init_prover(
            config,
            &init_env.chain,
            target.resolved_cc_type(provider_config.platform)?,
            registration_off,
        )?;
    }

    // 7. Parse metadata.
    let mut metadata = parse_metadata(&args.metadata)?;
    for (k, v) in &target.metadata {
        metadata.entry(k.clone()).or_insert_with(|| v.clone());
    }

    // 8. Resolve image reference (--image overrides target.image).
    let image_arg = args
        .image
        .as_deref()
        .or(target.image.as_deref())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "no image specified: pass --image or set `image = \"...\"` \
				 on target '{target_name}' in [cloud.targets]"
            )
        })?;

    let resolved_image = resolve_image(image_arg, &provider_config.platform, env)?;
    let image_ref = &resolved_image.display_name;
    let measured_base_image_ref = resolved_image
        .measured_base_image_ref
        .as_deref()
        .unwrap_or(image_ref);
    let base_image_ref =
        canonical_base_image_ref(measured_base_image_ref, args.base_image.as_deref());

    // 8b. Validate image against workload's base-image policy.
    if !image_only {
        validate_base_image(base_image_ref, &base_image_mode, &base_image_list)?;
    }

    // Check signed pack policies before any cloud resources are created.
    if let Some(source) = &pack_source {
        let workload = workload_app_ref
            .as_ref()
            .context("trust packs require a workload")?;
        let workload = atakit_cvm_types::AppRef::new(
            workload.publisher.into(),
            workload.name.clone(),
            workload.version.clone(),
        );
        atakit_attestation_client::validate_workload_trust_pack(
            source.workload_pack()?,
            &workload,
        )?;
        let mode = super::trust_pack::tls_mode(source.clone(), Some(base_image_ref), None)?;
        mode.measurement_policy().await?;
    }

    // 8c. Resolve CC types for image registration.
    // Precedence: --cc-types CLI > [cloud.images] lookup (by resolved ref) > inferred cc_type.
    // Lookup uses the resolved display_name (e.g. "example-image:v0.0.1-debug"),
    // not the raw CLI arg (which might be a .atabi path).
    let resolved_cc = target.resolved_cc_type(provider_config.platform)?;
    let cc_types: Vec<atakit_cloud::CcType> = if !args.cc_types.is_empty() {
        args.cc_types
            .iter()
            .map(|s| s.parse::<atakit_cloud::CcType>())
            .collect::<Result<Vec<_>, _>>()?
    } else if let Some(entry) = config.cloud.images.get(image_ref) {
        entry.cc_types.clone()
    } else {
        vec![resolved_cc]
    };

    // 9. Create provider.
    let provider: Box<dyn CloudProvider> = match provider_config.platform {
        PlatformKind::Gcp => {
            let project = provider_config.project.clone().ok_or_else(|| {
                anyhow::anyhow!(
                    "provider '{}' is missing 'project' in [cloud.providers.{}]",
                    target.provider,
                    target.provider,
                )
            })?;
            Box::new(GcpProvider::new(project, provider_config.region.clone()))
        }
        PlatformKind::Azure => {
            let subscription = provider_config.subscription.clone().ok_or_else(|| {
                anyhow::anyhow!(
                    "provider '{}' is missing 'subscription' in [cloud.providers.{}] — \
					 set it to the Azure subscription ID you intend to deploy into \
					 (atakit will pass --subscription to every az call)",
                    target.provider,
                    target.provider,
                )
            })?;
            Box::new(AzureProvider::new(
                subscription,
                provider_config.region.clone(),
            ))
        }
        PlatformKind::Aws => Box::new(AwsProvider::new(provider_config.region.clone())),
        PlatformKind::Qemu => {
            let runtime_dir = env.data_dir.join("cloud").join("qemu");
            Box::new(QemuProvider::new(runtime_dir, provider_config.uefi.clone()))
        }
    };

    // These providers return immutable identities for every newly created disk.
    // Permissions are planned now, but cannot be sent until those identities
    // and their attachments pass Submission::verify_disks.
    // Explicitly attached existing disks never receive automatic creation
    // permission; they are mounted as-is unless explicitly listed in --disk-setup.
    let automatic_disk_setup: std::collections::BTreeSet<String> = if matches!(
        provider_config.platform,
        PlatformKind::Aws | PlatformKind::Gcp | PlatformKind::Azure
    ) {
        workload_disks
            .iter()
            .filter(|(name, _, _)| {
                !disk_setup.contains_key(name) && !attached_disks.contains_key(name)
            })
            .map(|(name, _, _)| name.clone())
            .collect()
    } else {
        Default::default()
    };
    let mut initial_disk_setup = disk_setup.clone();
    for name in &automatic_disk_setup {
        initial_disk_setup.insert(name.clone(), "create".into());
    }

    let prepared_init = if !image_only && !args.skip_init {
        let registration = effective_registration.as_deref();

        // Resolve chain config. Registration-off init has no chain
        // interaction, so a missing chain is represented by the
        // synthesized off-chain payload.
        let chain_name = &init_env.chain;
        let init_chain = match (!chain_name.is_empty())
            .then(|| config.chains.get(chain_name))
            .flatten()
        {
            Some(chain) => {
                let prover = chain
                    .prover
                    .as_ref()
                    .and_then(|name| config.provers.get(name));
                tokio::time::timeout(
                    std::time::Duration::from_secs(60),
                    init_chain_from_config(chain_name, chain, registration, prover),
                )
                .await
                .context("initialization chain checks timed out after 60 seconds")??
            }
            None if registration_is_off(registration) => synthesize_off_init_chain(),
            None if chain_name.is_empty() => bail!(
                "chain must be set on target or via --chain when /init is sent \
             (set registration = \"off\" on the target to disable on-chain registration)"
            ),
            None => bail!("chain '{chain_name}' not found in [chains]"),
        };

        // Resolve init keys. Active registration requires an owner-key
        // reference. Owner, gas, and prover keys can be provisioned by
        // the operator or generated by the portal where allowed.
        // Registration-off synthesizes any missing key because no chain
        // signing is load-bearing.
        let owner_key_name = &init_env.owner_key;
        let registration_off = registration_is_off(registration);
        let requires_provisioned_owner_key = workload_manifest.as_ref().is_some_and(|manifest| {
            manifest.disks.values().any(|disk| {
                disk.encryption
                    .unlock_method
                    .iter()
                    .any(|method| method == "passphrase")
            })
        });
        let owner_init = match config.keys.get(owner_key_name) {
            Some(spec) => init_key_from_config(owner_key_name, spec, false)?,
            None if registration_off && !requires_provisioned_owner_key => {
                synthesize_self_generated_key()
            }
            None if owner_key_name.is_empty() => {
                if requires_provisioned_owner_key {
                    bail!(
                        "passphrase disks require a provisioned es256k owner key \
                         (configure owner_key on the target or pass --owner-key)"
                    )
                }
                bail!("owner_key must be set on target or via --owner-key")
            }
            None => bail!("key '{owner_key_name}' not found in [keys]"),
        };
        if requires_provisioned_owner_key {
            if owner_init.mode != "provisioned" || owner_init.key_type != "es256k" {
                bail!(
                    "passphrase disks require a provisioned es256k owner key \
                     (configure owner_key on the target or pass --owner-key)"
                );
            }
            let key_text = owner_init.private_key.as_deref().ok_or_else(|| {
                anyhow::anyhow!("passphrase disks require provisioned owner key material")
            })?;
            let key_bytes = zeroize::Zeroizing::new(
                hex::decode(key_text.trim().trim_start_matches("0x"))
                    .context("invalid owner key encoding for passphrase disk unlock")?,
            );
            anyhow::ensure!(
                key_bytes.len() == 32,
                "invalid es256k owner key length for passphrase disk unlock: expected 32 bytes"
            );
            k256::ecdsa::SigningKey::from_slice(&key_bytes)
                .context("invalid es256k owner key for passphrase disk unlock")?;
        }
        let gas_wallet_name = &init_env.gas_wallet;
        let gas_init = match config.keys.get(gas_wallet_name) {
            Some(spec) => init_key_from_config(gas_wallet_name, spec, false)?,
            None if gas_wallet_name.is_empty() => synthesize_self_generated_key(),
            None if registration_off => synthesize_self_generated_key(),
            None => bail!("key '{gas_wallet_name}' not found in [keys]"),
        };
        // The effective name was resolved and persisted before any
        // provider resources were created. Off-chain deployments do
        // not resolve or transmit configured prover secrets.
        let prover_init = if registration_off {
            None
        } else {
            match init_env.prover_credential.as_deref() {
                Some(name) => match config.keys.get(name) {
                    Some(spec) => Some(init_key_from_config(name, spec, false)?),
                    None => bail!("key '{name}' not found in [keys]"),
                },
                None => None,
            }
        };

        let runtime_file = super::configure::RuntimeFile::read(&args.runtime)?;
        let init_config = InitConfig {
            thp: runtime_file.thp(&config.cloud.defaults.runtime, &target.runtime),
            runtime_disks: super::configure::resolve_disks(
                &target,
                workload_manifest.as_ref().expect("workload initialization"),
            )?,
            runtime_cpu: super::configure::resolve_for_manifest(
                &args.runtime,
                &config.cloud.defaults.runtime,
                &target.runtime,
                workload_manifest.as_ref().expect("workload initialization"),
                &runtime_file,
            )?,
            local_ssd: disk_configuration.local_ssd()?,
            disk_setup: initial_disk_setup,
            init_auth: None,
            submission: None,
            platform: provider_config.platform.to_string(),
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
        Some((init_config, initialization_timeout_secs))
    } else {
        None
    };

    // 10. Generate plan.
    anyhow::ensure!(
        !metadata.contains_key("atakit-init-auth"),
        "atakit-init-auth is reserved for initialization authentication"
    );
    let mut deploy_opts = DeployOptions {
        disk_configuration: disk_configuration.clone(),
        init_auth: None,
        instance_name: instance_name.clone(),
        target_name: target_name.to_string(),
        target: target.clone(),
        image_ref: image_ref.to_string(),
        source_image_path: resolved_image.source_path.clone(),
        source_image_certs_dir: resolved_image.certs_dir.clone(),
        archive_path: archive_path.clone(),
        archive_hash: archive_hash.clone(),
        workload_name: workload_name.clone(),
        workload_version: workload_version.clone(),
        init_env: init_env.clone(),
        metadata: metadata.clone(),
        force_image: args.force_image,
        skip_init: image_only || args.skip_init,
        cc_types: cc_types.clone(),
        workload_ports: workload_ports.clone(),
        portal_ports,
        workload_disks: workload_disks.clone(),
        attached_disks: attached_disks.clone(),
        boot_disk_size_gb,
        static_ip: static_ip.static_ip.clone(),
        static_ip_resource_group: static_ip.static_ip_resource_group.clone(),
    };
    let mut plan = provider.plan_deploy(&deploy_opts).await?;

    eprintln!("Checks for {target_name}/{instance_name}:");
    eprintln!("  PASS: deployment inputs");
    eprintln!(
        "  Boot disk: {}GB; {}",
        resolved_boot_disk_size_gb,
        atakit_cloud::disk_profiles::describe(disk_configuration.boot.as_ref())
    );
    for (name, _, size) in &workload_disks {
        if let Some(existing) = attached_disks.get(name) {
            eprintln!(
                "  Disk {name}: {size}GB minimum; attaching existing disk '{existing}' (not auto-formatted, preserved on destroy); encryption_workqueues={}",
                serde_json::to_value(target.runtime_disks().mode(name))?
                    .as_str()
                    .unwrap_or("default")
            );
        } else {
            eprintln!(
                "  Disk {name}: {size}GB; {}; encryption_workqueues={}",
                atakit_cloud::disk_profiles::describe(disk_configuration.disks.get(name)),
                serde_json::to_value(target.runtime_disks().mode(name))?
                    .as_str()
                    .unwrap_or("default")
            );
        }
    }
    let mut capability_disk_configuration = disk_configuration.clone();
    if !attached_disks.is_empty() {
        let runner = atakit_cloud::diagnose::DiagnosticRunner;
        match provider_config.platform {
            PlatformKind::Gcp => {
                let project = provider_config
                    .project
                    .as_deref()
                    .context("GCP project missing for --attach-disk preflight")?;
                for step in &plan.steps {
                    if let DeployStep::CreateInstance { disks, .. } = step {
                        for spec in disks.iter().filter(|d| d.existing) {
                            let observed = atakit_cloud::gcp::disk::validate_existing_disk(
                                project,
                                &provider_config.region,
                                spec,
                                None,
                                &runner,
                            )
                            .await?;
                            eprintln!(
                                "  PASS: attached disk '{}' -> existing GCP disk '{}' ({}GB, {}, READY)",
                                spec.device_name, spec.name, observed.size_gb, observed.disk_type
                            );
                        }
                    }
                }
            }
            PlatformKind::Aws => {
                let mut required_zone: Option<String> = None;
                let mut security_group_name: Option<String> = None;
                for step in &plan.steps {
                    if let DeployStep::CreateInstanceAws {
                        disks,
                        security_group,
                        ..
                    } = step
                    {
                        security_group_name = Some(security_group.clone());
                        for spec in disks.iter().filter(|d| d.existing) {
                            let (observed, zone) =
                                atakit_cloud::aws::disk::validate_existing_volume(
                                    &provider_config.region,
                                    spec,
                                    None,
                                    &runner,
                                )
                                .await?;
                            if let Some(ref existing_zone) = required_zone {
                                if *existing_zone != zone {
                                    bail!(
                                        "existing AWS volumes must be in the same availability zone; '{}' is in '{}' while another attached volume is in '{}'",
                                        spec.name,
                                        zone,
                                        existing_zone
                                    );
                                }
                            } else {
                                required_zone = Some(zone.clone());
                            }
                            eprintln!(
                                "  PASS: attached disk '{}' -> existing AWS volume '{}' ({}GB, {}, {}, available)",
                                spec.device_name,
                                spec.name,
                                observed.size_gb,
                                observed.disk_type,
                                zone
                            );
                        }
                    }
                }
                if let Some(ref zone) = required_zone {
                    let existing_sg = match security_group_name.as_deref() {
                        Some(sg_name) => {
                            atakit_cloud::aws::firewall::find_security_group(
                                &provider_config.region,
                                sg_name,
                                &runner,
                            )
                            .await?
                        }
                        None => None,
                    };
                    let vpc_id = match existing_sg.as_deref() {
                        Some(sg_id) => {
                            atakit_cloud::aws::firewall::security_group_vpc_id(
                                &provider_config.region,
                                sg_id,
                                &runner,
                            )
                            .await?
                        }
                        None => {
                            atakit_cloud::aws::firewall::default_vpc_id(
                                &provider_config.region,
                                &runner,
                            )
                            .await?
                        }
                    };
                    let subnet = atakit_cloud::aws::instance::find_subnet_in_zone(
                        &provider_config.region,
                        Some(zone),
                        Some(&vpc_id),
                        &runner,
                    )
                    .await?;
                    eprintln!(
                        "  PASS: AWS subnet '{subnet}' available in zone '{zone}' (VPC '{vpc_id}') for attached volume(s)"
                    );
                }
            }
            PlatformKind::Azure => {
                let subscription = provider_config
                    .subscription
                    .as_deref()
                    .context("Azure subscription missing for --attach-disk preflight")?;
                for step in &plan.steps {
                    if let DeployStep::CreateInstanceAzure {
                        disks,
                        availability_zone,
                        ..
                    } = step
                    {
                        for spec in disks.iter().filter(|d| d.existing) {
                            let observed = atakit_cloud::azure::disk::validate_existing_disk(
                                subscription,
                                &provider_config.region,
                                availability_zone.as_deref(),
                                spec,
                                None,
                                &runner,
                            )
                            .await?;
                            capability_disk_configuration.disks.insert(
                                spec.device_name.clone(),
                                atakit_cloud::disk_profiles::DiskPerformance {
                                    profile: None,
                                    disk_type: observed.disk_type.clone(),
                                    iops: None,
                                    throughput_mibps: None,
                                },
                            );
                            eprintln!(
                                "  PASS: attached disk '{}' -> existing Azure disk '{}' ({}GB, {}, Unattached)",
                                spec.device_name, spec.name, observed.size_gb, observed.disk_type
                            );
                        }
                    }
                }
            }
            PlatformKind::Qemu => {}
        }
    }
    for check in atakit_cloud::disk_profiles::check_capabilities(
        provider_config,
        &target,
        &capability_disk_configuration,
        &atakit_cloud::diagnose::DiagnosticRunner,
    )
    .await?
    {
        eprintln!("  {check}");
    }
    if prepared_init.is_some() {
        eprintln!("  PASS: initialization configuration and key resolution");
    }
    for check in atakit_cloud::preflight::check(
        provider_config,
        &target,
        &atakit_cloud::diagnose::DiagnosticRunner,
    )
    .await?
    {
        eprintln!("  {check}");
    }
    if let Some((init_config, _)) = &prepared_init {
        if !registration_off {
            let warnings = preflight::check_registries(
                &init_config.chain,
                workload_app_ref.as_ref().expect("workload init"),
                base_image_ref,
                provider_config.platform,
                resolved_cc,
                &target.vmtype,
            )
            .await?;
            preflight::confirm_policy_warnings(
                &warnings,
                args.check_only && !confirm_policy_warnings,
                args.yes,
            )?;
        } else {
            eprintln!("  NOT APPLICABLE: registry records (registration is off)");
        }
    } else {
        eprintln!("  NOT APPLICABLE: initialization keys, prover and registry records (initialization skipped)");
    }
    if args.check_only {
        eprintln!("Checks complete; no cloud resources, deployment record or initialization credentials created.");
        return Ok(());
    }

    // 11. Display plan and configuration.
    let ports: Vec<String> = plan
        .steps
        .iter()
        .find_map(|s| {
            if let DeployStep::OpenPorts { ports, .. } = s {
                Some(ports.clone())
            } else {
                None
            }
        })
        .unwrap_or_default();

    eprintln!("{}", "Plan:".dimmed());
    for (i, step) in plan.steps.iter().enumerate() {
        eprintln!("  {}. {step}", i + 1);
    }
    eprintln!();
    eprintln!("{}", "Configuration:".dimmed());
    eprintln!(
        "  {:<15}{}",
        "Init mode:".dimmed(),
        if args.unauthenticated_init {
            "unsigned"
        } else {
            "authenticated"
        }
    );
    eprintln!(
        "  {:<15}{}",
        "Instance:".dimmed(),
        format!("{target_name}/{instance_name}").bold()
    );
    match provider_config.platform {
        PlatformKind::Gcp => {
            let names = atakit_cloud::naming::ResourceNames::for_gcp(&instance_name, image_ref);
            if let Some(ref project) = provider_config.project {
                eprintln!("  {:<15}{}", "Project:".dimmed(), project);
            }
            eprintln!("  {:<15}{}", "Zone:".dimmed(), provider_config.region);
            eprintln!("  {:<15}{}", "Machine type:".dimmed(), target.vmtype);
            if target.spot {
                eprintln!("  {:<15}SPOT", "Provisioning:".dimmed());
            }
            eprintln!("  {:<15}{}", "CC type:".dimmed(), resolved_cc);
            eprintln!("  {:<15}{}", "Image:".dimmed(), image_ref);
            if let Some(ref ip) = static_ip.static_ip {
                eprintln!("  {:<15}{}", "Static IP:".dimmed(), ip);
            }
            eprintln!("  {:<15}{}", "GCE name:".dimmed(), names.image);
            if resolved_image.source_path.is_some() {
                eprintln!("  {:<15}{}", "Bucket:".dimmed(), names.bucket);
            }
            eprintln!("  {:<15}{}", "Firewall:".dimmed(), names.firewall);
        }
        PlatformKind::Azure => {
            // Non-storage fields don't depend on the hash — pass "".
            let names =
                AzureResourceNames::for_azure(&instance_name, image_ref, &provider_config.region);
            // storage_account is randomized per deploy; pull the actual name
            // out of the plan so what we print matches what's created.
            let storage = plan
                .steps
                .iter()
                .find_map(|s| match s {
                    DeployStep::UploadImageAzure {
                        storage_account, ..
                    } => Some(storage_account.clone()),
                    _ => None,
                })
                .unwrap_or_else(|| names.storage_account.clone());
            if let Some(ref sub) = provider_config.subscription {
                eprintln!("  {:<15}{}", "Subscription:".dimmed(), sub);
            }
            eprintln!("  {:<15}{}", "Region:".dimmed(), provider_config.region);
            eprintln!("  {:<15}{}", "VM size:".dimmed(), target.vmtype);
            eprintln!("  {:<15}{}", "CC type:".dimmed(), resolved_cc);
            eprintln!("  {:<15}{}", "Image:".dimmed(), image_ref);
            if let Some(ref ip) = static_ip.static_ip {
                let rg = static_ip.static_ip_resource_group.as_deref().unwrap_or("-");
                eprintln!("  {:<15}{}/{}", "Static IP:".dimmed(), rg, ip);
            }
            eprintln!("  {:<15}{}", "RG:".dimmed(), names.resource_group);
            eprintln!(
                "  {:<15}{}/{}",
                "Gallery:".dimmed(),
                names.gallery_rg,
                names.gallery
            );
            eprintln!("  {:<15}{}", "Storage:".dimmed(), storage);
            eprintln!("  {:<15}{}", "NSG:".dimmed(), names.nsg);
        }
        PlatformKind::Aws => {
            let names = atakit_cloud::naming::ResourceNames::for_aws(&instance_name, image_ref);
            eprintln!("  {:<15}{}", "Region:".dimmed(), provider_config.region);
            eprintln!("  {:<15}{}", "Instance type:".dimmed(), target.vmtype);
            eprintln!("  {:<15}{}", "CC type:".dimmed(), resolved_cc);
            eprintln!("  {:<15}{}", "Image:".dimmed(), image_ref);
            if let Some(ref ip) = static_ip.static_ip {
                eprintln!("  {:<15}{}", "Static IP:".dimmed(), ip);
            }
            eprintln!("  {:<15}{}", "AMI name:".dimmed(), names.image);
            if resolved_image.source_path.is_some() {
                eprintln!("  {:<15}{}", "Bucket:".dimmed(), names.bucket);
            }
            eprintln!("  {:<15}{}", "Sec group:".dimmed(), names.firewall);
        }
        PlatformKind::Qemu => {
            let runtime_dir = env.data_dir.join("cloud").join("qemu");
            eprintln!("  {:<15}qemu (local)", "Platform:".dimmed());
            eprintln!("  {:<15}2 vCPU / 4 GiB", "Shape:".dimmed());
            eprintln!("  {:<15}{}", "Image:".dimmed(), image_ref);
            eprintln!(
                "  {:<15}{}",
                "Instance dir:".dimmed(),
                runtime_dir.join(target_name).join(&instance_name).display()
            );
            let uefi_src = target
                .uefi
                .as_deref()
                .or(provider_config.uefi.as_deref())
                .unwrap_or("(unset — will fail at plan-deploy time)");
            eprintln!("  {:<15}{}", "UEFI:".dimmed(), uefi_src);
        }
    }
    if let Some(gb) = boot_disk_size_gb {
        eprintln!("  {:<15}{}GB", "Boot disk:".dimmed(), gb);
    }
    eprintln!(
        "  {:<15}{} (status), {} (init)",
        "Portal:".dimmed(),
        portal_ports.status,
        portal_ports.init
    );
    let port_lines = atakit_cloud::plan::format_ports_list(&ports);
    for line in &port_lines {
        eprintln!("  {:<15}{}", "", line);
    }
    if !workload_disks.is_empty() {
        let disk_type = match provider_config.platform {
            PlatformKind::Gcp => "pd-balanced",
            PlatformKind::Azure => "Premium_LRS",
            PlatformKind::Aws => "gp3",
            PlatformKind::Qemu => "qcow2",
        };
        for (i, (name, index, gb)) in workload_disks.iter().enumerate() {
            let disk_type = disk_configuration
                .disks
                .get(name)
                .map(|disk| disk.disk_type.as_str())
                .or_else(|| {
                    plan.steps.iter().find_map(|step| match step {
                        DeployStep::CreateDisks { disks, .. } => disks
                            .iter()
                            .find(|disk| disk.device_name == *name)
                            .map(|disk| disk.disk_type.as_str()),
                        _ => None,
                    })
                })
                .unwrap_or(disk_type);
            let label = if i == 0 {
                format!("{:<15}", "Disks:").dimmed().to_string()
            } else {
                format!("{:<15}", "")
            };
            let setup = match prepared_init.as_ref() {
                None => String::new(),
                Some((init_config, _)) => {
                    let description = match init_config.disk_setup.get(name).map(String::as_str) {
                        Some("create") => "create (initialize only if empty)"
                            .yellow()
                            .bold()
                            .to_string(),
                        Some("overwrite") => {
                            "overwrite (ERASE EXISTING DATA)".red().bold().to_string()
                        }
                        _ => "no formatting authorized".yellow().to_string(),
                    };
                    format!("; {description}")
                }
            };
            if let Some(existing) = attached_disks.get(name) {
                eprintln!(
                    "  {label}- {name} ({gb}GB min, existing disk '{existing}', LUN {index}, preserved on destroy){setup}"
                );
            } else {
                eprintln!("  {label}- {name} ({gb}GB, {disk_type}, LUN {index}){setup}");
            }
        }
    }
    if let Some(ref src) = resolved_image.source_path {
        eprintln!("  {:<15}{}", "Disk image:".dimmed(), src);
    }
    if !image_only {
        eprintln!(
            "  {:<15}{}:{}",
            "Workload:".dimmed(),
            workload_name,
            workload_version
        );
        eprintln!(
            "  {:<15}{}",
            "ATAWL transfer:".dimmed(),
            if remote_atawl_source.is_some() {
                "portal download"
            } else {
                "client upload"
            }
        );
    } else {
        eprintln!("  {:<15}image-only (no workload)", "Mode:".dimmed());
    }

    // Chain config: surface BEFORE the operator confirms so the effective
    // registration policy (`required` / `optional` / `off`) is visible.
    // No-/init deploys do not consume chain config. For real init, qemu can
    // synthesize registration=off; cloud init requires a named chain only when
    // registration is active.
    if image_only || args.skip_init {
        if init_env.chain.is_empty() {
            eprintln!("  {:<15}(none - unused)", "Chain:".dimmed());
        } else {
            eprintln!("  {:<15}{} (unused)", "Chain:".dimmed(), init_env.chain);
        }
        eprintln!("  {:<15}n/a (no /init)", "Submission:".dimmed());
    } else if init_env.chain.is_empty() && is_qemu {
        eprintln!("  {:<15}(none)", "Chain:".dimmed());
        eprintln!("  {:<15}off (qemu default)", "Submission:".dimmed());
    } else if registration_off {
        if init_env.chain.is_empty() {
            eprintln!("  {:<15}(none)", "Chain:".dimmed());
        } else {
            eprintln!("  {:<15}{} (unused)", "Chain:".dimmed(), init_env.chain);
        }
        eprintln!("  {:<15}off", "Submission:".dimmed());
    } else if let Some(chain) = config.chains.get(&init_env.chain) {
        eprintln!("  {:<15}{}", "Chain:".dimmed(), init_env.chain);
        let registration_label = effective_registration
            .as_deref()
            .unwrap_or("required (default)");
        eprintln!("  {:<15}{}", "Submission:".dimmed(), registration_label);
        eprintln!("  {:<15}{}", "RPC:".dimmed(), chain.rpc_url);
        eprintln!("  {:<15}{}", "Registry:".dimmed(), chain.session_registry);
    } else {
        bail!("chain '{}' not found in [chains]", init_env.chain);
    }

    if !metadata.is_empty() {
        for (k, v) in &metadata {
            eprintln!("  {:<15}{}={}", "Metadata:".dimmed(), k, v);
        }
    }
    if unmeasured_tar.is_some() {
        let explicit_unmeasured_root = args
            .unmeasured_data_root
            .as_ref()
            .or(args.unmeasured_data_dir.as_ref());
        let dir_label = args
            .unmeasured_data_root
            .as_ref()
            .or(explicit_unmeasured_root)
            .map(|d| d.display().to_string())
            .unwrap_or_else(|| "(workload unmeasured-data root)".to_string());
        eprintln!(
            "  {:<15}{} ({} path{})",
            "Unmeasured:".dimmed(),
            dir_label,
            unmeasured_data_paths.len(),
            if unmeasured_data_paths.len() == 1 {
                ""
            } else {
                "s"
            },
        );
    }
    eprintln!();

    // 12. Confirm.
    if !args.yes {
        eprint!("Proceed? [y/N] ");
        let mut input = String::new();
        std::io::stdin().read_line(&mut input)?;
        if !input.trim().eq_ignore_ascii_case("y") {
            eprintln!("Aborted.");
            return Ok(());
        }
    }

    let credential = if args.unauthenticated_init {
        eprintln!("warning: initialization authentication is disabled; anyone who can reach /init can initialize this VM");
        None
    } else {
        Some(atakit_cloud::init_auth::create(&env.data_dir).map_err(anyhow::Error::msg)?)
    };
    let init_auth_key_file = credential.as_ref().map(|(path, _)| path.clone());
    let mut pending_credential =
        atakit_cloud::init_auth::PendingCredential(init_auth_key_file.clone());
    deploy_opts.init_auth = credential
        .as_ref()
        .map(|(_, bootstrap)| serde_json::to_string(bootstrap))
        .transpose()?;
    plan = provider.plan_deploy(&deploy_opts).await?;

    // 13. Create initial state.
    let mut state = DeployState::new(atakit_cloud::NewDeployParams {
        instance_name: instance_name.clone(),
        workload_publisher: workload_publisher.clone(),
        workload_name: workload_name.clone(),
        workload_version: workload_version.clone(),
        target_name: target_name.to_string(),
        provider_name: target.provider.clone(),
        platform: provider_config.platform,
        image_ref: image_ref.to_string(),
        base_image_ref: Some(base_image_ref.to_string()),
        archive_path,
        archive_hash,
        init_env: init_env.clone(),
        portal_ports,
        total_steps: plan.steps.len() as u32,
    });
    match provider_config.platform {
        PlatformKind::Gcp => {
            state.resources.gcp = Some(GcpResources {
                project: provider_config.project.clone().unwrap(),
                zone: provider_config.region.clone(),
                ..Default::default()
            });
        }
        PlatformKind::Azure => {
            state.resources.azure = Some(AzureResources {
                subscription: provider_config.subscription.clone().unwrap(),
                region: provider_config.region.clone(),
                ..Default::default()
            });
        }
        PlatformKind::Aws => {
            state.resources.aws = Some(AwsResources {
                region: provider_config.region.clone(),
                ..Default::default()
            });
        }
        PlatformKind::Qemu => {
            // The StartLocalVm step fills in the actual paths/pid/ports.
            state.resources.qemu = Some(QemuResources::default());
        }
    }
    state.disk_configuration = disk_configuration;
    state.provisioning.steps = plan
        .steps
        .iter()
        .filter(|s| atakit_cloud::provisioning::is_step(s))
        .cloned()
        .collect();
    state.automatic_disk_setup = automatic_disk_setup;
    for (logical, cloud_disk) in &attached_disks {
        let index = workload_disks
            .iter()
            .find(|(name, _, _)| name == logical)
            .map(|(_, idx, _)| *idx);
        state.attached_disks.insert(
            logical.clone(),
            atakit_cloud::disk_inventory::AttachedDisk {
                name: cloud_disk.clone(),
                device_name: logical.clone(),
                id: None,
                index,
            },
        );
    }
    state.init_auth_key_file = init_auth_key_file
        .as_ref()
        .map(|path| path.display().to_string());
    state.init_auth_required = Some(!args.unauthenticated_init);
    state.save(&env.data_dir)?;
    pending_credential.0 = None;
    if let Some((init_config, timeout)) = &prepared_init {
        let verification = super::resume::saved_verification(&args, &state)?;
        super::resume::prepare_inputs(
            &mut state,
            env,
            init_config,
            remote_atawl_source.as_ref(),
            unmeasured_tar.as_ref(),
            args.init_upload_timeout,
            *timeout,
            args.pcr_policy.as_deref(),
            verification,
        )?;
    }

    // 15. Execute steps.
    let process_runner = ProcessRunner::new(verbose);
    let runner = atakit_cloud::resume::DeploymentRunner {
        runner: &process_runner,
        data_dir: &env.data_dir,
        target: target_name,
        instance: &instance_name,
    };
    let total = plan.steps.len() as u32;

    for (i, step) in plan.steps.iter().enumerate() {
        let step_num = (i + 1) as u32;
        state.advance_step(step_num, &env.data_dir)?;

        // Upload streams progress to stderr, so use newline not "...".
        let streams_output = matches!(
            step,
            DeployStep::UploadImage {
                source_path: Some(_),
                ..
            } | DeployStep::UploadImageAzure {
                source_path: Some(_),
                ..
            } | DeployStep::UploadImageAws {
                source_path: Some(_),
                ..
            }
        );
        if streams_output {
            eprintln!("  [{step_num}/{total}] {step}");
        } else {
            eprint!("  [{step_num}/{total}] {step}... ");
        }

        match step {
            DeployStep::WaitForPortal { timeout_secs } => {
                let (ip, status_port, _) = portal_endpoints(&state)?;
                match init::wait_for_portal(&ip, status_port, *timeout_secs).await {
                    Ok(()) => eprintln!("{}", "done".green()),
                    Err(e) => {
                        eprintln!("{}", "failed".red());
                        if !args.keep_going {
                            state.set_status(
                                DeployStatus::Failed {
                                    step: step.to_string(),
                                    message: e.to_string(),
                                },
                                &env.data_dir,
                            )?;
                            return Err(e.into());
                        }
                        eprintln!("  warning: {e}");
                    }
                }
                continue;
            }
            DeployStep::InitializeWorkload { archive_path: ap } => {
                let (ip, status_port, init_port) = portal_endpoints(&state)?;
                let (mut init_config, initialization_timeout_secs) = prepared_init
                    .clone()
                    .ok_or_else(|| anyhow::anyhow!("initialization inputs are missing"))?;
                let registration_off =
                    registration_is_off(init_config.chain.registration.as_deref());
                let expected_archive_sha256 = archive_sha256.as_ref().ok_or_else(|| {
                    anyhow::anyhow!("workload initialization is missing its inspected archive hash")
                })?;

                let verified = {
                    let tls_mode = if let Some(source) = &pack_source {
                        super::trust_pack::tls_mode(source.clone(), Some(base_image_ref), None)?
                    } else {
                        let untrusted_portal_base_image_id = if args.measurements.is_none() {
                            Some(
                                init::read_untrusted_portal_base_image_id(&ip, status_port)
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
                                aws_document_maximum_age_seconds: args
                                    .aws_document_maximum_age_seconds,
                                aws_document_allowed_future_clock_difference_seconds: args
                                    .aws_document_allowed_future_clock_difference_seconds,
                            })
                            .map_err(|e| anyhow::anyhow!("{e}"))?;
                        let automata_read_strategy = init::tdx_dcap_automata_read_strategy(
                            &args.tdx_dcap_automata_read_strategy,
                            args.tdx_dcap_automata_multicall3_address.clone(),
                        )
                        .map_err(|e| anyhow::anyhow!("{e}"))?;
                        let tdx_dcap_collateral =
                            init::tdx_dcap_collateral_config_with_read_strategy(
                                args.tdx_dcap_collateral.clone(),
                                args.tdx_dcap_pccs_url.clone(),
                                args.tdx_dcap_automata_collateral_rpc_url.clone(),
                                args.tdx_dcap_automata_pcs_dao.clone(),
                                automata_read_strategy,
                            )
                            .map_err(|e| anyhow::anyhow!("{e}"))?;
                        init::portal_tls_mode_for_init_chain(
                            &init_config.chain,
                            tls_verification_trust,
                            tdx_dcap_collateral,
                            measurement_policy,
                            untrusted_portal_base_image_id,
                        )
                        .await
                        .map_err(|e| anyhow::anyhow!("{e}"))?
                    };
                    let verified_tls =
                        atakit_attestation_client::portal::tls::bootstrap_portal_tls_with_target(
                            &ip,
                            status_port,
                            &tls_mode,
                            Some(workload_attributes.clone()),
                            super::session_access::saved_gcp_sev_instance(&state)?,
                            args.trust_tls_cert_sha256.as_deref(),
                            Some(&init::cloud_tls_attestation_report_path(
                                &env.data_dir,
                                target_name,
                                &instance_name,
                            )),
                        )
                        .await
                        .map_err(|e| anyhow::anyhow!("{e}"))?;
                    if let Some(message) = init::tls_manual_override_message(&verified_tls) {
                        eprintln!("{message}");
                    }
                    verified_tls
                };
                atakit_cloud::resume::record_prepared_certificate(
                    &mut state,
                    &env.data_dir,
                    &verified.identity().cert_sha256,
                )?;
                let portal_client = verified.transport().clone();
                let init_tls = verified.attest_init_port(init_port).await?;
                let workload_app_ref = workload_app_ref.as_ref().ok_or_else(|| {
                    anyhow::anyhow!("workload initialization is missing its workload identity")
                })?;
                init_config.pcr_policy = super::resolve_init_pcr_policy(
                    args.pcr_policy.as_deref(),
                    &init_config,
                    registration_off,
                    Some(&verified),
                    workload_app_ref,
                )
                .await?;

                if let Some(key_file) = &init_auth_key_file {
                    init_config.init_auth = Some(atakit_cloud::init_auth::ClientAuth {
                        key_file: key_file.clone(),
                        workload_id: format!(
                            "{:#x}",
                            crate::commands::workload::compute_workload_id(workload_app_ref)
                        ),
                        tls_fingerprint: hex::encode(verified.identity().cert_sha256),
                    });
                }
                init_config.submission = Some(atakit_cloud::resume::Submission::for_state(
                    &state,
                    &env.data_dir,
                )?);
                let _disk_progress = super::disk_progress::start(&portal_client, &ip, status_port);
                let init_result = if let Some(source) = &remote_atawl_source {
                    init::post_portal_init_remote_with_client(
                        &portal_client,
                        init_tls.transport(),
                        &ip,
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
                        init_tls.transport(),
                        &ip,
                        status_port,
                        init_port,
                        ap,
                        expected_archive_sha256,
                        unmeasured_tar.as_ref(),
                        &init_config,
                        std::time::Duration::from_secs(args.init_upload_timeout),
                        std::time::Duration::from_secs(initialization_timeout_secs),
                        &IndicatifReporter,
                    )
                    .await
                };

                state = DeployState::load(&env.data_dir, target_name, &instance_name)?;
                match init_result {
                    Ok(init_deadline) => {
                        eprintln!();
                        // Only Running means init and required registration
                        // both completed.
                        let outcome = super::disk::wait_for_running(
                            &portal_client,
                            &ip,
                            status_port,
                            init_deadline,
                            init_tls.manual_override().is_none().then_some(&verified),
                            &init_config,
                            std::path::Path::new(ap),
                            expected_archive_sha256,
                            &disk_passphrases,
                            |s| eprintln!("      state: {s}"),
                        )
                        .await;
                        eprint!("  ");
                        match outcome {
                            Ok(PortalTerminalState::Running) => {
                                if state
                                    .initialization
                                    .as_ref()
                                    .is_some_and(|r| r.bootstrap.is_some())
                                    && verified.manual_override().is_none()
                                    && init_tls.manual_override().is_none()
                                {
                                    let inputs = atakit_cloud::resume::load_inputs(
                                        &env.data_dir,
                                        state.initialization.as_ref().unwrap(),
                                    )?;
                                    let verification =
                                        serde_json::from_value(inputs.verification.clone())?;
                                    super::resume::complete(
                                        &mut state,
                                        env,
                                        config,
                                        verified,
                                        &ip,
                                        status_port,
                                        &inputs,
                                        &verification,
                                    )
                                    .await?;
                                }
                                eprintln!("{}", "done".green());
                            }
                            Ok(terminal @ PortalTerminalState::Failed { .. })
                            | Ok(terminal @ PortalTerminalState::CleanHalt { .. }) => {
                                let error = super::persist_portal_terminal_failure(
                                    &mut state,
                                    &env.data_dir,
                                    target_name,
                                    &instance_name,
                                    terminal,
                                )?;
                                eprintln!("{}", "failed".red());
                                return Err(error);
                            }
                            Err(e) => {
                                // A transport error does not prove the portal failed.
                                // Keep the deployed instance and its credential available.
                                bail!("{e}; initialization outcome is unknown. Run `atakit cloud resume {instance_name} --target {target_name}`. Initialization was not sent again.");
                            }
                        }
                    }
                    Err(e) => {
                        bail!("{e}; deployment and initialization credential retained. Run `atakit cloud resume {instance_name} --target {target_name}` to check the recorded request.");
                    }
                }
                continue;
            }
            _ => {}
        }

        // Coordinate deployment uploads with standalone image removal.
        let _image_lock = if matches!(
            step,
            DeployStep::UploadImage { .. }
                | DeployStep::UploadImageAzure { .. }
                | DeployStep::UploadImageAws { .. }
        ) {
            let lock = atakit_cloud::cloud_images::CloudImages::lock(
                &env.data_dir,
                image_ref,
                &target.provider,
            )?;
            atakit_cloud::cloud_images::CloudImages::load(&env.data_dir)?
                .ensure_not_removing(image_ref, &target.provider)?;
            Some(lock)
        } else {
            None
        };

        // Execute normal provider steps.
        if atakit_cloud::provisioning::is_step(step) {
            state.provisioning.started = true;
            state.provisioning_complete = false;
            state.save(&env.data_dir)?;
        }
        let step_result = provider.execute_step(step, &runner, verbose).await;
        state = DeployState::load(&env.data_dir, target_name, &instance_name)?;
        match step_result {
            Ok(result) => {
                state.apply_resource_updates(&result.resource_updates);
                if atakit_cloud::provisioning::is_step(step) {
                    state.provisioning.next_step += 1;
                    if state.provisioning.next_step == state.provisioning.steps.len() {
                        // A failed final readback is resumable, but must not
                        // advertise provisioning as complete.
                        state.save(&env.data_dir)?;
                        if let Err(error) =
                            atakit_cloud::disk_inventory::status(&state, &process_runner).await
                        {
                            state.set_status(
                                DeployStatus::Failed {
                                    step: "verify cloud disks".into(),
                                    message: error.to_string(),
                                },
                                &env.data_dir,
                            )?;
                            return Err(anyhow::anyhow!("cloud disk verification failed: {error}; use atakit cloud resume {instance_name} --target {target_name} to retry the saved checks"));
                        }
                        state.provisioning_complete = true;
                    }
                }
                state.save(&env.data_dir)?;
                if streams_output {
                    eprintln!("  [{step_num}/{total}] {}", "done".green());
                } else {
                    eprintln!("{}", "done".green());
                }
                // After image upload, record in cloud images state.
                if matches!(
                    step,
                    DeployStep::UploadImage {
                        source_path: Some(_),
                        ..
                    } | DeployStep::UploadImageAzure {
                        source_path: Some(_),
                        ..
                    } | DeployStep::UploadImageAws {
                        source_path: Some(_),
                        ..
                    }
                ) {
                    match atakit_cloud::cloud_images::CloudImages::load(&env.data_dir) {
                        Ok(mut cloud_imgs) => {
                            let record = super::build_cloud_image_record(
                                provider_config,
                                image_ref,
                                &instance_name,
                                &cc_types,
                            );
                            cloud_imgs.record(image_ref, &target.provider, record);
                            if let Err(e) = cloud_imgs.save(&env.data_dir) {
                                tracing::warn!("failed to save cloud images state: {e}");
                            }
                        }
                        Err(e) => {
                            tracing::warn!("failed to load cloud images state: {e}");
                        }
                    }
                }
                // After instance creation, show VM details.
                if matches!(
                    step,
                    DeployStep::CreateInstance { .. }
                        | DeployStep::CreateInstanceAzure { .. }
                        | DeployStep::CreateInstanceAws { .. }
                        | DeployStep::StartLocalVm { .. }
                ) {
                    if let Some(ref gcp) = state.resources.gcp {
                        let ip = gcp.external_ip.as_deref().unwrap_or("-");
                        let inst = gcp.instance.as_deref().unwrap_or(&instance_name);
                        eprintln!();
                        eprintln!("  {:<12}{}", "VM:".dimmed(), inst.bold());
                        eprintln!("  {:<12}{}", "IP:".dimmed(), ip);
                        eprintln!("  {:<12}{}", "Zone:".dimmed(), gcp.zone.as_str());
                        eprintln!("  {:<12}{}", "Project:".dimmed(), gcp.project.as_str());
                        eprintln!();
                    }
                    if let Some(ref az) = state.resources.azure {
                        let ip = az.external_ip.as_deref().unwrap_or("-");
                        let inst = az.instance.as_deref().unwrap_or(&instance_name);
                        eprintln!();
                        eprintln!("  {:<12}{}", "VM:".dimmed(), inst.bold());
                        eprintln!("  {:<12}{}", "IP:".dimmed(), ip);
                        eprintln!("  {:<12}{}", "Region:".dimmed(), az.region.as_str());
                        eprintln!(
                            "  {:<12}{}",
                            "RG:".dimmed(),
                            az.resource_group.as_deref().unwrap_or("-")
                        );
                        eprintln!();
                    }
                    if let Some(ref aws) = state.resources.aws {
                        let ip = aws.external_ip.as_deref().unwrap_or("-");
                        let inst = aws.instance.as_deref().unwrap_or(&instance_name);
                        eprintln!();
                        eprintln!("  {:<12}{}", "VM:".dimmed(), inst.bold());
                        eprintln!("  {:<12}{}", "IP:".dimmed(), ip);
                        eprintln!("  {:<12}{}", "Region:".dimmed(), aws.region.as_str());
                        eprintln!();
                    }
                    if let Some(ref q) = state.resources.qemu {
                        eprintln!();
                        eprintln!(
                            "  {:<12}qemu pid {}",
                            "VM:".dimmed(),
                            q.pid.to_string().bold()
                        );
                        eprintln!("  {:<12}127.0.0.1", "IP:".dimmed());
                        eprintln!(
                            "  {:<12}localhost:{} (status), localhost:{} (init)",
                            "Portal:".dimmed(),
                            q.host_status_port,
                            q.host_init_port
                        );
                        if !q.serial_sock.is_empty() {
                            eprintln!("  {:<12}{}", "Console:".dimmed(), q.serial_sock);
                        }
                        eprintln!("  {:<12}{}", "Dir:".dimmed(), q.instance_dir);
                        eprintln!();
                    }
                }
            }
            Err(e) => {
                if streams_output {
                    eprint!("  [{step_num}/{total}] ");
                }
                eprintln!("{}", "failed".red());
                if !args.keep_going {
                    state.set_status(
                        DeployStatus::Failed {
                            step: step.to_string(),
                            message: e.to_string(),
                        },
                        &env.data_dir,
                    )?;
                    return Err(e.into());
                }
                eprintln!("  warning: {e}");
            }
        }
    }

    // 16. Final state.
    let ip = state
        .resources
        .gcp
        .as_ref()
        .and_then(|g| g.external_ip.clone())
        .or_else(|| {
            state
                .resources
                .azure
                .as_ref()
                .and_then(|a| a.external_ip.clone())
        })
        .or_else(|| {
            state
                .resources
                .aws
                .as_ref()
                .and_then(|a| a.external_ip.clone())
        })
        .or_else(|| {
            state.resources.qemu.as_ref().map(|q| {
                if q.external_ip.is_empty() {
                    "127.0.0.1".to_string()
                } else {
                    q.external_ip.clone()
                }
            })
        })
        .unwrap_or_default();
    state.set_status(DeployStatus::Deployed { ip: ip.clone() }, &env.data_dir)?;

    eprintln!();
    eprintln!("{}", "==> Deployment complete!".green().bold());
    eprintln!();
    eprintln!("    {:<12}{}", "VM:".dimmed(), instance_name.bold());
    eprintln!(
        "    {:<12}{}",
        "IP:".dimmed(),
        if ip.is_empty() { "-" } else { &ip }
    );

    match provider_config.platform {
        PlatformKind::Gcp => {
            let project = provider_config.project.as_deref().unwrap_or("-");
            let zone = &provider_config.region;
            let names = atakit_cloud::naming::ResourceNames::for_gcp(&instance_name, image_ref);
            eprintln!("    {:<12}{}", "Zone:".dimmed(), zone);
            eprintln!("    {:<12}{}", "Project:".dimmed(), project);
            eprintln!("    {:<12}{}", "Image:".dimmed(), names.image);
            eprintln!("    {:<12}{}", "CC type:".dimmed(), resolved_cc);
            eprintln!();
            eprintln!("    {}:", "Serial console".dimmed());
            eprintln!("      gcloud compute connect-to-serial-port {instance_name} --zone={zone} --project={project}");
            eprintln!();
            eprintln!("    {}:", "SSH".dimmed());
            eprintln!("      gcloud compute ssh {instance_name} --zone={zone} --project={project}");
        }
        PlatformKind::Azure => {
            // Post-deploy instructions: only resource_group is used, so no hash needed.
            let names =
                AzureResourceNames::for_azure(&instance_name, image_ref, &provider_config.region);
            eprintln!("    {:<12}{}", "Region:".dimmed(), provider_config.region);
            eprintln!("    {:<12}{}", "RG:".dimmed(), names.resource_group);
            eprintln!("    {:<12}{}", "CC type:".dimmed(), resolved_cc);
            eprintln!();
            eprintln!("    {}:", "Serial console".dimmed());
            eprintln!(
                "      az serial-console connect --name {instance_name} --resource-group {}",
                names.resource_group
            );
            eprintln!();
            eprintln!("    {}:", "SSH".dimmed());
            eprintln!(
                "      az ssh vm --name {instance_name} --resource-group {}",
                names.resource_group
            );
        }
        PlatformKind::Aws => {
            let region = &provider_config.region;
            let names = atakit_cloud::naming::ResourceNames::for_aws(&instance_name, image_ref);
            let vm_id = state
                .resources
                .aws
                .as_ref()
                .and_then(|a| a.instance.as_deref())
                .unwrap_or("<instance-id>");
            eprintln!("    {:<12}{}", "Region:".dimmed(), region);
            eprintln!("    {:<12}{}", "AMI:".dimmed(), names.image);
            eprintln!("    {:<12}{}", "CC type:".dimmed(), resolved_cc);
            eprintln!();
            eprintln!("    {}:", "Serial console".dimmed());
            eprintln!(
                "      aws ec2 get-console-output --region {region} --instance-id {vm_id} --latest"
            );
            eprintln!();
            eprintln!("    {}:", "SSH".dimmed());
            eprintln!("      aws ec2-instance-connect ssh --region {region} --instance-id {vm_id}");
        }
        PlatformKind::Qemu => {
            if let Some(ref q) = state.resources.qemu {
                eprintln!("    {:<12}local (qemu)", "Mode:".dimmed());
                eprintln!("    {:<12}{}", "PID:".dimmed(), q.pid);
                eprintln!("    {:<12}{}", "Dir:".dimmed(), q.instance_dir);
                eprintln!(
                    "    {:<12}localhost:{} (status), localhost:{} (init)",
                    "Portal:".dimmed(),
                    q.host_status_port,
                    q.host_init_port
                );
                if !q.workload_port_map.is_empty() {
                    let map: Vec<String> = q
                        .workload_port_map
                        .iter()
                        .map(|(g, h)| format!("{g}->{h}"))
                        .collect();
                    eprintln!("    {:<12}{}", "Workload:".dimmed(), map.join(", "));
                }
                eprintln!();
                eprintln!("    {}:", "Serial log".dimmed());
                eprintln!("      atakit cloud serial {instance_name}");
                eprintln!();
                eprintln!("    {}:", "Interactive console".dimmed());
                eprintln!("      atakit cloud ssh {instance_name}");
                eprintln!("      (Ctrl-] to detach without stopping the VM)");
            }
        }
    }
    eprintln!();
    eprintln!("    {}:", "Cleanup".dimmed());
    eprintln!("      atakit cloud destroy {instance_name}");
    eprintln!();

    Ok(())
}

fn canonical_base_image_ref<'a>(
    provider_image_ref: &'a str,
    explicit_base_image_ref: Option<&'a str>,
) -> &'a str {
    explicit_base_image_ref.unwrap_or(provider_image_ref)
}

/// Parse a human-readable size string (e.g. "10GB", "500MB", "1TB") into whole gigabytes.
/// Returns `None` for invalid formats. Fractional GB from MB conversion rounds up.
fn parse_size_gb(s: &str) -> Option<u64> {
    let s = s.trim();
    let (num_str, suffix) = if let Some(n) = s.strip_suffix("TB") {
        (n, "TB")
    } else if let Some(n) = s.strip_suffix("GB") {
        (n, "GB")
    } else {
        (s.strip_suffix("MB")?, "MB")
    };
    let num: u64 = num_str.trim().parse().ok()?;
    match suffix {
        "TB" => Some(num * 1024),
        "GB" => Some(num),
        "MB" => Some(num.div_ceil(1024)),
        _ => None,
    }
}

fn resolve_portal_ports(status_port: Option<u16>, init_port: Option<u16>) -> Result<PortalPorts> {
    let ports = PortalPorts {
        status: status_port.unwrap_or(atakit_cloud::DEFAULT_PORTAL_STATUS_PORT),
        init: init_port.unwrap_or(atakit_cloud::DEFAULT_PORTAL_INIT_PORT),
    };
    if ports.status == 0 {
        bail!("--status-port must be between 1 and 65535");
    }
    if ports.init == 0 {
        bail!("--init-port must be between 1 and 65535");
    }
    if ports.status == ports.init {
        bail!("--status-port and --init-port must be different");
    }
    Ok(ports)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct StaticIpSelection {
    static_ip: Option<String>,
    static_ip_resource_group: Option<String>,
}

fn resolve_static_ip_selection(
    platform: PlatformKind,
    instance_name: &str,
    target: &atakit_cloud::CloudTarget,
    cli_static_ip: Option<&str>,
    cli_static_ip_resource_group: Option<&str>,
) -> Result<StaticIpSelection> {
    let static_ip = cli_static_ip
        .map(ToOwned::to_owned)
        .or_else(|| target.static_ip.clone());
    let static_ip_resource_group = cli_static_ip_resource_group
        .map(ToOwned::to_owned)
        .or_else(|| target.static_ip_resource_group.clone());

    if static_ip_resource_group.is_some() && !matches!(platform, PlatformKind::Azure) {
        bail!("--static-ip-resource-group is only valid for Azure targets");
    }
    if static_ip.is_some() && matches!(platform, PlatformKind::Qemu) {
        bail!("static_ip is not supported for qemu targets");
    }
    if matches!(platform, PlatformKind::Azure) {
        match (&static_ip, &static_ip_resource_group) {
            (Some(_), None) => bail!("Azure static_ip requires static_ip_resource_group"),
            (None, Some(_)) => bail!("static_ip_resource_group requires static_ip"),
            (Some(_), Some(rg)) if rg == &format!("{instance_name}-rg") => bail!(
                "Azure static_ip_resource_group must not be the deployment resource group \
                 '{instance_name}-rg' because cloud destroy deletes it"
            ),
            _ => {}
        }
    }

    Ok(StaticIpSelection {
        static_ip,
        static_ip_resource_group,
    })
}

/// Absolute floor for OS boot disk size. The base image is assumed to be
/// ~1 GB; 2 GB leaves room for an ext4 /data partition on the tail.
const MIN_BOOT_DISK_GB: u64 = 2;

/// Default OS boot disk size when nothing is specified by the CLI flag,
/// target config, or workload manifest. Chosen to leave ~3 GB for /data
/// on a ~1 GB base image.
const DEFAULT_BOOT_DISK_GB: u64 = 4;

fn parse_source(source: &str, v: Option<&str>) -> Result<Option<u64>> {
    match v {
        None => Ok(None),
        Some(s) => parse_size_gb(s).map(Some).ok_or_else(|| {
            anyhow::anyhow!(
                "invalid boot disk size {s:?} from {source} (expected e.g. \"100GB\", \"1TB\")"
            )
        }),
    }
}

/// Resolve the effective OS boot disk size from (in precedence order):
/// CLI > target > workload minimum > [`DEFAULT_BOOT_DISK_GB`]. Errors if
/// the operator's chosen size (from CLI or target) is smaller than the
/// workload's declared minimum, or if the resolved size is below
/// [`MIN_BOOT_DISK_GB`].
fn resolve_boot_disk_size(
    cli: Option<&str>,
    target: Option<&str>,
    workload_min: Option<&str>,
) -> Result<u64> {
    let cli_gb = parse_source("--boot-disk-size", cli)?;
    let target_gb = parse_source("target.boot_disk_size", target)?;
    let workload_gb = parse_source("workload boot-disk-size", workload_min)?;

    let effective = cli_gb
        .or(target_gb)
        .or(workload_gb)
        .unwrap_or(DEFAULT_BOOT_DISK_GB);

    if let Some(m) = workload_gb {
        if effective < m {
            let source = if cli_gb == Some(effective) {
                "--boot-disk-size"
            } else {
                "target.boot_disk_size"
            };
            bail!(
                "{source} is {effective}GB but the workload declares a minimum of {m}GB. \
				 Either raise the boot disk size or lower the workload's boot-disk-size."
            );
        }
    }

    if effective < MIN_BOOT_DISK_GB {
        bail!(
            "boot disk size must be >= {MIN_BOOT_DISK_GB}GB (base image is assumed to be ~1GB \
			 and needs room for /data), got {effective}GB"
        );
    }

    Ok(effective)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn test_target() -> atakit_cloud::CloudTarget {
        atakit_cloud::CloudTarget {
            spot: false,
            availability_zone: None,
            boot_disk: Default::default(),
            disks: Default::default(),
            runtime: Default::default(),
            provider: "test-provider".to_string(),
            vmtype: "c3-standard-4".to_string(),
            uefi: None,
            image: Some("test-image:v1".to_string()),
            cc_type: None,
            name: None,
            metadata: BTreeMap::new(),
            boot_disk_size: None,
            static_ip: None,
            static_ip_resource_group: None,
            chain: Some("test-chain".to_string()),
            registration: None,
            owner_key: Some("test-owner".to_string()),
            gas_wallet: Some("test-gas".to_string()),
            prover_credential: None,
        }
    }

    #[test]
    fn cli_wins_over_target_and_workload() {
        let got = resolve_boot_disk_size(Some("100GB"), Some("50GB"), Some("20GB")).unwrap();
        assert_eq!(got, 100);
    }

    #[test]
    fn target_wins_over_workload() {
        let got = resolve_boot_disk_size(None, Some("50GB"), Some("20GB")).unwrap();
        assert_eq!(got, 50);
    }

    #[test]
    fn workload_is_the_fallback() {
        let got = resolve_boot_disk_size(None, None, Some("20GB")).unwrap();
        assert_eq!(got, 20);
    }

    #[test]
    fn all_unset_yields_default() {
        let got = resolve_boot_disk_size(None, None, None).unwrap();
        assert_eq!(got, DEFAULT_BOOT_DISK_GB);
        assert_eq!(got, 4);
    }

    #[test]
    fn default_satisfies_the_hard_floor() {
        const _: () = assert!(DEFAULT_BOOT_DISK_GB >= MIN_BOOT_DISK_GB);
    }

    #[test]
    fn workload_min_above_default_wins_over_default() {
        // Default is 4 GB, workload asks for 10 GB → workload wins.
        let got = resolve_boot_disk_size(None, None, Some("10GB")).unwrap();
        assert_eq!(got, 10);
    }

    #[test]
    fn cli_below_workload_minimum_errors() {
        let err = resolve_boot_disk_size(Some("10GB"), None, Some("50GB"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("--boot-disk-size"), "{err}");
        assert!(err.contains("10GB") && err.contains("50GB"), "{err}");
    }

    #[test]
    fn target_below_workload_minimum_errors() {
        let err = resolve_boot_disk_size(None, Some("10GB"), Some("50GB"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("target.boot_disk_size"), "{err}");
        assert!(err.contains("10GB") && err.contains("50GB"), "{err}");
    }

    #[test]
    fn cli_overrides_target_even_when_target_below_workload() {
        // CLI=100, target=10 (< workload min 50), workload=50. CLI wins, target < min
        // does not matter because CLI is the operator's actual choice.
        let got = resolve_boot_disk_size(Some("100GB"), Some("10GB"), Some("50GB")).unwrap();
        assert_eq!(got, 100);
    }

    #[test]
    fn below_hard_floor_errors_from_cli() {
        let err = resolve_boot_disk_size(Some("1GB"), None, None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("2GB"), "{err}");
    }

    #[test]
    fn below_hard_floor_errors_from_workload() {
        let err = resolve_boot_disk_size(None, None, Some("1GB"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("2GB"), "{err}");
    }

    #[test]
    fn image_only_path_still_enforces_floor() {
        // image-only: workload_min is None. 1 GB from CLI still rejected.
        let err = resolve_boot_disk_size(Some("1GB"), None, None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("2GB"), "{err}");
    }

    #[test]
    fn bad_format_names_the_source() {
        let err = resolve_boot_disk_size(Some("garbage"), None, None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("--boot-disk-size"), "{err}");
        let err = resolve_boot_disk_size(None, Some("garbage"), None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("target.boot_disk_size"), "{err}");
        let err = resolve_boot_disk_size(None, None, Some("garbage"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("workload boot-disk-size"), "{err}");
    }

    #[test]
    fn at_hard_floor_is_ok() {
        let got = resolve_boot_disk_size(Some("2GB"), None, None).unwrap();
        assert_eq!(got, 2);
    }

    #[test]
    fn equal_to_workload_minimum_is_ok() {
        let got = resolve_boot_disk_size(Some("50GB"), None, Some("50GB")).unwrap();
        assert_eq!(got, 50);
    }

    #[test]
    fn portal_ports_default_to_well_known_values() {
        let got = resolve_portal_ports(None, None).unwrap();
        assert_eq!(got.status, atakit_cloud::DEFAULT_PORTAL_STATUS_PORT);
        assert_eq!(got.init, atakit_cloud::DEFAULT_PORTAL_INIT_PORT);
    }

    #[test]
    fn portal_ports_accept_overrides() {
        let got = resolve_portal_ports(Some(6024), Some(5024)).unwrap();
        assert_eq!(got.status, 6024);
        assert_eq!(got.init, 5024);
    }

    #[test]
    fn portal_ports_must_be_distinct_and_nonzero() {
        let err = resolve_portal_ports(Some(5024), Some(5024))
            .unwrap_err()
            .to_string();
        assert!(err.contains("must be different"), "{err}");

        let err = resolve_portal_ports(Some(0), Some(5024))
            .unwrap_err()
            .to_string();
        assert!(err.contains("--status-port"), "{err}");

        let err = resolve_portal_ports(Some(6024), Some(0))
            .unwrap_err()
            .to_string();
        assert!(err.contains("--init-port"), "{err}");
    }

    #[test]
    fn static_ip_cli_values_override_target_config() {
        let mut target = test_target();
        target.static_ip = Some("target-ip".to_string());
        target.static_ip_resource_group = Some("target-rg".to_string());

        let got = resolve_static_ip_selection(
            PlatformKind::Azure,
            "deploy-vm",
            &target,
            Some("cli-ip"),
            Some("cli-rg"),
        )
        .unwrap();

        assert_eq!(got.static_ip.as_deref(), Some("cli-ip"));
        assert_eq!(got.static_ip_resource_group.as_deref(), Some("cli-rg"));
    }

    #[test]
    fn static_ip_uses_target_config_when_cli_absent() {
        let mut target = test_target();
        target.static_ip = Some("target-ip".to_string());
        target.static_ip_resource_group = Some("target-rg".to_string());

        let got =
            resolve_static_ip_selection(PlatformKind::Azure, "deploy-vm", &target, None, None)
                .unwrap();

        assert_eq!(got.static_ip.as_deref(), Some("target-ip"));
        assert_eq!(got.static_ip_resource_group.as_deref(), Some("target-rg"));
    }

    #[test]
    fn azure_static_ip_requires_resource_group() {
        let target = test_target();
        let err = resolve_static_ip_selection(
            PlatformKind::Azure,
            "deploy-vm",
            &target,
            Some("portal-ip"),
            None,
        )
        .unwrap_err()
        .to_string();

        assert!(err.contains("static_ip_resource_group"), "{err}");
    }

    #[test]
    fn azure_static_ip_must_not_live_in_deployment_resource_group() {
        let target = test_target();
        let err = resolve_static_ip_selection(
            PlatformKind::Azure,
            "deploy-vm",
            &target,
            Some("portal-ip"),
            Some("deploy-vm-rg"),
        )
        .unwrap_err()
        .to_string();

        assert!(err.contains("deployment resource group"), "{err}");
    }

    #[test]
    fn qemu_static_ip_errors() {
        let target = test_target();
        let err = resolve_static_ip_selection(
            PlatformKind::Qemu,
            "deploy-vm",
            &target,
            Some("portal-ip"),
            None,
        )
        .unwrap_err()
        .to_string();

        assert!(err.contains("qemu"), "{err}");
    }

    #[test]
    fn static_ip_resource_group_is_azure_only() {
        let target = test_target();
        let err = resolve_static_ip_selection(
            PlatformKind::Gcp,
            "deploy-vm",
            &target,
            Some("reserved-ip"),
            Some("network-rg"),
        )
        .unwrap_err()
        .to_string();

        assert!(err.contains("only valid for Azure"), "{err}");
    }

    #[test]
    fn failed_initial_registration_requires_destroy_then_deploy() {
        let error =
            super::super::terminal_initialization_error("azure", "example", "registration failed")
                .to_string();
        assert!(error.contains("registration failed"));
        assert!(error.contains("atakit cloud destroy example --target azure"));
        assert!(error.contains("atakit cloud deploy"));
    }

    #[test]
    fn explicit_base_image_ref_wins_over_provider_image_alias() {
        assert_eq!(
            canonical_base_image_ref(
                "automata-linux:v0.2.7-debug-committed-20260720",
                Some("automata-linux:v0.2.7-debug"),
            ),
            "automata-linux:v0.2.7-debug"
        );
        assert_eq!(
            canonical_base_image_ref("automata-linux:v0.2.7-debug", None),
            "automata-linux:v0.2.7-debug"
        );
    }
}
