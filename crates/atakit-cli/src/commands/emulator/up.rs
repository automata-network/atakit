use std::{
    collections::BTreeMap,
    io::{Read, Seek, SeekFrom, Write},
    os::unix::{fs::OpenOptionsExt, process::CommandExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};

use anyhow::{bail, Context, Result};
use atakit_core::Env;
use atakit_emulator::{
    cli::UpArgs,
    config::{default_runtime_dir, resolve_up_with_default_runtime, LaunchConfig},
    endpoints::RegistrationMode,
    hardfork,
    lock::try_lock_exclusive,
    runtime::{self, LaunchSecrets, PreparedLaunch},
};
use atakit_portal_chain::{hashes::AlgoId, signing};

use crate::config::Config;

use super::{endpoints, print};

fn secret(config: &Config, name: &str) -> Result<[u8; 32]> {
    let source = config
        .keys
        .get(name)
        .with_context(|| format!("missing signing source [keys.{name}]"))?;
    if source.key_type != crate::config::KeyType::Es256k {
        bail!("key `{name}` must have type es256k");
    }
    let raw = source.resolve(name)?;
    hex::decode(raw.trim().strip_prefix("0x").unwrap_or(raw.trim()))?
        .try_into()
        .map_err(|_| {
            anyhow::anyhow!("key `{name}` must resolve to a 32-byte secp256k1 private key")
        })
}

fn fingerprint_for_secret(key: &[u8; 32]) -> Result<String> {
    let public = signing::derive_public_key_uncompressed(key)?;
    let fp = atakit_cvm_encoding::key_fingerprint(AlgoId::Es256k.as_u8(), &public);
    Ok(format!("0x{}", hex::encode(fp)))
}

fn startup_log(path: &Path, start: u64) -> Result<String> {
    let mut file = std::fs::File::open(path)?;
    let end = file.metadata()?.len();
    file.seek(SeekFrom::Start(start.max(end.saturating_sub(65536))))?;
    let mut bytes = Vec::new();
    file.take(65536).read_to_end(&mut bytes)?;
    Ok(String::from_utf8_lossy(&bytes).trim().to_owned())
}

fn resolve_registration_mode(
    launch: &LaunchConfig,
    cloud: &atakit_cloud::config::CloudConfig,
) -> RegistrationMode {
    if let Some(explicit) = launch.registration {
        return explicit;
    }
    if let Some(target_name) = launch.target.as_deref() {
        if let Some(target) = cloud.targets.get(target_name) {
            let effective = target
                .registration
                .as_deref()
                .or(cloud.defaults.registration.as_deref());
            return match effective {
                Some("required") | Some("optional") => RegistrationMode::Required,
                _ => RegistrationMode::Off,
            };
        }
    }
    // Default to local-bound emulation (no Anvil, no signing keys required).
    RegistrationMode::Off
}

fn profile_name_for_target(
    platform: atakit_cloud::config::PlatformKind,
    cc_type: atakit_cloud::config::CcType,
) -> Result<&'static str> {
    use atakit_cloud::config::{CcType, PlatformKind};
    match (platform, cc_type) {
        (PlatformKind::Gcp, CcType::Tdx) => Ok("gcp-tdx"),
        (PlatformKind::Gcp, CcType::SevSnp) => Ok("gcp-sev-snp"),
        (PlatformKind::Gcp, CcType::Sev) => Ok("gcp-sev"),
        (PlatformKind::Azure, CcType::Tdx) => Ok("azure-tdx"),
        (PlatformKind::Azure, CcType::SevSnp) => Ok("azure-sev-snp"),
        (PlatformKind::Aws, CcType::SevSnp) => Ok("aws-sev-snp"),
        (PlatformKind::Qemu, _) => Ok("qemu-emulation"),
        _ => bail!("unsupported cloud/CC combination: {platform}/{cc_type}"),
    }
}

/// Resolve cloud metadata before loading keys or starting any runtime processes.
/// Returns the resolved cloud name (`"gcp"`, `"azure"`, `"aws"`, `"qemu"`).
pub(crate) fn apply_cloud_target(
    launch: &mut LaunchConfig,
    cloud: &atakit_cloud::config::CloudConfig,
    registration: RegistrationMode,
) -> Result<String> {
    use atakit_cloud::config::{validate_target, CcType, PlatformKind};

    let Some(name) = launch.target.as_deref() else {
        return Ok("gcp".to_string());
    };
    let target = cloud.targets.get(name).with_context(|| {
        format!("unknown cloud target `{name}`; configure [cloud.targets.{name}] in the atakit global config")
    })?;
    let provider = cloud.providers.get(&target.provider).with_context(|| {
        format!(
            "cloud target `{name}` references unknown provider `{}`",
            target.provider
        )
    })?;
    let cc_type = target
        .resolved_cc_type(provider.platform)
        .with_context(|| format!("cloud target `{name}` has an invalid vmtype or cc_type"))?;
    if registration == RegistrationMode::Required
        && (provider.platform != PlatformKind::Gcp || cc_type != CcType::Tdx)
    {
        bail!(
            "cloud target `{name}` uses {}/{cc_type}; chain-bound emulation currently supports only GCP/TDX targets (use `--registration off` for local-bound emulation of other platforms)",
            provider.platform
        );
    }
    validate_target(target, provider, name)?;
    let expected_profile = profile_name_for_target(provider.platform, cc_type)?;
    for workload in &mut launch.workloads {
        for (field, selected, expected) in [
            (
                "platform-profile",
                &mut workload.platform_profile,
                expected_profile,
            ),
            (
                "measurement-variant",
                &mut workload.measurement_variant,
                target.vmtype.as_str(),
            ),
        ] {
            if let Some(value) = selected.as_deref() {
                if value != expected {
                    bail!(
                        "workload `{}`: {field} `{value}` conflicts with cloud target `{name}` (requires `{expected}`); remove the explicit selector or choose a matching target",
                        workload.name
                    );
                }
            }
            *selected = Some(expected.to_owned());
        }
        if workload.owner_key.is_none() {
            workload.owner_key = target
                .owner_key
                .clone()
                .or(cloud.defaults.owner_key.clone());
        }
    }
    if launch.chain.is_none() {
        launch.chain = target.chain.clone().or(cloud.defaults.chain.clone());
    }
    Ok(provider.platform.to_string())
}

fn resolve_chain(launch: &LaunchConfig, config: &Config) -> Result<String> {
    let chain = launch
        .chain
        .clone()
        .or(config.publish.chain.clone())
        .or_else(|| {
            (config.chains.len() == 1).then(|| config.chains.keys().next().unwrap().clone())
        })
        .context("--chain is required when multiple chains have no publish.chain default")?;
    if !config.chains.contains_key(&chain) {
        bail!("unknown chain configuration `{chain}`");
    }
    Ok(chain)
}

pub(crate) fn choose_target(
    mut compatible: Vec<LaunchConfig>,
    rejected: Vec<String>,
) -> Result<LaunchConfig> {
    if compatible.len() == 1 {
        return Ok(compatible.remove(0));
    }
    if compatible.is_empty() {
        bail!(
            "No compatible emulator cloud target:\n  - {}\nConfigure a GCP/TDX target whose machine measurements are allowed by every workload.",
            rejected.join("\n  - ")
        );
    }
    let names = compatible
        .iter()
        .map(|c| format!("--target {}", c.target.as_deref().unwrap_or_default()))
        .collect::<Vec<_>>();
    bail!(
        "Multiple compatible emulator cloud targets; select one explicitly:\n  {}",
        names.join("\n  ")
    );
}

async fn infer_cloud_target(launch: &LaunchConfig, config: &Config) -> Result<LaunchConfig> {
    use atakit_emulator::fork::{AnvilFork, ForkOptions};
    let mut compatible = Vec::new();
    let mut rejected = Vec::new();
    let mut candidates = Vec::new();
    for name in config.cloud.targets.keys() {
        let mut candidate = launch.clone();
        candidate.target = Some(name.clone());
        match apply_cloud_target(&mut candidate, &config.cloud, RegistrationMode::Required)
            .and_then(|_| resolve_chain(&candidate, config))
        {
            Ok(chain) => {
                candidate.chain = Some(chain);
                candidates.push(candidate);
            }
            Err(error) => rejected.push(format!("{name}: {error:#}")),
        }
    }
    if candidates.is_empty() {
        return choose_target(compatible, rejected);
    }
    let publisher_name = config
        .publish
        .owner_key
        .as_deref()
        .context("publish.owner_key is required")?;
    let publisher_secret = secret(config, publisher_name)?;
    let publisher_fp = fingerprint_for_secret(&publisher_secret)?;
    let temporary = tempfile::tempdir()?;
    let port = std::net::TcpListener::bind("127.0.0.1:0")?
        .local_addr()?
        .port();
    let mut fork = AnvilFork::spawn(ForkOptions {
        port,
        hardfork: atakit_emulator::checkpoint::probe_hardfork(launch)?,
        ..ForkOptions::from_launch(launch, temporary.path().join("anvil.log"))
    })
    .await
    .context("cannot inspect target compatibility on a temporary local fork")?;
    let result = async {
        for candidate in candidates {
            let name = candidate.target.as_deref().unwrap().to_owned();
            let chain = &config.chains[candidate.chain.as_ref().unwrap()];
            let prepared = PreparedLaunch {
                launch: candidate.clone(),
                registration: RegistrationMode::Required,
                session_registry: Some(chain.session_registry.clone()),
                workload_registry: chain.workload_registry.clone(),
                base_image_registry: chain.base_image_registry.clone(),
                publisher_fingerprint: Some(publisher_fp.clone()),
                owner_fingerprints: BTreeMap::new(),
                workload_specs: BTreeMap::new(),
                cloud: "gcp".to_string(),
            };
            // Isolate target probes from each other's development registrations.
            let snapshot = fork
                .rpc
                .request("evm_snapshot", serde_json::json!([]))
                .await?;
            let probe: Result<()> = async {
                let engine = runtime::engine(&fork, &prepared).await?;
                for workload in &candidate.workloads {
                    let choices = engine
                        .policy_candidates(workload, &publisher_secret)
                        .await
                        .with_context(|| format!("workload `{}`", workload.name))?;
                    if choices.len() != 1 {
                        bail!(
                            "workload `{}`: found {} compatible base-image policies for {} / {}; expected one unrevoked Registry policy allowed by the workload",
                            workload.name,
                            choices.len(),
                            workload.platform_profile.as_deref().unwrap(),
                            workload.measurement_variant.as_deref().unwrap()
                        );
                    }
                }
                Ok(())
            }
            .await;
            if fork
                .rpc
                .request("evm_revert", serde_json::json!([snapshot]))
                .await?
                != true
            {
                bail!("could not reset temporary target probe state");
            }
            match probe {
                Ok(()) => compatible.push(candidate),
                Err(error) => rejected.push(format!("{name}: {error:#}")),
            }
        }
        choose_target(compatible, rejected)
    }
    .await;
    fork.stop().await?;
    let mut selected = result?;
    selected.hardfork = fork.hardfork;
    Ok(selected)
}

pub(crate) fn session_owner_name<'a>(
    workload: &str,
    selected: Option<&'a str>,
    default: Option<&'a str>,
) -> Result<&'a str> {
    selected
        .or(default)
        .filter(|name| !name.is_empty())
        .with_context(|| {
            format!(
                "session owner key is required for workload `{workload}`; set --owner-key, owner-key in emulator config, the target's owner_key, or [cloud.defaults].owner_key (publish.owner_key is only the workload publisher)"
            )
        })
}

pub async fn run_up(args: UpArgs, env: &Env, config: &Config) -> Result<()> {
    let cwd = std::env::current_dir()?;
    let default_dir = default_runtime_dir(&env.data_dir, &cwd)?;
    let mut launch = resolve_up_with_default_runtime(&args, &cwd, Some(&default_dir))?;
    let registration = resolve_registration_mode(&launch, &config.cloud);
    launch.registration = Some(registration);
    if registration == RegistrationMode::Required {
        hardfork::validate_request(&launch.hardfork)?;
    }

    // Only infer a cloud target via Anvil in chain-bound mode.
    if registration == RegistrationMode::Required
        && launch.target.is_none()
        && !config.cloud.targets.is_empty()
        && launch
            .workloads
            .iter()
            .any(|w| w.platform_profile.is_none() || w.measurement_variant.is_none())
    {
        launch = infer_cloud_target(&launch, config).await?;
        eprintln!(
            "Automatically selected emulator cloud target `{}`",
            launch.target.as_deref().unwrap()
        );
    }

    let cloud = apply_cloud_target(&mut launch, &config.cloud, registration)?;

    let (
        session_registry,
        workload_registry,
        base_image_registry,
        publisher_fingerprint,
        owner_fingerprints,
        secrets,
    ) = match registration {
        RegistrationMode::Off => {
            // Local-bound mode requires no Anvil, no chain config, and no signing keys.
            // If publish.owner_key is configured, use its public fingerprint for workload IDs;
            // otherwise derive a deterministic zero publisher fingerprint.
            let pub_fp = config
                .publish
                .owner_key
                .as_deref()
                .and_then(|name| secret(config, name).ok())
                .and_then(|key| fingerprint_for_secret(&key).ok())
                .unwrap_or_else(|| format!("0x{}", "00".repeat(32)));
            (
                None,
                None,
                None,
                Some(pub_fp),
                BTreeMap::new(),
                LaunchSecrets::default(),
            )
        }
        RegistrationMode::Required => {
            let chain = resolve_chain(&launch, config)?;
            let chain_config = &config.chains[&chain];
            launch.chain = Some(chain);
            let publisher_name = config
                .publish
                .owner_key
                .as_deref()
                .context("publish.owner_key is required for chain-bound emulation")?;
            let publisher_secret = secret(config, publisher_name)?;
            let publisher_fp = fingerprint_for_secret(&publisher_secret)?;
            let mut owners = BTreeMap::new();
            let mut owner_fps = BTreeMap::new();
            for w in &launch.workloads {
                let name = session_owner_name(
                    &w.name,
                    w.owner_key.as_deref(),
                    config.cloud.defaults.owner_key.as_deref(),
                )?;
                let key = secret(config, name)?;
                owner_fps.insert(w.name.clone(), fingerprint_for_secret(&key)?);
                owners.insert(w.name.clone(), key);
            }
            (
                Some(chain_config.session_registry.clone()),
                chain_config.workload_registry.clone(),
                chain_config.base_image_registry.clone(),
                Some(publisher_fp),
                owner_fps,
                LaunchSecrets {
                    publisher_secret: Some(publisher_secret),
                    owners,
                },
            )
        }
    };

    let mut workload_specs = BTreeMap::new();
    if registration == RegistrationMode::Required {
        if let Some(pub_fp_hex) = publisher_fingerprint.as_deref() {
            let publisher_b256: alloy_ext::core::primitives::B256 = pub_fp_hex
                .parse()
                .context("invalid publisher fingerprint")?;
            for w in &launch.workloads {
                if let Some(archive_path) = &w.archive_path {
                    let inspected = atakit_workload::inspect_workload_archive_file(archive_path)
                        .with_context(|| {
                            format!("invalid workload archive {}", archive_path.display())
                        })?;
                    let resolved = crate::commands::workload::policy::resolve(
                        &inspected,
                        publisher_b256,
                        None,
                        &[],
                    )?;
                    workload_specs.insert(
                        w.name.clone(),
                        atakit_emulator::abi::encode_workload_spec(&resolved.chain),
                    );
                }
            }
        }
    }

    let prepared = PreparedLaunch {
        launch,
        registration,
        session_registry,
        workload_registry,
        base_image_registry,
        publisher_fingerprint,
        owner_fingerprints,
        workload_specs,
        cloud,
    };

    let dir = &prepared.launch.runtime_dir;
    runtime::private_dir(dir)?;
    runtime::write_ownership_marker(dir)?;
    let startup_lock = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .open(dir.join("startup.lock"))?;
    try_lock_exclusive(&startup_lock).context("another up command is starting this environment")?;
    if let Ok(existing) = endpoints(dir).await {
        let mut old: PreparedLaunch =
            serde_json::from_slice(&std::fs::read(dir.join("launch.private.json"))?)?;
        let mut next = prepared.clone();
        old.launch.foreground = false;
        next.launch.foreground = false;
        if registration == RegistrationMode::Off && old.registration == registration {
            // Local sessions have no Anvil. Ignore its options only for this comparison.
            next.launch.hardfork.clone_from(&old.launch.hardfork);
            next.launch.fork_url.clone_from(&old.launch.fork_url);
            next.launch.fork_block = old.launch.fork_block;
            next.launch.anvil_port = old.launch.anvil_port;
        } else if registration == RegistrationMode::Required && old.registration == registration {
            if let Some(active) = &existing.hardfork {
                old.launch.hardfork.clone_from(active);
            }
            next.launch.hardfork = hardfork::pinned(&next.launch.hardfork, &old.launch.hardfork)?;
            old.launch.hardfork.make_ascii_lowercase();
        }
        if serde_json::to_value(old)? != serde_json::to_value(next)? {
            bail!("running environment has a different launch description; stop it first");
        }
        return print(&existing.public_status_value());
    }

    // S1: write ONLY the non-secret launch envelope to disk; pass raw signing
    // keys strictly in-memory (foreground) or over an inherited stdin pipe (background).
    runtime::write_private(&dir.join("launch.private.json"), &prepared)?;
    if prepared.launch.foreground {
        return runtime::run_foreground_with_startup_lock(prepared, secrets, Some(startup_lock))
            .await;
    }

    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(dir.join("emulator.log"))?;
    let log_start = log.metadata()?.len();
    let mut child = Command::new(std::env::current_exe()?)
        .args(["emulator", "serve", "--runtime-dir"])
        .arg(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::from(log.try_clone()?))
        .stderr(Stdio::from(log))
        .process_group(0)
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        let payload = serde_json::to_vec(&secrets)?;
        stdin.write_all(&payload)?;
        stdin.flush()?;
        // Drop closes the write end so the daemon gets EOF immediately.
    }
    drop(secrets);

    for _ in 0..900 {
        if let Some(status) = child.try_wait()? {
            let path = dir.join("emulator.log");
            bail!(
                "emulator exited {status}:\n{}\nFull log: {}",
                startup_log(&path, log_start)?,
                path.display()
            );
        }
        if let Ok(e) = endpoints(dir).await {
            print(&e.public_status_value())?;
            if e.state != "ready" {
                bail!("emulator is running with failed instances; inspect status");
            }
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    bail!(
        "emulator startup timed out; inspect {}",
        dir.join("emulator.log").display()
    )
}

pub async fn run_serve(runtime_dir: PathBuf) -> Result<()> {
    let prepared: PreparedLaunch =
        serde_json::from_slice(&std::fs::read(runtime_dir.join("launch.private.json"))?)?;
    // Read ephemeral signing secrets once from inherited stdin pipe (never stored on disk).
    let mut stdin_bytes = Vec::new();
    std::io::stdin().read_to_end(&mut stdin_bytes)?;
    let secrets: LaunchSecrets = if stdin_bytes.is_empty() {
        LaunchSecrets::default()
    } else {
        serde_json::from_slice(&stdin_bytes).context("invalid emulator secrets payload on stdin")?
    };
    runtime::run_foreground(prepared, secrets).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use atakit_emulator::{cli::EmulatorCommand, config::resolve_up};
    use clap::Parser;

    #[test]
    fn startup_error_uses_only_the_current_launch_log() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("emulator.log");
        let old = "Error: old RPC failure\nemulator state=ready\n";
        std::fs::write(&log, format!("{old}Error: new checkpoint conflict\n")).unwrap();
        assert_eq!(
            startup_log(&log, old.len() as u64).unwrap(),
            "Error: new checkpoint conflict"
        );
    }

    #[test]
    fn session_owner_requires_a_session_owner_setting() {
        assert_eq!(
            session_owner_name("app", Some("explicit"), Some("default")).unwrap(),
            "explicit"
        );
        assert_eq!(
            session_owner_name("app", None, Some("default")).unwrap(),
            "default"
        );
        let error = session_owner_name("app", None, None)
            .unwrap_err()
            .to_string();
        assert!(error.contains("session owner key is required"));
        assert!(error.contains("publish.owner_key is only the workload publisher"));
        assert!(session_owner_name("app", Some(""), Some("default")).is_err());
        assert!(session_owner_name("app", None, Some("")).is_err());
    }

    fn target_launch(extra: &[&str]) -> LaunchConfig {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("atakit-workload.toml"),
            "format = 18\n[workload]\nname = \"signer\"\nversion = \"1\"\nbase-image-mode = \"locked\"\ngpu = false\nimage = { build = \".\" }\n",
        )
        .unwrap();
        let cli = atakit_emulator::cli::EmulatorCli::try_parse_from(
            [
                "atakit-emulator",
                "up",
                "--workload",
                ".",
                "--target",
                "dev",
            ]
            .into_iter()
            .chain(extra.iter().copied()),
        )
        .unwrap();
        let EmulatorCommand::Up(args) = cli.command else {
            unreachable!()
        };
        resolve_up(&args, dir.path()).unwrap()
    }

    fn target_cloud() -> atakit_cloud::config::CloudConfig {
        toml::from_str(
            r#"
[providers.local-gcp]
platform = "gcp"
region = "asia-southeast1-b"
[targets.dev]
provider = "local-gcp"
vmtype = "c3-standard-4"
chain = "hoodi"
owner_key = "target-owner"
"#,
        )
        .unwrap()
    }

    #[test]
    fn cloud_target_selects_measurements_for_all_workloads() {
        let mut launch = target_launch(&[]);
        let mut second = launch.workloads[0].clone();
        second.name = "api".into();
        launch.workloads.push(second);
        apply_cloud_target(&mut launch, &target_cloud(), RegistrationMode::Required).unwrap();
        assert_eq!(launch.chain.as_deref(), Some("hoodi"));
        for w in &launch.workloads {
            assert_eq!(w.platform_profile.as_deref(), Some("gcp-tdx"));
            assert_eq!(w.measurement_variant.as_deref(), Some("c3-standard-4"));
            assert_eq!(w.owner_key.as_deref(), Some("target-owner"));
        }
        assert_eq!(launch.fork_url, "http://127.0.0.1:8545");
    }

    #[test]
    fn cloud_target_preserves_explicit_chain_owner_and_matching_selectors() {
        let mut launch = target_launch(&[
            "--chain",
            "custom",
            "--owner-key",
            "custom-owner",
            "--platform-profile",
            "gcp-tdx",
            "--measurement-variant",
            "c3-standard-4",
        ]);
        apply_cloud_target(&mut launch, &target_cloud(), RegistrationMode::Required).unwrap();
        assert_eq!(launch.chain.as_deref(), Some("custom"));
        assert_eq!(
            launch.workloads[0].owner_key.as_deref(),
            Some("custom-owner")
        );
    }

    #[test]
    fn cloud_target_inherits_cloud_defaults() {
        let mut launch = target_launch(&[]);
        let mut cloud = target_cloud();
        let target = cloud.targets.get_mut("dev").unwrap();
        target.chain = None;
        target.owner_key = None;
        cloud.defaults.chain = Some("default-chain".into());
        cloud.defaults.owner_key = Some("default-owner".into());
        apply_cloud_target(&mut launch, &cloud, RegistrationMode::Required).unwrap();
        assert_eq!(launch.chain.as_deref(), Some("default-chain"));
        assert_eq!(
            launch.workloads[0].owner_key.as_deref(),
            Some("default-owner")
        );
    }

    #[test]
    fn cloud_target_rejects_conflicting_measurements() {
        for (flag, value) in [
            ("--platform-profile", "azure-sev-snp"),
            ("--measurement-variant", "c3-standard-8"),
        ] {
            let mut launch = target_launch(&[flag, value]);
            let error =
                apply_cloud_target(&mut launch, &target_cloud(), RegistrationMode::Required)
                    .unwrap_err()
                    .to_string();
            assert!(
                error.contains("dev") && error.contains("signer") && error.contains(value),
                "{error}"
            );
        }
    }

    #[test]
    fn cloud_target_allows_non_tdx_in_local_mode_and_rejects_in_chain_mode() {
        let mut snp = target_cloud();
        snp.targets.get_mut("dev").unwrap().vmtype = "n2d-standard-2".into();
        let mut launch_local = target_launch(&[]);
        assert_eq!(
            apply_cloud_target(&mut launch_local, &snp, RegistrationMode::Off).unwrap(),
            "gcp"
        );
        assert_eq!(
            launch_local.workloads[0].platform_profile.as_deref(),
            Some("gcp-sev-snp")
        );
        let mut launch_chain = target_launch(&[]);
        let err = apply_cloud_target(&mut launch_chain, &snp, RegistrationMode::Required)
            .unwrap_err()
            .to_string();
        assert!(err.contains("GCP/TDX"), "{err}");
    }

    #[test]
    fn automatic_target_requires_exactly_one_match_and_reports_rejections() {
        let dev = target_launch(&[]);
        assert_eq!(
            choose_target(vec![dev.clone()], vec!["other: unsupported".into()])
                .unwrap()
                .target
                .as_deref(),
            Some("dev")
        );
        let mut other = dev.clone();
        other.target = Some("other".into());
        let ambiguous = choose_target(vec![dev, other], vec![])
            .unwrap_err()
            .to_string();
        assert!(ambiguous.contains("--target dev") && ambiguous.contains("--target other"));
        let unavailable = choose_target(
            vec![],
            vec!["dev: workload api has no c3-standard-4 measurement".into()],
        )
        .unwrap_err()
        .to_string();
        assert!(unavailable.contains("api") && unavailable.contains("c3-standard-4"));
    }

    #[test]
    fn default_registration_mode_is_off() {
        let launch = target_launch(&[]);
        assert_eq!(
            resolve_registration_mode(&launch, &target_cloud()),
            RegistrationMode::Off
        );
    }
}
