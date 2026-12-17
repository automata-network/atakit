mod commands;
mod config;
mod progress;

use anyhow::Result;
use atakit_cloud::cli::{CloudCommand, CloudImageCommand, CloudProviderCommand, SessionCommand};
use atakit_core::Env;
use atakit_image::ImageCommand;
use atakit_workload::cli::WorkloadCommand;
use clap::{Parser, Subcommand};
use config::Config;
use tracing_subscriber::EnvFilter;

/// atakit -- All-in-one tool for creation, provisioning, and management of CVMs.
#[derive(Parser)]
#[command(name = "atakit", version, about)]
struct Cli {
    /// Show verbose output (e.g. container build logs)
    #[arg(short, long, global = true)]
    verbose: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Manage CVM base images
    #[command(subcommand)]
    Image(ImageCommand),
    /// Manage workloads
    #[command(subcommand)]
    Workload(WorkloadCommand),
    /// Manage cloud deployments
    #[command(subcommand)]
    Cloud(Box<CloudCommand>),
    /// Inspect the signing keys declared in `[keys]`
    #[command(subcommand)]
    Keys(commands::keys::KeysCommand),
    /// Produce and inspect `.atatp` trust packs
    #[command(subcommand)]
    TrustPack(commands::trustpack::TrustPackCommand),
    /// Run a local development emulator for workloads and Portal APIs
    #[command(subcommand)]
    Emulator(atakit_emulator::cli::EmulatorCommand),
    #[command(external_subcommand)]
    External(Vec<String>),
}

#[tokio::main]
async fn main() -> Result<()> {
    atakit_attestation_client::portal::channel::install_default_crypto_provider();
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .init();

    let env = Env::from_env();
    for (path, err) in env.ensure_dirs() {
        eprintln!(
            "warning: failed to create directory '{}': {err}",
            path.display()
        );
    }
    config::ensure_template(&env.config_dir);
    let cli = Cli::parse();
    let config = Config::load(&env.config_dir)?;
    if let Some(legacy) = env.check_legacy_dir() {
        // Sanity check: refuse to suggest rm on suspiciously short paths.
        let safe = |p: &std::path::Path| p.components().count() >= 3;
        let q = |p: &std::path::Path| shell_escape::escape(p.display().to_string().into());
        if legacy.new_dir_exists {
            eprintln!(
                "warning: legacy image store at {} is no longer used",
                legacy.legacy_dir.display(),
            );
            eprintln!("  atakit now uses {}.", legacy.new_dir.display(),);
            if safe(&legacy.legacy_dir) {
                eprintln!("  You can remove the old directory:");
                eprintln!(
                    "    rm -r {} && rmdir {} 2>/dev/null",
                    q(&legacy.legacy_dir),
                    q(&legacy.legacy_parent),
                );
            }
        } else {
            eprintln!(
                "warning: legacy image store detected at {}",
                legacy.legacy_dir.display(),
            );
            if safe(&legacy.legacy_dir) && safe(&legacy.new_dir) {
                eprintln!("  atakit now uses XDG paths. To migrate, run:");
                eprintln!(
                    "    mkdir -p {} && mv {} {} && rmdir {} 2>/dev/null",
                    q(legacy.new_dir.parent().unwrap_or(&legacy.new_dir)),
                    q(&legacy.legacy_dir),
                    q(&legacy.new_dir),
                    q(&legacy.legacy_parent),
                );
            } else {
                eprintln!("  atakit now uses XDG paths. Please migrate manually.");
            }
        }
    }

    match cli.command {
        Command::Image(cmd) => match cmd {
            ImageCommand::Inspect(args) => commands::image::inspect::run(args, &env),
            ImageCommand::Ls(args) => commands::image::ls::run(args, &env, &config).await,
            ImageCommand::Pull(args) => commands::image::pull::run(args, &env, &config).await,
            ImageCommand::Rm(args) => commands::image::rm::run(args, &env).await,
            ImageCommand::Export(args) => commands::image::export::run(args, &env),
            ImageCommand::Import(args) => commands::image::import_::run(args, &env),
        },
        Command::Workload(cmd) => match cmd {
            WorkloadCommand::Create(args) => commands::workload::create::run(args),
            WorkloadCommand::Build(args) => {
                commands::workload::build::run(args, &env, &config, cli.verbose).await
            }
            WorkloadCommand::Info(args) => {
                commands::workload::info::run(args, &env, &config, cli.verbose).await
            }
            WorkloadCommand::Publish(args) => {
                commands::workload::publish::run(args, &env, &config, cli.verbose).await
            }
            WorkloadCommand::Deactivate(args) => {
                commands::workload::deactivate::run(args, &env, &config, cli.verbose).await
            }
            WorkloadCommand::Spec(args) => commands::workload::spec::run(args, &config).await,
            WorkloadCommand::Ls(args) => commands::workload::ls::run(args, &env, &config).await,
            WorkloadCommand::Pull(args) => commands::workload::pull::run(args, &env, &config).await,
            WorkloadCommand::Push(args) => {
                commands::workload::push::run(args, &env, &config, cli.verbose).await
            }
            WorkloadCommand::Import(args) => commands::workload::import::run(args, &env).await,
            WorkloadCommand::Export(args) => commands::workload::export::run(args, &env, &config),
            WorkloadCommand::Add(args) => commands::workload::add::run(args, &env, &config).await,
            WorkloadCommand::Rm(args) => commands::workload::rm::run(args, &env, &config),
            WorkloadCommand::Init(args) => {
                commands::workload::init::run(*args, &env, &config).await
            }
            WorkloadCommand::Disk(atakit_workload::cli::WorkloadDiskCommand::Unlock(args)) => {
                commands::cloud::disk::run_host(*args, &env, &config).await
            }
        },
        Command::Cloud(cmd) => match *cmd {
            CloudCommand::UnmeasuredData(args) => {
                commands::cloud::unmeasured_data::run(args, &env, &config).await
            }
            CloudCommand::Configure(args) => {
                commands::cloud::configure::run(args, &env, &config).await
            }
            CloudCommand::Deploy(args) => {
                commands::cloud::deploy::run(args, &env, &config, cli.verbose).await
            }
            CloudCommand::Destroy(args) => commands::cloud::destroy::run(args, &env, &config).await,
            CloudCommand::Disk(atakit_cloud::cli::DiskCommand::Unlock(args)) => {
                commands::cloud::disk::run(args, &env, &config).await
            }
            CloudCommand::Status(args) => commands::cloud::status::run(args, &env, &config).await,
            CloudCommand::Diagnose(args) => {
                commands::cloud::diagnose::run(args, &env, &config).await
            }
            CloudCommand::Reboot(args) => commands::cloud::reboot::run(args, &env, &config).await,
            CloudCommand::Ls(args) => commands::cloud::list::run(args, &env, &config).await,
            CloudCommand::Ssh(args) => commands::cloud::ssh::run(args, &env, &config),
            CloudCommand::Serial(args) => commands::cloud::serial::run(args, &env, &config).await,
            CloudCommand::Image(cmd) => match cmd {
                CloudImageCommand::Ls(args) => commands::cloud::image::run_ls(args, &env),
                CloudImageCommand::Upload(args) => {
                    commands::cloud::image::run_upload(args, &env, &config, cli.verbose).await
                }
                CloudImageCommand::Rm(args) => {
                    commands::cloud::image::run_rm(args, &env, &config).await
                }
                CloudImageCommand::Gc(args) => {
                    commands::cloud::image::run_gc(args, &env, &config).await
                }
            },
            CloudCommand::Provider(cmd) => match cmd {
                CloudProviderCommand::Ls => commands::cloud::provider::run(&config),
            },
            CloudCommand::Init(args) => commands::cloud::init::run(args, &env, &config).await,
            CloudCommand::Resume(args) => commands::cloud::resume::run(args, &env, &config).await,
            CloudCommand::NvidiaCollateral(args) => {
                commands::cloud::verify_session::collect(args, &env).await
            }
            CloudCommand::VerifySession(args) => {
                commands::cloud::verify_session::run(args, &env, &config).await
            }
            CloudCommand::Session(command) => match command {
                SessionCommand::New(args) => {
                    commands::cloud::session::run_new(args, &env, &config).await
                }
                SessionCommand::RotateKey(args) => {
                    commands::cloud::session::run_rotate_key(args, &env, &config).await
                }
                SessionCommand::Renew(args) => {
                    commands::cloud::session::run_renew(args, &env, &config).await
                }
                SessionCommand::Recover(args) => {
                    commands::cloud::session::run_recover(args, &env, &config).await
                }
                SessionCommand::Status(args) => {
                    commands::cloud::session::run_status(args, &env, &config).await
                }
            },
        },
        Command::Keys(cmd) => match cmd {
            commands::keys::KeysCommand::CreateInit => commands::keys::create_init(&env),
            commands::keys::KeysCommand::Ls(args) => commands::keys::ls(args, &config),
            commands::keys::KeysCommand::Show(args) => commands::keys::show(args, &config),
        },
        Command::TrustPack(cmd) => match cmd {
            commands::trustpack::TrustPackCommand::Build(args) => {
                commands::trustpack::build(args, &config).await
            }
            commands::trustpack::TrustPackCommand::Inspect(args) => {
                commands::trustpack::inspect(args)
            }
            commands::trustpack::TrustPackCommand::FetchRoots(args) => {
                commands::trustpack::fetch_roots::run(args).await
            }
        },
        Command::Emulator(cmd) => commands::emulator::run(cmd, &env, &config).await,
        Command::External(args) => {
            let subcmd = &args[0];
            let bin = format!("atakit-{subcmd}");
            let status = std::process::Command::new(&bin).args(&args[1..]).status();
            match status {
                Ok(s) => std::process::exit(s.code().unwrap_or(1)),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    eprintln!("unknown command '{subcmd}' (no '{bin}' found on PATH)");
                    std::process::exit(2);
                }
                Err(e) => Err(e.into()),
            }
        }
    }
}

#[cfg(test)]
mod cli_tests {
    use super::*;

    #[test]
    fn deployment_commands_accept_explicit_unmeasured_skip_and_reject_conflicts() {
        for command in [
            vec!["atakit", "cloud", "deploy", "--target", "test"],
            vec!["atakit", "cloud", "init", "test", "--target", "test"],
            vec!["atakit", "workload", "init", "127.0.0.1"],
        ] {
            let mut skip = command.clone();
            skip.push("--no-unmeasured-data");
            assert!(Cli::try_parse_from(&skip).is_ok(), "{skip:?}");
            for flag in ["--unmeasured-data-root", "--unmeasured-data-dir"] {
                let mut conflict = skip.clone();
                conflict.extend([flag, "./secrets"]);
                assert!(Cli::try_parse_from(conflict).is_err());
            }
        }
    }

    #[test]
    fn workload_disk_unlock_accepts_host_without_cloud_record() {
        let args = [
            "atakit",
            "workload",
            "disk",
            "unlock",
            "192.0.2.10",
            "--disk",
            "data",
            "--workload",
            "publisher/app:v1",
            "--owner-key",
            "owner",
            "--chain",
            "test-chain",
        ];
        let cli = Cli::try_parse_from(args).unwrap();
        let Command::Workload(WorkloadCommand::Disk(
            atakit_workload::cli::WorkloadDiskCommand::Unlock(args),
        )) = cli.command
        else {
            panic!("expected workload disk unlock");
        };
        assert_eq!(args.host, "192.0.2.10");
        assert_eq!(args.port, 2024);
        assert_eq!(args.workload, "publisher/app:v1");
        assert_eq!(args.verification.chain.as_deref(), Some("test-chain"));
    }

    #[test]
    fn workload_disk_unlock_requires_identity_and_refuses_secret_arguments() {
        let base = [
            "atakit",
            "workload",
            "disk",
            "unlock",
            "::1",
            "--disk",
            "data",
            "--workload",
            "app.atawl",
            "--owner-key",
            "owner",
        ];
        assert!(Cli::try_parse_from(base).is_ok());
        for flag in [
            "--passphrase",
            "--disk-passphrase",
            "--unsafe-skip-tls-attestation",
        ] {
            let mut args = base.to_vec();
            args.extend([flag, "secret"]);
            assert!(Cli::try_parse_from(args).is_err());
        }
        assert!(Cli::try_parse_from(&base[..9]).is_err());
    }

    #[test]
    fn workload_init_uses_the_shared_initialization_timeout_flag() {
        let cli = Cli::try_parse_from(["atakit", "workload", "init", "127.0.0.1"])
            .expect("workload init arguments");
        let Command::Workload(WorkloadCommand::Init(args)) = cli.command else {
            panic!("expected workload init command");
        };
        assert_eq!(args.init_timeout, None);

        let cli = Cli::try_parse_from([
            "atakit",
            "workload",
            "init",
            "127.0.0.1",
            "--init-timeout",
            "1400",
        ])
        .expect("workload init arguments");
        let Command::Workload(WorkloadCommand::Init(args)) = cli.command else {
            panic!("expected workload init command");
        };
        assert_eq!(args.init_timeout, Some(1400));

        assert!(Cli::try_parse_from([
            "atakit",
            "workload",
            "init",
            "127.0.0.1",
            "--timeout",
            "1400",
        ])
        .is_err());
    }
}
