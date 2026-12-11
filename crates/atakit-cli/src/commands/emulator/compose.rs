use std::{os::unix::process::CommandExt, process::Command};

use anyhow::{bail, Context, Result};
use atakit_core::Env;
use atakit_emulator::cli::WorkloadComposeArgs;

use crate::config::Config;

use super::directory;

pub async fn run_workload_compose(
    args: WorkloadComposeArgs,
    env: &Env,
    config: &Config,
) -> Result<()> {
    let engine = match config.build.container_engine {
        crate::config::ContainerEngine::Auto => {
            match atakit_workload::ContainerEngine::detect().await? {
                atakit_workload::ContainerEngine::Docker => "docker",
                atakit_workload::ContainerEngine::Podman => "podman",
            }
        }
        configured => configured.as_str(),
    };
    let general_help = args.help || args.command.is_empty();
    let command_help = args.command.first().is_some_and(|arg| arg == "help")
        || (args.command.len() == 2 && (args.command[1] == "--help" || args.command[1] == "-h"));
    if general_help || command_help {
        let mut docker = Command::new(engine);
        docker.arg("compose");
        if general_help {
            println!("Usage: atakit emulator workload-compose [ATAKIT OPTIONS] COMMAND [COMPOSE OPTIONS]\n\nAtakit options (before COMMAND):\n  --workload NAME            Select a workload; repeat for multiple workloads\n  --runtime-dir DIR          Emulator directory (default: under ATAKIT_DATA_DIR/emulator)\n  --output PATH              Compose file (default: per workload or selected group)\n  --platform PLATFORM       Container platform for up, e.g. linux/amd64\n  --portal-transport MODE    native (default) or bridge\n  -h, --help                 Show this help\n\nup regenerates the Compose file before starting containers. log aliases logs.\n\nAvailable commands and options from {engine} compose:\n");
            std::io::Write::flush(&mut std::io::stdout())?;
            docker.arg("--help");
        } else {
            let mut command = args.command;
            if command[0] == "log" {
                command[0] = "logs".into();
            }
            docker.args(command);
        }
        return Err(docker.exec()).with_context(|| {
            format!("could not run {engine} compose --help; ensure {engine} is installed and available on PATH")
        });
    }

    let dir = directory(args.compose.runtime_dir, env)?;
    let mut command = args.command;
    if command[0] == "log" {
        command[0] = "logs".into();
    }
    if args.compose.platform.is_some() && command[0] != "up" {
        bail!("--platform is only supported with up; other commands use the platform in the saved Compose file");
    }

    let path = if command[0] == "up" {
        atakit_emulator::compose::generate_with_engine(
            &dir,
            &args.compose.workloads,
            args.compose.output.as_deref(),
            args.compose.portal_transport,
            args.compose.platform.as_deref(),
            Some(engine),
        )
        .await
        .context(
            "could not generate workload Compose configuration; ensure the emulator is running",
        )?
    } else {
        atakit_emulator::compose::existing_output(
            &dir,
            &args.compose.workloads,
            args.compose.output.as_deref(),
        )?
    };
    if !path.is_file() {
        bail!(
            "Compose file {} does not exist; run `atakit emulator workload-compose up` first",
            path.display()
        );
    }

    // Only after validating workload selection and locating the Compose file,
    // ask the daemon to clean up baby containers for ONLY the selected workload(s).
    if matches!(command[0].to_str(), Some("down" | "stop" | "rm" | "kill")) {
        if args.compose.workloads.is_empty() {
            // Only clean up when endpoints unambiguously identify the single workload
            // (never broadcast cleanup across unrelated workloads in a multi-workload runtime).
            if let Ok(raw) = std::fs::read(dir.join("endpoints.json")) {
                if let Ok(endpoints) =
                    serde_json::from_slice::<atakit_emulator::endpoints::EndpointInfo>(&raw)
                {
                    if endpoints.workloads.len() == 1 {
                        if let Some(only) = endpoints.workloads.keys().next() {
                            let _ = atakit_emulator::runtime::control(
                                &dir,
                                "cleanup_babies",
                                Some(only),
                            )
                            .await;
                        }
                    }
                }
            }
        } else {
            for wl in &args.compose.workloads {
                let _ = atakit_emulator::runtime::control(&dir, "cleanup_babies", Some(wl)).await;
            }
        }
    }
    let error = Command::new(engine)
        .arg("compose")
        .arg("-f")
        .arg(&path)
        .args(command)
        .exec();
    Err(error).with_context(|| {
        format!("could not run {engine} compose; ensure {engine} is installed and available on PATH (selected by build.container_engine)")
    })
}
