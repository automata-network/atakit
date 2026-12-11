mod compose;
mod session;
mod up;

use std::path::{Path, PathBuf};

use anyhow::Result;
use atakit_core::Env;
use atakit_emulator::{
    cli::EmulatorCommand,
    config::default_runtime_dir,
    endpoints::{redact_origin, EndpointInfo},
    runtime,
};

use crate::config::Config;

pub(super) fn directory(path: Option<PathBuf>, env: &Env) -> Result<PathBuf> {
    match path {
        Some(dir) => Ok(dir),
        None => default_runtime_dir(&env.data_dir, &std::env::current_dir()?),
    }
}

pub(super) fn print(value: &impl serde::Serialize) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

pub(super) async fn endpoints(dir: &Path) -> Result<EndpointInfo> {
    Ok(serde_json::from_value(
        runtime::control(dir, "status", None).await?,
    )?)
}

/// Configuration is available even before the first emulator launch. Expose only
/// safe chain origins (no RPC API-key paths/credentials) and never expose
/// application environment values or signing keys in `status`.
async fn status(dir: &Path, config: &Config) -> Result<serde_json::Value> {
    let mut value = match endpoints(dir).await {
        Ok(endpoints) => endpoints.public_status_value(),
        Err(error) => {
            let stopped = error.downcast_ref::<std::io::Error>().is_some_and(|e| {
                matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
                )
            });
            if !stopped {
                return Err(error);
            }
            serde_json::json!({"state": "stopped", "workloads": {}})
        }
    };
    value["chains"] = config
        .chains
        .iter()
        .map(|(name, chain)| {
            (
                name.clone(),
                serde_json::json!({
                    "rpc_url": redact_origin(&chain.rpc_url),
                    "chain_id": chain.chain_id,
                    "session_registry": chain.session_registry,
                    "workload_registry": chain.workload_registry,
                    "base_image_registry": chain.base_image_registry,
                }),
            )
        })
        .collect::<serde_json::Map<String, serde_json::Value>>()
        .into();
    value["default_chain"] = serde_json::json!(config.publish.chain);
    Ok(value)
}

pub async fn run(command: EmulatorCommand, env: &Env, config: &Config) -> Result<()> {
    match command {
        EmulatorCommand::Up(args) => up::run_up(args, env, config).await,
        EmulatorCommand::Serve { runtime_dir } => up::run_serve(runtime_dir).await,
        EmulatorCommand::Status(args) => {
            let dir = directory(args.runtime_dir, env)?;
            print(&status(&dir, config).await?)
        }
        EmulatorCommand::Env(args) => session::run_env(args, env).await,
        EmulatorCommand::Exec(args) => session::run_exec(args, env).await,
        EmulatorCommand::Logs(args) => session::run_logs(args, env).await,
        EmulatorCommand::Session { command } => session::run_session(command, env).await,
        EmulatorCommand::Stop(args) => session::run_stop(args, env).await,
        EmulatorCommand::Down(args) => session::run_down(args, env).await,
        EmulatorCommand::Refresh(args) => session::run_refresh(args, env).await,
        EmulatorCommand::WorkloadCompose(args) => {
            compose::run_workload_compose(args, env, config).await
        }
    }
}
