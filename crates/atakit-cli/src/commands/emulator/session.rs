use std::{os::unix::process::CommandExt, process::Command};

use anyhow::{bail, Result};
use atakit_core::Env;
use atakit_emulator::{
    cli::{DownArgs, ExecArgs, RuntimeArgs, SessionCommand, WorkloadArgs},
    endpoints::dotenv,
    runtime,
};

use super::{directory, endpoints, print};

pub async fn run_env(args: WorkloadArgs, env: &Env) -> Result<()> {
    let e = endpoints(&directory(args.runtime_dir, env)?).await?;
    let (_, w) = e.select(args.workload.as_deref())?;
    match args.format.as_deref().unwrap_or("dotenv") {
        "dotenv" => {
            print!("{}", dotenv(&w.env));
            Ok(())
        }
        "json" => print(&w.env),
        other => bail!("unsupported env format `{other}`"),
    }
}

pub async fn run_exec(args: ExecArgs, env: &Env) -> Result<()> {
    let e = endpoints(&directory(args.target.runtime_dir, env)?).await?;
    let (_, w) = e.select(args.target.workload.as_deref())?;
    let mut command = Command::new(&args.command[0]);
    let mut overrides = Vec::new();
    for (name, value) in &w.env {
        match std::env::var_os(name) {
            Some(external) => {
                if external != std::ffi::OsStr::new(value) {
                    overrides.push(name.as_str());
                }
            }
            None => {
                command.env(name, value);
            }
        }
    }
    if !overrides.is_empty() {
        eprintln!(
            "warning: external environment overrides emulator values for: {} (this process only)",
            overrides.join(", ")
        );
    }
    let error = command
        .args(&args.command[1..])
        .current_dir(&w.workload_dir)
        .exec();
    Err(error.into())
}

pub async fn run_logs(args: WorkloadArgs, env: &Env) -> Result<()> {
    let dir = directory(args.runtime_dir, env)?;
    let e = endpoints(&dir).await?;
    if let Some(name) = args.workload.as_deref() {
        e.select(Some(name))?;
    }
    let logs = std::fs::read_to_string(dir.join("emulator.log")).unwrap_or_default();
    if let Some(name) = args.workload.as_deref() {
        let marker = format!("workload={name} ");
        for line in logs.lines().filter(|l| l.contains(&marker)) {
            println!("{line}");
        }
    } else {
        print!("{logs}");
        print!(
            "{}",
            std::fs::read_to_string(dir.join("anvil.log")).unwrap_or_default()
        );
    }
    Ok(())
}

pub async fn run_session(command: SessionCommand, env: &Env) -> Result<()> {
    let (op, args) = match command {
        SessionCommand::Rotate(a) => ("rotate", a),
        SessionCommand::Revoke(a) => ("revoke", a),
    };
    print(
        &runtime::control(
            &directory(args.runtime_dir, env)?,
            op,
            args.workload.as_deref(),
        )
        .await?,
    )
}

pub async fn run_stop(args: RuntimeArgs, env: &Env) -> Result<()> {
    print(
        &atakit_emulator::lifecycle::shutdown(&directory(args.runtime_dir, env)?, false, false)
            .await?,
    )
}

pub async fn run_down(args: DownArgs, env: &Env) -> Result<()> {
    print(
        &atakit_emulator::lifecycle::shutdown(
            &directory(args.runtime_dir, env)?,
            true,
            args.purge_data,
        )
        .await?,
    )
}

pub async fn run_refresh(args: RuntimeArgs, env: &Env) -> Result<()> {
    print(&runtime::control(&directory(args.runtime_dir, env)?, "refresh", None).await?)
}
