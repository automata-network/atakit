//! Process ownership and snapshot boundary for the emulator's secondary Anvil.
use crate::{
    config::LaunchConfig,
    hardfork,
    rpc::{quantity, string, LocalRpc, ReadRpc},
};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    fs::{DirBuilder, OpenOptions},
    net::TcpListener,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
    process::{Child, Command},
};

struct PrivateTempDir(PathBuf);

impl PrivateTempDir {
    fn create(prefix: &str) -> Result<Self> {
        let base = std::env::temp_dir();
        let pid = std::process::id();
        for _ in 0..32 {
            let rand_bytes = atakit_portal_chain::signing::generate_secret_key_bytes();
            let suffix = hex::encode(&rand_bytes[..8]);
            let path = base.join(format!("{prefix}{pid}-{suffix}"));
            match DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e).context("create private 0700 Anvil IPC directory"),
            }
        }
        bail!("failed to allocate unique private Anvil IPC directory")
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for PrivateTempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ForkSnapshot {
    pub upstream_url: String,
    pub chain_id: u64,
    pub block_number: u64,
    pub block_hash: String,
    pub upstream_instance_id: String,
}
#[derive(Clone, Debug)]
pub struct ForkOptions {
    pub upstream_url: String,
    pub block_number: Option<u64>,
    pub port: u16,
    pub hardfork: String,
    pub log_path: PathBuf,
    /// Opaque anvil_dumpState output from a matching emulator checkpoint.
    pub load_state: Option<String>,
}

impl ForkOptions {
    pub fn from_launch(launch: &LaunchConfig, log_path: PathBuf) -> Self {
        Self {
            upstream_url: launch.fork_url.clone(),
            block_number: launch.fork_block,
            port: launch.anvil_port,
            hardfork: launch.hardfork.clone(),
            log_path,
            load_state: None,
        }
    }
}

pub struct AnvilFork {
    pub rpc: LocalRpc,
    pub snapshot: ForkSnapshot,
    /// Concrete fork reported by the owned Anvil, never the auto request.
    pub hardfork: String,
    child: Child,
    /// Private 0700 directory hosting the child Anvil's IPC socket for S7 identity binding.
    _ipc_dir: PrivateTempDir,
}

async fn read_ipc_instance_id(ipc_path: &Path) -> Option<String> {
    let mut stream = UnixStream::connect(ipc_path).await.ok()?;
    stream
        .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"anvil_metadata\",\"params\":[]}\n")
        .await
        .ok()?;
    let mut line = String::new();
    let mut reader = BufReader::new(stream);
    tokio::time::timeout(Duration::from_secs(2), reader.read_line(&mut line))
        .await
        .ok()?
        .ok()?;
    let value: serde_json::Value = serde_json::from_str(&line).ok()?;
    value
        .get("result")
        .and_then(|r| r.get("instanceId"))
        .and_then(|v| v.as_str())
        .map(ToOwned::to_owned)
}

impl AnvilFork {
    pub async fn spawn(options: ForkOptions) -> Result<Self> {
        hardfork::validate_request(&options.hardfork)?;
        let mut requested = (!options.hardfork.eq_ignore_ascii_case(hardfork::AUTO))
            .then_some(options.hardfork.as_str());
        let mut port_guard = TcpListener::bind(("127.0.0.1", options.port))
            .context("internal Anvil port unavailable")?;
        let upstream = ReadRpc::new(&options.upstream_url)?;
        let version = string(upstream.request("web3_clientVersion", json!([])).await.with_context(|| format!(
            "cannot connect to upstream Anvil at {}; start your development Anvil first, or set --fork-url to its RPC endpoint",
            crate::endpoints::redact_url(&options.upstream_url)
        ))?)?;
        if !version.to_lowercase().contains("anvil") {
            bail!("fork source must be the user's development Anvil; got a different client");
        }
        let chain_id = upstream.chain_id().await?;
        let block_tag = options
            .block_number
            .map(|n| format!("0x{n:x}"))
            .unwrap_or_else(|| "latest".into());
        let block = upstream
            .request("eth_getBlockByNumber", json!([block_tag, false]))
            .await?;
        let snapshot = ForkSnapshot {
            upstream_url: options.upstream_url.clone(),
            chain_id,
            block_number: quantity(&block["number"])
                .context("upstream snapshot block unavailable")?,
            block_hash: string(block["hash"].clone())
                .context("upstream snapshot hash unavailable")?,
            upstream_instance_id: string(
                upstream.request("anvil_metadata", json!([])).await?["instanceId"].clone(),
            )
            .context("Anvil instance identity unavailable; update Anvil")?,
        };
        // Pin the anchor across the single permitted retry. Never fall back on
        // RPC failures, ownership errors, or an explicitly selected fork.
        loop {
            let mut fork =
                Self::start_child(&options, snapshot.clone(), port_guard, requested).await?;
            if let Some(expected) = requested {
                if !fork.hardfork.eq_ignore_ascii_case(expected) {
                    fork.stop().await?;
                    bail!(
                        "Anvil selected '{}' instead of requested hardfork '{expected}'",
                        fork.hardfork
                    );
                }
            }
            if hardfork::compatible(&fork.rpc, &fork.hardfork).await? {
                if let Some(state) = &options.load_state {
                    fork.restore(state).await?;
                }
                fork.check_upstream().await?;
                return Ok(fork);
            }
            fork.stop().await?;
            if requested.is_some() {
                bail!("Anvil hardfork '{}' does not satisfy the Osaka minimum with P-256 support. Update Anvil or choose a compatible fork.", fork.hardfork);
            }
            eprintln!(
                "Anvil default '{}' lacks Osaka P-256 support, retrying with Osaka",
                fork.hardfork
            );
            requested = Some(hardfork::MINIMUM);
            port_guard = TcpListener::bind(("127.0.0.1", options.port))
                .context("internal Anvil port unavailable on Osaka retry")?;
        }
    }

    async fn start_child(
        options: &ForkOptions,
        snapshot: ForkSnapshot,
        port_guard: TcpListener,
        hardfork: Option<&str>,
    ) -> Result<Self> {
        if let Some(parent) = options.log_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let log = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&options.log_path)?;
        // S7: allocate an atomic 0700 IPC directory dedicated to this child Anvil so we
        // can positively read our child's unique 256-bit `instanceId` before trusting
        // any HTTP listener on 127.0.0.1:<port>.
        let ipc_dir = PrivateTempDir::create("aemu-anvil-")?;
        let ipc_path = ipc_dir.path().join("anvil.ipc");
        let mut cmd = Command::new("anvil");
        cmd.args([
            "--host",
            "127.0.0.1",
            "--port",
            &options.port.to_string(),
            "--ipc",
        ])
        .arg(&ipc_path)
        .args([
            "--fork-url",
            &options.upstream_url,
            "--fork-block-number",
            &snapshot.block_number.to_string(),
            "--chain-id",
            &snapshot.chain_id.to_string(),
            "--preserve-historical-states",
            "--no-rate-limit",
            "--quiet",
        ]);
        if let Some(name) = hardfork {
            cmd.args(["--hardfork", name]);
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::from(log.try_clone()?))
            .stderr(Stdio::from(log))
            .kill_on_drop(true);
        drop(port_guard);
        let mut child = cmd
            .spawn()
            .context("start internal Anvil (install Foundry's anvil)")?;
        let rpc = LocalRpc::owned(options.port)?;
        let ready = tokio::time::timeout(Duration::from_secs(30), async {
            let mut child_instance_id: Option<String> = None;
            loop {
                if let Some(status) = child.try_wait()? {
                    bail!(
                        "internal Anvil exited {status} with hardfork '{}'. Check Anvil support (minimum Osaka) and see {}",
                        hardfork.unwrap_or(hardfork::AUTO),
                        options.log_path.display()
                    );
                }
                if child_instance_id.is_none() {
                    if let Some(id) = read_ipc_instance_id(&ipc_path).await {
                        if id == snapshot.upstream_instance_id {
                            bail!("internal Anvil reported the same instanceId as upstream");
                        }
                        child_instance_id = Some(id);
                    }
                }
                if let Some(expected_id) = child_instance_id.as_deref() {
                    if rpc.reads().chain_id().await.ok() == Some(snapshot.chain_id) {
                        if let Some(status) = child.try_wait()? {
                            bail!(
                                "internal Anvil exited {status} while another node answered on port {}; see {}",
                                options.port,
                                options.log_path.display()
                            );
                        }
                        if let Ok(meta) = rpc.reads().request("anvil_metadata", json!([])).await {
                            if meta["instanceId"].as_str() == Some(expected_id) {
                                break;
                            }
                        }
                    }
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Ok::<(), anyhow::Error>(())
        })
        .await
        .context("internal Anvil startup timed out")?;
        ready?;
        let hardfork = hardfork::active(&rpc).await?;
        Ok(Self {
            rpc,
            snapshot,
            hardfork,
            child,
            _ipc_dir: ipc_dir,
        })
    }
    pub fn is_running(&mut self) -> Result<bool> {
        Ok(self.child.try_wait()?.is_none())
    }
    pub fn pid(&self) -> Option<u32> {
        self.child.id()
    }
    pub async fn dump(&self) -> Result<String> {
        string(self.rpc.request("anvil_dumpState", json!([])).await?)
    }
    pub(crate) async fn restore(&self, state: &str) -> Result<()> {
        // State dumps are opaque and may be incompatible across Anvil releases.
        // Never discard a checkpoint or retry it on a different fork.
        let message = || {
            format!(
                "Cannot restore Anvil state on hardfork '{}'. Retry with the Anvil version \
                 that wrote the checkpoint or use a fresh --runtime-dir.",
                self.hardfork
            )
        };
        let restored = self
            .rpc
            .request("anvil_loadState", json!([state]))
            .await
            .with_context(message)?;
        if restored != true {
            bail!("{}", message());
        }
        Ok(())
    }
    pub async fn stop(&mut self) -> Result<()> {
        if self.child.try_wait()?.is_none() {
            self.child.start_kill()?;
        }
        self.child.wait().await?;
        Ok(())
    }
    pub async fn check_upstream(&self) -> Result<()> {
        let upstream = ReadRpc::new(&self.snapshot.upstream_url)?;
        let block = upstream
            .request(
                "eth_getBlockByNumber",
                json!([format!("0x{:x}", self.snapshot.block_number), false]),
            )
            .await
            .context("UpstreamSnapshotUnavailable: cannot read fork anchor")?;
        let identity = upstream.request("anvil_metadata", json!([])).await?;
        if identity["instanceId"].as_str() != Some(&self.snapshot.upstream_instance_id)
            || block["hash"].as_str() != Some(&self.snapshot.block_hash)
            || upstream.chain_id().await? != self.snapshot.chain_id
        {
            bail!("UpstreamSnapshotUnavailable: upstream fork anchor or chain ID changed");
        }
        Ok(())
    }
}
