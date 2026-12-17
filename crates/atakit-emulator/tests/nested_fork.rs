use anyhow::{Context, Result};
use atakit_emulator::{fork, rpc};
use fork::{AnvilFork, ForkOptions};
use serde_json::{json, Value};
use std::{net::TcpListener, process::Stdio, time::Duration};
use tokio::process::{Child, Command};

fn port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}
async fn raw(url: &str, method: &str, params: Value) -> Result<Value> {
    let v: Value = reqwest::Client::new()
        .post(url)
        .json(&json!({"jsonrpc":"2.0","id":1,"method":method,"params":params}))
        .send()
        .await?
        .json()
        .await?;
    anyhow::ensure!(v.get("error").is_none(), "{v}");
    Ok(v["result"].clone())
}
async fn upstream() -> Result<(Child, String)> {
    upstream_with_args(&[]).await
}
async fn upstream_with_args(extra: &[&str]) -> Result<(Child, String)> {
    let port = port();
    let child = Command::new("anvil")
        .args([
            "--port",
            &port.to_string(),
            "--host",
            "127.0.0.1",
            "--chain-id",
            "31337",
            "--preserve-historical-states",
            "--quiet",
        ])
        .args(extra)
        .kill_on_drop(true)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .context("start test Anvil; install Foundry and ensure anvil is on PATH")?;
    let url = format!("http://127.0.0.1:{port}");
    for _ in 0..100 {
        if raw(&url, "eth_chainId", json!([])).await.is_ok() {
            return Ok((child, url));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    anyhow::bail!("fixture Anvil failed to start")
}
const ACCOUNT: &str = "0x000000000000000000000000000000000000a123";
const SLOT: &str = "0x0000000000000000000000000000000000000000000000000000000000000000";
fn word(n: u64) -> String {
    format!("0x{n:064x}")
}

#[tokio::test]
async fn upstream_handle_rejects_writes_before_sending() -> Result<()> {
    let reader = rpc::ReadRpc::new("http://127.0.0.1:1")?;
    let err = reader
        .request("anvil_setCode", json!([ACCOUNT, "0x00"]))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("not read-only"));
    Ok(())
}

#[tokio::test]
async fn nested_fork_executes_inherited_code_and_keeps_upstream_unchanged() -> Result<()> {
    let (_a, url) = upstream().await?;
    raw(
        &url,
        "anvil_setCode",
        json!([ACCOUNT, "0x60005460005260206000f3"]),
    )
    .await?;
    raw(&url, "anvil_setStorageAt", json!([ACCOUNT, SLOT, word(7)])).await?;
    raw(&url, "evm_mine", json!([])).await?;
    let temp = tempfile::tempdir()?;
    let mut b = AnvilFork::spawn(ForkOptions {
        hardfork: "osaka".into(),
        upstream_url: url.clone(),
        block_number: None,
        port: port(),
        log_path: temp.path().join("anvil.log"),
        load_state: None,
    })
    .await?;
    assert_eq!(b.snapshot.chain_id, 31337);
    assert_eq!(b.rpc.call(ACCOUNT, "0x").await?, word(7));
    b.rpc
        .request("anvil_setStorageAt", json!([ACCOUNT, SLOT, word(9)]))
        .await?;
    assert_eq!(b.rpc.call(ACCOUNT, "0x").await?, word(9));
    // The inherited code costs about 23k gas. Anvil should also handle a 24k block.
    b.rpc
        .request("evm_setBlockGasLimit", json!(["0x5dc0"]))
        .await?;
    b.rpc.request("evm_mine", json!([])).await?;
    let accounts = b.rpc.request("eth_accounts", json!([])).await?;
    let from = accounts[0].as_str().context("funded Anvil account")?;
    let receipt = b.rpc.send(from, Some(ACCOUNT), "0x").await?;
    let tx = b
        .rpc
        .request(
            "eth_getTransactionByHash",
            json!([receipt["transactionHash"]]),
        )
        .await?;
    let used = rpc::quantity(&receipt["gasUsed"])?;
    let limit = rpc::quantity(&tx["gas"])?;
    assert!((21_001..=24_000).contains(&used));
    assert!((used..=24_000).contains(&limit));
    assert_eq!(
        raw(
            &url,
            "eth_call",
            json!([{"to":ACCOUNT,"data":"0x"},"latest"])
        )
        .await?,
        word(7)
    );
    b.check_upstream().await?;
    b.stop().await?;
    assert_eq!(raw(&url, "eth_chainId", json!([])).await?, "0x7a69");
    Ok(())
}

#[tokio::test]
async fn large_calls_use_anvil_gas_and_failed_estimates_preserve_the_nonce() -> Result<()> {
    let (_a, url) = upstream().await?;
    let temp = tempfile::tempdir()?;
    let mut fork = AnvilFork::spawn(ForkOptions {
        hardfork: "osaka".into(),
        upstream_url: url,
        block_number: None,
        port: port(),
        log_path: temp.path().join("gas.log"),
        load_state: None,
    })
    .await?;
    let rpc = &fork.rpc;
    rpc.request(
        "evm_setBlockGasLimit",
        json!([format!("0x{:x}", 30_000_000)]),
    )
    .await?;
    rpc.request("evm_mine", json!([])).await?;
    let accounts = rpc.request("eth_accounts", json!([])).await?;
    let from = accounts[0].as_str().context("funded Anvil account")?;

    // mstore(0x300000, 0); return(0, 32). Memory expansion costs about 19M gas.
    rpc.request(
        "anvil_setCode",
        json!([ACCOUNT, "0x6000623000005260206000f3"]),
    )
    .await?;
    assert_eq!(rpc.call(ACCOUNT, "0x").await?, word(0));
    let receipt = rpc.send(from, Some(ACCOUNT), "0x").await?;
    assert!(rpc::quantity(&receipt["gasUsed"])? > 1 << 24);

    // Anvil may mine a reverting transaction when sent without an explicit
    // estimate first. The failed preflight must leave the sender's nonce intact.
    rpc.request("anvil_setCode", json!([ACCOUNT, "0x60006000fd"]))
        .await?;
    let nonce = json!([from, "pending"]);
    let before = rpc
        .request("eth_getTransactionCount", nonce.clone())
        .await?;
    let error = rpc.send(from, Some(ACCOUNT), "0x").await.unwrap_err();
    assert!(error.to_string().contains("estimate local transaction gas"));
    assert_eq!(rpc.request("eth_getTransactionCount", nonce).await?, before);
    fork.stop().await?;
    Ok(())
}

#[tokio::test]
async fn fork_keeps_its_anchor_after_upstream_transactions_and_restores_local_state() -> Result<()>
{
    let (_a, url) = upstream().await?;
    raw(
        &url,
        "anvil_setCode",
        json!([
            ACCOUNT,
            "0x3615600c57600035600055005b60005460005260206000f3"
        ]),
    )
    .await?;
    raw(&url, "anvil_setStorageAt", json!([ACCOUNT, SLOT, word(7)])).await?;
    raw(&url, "evm_mine", json!([])).await?;
    let temp = tempfile::tempdir()?;
    let mut b = AnvilFork::spawn(ForkOptions {
        hardfork: "osaka".into(),
        upstream_url: url.clone(),
        block_number: None,
        port: port(),
        log_path: temp.path().join("b.log"),
        load_state: None,
    })
    .await?;
    let accounts = raw(&url, "eth_accounts", json!([])).await?;
    let tx = raw(
        &url,
        "eth_sendTransaction",
        json!([{"from":accounts[0],"to":ACCOUNT,"data":word(12),"gas":"0x186a0"}]),
    )
    .await?;
    for _ in 0..100 {
        let receipt = raw(&url, "eth_getTransactionReceipt", json!([tx])).await?;
        if !receipt.is_null() {
            assert_eq!(receipt["status"], "0x1");
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        raw(
            &url,
            "eth_call",
            json!([{"to":ACCOUNT,"data":"0x"},"latest"])
        )
        .await?,
        word(12)
    );
    // This is the first B read of this slot, so the test exercises lazy historical fetching.
    assert_eq!(b.rpc.call(ACCOUNT, "0x").await?, word(7));
    b.rpc
        .send(accounts[0].as_str().unwrap(), Some(ACCOUNT), &word(9))
        .await?;
    let saved = b.dump().await?;
    let anchor = b.snapshot.block_number;
    b.stop().await?;
    let mut restored = AnvilFork::spawn(ForkOptions {
        hardfork: "osaka".into(),
        upstream_url: url.clone(),
        block_number: Some(anchor),
        port: port(),
        log_path: temp.path().join("restored.log"),
        load_state: Some(saved),
    })
    .await?;
    assert_eq!(restored.rpc.call(ACCOUNT, "0x").await?, word(9));
    assert_eq!(
        raw(
            &url,
            "eth_call",
            json!([{"to":ACCOUNT,"data":"0x"},"latest"])
        )
        .await?,
        word(12)
    );
    restored.stop().await?;
    Ok(())
}

#[tokio::test]
async fn occupied_port_is_not_adopted_or_modified() -> Result<()> {
    let (_a, url) = upstream().await?;
    let occupied = TcpListener::bind("127.0.0.1:0")?;
    let temp = tempfile::tempdir()?;
    let result = AnvilFork::spawn(ForkOptions {
        hardfork: "osaka".into(),
        upstream_url: url,
        block_number: None,
        port: occupied.local_addr()?.port(),
        log_path: temp.path().join("b.log"),
        load_state: None,
    })
    .await;
    assert!(result
        .err()
        .unwrap()
        .to_string()
        .contains("port unavailable"));
    Ok(())
}

#[tokio::test]
async fn upstream_reset_invalidates_the_recorded_snapshot() -> Result<()> {
    let (_a, url) = upstream().await?;
    raw(&url, "evm_mine", json!([])).await?;
    let temp = tempfile::tempdir()?;
    let mut b = AnvilFork::spawn(ForkOptions {
        hardfork: "osaka".into(),
        upstream_url: url.clone(),
        block_number: None,
        port: port(),
        log_path: temp.path().join("b.log"),
        load_state: None,
    })
    .await?;
    raw(&url, "anvil_reset", json!([])).await?;
    assert!(b
        .check_upstream()
        .await
        .unwrap_err()
        .to_string()
        .contains("UpstreamSnapshotUnavailable"));
    b.stop().await?;
    Ok(())
}

#[tokio::test]
async fn reset_at_the_same_block_hash_is_detected_by_instance_id() -> Result<()> {
    let (_a, url) = upstream().await?;
    raw(
        &url,
        "anvil_setCode",
        json!([ACCOUNT, "0x60005460005260206000f3"]),
    )
    .await?;
    let temp = tempfile::tempdir()?;
    let mut b = AnvilFork::spawn(ForkOptions {
        hardfork: "osaka".into(),
        upstream_url: url.clone(),
        block_number: None,
        port: port(),
        log_path: temp.path().join("b.log"),
        load_state: None,
    })
    .await?;
    let hash = b.snapshot.block_hash.clone();
    raw(&url, "anvil_reset", json!([])).await?;
    assert_eq!(
        raw(&url, "eth_getBlockByNumber", json!(["latest", false])).await?["hash"],
        hash
    );
    assert!(b.check_upstream().await.is_err());
    b.stop().await?;
    Ok(())
}

#[tokio::test]
async fn owned_fork_supports_real_p256_precompile_without_patching_signature_verifiers(
) -> Result<()> {
    use atakit_emulator::cli::{EmulatorCli, EmulatorCommand};
    use clap::Parser;

    // A child Anvil can select an earlier hardfork even if its parent runs Osaka.
    let (_a, url) = upstream_with_args(&["--hardfork", "osaka"]).await?;
    let temp = tempfile::tempdir()?;
    std::fs::write(
        temp.path().join("atakit-workload.toml"),
        "format = 18\n[workload]\nname = 'app'\nversion = 'v1'\nbase-image-mode = 'blacklist'\nimage = 'app:latest'\n",
    )?;
    let cli = EmulatorCli::try_parse_from([
        "atakit-emulator",
        "up",
        "--registration",
        "required",
        "--fork-url",
        &url,
        "--workload",
        ".",
    ])?;
    let EmulatorCommand::Up(args) = cli.command else {
        unreachable!()
    };
    let launch = atakit_emulator::config::resolve_up(&args, temp.path())?;
    let mut b = AnvilFork::spawn(ForkOptions {
        port: port(),
        ..ForkOptions::from_launch(&launch, temp.path().join("p256.log"))
    })
    .await?;
    let info = b.rpc.request("anvil_nodeInfo", json!([])).await?;
    assert_eq!(
        b.hardfork,
        info["hardFork"].as_str().unwrap().to_ascii_lowercase()
    );
    assert_ne!(b.hardfork, "auto");
    assert_ne!(b.hardfork, "prague");
    // Public vector from the contract repository's script/utils/P256Config.sol.
    use sha2::{Digest, Sha256};
    let message = hex::decode("a9b4ac5fb82203536c408b1db1d0338c61fd0064ea2471794d435fc0e03c217f")?;
    let signature = "8c6a3bb0346ec08d01b6351eeff099fd7131de48e5e569dbcd9dc3f29e08995692db2eaebd633a52fff4915d274859bbc241967c6ce3a6831e754b88066fc534";
    let key = "710f9d7cb59f86798aaf92138320831b778016d02cf0f5b416a76917f85edd4d7440615935921eaaa33c66c6cf4b745e70176a391610ab14f845d7ff39b112a3";
    let data = format!(
        "0x{}{signature}{key}",
        hex::encode(Sha256::digest(&message))
    );
    let address = "0x0000000000000000000000000000000000000100";
    // A bare child is the reference for this Anvil version. Preserve its
    // compatible default (e.g. Bpo2) instead of unconditionally forcing Osaka.
    let anchor = b.snapshot.block_number.to_string();
    let (_reference, reference) =
        upstream_with_args(&["--fork-url", &url, "--fork-block-number", &anchor]).await?;
    let native = raw(&reference, "anvil_nodeInfo", json!([])).await?;
    let native_result = raw(
        &reference,
        "eth_call",
        json!([{"to":address, "data":data}, "latest"]),
    )
    .await?;
    let expected = if native_result == word(1) {
        native["hardFork"].as_str().unwrap().to_ascii_lowercase()
    } else {
        "osaka".to_owned()
    };
    assert_eq!(b.hardfork, expected);
    let valid = b.rpc.call(address, &data).await?;
    let invalid = b
        .rpc
        .call(address, &format!("0x{}{signature}{key}", "00".repeat(32)))
        .await?;
    b.stop().await?;

    assert_eq!(valid, word(1));
    assert_eq!(invalid, "0x");
    Ok(())
}

#[tokio::test]
async fn explicit_prague_is_rejected_without_downgrading_or_occupying_the_port() -> Result<()> {
    let (_a, url) = upstream().await?;
    let temp = tempfile::tempdir()?;
    let port = port();
    let rejection = AnvilFork::spawn(ForkOptions {
        hardfork: "Prague".into(),
        upstream_url: url,
        block_number: None,
        port,
        log_path: temp.path().join("prague.log"),
        load_state: None,
    })
    .await
    .err()
    .context("accepted Prague")?;
    assert!(rejection.to_string().contains("Osaka"), "{rejection:#}");
    let _free = TcpListener::bind(("127.0.0.1", port))?;
    Ok(())
}

#[tokio::test]
async fn incompatible_anvil_dump_reports_recovery_instead_of_starting_fresh() -> Result<()> {
    let (_a, url) = upstream().await?;
    let temp = tempfile::tempdir()?;
    let error = AnvilFork::spawn(ForkOptions {
        hardfork: "osaka".into(),
        upstream_url: url,
        block_number: None,
        port: port(),
        log_path: temp.path().join("invalid-dump.log"),
        load_state: Some("0xdeadbeef".into()),
    })
    .await
    .err()
    .context("started with an incompatible dump")?;
    assert!(error.to_string().contains("hardfork 'osaka'"), "{error:#}");
    assert!(error.to_string().contains("Anvil version"), "{error:#}");
    Ok(())
}

#[tokio::test]
async fn unknown_explicit_fork_is_not_silently_replaced() -> Result<()> {
    let (_a, url) = upstream().await?;
    let temp = tempfile::tempdir()?;
    let selected = "unimplemented-test-fork";
    let result = AnvilFork::spawn(ForkOptions {
        hardfork: selected.into(),
        upstream_url: url,
        block_number: None,
        port: port(),
        log_path: temp.path().join("unsupported.log"),
        load_state: None,
    })
    .await;
    let error = result.err().context("silently accepted an unknown fork")?;
    assert!(error.to_string().contains(selected), "{error:#}");
    Ok(())
}
