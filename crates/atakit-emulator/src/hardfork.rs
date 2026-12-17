//! Selection policy for the emulator-owned Anvil. The upstream node can use a
//! different fork. Only the child executes the registry's P-256 verification.
use crate::rpc::LocalRpc;
use alloy_hardforks::EthereumHardfork;
use anyhow::{bail, Context, Result};
use serde_json::json;

pub const AUTO: &str = "auto";
pub(crate) const MINIMUM: &str = "osaka";

fn before_osaka(name: &str) -> bool {
    // Alloy provides ordering for known forks. A newer Anvil can report names
    // unknown to this build (e.g. Bpo2), so also verify the actual precompile.
    name.parse::<EthereumHardfork>()
        .is_ok_and(|fork| fork < EthereumHardfork::Osaka)
}

pub fn validate_request(name: &str) -> Result<()> {
    if name.is_empty() || name.starts_with('-') || name.chars().any(char::is_whitespace) {
        bail!("invalid Anvil hardfork, use auto or a hardfork name (minimum Osaka)");
    }
    if before_osaka(name) {
        bail!("hardfork '{name}' predates the minimum Osaka required for P-256. Use --hardfork auto or a newer fork.");
    }
    Ok(())
}

/// An automatic request can reuse the environment's concrete fork. An explicit
/// request must match it, including when the installed Anvil has been updated.
pub fn pinned(request: &str, saved: &str) -> Result<String> {
    if !request.eq_ignore_ascii_case(AUTO) && !request.eq_ignore_ascii_case(saved) {
        bail!("hardfork: saved {saved}, requested {request}");
    }
    if saved.eq_ignore_ascii_case(AUTO) {
        bail!("the saved chain has no concrete Anvil hardfork");
    }
    validate_request(saved)?;
    Ok(saved.to_ascii_lowercase())
}

pub(crate) async fn active(rpc: &LocalRpc) -> Result<String> {
    let info = rpc.request("anvil_nodeInfo", json!([])).await?;
    let name = info["hardFork"]
        .as_str()
        .filter(|name| !name.is_empty() && !name.eq_ignore_ascii_case(AUTO))
        .context("Anvil did not report a concrete hardFork in anvil_nodeInfo")?;
    Ok(name.to_ascii_lowercase())
}

pub(crate) async fn compatible(rpc: &LocalRpc, name: &str) -> Result<bool> {
    if before_osaka(name) {
        return Ok(false);
    }
    // Public vector from script/utils/P256Config.sol. Check both outcomes so
    // an empty address or a constant-success stub cannot pass the probe.
    const P256: &str = "0x0000000000000000000000000000000000000100";
    const DIGEST: &str = "8cde6da0726f3504f74fa0f0eae54e940397b10dfe7af5a53e69c6abb5059a34";
    const SIGNATURE_AND_KEY: &str = concat!(
        "8c6a3bb0346ec08d01b6351eeff099fd7131de48e5e569dbcd9dc3f29e089956",
        "92db2eaebd633a52fff4915d274859bbc241967c6ce3a6831e754b88066fc534",
        "710f9d7cb59f86798aaf92138320831b778016d02cf0f5b416a76917f85edd4d",
        "7440615935921eaaa33c66c6cf4b745e70176a391610ab14f845d7ff39b112a3",
    );
    let valid = rpc
        .call(P256, &format!("0x{DIGEST}{SIGNATURE_AND_KEY}"))
        .await
        .context("query Anvil P-256 precompile")?;
    if valid != format!("0x{:064x}", 1) {
        return Ok(false);
    }
    let invalid = rpc
        .call(P256, &format!("0x{:064x}{SIGNATURE_AND_KEY}", 0))
        .await
        .context("check Anvil P-256 rejection")?;
    Ok(invalid == "0x")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_old_forks_fail_but_new_names_reach_anvil() {
        for rejected in ["", " ", "-bad", "London", "SHANGHAI", "cancun", "Prague"] {
            assert!(validate_request(rejected).is_err(), "{rejected}");
        }
        for request in ["auto", "Osaka", "Bpo2", "future-fork"] {
            validate_request(request).unwrap();
        }
    }
}
