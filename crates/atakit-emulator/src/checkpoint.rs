//! Checkpoint format v2 and non-secret launch envelopes.
//!
//! Security invariant (S1): production signing keys (`publish.owner_key` and
//! cloud owner keys) are NEVER serialized to `launch.private.json` or
//! `checkpoint.json`. Only public key fingerprints and emulator-generated
//! ephemeral session/TPM keys may be written to disk.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::config::LaunchConfig;
use crate::endpoints::{redact_url, RegistrationMode};
use crate::fork::ForkSnapshot;
use crate::hardfork;
use crate::session::{LocalSession, RegisteredSession};

pub const CHECKPOINT_VERSION: u32 = 2;
pub const OWNERSHIP_MARKER: &str = "emulator-runtime.marker";

/// Non-secret launch envelope persisted in `launch.private.json` and
/// `checkpoint.json`. Contains only public fingerprints and metadata.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PreparedLaunch {
    pub launch: LaunchConfig,
    pub registration: RegistrationMode,
    pub session_registry: Option<String>,
    pub workload_registry: Option<String>,
    pub base_image_registry: Option<String>,
    /// 0x-prefixed publisher key fingerprint (public; never the secret key).
    pub publisher_fingerprint: Option<String>,
    /// Workload name -> 0x-prefixed owner key fingerprint (public; never the secret key).
    #[serde(default)]
    pub owner_fingerprints: BTreeMap<String, String>,
    /// Optional ABI-encoded `WorkloadSpec` bytes computed by CLI `workload/policy.rs::resolve`
    /// for chain-bound parity registration.
    #[serde(default)]
    pub workload_specs: BTreeMap<String, Vec<u8>>,
    /// Cloud name resolved from `--target` or default ("gcp").
    #[serde(default = "default_cloud")]
    pub cloud: String,
}

fn default_cloud() -> String {
    "gcp".to_string()
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "backend", rename_all = "snake_case")]
pub enum BackendCheckpoint {
    Local {
        sessions: BTreeMap<String, LocalSession>,
        disabled: Vec<String>,
    },
    Chain {
        snapshot: ForkSnapshot,
        dump: String,
        sessions: BTreeMap<String, RegisteredSession>,
        disabled: Vec<String>,
    },
}

#[derive(Serialize, Deserialize)]
pub struct Checkpoint {
    pub version: u32,
    pub prepared: PreparedLaunch,
    pub state: BackendCheckpoint,
    pub config_hashes: BTreeMap<String, String>,
}

/// Target discovery runs before the daemon reads the checkpoint. Read only its
/// launch metadata so the probe uses the saved fork even after an Anvil upgrade.
pub fn probe_hardfork(launch: &LaunchConfig) -> Result<String> {
    #[derive(Deserialize)]
    struct Header {
        prepared: PreparedLaunch,
    }
    let path = launch.runtime_dir.join("checkpoint.json");
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(launch.hardfork.clone());
        }
        Err(error) => return Err(error).context("open emulator checkpoint for target discovery"),
    };
    let header: Header = serde_json::from_reader(std::io::BufReader::new(file))
        .context("read saved launch for target discovery")?;
    if header.prepared.registration == RegistrationMode::Required {
        return hardfork::pinned(&launch.hardfork, &header.prepared.launch.hardfork)
            .context("cannot change the checkpoint hardfork, use a fresh --runtime-dir");
    }
    Ok(launch.hardfork.clone())
}

pub const OWNERSHIP_MARKER_CONTENT: &[u8] = b"atakit-emulator-v2\n";

/// Write an ownership marker into `dir` so `down` / `cleanup` only deletes
/// directories owned by the emulator. Refuses pre-existing invalid or symlinked markers.
pub fn write_ownership_marker(dir: &Path) -> Result<()> {
    let marker = dir.join(OWNERSHIP_MARKER);
    match std::fs::symlink_metadata(&marker) {
        Ok(_) => {
            if !has_ownership_marker(dir) {
                bail!(
                    "{} contains an invalid or foreign ownership marker {}; refusing to use directory",
                    dir.display(),
                    OWNERSHIP_MARKER
                );
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            crate::runtime::write_private_bytes(&marker, OWNERSHIP_MARKER_CONTENT)?;
        }
        Err(e) => return Err(e.into()),
    }
    Ok(())
}

pub fn has_ownership_marker(dir: &Path) -> bool {
    let marker = dir.join(OWNERSHIP_MARKER);
    let Ok(meta) = std::fs::symlink_metadata(&marker) else {
        return false;
    };
    if !meta.file_type().is_file() || meta.len() as usize != OWNERSHIP_MARKER_CONTENT.len() {
        return false;
    }
    std::fs::read(&marker)
        .map(|bytes| bytes == OWNERSHIP_MARKER_CONTENT)
        .unwrap_or(false)
}

fn compatible(old: &PreparedLaunch, new: &PreparedLaunch) -> bool {
    old.registration == new.registration
        && old.session_registry == new.session_registry
        && old.workload_registry == new.workload_registry
        && old.base_image_registry == new.base_image_registry
        && old.launch.chain == new.launch.chain
        && (old.registration == RegistrationMode::Off || old.launch.fork_url == new.launch.fork_url)
        && old.publisher_fingerprint == new.publisher_fingerprint
}

pub fn validate_checkpoint(
    old: &Checkpoint,
    new: &PreparedLaunch,
    hashes: &BTreeMap<String, String>,
) -> Result<()> {
    let mut changes = Vec::new();
    if old.version != CHECKPOINT_VERSION {
        changes.push(format!(
            "checkpoint format: saved {}, supported {CHECKPOINT_VERSION}",
            old.version
        ));
    }
    if old.prepared.registration != new.registration {
        changes.push(format!(
            "registration mode: saved {}, requested {}",
            old.prepared.registration.as_str(),
            new.registration.as_str()
        ));
    }
    if let BackendCheckpoint::Chain { snapshot, .. } = &old.state {
        if let Err(error) = hardfork::pinned(&new.launch.hardfork, &old.prepared.launch.hardfork) {
            changes.push(error.to_string());
        }
        if let Some(block) = new.launch.fork_block {
            if block != snapshot.block_number {
                changes.push(format!(
                    "fork-block: saved {}, requested {block}",
                    snapshot.block_number
                ));
            }
        }
    }
    if !compatible(&old.prepared, new) {
        let previous = &old.prepared;
        for (name, before, after) in [
            (
                "chain",
                format!("{:?}", previous.launch.chain),
                format!("{:?}", new.launch.chain),
            ),
            (
                "SessionRegistry",
                format!("{:?}", previous.session_registry),
                format!("{:?}", new.session_registry),
            ),
            (
                "WorkloadRegistry",
                format!("{:?}", previous.workload_registry),
                format!("{:?}", new.workload_registry),
            ),
            (
                "BaseImageRegistry",
                format!("{:?}", previous.base_image_registry),
                format!("{:?}", new.base_image_registry),
            ),
        ] {
            if before != after {
                changes.push(format!("{name}: saved {before}, requested {after}"));
            }
        }
        if new.registration == RegistrationMode::Required
            && previous.launch.fork_url != new.launch.fork_url
        {
            if redact_url(&previous.launch.fork_url) == redact_url(&new.launch.fork_url) {
                changes.push("fork-url credentials or query changed (values omitted)".into());
            } else {
                changes.push(format!(
                    "fork-url: saved {}, requested {}",
                    redact_url(&previous.launch.fork_url),
                    redact_url(&new.launch.fork_url)
                ));
            }
        }
        if previous.publisher_fingerprint != new.publisher_fingerprint {
            changes.push("publisher signing key changed (values omitted)".into());
        }
    }
    for w in &new.launch.workloads {
        let previous = old
            .prepared
            .launch
            .workloads
            .iter()
            .find(|p| p.name == w.name);
        let mut selection_changed = false;
        if let Some(previous) = previous {
            for (field, before, after) in [
                (
                    "platform-profile",
                    &previous.platform_profile,
                    &w.platform_profile,
                ),
                (
                    "measurement-variant",
                    &previous.measurement_variant,
                    &w.measurement_variant,
                ),
            ] {
                if before != after {
                    selection_changed = true;
                    changes.push(format!(
                        "workload `{}` {field}: saved {}, requested {}",
                        w.name,
                        before.as_deref().unwrap_or("<not specified>"),
                        after.as_deref().unwrap_or("<not specified>")
                    ));
                }
            }
        }
        if old
            .config_hashes
            .get(&w.name)
            .is_some_and(|h| Some(h) != hashes.get(&w.name))
            && !selection_changed
        {
            changes.push(format!(
                "workload `{}` TOML or measured-data changed",
                w.name
            ));
        }
        if old
            .prepared
            .owner_fingerprints
            .get(&w.name)
            .is_some_and(|fp| Some(fp) != new.owner_fingerprints.get(&w.name))
        {
            changes.push(format!(
                "workload `{}` owner signing key changed (values omitted)",
                w.name
            ));
        }
    }
    if !changes.is_empty() {
        bail!(
            "Cannot resume emulator checkpoint:\n  - {}\n\nRestore the saved configuration to resume the existing session. To start fresh, run `atakit emulator down --runtime-dir {}` (removes local chain/session state; keeps data/), then run `emulator up` again, or choose a new --runtime-dir. `stop` preserves the checkpoint and does not resolve configuration conflicts.",
            changes.join("\n  - "),
            new.launch.runtime_dir.display()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn saved() -> Checkpoint {
        serde_json::from_value(json!({
            "version": 2,
            "prepared": {
                "launch": {
                    "registration": "required",
                    "chain": "hoodi",
                    "fork_url": "http://localhost:8545",
                    "fork_block": null,
                    "anvil_port": 8546,
                    "runtime_dir": "/tmp/runtime",
                    "foreground": false,
                    "owner_key": null,
                    "workloads": [{
                        "name": "signer",
                        "config_file": "/app/atakit-workload.toml",
                        "workload_dir": "/app",
                        "output_socket": "/app/portal.sock",
                        "owner_key": null,
                        "platform_profile": "gcp-tdx",
                        "measurement_variant": "c3-standard-4"
                    }]
                },
                "registration": "required",
                "session_registry": "0x1",
                "workload_registry": null,
                "base_image_registry": null,
                "publisher_fingerprint": "0x1111",
                "owner_fingerprints": {"signer": "0x2222"},
                "workload_specs": {},
                "cloud": "gcp"
            },
            "state": {
                "backend": "chain",
                "snapshot": {
                    "upstream_url": "http://localhost:8545",
                    "chain_id": 560048,
                    "block_number": 100,
                    "block_hash": "0xabc",
                    "upstream_instance_id": "instance"
                },
                "dump": "0x00",
                "sessions": {},
                "disabled": []
            },
            "config_hashes": {"signer": "old"}
        }))
        .unwrap()
    }

    #[test]
    fn old_chain_checkpoints_require_the_original_hardfork() {
        let old = saved();
        assert_eq!(old.prepared.launch.hardfork, "osaka");
        let mut new = old.prepared.clone();
        new.launch.hardfork = "prague".into();
        let message = validate_checkpoint(&old, &new, &old.config_hashes)
            .unwrap_err()
            .to_string();
        assert!(message.contains("hardfork: saved osaka, requested prague"));
    }

    #[test]
    fn auto_resumes_an_explicit_saved_chain_fork() {
        let mut old = saved();
        old.prepared.launch.hardfork = "bpo2".into();
        let mut new = old.prepared.clone();
        new.launch.hardfork = "auto".into();
        validate_checkpoint(&old, &new, &old.config_hashes).unwrap();
        new.launch.hardfork = "Bpo2".into();
        validate_checkpoint(&old, &new, &old.config_hashes).unwrap();
        new.launch.hardfork = "osaka".into();
        assert!(validate_checkpoint(&old, &new, &old.config_hashes)
            .unwrap_err()
            .to_string()
            .contains("hardfork: saved bpo2, requested osaka"));
    }

    #[test]
    fn target_probe_uses_the_saved_fork_and_refuses_to_switch_it() {
        let dir = tempfile::tempdir().unwrap();
        let mut old = saved();
        let mut launch = old.prepared.launch.clone();
        launch.runtime_dir = dir.path().to_owned();
        launch.hardfork = "auto".into();
        assert_eq!(probe_hardfork(&launch).unwrap(), "auto");
        let path = dir.path().join("checkpoint.json");
        old.prepared.launch.hardfork = "bpo2".into();
        std::fs::write(&path, serde_json::to_vec(&old).unwrap()).unwrap();
        assert_eq!(probe_hardfork(&launch).unwrap(), "bpo2");
        launch.hardfork = "osaka".into();
        assert!(probe_hardfork(&launch).is_err());
        launch.hardfork = "auto".into();
        let mut legacy = serde_json::to_value(&old).unwrap();
        legacy["prepared"]["launch"]
            .as_object_mut()
            .unwrap()
            .remove("hardfork");
        std::fs::write(&path, serde_json::to_vec(&legacy).unwrap()).unwrap();
        assert_eq!(probe_hardfork(&launch).unwrap(), "osaka");
        // A corrupt checkpoint must not be treated as a new environment.
        std::fs::write(&path, b"{").unwrap();
        assert!(probe_hardfork(&launch).is_err());
    }

    #[test]
    fn local_checkpoints_are_independent_of_anvil() {
        let mut old = saved();
        old.prepared.registration = RegistrationMode::Off;
        old.prepared.launch.registration = Some(RegistrationMode::Off);
        old.state = BackendCheckpoint::Local {
            sessions: BTreeMap::new(),
            disabled: Vec::new(),
        };
        let mut new = old.prepared.clone();
        new.launch.hardfork = "prague".into();
        validate_checkpoint(&old, &new, &old.config_hashes).unwrap();
    }

    #[test]
    fn omitted_platform_flags_show_saved_and_requested_values() {
        let old = saved();
        let mut new = old.prepared.clone();
        new.launch.workloads[0].platform_profile = None;
        new.launch.workloads[0].measurement_variant = None;
        let hashes = BTreeMap::from([("signer".into(), "new".into())]);
        let message = validate_checkpoint(&old, &new, &hashes)
            .unwrap_err()
            .to_string();
        assert!(message.contains("platform-profile: saved gcp-tdx, requested <not specified>"));
        assert!(
            message.contains("measurement-variant: saved c3-standard-4, requested <not specified>")
        );
        assert!(!message.contains("owner signing key changed"));
        assert!(message.contains("emulator down --runtime-dir"));
    }

    #[test]
    fn identifies_measured_input_and_owner_changes_without_printing_keys() {
        let old = saved();
        let mut new = old.prepared.clone();
        new.owner_fingerprints
            .insert("signer".into(), "0x7777".into());
        let hashes = BTreeMap::from([("signer".into(), "new".into())]);
        let message = validate_checkpoint(&old, &new, &hashes)
            .unwrap_err()
            .to_string();
        assert!(message.contains("TOML or measured-data changed"));
        assert!(message.contains("owner signing key changed"));
        assert!(!message.contains("0x7777"));
    }

    #[test]
    fn unchanged_checkpoint_is_accepted_and_rpc_credentials_are_redacted() {
        let mut old = saved();
        assert!(validate_checkpoint(&old, &old.prepared, &old.config_hashes).is_ok());
        old.prepared.launch.fork_url = "http://old-secret@localhost:8545?token=old-token".into();
        let mut new = old.prepared.clone();
        new.launch.fork_url = "http://new-secret@localhost:8545?token=new-token".into();
        let message = validate_checkpoint(&old, &new, &old.config_hashes)
            .unwrap_err()
            .to_string();
        assert!(message.contains("credentials or query changed"));
        for secret in ["old-secret", "new-secret", "old-token", "new-token"] {
            assert!(!message.contains(secret));
        }
    }

    #[test]
    fn prepared_launch_serialization_contains_no_secret_key_fields() {
        let old = saved();
        let serialized = serde_json::to_string(&old.prepared).unwrap();
        assert!(!serialized.contains("publisher_secret"));
        assert!(!serialized.contains("\"owners\""));
    }
}
