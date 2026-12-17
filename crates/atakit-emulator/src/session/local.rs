//! Local-bound emulated session backend (`--registration off`, no Anvil).
//!
//! Mirrors Portal's emulation build (`binding.mode = "local"`, `chain_id = 0`,
//! `registry = 0x0`, random 256-bit `owner_nonce`,
//! `session_id = compute_session_id(keccak256(session_key_fingerprint), 0)`,
//! `owner.contract_authorization = null`).

use std::collections::BTreeMap;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

use alloy_primitives::{keccak256, Address, B256, U256};
use anyhow::{bail, Context, Result};
use atakit_cvm_types::AppRef;
use atakit_portal_chain::{
    hashes::{compute_platform_profile_id, compute_session_id, compute_variant_id, AlgoId},
    signing,
};
use serde::{Deserialize, Serialize};

use crate::bundle::{build_local_bundle, LocalBundleInput};
use crate::config::ResolvedWorkload;
use crate::endpoints::RegistrationMode;
use crate::portal::{PortalSession, SessionLiveness};
use crate::session::SessionSummary;

/// Persisted state for a local-bound emulated session (ephemeral emulator-generated
/// session key only; never stores production owner/publisher signing keys).
#[derive(Clone, Serialize, Deserialize)]
pub struct LocalSession {
    pub owner_nonce: U256,
    pub session_id: B256,
    pub session_secret: [u8; 32],
    pub owner_fp: B256,
    pub workload_id: B256,
    pub base_image_id: B256,
    pub profile_id: B256,
    pub variant_id: B256,
    pub cloud: String,
    pub machine_type: String,
}

impl LocalSession {
    pub fn portal_session(&self, active_flag: Arc<AtomicBool>) -> Result<PortalSession> {
        let bundle = build_local_bundle(&LocalBundleInput {
            owner_nonce: self.owner_nonce,
            session_id: self.session_id,
            session_secret: &self.session_secret,
            owner_fp: self.owner_fp,
            workload_id: self.workload_id,
            base_image_id: self.base_image_id,
            profile_id: self.profile_id,
            variant_id: self.variant_id,
            cloud: &self.cloud,
            machine_type: &self.machine_type,
        })?;
        Ok(PortalSession {
            session_id: self.session_id,
            secret_key: self.session_secret,
            owner_fingerprint: self.owner_fp,
            workload_id: self.workload_id,
            session_registry: Address::ZERO,
            chain_id: 0,
            evidence_bundle: serde_json::to_value(bundle)?,
            liveness: SessionLiveness::Local(active_flag),
        })
    }

    pub fn summary(&self, active_flag: Arc<AtomicBool>) -> Result<SessionSummary> {
        let portal_session = self.portal_session(active_flag)?;
        Ok(SessionSummary {
            registration: RegistrationMode::Off,
            session_id: self.session_id.to_string(),
            workload_id: self.workload_id.to_string(),
            base_image_id: self.base_image_id.to_string(),
            owner_fingerprint: self.owner_fp.to_string(),
            tx_hash: None,
            cloud: self.cloud.clone(),
            machine_type: self.machine_type.clone(),
            portal_session,
        })
    }
}

pub struct LocalBackend {
    pub sessions: BTreeMap<String, LocalSession>,
    pub disabled: Vec<String>,
    pub publisher_fp: B256,
    pub owner_fps: BTreeMap<String, B256>,
    active_flags: BTreeMap<String, Arc<AtomicBool>>,
}

impl LocalBackend {
    pub fn new(
        publisher_fp: B256,
        owner_fps: BTreeMap<String, B256>,
        sessions: BTreeMap<String, LocalSession>,
        disabled: Vec<String>,
    ) -> Self {
        let mut active_flags = BTreeMap::new();
        for name in sessions.keys() {
            let active = !disabled.contains(name);
            active_flags.insert(name.clone(), Arc::new(AtomicBool::new(active)));
        }
        Self {
            sessions,
            disabled,
            publisher_fp,
            owner_fps,
            active_flags,
        }
    }

    fn flag_for(&mut self, workload: &str) -> Arc<AtomicBool> {
        self.active_flags
            .entry(workload.to_string())
            .or_insert_with(|| Arc::new(AtomicBool::new(true)))
            .clone()
    }

    pub fn is_active(&self, workload: &str) -> bool {
        !self.disabled.contains(&workload.to_string())
            && self
                .active_flags
                .get(workload)
                .is_some_and(|flag| flag.load(Ordering::Acquire))
    }

    pub fn start_workload(
        &mut self,
        workload: &ResolvedWorkload,
        frozen: &ResolvedWorkload,
        cloud: &str,
        machine_type: &str,
    ) -> Result<SessionSummary> {
        if self.disabled.contains(&workload.name) {
            bail!("session is revoked; refresh creates fresh sessions");
        }
        // Always load and validate the frozen workload input (failing closed if a
        // frozen staged archive manifest disappeared or changed) even when resuming.
        let (workload_id, base_image_id) = if let Some(archive_path) = &frozen.archive_path {
            let inspected = if frozen
                .config_file
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n == "manifest.json")
            {
                // Frozen archive workload: fail closed if the staged manifest is missing;
                // never reopen the mutable source `.atawl` archive on disk.
                let raw = std::fs::read_to_string(&frozen.config_file).with_context(|| {
                    format!(
                        "failed to read frozen staged manifest {}",
                        frozen.config_file.display()
                    )
                })?;
                atakit_workload::inspect::inspect_manifest_json(raw)?
            } else {
                let staged_manifest = frozen.workload_dir.join("archive/manifest.json");
                if staged_manifest.is_file() {
                    let raw = std::fs::read_to_string(&staged_manifest).with_context(|| {
                        format!(
                            "failed to read frozen staged manifest {}",
                            staged_manifest.display()
                        )
                    })?;
                    atakit_workload::inspect::inspect_manifest_json(raw)?
                } else {
                    atakit_workload::inspect_workload_archive_file(archive_path)?
                }
            };
            let manifest = &inspected.manifest;
            let publisher: B256 = manifest.meta.publisher.parse().unwrap_or(self.publisher_fp);
            let wid = B256::from(atakit_cvm_encoding::workload_id(&AppRef::new(
                publisher.0,
                &manifest.meta.name,
                &manifest.meta.version,
            )));
            let bid = manifest
                .config
                .base_image
                .first()
                .and_then(|r| r.parse::<AppRef>().ok())
                .map(|r| B256::from(atakit_cvm_encoding::base_image_id(&r)))
                .unwrap_or(B256::ZERO);
            (wid, bid)
        } else {
            let cfg = atakit_workload::config::WorkloadConfig::from_file(&frozen.config_file)?;
            let wid = B256::from(atakit_cvm_encoding::workload_id(&AppRef::new(
                self.publisher_fp.0,
                &cfg.workload.name,
                &cfg.workload.version,
            )));
            let bid = cfg
                .workload
                .base_image
                .first()
                .and_then(|r| r.parse::<AppRef>().ok())
                .map(|r| B256::from(atakit_cvm_encoding::base_image_id(&r)))
                .unwrap_or(B256::ZERO);
            (wid, bid)
        };
        if let Some(saved) = self.sessions.get(&workload.name).cloned() {
            if saved.workload_id != workload_id || saved.base_image_id != base_image_id {
                bail!(
                    "saved local session workload or base image differs from frozen launch input"
                );
            }
            let flag = self.flag_for(&workload.name);
            flag.store(true, Ordering::Release);
            return saved.summary(flag);
        }
        let profile_name = workload.platform_profile.as_deref().unwrap_or("emulation");
        let variant_name = workload
            .measurement_variant
            .as_deref()
            .unwrap_or(machine_type);
        let profile_id = compute_platform_profile_id(base_image_id, profile_name);
        let variant_id = compute_variant_id(profile_id, variant_name);

        let owner_fp = self
            .owner_fps
            .get(&workload.name)
            .copied()
            .unwrap_or(self.publisher_fp);
        let session = create_fresh_local_session(
            owner_fp,
            workload_id,
            base_image_id,
            profile_id,
            variant_id,
            cloud,
            machine_type,
        )?;
        let flag = self.flag_for(&workload.name);
        flag.store(true, Ordering::Release);
        let summary = session.summary(flag)?;
        self.sessions.insert(workload.name.clone(), session);
        Ok(summary)
    }

    pub fn rotate(&mut self, workload: &str) -> Result<SessionSummary> {
        if self.disabled.contains(&workload.to_string()) {
            bail!("revoked sessions cannot rotate; refresh creates fresh sessions");
        }
        let old = self
            .sessions
            .get(workload)
            .context("instance has no committed session")?
            .clone();
        // Mark old liveness flag inactive so any concurrent reader fails closed.
        if let Some(old_flag) = self.active_flags.get(workload) {
            old_flag.store(false, Ordering::Release);
        }
        let next = create_fresh_local_session(
            old.owner_fp,
            old.workload_id,
            old.base_image_id,
            old.profile_id,
            old.variant_id,
            &old.cloud,
            &old.machine_type,
        )?;
        let new_flag = Arc::new(AtomicBool::new(true));
        self.active_flags
            .insert(workload.to_string(), new_flag.clone());
        let summary = next.summary(new_flag)?;
        self.sessions.insert(workload.to_string(), next);
        Ok(summary)
    }

    pub fn revoke(&mut self, workload: &str) -> Result<()> {
        if !self.sessions.contains_key(workload) {
            bail!("instance has no committed session");
        }
        if let Some(flag) = self.active_flags.get(workload) {
            flag.store(false, Ordering::Release);
        }
        if !self.disabled.contains(&workload.to_string()) {
            self.disabled.push(workload.to_string());
        }
        Ok(())
    }

    pub fn reset_all(&mut self) {
        for flag in self.active_flags.values() {
            flag.store(false, Ordering::Release);
        }
        self.active_flags.clear();
        self.sessions.clear();
        self.disabled.clear();
    }
}

fn create_fresh_local_session(
    owner_fp: B256,
    workload_id: B256,
    base_image_id: B256,
    profile_id: B256,
    variant_id: B256,
    cloud: &str,
    machine_type: &str,
) -> Result<LocalSession> {
    let session_secret = signing::generate_secret_key_bytes();
    let pubkey = signing::derive_public_key_uncompressed(&session_secret)?;
    let fp = B256::from(atakit_cvm_encoding::key_fingerprint(
        AlgoId::Es256k.as_u8(),
        &pubkey,
    ));
    let session_id = compute_session_id(keccak256(fp.as_slice()), B256::ZERO);
    let owner_nonce = U256::from_be_bytes(signing::generate_secret_key_bytes());
    Ok(LocalSession {
        owner_nonce,
        session_id,
        session_secret,
        owner_fp,
        workload_id,
        base_image_id,
        profile_id,
        variant_id,
        cloud: cloud.to_string(),
        machine_type: machine_type.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_backend_rotate_and_revoke_lifecycle() {
        let dir = tempfile::tempdir().unwrap();
        let toml_path = dir.path().join("atakit-workload.toml");
        std::fs::write(
            &toml_path,
            "format = 18\n[workload]\nname = \"app\"\nversion = \"v1\"\nbase-image-mode = \"any\"\ngpu = false\nimage = { build = \".\" }\n",
        )
        .unwrap();
        let wl = ResolvedWorkload {
            name: "app".into(),
            config_file: toml_path,
            archive_path: None,
            workload_dir: dir.path().to_path_buf(),
            output_socket: dir.path().join("portal.sock"),
            owner_key: None,
            platform_profile: Some("gcp-tdx".into()),
            measurement_variant: Some("c3-standard-4".into()),
        };
        let mut backend = LocalBackend::new(
            B256::repeat_byte(0x11),
            BTreeMap::new(),
            BTreeMap::new(),
            vec![],
        );
        let first = backend
            .start_workload(&wl, &wl, "gcp", "c3-standard-4")
            .unwrap();
        assert!(backend.is_active("app"));
        assert_eq!(first.registration, RegistrationMode::Off);
        assert_eq!(first.portal_session.chain_id, 0);
        assert_eq!(first.portal_session.session_registry, Address::ZERO);

        let second = backend.rotate("app").unwrap();
        assert_ne!(first.session_id, second.session_id);
        assert!(backend.is_active("app"));

        backend.revoke("app").unwrap();
        assert!(!backend.is_active("app"));
        assert!(backend.rotate("app").is_err());
    }

    #[test]
    fn local_backend_reads_frozen_staged_manifest_even_if_original_archive_changes() {
        let dir = tempfile::tempdir().unwrap();
        let archive_dir = dir.path().join("archive");
        std::fs::create_dir_all(&archive_dir).unwrap();
        let publisher = "0x1111111111111111111111111111111111111111111111111111111111111111";
        let cfg: atakit_workload::config::WorkloadConfig = atakit_workload::config::WorkloadConfig::load_from_str(
            "format = 18\n[workload]\nname = \"frozen-app\"\nversion = \"1.0.0\"\nbase-image-mode = \"any\"\ngpu = false\natakit-portal = true\nimage = { build = \".\" }\n",
        )
        .unwrap();
        let manifest = atakit_workload::manifest::build_manifest(
            &cfg,
            publisher,
            "frozen-app:1.0.0",
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::new(),
            std::collections::BTreeSet::new(),
            BTreeMap::new(),
            BTreeMap::new(),
        )
        .unwrap();
        let manifest_raw = atakit_workload::manifest::serialize_canonical_json(&manifest).unwrap();
        std::fs::write(archive_dir.join("manifest.json"), manifest_raw).unwrap();
        // Original archive path is corrupted / replaced on disk; frozen staged manifest must still win.
        let fake_archive = dir.path().join("replaced.atawl");
        std::fs::write(&fake_archive, b"not a valid archive anymore").unwrap();

        let frozen = ResolvedWorkload {
            name: "frozen-app".into(),
            config_file: archive_dir.join("manifest.json"),
            archive_path: Some(fake_archive),
            workload_dir: dir.path().to_path_buf(),
            output_socket: dir.path().join("portal.sock"),
            owner_key: None,
            platform_profile: Some("gcp-tdx".into()),
            measurement_variant: Some("c3-standard-4".into()),
        };
        let mut backend = LocalBackend::new(
            B256::repeat_byte(0x99),
            BTreeMap::new(),
            BTreeMap::new(),
            vec![],
        );
        let first = backend
            .start_workload(&frozen, &frozen, "gcp", "c3-standard-4")
            .unwrap();
        let expected_wid = B256::from(atakit_cvm_encoding::workload_id(&AppRef::new(
            [0x11; 32],
            "frozen-app",
            "1.0.0",
        )));
        assert_eq!(first.workload_id, expected_wid.to_string());
    }
}
