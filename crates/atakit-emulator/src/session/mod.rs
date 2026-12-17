//! Session backends: local-bound (default, no Anvil) and chain-bound (forked Anvil).

pub mod chain;
pub mod local;

use std::collections::BTreeMap;

use anyhow::Result;
use serde::{Deserialize, Serialize};

use crate::config::ResolvedWorkload;
use crate::endpoints::RegistrationMode;
use crate::portal::PortalSession;

pub use chain::{RegisteredSession, RegistryContext, SessionEngine};
pub use local::LocalSession;

/// Ephemeral signing keys held strictly in memory (never written to disk).
///
/// Only populated for chain-bound runs (`RegistrationMode::Required`).
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct LaunchSecrets {
    pub publisher_secret: Option<[u8; 32]>,
    pub owners: BTreeMap<String, [u8; 32]>,
}

/// Summary metadata exposed by either session backend for `/portal-external-api/status`
/// and `endpoints.json`.
#[derive(Clone, Debug)]
pub struct SessionSummary {
    pub registration: RegistrationMode,
    pub session_id: String,
    pub workload_id: String,
    pub base_image_id: String,
    pub owner_fingerprint: String,
    pub tx_hash: Option<String>,
    pub cloud: String,
    pub machine_type: String,
    pub portal_session: PortalSession,
}

/// Unified session backend abstraction allowing `daemon.rs` to drive either
/// local-bound or chain-bound sessions without branching on RPC internals.
pub enum SessionBackend {
    Local(local::LocalBackend),
    Chain(Box<chain::ChainBackend>),
}

impl SessionBackend {
    pub fn registration_mode(&self) -> RegistrationMode {
        match self {
            Self::Local(_) => RegistrationMode::Off,
            Self::Chain(_) => RegistrationMode::Required,
        }
    }

    pub fn rpc_url(&self) -> String {
        match self {
            Self::Local(_) => String::new(),
            Self::Chain(c) => c.rpc_url.clone(),
        }
    }

    pub fn upstream_rpc_url(&self) -> String {
        match self {
            Self::Local(_) => String::new(),
            Self::Chain(c) => crate::endpoints::redact_url(&c.fork.snapshot.upstream_url),
        }
    }

    pub fn anchor(&self) -> (u64, String, u64) {
        match self {
            Self::Local(_) => (0, String::new(), 0),
            Self::Chain(c) => (
                c.fork.snapshot.block_number,
                c.fork.snapshot.block_hash.clone(),
                c.fork.snapshot.chain_id,
            ),
        }
    }

    pub fn registries(&self) -> (String, String, String) {
        match self {
            Self::Local(_) => (String::new(), String::new(), String::new()),
            Self::Chain(c) => (
                c.engine.registry.session.to_string(),
                c.engine.registry.workload.to_string(),
                c.engine.registry.base_image.to_string(),
            ),
        }
    }

    pub async fn health_ok(&mut self) -> Result<bool> {
        match self {
            Self::Local(_) => Ok(true),
            Self::Chain(c) => Ok(c.fork.is_running()?
                && c.fork.check_upstream().await.is_ok()
                && c.fork.rpc.reads().chain_id().await.is_ok()),
        }
    }

    pub async fn is_session_active(&self, workload: &str) -> bool {
        match self {
            Self::Local(l) => l.is_active(workload),
            Self::Chain(c) => c.is_active(workload).await,
        }
    }

    pub async fn start_workload(
        &mut self,
        workload: &ResolvedWorkload,
        frozen: &ResolvedWorkload,
        secrets: &LaunchSecrets,
        workload_spec_abi: Option<&[u8]>,
        cloud: &str,
        machine_type: &str,
    ) -> Result<SessionSummary> {
        match self {
            Self::Local(l) => l.start_workload(workload, frozen, cloud, machine_type),
            Self::Chain(c) => {
                c.start_workload(
                    workload,
                    frozen,
                    secrets,
                    workload_spec_abi,
                    cloud,
                    machine_type,
                )
                .await
            }
        }
    }

    pub async fn rotate(
        &mut self,
        workload: &str,
        secrets: &LaunchSecrets,
    ) -> Result<SessionSummary> {
        match self {
            Self::Local(l) => l.rotate(workload),
            Self::Chain(c) => c.rotate(workload, secrets).await,
        }
    }

    pub async fn revoke(&mut self, workload: &str, secrets: &LaunchSecrets) -> Result<()> {
        match self {
            Self::Local(l) => l.revoke(workload),
            Self::Chain(c) => c.revoke(workload, secrets).await,
        }
    }

    pub fn session_summary_fields(&self, workload: &str) -> Option<(String, Option<String>)> {
        match self {
            Self::Local(l) => l
                .sessions
                .get(workload)
                .map(|s| (s.base_image_id.to_string(), None)),
            Self::Chain(c) => c
                .sessions
                .get(workload)
                .map(|s| (s.base_image_id.to_string(), Some(s.registration_tx.clone()))),
        }
    }

    pub async fn stop(&mut self) -> Result<()> {
        match self {
            Self::Local(_) => Ok(()),
            Self::Chain(c) => c.fork.stop().await,
        }
    }
}
