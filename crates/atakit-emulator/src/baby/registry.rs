//! Per-workload baby-container registry enforcing Portal authorization,
//! image/instance lifecycle, limits, replacement semantics, and cleanup.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use atakit_portal_chain::signing;
use atakit_workload::config::WorkloadConfig;
use atakit_workload::manifest::Manifest;
use axum::http::StatusCode;
use bytes::Bytes;
use tokio::sync::{Mutex, RwLock};

use crate::baby::engine::{
    path_key, scoped_image_tag, validate_baby_archive, BabyContainerLaunchSpec, BabyEngine,
    BabyStorageMount, ContainerRunState, ValidatedBabyArchive, DEFAULT_MAX_IMAGE_UNPACKED_BYTES,
    DEFAULT_MAX_IMAGE_UPLOAD_BYTES,
};
use crate::baby::wire::{
    BabyCreateResponse, BabyImageListResponse, BabyImageRecord, BabyImageRemoveRequest,
    BabyImageUploadResponse, BabyInstanceRecord, BabyInstanceRequest, BabyInstanceStatus,
    BabyListResponse, BabyLogsResponse, BabyReplaceAllResponse, BabyReplaceResponse,
    CreateBabyRequest, ReplaceFailureResponse, ReplaceResultItem, SingleImageConflictResponse,
};

pub const DEFAULT_MAX_CONCURRENT_BABIES: u32 = 16;
pub const DEFAULT_MAX_IMAGE_STORE_BYTES: u64 = 8 * 1024 * 1024 * 1024;
pub const DEFAULT_MAX_RETAINED_IMAGES: usize = 1024;
pub const DEFAULT_LOGS_MAX_BYTES: usize = 64 * 1024;
pub const MAX_LOGS_MAX_BYTES: usize = 1024 * 1024;

/// Portal's stable identifier rule (matches `workload.rs::is_stable_identifier`).
pub fn is_stable_identifier(value: &str) -> bool {
    !value.is_empty()
        && !value.starts_with('-')
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// Validate baby `cap-add` against Portal's global allowlist and slot grant.
pub fn validate_baby_cap_grant(
    requested: &[String],
    allowed: &[String],
) -> Result<Vec<String>, String> {
    let mut out = Vec::with_capacity(requested.len());
    for cap in requested {
        match cap.as_str() {
            "CHOWN" | "SETUID" | "SETGID" | "SYS_CHROOT" | "FOWNER" | "DAC_OVERRIDE" => {
                if !out.iter().any(|existing| existing == cap) {
                    out.push(cap.clone());
                }
            }
            _ => {
                return Err(format!(
                    "unsupported baby-container cap_add {cap:?}; allowed values are CHOWN, SETUID, SETGID, SYS_CHROOT, FOWNER and DAC_OVERRIDE"
                ));
            }
        }
    }
    if out.iter().any(|cap| !allowed.contains(cap)) {
        return Err("baby capability request exceeds the manifest grant".to_string());
    }
    Ok(out)
}

#[derive(Debug, Clone)]
pub struct BabyCaller {
    pub service_name: String,
    pub allow_baby_container: bool,
    pub native_process_mode: bool,
}

#[derive(Debug, Clone)]
pub struct BabySlotLifecycle {
    pub image_retention: String,
    pub instance_retention: String,
    pub restart: String,
    pub rootfs: String,
}

impl Default for BabySlotLifecycle {
    fn default() -> Self {
        Self {
            image_retention: "session".to_string(),
            instance_retention: "ephemeral".to_string(),
            restart: "manual".to_string(),
            rootfs: "read-only".to_string(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct BabySlotStorage {
    pub shared_dir: Option<(String, u64)>,
    pub disk: String,
    pub base_path: String,
    pub mount_path: String,
    pub scope: String,
    pub read_only: bool,
    pub executable: bool,
    pub baby_permission: String,
}

#[derive(Debug, Clone)]
pub struct BabySlotPolicy {
    pub network: Option<atakit_core::workload_manifest::BabyNetwork>,
    pub parent_service: String,
    pub image_selection: String,
    pub max_instances: u32,
    pub cpuset: Option<String>,
    pub allowed_capabilities: Vec<String>,
    pub nofile: Option<u64>,
    pub shm_size: u64,
    pub gpu: bool,
    pub ip_env: bool,
    pub lifecycle: BabySlotLifecycle,
    pub storage: BTreeMap<String, BabySlotStorage>,
    pub logging_access: Option<String>,
}

impl BabySlotPolicy {
    pub fn minimal(parent_service: impl Into<String>) -> Self {
        Self {
            network: Some(atakit_core::workload_manifest::BabyNetwork::Parent),
            parent_service: parent_service.into(),
            image_selection: "single".to_string(),
            max_instances: 1,
            cpuset: None,
            allowed_capabilities: Vec::new(),
            nofile: None,
            shm_size: atakit_core::memory::DEFAULT_SHM_SIZE,
            gpu: false,
            ip_env: false,
            lifecycle: BabySlotLifecycle::default(),
            storage: BTreeMap::new(),
            logging_access: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct BabyWorkloadPolicy {
    pub workload_name: String,
    pub enabled: bool,
    pub max_instances: u32,
    pub slots: BTreeMap<String, BabySlotPolicy>,
    pub workload_image_ids: Vec<String>,
    pub host_network_services: BTreeSet<String>,
}

impl BabyWorkloadPolicy {
    pub fn from_workload_config(
        config: &WorkloadConfig,
        workload_image_ids: Vec<String>,
        host_network_services: BTreeSet<String>,
    ) -> Self {
        let mut slots = BTreeMap::new();
        let (enabled, max_instances) = if let Some(baby) = &config.baby_container {
            for (name, slot) in &baby.slots {
                let mut storage = BTreeMap::new();
                for (s_name, s) in &slot.storage {
                    storage.insert(
                        s_name.clone(),
                        BabySlotStorage {
                            shared_dir: s.shared_dir.as_ref().map(|name| {
                                (
                                    name.clone(),
                                    config
                                        .shared_dirs
                                        .as_ref()
                                        .and_then(|dirs| dirs.get(name))
                                        .map_or(0, |dir| dir.size),
                                )
                            }),
                            disk: s.disk.clone(),
                            base_path: s.base_path.clone(),
                            mount_path: s.mount_path.clone(),
                            scope: s.scope.clone(),
                            read_only: s.read_only(),
                            executable: s.executable(),
                            baby_permission: s.baby_permission().to_string(),
                        },
                    );
                }
                slots.insert(
                    name.clone(),
                    BabySlotPolicy {
                        network: slot.network,
                        parent_service: slot.parent_service.clone(),
                        image_selection: slot.image_selection.clone(),
                        max_instances: slot.max_instances,
                        cpuset: slot.cpuset.clone(),
                        allowed_capabilities: slot.allowed_capabilities.clone(),
                        nofile: slot.nofile,
                        shm_size: slot
                            .shm_size
                            .unwrap_or(atakit_core::memory::DEFAULT_SHM_SIZE),
                        gpu: slot.gpu.unwrap_or(false),
                        ip_env: slot.ip_env,
                        lifecycle: BabySlotLifecycle {
                            image_retention: slot.lifecycle.image_retention.clone(),
                            instance_retention: slot.lifecycle.instance_retention.clone(),
                            restart: slot.lifecycle.restart.clone(),
                            rootfs: slot.lifecycle.rootfs.clone(),
                        },
                        storage,
                        logging_access: slot.logging.access.clone(),
                    },
                );
            }
            (baby.enabled, baby.max_instances.unwrap_or(1))
        } else {
            (false, 0)
        };

        Self {
            workload_name: config.workload.name.clone(),
            enabled,
            max_instances,
            slots,
            workload_image_ids,
            host_network_services,
        }
    }

    /// Returns true iff baby containers are enabled and `service_name` owns at least one slot.
    pub fn service_has_baby_slots(&self, service_name: &str) -> bool {
        self.enabled
            && self
                .slots
                .values()
                .any(|slot| slot.parent_service == service_name)
    }

    pub fn from_manifest(manifest: &Manifest, host_network_services: BTreeSet<String>) -> Self {
        let mut slots = BTreeMap::new();
        for (name, slot) in &manifest.config.baby_container.slots {
            let mut storage = BTreeMap::new();
            for (s_name, s) in &slot.storage {
                storage.insert(
                    s_name.clone(),
                    BabySlotStorage {
                        shared_dir: s.shared_dir.as_ref().map(|name| {
                            (
                                name.clone(),
                                manifest
                                    .shared_dirs
                                    .as_ref()
                                    .and_then(|dirs| dirs.get(name))
                                    .map_or(0, |dir| dir.size),
                            )
                        }),
                        disk: s.disk.clone(),
                        base_path: s.base_path.clone(),
                        mount_path: s.mount_path.clone(),
                        scope: s.scope.clone(),
                        read_only: s.read_only(),
                        executable: s.executable(),
                        baby_permission: s.baby_permission().to_string(),
                    },
                );
            }
            slots.insert(
                name.clone(),
                BabySlotPolicy {
                    network: slot.network,
                    parent_service: slot.parent_service.clone(),
                    image_selection: slot.image_selection.clone(),
                    max_instances: slot.max_instances,
                    cpuset: slot.cpuset.clone(),
                    allowed_capabilities: slot.allowed_capabilities.clone(),
                    nofile: slot.nofile,
                    shm_size: slot
                        .shm_size
                        .unwrap_or(atakit_core::memory::DEFAULT_SHM_SIZE),
                    gpu: slot.gpu.unwrap_or(false),
                    ip_env: slot.ip_env,
                    lifecycle: BabySlotLifecycle {
                        image_retention: slot.lifecycle.image_retention.clone(),
                        instance_retention: slot.lifecycle.instance_retention.clone(),
                        restart: slot.lifecycle.restart.clone(),
                        rootfs: slot.lifecycle.rootfs.clone(),
                    },
                    storage,
                    logging_access: slot.logging.access.clone(),
                },
            );
        }

        Self {
            workload_name: manifest.meta.name.clone(),
            enabled: manifest.config.baby_container.enabled,
            max_instances: manifest.config.baby_container.max_instances,
            slots,
            workload_image_ids: manifest
                .images
                .values()
                .map(|img| img.image_id.clone())
                .collect(),
            host_network_services,
        }
    }
}

#[derive(Debug, Clone)]
pub struct BabyRegistryConfig {
    pub runtime_hash: String,
    pub workload_name: String,
    pub runtime_dir: PathBuf,
    pub data_dir: PathBuf,
    pub max_concurrent: u32,
    pub max_image_upload_bytes: usize,
    pub max_image_unpacked_bytes: u64,
    pub max_image_store_bytes: u64,
    pub max_retained_images: usize,
    pub public_ip: String,
    pub internal_ip: String,
}

impl BabyRegistryConfig {
    pub fn new(
        runtime_hash: impl Into<String>,
        workload_name: impl Into<String>,
        runtime_dir: PathBuf,
    ) -> Self {
        let workload_name = workload_name.into();
        let data_dir = runtime_dir.join("data").join(&workload_name);
        Self {
            runtime_hash: runtime_hash.into(),
            workload_name,
            runtime_dir,
            data_dir,
            max_concurrent: DEFAULT_MAX_CONCURRENT_BABIES,
            max_image_upload_bytes: DEFAULT_MAX_IMAGE_UPLOAD_BYTES,
            max_image_unpacked_bytes: DEFAULT_MAX_IMAGE_UNPACKED_BYTES,
            max_image_store_bytes: DEFAULT_MAX_IMAGE_STORE_BYTES,
            max_retained_images: DEFAULT_MAX_RETAINED_IMAGES,
            public_ip: "127.0.0.1".to_string(),
            internal_ip: "127.0.0.1".to_string(),
        }
    }
}

#[derive(Debug, Clone)]
pub enum BabyOpError {
    Simple {
        status: StatusCode,
        error: String,
    },
    SingleImageConflict(SingleImageConflictResponse),
    ReplaceFailure {
        status: StatusCode,
        body: ReplaceFailureResponse,
    },
}

impl BabyOpError {
    pub fn simple(status: StatusCode, error: impl Into<String>) -> Self {
        Self::Simple {
            status,
            error: error.into(),
        }
    }

    fn status_and_detail(&self) -> (StatusCode, String) {
        match self {
            Self::Simple { status, error } => (*status, error.clone()),
            Self::SingleImageConflict(c) => (StatusCode::CONFLICT, c.error.clone()),
            Self::ReplaceFailure { status, body } => (*status, body.error.clone()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct BabyImageKey {
    uploaded_by: String,
    slot: String,
    image_id: String,
}

impl BabyImageKey {
    fn new(service: &str, slot: &str, image_id: &str) -> Self {
        Self {
            uploaded_by: service.to_string(),
            slot: slot.to_string(),
            image_id: image_id.to_string(),
        }
    }
}

#[derive(Debug, Clone)]
struct BabyInstanceReservation {
    slot: String,
    parent_service: String,
    uid_slot: u64,
}

#[derive(Default)]
struct RegistryInner {
    images: HashMap<BabyImageKey, BabyImageRecord>,
    instances: HashMap<String, BabyInstanceRecord>,
    starting_instances: HashMap<String, BabyInstanceReservation>,
    next_instance: u64,
}

struct PendingBabyImage {
    record: BabyImageRecord,
    outgoing: Option<BabyImageKey>,
}

impl PendingBabyImage {
    fn key(&self) -> BabyImageKey {
        BabyImageKey::new(
            &self.record.uploaded_by,
            &self.record.slot,
            &self.record.image_id,
        )
    }
}

struct ReplacementTarget {
    original: BabyInstanceRecord,
    outcome: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplaceOutcome {
    Single(Box<BabyReplaceResponse>),
    All(BabyReplaceAllResponse),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanupSummary {
    pub removed_containers: usize,
    pub removed_images: usize,
}

/// Per-workload baby-container registry.
///
/// All mutating operations are serialized through a single `tokio::sync::Mutex`
/// so concurrent requests or client disconnects cannot interleave container or
/// image state transitions.
pub struct BabyRegistry {
    config: BabyRegistryConfig,
    engine: Arc<dyn BabyEngine>,
    policy: RwLock<Result<BabyWorkloadPolicy, String>>,
    operations: Mutex<()>,
    inner: RwLock<RegistryInner>,
    stopping: AtomicBool,
}

impl BabyRegistry {
    pub fn new(
        config: BabyRegistryConfig,
        policy: BabyWorkloadPolicy,
        engine: Arc<dyn BabyEngine>,
    ) -> Self {
        Self {
            config,
            engine,
            policy: RwLock::new(Ok(policy)),
            operations: Mutex::new(()),
            inner: RwLock::new(RegistryInner::default()),
            stopping: AtomicBool::new(false),
        }
    }

    pub fn max_image_upload_bytes(&self) -> usize {
        self.config.max_image_upload_bytes
    }

    pub fn is_stopping(&self) -> bool {
        self.stopping.load(Ordering::Acquire)
    }

    pub fn mark_stopping(&self) {
        self.stopping.store(true, Ordering::Release);
    }

    /// Replace the active workload policy (or inject a manifest error for testing).
    pub async fn set_policy(&self, policy: Result<BabyWorkloadPolicy, String>) {
        *self.policy.write().await = policy;
    }

    pub async fn snapshot_instances(&self) -> BTreeMap<String, BabyInstanceRecord> {
        self.inner
            .read()
            .await
            .instances
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }

    pub async fn snapshot_images(&self) -> Vec<BabyImageRecord> {
        let mut images: Vec<_> = self.inner.read().await.images.values().cloned().collect();
        images.sort_by(|a, b| {
            a.uploaded_by
                .cmp(&b.uploaded_by)
                .then_with(|| a.slot.cmp(&b.slot))
                .then_with(|| a.image_id.cmp(&b.image_id))
        });
        images
    }

    /// Reconcile labeled baby containers discovered from the container engine on startup.
    pub async fn reconcile(&self) -> Result<usize, String> {
        let _op = self.operations.lock().await;
        let mut filter = BTreeMap::new();
        filter.insert("io.atakit.managed".to_string(), "true".to_string());
        filter.insert("io.atakit.kind".to_string(), "baby-container".to_string());
        filter.insert(
            "io.atakit.runtime-hash".to_string(),
            self.config.runtime_hash.clone(),
        );
        filter.insert(
            "io.atakit.workload".to_string(),
            self.config.workload_name.clone(),
        );
        let discovered = self.engine.list_containers_by_labels(filter).await?;
        let mut inner = self.inner.write().await;
        let mut count = 0usize;
        for c in discovered {
            let Some(instance_id) = c.labels.get("io.atakit.baby-instance").cloned() else {
                continue;
            };
            let Some(slot) = c.labels.get("io.atakit.baby-slot").cloned() else {
                continue;
            };
            let Some(parent_service) = c.labels.get("io.atakit.parent-service").cloned() else {
                continue;
            };
            let Some(image_id) = c.labels.get("io.atakit.baby-image-id").cloned() else {
                continue;
            };
            let uid_slot = c
                .labels
                .get("io.atakit.baby-uid-slot")
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0);
            let root_generation = c.labels.get("io.atakit.baby-root-generation").cloned();
            let status = if c.running {
                BabyInstanceStatus::Running
            } else {
                BabyInstanceStatus::Stopped
            };
            inner.instances.insert(
                instance_id.clone(),
                BabyInstanceRecord {
                    cpuset: c.labels.get("io.atakit.baby-cpuset").cloned(),
                    root_generation,
                    instance_id,
                    slot,
                    image_id,
                    container_id: c.container_id,
                    container_name: c.container_name,
                    parent_service,
                    uid_slot,
                    cap_add: Vec::new(),
                    status,
                },
            );
            inner.next_instance += 1;
            count += 1;
        }
        Ok(count)
    }

    /// Mark the workload as stopping, remove all baby containers, and remove all
    /// non-retained (`retention != "disk"`) baby images. Used on permanent daemon shutdown.
    pub async fn cleanup_all(&self) -> Result<CleanupSummary, String> {
        self.stopping.store(true, Ordering::Release);
        self.cleanup_inner().await
    }

    /// Remove all baby containers and non-retained baby images for a Compose
    /// teardown (`workload-compose stop/down/rm/kill`) WITHOUT permanently marking
    /// the registry as stopping, so a subsequent `workload-compose up` can use
    /// baby-container endpoints without restarting the daemon.
    pub async fn cleanup_compose(&self) -> Result<CleanupSummary, String> {
        self.cleanup_inner().await
    }

    async fn cleanup_inner(&self) -> Result<CleanupSummary, String> {
        let _op = self.operations.lock().await;

        let (instances, non_retained_images, retain_tags) = {
            let inner = self.inner.read().await;
            let instances: Vec<_> = inner.instances.values().cloned().collect();
            let mut non_retained = Vec::new();
            let mut retain_tags = Vec::new();
            for (key, rec) in &inner.images {
                let tag = self.scoped_tag(&key.uploaded_by, &key.slot, &key.image_id);
                if rec.retention == "disk" {
                    retain_tags.push(tag);
                } else {
                    non_retained.push((key.clone(), tag));
                }
            }
            (instances, non_retained, retain_tags)
        };

        let mut removed_containers = 0usize;
        for inst in &instances {
            if !inst.container_id.is_empty()
                && self
                    .engine
                    .remove_container(&inst.container_id)
                    .await
                    .is_ok()
            {
                removed_containers += 1;
            }
            if let Some(gen) = &inst.root_generation {
                let root_dir = self.writable_root_path(&inst.parent_service, &inst.slot, gen);
                let _ = remove_dir_if_exists(&root_dir);
            }
        }

        // Also sweep any orphaned labeled containers and non-retained tags in the engine.
        let extra = self
            .engine
            .cleanup_all(
                &self.config.runtime_hash,
                &self.config.workload_name,
                retain_tags,
            )
            .await
            .unwrap_or(0);
        removed_containers += extra;

        let mut removed_images = 0usize;
        for (key, tag) in &non_retained_images {
            let _ = self.engine.remove_image(&key.image_id, tag).await;
            removed_images += 1;
        }

        let mut inner = self.inner.write().await;
        inner.instances.clear();
        inner.starting_instances.clear();
        inner.images.retain(|_, rec| rec.retention == "disk");

        Ok(CleanupSummary {
            removed_containers,
            removed_images,
        })
    }

    // ── Authorization ────────────────────────────────────────────────────────

    /// Exact Portal `read_manifest_for_baby` check sequence:
    /// 1. `409` workload is stopping
    /// 2. `403` disabled for service (including native process mode)
    /// 3. `409` manifest error
    async fn read_policy_for_baby(
        &self,
        caller: &BabyCaller,
    ) -> Result<BabyWorkloadPolicy, BabyOpError> {
        if self.stopping.load(Ordering::Acquire) {
            return Err(BabyOpError::simple(
                StatusCode::CONFLICT,
                "workload is stopping",
            ));
        }
        if caller.native_process_mode || !caller.allow_baby_container {
            return Err(BabyOpError::simple(
                StatusCode::FORBIDDEN,
                "baby-container is disabled for this service",
            ));
        }
        self.policy
            .read()
            .await
            .clone()
            .map_err(|e| BabyOpError::simple(StatusCode::CONFLICT, e))
    }

    /// Exact Portal `authorize_baby_slot` check sequence:
    /// 1. `400` bad slot
    /// 2. `409` workload is stopping
    /// 3. `403` disabled for service / native process mode
    /// 4. `409` manifest error
    /// 5. `403` disabled by manifest
    /// 6. `404` unknown slot
    /// 7. `403` owned by another service
    async fn authorize_baby_slot(
        &self,
        caller: &BabyCaller,
        slot_name: &str,
    ) -> Result<(BabyWorkloadPolicy, BabySlotPolicy), BabyOpError> {
        if !is_stable_identifier(slot_name) {
            return Err(BabyOpError::simple(
                StatusCode::BAD_REQUEST,
                "slot must be a stable identifier",
            ));
        }
        let policy = self.read_policy_for_baby(caller).await?;
        if !policy.enabled {
            return Err(BabyOpError::simple(
                StatusCode::FORBIDDEN,
                "baby-container is disabled by the workload manifest",
            ));
        }
        let Some(slot) = policy.slots.get(slot_name).cloned() else {
            return Err(BabyOpError::simple(
                StatusCode::NOT_FOUND,
                format!("unknown baby-container slot {slot_name:?}"),
            ));
        };
        if slot.parent_service != caller.service_name {
            return Err(BabyOpError::simple(
                StatusCode::FORBIDDEN,
                "baby-container slot is owned by another service",
            ));
        }
        Ok((policy, slot))
    }

    fn scoped_tag(&self, service: &str, slot: &str, image_id: &str) -> String {
        scoped_image_tag(
            &self.config.runtime_hash,
            &self.config.workload_name,
            service,
            slot,
            image_id,
        )
    }

    fn writable_root_path(&self, service: &str, slot: &str, generation: &str) -> PathBuf {
        self.config
            .runtime_dir
            .join("baby-roots")
            .join(path_key(&self.config.workload_name))
            .join(path_key(service))
            .join(path_key(slot))
            .join(path_key(generation))
    }

    fn effective_cap(&self, policy: &BabyWorkloadPolicy) -> u32 {
        policy.max_instances.min(self.config.max_concurrent)
    }

    // ── Endpoint Implementations ─────────────────────────────────────────────

    pub async fn upload_image(
        &self,
        caller: &BabyCaller,
        slot_name: &str,
        body: Bytes,
    ) -> Result<BabyImageUploadResponse, BabyOpError> {
        let _op = self.operations.lock().await;
        let (policy, slot) = self.authorize_baby_slot(caller, slot_name).await?;
        let validated = self.validate_archive(&body).await?;
        let image_id = validated.image_id.clone();
        check_baby_image_identity(&policy, &image_id)?;

        if slot.image_selection == "single" {
            let mut blockers: Vec<String> = self
                .inner
                .read()
                .await
                .instances
                .values()
                .filter(|inst| {
                    inst.parent_service == caller.service_name
                        && inst.slot == slot_name
                        && inst.image_id != image_id
                })
                .map(|inst| inst.instance_id.clone())
                .collect();
            if !blockers.is_empty() {
                blockers.sort();
                return Err(BabyOpError::SingleImageConflict(
                    SingleImageConflictResponse {
                        error: "cannot replace a single-slot image while instances still use the previous image"
                            .to_string(),
                        blocking_instances: blockers,
                    },
                ));
            }
        }

        let pending = self
            .import_baby_image(caller, &slot, slot_name, validated, body)
            .await?;
        self.publish_baby_image(pending).await?;
        Ok(BabyImageUploadResponse { image_id })
    }

    pub async fn list_images(
        &self,
        caller: &BabyCaller,
        slot_filter: Option<&str>,
    ) -> Result<BabyImageListResponse, BabyOpError> {
        let policy = self.read_policy_for_baby(caller).await?;
        if !policy.service_has_baby_slots(&caller.service_name) {
            return Err(BabyOpError::simple(
                StatusCode::FORBIDDEN,
                "baby-container is disabled for this service",
            ));
        }
        let inner = self.inner.read().await;
        let mut images: Vec<_> = inner
            .images
            .values()
            .filter(|image| image.uploaded_by == caller.service_name)
            .filter(|image| slot_filter.is_none_or(|slot| image.slot == slot))
            .cloned()
            .collect();
        images.sort_by(|a, b| {
            a.slot
                .cmp(&b.slot)
                .then_with(|| a.image_id.cmp(&b.image_id))
        });
        Ok(BabyImageListResponse { images })
    }

    pub async fn remove_image(
        &self,
        caller: &BabyCaller,
        req: BabyImageRemoveRequest,
    ) -> Result<(), BabyOpError> {
        let _op = self.operations.lock().await;
        let _policy = self.read_policy_for_baby(caller).await?;
        if let Some(slot) = &req.slot {
            if !is_stable_identifier(slot) {
                return Err(BabyOpError::simple(
                    StatusCode::BAD_REQUEST,
                    "slot must be a stable identifier",
                ));
            }
        }

        let key = {
            let mut inner = self.inner.write().await;
            let mut selected = inner.images.keys().filter(|key| {
                key.uploaded_by == caller.service_name
                    && key.image_id == req.image_id
                    && req.slot.as_ref().is_none_or(|slot| &key.slot == slot)
            });
            let Some(key) = selected.next().cloned() else {
                return Err(BabyOpError::simple(
                    StatusCode::NOT_FOUND,
                    "image not found",
                ));
            };
            if selected.next().is_some() {
                return Err(BabyOpError::simple(
                    StatusCode::CONFLICT,
                    "image is staged in multiple slots; specify slot",
                ));
            }
            if inner.instances.values().any(|instance| {
                instance.parent_service == key.uploaded_by
                    && instance.slot == key.slot
                    && instance.image_id == key.image_id
            }) {
                return Err(BabyOpError::simple(
                    StatusCode::CONFLICT,
                    "image has active instances",
                ));
            }
            inner.images.remove(&key);
            key
        };

        let tag = self.scoped_tag(&key.uploaded_by, &key.slot, &key.image_id);
        self.engine
            .remove_image(&key.image_id, &tag)
            .await
            .map_err(|e| BabyOpError::simple(StatusCode::INTERNAL_SERVER_ERROR, e))?;
        Ok(())
    }

    pub async fn create_instance(
        &self,
        caller: &BabyCaller,
        req: CreateBabyRequest,
    ) -> Result<BabyCreateResponse, BabyOpError> {
        let _op = self.operations.lock().await;
        let (policy, slot) = self.authorize_baby_slot(caller, &req.slot).await?;
        let instance = self
            .create_baby_instance_locked(caller, &policy, &slot, req, None)
            .await?;
        Ok(BabyCreateResponse { instance })
    }

    pub async fn start_instance(
        &self,
        caller: &BabyCaller,
        req: BabyInstanceRequest,
    ) -> Result<(), BabyOpError> {
        let _op = self.operations.lock().await;
        let _ = self.read_policy_for_baby(caller).await?;
        let mut instance = {
            let inner = self.inner.read().await;
            match inner.instances.get(&req.instance_id) {
                Some(inst) if inst.parent_service == caller.service_name => inst.clone(),
                _ => {
                    return Err(BabyOpError::simple(
                        StatusCode::NOT_FOUND,
                        "instance not found",
                    ))
                }
            }
        };
        let (policy, slot) = self.authorize_baby_slot(caller, &instance.slot).await?;

        if instance.status == BabyInstanceStatus::Running {
            match self.engine.inspect_container(&instance.container_id).await {
                Ok(ContainerRunState::Running) => return Ok(()),
                Ok(ContainerRunState::Exited) => {
                    let _ = self.engine.remove_container(&instance.container_id).await;
                    instance.status = BabyInstanceStatus::Stopped;
                    instance.container_id.clear();
                }
                _ => {
                    return Err(BabyOpError::simple(
                        StatusCode::CONFLICT,
                        "cannot confirm execution state; stop the instance before starting",
                    ));
                }
            }
        }

        if instance.status != BabyInstanceStatus::Stopped {
            return Err(BabyOpError::simple(
                StatusCode::CONFLICT,
                "instance requires recovery before start",
            ));
        }

        let effective_cap = self.effective_cap(&policy);
        {
            let inner = self.inner.read().await;
            let running = inner
                .instances
                .values()
                .filter(|r| r.status.is_live())
                .count() as u32;
            let slot_running = inner
                .instances
                .values()
                .filter(|r| {
                    r.parent_service == caller.service_name
                        && r.slot == instance.slot
                        && r.status.is_live()
                })
                .count() as u32;
            if running >= effective_cap || slot_running >= slot.max_instances {
                return Err(BabyOpError::simple(
                    StatusCode::CONFLICT,
                    "baby-container concurrency limit reached",
                ));
            }
            if !inner.images.contains_key(&BabyImageKey::new(
                &caller.service_name,
                &instance.slot,
                &instance.image_id,
            )) {
                return Err(BabyOpError::simple(
                    StatusCode::CONFLICT,
                    "retained image is unavailable",
                ));
            }
        }

        let spec = self
            .build_launch_spec(
                &policy,
                &caller.service_name,
                &instance.slot,
                &slot,
                &instance.image_id,
                &instance.instance_id,
                &instance.container_name,
                instance.uid_slot,
                instance.cpuset.clone(),
                instance.cap_add.clone(),
                instance.root_generation.clone(),
            )
            .map_err(|e| BabyOpError::simple(StatusCode::CONFLICT, e))?;

        instance.status = BabyInstanceStatus::Starting;
        self.inner
            .write()
            .await
            .instances
            .insert(req.instance_id.clone(), instance.clone());

        match self.engine.run_container(spec).await {
            Ok(cid) => {
                instance.container_id = cid;
                instance.status = BabyInstanceStatus::Running;
                self.inner
                    .write()
                    .await
                    .instances
                    .insert(req.instance_id, instance);
                Ok(())
            }
            Err(e) => Err(BabyOpError::simple(StatusCode::INTERNAL_SERVER_ERROR, e)),
        }
    }

    pub async fn stop_instance(
        &self,
        caller: &BabyCaller,
        req: BabyInstanceRequest,
    ) -> Result<(), BabyOpError> {
        let _op = self.operations.lock().await;
        let _policy = self.read_policy_for_baby(caller).await?;
        let instance = {
            let inner = self.inner.read().await;
            match inner.instances.get(&req.instance_id) {
                Some(inst) if inst.parent_service == caller.service_name => inst.clone(),
                _ => {
                    return Err(BabyOpError::simple(
                        StatusCode::NOT_FOUND,
                        "instance not found",
                    ))
                }
            }
        };
        self.stop_baby_instance_locked(&instance).await
    }

    pub async fn remove_instance(
        &self,
        caller: &BabyCaller,
        req: BabyInstanceRequest,
    ) -> Result<(), BabyOpError> {
        let _op = self.operations.lock().await;
        let _policy = self.read_policy_for_baby(caller).await?;
        let instance = {
            let inner = self.inner.read().await;
            match inner.instances.get(&req.instance_id) {
                Some(inst) if inst.parent_service == caller.service_name => inst.clone(),
                _ => {
                    return Err(BabyOpError::simple(
                        StatusCode::NOT_FOUND,
                        "instance not found",
                    ))
                }
            }
        };
        self.remove_baby_instance_locked(&instance).await
    }

    pub async fn list_all(&self, caller: &BabyCaller) -> Result<BabyListResponse, BabyOpError> {
        let policy = self.read_policy_for_baby(caller).await?;
        if !policy.service_has_baby_slots(&caller.service_name) {
            return Err(BabyOpError::simple(
                StatusCode::FORBIDDEN,
                "baby-container is disabled for this service",
            ));
        }
        let inner = self.inner.read().await;
        let mut images: Vec<_> = inner
            .images
            .values()
            .filter(|image| image.uploaded_by == caller.service_name)
            .cloned()
            .collect();
        images.sort_by(|a, b| {
            a.slot
                .cmp(&b.slot)
                .then_with(|| a.image_id.cmp(&b.image_id))
        });
        let mut instances: Vec<_> = inner
            .instances
            .values()
            .filter(|inst| inst.parent_service == caller.service_name)
            .cloned()
            .collect();
        instances.sort_by(|a, b| a.instance_id.cmp(&b.instance_id));
        Ok(BabyListResponse { images, instances })
    }

    pub async fn read_logs(
        &self,
        caller: &BabyCaller,
        instance_id: &str,
        max_bytes: Option<usize>,
    ) -> Result<BabyLogsResponse, BabyOpError> {
        let policy = self.read_policy_for_baby(caller).await?;
        let instance = {
            let inner = self.inner.read().await;
            match inner.instances.get(instance_id) {
                Some(inst) if inst.parent_service == caller.service_name => inst.clone(),
                _ => {
                    return Err(BabyOpError::simple(
                        StatusCode::NOT_FOUND,
                        "instance not found",
                    ))
                }
            }
        };
        let Some(slot) = policy.slots.get(&instance.slot) else {
            return Err(BabyOpError::simple(
                StatusCode::INTERNAL_SERVER_ERROR,
                "instance slot missing from signed manifest",
            ));
        };
        if slot.logging_access.as_deref() == Some("none") {
            return Err(BabyOpError::simple(
                StatusCode::FORBIDDEN,
                "baby logs are disabled by the signed slot policy",
            ));
        }
        if instance.container_id.is_empty() {
            return Err(BabyOpError::simple(
                StatusCode::CONFLICT,
                "instance has no running container",
            ));
        }
        let capped = max_bytes
            .unwrap_or(DEFAULT_LOGS_MAX_BYTES)
            .min(MAX_LOGS_MAX_BYTES);
        let output = tokio::time::timeout(
            Duration::from_secs(5),
            self.engine.read_logs(&instance.container_id, capped),
        )
        .await
        .map_err(|_| BabyOpError::simple(StatusCode::INTERNAL_SERVER_ERROR, "log read timed out"))?
        .map_err(|e| BabyOpError::simple(StatusCode::INTERNAL_SERVER_ERROR, e))?;

        Ok(BabyLogsResponse {
            logs: output.logs,
            warnings: output.warnings,
        })
    }

    pub async fn replace_instances(
        &self,
        caller: &BabyCaller,
        slot_name: String,
        instance_id: Option<String>,
        body: Bytes,
    ) -> Result<ReplaceOutcome, BabyOpError> {
        let _op = self.operations.lock().await;
        let (policy, slot) = self.authorize_baby_slot(caller, &slot_name).await?;
        if instance_id
            .as_ref()
            .is_some_and(|id| !is_stable_identifier(id))
        {
            return Err(BabyOpError::simple(
                StatusCode::BAD_REQUEST,
                "instance_id must be a stable identifier",
            ));
        }

        let mut targets: Vec<ReplacementTarget> = self
            .inner
            .read()
            .await
            .instances
            .values()
            .filter(|i| {
                i.parent_service == caller.service_name
                    && i.slot == slot_name
                    && instance_id.as_ref().is_none_or(|id| id == &i.instance_id)
            })
            .map(|i| ReplacementTarget {
                original: i.clone(),
                outcome: "untouched",
            })
            .collect();

        if targets.is_empty() {
            return if instance_id.is_some() {
                Err(BabyOpError::simple(
                    StatusCode::NOT_FOUND,
                    "instance not found in slot",
                ))
            } else {
                Err(BabyOpError::simple(
                    StatusCode::CONFLICT,
                    "slot has no instances to replace",
                ))
            };
        }
        targets.sort_by(|a, b| a.original.instance_id.cmp(&b.original.instance_id));

        let validated = self.validate_archive(&body).await?;
        let image_id = validated.image_id.clone();
        check_baby_image_identity(&policy, &image_id)?;

        let switch_single = slot.image_selection == "single"
            && targets.iter().any(|t| t.original.image_id != image_id);

        if switch_single && instance_id.is_some() {
            let mut blockers: Vec<String> = self
                .inner
                .read()
                .await
                .instances
                .values()
                .filter(|i| {
                    i.parent_service == caller.service_name
                        && i.slot == slot_name
                        && i.image_id != image_id
                        && Some(&i.instance_id) != instance_id.as_ref()
                })
                .map(|i| i.instance_id.clone())
                .collect();
            if !blockers.is_empty() {
                blockers.sort();
                return Err(BabyOpError::SingleImageConflict(
                    SingleImageConflictResponse {
                        error: "other instances still use the previous image".to_string(),
                        blocking_instances: blockers,
                    },
                ));
            }
        }

        self.check_replacement_targets(caller, &policy, &slot_name, &slot, &targets)
            .await
            .map_err(|e| BabyOpError::simple(StatusCode::CONFLICT, e))?;

        let mut pending = self
            .import_baby_image(caller, &slot, &slot_name, validated, body)
            .await?;

        let mut step: &'static str = "publish";
        let result: Result<Vec<BabyInstanceRecord>, BabyOpError> = async {
            if switch_single {
                for target in &mut targets {
                    self.remove_replacement_target(target, &mut step).await?;
                }
            }
            step = "publish";
            self.publish_baby_image(pending.take()).await?;
            let mut instances = Vec::with_capacity(targets.len());
            for target in &mut targets {
                if !switch_single {
                    self.remove_replacement_target(target, &mut step).await?;
                }
                step = "create";
                let old = &target.original;
                let req = CreateBabyRequest {
                    slot: slot_name.clone(),
                    instance_id: Some(old.instance_id.clone()),
                    image_id: Some(image_id.clone()),
                    cpuset: old.cpuset.clone(),
                    cap_add: old.cap_add.clone(),
                };
                let new = self
                    .create_baby_instance_locked(caller, &policy, &slot, req, Some(old))
                    .await?;
                instances.push(new);
                target.outcome = "recreated";
            }
            Ok(instances)
        }
        .await;

        match result {
            Ok(mut instances) if instance_id.is_some() => {
                Ok(ReplaceOutcome::Single(Box::new(BabyReplaceResponse {
                    image_id,
                    instance: instances.pop(),
                })))
            }
            Ok(instances) => Ok(ReplaceOutcome::All(BabyReplaceAllResponse {
                image_id,
                instances,
            })),
            Err(error) => {
                if let Some(uncommitted) = pending.take() {
                    let key = uncommitted.key();
                    let tag = self.scoped_tag(&key.uploaded_by, &key.slot, &key.image_id);
                    let _ = self.engine.remove_image(&key.image_id, &tag).await;
                }
                let inner = self.inner.read().await;
                let published = inner.images.contains_key(&BabyImageKey::new(
                    &caller.service_name,
                    &slot_name,
                    &image_id,
                ));
                let results = targets
                    .iter()
                    .map(|target| {
                        let id = &target.original.instance_id;
                        let current = inner.instances.get(id).cloned();
                        let outcome = if target.outcome == "removed" && current.is_some() {
                            "uncertain"
                        } else {
                            target.outcome
                        };
                        ReplaceResultItem {
                            instance_id: id.clone(),
                            outcome: outcome.to_string(),
                            instance: current,
                        }
                    })
                    .collect();
                let (status, detail) = error.status_and_detail();
                Err(BabyOpError::ReplaceFailure {
                    status,
                    body: ReplaceFailureResponse {
                        error: detail,
                        failed_step: step.to_string(),
                        image_id,
                        image_published: published,
                        results,
                    },
                })
            }
        }
    }

    // ── Internal Helpers ─────────────────────────────────────────────────────

    async fn validate_archive(&self, body: &Bytes) -> Result<ValidatedBabyArchive, BabyOpError> {
        let checked = body.clone();
        let max_unpacked = self.config.max_image_unpacked_bytes;
        tokio::task::spawn_blocking(move || validate_baby_archive(&checked, max_unpacked))
            .await
            .map_err(|e| {
                BabyOpError::simple(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("image validation failed: {e}"),
                )
            })?
            .map_err(|e| BabyOpError::simple(StatusCode::BAD_REQUEST, e))
    }

    async fn import_baby_image(
        &self,
        caller: &BabyCaller,
        slot: &BabySlotPolicy,
        slot_name: &str,
        validated: ValidatedBabyArchive,
        body: Bytes,
    ) -> Result<Option<PendingBabyImage>, BabyOpError> {
        let image_id = validated.image_id.clone();
        let usage = validated.usage;
        let key = BabyImageKey::new(&caller.service_name, slot_name, &image_id);
        let single = slot.image_selection == "single";

        let (outgoing, already_retained) = {
            let inner = self.inner.read().await;
            let outgoing = check_baby_image_budget(
                &inner.images,
                &key,
                single,
                usage.unpacked_bytes,
                self.config.max_image_store_bytes,
                self.config.max_retained_images,
            )?;
            let retained = inner.images.contains_key(&key);
            (outgoing, retained)
        };

        if already_retained {
            return Ok(None);
        }

        let sanitized_tar = validated
            .to_sanitized_tar(&body)
            .map_err(|e| BabyOpError::simple(StatusCode::INTERNAL_SERVER_ERROR, e))?;
        let tag = self.scoped_tag(&caller.service_name, slot_name, &image_id);
        let loaded_id = self
            .engine
            .load_image(
                sanitized_tar,
                &image_id,
                &tag,
                validated.uses_hashed_config_name,
            )
            .await
            .map_err(|e| BabyOpError::simple(StatusCode::INTERNAL_SERVER_ERROR, e))?;
        if loaded_id != image_id {
            let _ = self.engine.remove_image(&loaded_id, &tag).await;
            return Err(BabyOpError::simple(
                StatusCode::BAD_REQUEST,
                format!("loaded image id mismatch: expected {image_id}, got {loaded_id}"),
            ));
        }

        Ok(Some(PendingBabyImage {
            record: BabyImageRecord {
                unpacked_bytes: usage.unpacked_bytes,
                image_id,
                slot: slot_name.to_string(),
                uploaded_by: caller.service_name.clone(),
                retention: slot.lifecycle.image_retention.clone(),
            },
            outgoing,
        }))
    }

    async fn publish_baby_image(
        &self,
        pending: Option<PendingBabyImage>,
    ) -> Result<(), BabyOpError> {
        let Some(pending) = pending else {
            return Ok(());
        };
        let key = pending.key();
        let PendingBabyImage { record, outgoing } = pending;
        {
            let mut inner = self.inner.write().await;
            if let Some(old) = &outgoing {
                inner.images.remove(old);
            }
            inner.images.insert(key, record);
        }
        if let Some(old) = outgoing {
            let old_tag = self.scoped_tag(&old.uploaded_by, &old.slot, &old.image_id);
            // Match Portal: post-commit cleanup failure does not roll back commit.
            let _ = self.engine.remove_image(&old.image_id, &old_tag).await;
        }
        Ok(())
    }

    async fn check_replacement_targets(
        &self,
        caller: &BabyCaller,
        policy: &BabyWorkloadPolicy,
        slot_name: &str,
        slot: &BabySlotPolicy,
        targets: &[ReplacementTarget],
    ) -> Result<(), String> {
        let effective_cap = self.effective_cap(policy);
        let writable = slot.lifecycle.rootfs == "writable";
        {
            let inner = self.inner.read().await;
            for target in targets {
                let old = &target.original;
                if old.uid_slot >= effective_cap as u64
                    || inner.instances.values().any(|other| {
                        other.instance_id != old.instance_id && other.uid_slot == old.uid_slot
                    })
                    || !inner.images.contains_key(&BabyImageKey::new(
                        &caller.service_name,
                        slot_name,
                        &old.image_id,
                    ))
                {
                    return Err(format!(
                        "instance {} has inconsistent image or UID allocation",
                        old.instance_id
                    ));
                }
            }
            let live_global = inner
                .instances
                .values()
                .filter(|i| i.status.is_live())
                .count();
            let slot_count = inner
                .instances
                .values()
                .filter(|i| i.slot == slot_name && (writable || i.status.is_live()))
                .count();
            if live_global > effective_cap as usize || slot_count > slot.max_instances as usize {
                return Err("current instance count exceeds configured limit".into());
            }
        }

        for target in targets {
            let old = &target.original;
            let running = match old.status {
                BabyInstanceStatus::Running => true,
                BabyInstanceStatus::Stopped => false,
                _ => {
                    return Err(format!(
                        "instance {} requires recovery before replacement",
                        old.instance_id
                    ))
                }
            };
            validate_baby_cap_grant(&old.cap_add, &slot.allowed_capabilities)?;
            atakit_core::cpu::baby_cpuset(old.cpuset.as_deref(), slot.cpuset.as_deref())?;
            if writable != old.root_generation.is_some() {
                return Err(format!(
                    "instance {} has inconsistent root ownership",
                    old.instance_id
                ));
            }
            if running || !old.container_id.is_empty() {
                let observed = self.engine.inspect_container(&old.container_id).await;
                if !matches!(
                    (running, observed),
                    (true, Ok(ContainerRunState::Running)) | (false, Ok(ContainerRunState::Exited))
                ) {
                    return Err(format!(
                        "cannot confirm execution state of {}",
                        old.instance_id
                    ));
                }
            }
        }
        Ok(())
    }

    async fn remove_replacement_target(
        &self,
        target: &mut ReplacementTarget,
        step: &mut &'static str,
    ) -> Result<(), BabyOpError> {
        if target.original.status == BabyInstanceStatus::Running {
            *step = "stop";
            target.outcome = "uncertain";
            self.stop_baby_instance_locked(&target.original).await?;
        }
        *step = "remove";
        target.outcome = "uncertain";
        self.remove_baby_instance_locked(&target.original).await?;
        target.outcome = "removed";
        Ok(())
    }

    async fn stop_baby_instance_locked(
        &self,
        instance: &BabyInstanceRecord,
    ) -> Result<(), BabyOpError> {
        if instance.root_generation.is_some() {
            if !instance.container_id.is_empty() {
                self.engine
                    .stop_container(&instance.container_id)
                    .await
                    .map_err(|e| BabyOpError::simple(StatusCode::INTERNAL_SERVER_ERROR, e))?;
                self.engine
                    .remove_container(&instance.container_id)
                    .await
                    .map_err(|e| BabyOpError::simple(StatusCode::INTERNAL_SERVER_ERROR, e))?;
            }
            if let Some(saved) = self
                .inner
                .write()
                .await
                .instances
                .get_mut(&instance.instance_id)
            {
                saved.status = BabyInstanceStatus::Stopped;
                saved.container_id.clear();
            }
            return Ok(());
        }

        if instance.container_id.is_empty() || instance.status == BabyInstanceStatus::Stopped {
            if let Some(saved) = self
                .inner
                .write()
                .await
                .instances
                .get_mut(&instance.instance_id)
            {
                saved.status = BabyInstanceStatus::Stopped;
            }
            return Ok(());
        }

        self.engine
            .stop_container(&instance.container_id)
            .await
            .map_err(|e| BabyOpError::simple(StatusCode::INTERNAL_SERVER_ERROR, e))?;
        if let Some(saved) = self
            .inner
            .write()
            .await
            .instances
            .get_mut(&instance.instance_id)
        {
            saved.status = BabyInstanceStatus::Stopped;
        }
        Ok(())
    }

    async fn remove_baby_instance_locked(
        &self,
        instance: &BabyInstanceRecord,
    ) -> Result<(), BabyOpError> {
        if instance.root_generation.is_some() {
            if let Some(saved) = self
                .inner
                .write()
                .await
                .instances
                .get_mut(&instance.instance_id)
            {
                saved.status = BabyInstanceStatus::Deleting;
            }
        }
        if !instance.container_id.is_empty() {
            self.engine
                .remove_container(&instance.container_id)
                .await
                .map_err(|e| BabyOpError::simple(StatusCode::INTERNAL_SERVER_ERROR, e))?;
        }
        if let Some(gen) = &instance.root_generation {
            let root_dir = self.writable_root_path(&instance.parent_service, &instance.slot, gen);
            remove_dir_if_exists(&root_dir)
                .map_err(|e| BabyOpError::simple(StatusCode::INTERNAL_SERVER_ERROR, e))?;
        }
        self.inner
            .write()
            .await
            .instances
            .remove(&instance.instance_id);
        Ok(())
    }

    async fn create_baby_instance_locked(
        &self,
        caller: &BabyCaller,
        policy: &BabyWorkloadPolicy,
        slot: &BabySlotPolicy,
        req: CreateBabyRequest,
        replacement: Option<&BabyInstanceRecord>,
    ) -> Result<BabyInstanceRecord, BabyOpError> {
        let run = replacement.is_none_or(|old| old.status == BabyInstanceStatus::Running);
        if let Some(instance_id) = &req.instance_id {
            if slot.network == Some(atakit_core::workload_manifest::BabyNetwork::Workload) {
                atakit_core::workload_manifest::BabyNetwork::validate_label(instance_id).map_err(
                    |e| BabyOpError::simple(StatusCode::BAD_REQUEST, format!("instance_id: {e}")),
                )?;
            }
            if !is_stable_identifier(instance_id) {
                return Err(BabyOpError::simple(
                    StatusCode::BAD_REQUEST,
                    "instance_id must be a stable identifier",
                ));
            }
        }
        let cpuset = atakit_core::cpu::baby_cpuset(req.cpuset.as_deref(), slot.cpuset.as_deref())
            .map_err(|e| BabyOpError::simple(StatusCode::BAD_REQUEST, e))?;
        let cap_add = validate_baby_cap_grant(&req.cap_add, &slot.allowed_capabilities)
            .map_err(|e| BabyOpError::simple(StatusCode::BAD_REQUEST, e))?;

        let effective_cap = self.effective_cap(policy);
        let writable = slot.lifecycle.rootfs == "writable";

        let (image_id, instance_id, container_name, uid_slot, root_generation) = {
            let mut inner = self.inner.write().await;
            let global_running = inner
                .instances
                .values()
                .filter(|instance| instance.status.is_live())
                .count() as u32
                + inner.starting_instances.len() as u32;
            if run && global_running >= effective_cap {
                return Err(BabyOpError::simple(
                    StatusCode::CONFLICT,
                    "baby-container concurrency limit reached",
                ));
            }
            let slot_running = inner
                .instances
                .values()
                .filter(|instance| instance.slot == req.slot && instance.status.is_live())
                .count() as u32
                + inner
                    .starting_instances
                    .values()
                    .filter(|res| res.slot == req.slot && res.parent_service == caller.service_name)
                    .count() as u32;
            if run && slot_running >= slot.max_instances {
                return Err(BabyOpError::simple(
                    StatusCode::CONFLICT,
                    "baby-container slot limit reached",
                ));
            }

            if writable
                && inner
                    .instances
                    .values()
                    .filter(|instance| {
                        instance.parent_service == caller.service_name && instance.slot == req.slot
                    })
                    .count()
                    >= slot.max_instances as usize
            {
                return Err(BabyOpError::simple(
                    StatusCode::CONFLICT,
                    "baby-container retained slot limit reached",
                ));
            }

            let image_id = match req.image_id.clone() {
                Some(id) => id,
                None if slot.image_selection == "single" => {
                    let matches: Vec<_> = inner
                        .images
                        .values()
                        .filter(|image| {
                            image.slot == req.slot && image.uploaded_by == caller.service_name
                        })
                        .map(|image| image.image_id.clone())
                        .collect();
                    if matches.len() != 1 {
                        return Err(BabyOpError::simple(
                            StatusCode::BAD_REQUEST,
                            "create must name image_id unless exactly one image is staged for a single-image slot",
                        ));
                    }
                    matches[0].clone()
                }
                None => {
                    return Err(BabyOpError::simple(
                        StatusCode::BAD_REQUEST,
                        "image_id is required",
                    ));
                }
            };
            check_baby_image_identity(policy, &image_id)?;
            if !inner.images.contains_key(&BabyImageKey::new(
                &caller.service_name,
                &req.slot,
                &image_id,
            )) {
                return Err(BabyOpError::simple(
                    StatusCode::NOT_FOUND,
                    "image not found for slot",
                ));
            }

            let (seq, instance_id) = loop {
                let Some(seq) = inner.next_instance.checked_add(1) else {
                    return Err(BabyOpError::simple(
                        StatusCode::CONFLICT,
                        "instance sequence exhausted",
                    ));
                };
                inner.next_instance = seq;
                let candidate = req.instance_id.clone().unwrap_or_else(|| {
                    if slot.network == Some(atakit_core::workload_manifest::BabyNetwork::Workload) {
                        format!("baby-{seq}")
                    } else {
                        format!("{}-{seq}", path_key(&req.slot))
                    }
                });
                if req.instance_id.is_some()
                    || (!inner.instances.contains_key(&candidate)
                        && !inner.starting_instances.contains_key(&candidate))
                {
                    break (seq, candidate);
                }
            };
            if inner.instances.contains_key(&instance_id)
                || inner.starting_instances.contains_key(&instance_id)
            {
                return Err(BabyOpError::simple(
                    StatusCode::CONFLICT,
                    "instance_id already exists",
                ));
            }

            let uid_slot_cap = effective_cap as u64;
            let uid_slot = match replacement {
                Some(old) => Some(old.uid_slot)
                    .filter(|id| *id < uid_slot_cap && uid_slot_available(&inner, *id)),
                None => (0..uid_slot_cap).find(|id| uid_slot_available(&inner, *id)),
            };
            let Some(uid_slot) = uid_slot else {
                return Err(BabyOpError::simple(
                    StatusCode::CONFLICT,
                    "baby-container UID/GID slot pool exhausted",
                ));
            };

            let scope_prefix = format!(
                "aemu-{}-{}",
                self.config.runtime_hash,
                path_key(&self.config.workload_name)
            );
            let (root_generation, container_name) = if writable {
                let gen = unique_hex_token();
                let name = format!("{scope_prefix}-baby-{gen}");
                (Some(gen), name)
            } else if replacement.is_some() {
                (
                    None,
                    format!("{scope_prefix}-baby-replacement-{}", unique_hex_token()),
                )
            } else {
                (
                    None,
                    format!(
                        "{scope_prefix}-baby-{}-{}-{seq}",
                        path_key(&caller.service_name),
                        path_key(&req.slot)
                    ),
                )
            };

            inner.starting_instances.insert(
                instance_id.clone(),
                BabyInstanceReservation {
                    slot: req.slot.clone(),
                    parent_service: caller.service_name.clone(),
                    uid_slot,
                },
            );
            (
                image_id,
                instance_id,
                container_name,
                uid_slot,
                root_generation,
            )
        };

        let spec = match self.build_launch_spec(
            policy,
            &caller.service_name,
            &req.slot,
            slot,
            &image_id,
            &instance_id,
            &container_name,
            uid_slot,
            cpuset.clone(),
            cap_add.clone(),
            root_generation.clone(),
        ) {
            Ok(spec) => spec,
            Err(e) => {
                self.inner
                    .write()
                    .await
                    .starting_instances
                    .remove(&instance_id);
                return Err(BabyOpError::simple(StatusCode::INTERNAL_SERVER_ERROR, e));
            }
        };

        let mut record = BabyInstanceRecord {
            cpuset,
            root_generation: root_generation.clone(),
            instance_id: instance_id.clone(),
            slot: req.slot,
            image_id,
            container_id: String::new(),
            container_name,
            parent_service: slot.parent_service.clone(),
            uid_slot,
            cap_add,
            status: BabyInstanceStatus::Stopped,
        };

        if let Some(root_dir) = &spec.writable_root_dir {
            if let Err(e) = std::fs::create_dir_all(root_dir) {
                self.inner
                    .write()
                    .await
                    .starting_instances
                    .remove(&instance_id);
                return Err(BabyOpError::simple(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("create writable root dir: {e}"),
                ));
            }
        }

        if run {
            // Match Portal: during replacement, record `starting` intent before launching
            // so an ambiguous failure reports `outcome: "uncertain"` with `status: "starting"`.
            if replacement.is_some() && root_generation.is_none() {
                record.status = BabyInstanceStatus::Starting;
                record.container_id = record.container_name.clone();
                self.inner
                    .write()
                    .await
                    .instances
                    .insert(instance_id.clone(), record.clone());
            } else if root_generation.is_some() {
                record.status = BabyInstanceStatus::Preparing;
                self.inner
                    .write()
                    .await
                    .instances
                    .insert(instance_id.clone(), record.clone());
            }

            match self.engine.run_container(spec).await {
                Ok(cid) => {
                    record.container_id = cid;
                    record.status = BabyInstanceStatus::Running;
                }
                Err(e) => {
                    let mut inner = self.inner.write().await;
                    if root_generation.is_some() {
                        if let Some(inst) = inner.instances.get_mut(&instance_id) {
                            inst.status = BabyInstanceStatus::RecoveryFailed;
                        }
                    }
                    inner.starting_instances.remove(&instance_id);
                    return Err(BabyOpError::simple(StatusCode::INTERNAL_SERVER_ERROR, e));
                }
            }
        }

        let mut inner = self.inner.write().await;
        inner.starting_instances.remove(&instance_id);
        inner.instances.insert(instance_id, record.clone());
        Ok(record)
    }

    #[allow(clippy::too_many_arguments)]
    fn build_launch_spec(
        &self,
        policy: &BabyWorkloadPolicy,
        service_name: &str,
        slot_name: &str,
        slot: &BabySlotPolicy,
        image_id: &str,
        instance_id: &str,
        container_name: &str,
        uid_slot: u64,
        cpuset: Option<String>,
        cap_add: Vec<String>,
        root_generation: Option<String>,
    ) -> Result<BabyContainerLaunchSpec, String> {
        let mut storage_mounts = Vec::new();
        for storage in slot.storage.values() {
            if storage.baby_permission == "none" {
                continue;
            }
            if let Some((name, size)) = &storage.shared_dir {
                atakit_core::memory::validate_size(*size)?;
                let id = crate::plan::shared_volume(
                    &self.config.runtime_hash,
                    &self.config.workload_name,
                    name,
                    *size,
                );
                storage_mounts.push(BabyStorageMount {
                    host_path: id.into(),
                    container_path: storage.mount_path.clone(),
                    read_only: storage.read_only,
                    shared_size: Some(*size),
                });
                continue;
            }
            if storage.disk.is_empty()
                || storage.disk == "."
                || storage.disk == ".."
                || storage.disk.contains('/')
                || storage.disk.contains('\\')
                || storage.disk.contains('\0')
            {
                return Err(format!(
                    "invalid baby storage disk name {:?}: must be a single path component",
                    storage.disk
                ));
            }
            let mut disk_components = Path::new(&storage.disk).components();
            if !matches!(
                (disk_components.next(), disk_components.next()),
                (Some(std::path::Component::Normal(_)), None)
            ) {
                return Err(format!(
                    "invalid baby storage disk name {:?}: must be a single normal path component",
                    storage.disk
                ));
            }
            reject_storage_symlinks(&self.config.data_dir, &storage.disk)?;
            let disk_root = self.config.data_dir.join(&storage.disk);
            std::fs::create_dir_all(&disk_root)
                .map_err(|e| format!("create baby disk root {}: {e}", disk_root.display()))?;
            let canonical_disk_root = std::fs::canonicalize(&disk_root)
                .map_err(|e| format!("canonicalize baby disk root {}: {e}", disk_root.display()))?;
            let relative = atakit_core::baby_storage::scoped_path(
                Path::new(storage.base_path.trim_start_matches('/')),
                &storage.scope,
                slot_name,
                image_id,
                instance_id,
            )?;
            if relative.is_absolute()
                || relative
                    .components()
                    .any(|c| !matches!(c, std::path::Component::Normal(_)))
            {
                return Err(format!(
                    "baby storage scope {:?} produced non-contained path {:?}",
                    storage.scope,
                    relative.display()
                ));
            }
            let rel_str = relative.to_string_lossy();
            reject_storage_symlinks(&disk_root, &rel_str)?;
            let host_path = disk_root.join(&relative);
            std::fs::create_dir_all(&host_path)
                .map_err(|e| format!("create baby storage dir {}: {e}", host_path.display()))?;
            let canonical_host_path = std::fs::canonicalize(&host_path).map_err(|e| {
                format!("canonicalize baby storage dir {}: {e}", host_path.display())
            })?;
            if !canonical_host_path.starts_with(&canonical_disk_root) {
                return Err(format!(
                    "baby storage path {} escapes disk root {}",
                    canonical_host_path.display(),
                    canonical_disk_root.display()
                ));
            }
            let read_only = storage.read_only || storage.baby_permission == "ro";
            storage_mounts.push(BabyStorageMount {
                host_path: canonical_host_path,
                shared_size: None,
                container_path: storage.mount_path.clone(),
                read_only,
            });
        }

        let mut labels = BTreeMap::new();
        labels.insert("io.atakit.managed".to_string(), "true".to_string());
        labels.insert("io.atakit.kind".to_string(), "baby-container".to_string());
        labels.insert(
            "io.atakit.runtime-hash".to_string(),
            self.config.runtime_hash.clone(),
        );
        labels.insert(
            "io.atakit.workload".to_string(),
            self.config.workload_name.clone(),
        );
        labels.insert(
            "io.atakit.parent-service".to_string(),
            slot.parent_service.clone(),
        );
        labels.insert("io.atakit.baby-slot".to_string(), slot_name.to_string());
        labels.insert(
            "io.atakit.baby-instance".to_string(),
            instance_id.to_string(),
        );
        labels.insert("io.atakit.baby-image-id".to_string(), image_id.to_string());
        labels.insert(
            "io.atakit.baby-image-retention".to_string(),
            slot.lifecycle.image_retention.clone(),
        );
        labels.insert(
            "io.atakit.baby-instance-retention".to_string(),
            slot.lifecycle.instance_retention.clone(),
        );
        labels.insert("io.atakit.baby-uid-slot".to_string(), uid_slot.to_string());
        if let Some(cpuset) = &cpuset {
            labels.insert("io.atakit.baby-cpuset".to_string(), cpuset.clone());
        }
        let writable_root_dir = root_generation.as_ref().map(|gen| {
            labels.insert("io.atakit.baby-root-generation".to_string(), gen.clone());
            self.writable_root_path(service_name, slot_name, gen)
        });

        // Compose names the main container after the launch entry, which may
        // differ from the service name in the measured workload.
        let workload = &self.config.workload_name;
        let parent = if slot.parent_service == policy.workload_name {
            workload
        } else {
            &slot.parent_service
        };
        let parent_container_name = crate::plan::container_name(workload, parent);
        let parent_host_network = policy.host_network_services.contains(&slot.parent_service);
        if slot.network == Some(atakit_core::workload_manifest::BabyNetwork::Workload) {
            if parent_host_network {
                return Err("baby network 'workload' requires a Compose bridge".into());
            }
            atakit_core::workload_manifest::BabyNetwork::validate_label(slot_name)?;
            atakit_core::workload_manifest::BabyNetwork::validate_label(instance_id)?;
        }
        let image_ref = self.scoped_tag(service_name, slot_name, image_id);

        Ok(BabyContainerLaunchSpec {
            container_name: container_name.to_string(),
            image_ref,
            image_id: image_id.to_string(),
            workload_name: self.config.workload_name.clone(),
            runtime_hash: self.config.runtime_hash.clone(),
            parent_service: slot.parent_service.clone(),
            parent_container_name,
            parent_host_network,
            network: slot.network.ok_or("missing baby slot network")?,
            slot_name: slot_name.to_string(),
            instance_id: instance_id.to_string(),
            uid_slot,
            cpuset,
            cap_add,
            gpu: slot.gpu,
            nofile: slot.nofile,
            shm_size: slot.shm_size,
            ip_env: slot.ip_env,
            public_ip: self.config.public_ip.clone(),
            internal_ip: self.config.internal_ip.clone(),
            read_only_rootfs: slot.lifecycle.rootfs != "writable",
            writable_root_dir,
            root_generation,
            restart: slot.lifecycle.restart.clone(),
            image_retention: slot.lifecycle.image_retention.clone(),
            instance_retention: slot.lifecycle.instance_retention.clone(),
            storage_mounts,
            labels,
        })
    }
}

fn check_baby_image_identity(
    policy: &BabyWorkloadPolicy,
    image_id: &str,
) -> Result<(), BabyOpError> {
    if policy
        .workload_image_ids
        .iter()
        .any(|id| id.eq_ignore_ascii_case(image_id))
    {
        return Err(BabyOpError::simple(
            StatusCode::CONFLICT,
            "baby image ID belongs to the workload or a dependency",
        ));
    }
    Ok(())
}

fn check_baby_image_budget(
    images: &HashMap<BabyImageKey, BabyImageRecord>,
    key: &BabyImageKey,
    single: bool,
    unpacked_bytes: u64,
    limit: u64,
    max_retained: usize,
) -> Result<Option<BabyImageKey>, BabyOpError> {
    let retained = images.get(key);
    let mut outgoing = None;
    let mut retained_count = 1usize;
    let mut total = retained.map_or(unpacked_bytes, |image| image.unpacked_bytes);
    for (other, image) in images {
        if other == key {
            continue;
        }
        if single && other.uploaded_by == key.uploaded_by && other.slot == key.slot {
            if retained.is_some() || outgoing.is_some() {
                return Err(BabyOpError::simple(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "multiple retained images for a single slot",
                ));
            }
            outgoing = Some(other.clone());
            continue;
        }
        retained_count += 1;
        total = total.checked_add(image.unpacked_bytes).ok_or_else(|| {
            BabyOpError::simple(
                StatusCode::INSUFFICIENT_STORAGE,
                "baby image budget overflow",
            )
        })?;
    }
    if retained.is_none() && retained_count > max_retained {
        return Err(BabyOpError::simple(
            StatusCode::INSUFFICIENT_STORAGE,
            "baby image count exceeds limit",
        ));
    }
    if total > limit {
        return Err(BabyOpError::simple(
            StatusCode::INSUFFICIENT_STORAGE,
            "baby images exceed image-store-size-mib",
        ));
    }
    Ok(outgoing)
}

fn uid_slot_available(inner: &RegistryInner, candidate: u64) -> bool {
    !inner
        .instances
        .values()
        .any(|instance| instance.uid_slot == candidate)
        && !inner
            .starting_instances
            .values()
            .any(|res| res.uid_slot == candidate)
}

fn unique_hex_token() -> String {
    let bytes = signing::generate_secret_key_bytes();
    hex::encode(&bytes[..16])
}

fn reject_storage_symlinks(root: &Path, relative: &str) -> Result<(), String> {
    let mut path = root.to_path_buf();
    for component in Path::new(relative.trim_start_matches('/')).components() {
        match component {
            std::path::Component::Normal(name) => path.push(name),
            std::path::Component::CurDir => continue,
            _ => return Err("invalid baby storage source path".into()),
        }
        match std::fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(
                    "baby storage access promises require sources without symbolic links".into(),
                );
            }
            Ok(meta) if !meta.is_dir() => {
                return Err("baby storage source is not a directory".into());
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(e) => return Err(e.to_string()),
        }
    }
    Ok(())
}

fn remove_dir_if_exists(path: &Path) -> Result<(), String> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => std::fs::remove_dir_all(path).map_err(|e| e.to_string()),
        Ok(_) => std::fs::remove_file(path).map_err(|e| e.to_string()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stable_identifier_matches_portal_rules() {
        assert!(is_stable_identifier("worker-1"));
        assert!(is_stable_identifier("a_b_0"));
        assert!(!is_stable_identifier(""));
        assert!(!is_stable_identifier("-leading"));
        assert!(!is_stable_identifier("has.dot"));
        assert!(!is_stable_identifier("has/slash"));
        assert!(!is_stable_identifier("has space"));
    }

    #[test]
    fn cap_grant_enforces_global_and_slot_allowlists() {
        let allowed = vec!["CHOWN".to_string(), "SETUID".to_string()];
        assert_eq!(
            validate_baby_cap_grant(&["CHOWN".into(), "SETUID".into(), "CHOWN".into()], &allowed)
                .unwrap(),
            vec!["CHOWN", "SETUID"]
        );
        assert!(validate_baby_cap_grant(&["NET_RAW".into()], &allowed)
            .unwrap_err()
            .contains("unsupported baby-container cap_add"));
        assert!(validate_baby_cap_grant(&["FOWNER".into()], &allowed)
            .unwrap_err()
            .contains("exceeds the manifest grant"));
    }
}
