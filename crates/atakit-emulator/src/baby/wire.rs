//! Portal wire types for `/baby-container/*` socket endpoints.
//!
//! Field names, serde rules, and error payloads match Portal's
//! portal workload wire-format implementation.

use std::fmt;

use serde::{Deserialize, Serialize};

/// Standard JSON error payload returned by all Portal workload socket routes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WorkloadErrorResponse {
    pub error: String,
}

/// Lifecycle status of a baby-container instance.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum BabyInstanceStatus {
    Running,
    Stopped,
    Starting,
    Preparing,
    Recovering,
    RecoveryFailed,
    Deleting,
}

impl BabyInstanceStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Stopped => "stopped",
            Self::Starting => "starting",
            Self::Preparing => "preparing",
            Self::Recovering => "recovering",
            Self::RecoveryFailed => "recovery_failed",
            Self::Deleting => "deleting",
        }
    }

    /// Portal counts every non-`stopped` status as consuming a live concurrency slot.
    pub const fn is_live(self) -> bool {
        !matches!(self, Self::Stopped)
    }
}

impl fmt::Display for BabyInstanceStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Metadata for a staged baby-container image.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BabyImageRecord {
    #[serde(default, skip_serializing)]
    pub unpacked_bytes: u64,
    pub image_id: String,
    pub slot: String,
    pub uploaded_by: String,
    pub retention: String,
}

/// Metadata for a baby-container instance.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BabyInstanceRecord {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpuset: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_generation: Option<String>,
    pub instance_id: String,
    pub slot: String,
    pub image_id: String,
    pub container_id: String,
    pub container_name: String,
    pub parent_service: String,
    pub uid_slot: u64,
    #[serde(default)]
    pub cap_add: Vec<String>,
    pub status: BabyInstanceStatus,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BabyImageUploadQuery {
    pub slot: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BabyImageListQuery {
    pub slot: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BabyImageRemoveRequest {
    pub image_id: String,
    #[serde(default)]
    pub slot: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateBabyRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpuset: Option<String>,
    pub slot: String,
    #[serde(default)]
    pub image_id: Option<String>,
    #[serde(default)]
    pub instance_id: Option<String>,
    #[serde(default, rename = "cap-add", alias = "cap_add")]
    pub cap_add: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BabyInstanceRequest {
    pub instance_id: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BabyLogsQuery {
    pub instance_id: String,
    pub max_bytes: Option<usize>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BabyReplaceQuery {
    pub slot: String,
    pub instance_id: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BabyReplaceAllQuery {
    pub slot: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BabyImageUploadResponse {
    pub image_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BabyImageListResponse {
    pub images: Vec<BabyImageRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BabyCreateResponse {
    pub instance: BabyInstanceRecord,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BabyListResponse {
    pub images: Vec<BabyImageRecord>,
    pub instances: Vec<BabyInstanceRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BabyLogsResponse {
    pub logs: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BabyReplaceResponse {
    pub image_id: String,
    pub instance: Option<BabyInstanceRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BabyReplaceAllResponse {
    pub image_id: String,
    pub instances: Vec<BabyInstanceRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReplaceResultItem {
    pub instance_id: String,
    pub outcome: String,
    pub instance: Option<BabyInstanceRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReplaceFailureResponse {
    pub error: String,
    pub failed_step: String,
    pub image_id: String,
    pub image_published: bool,
    pub results: Vec<ReplaceResultItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SingleImageConflictResponse {
    pub error: String,
    pub blocking_instances: Vec<String>,
}
