//! Portal `/baby-container/*` socket endpoints for `atakit-emulator`.

pub mod engine;
pub mod handlers;
pub mod registry;
pub mod wire;

pub use engine::{
    build_cli_run_args, path_key, scoped_image_tag, truncate_logs_tail, validate_baby_archive,
    ArchiveLayerUsage, BabyContainerLaunchSpec, BabyEngine, BabyLogsOutput, BabyStorageMount,
    BoxFuture, CliBabyEngine, ContainerRunState, DiscoveredBabyContainer, MockBabyEngine, MockStep,
    ValidatedBabyArchive, DEFAULT_MAX_IMAGE_UNPACKED_BYTES, DEFAULT_MAX_IMAGE_UPLOAD_BYTES,
};
pub use handlers::{routes, BabyServiceState, MAX_BABY_CONTROL_BODY_BYTES};
pub use registry::{
    is_stable_identifier, validate_baby_cap_grant, BabyCaller, BabyOpError, BabyRegistry,
    BabyRegistryConfig, BabySlotLifecycle, BabySlotPolicy, BabySlotStorage, BabyWorkloadPolicy,
    CleanupSummary, ReplaceOutcome, DEFAULT_LOGS_MAX_BYTES, DEFAULT_MAX_CONCURRENT_BABIES,
    DEFAULT_MAX_IMAGE_STORE_BYTES, DEFAULT_MAX_RETAINED_IMAGES, MAX_LOGS_MAX_BYTES,
};
pub use wire::{
    BabyCreateResponse, BabyImageListQuery, BabyImageListResponse, BabyImageRecord,
    BabyImageRemoveRequest, BabyImageUploadQuery, BabyImageUploadResponse, BabyInstanceRecord,
    BabyInstanceRequest, BabyInstanceStatus, BabyListResponse, BabyLogsQuery, BabyLogsResponse,
    BabyReplaceAllQuery, BabyReplaceAllResponse, BabyReplaceQuery, BabyReplaceResponse,
    CreateBabyRequest, ReplaceFailureResponse, ReplaceResultItem, SingleImageConflictResponse,
    WorkloadErrorResponse,
};
