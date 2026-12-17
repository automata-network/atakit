pub mod baby_storage;
mod env;
mod measurement_variant;
mod progress;
mod refs;
pub mod tee_attributes;

pub use env::{restrict_to_owner, Env, LegacyImageStore};
pub use measurement_variant::*;
pub use progress::{NullReporter, ProgressHandle, ProgressReporter};
pub use refs::{is_canonical_id, is_valid_ref_name, is_valid_ref_version};

/// Archive compression format for `.atawl` and `.atabi` files.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveCompression {
    /// Zstandard (default). Faster compression and decompression than gzip.
    #[default]
    Zstd,
    /// Gzip. Legacy format for backwards compatibility.
    Gz,
}

pub mod readiness;
pub mod storage_access;

pub mod cpu;
pub mod cpu_config;
pub mod disk_config;
pub mod gpu;
pub mod memory;
pub mod nofile;
pub mod runtime_config;
pub mod unmeasured_data;
pub mod workload_manifest;

/// keccak256(abi.encode(keccak256(domain), keccak256(leaf DER))).
/// Used only for plain SEV with a Google-certified attestation key.
pub fn gcp_sev_ak_leaf_commitment(leaf_der: &[u8]) -> [u8; 32] {
    use sha3::{Digest, Keccak256};
    Keccak256::new()
        .chain_update(Keccak256::digest(b"CVM_GCP_SEV_AK_CERT_V1"))
        .chain_update(Keccak256::digest(leaf_der))
        .finalize()
        .into()
}
