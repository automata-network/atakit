//! Compatibility facade re-exporting daemon and checkpoint primitives.

pub use crate::checkpoint::{
    has_ownership_marker, validate_checkpoint, write_ownership_marker, BackendCheckpoint,
    Checkpoint, PreparedLaunch, CHECKPOINT_VERSION, OWNERSHIP_MARKER,
};
pub(crate) use crate::daemon::write_private_bytes;
pub use crate::daemon::{
    control, control_with_payload, engine, private_dir, recover_stale_socket, run_foreground,
    run_foreground_with_startup_lock, write_private, OwnedSocket, SocketOwnership,
};
pub use crate::session::LaunchSecrets;
