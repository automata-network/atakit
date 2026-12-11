//! Standard-library file locking helpers (replacing deprecated `fs2`).
use std::fs::{File, TryLockError};
use std::io;

/// Acquire a non-blocking exclusive advisory lock on `file`.
/// Maps contention to `io::ErrorKind::WouldBlock`.
pub fn try_lock_exclusive(file: &File) -> io::Result<()> {
    match file.try_lock() {
        Ok(()) => Ok(()),
        Err(TryLockError::WouldBlock) => Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "lock already held by another process",
        )),
        Err(TryLockError::Error(err)) => Err(err),
    }
}
