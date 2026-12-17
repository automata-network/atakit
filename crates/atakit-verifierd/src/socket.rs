//! The containing directory must have a single writer. Other services mount
//! it read-only so they can reconnect when the socket is recreated.
use std::{
    fs, io,
    os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
};
use tokio::net::{UnixListener, UnixStream};

pub(crate) struct SocketFile {
    path: PathBuf,
    dev: u64,
    ino: u64,
}
impl SocketFile {
    fn inspect(path: &Path) -> io::Result<Self> {
        let meta = fs::symlink_metadata(path)?;
        if !meta.file_type().is_socket() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "refusing to replace non-socket",
            ));
        }
        Ok(Self {
            path: path.to_owned(),
            dev: meta.dev(),
            ino: meta.ino(),
        })
    }
    fn remove(&self) -> io::Result<()> {
        let current = fs::symlink_metadata(&self.path)?;
        if current.dev() != self.dev
            || current.ino() != self.ino
            || !current.file_type().is_socket()
        {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "socket path changed",
            ));
        }
        fs::remove_file(&self.path)
    }
}

pub(crate) struct BoundSocket(SocketFile);
impl Drop for BoundSocket {
    fn drop(&mut self) {
        let _ = self.0.remove();
    }
}

pub(crate) async fn bind(path: &Path) -> io::Result<(UnixListener, BoundSocket)> {
    let listener = match UnixListener::bind(path) {
        Ok(l) => l,
        Err(e) if e.kind() == io::ErrorKind::AddrInUse => {
            let existing = SocketFile::inspect(path)?;
            match tokio::time::timeout(std::time::Duration::from_secs(1), UnixStream::connect(path))
                .await
            {
                Ok(Err(err)) if err.kind() == io::ErrorKind::ConnectionRefused => {
                    existing.remove()?
                }
                _ => return Err(e),
            }
            UnixListener::bind(path)?
        }
        Err(e) => return Err(e),
    };
    let guard = BoundSocket(SocketFile::inspect(path)?);
    fs::set_permissions(path, fs::Permissions::from_mode(0o660))?;
    Ok((listener, guard))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn live_stale_and_replaced_paths() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("v.sock");
        let (l, guard) = bind(&path).await.unwrap();
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o660);
        assert!(bind(&path).await.is_err());
        UnixStream::connect(&path).await.unwrap();
        drop(l);
        drop(guard);
        assert!(!path.exists());
        drop(UnixListener::bind(&path).unwrap());
        let (_l, g) = bind(&path).await.unwrap();
        fs::remove_file(&path).unwrap();
        fs::write(&path, b"keep").unwrap();
        drop(g);
        assert!(bind(&path).await.is_err());
        assert_eq!(fs::read(path).unwrap(), b"keep");
    }
}
