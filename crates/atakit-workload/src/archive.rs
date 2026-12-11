use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};

use atakit_core::{ArchiveCompression, ProgressHandle};
use sha2::{Digest, Sha256};

use crate::data::{logical_data_path_rel, validate_logical_data_path};
use crate::manifest::Manifest;
use crate::WorkloadError;

/// Maximum number of tar entries accepted when extracting a `.atawl` archive.
pub const MAX_EXTRACT_ENTRIES: usize = 10_000;

/// Maximum total unpacked bytes accepted when extracting a `.atawl` archive (16 GiB).
pub const MAX_EXTRACT_BYTES: u64 = 16 * 1024 * 1024 * 1024;

/// Staging directory layout for a workload archive.
pub struct StagingDir {
    pub root: PathBuf,         // staging/{name}
    pub images_dir: PathBuf,   // staging/{name}/images
    pub measured_dir: PathBuf, // staging/{name}/measured-data
}

impl StagingDir {
    /// Create the staging directory structure inside `temp_dir`.
    pub fn create(temp_dir: &Path, name: &str) -> Result<Self, WorkloadError> {
        let root = temp_dir.join(name);
        let images_dir = root.join("images");
        let measured_dir = root.join("measured-data");

        std::fs::create_dir_all(&images_dir).map_err(|e| WorkloadError::CreateDir {
            path: images_dir.clone(),
            source: e,
        })?;
        // measured-data dir is created on demand when there are files to stage

        Ok(Self {
            root,
            images_dir,
            measured_dir,
        })
    }

    /// Copy measured-data files from source into the staging directory.
    ///
    /// Preserves directory structure relative to `measured_data_root`.
    /// Returns the number of files copied.
    pub fn stage_measured_data(
        &self,
        paths: &[String],
        measured_data_root: &Path,
    ) -> Result<usize, WorkloadError> {
        let mut count = 0;
        for p in paths {
            validate_logical_data_path(p, "package measured-data")?;
            let rel = logical_data_path_rel(p);
            let src = measured_data_root.join(&rel);
            let dest = self.measured_dir.join(rel);
            count += copy_recursive(&src, &dest)?;
        }
        Ok(count)
    }

    /// Copy or link a pre-existing image tar file into `images/`.
    pub fn stage_image_file(&self, src: &Path, tar_name: &str) -> Result<(), WorkloadError> {
        let dest = self.images_dir.join(tar_name);
        copy_file(src, &dest)
    }

    /// Path where a container engine should save an image tar.
    pub fn image_tar_path(&self, tar_name: &str) -> PathBuf {
        self.images_dir.join(tar_name)
    }

    /// Write manifest.json to the staging directory.
    pub fn write_manifest(&self, content: &str) -> Result<(), WorkloadError> {
        let path = self.root.join("manifest.json");
        std::fs::write(&path, content).map_err(|e| WorkloadError::WriteFile { path, source: e })
    }
}

/// Create a `.atawl` archive from the staging directory.
///
/// The archive contains a single top-level directory named after the workload.
/// All compression options produce zstd, the format accepted by the portal.
/// The compression argument is retained for source compatibility.
/// Returns the path to the created archive.
pub fn create_archive(
    staging_root: &Path,
    workload_name: &str,
    workload_version: &str,
    output_dir: &Path,
    progress: &dyn ProgressHandle,
    _compression: ArchiveCompression,
) -> Result<PathBuf, WorkloadError> {
    let archive_path = output_dir.join(format!("{workload_name}-{workload_version}.atawl"));
    let file = std::fs::File::create(&archive_path).map_err(|e| WorkloadError::WriteFile {
        path: archive_path.clone(),
        source: e,
    })?;

    let enc = zstd::Encoder::new(file, 0).map_err(WorkloadError::Io)?;
    let counting = ProgressWriter {
        inner: enc,
        progress,
    };
    let mut tar = tar::Builder::new(counting);
    append_dir_deterministic(&mut tar, staging_root, Path::new(workload_name))?;
    tar.into_inner()
        .map_err(WorkloadError::Io)?
        .inner
        .finish()
        .map_err(WorkloadError::Io)?;

    Ok(archive_path)
}

/// Open an archive reader with auto-detected decompression (zstd or gzip).
pub(crate) fn open_decoder<'a, R>(
    mut reader: R,
) -> Result<Box<dyn std::io::Read + 'a>, WorkloadError>
where
    R: std::io::Read + 'a,
{
    use std::io::Read;

    let mut magic = [0u8; 4];
    reader.read_exact(&mut magic).map_err(WorkloadError::Io)?;
    let reader = std::io::Cursor::new(magic).chain(reader);

    if magic[..2] == [0x1F, 0x8B] {
        Ok(Box::new(flate2::read::GzDecoder::new(reader)))
    } else if magic == [0x28, 0xB5, 0x2F, 0xFD] {
        Ok(Box::new(
            zstd::Decoder::new(reader).map_err(WorkloadError::Io)?,
        ))
    } else {
        Err(WorkloadError::Validation(
            "unrecognized archive compression (expected zstd or gzip)".into(),
        ))
    }
}

/// Extract and verify a `.atawl` workload archive into `dest`.
///
/// A `.atawl` archive contains a single top-level directory named after
/// `manifest.meta.name`. This function strips that single `<meta.name>/`
/// prefix so files land directly at `dest/<relative>` (for example
/// `dest/manifest.json`, `dest/images/<service>.tar`, and
/// `dest/measured-data/...`), matching `manifest.hashes` keys and Portal's
/// deployed workload layout.
///
/// Validation is performed in a temporary directory inside `dest` before any
/// files are moved into place:
/// - Auto-detects zstd or gzip compression (matching `inspect_workload_archive_reader`).
/// - Enforces bounded entry count ([`MAX_EXTRACT_ENTRIES`]) and total unpacked
///   bytes ([`MAX_EXTRACT_BYTES`]).
/// - Allows only regular files and directories (rejecting symlinks, hardlinks,
///   FIFOs, devices, absolute paths, `..`, and duplicate paths).
/// - Requires a single top-level directory matching `manifest.meta.name`.
/// - Validates `manifest.json` via [`crate::inspect::inspect_manifest_json`].
/// - Verifies every entry in `manifest.hashes` against the extracted file's
///   SHA-256 digest and rejects missing files, mismatched hashes, or unexpected
///   extra files not accounted for in `manifest.hashes`.
pub fn extract_archive<R: std::io::Read>(
    reader: R,
    dest: &Path,
) -> Result<Manifest, WorkloadError> {
    extract_archive_with_limits(reader, dest, MAX_EXTRACT_ENTRIES, MAX_EXTRACT_BYTES)
}

fn extract_archive_with_limits<R: std::io::Read>(
    reader: R,
    dest: &Path,
    max_entries: usize,
    max_bytes: u64,
) -> Result<Manifest, WorkloadError> {
    std::fs::create_dir_all(dest).map_err(|e| WorkloadError::CreateDir {
        path: dest.to_path_buf(),
        source: e,
    })?;

    let staging = tempfile::Builder::new()
        .prefix(".atawl-extract-")
        .tempdir_in(dest)
        .map_err(WorkloadError::Io)?;

    let decoder = open_decoder(reader)?;
    let mut archive = tar::Archive::new(decoder);

    let mut entry_count: usize = 0;
    let mut total_bytes: u64 = 0;
    let mut archive_root: Option<String> = None;
    let mut seen_paths: BTreeSet<PathBuf> = BTreeSet::new();
    let mut manifest_raw: Option<String> = None;
    let mut manifest_toml = false;
    let mut extracted_hashes: BTreeMap<String, String> = BTreeMap::new();

    for entry in archive.entries().map_err(WorkloadError::Io)? {
        entry_count += 1;
        if entry_count > max_entries {
            return Err(WorkloadError::Validation(format!(
                "workload archive exceeds maximum entry count of {max_entries}"
            )));
        }

        let mut entry = entry.map_err(WorkloadError::Io)?;
        let raw_path = entry.path().map_err(WorkloadError::Io)?;
        let path = normalize_extract_path(&raw_path)?;
        if !seen_paths.insert(path.clone()) {
            return Err(WorkloadError::Validation(format!(
                "workload archive contains duplicate path {}",
                path.display()
            )));
        }

        let mut components = path.components();
        let root = components
            .next()
            .and_then(|component| match component {
                Component::Normal(value) => value.to_str(),
                _ => None,
            })
            .ok_or_else(|| {
                WorkloadError::Validation(
                    "workload archive top-level directory name is not valid UTF-8".into(),
                )
            })?;
        match archive_root.as_deref() {
            Some(expected) if expected != root => {
                return Err(WorkloadError::Validation(format!(
                    "workload archive must contain exactly one top-level directory; found {expected:?} and {root:?}"
                )));
            }
            None => archive_root = Some(root.to_string()),
            Some(_) => {}
        }

        let entry_type = entry.header().entry_type();
        let is_top_level = components.next().is_none();
        if is_top_level && !entry_type.is_dir() {
            return Err(WorkloadError::Validation(
                "workload archive top-level entry is not a directory".into(),
            ));
        }

        if !entry_type.is_file() && !entry_type.is_dir() {
            return Err(WorkloadError::Validation(format!(
                "workload archive path {} has an unsupported type; only regular files and directories are allowed",
                path.display()
            )));
        }

        let rel = path
            .strip_prefix(root)
            .expect("path starts with its first component");
        if rel.as_os_str().is_empty() {
            continue;
        }

        let target = staging.path().join(rel);
        if entry_type.is_dir() {
            std::fs::create_dir_all(&target).map_err(|e| WorkloadError::CreateDir {
                path: target.clone(),
                source: e,
            })?;
            continue;
        }

        let rel_key = rel
            .components()
            .map(|c| {
                c.as_os_str().to_str().ok_or_else(|| {
                    WorkloadError::Validation(format!(
                        "workload archive path {} is not valid UTF-8",
                        path.display()
                    ))
                })
            })
            .collect::<Result<Vec<_>, _>>()?
            .join("/");

        let declared_size = entry.header().size().map_err(WorkloadError::Io)?;
        if declared_size > max_bytes.saturating_sub(total_bytes) {
            return Err(WorkloadError::Validation(format!(
                "workload archive exceeds maximum unpacked size of {max_bytes} bytes"
            )));
        }
        let is_manifest_json = rel_key == "manifest.json";
        if is_manifest_json && declared_size > atakit_core::unmeasured_data::MAX_MANIFEST as u64 {
            return Err(WorkloadError::Validation(format!(
                "workload archive manifest.json exceeds maximum size of {} bytes",
                atakit_core::unmeasured_data::MAX_MANIFEST
            )));
        }

        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent).map_err(|e| WorkloadError::CreateDir {
                path: parent.to_path_buf(),
                source: e,
            })?;
        }

        let mut out = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&target)
            .map_err(|e| WorkloadError::WriteFile {
                path: target.clone(),
                source: e,
            })?;

        let mut hasher = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        let mut file_bytes: u64 = 0;
        loop {
            let n = entry.read(&mut buf).map_err(WorkloadError::Io)?;
            if n == 0 {
                break;
            }
            total_bytes = total_bytes.checked_add(n as u64).ok_or_else(|| {
                WorkloadError::Validation("workload archive unpacked size overflow".into())
            })?;
            if total_bytes > max_bytes {
                return Err(WorkloadError::Validation(format!(
                    "workload archive exceeds maximum unpacked size of {max_bytes} bytes"
                )));
            }
            file_bytes += n as u64;
            if is_manifest_json && file_bytes > atakit_core::unmeasured_data::MAX_MANIFEST as u64 {
                return Err(WorkloadError::Validation(format!(
                    "workload archive manifest.json exceeds maximum size of {} bytes",
                    atakit_core::unmeasured_data::MAX_MANIFEST
                )));
            }
            hasher.update(&buf[..n]);
            out.write_all(&buf[..n])
                .map_err(|e| WorkloadError::WriteFile {
                    path: target.clone(),
                    source: e,
                })?;
        }
        out.flush().map_err(|e| WorkloadError::WriteFile {
            path: target.clone(),
            source: e,
        })?;
        drop(out);

        if is_manifest_json {
            let content =
                std::fs::read_to_string(&target).map_err(|e| WorkloadError::ReadFile {
                    path: target.clone(),
                    source: e,
                })?;
            manifest_raw = Some(content);
        } else if rel_key == "manifest.toml" {
            manifest_toml = true;
        } else {
            extracted_hashes.insert(rel_key, format!("sha256:{:x}", hasher.finalize()));
        }
    }

    let raw = match manifest_raw {
        Some(raw) => raw,
        None if manifest_toml => {
            return Err(WorkloadError::Validation(format!(
                "archive contains a format-1 manifest.toml, which records no publisher and so cannot yield a publisher-qualified identifier; rebuild it from its source with `atakit workload build <workload-directory>` to create manifest format {}",
                crate::FORMAT_VERSION
            )));
        }
        None => {
            return Err(WorkloadError::Validation(
                "neither manifest.json nor manifest.toml found in archive".into(),
            ));
        }
    };

    let inspected = crate::inspect::inspect_manifest_json(raw)?;
    let manifest = inspected.manifest;
    let archive_root = archive_root
        .ok_or_else(|| WorkloadError::Validation("workload archive is empty".into()))?;
    if manifest.meta.name != archive_root {
        return Err(WorkloadError::Validation(format!(
            "workload archive directory {archive_root:?} does not match manifest name {:?}",
            manifest.meta.name
        )));
    }

    // Verify every [hashes] entry against the extracted files (matching Portal's verification.rs).
    for (rel_path, expected_prefixed) in &manifest.hashes {
        let expected_hex = parse_sha256_hash(expected_prefixed)
            .map_err(|msg| WorkloadError::Validation(format!("hash for '{rel_path}': {msg}")))?;
        validate_manifest_hash_path(rel_path)?;

        let Some(actual_prefixed) = extracted_hashes.get(rel_path) else {
            return Err(WorkloadError::Validation(format!(
                "manifest hash entry '{rel_path}' is missing from archive"
            )));
        };
        let actual_hex = actual_prefixed
            .strip_prefix("sha256:")
            .expect("extracted hash always starts with sha256:");
        if actual_hex != expected_hex {
            return Err(WorkloadError::Validation(format!(
                "hash mismatch for {rel_path}"
            )));
        }
    }

    // Reject unexpected extra regular files not accounted for in manifest.hashes.
    for rel_path in extracted_hashes.keys() {
        if !manifest.hashes.contains_key(rel_path) {
            return Err(WorkloadError::Validation(format!(
                "workload archive contains unexpected unmeasured file '{rel_path}'"
            )));
        }
    }

    // Move validated contents from the staging directory into `dest`.
    for child in std::fs::read_dir(staging.path()).map_err(WorkloadError::Io)? {
        let child = child.map_err(WorkloadError::Io)?;
        let target = dest.join(child.file_name());
        if target.exists() {
            if target.is_dir() {
                std::fs::remove_dir_all(&target).map_err(WorkloadError::Io)?;
            } else {
                std::fs::remove_file(&target).map_err(WorkloadError::Io)?;
            }
        }
        std::fs::rename(child.path(), &target).map_err(WorkloadError::Io)?;
    }

    Ok(manifest)
}

fn normalize_extract_path(path: &Path) -> Result<PathBuf, WorkloadError> {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Normal(value) => normalized.push(value),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(WorkloadError::Validation(format!(
                    "workload archive contains unsafe path {}",
                    path.display()
                )));
            }
        }
    }
    if normalized.as_os_str().is_empty() {
        return Err(WorkloadError::Validation(
            "workload archive contains an empty path".into(),
        ));
    }
    Ok(normalized)
}

fn parse_sha256_hash(value: &str) -> Result<&str, String> {
    let (algo, hex) = value
        .split_once(':')
        .ok_or_else(|| format!("invalid hash format (missing algorithm prefix): {value}"))?;
    match algo {
        "sha256" => {
            if hex.len() != 64 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
                return Err(format!("invalid sha256 digest: {value}"));
            }
            Ok(hex)
        }
        _ => Err(format!("unsupported hash algorithm: {algo}")),
    }
}

fn validate_manifest_hash_path(rel_path: &str) -> Result<(), WorkloadError> {
    if rel_path.is_empty() || rel_path.starts_with('/') {
        return Err(WorkloadError::Validation(format!(
            "invalid manifest hash path '{rel_path}'"
        )));
    }
    let path = Path::new(rel_path);
    let mut parts = Vec::new();
    for component in path.components() {
        match component {
            Component::Normal(value) => {
                let s = value.to_str().ok_or_else(|| {
                    WorkloadError::Validation(format!("invalid manifest hash path '{rel_path}'"))
                })?;
                parts.push(s);
            }
            _ => {
                return Err(WorkloadError::Validation(format!(
                    "invalid manifest hash path '{rel_path}'"
                )));
            }
        }
    }
    if parts.is_empty() || parts.join("/") != rel_path {
        return Err(WorkloadError::Validation(format!(
            "invalid manifest hash path '{rel_path}'"
        )));
    }
    Ok(())
}

/// Recursively sum file sizes in a directory. Returns 0 if it doesn't exist.
pub fn dir_size(path: &Path) -> u64 {
    fn walk(path: &Path) -> u64 {
        let Ok(entries) = std::fs::read_dir(path) else {
            return 0;
        };
        let mut total = 0;
        for entry in entries.flatten() {
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if meta.is_file() {
                total += meta.len();
            } else if meta.is_dir() {
                total += walk(&entry.path());
            }
        }
        total
    }
    walk(path)
}

/// Writer wrapper that reports bytes written to a progress handle.
struct ProgressWriter<'a, W> {
    inner: W,
    progress: &'a dyn ProgressHandle,
}

impl<W: io::Write> io::Write for ProgressWriter<'_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.progress.inc(n as u64);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Recursively append a directory tree to a tar archive with deterministic metadata.
///
/// Sorts entries, sets mtime=0, uid=0, gid=0, and normalises permissions
/// (0o755 for directories, 0o644 for files).
fn append_dir_deterministic<W: std::io::Write>(
    tar: &mut tar::Builder<W>,
    src_dir: &Path,
    archive_prefix: &Path,
) -> Result<(), WorkloadError> {
    // Add the directory entry itself
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(tar::EntryType::Directory);
    header.set_size(0);
    header.set_mtime(0);
    header.set_uid(0);
    header.set_gid(0);
    header.set_mode(0o755);
    header.set_cksum();
    let dir_path = format!("{}/", archive_prefix.display());
    tar.append_data(&mut header, &dir_path, std::io::empty())
        .map_err(WorkloadError::Io)?;

    let mut entries: Vec<_> = std::fs::read_dir(src_dir)
        .map_err(WorkloadError::Io)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(WorkloadError::Io)?;
    // Sort files before directories (so manifest.json precedes images/),
    // then alphabetically within each group.
    entries.sort_by(|a, b| {
        let a_is_dir = a.file_type().map(|ft| ft.is_dir()).unwrap_or(false);
        let b_is_dir = b.file_type().map(|ft| ft.is_dir()).unwrap_or(false);
        a_is_dir
            .cmp(&b_is_dir)
            .then_with(|| a.file_name().cmp(&b.file_name()))
    });

    for entry in entries {
        let child_src = entry.path();
        let child_name = child_src.file_name().expect("entry has a filename");
        let child_archive = archive_prefix.join(child_name);
        let ft = entry.file_type().map_err(WorkloadError::Io)?;

        if ft.is_dir() {
            append_dir_deterministic(tar, &child_src, &child_archive)?;
        } else if ft.is_file() {
            let metadata = std::fs::metadata(&child_src).map_err(WorkloadError::Io)?;
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Regular);
            header.set_size(metadata.len());
            header.set_mtime(0);
            header.set_uid(0);
            header.set_gid(0);
            header.set_mode(0o644);
            header.set_cksum();
            let file = std::fs::File::open(&child_src).map_err(WorkloadError::Io)?;
            tar.append_data(&mut header, &child_archive, file)
                .map_err(WorkloadError::Io)?;
        }
    }

    Ok(())
}

/// Determine the tar filename for a service's image.
pub fn image_tar_name(service_name: &str) -> String {
    format!("{service_name}.tar")
}

// ── helpers ──────────────────────────────────────────────────

fn copy_file(src: &Path, dest: &Path) -> Result<(), WorkloadError> {
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent).map_err(|e| WorkloadError::CreateDir {
            path: parent.to_path_buf(),
            source: e,
        })?;
    }
    std::fs::copy(src, dest).map_err(|e| WorkloadError::CopyFile {
        from: src.to_path_buf(),
        to: dest.to_path_buf(),
        source: e,
    })?;
    Ok(())
}

/// Copy a file or directory recursively. Returns the number of files copied.
fn copy_recursive(src: &Path, dest: &Path) -> Result<usize, WorkloadError> {
    let file_type = std::fs::symlink_metadata(src)
        .map_err(WorkloadError::Io)?
        .file_type();

    if file_type.is_symlink() {
        // Reject symlinks to avoid traversing or copying paths outside the workload.
        let err = io::Error::other(format!(
            "symlinks are not allowed in measured data: {}",
            src.display()
        ));
        return Err(WorkloadError::Io(err));
    }

    if file_type.is_file() {
        copy_file(src, dest)?;
        return Ok(1);
    }

    if file_type.is_dir() {
        std::fs::create_dir_all(dest).map_err(|e| WorkloadError::CreateDir {
            path: dest.to_path_buf(),
            source: e,
        })?;

        let mut count = 0;
        let mut entries: Vec<_> = std::fs::read_dir(src)
            .map_err(WorkloadError::Io)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(WorkloadError::Io)?;
        entries.sort_by_key(|e| e.file_name());

        for entry in entries {
            let child_src = entry.path();
            let child_name = child_src.file_name().expect("entry has a filename");
            let child_dest = dest.join(child_name);
            count += copy_recursive(&child_src, &child_dest)?;
        }
        return Ok(count);
    }

    Ok(0)
}

#[cfg(test)]
mod tests {
    use atakit_core::ProgressReporter;

    use super::*;

    #[test]
    fn staging_dir_creates_structure() {
        let tmp = tempfile::tempdir().unwrap();
        let staging = StagingDir::create(tmp.path(), "my-app").unwrap();
        assert!(staging.images_dir.is_dir());
        assert!(staging.root.is_dir());
    }

    #[test]
    fn stage_measured_data_copies_files() {
        let tmp = tempfile::tempdir().unwrap();
        let measured_root = tmp.path().join("measured-data");
        std::fs::create_dir_all(measured_root.join("config")).unwrap();
        std::fs::write(measured_root.join("config/hello"), "world").unwrap();

        let staging_tmp = tempfile::tempdir().unwrap();
        let staging = StagingDir::create(staging_tmp.path(), "test").unwrap();

        let count = staging
            .stage_measured_data(&["/config/hello".into()], &measured_root)
            .unwrap();
        assert_eq!(count, 1);
        assert!(staging.measured_dir.join("config/hello").exists());
    }

    #[test]
    fn create_archive_produces_file() {
        let tmp = tempfile::tempdir().unwrap();
        let staging = StagingDir::create(tmp.path(), "test-app").unwrap();
        std::fs::write(staging.root.join("manifest.json"), "{\"meta\":{}}").unwrap();
        std::fs::write(staging.images_dir.join("test-app.tar"), "fake tar").unwrap();

        let out_dir = tempfile::tempdir().unwrap();
        let null = atakit_core::NullReporter;
        let handle = null.create("test", 0);
        let archive = create_archive(
            &staging.root,
            "test-app",
            "0.1.0",
            out_dir.path(),
            handle.as_ref(),
            ArchiveCompression::default(),
        )
        .unwrap();
        assert!(archive.exists());
        assert!(archive.to_string_lossy().ends_with("test-app-0.1.0.atawl"));
    }

    #[test]
    fn image_tar_name_format() {
        assert_eq!(image_tar_name("my-app"), "my-app.tar");
        assert_eq!(image_tar_name("redis"), "redis.tar");
    }

    fn manifest_json_with_hashes(name: &str, hashes: &[(&str, &[u8])]) -> String {
        let mut map = serde_json::Map::new();
        for (rel, bytes) in hashes {
            map.insert(
                (*rel).to_string(),
                serde_json::Value::String(format!("sha256:{:x}", Sha256::digest(bytes))),
            );
        }
        serde_json::json!({
            "meta": {
                "format": 11,
                "publisher": "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "name": name,
                "version": "v0.0.1"
            },
            "config": {
                "image": format!("{name}:v0.0.1"),
                "base-image-mode": "blacklist",
                "base-image": [],
                "ports": [],
                "depends_on": [],
                "restart": "no",
                "command": null,
                "entrypoint": null,
                "session-ttl": 0,
                "atakit-portal": false,
                "gid-group": name,
                "measured-data": false,
                "unmeasured-data": false,
                "environment": {},
                "storage": {},
                "dependencies": null,
                "firewall-ports": [],
                "baby-container": null,
                "boot-disk-size": null,
                "cap-add": [],
                "cap-drop": [],
                "logging": {
                    "driver": "k8s-file",
                    "options": {"max-file": "5", "max-size": "50m"},
                    "log-readers": []
                },
                "workload-logs": false
            },
            "disks": {},
            "hashes": map
        })
        .to_string()
    }

    fn build_zstd_tar(entries: &[(&str, tar::EntryType, &[u8])]) -> Vec<u8> {
        let encoder = zstd::Encoder::new(Vec::new(), 0).unwrap();
        let mut tar = tar::Builder::new(encoder);
        for (path, entry_type, contents) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(*entry_type);
            header.set_mode(if entry_type.is_dir() { 0o755 } else { 0o644 });
            header.set_size(if entry_type.is_file() {
                contents.len() as u64
            } else {
                0
            });
            if entry_type.is_symlink() || entry_type.is_hard_link() {
                header.set_link_name(".").unwrap();
            }
            header.set_cksum();
            tar.append_data(&mut header, path, io::Cursor::new(*contents))
                .unwrap();
        }
        tar.into_inner().unwrap().finish().unwrap()
    }

    fn build_zstd_tar_raw_path(
        raw_path: &[u8],
        entry_type: tar::EntryType,
        data: &[u8],
    ) -> Vec<u8> {
        let mut encoder = zstd::Encoder::new(Vec::new(), 0).unwrap();
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(entry_type);
        header.set_mode(0o644);
        header.set_size(data.len() as u64);
        header.as_old_mut().name[..raw_path.len()].copy_from_slice(raw_path);
        header.set_cksum();
        encoder.write_all(header.as_bytes()).unwrap();
        encoder.write_all(data).unwrap();
        let rem = data.len() % 512;
        if rem != 0 {
            encoder.write_all(&vec![0u8; 512 - rem]).unwrap();
        }
        encoder.write_all(&[0u8; 1024]).unwrap();
        encoder.finish().unwrap()
    }

    #[test]
    fn extract_archive_valid_zstd_and_gzip() {
        let image_bytes = b"fake-image-tar-payload";
        let config_bytes = b"key=value\n";
        let manifest_str = manifest_json_with_hashes(
            "demo",
            &[
                ("images/demo.tar", image_bytes),
                ("measured-data/conf/app.env", config_bytes),
            ],
        );

        let entries = [
            ("demo/", tar::EntryType::Directory, &b""[..]),
            (
                "demo/manifest.json",
                tar::EntryType::Regular,
                manifest_str.as_bytes(),
            ),
            ("demo/images/", tar::EntryType::Directory, &b""[..]),
            ("demo/images/demo.tar", tar::EntryType::Regular, image_bytes),
            ("demo/measured-data/", tar::EntryType::Directory, &b""[..]),
            (
                "demo/measured-data/conf/",
                tar::EntryType::Directory,
                &b""[..],
            ),
            (
                "demo/measured-data/conf/app.env",
                tar::EntryType::Regular,
                config_bytes,
            ),
        ];

        // zstd
        let zstd_bytes = build_zstd_tar(&entries);
        let dest = tempfile::tempdir().unwrap();
        let manifest = extract_archive(io::Cursor::new(&zstd_bytes), dest.path()).unwrap();
        assert_eq!(manifest.meta.name, "demo");
        assert_eq!(
            std::fs::read(dest.path().join("images/demo.tar")).unwrap(),
            image_bytes
        );
        assert_eq!(
            std::fs::read(dest.path().join("measured-data/conf/app.env")).unwrap(),
            config_bytes
        );
        assert!(dest.path().join("manifest.json").is_file());

        // gzip fallback
        let gz_encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        let mut tar = tar::Builder::new(gz_encoder);
        for (path, entry_type, contents) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(entry_type);
            header.set_mode(if entry_type.is_dir() { 0o755 } else { 0o644 });
            header.set_size(if entry_type.is_file() {
                contents.len() as u64
            } else {
                0
            });
            header.set_cksum();
            tar.append_data(&mut header, path, io::Cursor::new(contents))
                .unwrap();
        }
        let gz_bytes = tar.into_inner().unwrap().finish().unwrap();
        let gz_dest = tempfile::tempdir().unwrap();
        let manifest = extract_archive(io::Cursor::new(&gz_bytes), gz_dest.path()).unwrap();
        assert_eq!(manifest.meta.name, "demo");
        assert_eq!(
            std::fs::read(gz_dest.path().join("measured-data/conf/app.env")).unwrap(),
            config_bytes
        );
    }

    #[test]
    fn extract_archive_rejects_symlinks_hardlinks_and_fifos() {
        let manifest_str = manifest_json_with_hashes("demo", &[]);
        for (label, entry_type) in [
            ("symlink", tar::EntryType::Symlink),
            ("hardlink", tar::EntryType::Link),
            ("fifo", tar::EntryType::Fifo),
        ] {
            let bytes = build_zstd_tar(&[
                ("demo/", tar::EntryType::Directory, b""),
                (
                    "demo/manifest.json",
                    tar::EntryType::Regular,
                    manifest_str.as_bytes(),
                ),
                ("demo/bad", entry_type, b""),
            ]);
            let dest = tempfile::tempdir().unwrap();
            let err = extract_archive(io::Cursor::new(&bytes), dest.path())
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("unsupported type"),
                "{label} should be rejected: {err}"
            );
            assert!(!dest.path().join("manifest.json").exists());
        }
    }

    #[test]
    fn extract_archive_rejects_traversal_and_absolute_paths() {
        for raw_path in [&b"demo/../escape.txt"[..], &b"/etc/passwd"[..]] {
            let bytes = build_zstd_tar_raw_path(raw_path, tar::EntryType::Regular, b"nope");
            let dest = tempfile::tempdir().unwrap();
            let err = extract_archive(io::Cursor::new(&bytes), dest.path())
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("unsafe path"),
                "path {:?} should be rejected: {err}",
                String::from_utf8_lossy(raw_path)
            );
        }
    }

    #[test]
    fn extract_archive_rejects_duplicate_paths() {
        let image_bytes = b"payload";
        let manifest_str = manifest_json_with_hashes("demo", &[("images/demo.tar", image_bytes)]);
        let bytes = build_zstd_tar(&[
            ("demo/", tar::EntryType::Directory, b""),
            (
                "demo/manifest.json",
                tar::EntryType::Regular,
                manifest_str.as_bytes(),
            ),
            ("demo/images/demo.tar", tar::EntryType::Regular, image_bytes),
            ("demo/images/demo.tar", tar::EntryType::Regular, image_bytes),
        ]);
        let dest = tempfile::tempdir().unwrap();
        let err = extract_archive(io::Cursor::new(&bytes), dest.path())
            .unwrap_err()
            .to_string();
        assert!(err.contains("duplicate path"), "{err}");
    }

    #[test]
    fn extract_archive_rejects_tampered_missing_and_extra_files() {
        let image_bytes = b"real-image-bytes";
        let manifest_str = manifest_json_with_hashes(
            "demo",
            &[
                ("images/demo.tar", image_bytes),
                ("measured-data/a.txt", b"hello"),
            ],
        );

        // Tampered file content
        let tampered = build_zstd_tar(&[
            ("demo/", tar::EntryType::Directory, b""),
            (
                "demo/manifest.json",
                tar::EntryType::Regular,
                manifest_str.as_bytes(),
            ),
            ("demo/images/demo.tar", tar::EntryType::Regular, image_bytes),
            (
                "demo/measured-data/a.txt",
                tar::EntryType::Regular,
                b"tampered",
            ),
        ]);
        let dest = tempfile::tempdir().unwrap();
        let err = extract_archive(io::Cursor::new(&tampered), dest.path())
            .unwrap_err()
            .to_string();
        assert!(err.contains("hash mismatch"), "{err}");
        assert!(!dest.path().join("measured-data/a.txt").exists());

        // Missing file declared in manifest.hashes
        let missing = build_zstd_tar(&[
            ("demo/", tar::EntryType::Directory, b""),
            (
                "demo/manifest.json",
                tar::EntryType::Regular,
                manifest_str.as_bytes(),
            ),
            ("demo/images/demo.tar", tar::EntryType::Regular, image_bytes),
        ]);
        let dest = tempfile::tempdir().unwrap();
        let err = extract_archive(io::Cursor::new(&missing), dest.path())
            .unwrap_err()
            .to_string();
        assert!(err.contains("missing from archive"), "{err}");

        // Unexpected extra file not in manifest.hashes
        let extra = build_zstd_tar(&[
            ("demo/", tar::EntryType::Directory, b""),
            (
                "demo/manifest.json",
                tar::EntryType::Regular,
                manifest_str.as_bytes(),
            ),
            ("demo/images/demo.tar", tar::EntryType::Regular, image_bytes),
            (
                "demo/measured-data/a.txt",
                tar::EntryType::Regular,
                b"hello",
            ),
            (
                "demo/measured-data/injected.txt",
                tar::EntryType::Regular,
                b"sneaky",
            ),
        ]);
        let dest = tempfile::tempdir().unwrap();
        let err = extract_archive(io::Cursor::new(&extra), dest.path())
            .unwrap_err()
            .to_string();
        assert!(err.contains("unexpected unmeasured file"), "{err}");
    }

    #[test]
    fn extract_archive_enforces_root_name_and_resource_limits() {
        let manifest_str = manifest_json_with_hashes("demo", &[("images/demo.tar", b"0123456789")]);

        // Wrong top-level dir name
        let wrong_root = build_zstd_tar(&[
            ("other/", tar::EntryType::Directory, b""),
            (
                "other/manifest.json",
                tar::EntryType::Regular,
                manifest_str.as_bytes(),
            ),
            (
                "other/images/demo.tar",
                tar::EntryType::Regular,
                b"0123456789",
            ),
        ]);
        let dest = tempfile::tempdir().unwrap();
        let err = extract_archive(io::Cursor::new(&wrong_root), dest.path())
            .unwrap_err()
            .to_string();
        assert!(err.contains("does not match manifest name"), "{err}");

        // Bounded entry count and unpacked byte cap
        let valid = build_zstd_tar(&[
            ("demo/", tar::EntryType::Directory, b""),
            (
                "demo/manifest.json",
                tar::EntryType::Regular,
                manifest_str.as_bytes(),
            ),
            (
                "demo/images/demo.tar",
                tar::EntryType::Regular,
                b"0123456789",
            ),
        ]);
        let dest = tempfile::tempdir().unwrap();
        let err = extract_archive_with_limits(io::Cursor::new(&valid), dest.path(), 2, 1024 * 1024)
            .unwrap_err()
            .to_string();
        assert!(err.contains("maximum entry count"), "{err}");

        let dest = tempfile::tempdir().unwrap();
        let err = extract_archive_with_limits(io::Cursor::new(&valid), dest.path(), 100, 16)
            .unwrap_err()
            .to_string();
        assert!(err.contains("maximum unpacked size"), "{err}");
    }
}
