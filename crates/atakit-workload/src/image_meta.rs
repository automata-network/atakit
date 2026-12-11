//! Image metadata extraction from container tar archives.
//!
//! Reads the OCI **image config digest** (a.k.a. "image ID") from a
//! docker-archive or oci-archive tar produced by `podman save` / `docker save`.
//!
//! The image ID is `sha256(<image-config-blob-bytes>)`. It is what
//! `podman images --no-trunc` reports as IMAGE ID, and is the canonical
//! immutable identifier for a locally-loaded image. References by tag
//! (e.g. `name:latest`) are mutable; references by image ID are not.
//!
//! Pinning workload manifests to image IDs lets the portal run containers
//! by digest (`podman run sha256:<id>`), closing the gap where a malicious
//! `podman load` could rebind a tag between load and run.

use std::io::Read;
use std::path::Path;

use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::WorkloadError;

/// Read the image config digest ("image ID") from a docker-archive or
/// oci-archive container tar.
///
/// Returns `"sha256:<hex>"`.
///
/// Verifies the digest by hashing the actual config blob inside the tar
/// and comparing against the digest declared in `manifest.json` (or
/// `index.json`). A mismatch indicates a malformed or tampered archive.
pub fn read_image_id(tar_path: &Path) -> Result<String, WorkloadError> {
    let manifest_json = read_top_level_file(tar_path, "manifest.json")?;
    if let Some(content) = manifest_json {
        return read_image_id_docker_archive(tar_path, &content);
    }

    let index_json = read_top_level_file(tar_path, "index.json")?;
    if let Some(content) = index_json {
        return read_image_id_oci_archive(tar_path, &content);
    }

    Err(WorkloadError::Validation(format!(
        "image tar {} contains neither manifest.json nor index.json (not a recognised container archive)",
        tar_path.display()
    )))
}

// ── docker-archive ────────────────────────────────────────────

#[derive(Deserialize)]
struct DockerArchiveEntry {
    #[serde(rename = "Config")]
    config: String,
}

fn read_image_id_docker_archive(
    tar_path: &Path,
    manifest_json: &str,
) -> Result<String, WorkloadError> {
    let entries: Vec<DockerArchiveEntry> = serde_json::from_str(manifest_json).map_err(|e| {
        WorkloadError::Validation(format!(
            "image tar {}: failed to parse manifest.json: {e}",
            tar_path.display()
        ))
    })?;

    if entries.len() != 1 {
        return Err(WorkloadError::Validation(format!(
            "image tar {} contains {} images; exactly one is required",
            tar_path.display(),
            entries.len()
        )));
    }

    let config_path = &entries[0].config;
    let declared_hex = parse_config_filename(config_path).ok_or_else(|| {
        WorkloadError::Validation(format!(
            "image tar {}: unrecognised Config path {config_path:?}",
            tar_path.display()
        ))
    })?;

    let blob = read_file_in_tar(tar_path, config_path)?.ok_or_else(|| {
        WorkloadError::Validation(format!(
            "image tar {}: Config blob {config_path:?} not found in tar",
            tar_path.display()
        ))
    })?;

    let actual_hex = format!("{:x}", Sha256::digest(&blob));
    if !hex_eq_ci(&actual_hex, &declared_hex) {
        return Err(WorkloadError::Validation(format!(
            "image tar {}: Config blob hash {actual_hex} does not match declared {declared_hex}",
            tar_path.display()
        )));
    }

    Ok(format!("sha256:{actual_hex}"))
}

/// Parse the sha256 hex out of a docker-archive `Config` path. Returns the
/// hex string (lowercase) or None if the path doesn't fit either known
/// shape.
///
/// Handles two shapes seen in the wild:
/// - `"blobs/sha256/<hex>"` (newer; podman 4+ and modern docker)
/// - `"<hex>.json"` (older / legacy)
fn parse_config_filename(s: &str) -> Option<String> {
    if let Some(rest) = s.strip_prefix("blobs/sha256/") {
        if is_sha256_hex(rest) {
            return Some(rest.to_ascii_lowercase());
        }
    }
    if let Some(stem) = s.strip_suffix(".json") {
        if is_sha256_hex(stem) {
            return Some(stem.to_ascii_lowercase());
        }
    }
    None
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit())
}

fn hex_eq_ci(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

// ── oci-archive ───────────────────────────────────────────────

#[derive(Deserialize)]
struct OciIndex {
    manifests: Vec<OciManifestDescriptor>,
}

#[derive(Deserialize)]
struct OciManifestDescriptor {
    digest: String,
}

#[derive(Deserialize)]
struct OciImageManifest {
    config: OciDescriptor,
}

#[derive(Deserialize)]
struct OciDescriptor {
    digest: String,
}

fn read_image_id_oci_archive(tar_path: &Path, index_json: &str) -> Result<String, WorkloadError> {
    let index: OciIndex = serde_json::from_str(index_json).map_err(|e| {
        WorkloadError::Validation(format!(
            "image tar {}: failed to parse index.json: {e}",
            tar_path.display()
        ))
    })?;

    if index.manifests.len() != 1 {
        return Err(WorkloadError::Validation(format!(
            "image tar {} index.json declares {} manifests; exactly one is required",
            tar_path.display(),
            index.manifests.len()
        )));
    }

    let manifest_digest = &index.manifests[0].digest;
    let manifest_blob_path = digest_to_blob_path(manifest_digest).ok_or_else(|| {
        WorkloadError::Validation(format!(
            "image tar {}: unrecognised manifest digest {manifest_digest:?}",
            tar_path.display()
        ))
    })?;

    let manifest_bytes = read_file_in_tar(tar_path, &manifest_blob_path)?.ok_or_else(|| {
        WorkloadError::Validation(format!(
            "image tar {}: image manifest blob {manifest_blob_path} not found",
            tar_path.display()
        ))
    })?;

    let image_manifest: OciImageManifest =
        serde_json::from_slice(&manifest_bytes).map_err(|e| {
            WorkloadError::Validation(format!(
                "image tar {}: failed to parse image manifest: {e}",
                tar_path.display()
            ))
        })?;

    let config_digest = &image_manifest.config.digest;
    let config_hex = config_digest.strip_prefix("sha256:").ok_or_else(|| {
        WorkloadError::Validation(format!(
            "image tar {}: unsupported config digest algorithm {config_digest:?}",
            tar_path.display()
        ))
    })?;
    if !is_sha256_hex(config_hex) {
        return Err(WorkloadError::Validation(format!(
            "image tar {}: malformed config digest {config_digest:?}",
            tar_path.display()
        )));
    }

    let config_blob_path = digest_to_blob_path(config_digest).expect("validated above");
    let config_bytes = read_file_in_tar(tar_path, &config_blob_path)?.ok_or_else(|| {
        WorkloadError::Validation(format!(
            "image tar {}: config blob {config_blob_path} not found",
            tar_path.display()
        ))
    })?;

    let actual_hex = format!("{:x}", Sha256::digest(&config_bytes));
    if !hex_eq_ci(&actual_hex, config_hex) {
        return Err(WorkloadError::Validation(format!(
            "image tar {}: config blob hash {actual_hex} does not match declared {config_hex}",
            tar_path.display()
        )));
    }

    Ok(format!("sha256:{}", actual_hex))
}

fn digest_to_blob_path(digest: &str) -> Option<String> {
    let hex = digest.strip_prefix("sha256:")?;
    if !is_sha256_hex(hex) {
        return None;
    }
    Some(format!("blobs/sha256/{}", hex.to_ascii_lowercase()))
}

// ── tar reading ───────────────────────────────────────────────

/// Maximum accepted size for an inner container image metadata JSON entry
/// (`manifest.json`, `index.json`, or image config blob): 16 MiB.
const MAX_IMAGE_META_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum accepted size for a single GNU long-name / PAX metadata extension
/// record inside a container image tar: 64 KiB.
const MAX_TAR_EXTENSION_BYTES: u64 = 64 * 1024;

/// Parse PAX `path` and `size` records from a bounded PAX extended header blob.
fn parse_pax_records(
    bytes: &[u8],
    path_out: &mut Option<String>,
    size_out: &mut Option<u64>,
) -> Result<(), WorkloadError> {
    let mut pos = 0usize;
    while pos < bytes.len() {
        let rest = &bytes[pos..];
        let Some(sp) = rest.iter().position(|&b| b == b' ') else {
            return Err(WorkloadError::Validation(
                "malformed PAX header record (missing length delimiter)".into(),
            ));
        };
        let len_str = std::str::from_utf8(&rest[..sp])
            .map_err(|_| WorkloadError::Validation("non-UTF-8 PAX record length".into()))?;
        let record_len: usize = len_str
            .parse()
            .map_err(|_| WorkloadError::Validation("invalid PAX record length".into()))?;
        if record_len <= sp + 1 || record_len > rest.len() {
            return Err(WorkloadError::Validation(
                "out-of-bounds PAX header record length".into(),
            ));
        }
        let body = &rest[sp + 1..record_len];
        let body = body.strip_suffix(b"\n").unwrap_or(body);
        if let Some(eq) = body.iter().position(|&b| b == b'=') {
            let key = &body[..eq];
            let val = &body[eq + 1..];
            if key == b"path" {
                let s = std::str::from_utf8(val)
                    .map_err(|_| WorkloadError::Validation("non-UTF-8 PAX path".into()))?;
                *path_out = Some(s.to_string());
            } else if key == b"size" {
                let s = std::str::from_utf8(val)
                    .map_err(|_| WorkloadError::Validation("non-UTF-8 PAX size".into()))?;
                let parsed: u64 = s
                    .parse()
                    .map_err(|_| WorkloadError::Validation("invalid PAX size value".into()))?;
                *size_out = Some(parsed);
            }
        }
        pos += record_len;
    }
    Ok(())
}

/// Single-pass bounded seek reader over a container image tar.
///
/// Enforces entry count (`MAX_EXTRACT_ENTRIES`), GNU/PAX extension size
/// (`MAX_TAR_EXTENSION_BYTES`), and target metadata entry size
/// (`MAX_IMAGE_META_BYTES`) directly while honoring PAX `path`/`size` overrides
/// and GNU long names — without delegating to `tar::Archive::entries()`.
fn read_bounded_tar_entry(
    tar_path: &Path,
    target_path: &str,
) -> Result<Option<Vec<u8>>, WorkloadError> {
    use std::io::{Seek, SeekFrom};

    let mut file = std::fs::File::open(tar_path).map_err(|e| WorkloadError::ReadFile {
        path: tar_path.to_path_buf(),
        source: e,
    })?;
    let file_len = file.metadata().map_err(WorkloadError::Io)?.len();
    let mut header_buf = [0u8; 512];
    let mut entries = 0usize;
    let mut offset = 0u64;

    let mut global_path: Option<String> = None;
    let mut global_size: Option<u64> = None;
    let mut next_path: Option<String> = None;
    let mut next_size: Option<u64> = None;

    while offset + 512 <= file_len {
        file.read_exact(&mut header_buf)
            .map_err(WorkloadError::Io)?;
        offset += 512;
        if header_buf.iter().all(|&b| b == 0) {
            break;
        }
        entries += 1;
        if entries > crate::archive::MAX_EXTRACT_ENTRIES {
            return Err(WorkloadError::Validation(format!(
                "image tar {} exceeds maximum entry count ({})",
                tar_path.display(),
                crate::archive::MAX_EXTRACT_ENTRIES
            )));
        }
        let header = tar::Header::from_byte_slice(&header_buf);
        let raw_size = header.size().map_err(WorkloadError::Io)?;
        let entry_type = header.entry_type();

        let padded_for = |sz: u64| -> Result<u64, WorkloadError> {
            sz.checked_add(511).map(|v| (v / 512) * 512).ok_or_else(|| {
                WorkloadError::Validation(format!(
                    "image tar {} contains overflowing entry size",
                    tar_path.display()
                ))
            })
        };

        if matches!(
            entry_type,
            tar::EntryType::GNULongName
                | tar::EntryType::GNULongLink
                | tar::EntryType::XHeader
                | tar::EntryType::XGlobalHeader
        ) {
            if raw_size > MAX_TAR_EXTENSION_BYTES {
                return Err(WorkloadError::Validation(format!(
                    "image tar {} contains oversized tar extension header ({raw_size} bytes; max {MAX_TAR_EXTENSION_BYTES})",
                    tar_path.display()
                )));
            }
            let mut ext = vec![0u8; raw_size as usize];
            file.read_exact(&mut ext).map_err(WorkloadError::Io)?;
            let padded = padded_for(raw_size)?;
            offset = offset.checked_add(padded).ok_or_else(|| {
                WorkloadError::Validation(format!(
                    "image tar {} contains overflowing entry offset",
                    tar_path.display()
                ))
            })?;
            if offset > file_len {
                return Err(WorkloadError::Validation(format!(
                    "image tar {} has truncated extension header",
                    tar_path.display()
                )));
            }
            file.seek(SeekFrom::Start(offset))
                .map_err(WorkloadError::Io)?;

            match entry_type {
                tar::EntryType::GNULongName => {
                    let trimmed = ext.strip_suffix(&[0]).unwrap_or(&ext);
                    let name = String::from_utf8_lossy(trimmed).into_owned();
                    next_path = Some(name);
                }
                tar::EntryType::XHeader => {
                    parse_pax_records(&ext, &mut next_path, &mut next_size)?;
                }
                tar::EntryType::XGlobalHeader => {
                    parse_pax_records(&ext, &mut global_path, &mut global_size)?;
                }
                tar::EntryType::GNULongLink => {}
                _ => {}
            }
            continue;
        }

        let effective_size = next_size.take().or(global_size).unwrap_or(raw_size);
        let effective_path = if let Some(p) = next_path.take().or_else(|| global_path.clone()) {
            p
        } else {
            let path = header.path().map_err(WorkloadError::Io)?;
            path.to_string_lossy().into_owned()
        };

        let padded = padded_for(effective_size)?;
        let next_offset = offset.checked_add(padded).ok_or_else(|| {
            WorkloadError::Validation(format!(
                "image tar {} contains overflowing entry offset",
                tar_path.display()
            ))
        })?;

        if entry_type.is_file()
            && (effective_path == target_path || effective_path == format!("./{target_path}"))
        {
            if effective_size > MAX_IMAGE_META_BYTES {
                return Err(WorkloadError::Validation(format!(
                    "image tar {}: entry `{target_path}` exceeds maximum metadata size ({MAX_IMAGE_META_BYTES} bytes)",
                    tar_path.display()
                )));
            }
            if offset
                .checked_add(effective_size)
                .is_none_or(|end| end > file_len)
            {
                return Err(WorkloadError::Validation(format!(
                    "image tar {}: entry `{target_path}` is truncated",
                    tar_path.display()
                )));
            }
            let mut buf = vec![0u8; effective_size as usize];
            file.read_exact(&mut buf).map_err(WorkloadError::Io)?;
            return Ok(Some(buf));
        }

        offset = next_offset;
        if offset > file_len {
            break;
        }
        file.seek(SeekFrom::Start(offset))
            .map_err(WorkloadError::Io)?;
    }
    Ok(None)
}

/// Read a top-level (root-of-tar) file by name with bounded memory.
fn read_top_level_file(tar_path: &Path, name: &str) -> Result<Option<String>, WorkloadError> {
    let Some(raw) = read_bounded_tar_entry(tar_path, name)? else {
        return Ok(None);
    };
    let content = String::from_utf8(raw).map_err(|_| {
        WorkloadError::Validation(format!(
            "image tar {}: entry `{name}` is not valid UTF-8",
            tar_path.display()
        ))
    })?;
    Ok(Some(content))
}

/// Read a specific entry from the tar by its archive-relative path with bounded memory.
fn read_file_in_tar(tar_path: &Path, entry_path: &str) -> Result<Option<Vec<u8>>, WorkloadError> {
    read_bounded_tar_entry(tar_path, entry_path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    /// Build an in-memory tar containing the listed files at the given paths.
    fn build_tar(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut buf = Vec::new();
        {
            let mut tar = tar::Builder::new(&mut buf);
            for (name, content) in entries {
                let mut header = tar::Header::new_gnu();
                header.set_size(content.len() as u64);
                header.set_mode(0o644);
                header.set_cksum();
                tar.append_data(&mut header, name, *content).unwrap();
            }
            tar.finish().unwrap();
        }
        buf
    }

    fn write_tmp_tar(bytes: &[u8]) -> tempfile::NamedTempFile {
        let mut f = tempfile::NamedTempFile::new().unwrap();
        f.write_all(bytes).unwrap();
        f.flush().unwrap();
        f
    }

    fn config_blob() -> Vec<u8> {
        // Minimal but valid-shaped image config JSON. The parser only cares
        // about bytes-and-hash, so the contents need not match a real image.
        br#"{"architecture":"amd64","os":"linux","config":{},"rootfs":{"type":"layers","diff_ids":[]}}"#.to_vec()
    }

    fn config_hex(blob: &[u8]) -> String {
        format!("{:x}", Sha256::digest(blob))
    }

    #[test]
    fn parse_config_filename_blobs_path() {
        let h = "a".repeat(64);
        assert_eq!(
            parse_config_filename(&format!("blobs/sha256/{h}")),
            Some(h.clone())
        );
    }

    #[test]
    fn parse_config_filename_legacy_json() {
        let h = "0123456789abcdef".repeat(4); // 64 hex chars
        assert_eq!(parse_config_filename(&format!("{h}.json")), Some(h));
    }

    #[test]
    fn parse_config_filename_rejects_garbage() {
        assert_eq!(parse_config_filename("not-a-hash.json"), None);
        assert_eq!(parse_config_filename("blobs/sha256/short"), None);
        assert_eq!(parse_config_filename("blobs/md5/abc"), None);
        assert_eq!(parse_config_filename(""), None);
    }

    #[test]
    fn docker_archive_blobs_style() {
        let blob = config_blob();
        let hex = config_hex(&blob);
        let manifest =
            format!(r#"[{{"Config":"blobs/sha256/{hex}","RepoTags":["x:latest"],"Layers":[]}}]"#);
        let tar = build_tar(&[
            ("manifest.json", manifest.as_bytes()),
            (&format!("blobs/sha256/{hex}"), &blob),
        ]);
        let f = write_tmp_tar(&tar);
        let id = read_image_id(f.path()).unwrap();
        assert_eq!(id, format!("sha256:{hex}"));
    }

    #[test]
    fn docker_archive_legacy_json_style() {
        let blob = config_blob();
        let hex = config_hex(&blob);
        let manifest =
            format!(r#"[{{"Config":"{hex}.json","RepoTags":["x:latest"],"Layers":[]}}]"#);
        let tar = build_tar(&[
            ("manifest.json", manifest.as_bytes()),
            (&format!("{hex}.json"), &blob),
        ]);
        let f = write_tmp_tar(&tar);
        let id = read_image_id(f.path()).unwrap();
        assert_eq!(id, format!("sha256:{hex}"));
    }

    #[test]
    fn rejects_multi_image_manifest() {
        let blob = config_blob();
        let hex = config_hex(&blob);
        let manifest = format!(
            r#"[
                {{"Config":"blobs/sha256/{hex}","RepoTags":["a:latest"],"Layers":[]}},
                {{"Config":"blobs/sha256/{hex}","RepoTags":["b:latest"],"Layers":[]}}
            ]"#
        );
        let tar = build_tar(&[
            ("manifest.json", manifest.as_bytes()),
            (&format!("blobs/sha256/{hex}"), &blob),
        ]);
        let f = write_tmp_tar(&tar);
        let err = read_image_id(f.path()).unwrap_err();
        assert!(format!("{err}").contains("contains 2 images"));
    }

    #[test]
    fn rejects_corrupt_config_blob() {
        let blob = config_blob();
        let hex = config_hex(&blob);
        let tampered = b"this is not the config you are looking for";
        let manifest =
            format!(r#"[{{"Config":"blobs/sha256/{hex}","RepoTags":["x:latest"],"Layers":[]}}]"#);
        let tar = build_tar(&[
            ("manifest.json", manifest.as_bytes()),
            (&format!("blobs/sha256/{hex}"), tampered),
        ]);
        let f = write_tmp_tar(&tar);
        let err = read_image_id(f.path()).unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("does not match declared"), "msg: {msg}");
    }

    #[test]
    fn rejects_missing_config_blob() {
        let hex = "f".repeat(64);
        let manifest =
            format!(r#"[{{"Config":"blobs/sha256/{hex}","RepoTags":["x:latest"],"Layers":[]}}]"#);
        let tar = build_tar(&[("manifest.json", manifest.as_bytes())]);
        let f = write_tmp_tar(&tar);
        let err = read_image_id(f.path()).unwrap_err();
        assert!(format!("{err}").contains("not found in tar"));
    }

    #[test]
    fn oci_archive_basic() {
        let blob = config_blob();
        let cfg_hex = config_hex(&blob);

        // Build a minimal OCI image manifest that references the config blob.
        let img_manifest = format!(
            r#"{{"schemaVersion":2,"config":{{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:{cfg_hex}","size":{}}},"layers":[]}}"#,
            blob.len()
        );
        let mfst_hex = format!("{:x}", Sha256::digest(img_manifest.as_bytes()));
        let index = format!(
            r#"{{"schemaVersion":2,"manifests":[{{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"sha256:{mfst_hex}","size":{}}}]}}"#,
            img_manifest.len()
        );

        let tar = build_tar(&[
            ("index.json", index.as_bytes()),
            (&format!("blobs/sha256/{mfst_hex}"), img_manifest.as_bytes()),
            (&format!("blobs/sha256/{cfg_hex}"), &blob),
        ]);
        let f = write_tmp_tar(&tar);
        let id = read_image_id(f.path()).unwrap();
        assert_eq!(id, format!("sha256:{cfg_hex}"));
    }

    #[test]
    fn rejects_unrecognised_archive() {
        let tar = build_tar(&[("README", b"not an image archive")]);
        let f = write_tmp_tar(&tar);
        let err = read_image_id(f.path()).unwrap_err();
        assert!(format!("{err}").contains("not a recognised container archive"));
    }
}
