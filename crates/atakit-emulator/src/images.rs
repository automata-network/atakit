//! Direct `.atawl` archive staging and container image loading.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::io::BufReader;
use std::path::{Component, Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use atakit_workload::manifest::Manifest;

/// A verified, extracted `.atawl` workload archive ready for local execution.
#[derive(Debug)]
pub struct StagedArchive {
    /// Parsed and validated workload manifest.
    pub manifest: Manifest,
    /// Extracted archive root directory (`manifest.json`, `images/`, `measured-data/`).
    pub root_dir: PathBuf,
    /// Real PCR23 SHA-256 register value (`SHA-256(zeros_32 || SHA-256(manifest_raw))`).
    pub pcr23_sha256: [u8; 32],
    /// Real PCR23 SHA-384 register value (`SHA-384(zeros_48 || SHA-384(manifest_raw))`).
    pub pcr23_sha384: [u8; 48],
    /// Map of service name -> verified container image tar path inside `root_dir`.
    pub image_tars: BTreeMap<String, PathBuf>,
}

/// Stream-extract and verify a `.atawl` archive into `dest` without loading the
/// entire archive into memory.
///
/// The archive file handle is opened once so a concurrent rename on the source
/// path cannot cause TOCTOU between extraction and inspection. Every file listed
/// in `manifest.hashes` is verified during extraction under bounded entry and
/// byte limits, every declared service (main + dependencies) is required to have
/// a verified `manifest.images` entry, and every service image tar is checked
/// against its recorded `image-id` via [`atakit_workload::image_meta::read_image_id`].
pub fn stage_archive(archive_path: &Path, dest: &Path) -> Result<StagedArchive> {
    let file = std::fs::File::open(archive_path)
        .with_context(|| format!("failed to open workload archive {}", archive_path.display()))?;

    let manifest = atakit_workload::archive::extract_archive(BufReader::new(file), dest)
        .with_context(|| {
            format!(
                "failed to extract workload archive {} into {}",
                archive_path.display(),
                dest.display()
            )
        })?;

    let manifest_path = dest.join("manifest.json");
    let manifest_meta = std::fs::symlink_metadata(&manifest_path).with_context(|| {
        format!(
            "missing extracted manifest.json at {}",
            manifest_path.display()
        )
    })?;
    if !manifest_meta.file_type().is_file()
        || manifest_meta.len() > atakit_workload::MAX_MANIFEST_BYTES
    {
        bail!(
            "extracted manifest.json at {} is not a regular file within size limits",
            manifest_path.display()
        );
    }
    let manifest_raw = std::fs::read_to_string(&manifest_path)
        .with_context(|| format!("failed to read extracted {}", manifest_path.display()))?;
    let inspected =
        atakit_workload::inspect::inspect_manifest_json(manifest_raw).with_context(|| {
            format!(
                "failed to inspect extracted manifest {}",
                manifest_path.display()
            )
        })?;
    let pcr23_sha256 = decode_hex_array::<32>(&inspected.pcr23_sha256, "pcr23_sha256")?;
    let pcr23_sha384 = decode_hex_array::<48>(&inspected.pcr23_sha384, "pcr23_sha384")?;

    let canonical_dest = std::fs::canonicalize(dest)
        .with_context(|| format!("failed to canonicalize staging dir {}", dest.display()))?;

    let mut required_services = vec![manifest.meta.name.clone()];
    if let Some(deps) = &manifest.config.dependencies {
        required_services.extend(deps.keys().cloned());
    }
    for svc in &required_services {
        if !manifest.images.contains_key(svc) {
            bail!(
                "service `{svc}` is missing an entry in manifest.images; refusing archive without verified service image"
            );
        }
    }

    let mut image_tars = BTreeMap::new();
    for (svc, img_meta) in &manifest.images {
        let tar_path = contained_archive_file(dest, &canonical_dest, &img_meta.archive)
            .with_context(|| {
                format!(
                    "service `{svc}` image archive {:?} is invalid or missing in {}",
                    img_meta.archive,
                    dest.display()
                )
            })?;

        let actual_id =
            atakit_workload::image_meta::read_image_id(&tar_path).with_context(|| {
                format!(
                    "failed to read image ID from service `{svc}` tar {}",
                    tar_path.display()
                )
            })?;
        if actual_id != img_meta.image_id {
            bail!(
                "service `{svc}` image ID mismatch: manifest declares {}, tar contains {actual_id}",
                img_meta.image_id
            );
        }

        image_tars.insert(svc.clone(), tar_path);
    }

    Ok(StagedArchive {
        manifest,
        root_dir: dest.to_path_buf(),
        pcr23_sha256,
        pcr23_sha384,
        image_tars,
    })
}

/// Load each verified image tar into the container engine and tag it under
/// `localhost/atakit-emu/<workload_name>/<svc>:<short-id>`.
///
/// `<short-id>` is the first 12 lowercase hex characters of
/// `manifest.images[svc].image_id`. Image integrity has already been verified
/// on the tar file before loading, so any engine-reported loaded reference
/// (Docker `Loaded image:` / `Loaded image ID:`, Podman `Loaded image:` /
/// `Loaded image(s):`, containerd image store IDs, etc.) is accepted and tagged.
///
/// Returns a map of `service_name -> local_tag`.
pub async fn load_and_tag_images(
    engine_bin: &OsStr,
    staged: &StagedArchive,
    workload_name: &str,
) -> Result<BTreeMap<String, String>> {
    if workload_name.is_empty()
        || workload_name.contains('/')
        || workload_name.contains(char::is_whitespace)
    {
        bail!("invalid workload name for image tagging: {workload_name:?}");
    }

    let mut local_tags = BTreeMap::new();
    for (svc, tar_path) in &staged.image_tars {
        let img_meta = staged.manifest.images.get(svc).ok_or_else(|| {
            anyhow!("staged image tar for service `{svc}` has no entry in manifest.images")
        })?;
        let short_id = short_image_id(&img_meta.image_id)
            .with_context(|| format!("service `{svc}` has invalid manifest image_id"))?;
        let local_tag = format!("localhost/atakit-emu/{workload_name}/{svc}:{short_id}");

        let load_output = tokio::process::Command::new(engine_bin)
            .arg("load")
            .arg("-i")
            .arg(tar_path)
            .output()
            .await
            .with_context(|| {
                format!(
                    "failed to execute `{}` load -i {}",
                    engine_bin.to_string_lossy(),
                    tar_path.display()
                )
            })?;
        if !load_output.status.success() {
            let stderr = String::from_utf8_lossy(&load_output.stderr);
            let stdout = String::from_utf8_lossy(&load_output.stdout);
            let detail = if stderr.trim().is_empty() {
                stdout.trim()
            } else {
                stderr.trim()
            };
            bail!(
                "`{}` load -i {} failed ({}): {}",
                engine_bin.to_string_lossy(),
                tar_path.display(),
                load_output.status,
                detail
            );
        }

        let stdout = String::from_utf8_lossy(&load_output.stdout);
        let stderr = String::from_utf8_lossy(&load_output.stderr);
        let loaded_ref = parse_loaded_image_ref(&stdout)
            .or_else(|| parse_loaded_image_ref(&stderr))
            .ok_or_else(|| {
                anyhow!(
                    "could not parse loaded image reference from `{}` load -i {} output (stdout={:?}, stderr={:?})",
                    engine_bin.to_string_lossy(),
                    tar_path.display(),
                    stdout.trim(),
                    stderr.trim()
                )
            })?;

        let tag_output = tokio::process::Command::new(engine_bin)
            .arg("tag")
            .arg(&loaded_ref)
            .arg(&local_tag)
            .output()
            .await
            .with_context(|| {
                format!(
                    "failed to execute `{}` tag {} {}",
                    engine_bin.to_string_lossy(),
                    loaded_ref,
                    local_tag
                )
            })?;
        if !tag_output.status.success() {
            let stderr = String::from_utf8_lossy(&tag_output.stderr);
            let stdout = String::from_utf8_lossy(&tag_output.stdout);
            let detail = if stderr.trim().is_empty() {
                stdout.trim()
            } else {
                stderr.trim()
            };
            bail!(
                "`{}` tag {} {} failed ({}): {}",
                engine_bin.to_string_lossy(),
                loaded_ref,
                local_tag,
                tag_output.status,
                detail
            );
        }

        local_tags.insert(svc.clone(), local_tag);
    }

    Ok(local_tags)
}

/// Parse the loaded image reference or ID from `docker load` / `podman load` output.
pub(crate) fn parse_loaded_image_ref(output: &str) -> Option<String> {
    for line in output.lines().rev() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Loaded image ID:") {
            let reference = rest.trim();
            if !reference.is_empty() {
                return Some(reference.to_string());
            }
        } else if let Some(rest) = trimmed.strip_prefix("Loaded image:") {
            let reference = rest.trim();
            if !reference.is_empty() {
                return Some(reference.to_string());
            }
        } else if let Some(rest) = trimmed.strip_prefix("Loaded image(s):") {
            if let Some(first) = rest
                .split(',')
                .map(str::trim)
                .find(|entry| !entry.is_empty())
            {
                return Some(first.to_string());
            }
        }
    }
    None
}

fn short_image_id(image_id: &str) -> Result<String> {
    let hex = image_id.strip_prefix("sha256:").unwrap_or(image_id);
    if hex.len() < 12 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("malformed image id {image_id:?}");
    }
    Ok(hex[..12].to_ascii_lowercase())
}

fn decode_hex_array<const N: usize>(value: &str, label: &str) -> Result<[u8; N]> {
    let hex = value.strip_prefix("0x").unwrap_or(value);
    let bytes = hex::decode(hex).with_context(|| format!("invalid hex for {label}: {value:?}"))?;
    bytes
        .try_into()
        .map_err(|raw: Vec<u8>| anyhow!("expected {N} bytes for {label}, got {}", raw.len()))
}

fn contained_archive_file(dest: &Path, canonical_dest: &Path, rel: &str) -> Result<PathBuf> {
    if rel.is_empty() || rel.starts_with('/') {
        bail!("archive path {rel:?} must be relative");
    }
    let rel_path = Path::new(rel);
    for component in rel_path.components() {
        if !matches!(component, Component::Normal(_)) {
            bail!("archive path {rel:?} contains disallowed path component");
        }
    }
    let full = dest.join(rel_path);
    if !full.is_file() {
        bail!("expected regular file at {}", full.display());
    }
    let canonical = std::fs::canonicalize(&full)
        .with_context(|| format!("failed to canonicalize {}", full.display()))?;
    if !canonical.starts_with(canonical_dest) {
        bail!(
            "archive path {} escapes staging directory {}",
            full.display(),
            dest.display()
        );
    }
    Ok(full)
}
