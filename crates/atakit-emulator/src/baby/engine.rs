//! Container engine abstraction, archive validator, real Docker/Podman CLI driver,
//! and scripted `MockBabyEngine` for tests.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::future::Future;
use std::io::{Cursor, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::process::Command;
use std::sync::{Arc, Mutex};

use atakit_workload::ContainerEngine;
use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::oneshot;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub const DEFAULT_MAX_IMAGE_UPLOAD_BYTES: usize = 1024 * 1024 * 1024;
pub const DEFAULT_MAX_IMAGE_UNPACKED_BYTES: u64 = 4 * 1024 * 1024 * 1024;
const MAX_ARCHIVE_ENTRIES: u64 = 262_144;
const MAX_ARCHIVE_METADATA_BYTES: usize = 4 * 1024 * 1024;
const ALLOWED_OCI_MANIFEST_MEDIA_TYPES: &[&str] = &[
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
];
const STRIPPED_REF_ANNOTATIONS: &[&str] = &[
    "org.opencontainers.image.ref.name",
    "io.containerd.image.name",
];

/// Sanitize a string for use in container names, tags, and path segments.
pub fn path_key(value: &str) -> String {
    value
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// Collision-resistant lowercase workload tag segment incorporating 128 bits
/// (32 hex chars) of SHA-256 over the exact case-sensitive workload name so
/// case-distinct names (e.g. `App` vs `app`) never share an image-tag prefix.
pub fn workload_tag_segment(workload: &str) -> String {
    let digest = hex::encode(Sha256::digest(workload.as_bytes()));
    let slug = path_key(workload).to_ascii_lowercase();
    let short_slug = &slug[..slug.len().min(32)];
    format!("{short_slug}-{}", &digest[..32])
}

/// Scoped local tag assigned to an uploaded baby image:
/// `localhost/atakit-emu-baby/<runtime_hash>/<workload_seg>/<svc>/<slot>:<short_hex>`.
pub fn scoped_image_tag(
    runtime_hash: &str,
    workload: &str,
    service: &str,
    slot: &str,
    image_id: &str,
) -> String {
    let hex = image_id
        .strip_prefix("sha256:")
        .unwrap_or(image_id)
        .to_ascii_lowercase();
    let short_hex = &hex[..hex.len().min(12)];
    format!(
        "localhost/atakit-emu-baby/{}/{}/{}/{}:{}",
        path_key(runtime_hash).to_ascii_lowercase(),
        workload_tag_segment(workload),
        path_key(service).to_ascii_lowercase(),
        path_key(slot).to_ascii_lowercase(),
        short_hex
    )
}

/// Return the UTF-8 tail of `bytes`, capped at `max_bytes`.
pub fn truncate_logs_tail(bytes: &[u8], max_bytes: usize) -> String {
    if max_bytes == 0 || bytes.is_empty() {
        return String::new();
    }
    let slice = if bytes.len() > max_bytes {
        let mut start = bytes.len() - max_bytes;
        // Skip leading UTF-8 continuation bytes so we don't split a multi-byte char.
        let mut skipped = 0;
        while start < bytes.len() && skipped < 3 && (bytes[start] & 0xC0) == 0x80 {
            start += 1;
            skipped += 1;
        }
        &bytes[start..]
    } else {
        bytes
    };
    let text = String::from_utf8_lossy(slice).into_owned();
    if text.len() <= max_bytes {
        text
    } else {
        // Replacement characters can expand invalid bytes; re-slice cleanly on char boundary.
        let mut start = text.len() - max_bytes;
        while start < text.len() && !text.is_char_boundary(start) {
            start += 1;
        }
        text[start..].to_string()
    }
}

// ── Archive Validation ───────────────────────────────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArchiveLayerUsage {
    pub unpacked_bytes: u64,
    pub entry_count: u64,
}

#[derive(Clone, Copy, Debug)]
struct EntrySlice {
    start: usize,
    end: usize,
}

impl EntrySlice {
    fn bytes(self, archive: &[u8]) -> &[u8] {
        &archive[self.start..self.end]
    }
}

#[derive(Debug)]
enum SanitizedEntry {
    Inline { name: String, data: Vec<u8> },
    Slice { name: String, slice: EntrySlice },
}

#[derive(Debug)]
pub struct ValidatedBabyArchive {
    pub image_id: String,
    pub usage: ArchiveLayerUsage,
    pub uses_hashed_config_name: bool,
    entries: Vec<SanitizedEntry>,
}

impl ValidatedBabyArchive {
    pub fn write_sanitized(&self, body: &[u8], out: &mut impl Write) -> Result<(), String> {
        let mut tar = tar::Builder::new(out);
        for entry in &self.entries {
            let (name, data) = match entry {
                SanitizedEntry::Inline { name, data } => (name.as_str(), data.as_slice()),
                SanitizedEntry::Slice { name, slice } => (name.as_str(), slice.bytes(body)),
            };
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_entry_type(tar::EntryType::Regular);
            header.set_cksum();
            tar.append_data(&mut header, name, data)
                .map_err(|e| format!("write sanitized archive entry {name:?}: {e}"))?;
        }
        tar.finish()
            .map_err(|e| format!("finish sanitized archive: {e}"))
    }

    pub fn to_sanitized_tar(&self, body: &[u8]) -> Result<Vec<u8>, String> {
        let mut out = Vec::with_capacity(body.len());
        self.write_sanitized(body, &mut out)?;
        Ok(out)
    }
}

fn safe_path(path: &Path) -> bool {
    !path.as_os_str().is_empty()
        && path
            .components()
            .all(|c| matches!(c, Component::Normal(_) | Component::CurDir))
}

struct StrictJson(serde_json::Value);

struct StrictValueSeed {
    fold_case: bool,
}

impl<'de> de::DeserializeSeed<'de> for StrictValueSeed {
    type Value = serde_json::Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        struct StrictVisitor {
            fold_case: bool,
        }

        impl<'de> Visitor<'de> for StrictVisitor {
            type Value = serde_json::Value;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("valid JSON without duplicate schema keys")
            }

            fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
                Ok(serde_json::Value::Bool(v))
            }

            fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
                Ok(serde_json::Value::Number(v.into()))
            }

            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
                Ok(serde_json::Value::Number(v.into()))
            }

            fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
                serde_json::Number::from_f64(v)
                    .map(serde_json::Value::Number)
                    .ok_or_else(|| de::Error::custom("invalid JSON number"))
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(serde_json::Value::String(v.to_owned()))
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                Ok(serde_json::Value::String(v))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(serde_json::Value::Null)
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(serde_json::Value::Null)
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut out = Vec::new();
                while let Some(elem) = seq.next_element_seed(StrictValueSeed {
                    fold_case: self.fold_case,
                })? {
                    out.push(elem);
                }
                Ok(serde_json::Value::Array(out))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut out = serde_json::Map::new();
                let mut seen = HashSet::new();
                while let Some(key) = map.next_key::<String>()? {
                    let dedup_key = if self.fold_case {
                        key.to_ascii_lowercase()
                    } else {
                        key.clone()
                    };
                    if !seen.insert(dedup_key) {
                        return Err(de::Error::custom(format!(
                            "duplicate or case-colliding JSON key {key:?}"
                        )));
                    }
                    let child_fold = if !self.fold_case {
                        true
                    } else {
                        !matches!(key.as_str(), "annotations" | "LayerSources")
                    };
                    let value = map.next_value_seed(StrictValueSeed {
                        fold_case: child_fold,
                    })?;
                    out.insert(key, value);
                }
                Ok(serde_json::Value::Object(out))
            }
        }

        deserializer.deserialize_any(StrictVisitor {
            fold_case: self.fold_case,
        })
    }
}

impl<'de> Deserialize<'de> for StrictJson {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        de::DeserializeSeed::deserialize(StrictValueSeed { fold_case: true }, deserializer)
            .map(StrictJson)
    }
}

fn parse_strict_json<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
    if bytes.len() > MAX_ARCHIVE_METADATA_BYTES {
        return Err("image metadata exceeds 4 MiB".into());
    }
    let StrictJson(value) = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
    serde_json::from_value(value).map_err(|e| e.to_string())
}

fn parse_config_json(bytes: &[u8]) -> Result<serde_json::Value, String> {
    if bytes.len() > MAX_ARCHIVE_METADATA_BYTES {
        return Err("image metadata exceeds 4 MiB".into());
    }
    serde_json::from_slice(bytes).map_err(|e| e.to_string())
}

fn entry_slice(entries: &BTreeMap<String, EntrySlice>, name: &str) -> Result<EntrySlice, String> {
    entries
        .get(name)
        .copied()
        .ok_or_else(|| format!("missing image archive entry {name:?}"))
}

#[derive(Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
struct ArchiveDescriptor {
    #[serde(rename = "mediaType", default, skip_serializing_if = "Option::is_none")]
    media_type: Option<String>,
    digest: String,
    size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    urls: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    annotations: Option<BTreeMap<String, String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    platform: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    data: Option<String>,
    #[serde(
        rename = "artifactType",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    artifact_type: Option<String>,
}

fn validate_descriptor(
    desc: &ArchiveDescriptor,
    allowed_media_types: Option<&[&str]>,
) -> Result<(), String> {
    if desc.urls.as_ref().is_some_and(|urls| !urls.is_empty()) {
        return Err("external image descriptor URLs are unsupported".into());
    }
    if desc.data.is_some() {
        return Err("inline image descriptor data is unsupported".into());
    }
    if desc.artifact_type.is_some() {
        return Err("OCI artifact descriptors are unsupported".into());
    }
    if let Some(allowed) = allowed_media_types {
        if let Some(media_type) = desc.media_type.as_deref() {
            if !allowed.contains(&media_type) {
                return Err(format!("unsupported OCI manifest mediaType {media_type:?}"));
            }
        }
    }
    Ok(())
}

fn verified_blob_slice(
    archive: &[u8],
    entries: &BTreeMap<String, EntrySlice>,
    desc: &ArchiveDescriptor,
    allowed_media_types: Option<&[&str]>,
) -> Result<(String, EntrySlice), String> {
    validate_descriptor(desc, allowed_media_types)?;
    let hash = desc
        .digest
        .strip_prefix("sha256:")
        .ok_or("only sha256 image digests are supported")?;
    if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid image digest".into());
    }
    let path = format!("blobs/sha256/{}", hash.to_ascii_lowercase());
    let slice = entry_slice(entries, &path)?;
    let data = slice.bytes(archive);
    if data.len() as u64 != desc.size
        || hex::encode(Sha256::digest(data)) != hash.to_ascii_lowercase()
    {
        return Err("image blob digest or size mismatch".into());
    }
    Ok((path, slice))
}

fn is_ref_annotation(key: &str) -> bool {
    STRIPPED_REF_ANNOTATIONS
        .iter()
        .any(|stripped| key.eq_ignore_ascii_case(stripped))
}

fn strip_ref_annotations(annotations: &mut Option<BTreeMap<String, String>>) {
    if let Some(map) = annotations.as_mut() {
        map.retain(|k, _| !is_ref_annotation(k));
        if map.is_empty() {
            *annotations = None;
        }
    }
}

fn parse_declared_config_hex(config_path: &str) -> Option<String> {
    let is_hex = |s: &str| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit());
    if let Some(rest) = config_path.strip_prefix("blobs/sha256/") {
        if is_hex(rest) {
            return Some(rest.to_ascii_lowercase());
        }
    }
    if let Some(stem) = config_path.strip_suffix(".json") {
        if is_hex(stem) {
            return Some(stem.to_ascii_lowercase());
        }
    }
    None
}

fn validate_embedded_reference(name: &str, config_hex: &str) -> Result<(), String> {
    let lower = name.to_ascii_lowercase();
    let local = lower.strip_prefix("localhost/").unwrap_or(&lower);
    let scoped = local
        .strip_prefix("atakit-baby/")
        .or_else(|| local.strip_prefix("atakit-emu-baby/"));
    let Some(scoped) = scoped else {
        return Ok(());
    };
    if name.contains('@') {
        return Err("archive would overwrite a scoped baby image tag".into());
    }
    let Some((repo, tag)) = scoped.split_once(':') else {
        return Err("archive would overwrite a scoped baby image tag".into());
    };
    if repo.split('/').count() != 3
        || tag.contains(':')
        || (tag != config_hex && tag != &config_hex[..config_hex.len().min(12)])
    {
        return Err("archive would overwrite a scoped baby image tag".into());
    }
    Ok(())
}

/// Validate a single-image Docker or OCI tar archive without extracting files,
/// enforcing unpacked size and entry limits and producing a sanitized archive.
pub fn validate_baby_archive(
    bytes: &[u8],
    max_unpacked_bytes: u64,
) -> Result<ValidatedBabyArchive, String> {
    let mut entries = BTreeMap::new();
    let mut paths = BTreeSet::new();
    let mut links = BTreeMap::new();
    let mut archive = tar::Archive::new(Cursor::new(bytes));
    for (index, entry) in archive.entries().map_err(|e| e.to_string())?.enumerate() {
        let entry = entry.map_err(|e| e.to_string())?;
        if index as u64 >= MAX_ARCHIVE_ENTRIES {
            return Err("too many image archive entries".into());
        }
        let path = entry.path().map_err(|e| e.to_string())?;
        if !safe_path(&path) {
            return Err("unsafe image archive path".into());
        }
        let name = path
            .components()
            .filter_map(|c| match c {
                Component::Normal(s) => Some(s.to_str().ok_or("non-UTF8 archive path")),
                _ => None,
            })
            .collect::<Result<Vec<_>, _>>()?
            .join("/");
        if !paths.insert(name.clone()) {
            return Err("duplicate image archive path".into());
        }
        let kind = entry.header().entry_type();
        if kind.is_dir() {
            continue;
        }
        if kind.is_symlink() || kind.is_hard_link() {
            if entry.size() != 0 {
                return Err("archive link contains data".into());
            }
            let target = entry
                .link_name()
                .map_err(|e| e.to_string())?
                .ok_or("missing archive link target")?;
            let mut resolved = if kind.is_symlink() {
                Path::new(&name)
                    .parent()
                    .unwrap_or(Path::new(""))
                    .to_path_buf()
            } else {
                PathBuf::new()
            };
            for part in target.components() {
                match part {
                    Component::Normal(s) => resolved.push(s),
                    Component::CurDir => {}
                    Component::ParentDir if resolved.pop() => {}
                    _ => return Err("archive link escapes archive root".into()),
                }
            }
            links.insert(
                name,
                resolved
                    .to_str()
                    .ok_or("non-UTF8 archive link")?
                    .to_string(),
            );
            continue;
        }
        if !kind.is_file() {
            return Err("unsupported image archive entry type".into());
        }
        let start = usize::try_from(entry.raw_file_position()).map_err(|e| e.to_string())?;
        let size = usize::try_from(entry.size()).map_err(|e| e.to_string())?;
        let end = start
            .checked_add(size)
            .ok_or("image archive size overflow")?;
        if bytes.get(start..end).is_none() {
            return Err("truncated image archive".into());
        }
        if entries.insert(name, EntrySlice { start, end }).is_some() {
            return Err("duplicate image archive path".into());
        }
    }

    for name in &paths {
        for parent in Path::new(name).ancestors().skip(1) {
            if let Some(parent) = parent.to_str() {
                if links.contains_key(parent) || entries.contains_key(parent) {
                    return Err("archive entry traverses a link or file".into());
                }
            }
        }
    }

    let aliases = links
        .iter()
        .map(|(name, target)| Ok((name.clone(), entry_slice(&entries, target)?)))
        .collect::<Result<Vec<_>, String>>()?;
    entries.extend(aliases);

    let mut layers = Vec::new();
    let mut sanitized_entries = Vec::new();
    let mut emitted_paths = HashSet::new();
    let config_hex;
    let metadata_bytes: u64;
    let metadata_entries: u64;
    let uses_hashed_config_name: bool;

    if entries.contains_key("manifest.json") {
        if entries.contains_key("index.json") {
            return Err("ambiguous Docker and OCI image archive".into());
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct DockerImage {
            #[serde(rename = "Config")]
            config: String,
            #[serde(rename = "RepoTags", default)]
            repo_tags: Option<Vec<String>>,
            #[serde(rename = "Layers")]
            layers: Vec<String>,
            #[serde(rename = "Parent", default)]
            parent: Option<String>,
            #[serde(rename = "LayerSources", default)]
            layer_sources: Option<BTreeMap<String, ArchiveDescriptor>>,
        }
        let manifest_slice = entry_slice(&entries, "manifest.json")?;
        let manifest_raw = manifest_slice.bytes(bytes);
        let images: Vec<DockerImage> = parse_strict_json(manifest_raw)?;
        if images.len() != 1 {
            return Err("upload must contain exactly one image".into());
        }
        let image = &images[0];
        if image.parent.as_deref().is_some_and(|p| !p.is_empty()) {
            return Err("image archive Parent field is unsupported".into());
        }
        if let Some(sources) = &image.layer_sources {
            for desc in sources.values() {
                validate_descriptor(desc, None)?;
            }
        }
        let config_slice = entry_slice(&entries, &image.config)?;
        let config_raw = config_slice.bytes(bytes);
        let _ = parse_config_json(config_raw)?;
        config_hex = hex::encode(Sha256::digest(config_raw));
        if let Some(declared_hex) = parse_declared_config_hex(&image.config) {
            if declared_hex != config_hex {
                return Err(format!(
                    "config blob hash {config_hex} does not match declared {declared_hex}"
                ));
            }
            uses_hashed_config_name = true;
        } else {
            uses_hashed_config_name = false;
        }
        for name in image.repo_tags.iter().flatten() {
            validate_embedded_reference(name, &config_hex)?;
        }

        let sanitized_manifest = serde_json::to_vec(&[serde_json::json!({
            "Config": &image.config,
            "RepoTags": [],
            "Layers": &image.layers,
        })])
        .map_err(|e| e.to_string())?;
        emitted_paths.insert("manifest.json".to_owned());
        sanitized_entries.push(SanitizedEntry::Inline {
            name: "manifest.json".to_owned(),
            data: sanitized_manifest,
        });
        if emitted_paths.insert(image.config.clone()) {
            sanitized_entries.push(SanitizedEntry::Slice {
                name: image.config.clone(),
                slice: config_slice,
            });
        }
        for name in &image.layers {
            let slice = entry_slice(&entries, name)?;
            layers.push(slice.bytes(bytes));
            if emitted_paths.insert(name.clone()) {
                sanitized_entries.push(SanitizedEntry::Slice {
                    name: name.clone(),
                    slice,
                });
            }
        }
        metadata_bytes = (manifest_raw.len() as u64)
            .checked_add(config_raw.len() as u64)
            .ok_or("image metadata size overflow")?;
        metadata_entries = 2;
    } else {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct OciLayout {
            #[serde(rename = "imageLayoutVersion")]
            image_layout_version: String,
        }
        #[derive(Deserialize, Serialize)]
        #[serde(deny_unknown_fields)]
        struct OciIndex {
            #[serde(
                rename = "schemaVersion",
                default,
                skip_serializing_if = "Option::is_none"
            )]
            schema_version: Option<u64>,
            #[serde(rename = "mediaType", default, skip_serializing_if = "Option::is_none")]
            media_type: Option<String>,
            manifests: Vec<ArchiveDescriptor>,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            annotations: Option<BTreeMap<String, String>>,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct OciImageManifest {
            #[serde(rename = "schemaVersion", default)]
            schema_version: Option<u64>,
            #[serde(rename = "mediaType", default)]
            media_type: Option<String>,
            config: ArchiveDescriptor,
            layers: Vec<ArchiveDescriptor>,
            #[serde(default)]
            annotations: Option<BTreeMap<String, String>>,
        }
        let layout_slice = entry_slice(&entries, "oci-layout")?;
        let layout: OciLayout = parse_strict_json(layout_slice.bytes(bytes))?;
        if layout.image_layout_version != "1.0.0" {
            return Err(format!(
                "unsupported OCI layout version {:?}",
                layout.image_layout_version
            ));
        }
        let index_slice = entry_slice(&entries, "index.json")?;
        let index_raw = index_slice.bytes(bytes);
        let mut index: OciIndex = parse_strict_json(index_raw)?;
        if index.schema_version.is_some_and(|v| v != 2) {
            return Err("unsupported OCI index schemaVersion".into());
        }
        if index
            .media_type
            .as_deref()
            .is_some_and(|mt| mt != "application/vnd.oci.image.index.v1+json")
        {
            return Err("unsupported OCI index mediaType".into());
        }
        if index.manifests.len() != 1 {
            return Err("upload must contain exactly one image".into());
        }
        let (manifest_path, manifest_slice) = verified_blob_slice(
            bytes,
            &entries,
            &index.manifests[0],
            Some(ALLOWED_OCI_MANIFEST_MEDIA_TYPES),
        )?;
        let manifest_raw = manifest_slice.bytes(bytes);
        let image: OciImageManifest = parse_strict_json(manifest_raw)?;
        if image.schema_version.is_some_and(|v| v != 2) {
            return Err("unsupported OCI manifest schemaVersion".into());
        }
        if let Some(media_type) = image.media_type.as_deref() {
            if !ALLOWED_OCI_MANIFEST_MEDIA_TYPES.contains(&media_type) {
                return Err(format!("unsupported OCI manifest mediaType {media_type:?}"));
            }
        }
        let (config_path, config_slice) =
            verified_blob_slice(bytes, &entries, &image.config, None)?;
        let config_raw = config_slice.bytes(bytes);
        let _ = parse_config_json(config_raw)?;
        config_hex = image.config.digest["sha256:".len()..].to_ascii_lowercase();
        uses_hashed_config_name = true;

        for annotations in [
            index.annotations.as_ref(),
            index.manifests[0].annotations.as_ref(),
            image.annotations.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            for (key, value) in annotations {
                if is_ref_annotation(key) {
                    validate_embedded_reference(value, &config_hex)?;
                }
            }
        }

        strip_ref_annotations(&mut index.annotations);
        strip_ref_annotations(&mut index.manifests[0].annotations);
        let sanitized_index = serde_json::to_vec(&index).map_err(|e| e.to_string())?;

        emitted_paths.insert("oci-layout".to_owned());
        sanitized_entries.push(SanitizedEntry::Slice {
            name: "oci-layout".to_owned(),
            slice: layout_slice,
        });
        emitted_paths.insert("index.json".to_owned());
        sanitized_entries.push(SanitizedEntry::Inline {
            name: "index.json".to_owned(),
            data: sanitized_index,
        });
        if emitted_paths.insert(manifest_path.clone()) {
            sanitized_entries.push(SanitizedEntry::Slice {
                name: manifest_path,
                slice: manifest_slice,
            });
        }
        if emitted_paths.insert(config_path.clone()) {
            sanitized_entries.push(SanitizedEntry::Slice {
                name: config_path,
                slice: config_slice,
            });
        }
        for desc in &image.layers {
            let (layer_path, slice) = verified_blob_slice(bytes, &entries, desc, None)?;
            layers.push(slice.bytes(bytes));
            if emitted_paths.insert(layer_path.clone()) {
                sanitized_entries.push(SanitizedEntry::Slice {
                    name: layer_path,
                    slice,
                });
            }
        }
        metadata_bytes = (index_raw.len() as u64)
            .checked_add(manifest_raw.len() as u64)
            .and_then(|v| v.checked_add(config_raw.len() as u64))
            .ok_or("image metadata size overflow")?;
        metadata_entries = 3;
    }

    let mut remaining = max_unpacked_bytes
        .checked_sub(metadata_bytes)
        .ok_or("unpacked image exceeds size limit")?;
    let mut remaining_entries = MAX_ARCHIVE_ENTRIES
        .checked_sub(metadata_entries)
        .ok_or("too many unpacked image entries")?;
    for layer in layers {
        let reader: Box<dyn Read + '_> = if layer.starts_with(&[0x1f, 0x8b]) {
            Box::new(flate2::read::MultiGzDecoder::new(layer))
        } else if layer.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
            let mut decoder = zstd::stream::read::Decoder::new(layer).map_err(|e| e.to_string())?;
            decoder.window_log_max(27).map_err(|e| e.to_string())?;
            Box::new(decoder)
        } else {
            Box::new(layer)
        };
        let limit = remaining.checked_add(1).ok_or("image limit overflow")?;
        let mut tar = tar::Archive::new(reader.take(limit));
        let mut declared = 0u64;
        for entry in tar.entries().map_err(|e| e.to_string())? {
            let mut entry = entry.map_err(|e| e.to_string())?;
            remaining_entries = remaining_entries
                .checked_sub(1)
                .ok_or("too many unpacked image entries")?;
            declared = declared
                .checked_add(entry.size())
                .ok_or("unpacked image size overflow")?;
            if declared > remaining {
                return Err("unpacked image exceeds size limit".into());
            }
            if !safe_path(&entry.path().map_err(|e| e.to_string())?) {
                return Err("unsafe layer path".into());
            }
            if entry.header().entry_type().is_gnu_sparse() {
                return Err("sparse image layers are unsupported".into());
            }
            if let Some(extensions) = entry.pax_extensions().map_err(|e| e.to_string())? {
                for extension in extensions {
                    let extension = extension.map_err(|e| e.to_string())?;
                    if extension.key_bytes().starts_with(b"GNU.sparse") {
                        return Err("sparse image layers are unsupported".into());
                    }
                }
            }
        }
        let mut reader = tar.into_inner();
        std::io::copy(&mut reader, &mut std::io::sink()).map_err(|e| e.to_string())?;
        let consumed = limit - reader.limit();
        remaining = remaining
            .checked_sub(consumed)
            .ok_or("unpacked image exceeds size limit")?;
    }

    Ok(ValidatedBabyArchive {
        image_id: format!("sha256:{config_hex}"),
        usage: ArchiveLayerUsage {
            unpacked_bytes: max_unpacked_bytes - remaining,
            entry_count: MAX_ARCHIVE_ENTRIES - remaining_entries,
        },
        uses_hashed_config_name,
        entries: sanitized_entries,
    })
}

// ── Engine Types & Trait ─────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BabyStorageMount {
    pub host_path: PathBuf,
    pub shared_size: Option<u64>,
    pub container_path: String,
    pub read_only: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BabyContainerLaunchSpec {
    pub container_name: String,
    pub image_ref: String,
    pub image_id: String,
    pub workload_name: String,
    pub runtime_hash: String,
    pub parent_service: String,
    pub parent_container_name: String,
    pub parent_host_network: bool,
    pub network: atakit_core::workload_manifest::BabyNetwork,
    pub slot_name: String,
    pub instance_id: String,
    pub uid_slot: u64,
    pub cpuset: Option<String>,
    pub cap_add: Vec<String>,
    pub gpu: bool,
    pub nofile: Option<u64>,
    pub shm_size: u64,
    pub ip_env: bool,
    pub public_ip: String,
    pub internal_ip: String,
    pub read_only_rootfs: bool,
    pub writable_root_dir: Option<PathBuf>,
    pub root_generation: Option<String>,
    pub restart: String,
    pub image_retention: String,
    pub instance_retention: String,
    pub storage_mounts: Vec<BabyStorageMount>,
    pub labels: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContainerRunState {
    Running,
    Exited,
    NotFound,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredBabyContainer {
    pub container_id: String,
    pub container_name: String,
    pub running: bool,
    pub labels: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BabyLogsOutput {
    pub logs: String,
    pub warnings: Vec<String>,
}

/// Async engine interface driving container runtime operations for baby containers.
pub trait BabyEngine: Send + Sync {
    /// Load a validated, sanitized image archive and tag it with `scoped_tag`.
    fn load_image<'a>(
        &'a self,
        sanitized_tar: Vec<u8>,
        expected_image_id: &'a str,
        scoped_tag: &'a str,
        verify_with_image_meta: bool,
    ) -> BoxFuture<'a, Result<String, String>>;

    /// Untag `scoped_tag` and remove `image_id` when unreferenced.
    fn remove_image<'a>(
        &'a self,
        image_id: &'a str,
        scoped_tag: &'a str,
    ) -> BoxFuture<'a, Result<(), String>>;

    /// Launch a baby container and return its runtime container ID.
    fn run_container<'a>(
        &'a self,
        spec: BabyContainerLaunchSpec,
    ) -> BoxFuture<'a, Result<String, String>>;

    /// Inspect the current run state of a baby container.
    fn inspect_container<'a>(
        &'a self,
        container_id: &'a str,
    ) -> BoxFuture<'a, Result<ContainerRunState, String>>;

    /// Stop a baby container (idempotent when already stopped).
    fn stop_container<'a>(&'a self, container_id: &'a str) -> BoxFuture<'a, Result<(), String>>;

    /// Remove a baby container (idempotent when already absent).
    fn remove_container<'a>(&'a self, container_id: &'a str) -> BoxFuture<'a, Result<(), String>>;

    /// Read baby container logs capped at `max_bytes`.
    fn read_logs<'a>(
        &'a self,
        container_id: &'a str,
        max_bytes: usize,
    ) -> BoxFuture<'a, Result<BabyLogsOutput, String>>;

    /// List existing baby containers matching the given label filters (for reconciliation).
    fn list_containers_by_labels<'a>(
        &'a self,
        labels: BTreeMap<String, String>,
    ) -> BoxFuture<'a, Result<Vec<DiscoveredBabyContainer>, String>>;

    /// Remove all labeled baby containers and non-retained baby images for a workload.
    fn cleanup_all<'a>(
        &'a self,
        runtime_hash: &'a str,
        workload_name: &'a str,
        retain_tags: Vec<String>,
    ) -> BoxFuture<'a, Result<usize, String>>;
}

// ── Real CLI Engine (docker / podman) ────────────────────────────────────────

/// Build Docker-compatible `run` arguments.
pub fn build_cli_run_args(spec: &BabyContainerLaunchSpec) -> Vec<String> {
    run_args_for_engine(spec, ContainerEngine::Docker)
}

fn run_args_for_engine(spec: &BabyContainerLaunchSpec, engine: ContainerEngine) -> Vec<String> {
    let mut args = vec!["run".to_string(), "-d".to_string()];

    if spec.read_only_rootfs {
        args.push("--read-only".to_string());
    }

    args.push("--cap-drop=ALL".to_string());
    args.push("--pids-limit=4096".to_string());
    args.push("--ipc=private".into());
    args.push(format!("--shm-size={}", spec.shm_size));
    args.push("--name".to_string());
    args.push(spec.container_name.clone());

    use atakit_core::workload_manifest::BabyNetwork;
    args.push("--network".to_string());
    args.push(match spec.network {
        BabyNetwork::Workload => {
            crate::plan::workload_bridge(&spec.runtime_hash, &spec.workload_name)
        }
        BabyNetwork::None => "none".into(),
        BabyNetwork::Parent if spec.parent_host_network => "host".into(),
        BabyNetwork::Parent => format!("container:{}", spec.parent_container_name),
    });

    if spec.network == BabyNetwork::Workload {
        args.push("--network-alias".into());
        args.push(BabyNetwork::alias(&spec.instance_id, &spec.slot_name));
    }

    let restart = if spec.restart == "on-workload-start" {
        "unless-stopped"
    } else {
        "no"
    };
    args.push("--restart".to_string());
    args.push(restart.to_string());

    if let Some(cpuset) = &spec.cpuset {
        args.push("--cpuset-cpus".to_string());
        args.push(cpuset.clone());
    }

    for cap in &spec.cap_add {
        args.push("--cap-add".to_string());
        args.push(cap.clone());
    }

    if spec.gpu {
        args.push("--device".to_string());
        args.push("nvidia.com/gpu=0".to_string());
    }

    if let Some(nofile) = spec.nofile {
        args.push("--ulimit".to_string());
        args.push(format!("nofile={nofile}:{nofile}"));
    }

    if spec.ip_env {
        args.push("-e".to_string());
        args.push(format!("ATAKIT_PUBLIC_IP={}", spec.public_ip));
        args.push("-e".to_string());
        args.push(format!("ATAKIT_INTERNAL_IP={}", spec.internal_ip));
    }

    for mount in &spec.storage_mounts {
        let mode = if mount.read_only { "ro" } else { "rw" };
        let mode = if mount.shared_size.is_some() {
            // Podman can drop noexec when binding a named tmpfs into a
            // container. Docker only accepts these options on the driver.
            match engine {
                ContainerEngine::Podman => format!("{mode},nocopy,noexec,nosuid,nodev"),
                ContainerEngine::Docker => format!("{mode},nocopy"),
            }
        } else {
            mode.into()
        };
        args.push("-v".to_string());
        args.push(format!(
            "{}:{}:{mode}",
            mount.host_path.display(),
            mount.container_path
        ));
    }

    for (key, value) in &spec.labels {
        args.push("--label".to_string());
        args.push(format!("{key}={value}"));
    }

    args.push(spec.image_ref.clone());
    args
}

#[derive(Debug, Clone)]
pub struct CliBabyEngine {
    binary: PathBuf,
    scratch_dir: PathBuf,
}

impl CliBabyEngine {
    pub fn new(binary: PathBuf, scratch_dir: PathBuf) -> Self {
        Self {
            binary,
            scratch_dir,
        }
    }

    /// Detect `docker` or `podman` on PATH (honoring `ATAKIT_CONTAINER_ENGINE` if set).
    pub fn detect(scratch_dir: PathBuf) -> Result<Self, String> {
        if let Ok(explicit) = std::env::var("ATAKIT_CONTAINER_ENGINE") {
            let trimmed = explicit.trim();
            if !trimmed.is_empty() {
                return Ok(Self::new(PathBuf::from(trimmed), scratch_dir));
            }
        }
        for candidate in ["docker", "podman"] {
            if Command::new(candidate)
                .arg("--version")
                .output()
                .is_ok_and(|o| o.status.success())
            {
                return Ok(Self::new(PathBuf::from(candidate), scratch_dir));
            }
        }
        Err("neither docker nor podman was found on PATH".into())
    }

    fn client_engine(version: &str) -> Result<ContainerEngine, String> {
        // Podman --version echoes argv[0] when installed as "docker".
        // The client section of "version" identifies the actual CLI.
        let client = version
            .lines()
            .find_map(|line| line.strip_prefix("Client:"))
            .map(str::trim);
        match client {
            Some(name) if name.starts_with("Podman") => Ok(ContainerEngine::Podman),
            Some(name) if name.is_empty() || name.starts_with("Docker") => {
                Ok(ContainerEngine::Docker)
            }
            _ => Err("unknown engine for shared directory mounts".into()),
        }
    }

    fn run_args(binary: &Path, spec: &BabyContainerLaunchSpec) -> Result<Vec<String>, String> {
        if !spec.storage_mounts.iter().any(|m| m.shared_size.is_some()) {
            return Ok(build_cli_run_args(spec));
        }
        let engine = Self::client_engine(&Self::exec_sync(binary, &["version"])?)?;
        Ok(run_args_for_engine(spec, engine))
    }

    // A slot may be the first user. Do not let run -v silently create
    // a disk volume, or accept a named volume with a different capacity.
    fn ensure_shared_volume(binary: &Path, volume: &Path, size: u64) -> Result<(), String> {
        atakit_core::memory::validate_size(size)?;
        let name = volume.to_str().ok_or("invalid shared volume name")?;
        let options = crate::plan::shared_volume_options(size);
        let inspect = ["volume", "inspect", name];
        let raw = match Self::exec_sync(binary, &inspect) {
            Ok(raw) => raw,
            Err(_) => {
                Self::exec_sync(
                    binary,
                    &[
                        "volume",
                        "create",
                        "--driver",
                        "local",
                        "--opt",
                        "type=tmpfs",
                        "--opt",
                        "device=tmpfs",
                        "--opt",
                        &format!("o={options}"),
                        name,
                    ],
                )?;
                Self::exec_sync(binary, &inspect)?
            }
        };
        let volumes: serde_json::Value = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
        let volume = &volumes[0];
        let opts = &volume["Options"];
        if volume["Driver"] != "local"
            || opts["type"] != "tmpfs"
            || opts["device"] != "tmpfs"
            || opts["o"] != options
        {
            return Err(format!("invalid shared volume {name}"));
        }
        Ok(())
    }

    fn exec_sync(binary: &Path, args: &[&str]) -> Result<String, String> {
        let output = Command::new(binary)
            .args(args)
            .output()
            .map_err(|e| format!("failed to spawn {}: {e}", binary.display()))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
            let detail = if !stderr.is_empty() { stderr } else { stdout };
            return Err(format!(
                "{} {} failed ({}): {}",
                binary.display(),
                args.first().copied().unwrap_or_default(),
                output.status,
                detail
            ));
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    fn is_not_found_error(err: &str) -> bool {
        let lower = err.to_ascii_lowercase();
        lower.contains("no such container")
            || lower.contains("no such object")
            || lower.contains("no such image")
            || lower.contains("not found")
    }
}

impl BabyEngine for CliBabyEngine {
    fn load_image<'a>(
        &'a self,
        sanitized_tar: Vec<u8>,
        expected_image_id: &'a str,
        scoped_tag: &'a str,
        verify_with_image_meta: bool,
    ) -> BoxFuture<'a, Result<String, String>> {
        let binary = self.binary.clone();
        let scratch_dir = self.scratch_dir.clone();
        let expected_id = expected_image_id.to_string();
        let tag = scoped_tag.to_string();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                std::fs::create_dir_all(&scratch_dir)
                    .map_err(|e| format!("create baby upload scratch dir: {e}"))?;
                let mut scratch = tempfile::NamedTempFile::new_in(&scratch_dir)
                    .map_err(|e| format!("create baby upload scratch file: {e}"))?;
                scratch
                    .write_all(&sanitized_tar)
                    .and_then(|()| scratch.flush())
                    .map_err(|e| format!("write baby upload scratch file: {e}"))?;

                if verify_with_image_meta {
                    let meta_id = atakit_workload::image_meta::read_image_id(scratch.path())
                        .map_err(|e| format!("image metadata verification failed: {e}"))?;
                    if meta_id != expected_id {
                        return Err(format!(
                            "image id mismatch: expected {expected_id}, image_meta reported {meta_id}"
                        ));
                    }
                }

                let tar_path = scratch.path().to_string_lossy().into_owned();
                Self::exec_sync(&binary, &["load", "-i", &tar_path])?;
                let _ = scratch.close();

                let inspected = Self::exec_sync(
                    &binary,
                    &["image", "inspect", "--format", "{{.Id}}", &expected_id],
                )?;
                let actual = inspected.trim().to_string();
                let normalized = if actual.starts_with("sha256:") {
                    actual
                } else {
                    format!("sha256:{actual}")
                };
                if normalized != expected_id {
                    return Err(format!(
                        "loaded image id mismatch: expected {expected_id}, got {normalized}"
                    ));
                }
                Self::exec_sync(&binary, &["tag", &expected_id, &tag])?;
                Ok(expected_id)
            })
            .await
            .map_err(|e| format!("load_image task panicked: {e}"))?
        })
    }

    fn remove_image<'a>(
        &'a self,
        image_id: &'a str,
        scoped_tag: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        let binary = self.binary.clone();
        let id = image_id.to_string();
        let tag = scoped_tag.to_string();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                if let Err(e) = Self::exec_sync(&binary, &["rmi", &tag]) {
                    if !Self::is_not_found_error(&e) {
                        return Err(e);
                    }
                }
                // Remove underlying image only when no other repo tags remain.
                let tags_out = Self::exec_sync(
                    &binary,
                    &["image", "inspect", "--format", "{{len .RepoTags}}", &id],
                );
                if let Ok(count_str) = tags_out {
                    if count_str.trim() == "0" {
                        let _ = Self::exec_sync(&binary, &["rmi", &id]);
                    }
                }
                Ok(())
            })
            .await
            .map_err(|e| format!("remove_image task panicked: {e}"))?
        })
    }

    fn run_container<'a>(
        &'a self,
        spec: BabyContainerLaunchSpec,
    ) -> BoxFuture<'a, Result<String, String>> {
        let binary = self.binary.clone();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                atakit_core::memory::validate_size(spec.shm_size)?;
                let args = Self::run_args(&binary, &spec)?;
                for mount in &spec.storage_mounts {
                    if let Some(size) = mount.shared_size {
                        Self::ensure_shared_volume(&binary, &mount.host_path, size)?;
                    }
                }
                if let Some(root_dir) = &spec.writable_root_dir {
                    std::fs::create_dir_all(root_dir)
                        .map_err(|e| format!("create writable root dir: {e}"))?;
                }
                // Only clear an existing container with the same name if its labels prove
                // it is owned by THIS emulator runtime and workload. Refuse to delete
                // containers belonging to another emulator instance or unrelated workloads.
                let expected_hash = spec
                    .labels
                    .get("io.atakit.runtime-hash")
                    .map(String::as_str)
                    .unwrap_or("");
                let expected_workload = spec
                    .labels
                    .get("io.atakit.workload")
                    .map(String::as_str)
                    .unwrap_or("");
                match Self::exec_sync(
                    &binary,
                    &[
                        "inspect",
                        "--format",
                        "{{.Id}}\t{{index .Config.Labels \"io.atakit.managed\"}}\t{{index .Config.Labels \"io.atakit.runtime-hash\"}}\t{{index .Config.Labels \"io.atakit.workload\"}}",
                        &spec.container_name,
                    ],
                ) {
                    Ok(out) => {
                        let parts: Vec<&str> = out.trim_end().split('\t').collect();
                        let inspected_id = parts.first().copied().unwrap_or("");
                        let owned = parts.len() == 4
                            && !inspected_id.is_empty()
                            && parts[1] == "true"
                            && !expected_hash.is_empty()
                            && parts[2] == expected_hash
                            && parts[3] == expected_workload;
                        if !owned {
                            return Err(format!(
                                "refusing to remove existing container `{}` not owned by this emulator runtime",
                                spec.container_name
                            ));
                        }
                        // Remove by immutable inspected container ID (not name) to eliminate TOCTOU.
                        let _ = Self::exec_sync(&binary, &["rm", "-f", inspected_id]);
                    }
                    Err(e) if Self::is_not_found_error(&e) => {}
                    Err(e) => {
                        return Err(format!(
                            "cannot verify ownership of existing container `{}` before launch: {e}",
                            spec.container_name
                        ));
                    }
                }
                let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
                let out = Self::exec_sync(&binary, &arg_refs)?;
                let id = out.trim().to_string();
                if id.is_empty() {
                    return Err("container engine returned empty container id".into());
                }
                Ok(id)
            })
            .await
            .map_err(|e| format!("run_container task panicked: {e}"))?
        })
    }

    fn inspect_container<'a>(
        &'a self,
        container_id: &'a str,
    ) -> BoxFuture<'a, Result<ContainerRunState, String>> {
        let binary = self.binary.clone();
        let id = container_id.to_string();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                match Self::exec_sync(&binary, &["inspect", "--format", "{{.State.Running}}", &id])
                {
                    Ok(out) => {
                        if out.trim() == "true" {
                            Ok(ContainerRunState::Running)
                        } else {
                            Ok(ContainerRunState::Exited)
                        }
                    }
                    Err(e) if Self::is_not_found_error(&e) => Ok(ContainerRunState::NotFound),
                    Err(e) => Err(e),
                }
            })
            .await
            .map_err(|e| format!("inspect_container task panicked: {e}"))?
        })
    }

    fn stop_container<'a>(&'a self, container_id: &'a str) -> BoxFuture<'a, Result<(), String>> {
        let binary = self.binary.clone();
        let id = container_id.to_string();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                match Self::exec_sync(&binary, &["stop", "-t", "10", &id]) {
                    Ok(_) => Ok(()),
                    Err(e) if Self::is_not_found_error(&e) => Ok(()),
                    Err(e) => Err(e),
                }
            })
            .await
            .map_err(|e| format!("stop_container task panicked: {e}"))?
        })
    }

    fn remove_container<'a>(&'a self, container_id: &'a str) -> BoxFuture<'a, Result<(), String>> {
        let binary = self.binary.clone();
        let id = container_id.to_string();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                match Self::exec_sync(&binary, &["rm", "-f", &id]) {
                    Ok(_) => Ok(()),
                    Err(e) if Self::is_not_found_error(&e) => Ok(()),
                    Err(e) => Err(e),
                }
            })
            .await
            .map_err(|e| format!("remove_container task panicked: {e}"))?
        })
    }

    fn read_logs<'a>(
        &'a self,
        container_id: &'a str,
        max_bytes: usize,
    ) -> BoxFuture<'a, Result<BabyLogsOutput, String>> {
        let binary = self.binary.clone();
        let id = container_id.to_string();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                let output = Command::new(&binary)
                    .args(["logs", "--tail", "10000", &id])
                    .output()
                    .map_err(|e| format!("spawn {} logs: {e}", binary.display()))?;
                if !output.status.success() {
                    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
                    return Err(format!("container logs failed: {stderr}"));
                }
                let mut combined = output.stdout;
                combined.extend_from_slice(&output.stderr);
                Ok(BabyLogsOutput {
                    logs: truncate_logs_tail(&combined, max_bytes),
                    warnings: vec![],
                })
            })
            .await
            .map_err(|e| format!("read_logs task panicked: {e}"))?
        })
    }

    fn list_containers_by_labels<'a>(
        &'a self,
        labels: BTreeMap<String, String>,
    ) -> BoxFuture<'a, Result<Vec<DiscoveredBabyContainer>, String>> {
        let binary = self.binary.clone();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                let mut args = vec![
                    "ps".to_string(),
                    "-a".to_string(),
                    "--no-trunc".to_string(),
                    "--format".to_string(),
                    "{{.ID}}\t{{.Names}}\t{{.State}}\t{{.Labels}}".to_string(),
                ];
                for (k, v) in &labels {
                    args.push("--filter".to_string());
                    args.push(format!("label={k}={v}"));
                }
                let refs: Vec<&str> = args.iter().map(String::as_str).collect();
                let out = Self::exec_sync(&binary, &refs)?;
                let mut found = Vec::new();
                for line in out.lines().filter(|l| !l.trim().is_empty()) {
                    let parts: Vec<&str> = line.splitn(4, '\t').collect();
                    if parts.len() < 3 {
                        continue;
                    }
                    let mut parsed_labels = BTreeMap::new();
                    if let Some(raw_labels) = parts.get(3) {
                        for pair in raw_labels.split(',') {
                            if let Some((k, v)) = pair.split_once('=') {
                                parsed_labels.insert(k.trim().to_string(), v.trim().to_string());
                            }
                        }
                    }
                    found.push(DiscoveredBabyContainer {
                        container_id: parts[0].trim().to_string(),
                        container_name: parts[1].trim().to_string(),
                        running: parts[2].trim().eq_ignore_ascii_case("running"),
                        labels: parsed_labels,
                    });
                }
                Ok(found)
            })
            .await
            .map_err(|e| format!("list_containers_by_labels task panicked: {e}"))?
        })
    }

    fn cleanup_all<'a>(
        &'a self,
        runtime_hash: &'a str,
        workload_name: &'a str,
        retain_tags: Vec<String>,
    ) -> BoxFuture<'a, Result<usize, String>> {
        let binary = self.binary.clone();
        let runtime_hash = runtime_hash.to_string();
        let workload_name = workload_name.to_string();
        Box::pin(async move {
            let mut filter = BTreeMap::new();
            filter.insert("io.atakit.managed".to_string(), "true".to_string());
            filter.insert("io.atakit.kind".to_string(), "baby-container".to_string());
            filter.insert("io.atakit.runtime-hash".to_string(), runtime_hash.clone());
            filter.insert("io.atakit.workload".to_string(), workload_name.clone());
            let containers = self.list_containers_by_labels(filter).await?;
            let mut removed = 0usize;
            for container in containers {
                if self.remove_container(&container.container_id).await.is_ok() {
                    removed += 1;
                }
            }

            let retain_set: HashSet<String> = retain_tags.into_iter().collect();
            let prefix = format!(
                "localhost/atakit-emu-baby/{}/{}/",
                path_key(&runtime_hash).to_ascii_lowercase(),
                workload_tag_segment(&workload_name)
            );
            let _ = tokio::task::spawn_blocking(move || {
                if let Ok(out) = Self::exec_sync(
                    &binary,
                    &["images", "--format", "{{.Repository}}:{{.Tag}}\t{{.ID}}"],
                ) {
                    for line in out.lines() {
                        let Some((tag, id)) = line.split_once('\t') else {
                            continue;
                        };
                        if tag.starts_with(&prefix) && !retain_set.contains(tag) {
                            let _ = Self::exec_sync(&binary, &["rmi", tag]);
                            // Remove the underlying image ID ONLY if no other repo tags
                            // (e.g. from another workload) still reference it.
                            if let Ok(count_str) = Self::exec_sync(
                                &binary,
                                &["image", "inspect", "--format", "{{len .RepoTags}}", id],
                            ) {
                                if count_str.trim() == "0" {
                                    let _ = Self::exec_sync(&binary, &["rmi", id]);
                                }
                            }
                        }
                    }
                }
            })
            .await;

            Ok(removed)
        })
    }
}

// ── Mock Engine for Unit & Integration Tests ─────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MockStep {
    LoadImage,
    RemoveImage,
    RunContainer,
    InspectContainer,
    StopContainer,
    RemoveContainer,
    ReadLogs,
}

#[derive(Debug, Clone)]
struct MockContainer {
    container_id: String,
    spec: BabyContainerLaunchSpec,
    state: ContainerRunState,
    logs: Vec<u8>,
    warnings: Vec<String>,
}

struct LoadBarrier {
    entered_tx: Option<oneshot::Sender<()>>,
    release_rx: Option<oneshot::Receiver<()>>,
}

#[derive(Default)]
struct MockEngineInner {
    /// `image_id -> set of scoped tags`
    images: BTreeMap<String, BTreeSet<String>>,
    /// `container_id -> MockContainer`
    containers: BTreeMap<String, MockContainer>,
    next_container_seq: u64,
    calls: Vec<String>,
    launch_specs: Vec<BabyContainerLaunchSpec>,
    default_logs: Vec<u8>,
    step_counts: HashMap<MockStep, usize>,
    next_faults: HashMap<MockStep, VecDeque<String>>,
    indexed_faults: HashMap<(MockStep, usize), String>,
    always_faults: HashMap<MockStep, String>,
    load_barrier: Option<LoadBarrier>,
}

impl MockEngineInner {
    fn check_fault(&mut self, step: MockStep) -> Result<(), String> {
        let count = self.step_counts.entry(step).or_insert(0);
        *count += 1;
        let current = *count;
        if let Some(msg) = self.always_faults.get(&step) {
            return Err(msg.clone());
        }
        if let Some(msg) = self.indexed_faults.remove(&(step, current)) {
            return Err(msg);
        }
        if let Some(queue) = self.next_faults.get_mut(&step) {
            if let Some(msg) = queue.pop_front() {
                return Err(msg);
            }
        }
        Ok(())
    }
}

/// Deterministic, in-memory `BabyEngine` implementation with scripted failure injection.
#[derive(Clone, Default)]
pub struct MockBabyEngine {
    inner: Arc<Mutex<MockEngineInner>>,
}

impl MockBabyEngine {
    pub fn new() -> Self {
        Self::default()
    }

    /// Inject a one-shot failure on the next call to `step`.
    pub fn fail_next(&self, step: MockStep, message: impl Into<String>) {
        self.inner
            .lock()
            .unwrap()
            .next_faults
            .entry(step)
            .or_default()
            .push_back(message.into());
    }

    /// Inject a failure on the `nth` (1-based) call to `step` since engine creation (or reset).
    pub fn fail_on_call(&self, step: MockStep, call_number: usize, message: impl Into<String>) {
        self.inner
            .lock()
            .unwrap()
            .indexed_faults
            .insert((step, call_number), message.into());
    }

    /// Fail every call to `step` until cleared with `None`.
    pub fn set_always_fail(&self, step: MockStep, message: Option<String>) {
        let mut inner = self.inner.lock().unwrap();
        match message {
            Some(msg) => {
                inner.always_faults.insert(step, msg);
            }
            None => {
                inner.always_faults.remove(&step);
            }
        }
    }

    /// Reset step counters and clear all scripted faults.
    pub fn clear_faults(&self) {
        let mut inner = self.inner.lock().unwrap();
        inner.next_faults.clear();
        inner.indexed_faults.clear();
        inner.always_faults.clear();
        inner.step_counts.clear();
    }

    /// Block the next `load_image` call until the returned sender is fired.
    /// The returned receiver fires as soon as `load_image` begins executing.
    pub fn block_next_load(&self) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
        let (entered_tx, entered_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        self.inner.lock().unwrap().load_barrier = Some(LoadBarrier {
            entered_tx: Some(entered_tx),
            release_rx: Some(release_rx),
        });
        (entered_rx, release_tx)
    }

    pub fn set_default_logs(&self, logs: impl Into<Vec<u8>>) {
        self.inner.lock().unwrap().default_logs = logs.into();
    }

    pub fn set_container_logs(
        &self,
        container_id: &str,
        logs: impl Into<Vec<u8>>,
        warnings: Vec<String>,
    ) {
        let mut inner = self.inner.lock().unwrap();
        if let Some(container) = inner.containers.get_mut(container_id) {
            container.logs = logs.into();
            container.warnings = warnings;
        }
    }

    pub fn set_container_state(&self, container_id: &str, state: ContainerRunState) {
        let mut inner = self.inner.lock().unwrap();
        if let Some(container) = inner.containers.get_mut(container_id) {
            container.state = state;
        }
    }

    pub fn seed_container(
        &self,
        container_id: String,
        spec: BabyContainerLaunchSpec,
        running: bool,
    ) {
        let mut inner = self.inner.lock().unwrap();
        let default_logs = inner.default_logs.clone();
        inner.containers.insert(
            container_id.clone(),
            MockContainer {
                container_id,
                spec,
                state: if running {
                    ContainerRunState::Running
                } else {
                    ContainerRunState::Exited
                },
                logs: default_logs,
                warnings: vec![],
            },
        );
    }

    pub fn calls(&self) -> Vec<String> {
        self.inner.lock().unwrap().calls.clone()
    }

    pub fn launch_specs(&self) -> Vec<BabyContainerLaunchSpec> {
        self.inner.lock().unwrap().launch_specs.clone()
    }

    pub fn container_count(&self) -> usize {
        self.inner.lock().unwrap().containers.len()
    }

    pub fn image_count(&self) -> usize {
        self.inner.lock().unwrap().images.len()
    }

    pub fn has_tag(&self, tag: &str) -> bool {
        self.inner
            .lock()
            .unwrap()
            .images
            .values()
            .any(|tags| tags.contains(tag))
    }
}

impl BabyEngine for MockBabyEngine {
    fn load_image<'a>(
        &'a self,
        _sanitized_tar: Vec<u8>,
        expected_image_id: &'a str,
        scoped_tag: &'a str,
        _verify_with_image_meta: bool,
    ) -> BoxFuture<'a, Result<String, String>> {
        let inner = self.inner.clone();
        let expected_id = expected_image_id.to_string();
        let tag = scoped_tag.to_string();
        Box::pin(async move {
            let release_rx = {
                let mut guard = inner.lock().unwrap();
                guard.calls.push(format!("load:{expected_id}:{tag}"));
                if let Some(mut barrier) = guard.load_barrier.take() {
                    if let Some(tx) = barrier.entered_tx.take() {
                        let _ = tx.send(());
                    }
                    barrier.release_rx.take()
                } else {
                    None
                }
            };
            if let Some(rx) = release_rx {
                let _ = rx.await;
            }
            let mut guard = inner.lock().unwrap();
            guard.check_fault(MockStep::LoadImage)?;
            guard
                .images
                .entry(expected_id.clone())
                .or_default()
                .insert(tag);
            Ok(expected_id)
        })
    }

    fn remove_image<'a>(
        &'a self,
        image_id: &'a str,
        scoped_tag: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        let inner = self.inner.clone();
        let id = image_id.to_string();
        let tag = scoped_tag.to_string();
        Box::pin(async move {
            let mut guard = inner.lock().unwrap();
            guard.calls.push(format!("remove_image:{id}:{tag}"));
            guard.check_fault(MockStep::RemoveImage)?;
            if let Some(tags) = guard.images.get_mut(&id) {
                tags.remove(&tag);
                if tags.is_empty() {
                    guard.images.remove(&id);
                }
            }
            Ok(())
        })
    }

    fn run_container<'a>(
        &'a self,
        spec: BabyContainerLaunchSpec,
    ) -> BoxFuture<'a, Result<String, String>> {
        let inner = self.inner.clone();
        Box::pin(async move {
            let mut guard = inner.lock().unwrap();
            guard.calls.push(format!(
                "run:{}:{}:{}",
                spec.container_name, spec.instance_id, spec.image_id
            ));
            guard.check_fault(MockStep::RunContainer)?;
            if let Some(root_dir) = &spec.writable_root_dir {
                std::fs::create_dir_all(root_dir)
                    .map_err(|e| format!("create writable root dir: {e}"))?;
            }
            // Replace any exited container holding the same container_name.
            guard
                .containers
                .retain(|_, c| c.spec.container_name != spec.container_name);
            guard.next_container_seq += 1;
            let cid = format!("mock-ctr-{:06}", guard.next_container_seq);
            let logs = guard.default_logs.clone();
            guard.launch_specs.push(spec.clone());
            guard.containers.insert(
                cid.clone(),
                MockContainer {
                    container_id: cid.clone(),
                    spec,
                    state: ContainerRunState::Running,
                    logs,
                    warnings: vec![],
                },
            );
            Ok(cid)
        })
    }

    fn inspect_container<'a>(
        &'a self,
        container_id: &'a str,
    ) -> BoxFuture<'a, Result<ContainerRunState, String>> {
        let inner = self.inner.clone();
        let id = container_id.to_string();
        Box::pin(async move {
            let mut guard = inner.lock().unwrap();
            guard.calls.push(format!("inspect:{id}"));
            guard.check_fault(MockStep::InspectContainer)?;
            Ok(guard
                .containers
                .get(&id)
                .map(|c| c.state)
                .unwrap_or(ContainerRunState::NotFound))
        })
    }

    fn stop_container<'a>(&'a self, container_id: &'a str) -> BoxFuture<'a, Result<(), String>> {
        let inner = self.inner.clone();
        let id = container_id.to_string();
        Box::pin(async move {
            let mut guard = inner.lock().unwrap();
            guard.calls.push(format!("stop:{id}"));
            guard.check_fault(MockStep::StopContainer)?;
            if let Some(container) = guard.containers.get_mut(&id) {
                container.state = ContainerRunState::Exited;
            }
            Ok(())
        })
    }

    fn remove_container<'a>(&'a self, container_id: &'a str) -> BoxFuture<'a, Result<(), String>> {
        let inner = self.inner.clone();
        let id = container_id.to_string();
        Box::pin(async move {
            let mut guard = inner.lock().unwrap();
            guard.calls.push(format!("remove:{id}"));
            guard.check_fault(MockStep::RemoveContainer)?;
            guard.containers.remove(&id);
            Ok(())
        })
    }

    fn read_logs<'a>(
        &'a self,
        container_id: &'a str,
        max_bytes: usize,
    ) -> BoxFuture<'a, Result<BabyLogsOutput, String>> {
        let inner = self.inner.clone();
        let id = container_id.to_string();
        Box::pin(async move {
            let mut guard = inner.lock().unwrap();
            guard.calls.push(format!("logs:{id}:{max_bytes}"));
            guard.check_fault(MockStep::ReadLogs)?;
            let Some(container) = guard.containers.get(&id) else {
                return Err(format!("container {id} not found"));
            };
            Ok(BabyLogsOutput {
                logs: truncate_logs_tail(&container.logs, max_bytes),
                warnings: container.warnings.clone(),
            })
        })
    }

    fn list_containers_by_labels<'a>(
        &'a self,
        labels: BTreeMap<String, String>,
    ) -> BoxFuture<'a, Result<Vec<DiscoveredBabyContainer>, String>> {
        let inner = self.inner.clone();
        Box::pin(async move {
            let guard = inner.lock().unwrap();
            let mut out = Vec::new();
            for c in guard.containers.values() {
                if labels
                    .iter()
                    .all(|(k, v)| c.spec.labels.get(k).is_some_and(|cv| cv == v))
                {
                    out.push(DiscoveredBabyContainer {
                        container_id: c.container_id.clone(),
                        container_name: c.spec.container_name.clone(),
                        running: c.state == ContainerRunState::Running,
                        labels: c.spec.labels.clone(),
                    });
                }
            }
            Ok(out)
        })
    }

    fn cleanup_all<'a>(
        &'a self,
        runtime_hash: &'a str,
        workload_name: &'a str,
        retain_tags: Vec<String>,
    ) -> BoxFuture<'a, Result<usize, String>> {
        let inner = self.inner.clone();
        let runtime_hash = runtime_hash.to_string();
        let workload_name = workload_name.to_string();
        Box::pin(async move {
            let mut guard = inner.lock().unwrap();
            guard
                .calls
                .push(format!("cleanup_all:{runtime_hash}:{workload_name}"));
            let before = guard.containers.len();
            guard.containers.retain(|_, c| {
                !(c.spec.runtime_hash == runtime_hash && c.spec.workload_name == workload_name)
            });
            let removed = before - guard.containers.len();

            let retain_set: HashSet<String> = retain_tags.into_iter().collect();
            let prefix = format!(
                "localhost/atakit-emu-baby/{}/{}/",
                path_key(&runtime_hash).to_ascii_lowercase(),
                workload_tag_segment(&workload_name)
            );
            guard.images.retain(|_, tags| {
                tags.retain(|t| !t.starts_with(&prefix) || retain_set.contains(t));
                !tags.is_empty()
            });
            Ok(removed)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn append(tar: &mut tar::Builder<Vec<u8>>, name: &str, bytes: &[u8]) {
        let mut h = tar::Header::new_gnu();
        h.set_size(bytes.len() as u64);
        h.set_mode(0o644);
        h.set_cksum();
        tar.append_data(&mut h, name, bytes).unwrap();
    }

    #[test]
    fn scoped_tag_uses_short_hex_and_normalized_segments() {
        let id = format!("sha256:{}", "ab".repeat(32));
        let lower = scoped_image_tag("deadbeef1234", "app", "api-svc", "worker_1", &id);
        let upper = scoped_image_tag("deadbeef1234", "App", "api-svc", "worker_1", &id);
        assert_ne!(
            lower, upper,
            "case-distinct workload names must not share a tag prefix"
        );
        assert!(lower.starts_with("localhost/atakit-emu-baby/deadbeef1234/app-"));
        assert!(lower.ends_with("/api-svc/worker_1:abababababab"));
    }

    #[test]
    fn truncate_logs_tail_respects_max_bytes_and_utf8() {
        assert_eq!(truncate_logs_tail(b"hello world", 5), "world");
        assert_eq!(truncate_logs_tail(b"hello", 10), "hello");
        assert_eq!(truncate_logs_tail(b"hello", 0), "");
        let utf8 = "αβγδε".as_bytes(); // 2 bytes per char = 10 bytes
        let tail = truncate_logs_tail(utf8, 5);
        assert!(tail.len() <= 5);
        assert_eq!(tail, "δε");
    }

    fn launch_spec() -> BabyContainerLaunchSpec {
        let mut labels = BTreeMap::new();
        labels.insert("io.atakit.managed".into(), "true".into());
        labels.insert("io.atakit.baby-slot".into(), "runner".into());
        BabyContainerLaunchSpec {
            container_name: "baby-api-runner-1".into(),
            image_ref: "localhost/atakit-emu-baby/abcd/api/runner:0123456789ab".into(),
            image_id: format!("sha256:{}", "0".repeat(64)),
            workload_name: "app".into(),
            runtime_hash: "abcd".into(),
            parent_service: "api".into(),
            parent_container_name: "atakit-emu-app-api".into(),
            parent_host_network: false,
            network: atakit_core::workload_manifest::BabyNetwork::Parent,
            slot_name: "runner".into(),
            instance_id: "runner-1".into(),
            uid_slot: 0,
            cpuset: Some("0,1".into()),
            cap_add: vec!["CHOWN".into(), "SETUID".into()],
            gpu: true,
            nofile: Some(65536),
            shm_size: 1 << 30,
            ip_env: true,
            public_ip: "127.0.0.1".into(),
            internal_ip: "127.0.0.1".into(),
            read_only_rootfs: true,
            writable_root_dir: None,
            root_generation: None,
            restart: "manual".into(),
            image_retention: "session".into(),
            instance_retention: "ephemeral".into(),
            storage_mounts: vec![BabyStorageMount {
                host_path: PathBuf::from("/tmp/data/runner"),
                shared_size: None,
                container_path: "/work".into(),
                read_only: false,
            }],
            labels,
        }
    }

    #[test]
    fn workload_network_uses_runtime_bridge_and_per_instance_alias() {
        let mut spec = launch_spec();
        spec.network = atakit_core::workload_manifest::BabyNetwork::Workload;
        spec.instance_id = "alice".into();
        spec.slot_name = "strategy".into();
        let bridge = crate::plan::workload_bridge(&spec.runtime_hash, &spec.workload_name);
        let args = build_cli_run_args(&spec);
        assert!(args
            .windows(2)
            .any(|p| p[0] == "--network" && p[1] == bridge));
        assert!(args
            .windows(2)
            .any(|p| p == ["--network-alias", "alice.strategy.baby"]));
        assert!(!args
            .iter()
            .any(|arg| arg == "-p" || arg == "host" || arg.starts_with("container:")));
    }

    #[test]
    fn isolated_slot_never_joins_parent_even_in_host_mode() {
        use atakit_core::workload_manifest::BabyNetwork;
        let mut spec = launch_spec();
        for host in [false, true] {
            spec.parent_host_network = host;
            for mode in [BabyNetwork::Parent, BabyNetwork::None] {
                spec.network = mode;
                let args = build_cli_run_args(&spec);
                let networks: Vec<_> = args
                    .windows(2)
                    .filter(|w| w[0] == "--network")
                    .map(|w| w[1].as_str())
                    .collect();
                let expected = match (mode, host) {
                    (BabyNetwork::None, _) => "none",
                    (_, true) => "host",
                    (_, false) => "container:atakit-emu-app-api",
                };
                assert_eq!(networks, [expected]);
                assert!(args.contains(&"--ipc=private".into()));
            }
        }
    }

    #[test]
    fn build_cli_run_args_includes_all_required_flags() {
        let spec = launch_spec();
        let args = build_cli_run_args(&spec);
        assert!(args.contains(&"--ipc=private".into()));
        assert!(args.contains(&"--shm-size=1073741824".into()));
        assert!(args.contains(&"--read-only".to_string()));
        assert!(args.contains(&"--cap-drop=ALL".to_string()));
        assert!(args.contains(&"--pids-limit=4096".to_string()));
        assert!(args.contains(&"container:atakit-emu-app-api".to_string()));
        assert!(args.contains(&"--cpuset-cpus".to_string()));
        assert!(args.contains(&"0,1".to_string()));
        assert!(args.contains(&"--cap-add".to_string()));
        assert!(args.contains(&"CHOWN".to_string()));
        assert!(args.contains(&"nvidia.com/gpu=0".to_string()));
        assert!(args.contains(&"ATAKIT_PUBLIC_IP=127.0.0.1".to_string()));
        assert!(args.contains(&"ATAKIT_INTERNAL_IP=127.0.0.1".to_string()));
        assert!(args.contains(&"/tmp/data/runner:/work:rw".to_string()));
        assert!(args.contains(&"io.atakit.managed=true".to_string()));
    }

    #[test]
    fn shared_mounts_use_the_client_identity() {
        for (version, expected) in [
            (
                "Client:        Podman Engine\nVersion: 5.7.0",
                ContainerEngine::Podman,
            ),
            (
                "Client: Docker Engine - Community\n Version: 28",
                ContainerEngine::Docker,
            ),
            ("Client:\n Version: 26", ContainerEngine::Docker),
        ] {
            assert_eq!(CliBabyEngine::client_engine(version).unwrap(), expected);
        }
        assert!(CliBabyEngine::client_engine("docker version 5.7.0").is_err());
    }

    #[test]
    fn shared_mount_flags_are_engine_specific_and_leave_disks_unchanged() {
        let mut spec = launch_spec();
        for (read_only, mode) in [(true, "ro"), (false, "rw")] {
            spec.storage_mounts.push(BabyStorageMount {
                host_path: "bus".into(),
                shared_size: Some(1 << 20),
                container_path: "/bus".into(),
                read_only,
            });
            for (engine, flags) in [
                (ContainerEngine::Docker, "nocopy"),
                (ContainerEngine::Podman, "nocopy,noexec,nosuid,nodev"),
            ] {
                let args = run_args_for_engine(&spec, engine);
                assert!(args.contains(&format!("bus:/bus:{mode},{flags}")));
                assert!(args.contains(&"/tmp/data/runner:/work:rw".into()));
            }
            spec.storage_mounts.pop();
        }
    }

    #[test]
    #[ignore = "requires rootless Podman and cached docker.io/library/alpine:3.22"]
    fn podman_applies_generated_shared_mount_flags() {
        let binary = Path::new("podman");
        let dir = tempfile::tempdir().unwrap();
        let name = format!(
            "atakit-mount-test-{}",
            crate::plan::runtime_hash(dir.path()).unwrap()
        );
        let mut spec = launch_spec();
        spec.storage_mounts = vec![BabyStorageMount {
            host_path: name.clone().into(),
            shared_size: Some(1 << 20),
            container_path: "/bus".into(),
            read_only: true,
        }];
        let args = CliBabyEngine::run_args(binary, &spec).unwrap();
        let podman = std::env::split_paths(&std::env::var_os("PATH").unwrap())
            .map(|path| path.join("podman"))
            .find(|path| path.is_file())
            .unwrap();
        let alias = dir.path().join("docker");
        std::os::unix::fs::symlink(podman.canonicalize().unwrap(), &alias).unwrap();
        assert_eq!(CliBabyEngine::run_args(&alias, &spec).unwrap(), args);
        let volume = args.windows(2).find(|pair| pair[0] == "-v").unwrap();
        CliBabyEngine::ensure_shared_volume(binary, Path::new(&name), 1 << 20).unwrap();
        let result = CliBabyEngine::exec_sync(
            binary,
            &[
                "run",
                "--rm",
                "--pull=never",
                "--network=none",
                &volume[0],
                &volume[1],
                "docker.io/library/alpine:3.22",
                "cat",
                "/proc/mounts",
            ],
        );
        CliBabyEngine::exec_sync(binary, &["volume", "rm", &name]).unwrap();
        let mounts = result.unwrap();
        let options = mounts
            .lines()
            .map(|line| line.split_whitespace().collect::<Vec<_>>())
            .find(|fields| fields[1] == "/bus")
            .unwrap()[3];
        for flag in ["ro", "noexec", "nosuid", "nodev"] {
            assert!(options.split(',').any(|o| o == flag), "{options}");
        }
    }

    #[test]
    fn validate_archive_rejects_multi_image_and_tampered_config_hash() {
        let cfg = br#"{"architecture":"amd64","os":"linux"}"#;
        let bad_hex = "a".repeat(64);
        let mut tar = tar::Builder::new(Vec::new());
        append(
            &mut tar,
            "manifest.json",
            format!(r#"[{{"Config":"{bad_hex}.json","Layers":[]}}]"#).as_bytes(),
        );
        append(&mut tar, &format!("{bad_hex}.json"), cfg);
        let bytes = tar.into_inner().unwrap();
        let err = validate_baby_archive(&bytes, 1024 * 1024).unwrap_err();
        assert!(err.contains("does not match declared"), "{err}");

        let mut multi = tar::Builder::new(Vec::new());
        append(
            &mut multi,
            "manifest.json",
            br#"[{"Config":"config.json","Layers":[]},{"Config":"config.json","Layers":[]}]"#,
        );
        append(&mut multi, "config.json", cfg);
        let bytes = multi.into_inner().unwrap();
        let err = validate_baby_archive(&bytes, 1024 * 1024).unwrap_err();
        assert!(err.contains("exactly one image"), "{err}");
    }
}
