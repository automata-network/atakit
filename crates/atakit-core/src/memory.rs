//! Format 18 private shared memory and named, workload-local tmpfs mounts.
use crate::storage_access::{self, StorageAccess};
use serde::{Deserialize, Deserializer, Serialize};
use std::{collections::BTreeMap, path::Path};

pub const FORMAT: u32 = 18;
pub const MIB: u64 = 1 << 20;
pub const DEFAULT_SHM_SIZE: u64 = 64 * MIB;
pub const MAX_SIZE: u64 = 128 << 30;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SharedDir {
    pub size: u64,
}

pub type SharedDirs = BTreeMap<String, SharedDir>;

pub fn validate_size(bytes: u64) -> Result<(), String> {
    if !(MIB..=MAX_SIZE).contains(&bytes) || !bytes.is_multiple_of(MIB) {
        return Err("size must be a whole number of MiB from 1MB through 128GB".into());
    }
    Ok(())
}

pub fn parse_size(input: &str) -> Result<u64, String> {
    let (digits, factor) = input
        .strip_suffix("MB")
        .map(|s| (s, MIB))
        .or_else(|| input.strip_suffix("GB").map(|s| (s, 1024 * MIB)))
        .ok_or("size requires an MB or GB suffix")?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err("expected unsigned decimal digits before MB or GB".into());
    }
    let bytes = digits
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(factor))
        .ok_or("size overflow")?;
    validate_size(bytes)?;
    Ok(bytes)
}

// Absent in older formats. An explicitly supplied null is never valid.
pub fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

// Empty strings represent absent disk-only fields internally. Never accept
// them as user input, including alongside a shared-dir source.
pub fn nonempty<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    let s = String::deserialize(d)?;
    if s.is_empty() {
        return Err(serde::de::Error::custom("empty storage field"));
    }
    Ok(s)
}

pub fn validate_dirs(format: u32, dirs: Option<&SharedDirs>) -> Result<(), String> {
    if format < FORMAT {
        return if dirs.is_none() {
            Ok(())
        } else {
            Err("shared-dirs requires format 18".into())
        };
    }
    for (name, dir) in dirs.ok_or("format 18 requires shared-dirs")? {
        validate_name(name)?;
        validate_size(dir.size).map_err(|e| format!("shared-dirs.{name}: {e}"))?;
    }
    Ok(())
}

pub fn validate_name(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name.starts_with('-')
        || name.len() > 255
        || !name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c))
    {
        return Err(format!("invalid shared directory name {name:?}"));
    }
    Ok(())
}

pub struct BabyStorage<'a> {
    pub writable_root: bool,
    pub scope: &'a str,
    pub retention: &'a str,
    pub parent_access: Option<&'a [StorageAccess]>,
}

pub struct Mount<'a> {
    pub shared: Option<&'a str>,
    pub disk: &'a str,
    pub base: &'a str,
    pub path: &'a str,
    pub access: Option<&'a [StorageAccess]>,
    pub baby: Option<BabyStorage<'a>>,
}

/// Check both source and compiled services, including slot grants. The
/// caller separately validates disk-specific rules for the selected format.
pub fn validate_service<'a>(
    format: u32,
    dirs: Option<&SharedDirs>,
    size: Option<u64>,
    mounts: impl Iterator<Item = Mount<'a>>,
    parent: impl Iterator<Item = Mount<'a>> + Clone,
) -> Result<(), String> {
    if format >= FORMAT {
        validate_size(size.ok_or("format 18 requires shm-size")?)
            .map_err(|e| format!("shm-size: {e}"))?;
    } else if size.is_some() {
        return Err("shm-size requires format 18".into());
    }
    let mut destinations: Vec<(&Path, bool)> = vec![];
    for mount in mounts {
        if format >= FORMAT {
            let dest = Path::new(mount.path);
            // Portal supplies its own /tmp mount for prepared writable roots.
            if dest == Path::new("/tmp") && mount.baby.as_ref().is_some_and(|b| b.writable_root) {
                return Err("mount-path /tmp is reserved for writable baby roots".into());
            }
            let shared = mount.shared.is_some();
            let overlaps = |other: &Path| dest.starts_with(other) || other.starts_with(dest);
            if !dest.is_absolute()
                || mount.path.contains([':', ',', '\0'])
                || mount.path.split('/').any(|s| s == "..")
                || ["/dev/shm", "/run/atakit-portal.sock", "/atakit-portal"]
                    .iter()
                    .any(|p| overlaps(Path::new(p)))
                // Nested disk mounts are valid. A shared directory must
                // never hide or be hidden by another storage destination.
                || destinations.iter().any(|&(path, other_shared)| {
                    dest == path || ((shared || other_shared) && overlaps(path))
                })
            {
                return Err(format!(
                    "invalid or conflicting storage mount-path {:?}",
                    mount.path
                ));
            }
            destinations.push((dest, shared));
        }
        let Some(name) = mount.shared else {
            if mount.disk.is_empty() || mount.base.is_empty() {
                return Err("storage requires disk and base-path or shared-dir".into());
            }
            if let Some(BabyStorage {
                scope, retention, ..
            }) = mount.baby
            {
                if scope.is_empty() || retention.is_empty() {
                    return Err("baby disk storage requires scope and retention".into());
                }
            }
            continue;
        };
        if format < FORMAT {
            return Err("shared-dir requires format 18".into());
        }
        if !dirs.is_some_and(|d| d.contains_key(name)) {
            return Err(format!("undefined shared-dir {name:?}"));
        }
        if !mount.disk.is_empty() || !mount.base.is_empty() {
            return Err("shared-dir forbids disk and base-path".into());
        }
        let rights = mount.access.ok_or("shared-dir requires access")?;
        storage_access::validate_access(rights, false)?;
        if rights.contains(&StorageAccess::Execute) {
            return Err("shared-dir forbids execute".into());
        }
        if let Some(BabyStorage {
            scope,
            retention,
            parent_access,
            ..
        }) = mount.baby
        {
            if !scope.is_empty() || !retention.is_empty() {
                return Err("shared-dir forbids scope and retention".into());
            }
            let grant = parent_access.unwrap_or_default();
            storage_access::validate_access(grant, true)?;
            if grant.contains(&StorageAccess::Execute) {
                return Err("shared-dir forbids parent execute".into());
            }
            for p in parent.clone().filter(|p| p.shared == Some(name)) {
                if !p
                    .access
                    .is_some_and(|a| a.iter().all(|r| grant.contains(r)))
                {
                    return Err(format!(
                        "parent mount of {name:?} contradicts parent-access"
                    ));
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sizes_are_exact_and_bounded() {
        for (s, n) in [
            ("1MB", MIB),
            ("64MB", DEFAULT_SHM_SIZE),
            ("1024MB", 1 << 30),
            ("4GB", 4 << 30),
            ("128GB", MAX_SIZE),
            ("131072MB", MAX_SIZE),
        ] {
            assert_eq!(parse_size(s), Ok(n));
        }
        for s in [
            "",
            "0MB",
            "-1MB",
            "+1GB",
            "1.5GB",
            "1GB ",
            " 1MB",
            "1 MB",
            "1gb",
            "100",
            "1TB",
            "1GB,size=0",
            "18446744073709551615GB",
            "18446744073709551616MB",
            "131073MB",
            "129GB",
        ] {
            assert!(parse_size(s).is_err(), "{s}");
        }
        for n in [0, MIB - 1, MIB + 1, MAX_SIZE + 1, u64::MAX] {
            assert!(validate_size(n).is_err())
        }
    }
}
