use crate::config::{Config, KeyMode, KeyType};
use anyhow::{bail, Context, Result};
use atakit_attestation_client::portal::channel::PortalHttpClient;
use atakit_cloud::cli::DiskUnlockArgs;
use atakit_core::Env;
use k256::ecdsa::SigningKey;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    path::Path,
    time::Duration,
};
use zeroize::{Zeroize, Zeroizing};

const MAX_MEASUREMENT_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const MEASUREMENT_READ_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_PASSPHRASE_BYTES: usize = 4096;
/// Must match the portal's `MAX_DISK_UNLOCK_BODY_BYTES` limit.
const MAX_DISK_UNLOCK_JSON_BODY_BYTES: usize = 8192;

/// Immediately mark an inherited extra passphrase FD (`>= 3`) close-on-exec
/// before any helper subprocess (such as `[keys]` command resolvers or cloud
/// provider preflight checks) can be spawned. Does not consume bytes or
/// replace full descriptor validation.
pub(crate) fn protect_passphrase_fd(fd: Option<u32>) {
    if let Some(fd) = fd {
        set_fd_cloexec_best_effort(fd);
    }
}

/// Immediately mark any inherited extra FDs (`>= 3`) referenced by
/// `--disk-passphrase-fd NAME=FD` close-on-exec before any helper subprocess
/// can be spawned. Does not consume bytes or replace full spec validation.
pub(crate) fn protect_named_passphrase_fds(fds: &[String]) {
    for spec in fds {
        if let Some((_, raw_fd)) = spec.split_once('=') {
            if let Ok(fd) = raw_fd.parse::<u32>() {
                set_fd_cloexec_best_effort(fd);
            }
        }
    }
}

fn set_fd_cloexec_best_effort(fd: u32) {
    if fd < 3 {
        return;
    }
    if let Ok(raw_fd) = i32::try_from(fd) {
        // SAFETY: fcntl(F_SETFD, FD_CLOEXEC) is safe on any fd number (returns EBADF if closed).
        let _ = unsafe { nix::libc::fcntl(raw_fd, nix::libc::F_SETFD, nix::libc::FD_CLOEXEC) };
    }
}

/// Preloaded per-disk passphrases supplied via `--disk-passphrase-file` or
/// `--disk-passphrase-fd`. Never persisted to disk or serialized.
#[derive(Default)]
pub(crate) struct DiskPassphrases {
    entries: BTreeMap<String, Zeroizing<String>>,
    expected_archive_sha256: Option<[u8; 32]>,
}

impl DiskPassphrases {
    pub(crate) fn get(&self, disk: &str) -> Option<&Zeroizing<String>> {
        self.entries.get(disk)
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub(crate) fn with_expected_archive_sha256(mut self, digest: [u8; 32]) -> Self {
        if !self.entries.is_empty() {
            self.expected_archive_sha256 = Some(digest);
        }
        self
    }

    pub(crate) fn verify_archive_sha256(&self, actual: &[u8; 32]) -> Result<()> {
        if let Some(expected) = self.expected_archive_sha256 {
            if &expected != actual {
                bail!(
                    "workload archive changed after disk passphrases were loaded; \
                     refusing to unlock disks for a different archive"
                );
            }
        }
        Ok(())
    }
}

/// Resolve an optional single-disk passphrase from `--passphrase-file` or
/// `--passphrase-fd`. Returns `Ok(None)` when interactive `/dev/tty` entry
/// should be used.
pub(crate) fn resolve_single_passphrase(
    file: Option<&Path>,
    fd: Option<u32>,
) -> Result<Option<Zeroizing<String>>> {
    match (file, fd) {
        (Some(_), Some(_)) => {
            bail!("--passphrase-file and --passphrase-fd cannot be used together")
        }
        (Some(path), None) => read_passphrase_file(path).map(Some),
        (None, Some(fd)) => read_passphrase_fd(fd).map(Some),
        (None, None) => Ok(None),
    }
}

/// Validate `--disk-passphrase-file` and `--disk-passphrase-fd` entries without
/// consuming pipe file descriptors (used during `--check-only` preflight).
///
/// Always sets `FD_CLOEXEC` on validated inherited descriptors `>= 3`. When
/// `detach_stdin_file` is true (standalone `--check-only` preflight), redirects
/// a regular file on fd 0 to `/dev/null` so downstream preflight child processes
/// cannot seek and read the secret file.
pub(crate) fn validate_named_passphrase_specs(
    files: &[String],
    fds: &[String],
    declared: &BTreeMap<String, Vec<String>>,
    yes: bool,
    detach_stdin_file: bool,
) -> Result<()> {
    let mut seen_disks = std::collections::BTreeSet::new();
    let mut seen_fds = std::collections::BTreeSet::new();
    for spec in files {
        let (name, raw_path) = split_disk_passphrase_spec(spec, "--disk-passphrase-file")?;
        validate_named_passphrase_target(name, declared, &seen_disks)?;
        seen_disks.insert(name.to_string());
        let _file = open_checked_passphrase_file(Path::new(raw_path))
            .with_context(|| format!("validate passphrase file for disk '{name}'"))?;
    }
    for spec in fds {
        let (name, raw_fd) = split_disk_passphrase_spec(spec, "--disk-passphrase-fd")?;
        validate_named_passphrase_target(name, declared, &seen_disks)?;
        seen_disks.insert(name.to_string());
        let fd: u32 = raw_fd.parse().map_err(|_| {
            anyhow::anyhow!(
                "invalid file descriptor for disk '{name}' in --disk-passphrase-fd; expected an unsigned integer"
            )
        })?;
        if !seen_fds.insert(fd) {
            bail!("duplicate passphrase file descriptor {fd} in --disk-passphrase-fd");
        }
        if fd == 0 && !yes {
            bail!(
                "reading a disk passphrase from stdin (fd 0) requires --yes so it does not \
                 conflict with interactive confirmation prompts"
            );
        }
        let file = open_checked_passphrase_fd(fd)
            .with_context(|| format!("validate passphrase fd {fd} for disk '{name}'"))?;
        if detach_stdin_file && fd == 0 && file.metadata().map(|m| m.is_file()).unwrap_or(false) {
            detach_fd_to_dev_null(0)?;
        }
    }
    Ok(())
}

/// Validate and load `--disk-passphrase-file NAME=PATH` and
/// `--disk-passphrase-fd NAME=FD` entries against the workload's declared
/// disks before provisioning or sending `/init`.
pub(crate) fn load_named_passphrases(
    files: &[String],
    fds: &[String],
    declared: &BTreeMap<String, Vec<String>>,
    yes: bool,
) -> Result<DiskPassphrases> {
    validate_named_passphrase_specs(files, fds, declared, yes, false)?;
    let mut entries: BTreeMap<String, Zeroizing<String>> = BTreeMap::new();
    for spec in files {
        let (name, raw_path) = split_disk_passphrase_spec(spec, "--disk-passphrase-file")?;
        let secret = read_passphrase_file(Path::new(raw_path))
            .with_context(|| format!("read passphrase file for disk '{name}'"))?;
        entries.insert(name.to_string(), secret);
    }
    for spec in fds {
        let (name, raw_fd) = split_disk_passphrase_spec(spec, "--disk-passphrase-fd")?;
        let fd: u32 = raw_fd.parse().expect("validated above");
        let secret = read_passphrase_fd(fd)
            .with_context(|| format!("read passphrase fd {fd} for disk '{name}'"))?;
        entries.insert(name.to_string(), secret);
    }
    Ok(DiskPassphrases {
        entries,
        expected_archive_sha256: None,
    })
}

fn split_disk_passphrase_spec<'a>(spec: &'a str, flag: &str) -> Result<(&'a str, &'a str)> {
    let Some((name, value)) = spec.split_once('=') else {
        bail!("invalid {flag} entry; expected NAME=VALUE");
    };
    validate_disk_name(name).with_context(|| format!("invalid disk name '{name}' in {flag}"))?;
    if value.is_empty() {
        bail!("{flag} for disk '{name}' cannot have an empty value");
    }
    Ok((name, value))
}

fn validate_named_passphrase_target(
    name: &str,
    declared: &BTreeMap<String, Vec<String>>,
    existing: &std::collections::BTreeSet<String>,
) -> Result<()> {
    if existing.contains(name) {
        bail!("duplicate disk passphrase source for disk '{name}'");
    }
    let Some(methods) = declared.get(name) else {
        bail!("disk '{name}' is not declared by this workload");
    };
    if !methods.iter().any(|method| method == "passphrase") {
        bail!("disk '{name}' does not use passphrase unlock");
    }
    Ok(())
}

fn open_checked_passphrase_file(path: &Path) -> Result<std::fs::File> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)
        .context("open passphrase file")?;
    let metadata = file.metadata().context("stat passphrase file")?;
    if !metadata.is_file() {
        bail!("passphrase file must be a regular file");
    }
    let euid = unsafe { nix::libc::geteuid() };
    if metadata.uid() != euid {
        bail!("passphrase file must be owned by the current user");
    }
    if metadata.permissions().mode() & 0o077 != 0 {
        bail!(
            "passphrase file must not be accessible to group or others (expected permissions 0600 or 0400)"
        );
    }
    Ok(file)
}

fn read_passphrase_file(path: &Path) -> Result<Zeroizing<String>> {
    let file = open_checked_passphrase_file(path)?;
    read_passphrase_from_reader(file)
}

fn open_checked_passphrase_fd(fd: u32) -> Result<std::fs::File> {
    use std::os::fd::{FromRawFd, OwnedFd};
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    if fd == 1 || fd == 2 {
        bail!("passphrase file descriptor cannot be stdout (1) or stderr (2)");
    }
    let raw_fd = i32::try_from(fd).context("passphrase file descriptor out of range")?;
    // Duplicate with CLOEXEC first so the kernel validates raw_fd (returning EBADF if closed).
    // SAFETY: fcntl(F_DUPFD_CLOEXEC) validates raw_fd in the kernel and returns a new owned fd or -1.
    let dup_fd = unsafe { nix::libc::fcntl(raw_fd, nix::libc::F_DUPFD_CLOEXEC, 0) };
    if dup_fd < 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("duplicate passphrase file descriptor {fd}"));
    }
    // SAFETY: dup_fd is a freshly created, valid, exclusively owned file descriptor.
    let owned = unsafe { OwnedFd::from_raw_fd(dup_fd) };
    // Reject terminal descriptors so secrets are never echoed on --passphrase-fd 0.
    // SAFETY: dup_fd is a valid open descriptor owned by `owned`.
    if unsafe { nix::libc::isatty(dup_fd) } == 1 {
        bail!(
            "passphrase file descriptor {fd} is a terminal; omit --passphrase-fd to use the \
             no-echo interactive prompt"
        );
    }
    // Mark inherited extra descriptors (>= 3) close-on-exec so cloud provider CLIs and QEMU
    // child processes spawned later cannot inherit and read the secret descriptor.
    if raw_fd >= 3 {
        // SAFETY: raw_fd was just validated as open by F_DUPFD_CLOEXEC above.
        let rc = unsafe { nix::libc::fcntl(raw_fd, nix::libc::F_SETFD, nix::libc::FD_CLOEXEC) };
        if rc < 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("set FD_CLOEXEC on passphrase file descriptor {fd}"));
        }
    }
    let file = std::fs::File::from(owned);
    let metadata = file
        .metadata()
        .with_context(|| format!("stat passphrase file descriptor {fd}"))?;
    if metadata.is_file() {
        let euid = unsafe { nix::libc::geteuid() };
        if metadata.uid() != euid {
            bail!("passphrase file descriptor {fd} points to a file not owned by the current user");
        }
        if metadata.permissions().mode() & 0o077 != 0 {
            bail!(
                "passphrase file descriptor {fd} points to a file accessible to group or others (expected permissions 0600 or 0400)"
            );
        }
    }
    Ok(file)
}

fn detach_fd_to_dev_null(target_fd: i32) -> Result<()> {
    use std::os::fd::AsRawFd;
    let dev_null = std::fs::File::open("/dev/null").context("open /dev/null")?;
    // SAFETY: dev_null is a valid open fd and target_fd is a valid process fd.
    let rc = unsafe { nix::libc::dup2(dev_null.as_raw_fd(), target_fd) };
    if rc < 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("redirect fd {target_fd} to /dev/null"));
    }
    Ok(())
}

fn read_passphrase_fd(fd: u32) -> Result<Zeroizing<String>> {
    let file = open_checked_passphrase_fd(fd)?;
    // If stdin (fd 0) points to a seekable regular file, redirect fd 0 to
    // /dev/null immediately after duplicating it with F_DUPFD_CLOEXEC so no
    // child process inheriting stdin can lseek(0, 0, SEEK_SET) and re-read it.
    if fd == 0 && file.metadata().map(|m| m.is_file()).unwrap_or(false) {
        detach_fd_to_dev_null(0)?;
    }
    read_passphrase_from_reader(file)
}

fn encode_unlock_body(passphrase: &str) -> Result<Zeroizing<Vec<u8>>> {
    #[derive(serde::Serialize)]
    struct Body<'a> {
        passphrase: &'a str,
    }
    struct BoundedWriter<'a> {
        buf: &'a mut Vec<u8>,
        limit: usize,
        overflowed: bool,
    }
    impl Write for BoundedWriter<'_> {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            if self.buf.len().saturating_add(data.len()) > self.limit {
                self.overflowed = true;
                return Err(std::io::Error::other("unlock JSON body exceeds limit"));
            }
            self.buf.extend_from_slice(data);
            Ok(data.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    // Pre-allocate the full portal request budget so serde_json never reallocates
    // the buffer and leaves an unzeroized copy on the heap.
    let mut body = Zeroizing::new(Vec::with_capacity(MAX_DISK_UNLOCK_JSON_BODY_BYTES));
    let mut writer = BoundedWriter {
        buf: &mut body,
        limit: MAX_DISK_UNLOCK_JSON_BODY_BYTES,
        overflowed: false,
    };
    match serde_json::to_writer(&mut writer, &Body { passphrase }) {
        Ok(()) => Ok(body),
        Err(_) if writer.overflowed => bail!(
            "JSON-encoded passphrase exceeds the {MAX_DISK_UNLOCK_JSON_BODY_BYTES}-byte portal request limit"
        ),
        Err(error) => Err(error.into()),
    }
}

fn read_passphrase_from_reader(reader: impl Read) -> Result<Zeroizing<String>> {
    // Allow up to MAX_PASSPHRASE_BYTES plus a trailing CRLF plus 1 sentinel byte,
    // and pre-allocate the full capacity so Vec growth never leaves unzeroized copies.
    let max_read = MAX_PASSPHRASE_BYTES + 3;
    let mut raw = Zeroizing::new(Vec::with_capacity(max_read));
    reader
        .take(max_read as u64)
        .read_to_end(&mut raw)
        .context("read passphrase")?;
    parse_passphrase_bytes(raw)
}

fn parse_passphrase_bytes(mut raw: Zeroizing<Vec<u8>>) -> Result<Zeroizing<String>> {
    // Strip at most one trailing LF or CRLF before checking the byte limit so a
    // 4096-byte passphrase with a trailing newline succeeds, matching /dev/tty.
    if raw.last() == Some(&b'\n') {
        let last = raw.len() - 1;
        raw[last].zeroize();
        raw.pop();
        if raw.last() == Some(&b'\r') {
            let last = raw.len() - 1;
            raw[last].zeroize();
            raw.pop();
        }
    }
    if raw.len() > MAX_PASSPHRASE_BYTES {
        bail!("passphrase exceeds {MAX_PASSPHRASE_BYTES} bytes");
    }
    if raw.iter().any(|b| matches!(b, b'\n' | b'\r' | 0)) {
        bail!("passphrase cannot contain embedded newlines or NUL bytes");
    }
    if raw.is_empty() {
        bail!("passphrase cannot be empty");
    }
    let text = String::from_utf8(std::mem::take(&mut *raw)).map_err(|error| {
        let mut bad = error.into_bytes();
        bad.zeroize();
        anyhow::anyhow!("passphrase must be UTF-8")
    })?;
    let text = Zeroizing::new(text);
    let _ = encode_unlock_body(&text)?;
    Ok(text)
}

fn prompt_label(destination: &str, disk: &str) -> String {
    format!("Passphrase for disk '{disk}' on {destination}: ")
}

// Bytes retains this owner until the HTTP body (including all clones) drops.
// Do not copy the JSON into an ordinary Vec before handing it to reqwest.
struct SecretBody(Zeroizing<Vec<u8>>);
impl AsRef<[u8]> for SecretBody {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}
fn secret_http_body(body: Zeroizing<Vec<u8>>) -> bytes::Bytes {
    bytes::Bytes::from_owner(SecretBody(body))
}

fn erase_last_character(secret: &mut Vec<u8>) {
    use zeroize::Zeroize;
    if secret.is_empty() {
        return;
    }
    let mut start = secret.len() - 1;
    while start > 0 && secret[start] & 0xc0 == 0x80 {
        start -= 1;
    }
    secret[start..].zeroize();
    secret.truncate(start);
}

fn has_explicit_verification_trust_inputs(
    verification: &atakit_cloud::cli::SessionVerificationArgs,
) -> bool {
    verification.chain.is_some()
        || verification.measurements.is_some()
        || !verification.measurement_publisher_key.is_empty()
        || verification.trust_pack.collateral_trust_pack.is_some()
        || verification.trust_pack.workload_trust_pack.is_some()
        || verification.trusted_workload_pcr23_sha256.is_some()
        || verification.trusted_workload_pcr23_sha384.is_some()
        || !verification.gcp_ak_root_cert.is_empty()
        || !verification.azure_maa_cert.is_empty()
        || !verification.aws_nitro_root_cert.is_empty()
        || !verification.amd_ark_root_cert.is_empty()
        || !verification.amd_snp_crl.is_empty()
        || verification.amd_snp_security_policy.is_some()
        || verification.tdx_dcap_collateral.is_some()
        || verification.tdx_dcap_pccs_url.is_some()
        || verification.tdx_dcap_automata_collateral_rpc_url.is_some()
        || verification.tdx_dcap_automata_pcs_dao.is_some()
        || verification.aws_document_maximum_age_seconds.is_some()
        || verification
            .aws_document_allowed_future_clock_difference_seconds
            .is_some()
}

fn hydrate_saved_trust_pack_for_unlock(
    verification: &mut atakit_cloud::cli::SessionVerificationArgs,
    instance: &str,
    target_filter: Option<&str>,
    env: &Env,
) -> Result<()> {
    if has_explicit_verification_trust_inputs(verification) {
        return Ok(());
    }
    let Ok((target_name, instance_name)) =
        super::resolve_instance(&env.data_dir, instance, target_filter)
    else {
        return Ok(());
    };
    let Ok(state) =
        atakit_cloud::state::DeployState::load(&env.data_dir, &target_name, &instance_name)
    else {
        return Ok(());
    };
    let Some(record) = state.initialization.as_ref() else {
        return Ok(());
    };
    let inputs = atakit_cloud::resume::load_inputs(&env.data_dir, record).with_context(|| {
        format!(
            "failed to load saved initialization verification inputs for {target_name}/{instance_name}; \
             refusing to fall back to a target chain (pass explicit trust flags to override)"
        )
    })?;
    let saved: atakit_cloud::cli::SessionVerificationArgs =
        serde_json::from_value(inputs.verification).with_context(|| {
            format!(
                "failed to parse saved initialization verification inputs for {target_name}/{instance_name}; \
                 refusing to fall back to a target chain (pass explicit trust flags to override)"
            )
        })?;
    if saved.trust_pack.collateral_trust_pack.is_none() {
        return Ok(());
    }
    verification.trust_pack = saved.trust_pack;
    if verification.base_image.is_none() {
        verification.base_image = saved.base_image;
    }
    if saved.no_chain || saved.chain.is_none() {
        verification.no_chain = true;
    }
    Ok(())
}

fn ensure_trusted_workload_pcr23_matches(
    verification: &atakit_cloud::cli::SessionVerificationArgs,
    inspected: &atakit_workload::InspectResult,
) -> Result<()> {
    match (
        verification.trusted_workload_pcr23_sha256.as_deref(),
        verification.trusted_workload_pcr23_sha384.as_deref(),
    ) {
        (None, None) => Ok(()),
        (Some(sha256), Some(sha384)) => {
            if !atakit_workload::hex_equal(sha256, &inspected.pcr23_sha256) {
                bail!(
                    "--trusted-workload-pcr23-sha256 does not match the selected workload archive"
                );
            }
            if !atakit_workload::hex_equal(sha384, &inspected.pcr23_sha384) {
                bail!(
                    "--trusted-workload-pcr23-sha384 does not match the selected workload archive"
                );
            }
            Ok(())
        }
        _ => bail!(
            "--trusted-workload-pcr23-sha256 and --trusted-workload-pcr23-sha384 must be provided together"
        ),
    }
}

pub async fn run(args: DiskUnlockArgs, env: &Env, config: &Config) -> Result<()> {
    protect_passphrase_fd(args.passphrase_fd);
    validate_disk_name(&args.disk)?;
    let passphrase =
        resolve_single_passphrase(args.passphrase_file.as_deref(), args.passphrase_fd)?;
    let mut verification = atakit_cloud::cli::SessionVerificationArgs {
        trust_pack: args.trust_pack,
        ..args.verification
    };
    hydrate_saved_trust_pack_for_unlock(
        &mut verification,
        &args.instance,
        args.target.as_deref(),
        env,
    )?;
    let access = super::session_access::resolve_portal_target(
        &args.instance,
        args.target.as_deref(),
        &verification,
        env,
        config,
        true,
    )
    .await?;
    let target = config
        .cloud
        .targets
        .get(&access.target_name)
        .context("target not found")?;
    let key_name = args
        .owner_key
        .as_deref()
        .or((!access.state.init_env.owner_key.is_empty())
            .then_some(access.state.init_env.owner_key.as_str()))
        .or(target.owner_key.as_deref())
        .context("configure a provisioned owner key or use --owner-key")?;
    let key = resolve_owner_key(key_name, config)?;
    let expected = crate::commands::workload::parse_workload_ref(
        &format!(
            "{}/{}:{}",
            access.state.workload_publisher,
            access.state.workload_name,
            access.state.workload_version
        ),
        &config.alias,
    )?
    .workload_id();
    let archive = std::path::Path::new(&access.state.archive_path);
    let inspected = saved_archive(archive, &access.state.archive_hash)?;
    ensure_trusted_workload_pcr23_matches(&verification, &inspected)?;
    let verified = access
        .verify_tls(&verification, env, Some(&inspected))
        .await?;
    unlock_verified(
        &verified,
        &access.host,
        access.status_port,
        &args.disk,
        &expected,
        &inspected,
        &key,
        passphrase.as_ref(),
    )
    .await
}

pub async fn run_host(
    args: atakit_workload::cli::WorkloadDiskUnlockArgs,
    env: &Env,
    config: &Config,
) -> Result<()> {
    protect_passphrase_fd(args.passphrase_fd);
    validate_disk_name(&args.disk)?;
    let passphrase =
        resolve_single_passphrase(args.passphrase_file.as_deref(), args.passphrase_fd)?;
    let verification = atakit_cloud::cli::SessionVerificationArgs {
        trust_pack: args.trust_pack,
        ..args.verification
    };
    let key = resolve_owner_key(&args.owner_key, config)?;
    let workload = super::resolve_workload(&Some(args.workload), &None, env, config, false, None)?;
    let expected = crate::commands::workload::parse_workload_ref(
        &format!(
            "{:#x}/{}:{}",
            workload.publisher, workload.name, workload.version
        ),
        &config.alias,
    )?
    .workload_id();
    let chain_name = if verification.no_chain {
        None
    } else {
        verification
            .chain
            .as_deref()
            .or(config.cloud.defaults.chain.as_deref())
    };
    let registration = config.cloud.defaults.registration.as_deref();
    let has_explicit_policy = verification.measurements.is_some()
        || verification.trust_pack.collateral_trust_pack.is_some();
    let chain = match chain_name {
        Some(name) => {
            let chain = config
                .chains
                .get(name)
                .context("chain not found in [chains]")?;
            if !has_explicit_policy && chain.base_image_registry.is_none() {
                super::init_chain_from_config(name, chain, registration, None).await?
            } else {
                super::session_access::verification_chain_without_registry_derivation(
                    chain,
                    registration,
                )
            }
        }
        None if has_explicit_policy => super::synthesize_off_init_chain(),
        None => bail!(
            "provide --chain, --measurements, or --collateral-trust-pack to verify portal attestation"
        ),
    };
    let host = args.host.trim_start_matches('[').trim_end_matches(']');
    let inspected = saved_archive(
        &workload.archive_path,
        &hex::encode(workload.archive_sha256),
    )?;
    ensure_trusted_workload_pcr23_matches(&verification, &inspected)?;
    let report_path =
        atakit_cloud::init::workload_tls_attestation_report_path(&env.cache_dir, host, args.port);
    let verified = super::session_access::verify_portal_tls_with_report(
        host,
        args.port,
        &verification,
        env,
        &chain,
        super::session_access::PortalTlsOptions {
            report: Some(&report_path),
            gcp_sev: None,
            attributes: Some(inspected.manifest.config.attributes.clone()),
        },
    )
    .await?;
    unlock_verified(
        &verified,
        host,
        args.port,
        &args.disk,
        &expected,
        &inspected,
        &key,
        passphrase.as_ref(),
    )
    .await
}

fn validate_disk_name(name: &str) -> Result<()> {
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    {
        bail!("invalid disk name");
    }
    Ok(())
}

pub(super) fn resolve_owner_key(key_name: &str, config: &Config) -> Result<SigningKey> {
    let key_spec = config.keys.get(key_name).context("owner key not found")?;
    if key_spec.key_type != KeyType::Es256k || key_spec.mode != KeyMode::Provisioned {
        bail!("disk unlock requires a provisioned es256k owner key");
    }
    let key_text = Zeroizing::new(
        key_spec
            .resolve(key_name)
            .map_err(|_| anyhow::anyhow!("could not resolve owner key"))?,
    );
    let key_bytes = Zeroizing::new(
        hex::decode(key_text.trim().trim_start_matches("0x"))
            .context("invalid owner key encoding")?,
    );
    SigningKey::from_slice(&key_bytes).context("invalid owner key")
}

pub(super) fn saved_archive(
    archive: &std::path::Path,
    expected_hash: &str,
) -> Result<atakit_workload::InspectResult> {
    let (inspected, digest, _) = super::inspect_workload_archive_snapshot(archive)?;
    anyhow::ensure!(
        atakit_workload::hex_equal(&hex::encode(digest), expected_hash),
        "local workload archive does not match the saved deployment hash"
    );
    Ok(inspected)
}

fn decode_fixed_hex<const N: usize>(value: &str, label: &str) -> Result<[u8; N]> {
    let bytes = hex::decode(value.trim().trim_start_matches("0x"))
        .with_context(|| format!("invalid {label} hex"))?;
    bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("{label} must be {N} bytes"))
}

fn check_packed_workload_policy_for_unlock(
    verified: &atakit_cloud::init::VerifiedPortalTls,
    inspected: &atakit_workload::InspectResult,
) -> Result<()> {
    let publisher =
        decode_fixed_hex::<32>(&inspected.manifest.meta.publisher, "workload publisher")?;
    let expected_workload = atakit_cvm_types::AppRef::new(
        publisher,
        inspected.manifest.meta.name.clone(),
        inspected.manifest.meta.version.clone(),
    );
    let pcr23_sha256 = decode_fixed_hex::<32>(&inspected.pcr23_sha256, "workload PCR23 SHA-256")?;
    let pcr23_sha384 = decode_fixed_hex::<48>(&inspected.pcr23_sha384, "workload PCR23 SHA-384")?;
    let manifest_sha256 = decode_fixed_hex::<32>(&inspected.sha256, "workload manifest SHA-256")?;
    let manifest_sha384 = decode_fixed_hex::<48>(&inspected.sha384, "workload manifest SHA-384")?;
    verified
        .enforce_packed_workload_policy(
            &expected_workload,
            pcr23_sha256,
            pcr23_sha384,
            manifest_sha256,
            manifest_sha384,
            &inspected.manifest.config.attributes,
        )
        .map_err(|error| anyhow::anyhow!("{error}"))
}

#[allow(clippy::too_many_arguments)]
async fn unlock_verified(
    verified: &atakit_cloud::init::VerifiedPortalTls,
    host: &str,
    port: u16,
    disk: &str,
    expected: &str,
    inspected: &atakit_workload::InspectResult,
    key: &SigningKey,
    passphrase: Option<&Zeroizing<String>>,
) -> Result<()> {
    if verified.manual_override().is_some() {
        bail!("disk unlock requires verified TLS attestation without a manual override");
    }
    check_packed_workload_policy_for_unlock(verified, inspected)?;
    let client = verified.transport();
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    let base = format!("https://{host}:{port}");
    let status = read_json(
        client
            .get(format!("{base}/status"))
            .timeout(Duration::from_secs(15))
            .send()
            .await?,
    )
    .await?;
    // The attested portal verifies and binds this exact workload before it
    // exposes a waiting disk. Do not use an unverified /status connection.
    validate_workload_identity(&status, expected)?;
    if status["disks"][disk]["state"] == "mounted" {
        eprintln!("Disk '{disk}' on {base} is already mounted.");
        return Ok(());
    }
    if status["disks"][disk]["state"] != "awaiting_passphrase" {
        bail!("disk '{disk}' is not waiting for a passphrase");
    }
    let tls = hex::encode(verified.identity().cert_sha256);
    check_inspected_workload_measurement(client, &base, inspected).await?;
    tokio::select! {
        result = unlock_one(client, &base, &tls, disk, key, passphrase) => result,
        result = super::disk_progress::monitor(client, &base) => result,
    }
}

pub(super) fn check_gcp_delivery(
    verified: &atakit_cloud::init::VerifiedPortalTls,
    attrs: &atakit_core::tee_attributes::AttributeRequirements,
) -> Result<()> {
    use atakit_core::tee_attributes::{
        encode_requirement, workload_allows_platform_profile, PLATFORM_PROFILES_ALLOWED,
    };
    if verified.identity().gcp_instance.is_some() {
        let values = attrs
            .get(PLATFORM_PROFILES_ALLOWED)
            .map(Vec::as_slice)
            .unwrap_or_default();
        let (_, allowed) =
            encode_requirement(PLATFORM_PROFILES_ALLOWED, values).map_err(anyhow::Error::msg)?;
        anyhow::ensure!(
            workload_allows_platform_profile("sev", "gcp-sev", &allowed),
            "workload must explicitly permit gcp-sev before delivery"
        );
    }
    Ok(())
}

pub(super) fn validate_workload_identity(status: &serde_json::Value, expected: &str) -> Result<()> {
    // WorkloadRef::workload_id already returns an encoded identifier.
    if !status["workload_id"].as_str().is_some_and(|id| {
        id.trim_start_matches("0x")
            .eq_ignore_ascii_case(expected.trim_start_matches("0x"))
    }) {
        bail!("portal workload does not match the selected workload");
    }
    Ok(())
}

/// Read measurements through the attested portal's pinned TLS connection.
/// This trusts the approved portal to report its supervisor's current PCRs;
/// it does not treat an unauthenticated status response as attestation.
pub(super) async fn check_inspected_workload_measurement(
    client: &PortalHttpClient,
    base: &str,
    expected: &atakit_workload::InspectResult,
) -> Result<()> {
    let measurements = read_measurements(
        client,
        &format!("{base}/platform-measurements"),
        MEASUREMENT_READ_TIMEOUT,
    )
    .await?;
    validate_workload_measurement(
        &measurements,
        &expected.pcr23_sha256,
        &expected.pcr23_sha384,
    )
}

async fn read_measurements(
    client: &PortalHttpClient,
    url: &str,
    timeout: Duration,
) -> Result<serde_json::Value> {
    // Hardware TPM reads can exceed the short status-poll deadline. Retry
    // only this read-only GET, through the same attested TLS client. Never
    // retry initialization or secret submission here, or bypass validation.
    for attempt in 0..2 {
        let result = async {
            let response = client.get(url).timeout(timeout).send().await?;
            read_json_limited(response, MAX_MEASUREMENT_RESPONSE_BYTES).await
        }
        .await;
        match result {
            Err(error)
                if attempt == 0
                    && error.chain().any(|cause| {
                        cause.is::<tokio::time::error::Elapsed>()
                            || cause
                                .downcast_ref::<reqwest::Error>()
                                .is_some_and(reqwest::Error::is_timeout)
                    }) =>
            {
                eprintln!("Attested measurement read timed out; retrying once before disk unlock.");
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            other => return other,
        }
    }
    unreachable!("the second attempt always returns")
}

fn validate_workload_measurement(
    measurements: &serde_json::Value,
    sha256: &str,
    sha384: &str,
) -> Result<()> {
    let pcr = measurements["pcrs"]
        .as_array()
        .and_then(|pcrs| pcrs.iter().find(|pcr| pcr["index"] == 23))
        .context("attested portal did not report workload PCR23")?;
    for (bank, value) in [("sha256", sha256), ("sha384", sha384)] {
        if !pcr[bank]
            .as_str()
            .is_some_and(|actual| atakit_workload::hex_equal(actual, value))
        {
            bail!("portal workload measurement does not match the selected archive ({bank})");
        }
    }
    Ok(())
}

async fn unlock_one(
    client: &PortalHttpClient,
    base: &str,
    tls: &str,
    name: &str,
    key: &SigningKey,
    preloaded_passphrase: Option<&Zeroizing<String>>,
) -> Result<()> {
    let prompted = match preloaded_passphrase {
        Some(_) => None,
        None => Some(prompt_passphrase(&prompt_label(base, name)).await?),
    };
    let passphrase: &str = preloaded_passphrase
        .or(prompted.as_ref())
        .expect("passphrase resolved")
        .as_str();
    // Fetch the challenge after prompting so it cannot expire while the
    // operator is entering the passphrase.
    let url = format!("{base}/disks/{}/unlock", name);
    let challenge = read_json(
        client
            .get(&url)
            .timeout(Duration::from_secs(15))
            .send()
            .await?,
    )
    .await?;
    let nonce = challenge["challenge"]
        .as_str()
        .context("missing disk challenge")?;
    if nonce.len() != 64 || hex::decode(nonce).is_err() {
        bail!("invalid disk challenge");
    }
    let body = encode_unlock_body(passphrase)?;
    let digest = request_digest(tls, name, nonce, &body);
    let (signature, recovery) = key
        .sign_prehash_recoverable(&digest)
        .context("sign disk-unlock request")?;
    let mut bytes = signature.to_bytes().to_vec();
    bytes.push(recovery.to_byte());
    let result = read_json(
        client
            .post(url)
            .timeout(Duration::from_secs(120))
            .header("content-type", "application/json")
            .header("atakit-disk-challenge", nonce)
            .header(
                "atakit-owner-signature",
                format!("0x{}", hex::encode(bytes)),
            )
            .body(secret_http_body(body))
            .send()
            .await?,
    )
    .await?;
    if result["state"] != "mounted" {
        bail!("disk did not reach mounted state");
    }
    eprintln!("Disk '{}' is mounted.", name);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn wait_for_running(
    client: &PortalHttpClient,
    host: &str,
    port: u16,
    deadline: atakit_cloud::init::PortalInitDeadline,
    verified: Option<&atakit_cloud::init::VerifiedPortalTls>,
    config: &atakit_cloud::init::InitConfig,
    archive: &std::path::Path,
    expected_archive_sha256: &[u8; 32],
    passphrases: &DiskPassphrases,
    on_transition: impl FnMut(&str),
) -> Result<atakit_cloud::init::PortalTerminalState, atakit_cloud::CloudError> {
    let waiting = atakit_cloud::init::wait_for_portal_terminal_until_with_client(
        client,
        host,
        port,
        deadline,
        on_transition,
    );
    tokio::pin!(waiting);
    tokio::select! {
        result = &mut waiting => result,
        result = unlock_waiting(client, host, port, verified, config, archive, expected_archive_sha256, passphrases) => {
            result.map_err(|error| atakit_cloud::CloudError::PortalInitFailed {
                message: format!("{error}; initialization is not resent. Use atakit cloud disk unlock for a saved deployment, or atakit workload disk unlock HOST for an existing portal, to supply remaining passphrases"),
            })?;
            waiting.await
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn unlock_waiting(
    client: &PortalHttpClient,
    host: &str,
    port: u16,
    verified: Option<&atakit_cloud::init::VerifiedPortalTls>,
    config: &atakit_cloud::init::InitConfig,
    archive: &std::path::Path,
    expected_archive_sha256: &[u8; 32],
    passphrases: &DiskPassphrases,
) -> Result<()> {
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    let base = format!("https://{host}:{port}");
    loop {
        let status = poll_status(client, &format!("{base}/status")).await?;
        if matches!(
            status["state"].as_str(),
            Some("Running" | "Failed" | "CleanHalt")
        ) {
            return Ok(());
        }
        if let Some(disks) = status["disks"].as_object() {
            for (name, disk) in disks {
                if disk["state"] != "awaiting_passphrase" {
                    continue;
                }
                if name.is_empty()
                    || !name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
                {
                    bail!("invalid disk name in portal status");
                }
                let verified = verified.context("disk unlock requires verified TLS attestation")?;
                if verified.manual_override().is_some() {
                    bail!("disk unlock does not allow a TLS manual override");
                }
                let inspected = saved_archive(archive, &hex::encode(expected_archive_sha256))?;
                check_packed_workload_policy_for_unlock(verified, &inspected)?;
                check_gcp_delivery(verified, &inspected.manifest.config.attributes)?;
                check_inspected_workload_measurement(client, &base, &inspected).await?;
                let text = config
                    .owner_key
                    .private_key
                    .as_deref()
                    .context("disk unlock requires a provisioned owner key")?;
                let bytes = Zeroizing::new(
                    hex::decode(text.trim().trim_start_matches("0x"))
                        .context("invalid owner key")?,
                );
                let key = SigningKey::from_slice(&bytes).context("invalid owner key")?;
                let tls = hex::encode(verified.identity().cert_sha256);
                unlock_one(client, &base, &tls, name, &key, passphrases.get(name)).await?;
            }
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

fn request_digest(tls: &str, disk: &str, challenge: &str, body: &[u8]) -> [u8; 32] {
    let body_hash = Sha256::digest(body);
    let mut hash = Sha256::new();
    for part in [
        b"ATAKIT_DISK_UNLOCK_V1".as_slice(),
        tls.as_bytes(),
        disk.as_bytes(),
        challenge.as_bytes(),
        body_hash.as_slice(),
    ] {
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part);
    }
    hash.finalize().into()
}

#[cfg(test)]
#[allow(clippy::items_after_test_module)]
mod tests {
    #[tokio::test]
    async fn measurement_read_retries_one_timeout_but_stays_bounded() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        for second_succeeds in [true, false] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!(
                "http://{}/platform-measurements",
                listener.local_addr().unwrap()
            );
            let server = tokio::spawn(async move {
                for attempt in 0..2 {
                    let (mut socket, _) = listener.accept().await.unwrap();
                    let mut request = [0; 4096];
                    let n = socket.read(&mut request).await.unwrap();
                    assert!(request[..n].starts_with(b"GET /platform-measurements "));
                    if attempt == 0 || !second_succeeds {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                    let _ = socket
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                        )
                        .await;
                }
            });
            let client = PortalHttpClient::unverified(
                reqwest::Client::builder().no_proxy().build().unwrap(),
            );
            let result = tokio::time::timeout(
                Duration::from_secs(5),
                read_measurements(&client, &url, Duration::from_millis(50)),
            )
            .await
            .unwrap();
            assert_eq!(result.is_ok(), second_succeeds);
            if let Err(error) = result {
                assert!(error.downcast_ref::<reqwest::Error>().unwrap().is_timeout());
            }
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn measurement_read_does_not_retry_http_or_invalid_json() {
        let client =
            PortalHttpClient::unverified(reqwest::Client::builder().no_proxy().build().unwrap());
        for response in [(403, "denied".into()), (200, "invalid json".into())] {
            let (url, server) = responses(vec![response]).await;
            let error = read_measurements(&client, &url, Duration::from_secs(1))
                .await
                .unwrap_err();
            assert!(
                error.to_string().contains("HTTP 403")
                    || error.to_string().contains("invalid disk API response")
            );
            server.await.unwrap();
        }
    }

    #[test]
    fn prompts_identify_the_destination_even_for_identical_disk_names() {
        let first = prompt_label("https://192.0.2.1:2024", "data");
        let second = prompt_label("https://192.0.2.2:2024", "data");
        assert_ne!(first, second);
        assert!(first.contains("192.0.2.1:2024"));
        assert!(first.contains("'data'"));
    }

    #[test]
    fn secret_http_body_transfers_the_original_allocation() {
        let source = Zeroizing::new(b"{\"passphrase\":\"secret\"}".to_vec());
        let pointer = source.as_ptr();
        let body = secret_http_body(source);
        assert_eq!(body.as_ptr(), pointer);
        let copy = body.clone();
        drop(body);
        assert_eq!(copy.as_ptr(), pointer);
        assert_eq!(copy.as_ref(), b"{\"passphrase\":\"secret\"}");
    }

    #[test]
    fn backspace_erases_a_whole_utf8_character() {
        let mut input = Zeroizing::new("aé🔑".as_bytes().to_vec());
        erase_last_character(&mut input);
        assert_eq!(&**input, "aé".as_bytes());
        erase_last_character(&mut input);
        assert_eq!(&**input, b"a");
        erase_last_character(&mut input);
        erase_last_character(&mut input);
        assert!(input.is_empty());
    }
    #[test]
    fn workload_identity_uses_the_encoded_reference_id() {
        let reference = crate::commands::workload::parse_workload_ref(
            "0x1111111111111111111111111111111111111111111111111111111111111111/disk-unlock-test:v0.0.1",
            &Default::default(),
        ).unwrap();
        let expected = reference.workload_id();
        let status = serde_json::json!({"workload_id":
            "0x27c77f6b2a169beb268c8f371b7681dcb97f8ba2aa5893d286d8c376a5e6d618"});
        assert!(super::validate_workload_identity(&status, &expected).is_ok());
        assert!(super::validate_workload_identity(&status, &hex::encode(expected)).is_err());
        assert!(super::validate_workload_identity(&serde_json::json!({}), "0x1234").is_err());
    }
    use super::*;

    async fn responses(values: Vec<(u16, String)>) -> (String, tokio::task::JoinHandle<()>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/status", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            for (status, body) in values {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request = [0; 4096];
                let _bytes_read = socket.read(&mut request).await.unwrap();
                if status == 0 {
                    continue;
                } // Simulate a dropped connection.
                let response = format!("HTTP/1.1 {status} Test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = socket.write_all(response.as_bytes()).await;
            }
        });
        (url, server)
    }

    #[tokio::test]
    async fn status_poll_retries_transport_http_and_json_failures() {
        let client =
            PortalHttpClient::unverified(reqwest::Client::builder().no_proxy().build().unwrap());
        let (url, server) = responses(vec![
            (0, String::new()),
            (503, "unavailable".into()),
            (200, "not json".into()),
            (200, r#"{"state":"AwaitingDiskUnlock"}"#.into()),
        ])
        .await;
        let status = tokio::time::timeout(Duration::from_secs(5), poll_status(&client, &url))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(status["state"], "AwaitingDiskUnlock");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn measurement_limit_accepts_large_logs_but_remains_bounded() {
        let client =
            PortalHttpClient::unverified(reqwest::Client::builder().no_proxy().build().unwrap());
        let body = serde_json::json!({"pcrs":[], "event_log": "x".repeat(100_000)}).to_string();
        let (url, server) =
            responses(vec![(200, body.clone()), (200, body.clone()), (200, body)]).await;
        assert!(read_json_limited(
            client.get(&url).send().await.unwrap(),
            MAX_MEASUREMENT_RESPONSE_BYTES
        )
        .await
        .is_ok());
        assert!(read_json(client.get(&url).send().await.unwrap())
            .await
            .is_err());
        assert!(
            read_json_limited(client.get(&url).send().await.unwrap(), 1024)
                .await
                .is_err()
        );
        server.await.unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn terminal_wait_is_cancellable_and_restores_settings() {
        use nix::sys::termios::tcgetattr;
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::OpenOptionsExt;
        let pty = nix::pty::openpty(None, None).unwrap();
        let mut master = std::fs::File::from(pty.master);
        let tty = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(nix::libc::O_NONBLOCK)
            .open(format!("/proc/self/fd/{}", pty.slave.as_raw_fd()))
            .unwrap();
        let original = tcgetattr(&tty).unwrap();
        assert!(tokio::time::timeout(
            Duration::from_millis(30),
            prompt_on_terminal("data", tty.try_clone().unwrap())
        )
        .await
        .is_err());
        assert_eq!(tcgetattr(&tty).unwrap().local_flags, original.local_flags);
        let input = async {
            tokio::time::sleep(Duration::from_millis(20)).await;
            master.write_all("é\u{7f}secret\n".as_bytes()).unwrap();
        };
        let (result, ()) =
            tokio::join!(prompt_on_terminal("data", tty.try_clone().unwrap()), input);
        assert_eq!(result.unwrap().as_str(), "secret");
        assert_eq!(tcgetattr(&tty).unwrap().local_flags, original.local_flags);
    }
    #[test]
    fn workload_measurement_requires_both_banks_of_pcr23() {
        let valid = serde_json::json!({"pcrs":[{"index":23,"sha256":"0x1234","sha384":"0x5678"}]});
        assert!(validate_workload_measurement(&valid, "0x1234", "0x5678").is_ok());
        assert!(validate_workload_measurement(&valid, "0xabcd", "0x5678").is_err());
        assert!(validate_workload_measurement(&valid, "0x1234", "0xabcd").is_err());
        assert!(validate_workload_measurement(&serde_json::json!({}), "0x1234", "0x5678").is_err());
    }
    #[test]
    fn disk_signature_matches_portal_protocol_vector() {
        assert_eq!(
            hex::encode(request_digest("tls", "database", "nonce", b"secret")),
            "c4b475ddcd87caabad702569a9b323abdb6f901724c74aade026ad10726419e5"
        );
    }

    #[test]
    fn passphrase_file_enforces_permissions_symlinks_and_newline_rules() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let secret_path = dir.path().join("disk.pass");
        std::fs::write(&secret_path, b"  my secret  \r\n").unwrap();

        // Group/world-readable file is rejected.
        std::fs::set_permissions(&secret_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = read_passphrase_file(&secret_path).unwrap_err();
        assert!(err.to_string().contains("0600"), "{err}");

        // 0600 file succeeds, strips a single CRLF, and preserves intentional spaces.
        std::fs::set_permissions(&secret_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            read_passphrase_file(&secret_path).unwrap().as_str(),
            "  my secret  "
        );

        // 0400 read-only owner file also succeeds.
        std::fs::set_permissions(&secret_path, std::fs::Permissions::from_mode(0o400)).unwrap();
        assert_eq!(
            read_passphrase_file(&secret_path).unwrap().as_str(),
            "  my secret  "
        );

        // Symlinks are rejected even when the target is 0600.
        let link = dir.path().join("link.pass");
        std::os::unix::fs::symlink(&secret_path, &link).unwrap();
        assert!(read_passphrase_file(&link).is_err());

        // Embedded newlines, NUL bytes, empty files, and >4096 bytes are rejected.
        assert!(parse_passphrase_bytes(Zeroizing::new(b"line1\nline2\n".to_vec())).is_err());
        assert!(parse_passphrase_bytes(Zeroizing::new(b"bad\0secret".to_vec())).is_err());
        assert!(parse_passphrase_bytes(Zeroizing::new(b"\n".to_vec())).is_err());
        assert!(
            parse_passphrase_bytes(Zeroizing::new(vec![b'a'; MAX_PASSPHRASE_BYTES + 1])).is_err()
        );
        // Exactly 4096 bytes with trailing CRLF succeeds.
        let mut exact_max = vec![b'a'; MAX_PASSPHRASE_BYTES];
        exact_max.extend_from_slice(b"\r\n");
        assert_eq!(
            parse_passphrase_bytes(Zeroizing::new(exact_max))
                .unwrap()
                .len(),
            MAX_PASSPHRASE_BYTES
        );
    }

    #[test]
    fn passphrase_fd_reads_pipes_sets_cloexec_and_rejects_stdout_stderr_and_world_readable_files() {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        use std::os::unix::fs::PermissionsExt;

        assert!(read_passphrase_fd(1).is_err());
        assert!(read_passphrase_fd(2).is_err());

        // Pipe fd succeeds, strips trailing LF, and sets FD_CLOEXEC on inherited fd >= 3.
        let mut fds = [0i32; 2];
        assert_eq!(unsafe { nix::libc::pipe(fds.as_mut_ptr()) }, 0);
        let read_end = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let mut write_end = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(fds[1]) });
        write_end.write_all(b"pipe-secret\n").unwrap();
        drop(write_end);
        let secret = read_passphrase_fd(read_end.as_raw_fd() as u32).unwrap();
        assert_eq!(secret.as_str(), "pipe-secret");
        if read_end.as_raw_fd() >= 3 {
            let flags = unsafe { nix::libc::fcntl(read_end.as_raw_fd(), nix::libc::F_GETFD) };
            assert!(flags >= 0 && (flags & nix::libc::FD_CLOEXEC) != 0);
        }

        // Regular file passed via fd still enforces 0600/0400 permissions.
        let dir = tempfile::tempdir().unwrap();
        let open_path = dir.path().join("open.pass");
        std::fs::write(&open_path, b"secret\n").unwrap();
        std::fs::set_permissions(&open_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let file = std::fs::File::open(&open_path).unwrap();
        let err = read_passphrase_fd(file.as_raw_fd() as u32).unwrap_err();
        assert!(err.to_string().contains("0600"), "{err}");
    }

    #[test]
    fn load_named_passphrases_validates_disks_duplicates_fds_and_archive_pin() {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let pass_file = dir.path().join("data.pass");
        std::fs::write(&pass_file, b"top-secret\n").unwrap();
        std::fs::set_permissions(&pass_file, std::fs::Permissions::from_mode(0o600)).unwrap();

        let mut declared = BTreeMap::new();
        declared.insert("data".to_string(), vec!["passphrase".to_string()]);
        declared.insert("logs".to_string(), vec!["passphrase".to_string()]);
        declared.insert("tpm_only".to_string(), vec!["tpm".to_string()]);

        let loaded = load_named_passphrases(
            &[format!("data={}", pass_file.display())],
            &[],
            &declared,
            true,
        )
        .unwrap()
        .with_expected_archive_sha256([0x11; 32]);
        assert_eq!(loaded.get("data").unwrap().as_str(), "top-secret");
        assert!(loaded.verify_archive_sha256(&[0x11; 32]).is_ok());
        assert!(loaded.verify_archive_sha256(&[0x22; 32]).is_err());

        // Unknown disk rejected.
        let err = load_named_passphrases(
            &[format!("missing={}", pass_file.display())],
            &[],
            &declared,
            true,
        )
        .err()
        .expect("unknown disk must fail");
        assert!(err.to_string().contains("not declared"), "{err}");

        // Non-passphrase disk rejected.
        let err = load_named_passphrases(
            &[format!("tpm_only={}", pass_file.display())],
            &[],
            &declared,
            true,
        )
        .err()
        .expect("tpm-only disk must fail");
        assert!(
            err.to_string().contains("does not use passphrase unlock"),
            "{err}"
        );

        // Duplicate disk across file and fd rejected.
        let err = load_named_passphrases(
            &[format!("data={}", pass_file.display())],
            &["data=3".to_string()],
            &declared,
            true,
        )
        .err()
        .expect("duplicate disk must fail");
        assert!(err.to_string().contains("duplicate"), "{err}");

        // Duplicate open FD number across two disks rejected cleanly without draining.
        let mut fds = [0i32; 2];
        assert_eq!(unsafe { nix::libc::pipe(fds.as_mut_ptr()) }, 0);
        let read_end = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let mut write_end = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(fds[1]) });
        write_end.write_all(b"still-unread\n").unwrap();
        drop(write_end);
        let fd_num = read_end.as_raw_fd() as u32;
        let err = validate_named_passphrase_specs(
            &[],
            &[format!("data={fd_num}"), format!("logs={fd_num}")],
            &declared,
            true,
            false,
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("duplicate passphrase file descriptor"),
            "{err}"
        );

        // validate_named_passphrase_specs sets FD_CLOEXEC without consuming pipe bytes.
        let mut fds_val = [0i32; 2];
        assert_eq!(unsafe { nix::libc::pipe(fds_val.as_mut_ptr()) }, 0);
        let read_end_val = unsafe { OwnedFd::from_raw_fd(fds_val[0]) };
        let mut write_end_val = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(fds_val[1]) });
        write_end_val.write_all(b"still-unread\n").unwrap();
        drop(write_end_val);
        let fd_num_val = read_end_val.as_raw_fd() as u32;
        let flags_before =
            unsafe { nix::libc::fcntl(read_end_val.as_raw_fd(), nix::libc::F_GETFD) };
        assert_eq!(flags_before & nix::libc::FD_CLOEXEC, 0);
        validate_named_passphrase_specs(
            &[],
            &[format!("data={fd_num_val}")],
            &declared,
            true,
            false,
        )
        .unwrap();
        let flags_after = unsafe { nix::libc::fcntl(read_end_val.as_raw_fd(), nix::libc::F_GETFD) };
        assert!(flags_after >= 0 && (flags_after & nix::libc::FD_CLOEXEC) != 0);
        assert_eq!(
            read_passphrase_fd(fd_num_val).unwrap().as_str(),
            "still-unread"
        );

        // protect_named_passphrase_fds marks valid FDs >= 3 close-on-exec without reading.
        let mut fds2 = [0i32; 2];
        assert_eq!(unsafe { nix::libc::pipe(fds2.as_mut_ptr()) }, 0);
        let read_end2 = unsafe { OwnedFd::from_raw_fd(fds2[0]) };
        let mut write_end2 = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(fds2[1]) });
        write_end2.write_all(b"early-protected\n").unwrap();
        drop(write_end2);
        let fd_num2 = read_end2.as_raw_fd() as u32;
        protect_named_passphrase_fds(&[format!("data={fd_num2}"), "bad-spec".to_string()]);
        let flags2 = unsafe { nix::libc::fcntl(read_end2.as_raw_fd(), nix::libc::F_GETFD) };
        assert!(flags2 >= 0 && (flags2 & nix::libc::FD_CLOEXEC) != 0);
        assert_eq!(
            read_passphrase_fd(fd_num2).unwrap().as_str(),
            "early-protected"
        );

        // Stdin fd 0 without --yes rejected up front.
        let err =
            validate_named_passphrase_specs(&[], &["data=0".to_string()], &declared, false, false)
                .unwrap_err();
        assert!(err.to_string().contains("--yes"), "{err}");
    }

    #[test]
    fn detach_fd_to_dev_null_prevents_rereading_regular_file() {
        use std::io::Seek;
        use std::os::fd::AsRawFd;

        let dir = tempfile::tempdir().unwrap();
        let secret_path = dir.path().join("stdin.pass");
        std::fs::write(&secret_path, b"secret-on-fd\n").unwrap();
        let mut file = std::fs::File::open(&secret_path).unwrap();
        detach_fd_to_dev_null(file.as_raw_fd()).unwrap();
        file.seek(std::io::SeekFrom::Start(0)).unwrap();
        let mut buf = Vec::new();
        file.read_to_end(&mut buf).unwrap();
        assert!(
            buf.is_empty(),
            "expected /dev/null EOF, got {} bytes",
            buf.len()
        );
    }

    #[test]
    fn json_encoded_passphrase_limit_rejects_oversized_escaped_payloads() {
        // 4096 double-quotes expand to >8192 bytes once JSON-escaped, exceeding the
        // 8192-byte portal unlock request limit.
        let quotes = vec![b'"'; MAX_PASSPHRASE_BYTES];
        let err = parse_passphrase_bytes(Zeroizing::new(quotes)).unwrap_err();
        assert!(
            err.to_string().contains("8192-byte portal request limit"),
            "{err}"
        );

        // 4096 ASCII non-escaped bytes encode to 4114 bytes (well under 8192).
        let plain = "a".repeat(MAX_PASSPHRASE_BYTES);
        let body = encode_unlock_body(&plain).unwrap();
        assert_eq!(
            body.len(),
            MAX_PASSPHRASE_BYTES + "{\"passphrase\":\"\"}".len()
        );
        assert!(body.capacity() == MAX_DISK_UNLOCK_JSON_BODY_BYTES);
    }

    #[test]
    fn hydrate_saved_trust_pack_for_unlock_reuses_saved_packs_when_cli_flags_omitted() {
        let dir = tempfile::tempdir().unwrap();
        let env = Env {
            config_dir: dir.path().join("cfg"),
            data_dir: dir.path().join("data"),
            cache_dir: dir.path().join("cache"),
            image_dir: dir.path().join("images"),
            workload_dir: dir.path().join("workloads"),
        };
        std::fs::create_dir_all(&env.data_dir).unwrap();
        let archive_file = dir.path().join("app.atawl");
        std::fs::write(&archive_file, b"stub").unwrap();
        let mut state =
            atakit_cloud::state::DeployState::new(atakit_cloud::state::NewDeployParams {
                instance_name: "inst1".to_string(),
                workload_publisher: "0x11".repeat(32),
                workload_name: "my-app".to_string(),
                workload_version: "v1".to_string(),
                target_name: "t1".to_string(),
                provider_name: "aws-main".to_string(),
                platform: atakit_cloud::PlatformKind::Aws,
                image_ref: "ami-test".to_string(),
                base_image_ref: Some("automata-linux:v0.4.1".to_string()),
                archive_path: archive_file.display().to_string(),
                archive_hash: "11".repeat(32),
                init_env: Default::default(),
                portal_ports: Default::default(),
                total_steps: 1,
            });
        let saved_verification = atakit_cloud::cli::SessionVerificationArgs {
            no_chain: true,
            base_image: Some("automata-linux:v0.4.1".to_string()),
            trust_pack: atakit_cloud::cli::TrustPackArgs {
                collateral_trust_pack: Some(std::path::PathBuf::from("/tmp/collateral.atatp")),
                collateral_publisher_key: Some("0x04abcd".to_string()),
                workload_trust_pack: Some(std::path::PathBuf::from("/tmp/workload.atatp")),
                workload_publisher_key: Some("0x04ef01".to_string()),
            },
            ..Default::default()
        };
        let init_config = atakit_cloud::init::InitConfig {
            runtime_cpu: Default::default(),
            runtime_disks: Default::default(),
            thp: None,
            local_ssd: None,
            disk_setup: Default::default(),
            init_auth: None,
            submission: None,
            platform: "aws".to_string(),
            chain: super::super::synthesize_off_init_chain(),
            owner_key: super::super::synthesize_self_generated_key(),
            gas_wallet: super::super::synthesize_self_generated_key(),
            prover_credential: None,
            pcr_policy: None,
            owner_operations: Default::default(),
        };
        state.save(&env.data_dir).unwrap();
        super::super::resume::prepare_inputs(
            &mut state,
            &env,
            &init_config,
            None,
            None,
            300,
            600,
            None,
            serde_json::to_value(&saved_verification).unwrap(),
        )
        .unwrap();
        state.save(&env.data_dir).unwrap();

        let mut verification = atakit_cloud::cli::SessionVerificationArgs::default();
        hydrate_saved_trust_pack_for_unlock(&mut verification, "inst1", Some("t1"), &env).unwrap();
        assert!(verification.no_chain);
        assert_eq!(
            verification.trust_pack.collateral_trust_pack.as_deref(),
            Some(Path::new("/tmp/collateral.atatp"))
        );
        assert_eq!(
            verification.trust_pack.workload_trust_pack.as_deref(),
            Some(Path::new("/tmp/workload.atatp"))
        );
        assert_eq!(
            verification.base_image.as_deref(),
            Some("automata-linux:v0.4.1")
        );

        // Explicit CLI --chain is not overridden by saved trust packs.
        let mut explicit_chain = atakit_cloud::cli::SessionVerificationArgs {
            chain: Some("example-chain".to_string()),
            ..Default::default()
        };
        hydrate_saved_trust_pack_for_unlock(&mut explicit_chain, "inst1", Some("t1"), &env)
            .unwrap();
        assert!(!explicit_chain.no_chain);
        assert!(explicit_chain.trust_pack.collateral_trust_pack.is_none());

        // Missing or tampered saved inputs must fail closed rather than
        // silently falling back to a target's configured chain.
        let record = state.initialization.as_ref().unwrap().clone();
        atakit_cloud::resume::remove_inputs(&env.data_dir, &record).unwrap();
        let mut missing_err = atakit_cloud::cli::SessionVerificationArgs::default();
        let err = hydrate_saved_trust_pack_for_unlock(&mut missing_err, "inst1", Some("t1"), &env)
            .unwrap_err();
        assert!(
            err.to_string().contains("refusing to fall back"),
            "unexpected error: {err}"
        );
        // Explicit override still succeeds even if the saved inputs file is gone.
        let mut explicit_override = atakit_cloud::cli::SessionVerificationArgs {
            chain: Some("example-chain".to_string()),
            ..Default::default()
        };
        hydrate_saved_trust_pack_for_unlock(&mut explicit_override, "inst1", Some("t1"), &env)
            .unwrap();
    }

    #[test]
    fn disk_unlock_enforces_explicit_trusted_workload_pcr23() {
        let inspected = atakit_workload::InspectResult {
            manifest: serde_json::from_value(serde_json::json!({
                "meta": {
                    "format": 16,
                    "publisher": "0x0000000000000000000000000000000000000000000000000000000000000001",
                    "name": "app",
                    "version": "1.0.0"
                },
                "config": {
                    "image": "app",
                    "ports": [],
                    "depends_on": [],
                    "restart": "no",
                    "base-image": [],
                    "base-image-mode": "blacklist",
                    "session-ttl": 0,
                    "attributes": {},
                    "gid-group": "workload",
                    "logging": {
                        "driver": "journald",
                        "options": {},
                        "log-readers": []
                    },
                    "workload-logs": false
                },
                "hashes": {}
            }))
            .unwrap(),
            pcr23_sha256: "0x".to_string() + &"aa".repeat(32),
            pcr23_sha384: "0x".to_string() + &"bb".repeat(48),
            sha256: "0x".to_string() + &"11".repeat(32),
            sha384: "0x".to_string() + &"22".repeat(48),
            manifest_hash: format!("sha256:{}", "33".repeat(32)),
            manifest_raw: "{}".to_string(),
        };

        let matching = atakit_cloud::cli::SessionVerificationArgs {
            trusted_workload_pcr23_sha256: Some("0x".to_string() + &"AA".repeat(32)),
            trusted_workload_pcr23_sha384: Some("0x".to_string() + &"BB".repeat(48)),
            ..Default::default()
        };
        ensure_trusted_workload_pcr23_matches(&matching, &inspected).unwrap();

        let wrong_sha256 = atakit_cloud::cli::SessionVerificationArgs {
            trusted_workload_pcr23_sha256: Some("0x".to_string() + &"cc".repeat(32)),
            trusted_workload_pcr23_sha384: Some("0x".to_string() + &"bb".repeat(48)),
            ..Default::default()
        };
        assert!(ensure_trusted_workload_pcr23_matches(&wrong_sha256, &inspected).is_err());

        let wrong_sha384 = atakit_cloud::cli::SessionVerificationArgs {
            trusted_workload_pcr23_sha256: Some("0x".to_string() + &"aa".repeat(32)),
            trusted_workload_pcr23_sha384: Some("0x".to_string() + &"dd".repeat(48)),
            ..Default::default()
        };
        assert!(ensure_trusted_workload_pcr23_matches(&wrong_sha384, &inspected).is_err());
    }
}

pub(super) async fn poll_status(client: &PortalHttpClient, url: &str) -> Result<serde_json::Value> {
    use atakit_attestation_client::portal::channel::PortalCertificateChanged;
    loop {
        match client.poll_get(url, Duration::from_secs(15)).await {
            Ok(response) => {
                if let Ok(status) = read_json(response).await {
                    return Ok(status);
                }
            }
            Err(error) if error.is::<PortalCertificateChanged>() => return Err(error),
            Err(_) => {}
        }
        // The caller's initialization deadline cancels this future. A temporary
        // status failure must not cancel the main terminal-state watcher.
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

pub(super) async fn read_json(response: reqwest::Response) -> Result<serde_json::Value> {
    read_json_limited(response, 64 * 1024).await
}

async fn read_json_limited(
    mut response: reqwest::Response,
    limit: usize,
) -> Result<serde_json::Value> {
    let status = response.status();
    if !status.is_success() {
        bail!(
            "disk API returned HTTP {status}; check disk status and retry with a fresh challenge"
        );
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if body.len() + chunk.len() > limit {
            bail!("portal response exceeds {limit} bytes");
        }
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&body).context("invalid disk API response")
}

async fn prompt_passphrase(name: &str) -> Result<Zeroizing<String>> {
    use std::os::unix::fs::OpenOptionsExt;
    let tty = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(nix::libc::O_NONBLOCK)
        .open("/dev/tty")
        .context("disk unlock requires an interactive terminal")?;
    prompt_on_terminal(name, tty).await
}

async fn prompt_on_terminal(name: &str, mut tty: std::fs::File) -> Result<Zeroizing<String>> {
    // Multi-target deployments share one terminal. Keep prompts and terminal
    // settings separate, without blocking other deployments or their deadlines.
    static PROMPT: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _prompt = PROMPT.lock().await;
    use nix::sys::termios::{tcgetattr, tcsetattr, LocalFlags, SetArg, SpecialCharacterIndices};
    let original = tcgetattr(&tty)?;
    struct Restore(std::fs::File, nix::sys::termios::Termios);
    impl Drop for Restore {
        fn drop(&mut self) {
            let _ =
                nix::sys::termios::tcsetattr(&self.0, nix::sys::termios::SetArg::TCSANOW, &self.1);
        }
    }
    let _restore = Restore(tty.try_clone()?, original.clone());
    let mut settings = original;
    settings
        .local_flags
        .remove(LocalFlags::ECHO | LocalFlags::ECHONL | LocalFlags::ICANON | LocalFlags::ISIG);
    settings.control_chars[SpecialCharacterIndices::VMIN as usize] = 1;
    settings.control_chars[SpecialCharacterIndices::VTIME as usize] = 0;
    tcsetattr(&tty, SetArg::TCSANOW, &settings)?;
    write!(tty, "{name}")?;
    tty.flush()?;
    let input = tokio::io::unix::AsyncFd::new(tty.try_clone()?)?;
    let mut secret = Zeroizing::new(Vec::with_capacity(MAX_PASSPHRASE_BYTES));
    loop {
        let mut byte = [0];
        loop {
            let mut ready = input.readable().await?;
            match ready.try_io(|inner| {
                let mut file = inner.get_ref();
                file.read(&mut byte)
            }) {
                Ok(Ok(0)) => bail!("terminal closed during passphrase entry"),
                Ok(Ok(_)) => break,
                Ok(Err(error)) => return Err(error.into()),
                Err(_) => continue,
            }
        }
        match byte[0] {
            b'\n' | b'\r' => break,
            3 | 4 => {
                writeln!(tty)?;
                bail!("passphrase entry cancelled");
            }
            8 | 127 => {
                erase_last_character(&mut secret);
            }
            b => {
                if secret.len() >= MAX_PASSPHRASE_BYTES {
                    bail!("passphrase exceeds {MAX_PASSPHRASE_BYTES} bytes");
                }
                secret.push(b);
            }
        }
    }
    writeln!(tty)?;
    if secret.is_empty() {
        bail!("passphrase cannot be empty");
    }
    let text = String::from_utf8(std::mem::take(&mut *secret)).map_err(|error| {
        let mut bad = error.into_bytes();
        bad.zeroize();
        anyhow::anyhow!("passphrase must be UTF-8")
    })?;
    let text = Zeroizing::new(text);
    let _ = encode_unlock_body(&text)?;
    Ok(text)
}
