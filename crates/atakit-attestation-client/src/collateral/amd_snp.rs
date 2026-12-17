//! AMD SEV-SNP verification collateral: the GCP `teeEvidence.auxiliary`
//! certificate-table parse and the AMD Key Distribution Service fetches.
//!
//! Immutable VCEK leaf certificates (keyed by product, chip ID, and SPLs) and
//! short-TTL product certificate chains are cached on disk under the user's
//! atakit cache directory (`$ATAKIT_CACHE_DIR` / `$XDG_CACHE_HOME/atakit` /
//! `$HOME/.cache/atakit`) to avoid AMD KDS `429 Too Many Requests` failures on
//! back-to-back CLI runs. All KDS requests also retry `429` and transient `5xx`
//! responses with `Retry-After` / jittered exponential backoff. Every cached
//! artifact is still cryptographically verified by `atakit-attestation` against
//! the verifier's trusted ARK, CRL, and SNP report signature.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use atakit_attestation::{
    amd_snp_kds_product, amd_snp_signing_key_type, amd_snp_vcek_request,
    amd_snp_vlek_from_certificate_table, AmdSnpSigningKeyType, AmdSnpVerificationCollateral,
    SessionEvidenceBundle, TlsAttestationResponse,
};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use reqwest::StatusCode;
use x509_cert::der::Decode;

use crate::http::read_response_bytes_limited;
use crate::trust::files::parse_pem_certificates;

const AMD_KDS_BASE_URL: &str = "https://kdsintf.amd.com";
const MAX_AMD_COLLATERAL_BYTES: usize = 1024 * 1024;
const MAX_AMD_REPORT_BYTES: usize = 64 * 1024;
const MAX_CACHED_VCEK_CHIPS_PER_PRODUCT: usize = 256;
const CERT_CHAIN_CACHE_TTL: Duration = Duration::from_secs(24 * 60 * 60);
const KDS_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const KDS_MAX_RETRIES: usize = 4;
const KDS_BASE_BACKOFF: Duration = Duration::from_secs(2);
const KDS_MAX_BACKOFF: Duration = Duration::from_secs(20);
const KDS_MAX_RETRY_AFTER: Duration = Duration::from_secs(30);
const KDS_MAX_TOTAL_RETRY_WAIT: Duration = Duration::from_secs(45);

#[derive(Clone, Debug)]
struct KdsRetryPolicy {
    max_retries: usize,
    base_delay: Duration,
    max_delay: Duration,
    max_retry_after: Duration,
    max_total_wait: Duration,
}

impl Default for KdsRetryPolicy {
    fn default() -> Self {
        Self {
            max_retries: KDS_MAX_RETRIES,
            base_delay: KDS_BASE_BACKOFF,
            max_delay: KDS_MAX_BACKOFF,
            max_retry_after: KDS_MAX_RETRY_AFTER,
            max_total_wait: KDS_MAX_TOTAL_RETRY_WAIT,
        }
    }
}

#[derive(Clone)]
struct KdsFetcher {
    client: reqwest::Client,
    base_url: String,
    cache_dir: Option<PathBuf>,
    cert_chain_ttl: Duration,
    retry_policy: KdsRetryPolicy,
}

impl KdsFetcher {
    fn production() -> Result<Self, String> {
        let client = reqwest::Client::builder()
            .timeout(KDS_REQUEST_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|error| format!("build AMD KDS client: {error}"))?;
        Ok(Self {
            client,
            base_url: AMD_KDS_BASE_URL.to_string(),
            cache_dir: default_kds_cache_dir(),
            cert_chain_ttl: CERT_CHAIN_CACHE_TTL,
            retry_policy: KdsRetryPolicy::default(),
        })
    }

    async fn get_bytes(&self, url: &str, label: &str) -> Result<Vec<u8>, String> {
        fetch_kds_bytes_with_policy(&self.client, url, label, &self.retry_policy).await
    }

    async fn fetch_vcek(
        &self,
        product: &str,
        request: &atakit_attestation::AmdSnpVcekRequest,
    ) -> Result<Vec<u8>, String> {
        let chip_id = hex::encode(request.chip_id);
        let product_dir = self
            .cache_dir
            .as_deref()
            .map(|root| root.join("vcek").join("v1").join(product));
        let cache_path = product_dir.as_deref().map(|dir| {
            dir.join(&chip_id).join(format!(
                "bl{}_tee{}_snp{}_ucode{}.der",
                request.bootloader, request.tee, request.snp, request.microcode
            ))
        });

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        if let Some(path) = cache_path.as_deref() {
            if let Some(cached) = read_cached_file(path, None) {
                if cert_der_is_currently_valid(&cached, now) {
                    return Ok(cached);
                }
            }
        }

        let url = format!(
            "{}/vcek/v1/{product}/{chip_id}?blSPL={}&teeSPL={}&snpSPL={}&ucodeSPL={}",
            self.base_url.trim_end_matches('/'),
            request.bootloader,
            request.tee,
            request.snp,
            request.microcode
        );
        let vcek = self.get_bytes(&url, &format!("AMD {product} VCEK")).await?;

        if let (Some(dir), Some(path)) = (product_dir.as_deref(), cache_path.as_deref()) {
            if cert_der_is_currently_valid(&vcek, now) && within_vcek_cache_cap(dir, &chip_id) {
                let _ = write_cached_file(path, &vcek);
            }
        }
        Ok(vcek)
    }

    async fn fetch_cert_chain(
        &self,
        signing_path: &str,
        product: &str,
        label: &str,
    ) -> Result<Vec<Vec<u8>>, String> {
        let cache_path = self.cache_dir.as_deref().map(|root| {
            root.join(signing_path)
                .join("v1")
                .join(product)
                .join("cert_chain.pem")
        });

        if let Some(path) = cache_path.as_deref() {
            if let Some(cached) = read_cached_file(path, Some(self.cert_chain_ttl)) {
                if let Ok(certs) = parse_pem_certificates(&cached) {
                    if certs.len() == 2 {
                        return Ok(certs);
                    }
                }
            }
        }

        let url = format!(
            "{}/{signing_path}/v1/{product}/cert_chain",
            self.base_url.trim_end_matches('/')
        );
        let chain = self.get_bytes(&url, label).await?;
        let certs = parse_pem_certificates(&chain).map_err(|error| format!("{label}: {error}"))?;
        if certs.len() == 2 {
            if let Some(path) = cache_path.as_deref() {
                let _ = write_cached_file(path, &chain);
            }
        }
        Ok(certs)
    }

    async fn fetch_crl(
        &self,
        product: &str,
        signing_key_type: AmdSnpSigningKeyType,
    ) -> Result<Vec<u8>, String> {
        let (url, signing_key_name) =
            amd_snp_crl_endpoint_for_base(&self.base_url, product, signing_key_type);
        let label = format!("AMD {product} {signing_key_name} certificate revocation list");
        self.get_bytes(&url, &label).await
    }
}

/// Fetch an AMD KDS URL with bounded size and retry/backoff on `429` and transient `5xx`.
pub async fn fetch_kds_bytes(
    client: &reqwest::Client,
    url: &str,
    label: &str,
) -> Result<Vec<u8>, String> {
    fetch_kds_bytes_with_policy(client, url, label, &KdsRetryPolicy::default()).await
}

async fn fetch_kds_bytes_with_policy(
    client: &reqwest::Client,
    url: &str,
    label: &str,
    policy: &KdsRetryPolicy,
) -> Result<Vec<u8>, String> {
    let started = Instant::now();
    for attempt in 0..=policy.max_retries {
        let send_result = client.get(url).send().await;
        match send_result {
            Ok(response) => {
                let status = response.status();
                if is_retriable_kds_status(status) && attempt < policy.max_retries {
                    let retry_after = parse_retry_after_seconds(response.headers());
                    let delay = next_retry_delay(attempt, retry_after, policy);
                    if let Some(remaining) = policy.max_total_wait.checked_sub(started.elapsed()) {
                        if delay < remaining {
                            tokio::time::sleep(delay).await;
                            continue;
                        }
                    }
                }
                if !status.is_success() {
                    return Err(format!("fetch {label}: HTTP {status}"));
                }
                return read_response_bytes_limited(response, MAX_AMD_COLLATERAL_BYTES, label)
                    .await;
            }
            Err(error) => {
                let retriable = error.is_timeout() || error.is_connect();
                if retriable && attempt < policy.max_retries {
                    let delay = next_retry_delay(attempt, None, policy);
                    if let Some(remaining) = policy.max_total_wait.checked_sub(started.elapsed()) {
                        if delay < remaining {
                            tokio::time::sleep(delay).await;
                            continue;
                        }
                    }
                }
                // Strip the request URL so chip IDs are not echoed in generic transport logs.
                let sanitized = error.without_url();
                return Err(format!("fetch {label}: {sanitized}"));
            }
        }
    }
    unreachable!("loop always returns on the final attempt")
}

fn is_retriable_kds_status(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::REQUEST_TIMEOUT
            | StatusCode::TOO_MANY_REQUESTS
            | StatusCode::INTERNAL_SERVER_ERROR
            | StatusCode::BAD_GATEWAY
            | StatusCode::SERVICE_UNAVAILABLE
            | StatusCode::GATEWAY_TIMEOUT
    )
}

fn cert_der_is_currently_valid(der: &[u8], now_unix: u64) -> bool {
    let Ok(cert) = x509_cert::Certificate::from_der(der) else {
        return false;
    };
    let not_before = cert
        .tbs_certificate
        .validity
        .not_before
        .to_unix_duration()
        .as_secs();
    let not_after = cert
        .tbs_certificate
        .validity
        .not_after
        .to_unix_duration()
        .as_secs();
    not_before <= now_unix && now_unix < not_after
}

fn within_vcek_cache_cap(product_dir: &Path, chip_id: &str) -> bool {
    if product_dir.join(chip_id).exists() {
        return true;
    }
    let Ok(entries) = std::fs::read_dir(product_dir) else {
        return true;
    };
    entries.take(MAX_CACHED_VCEK_CHIPS_PER_PRODUCT).count() < MAX_CACHED_VCEK_CHIPS_PER_PRODUCT
}

fn parse_retry_after_seconds(headers: &reqwest::header::HeaderMap) -> Option<Duration> {
    let value = headers.get(reqwest::header::RETRY_AFTER)?.to_str().ok()?;
    let seconds: u64 = value.trim().parse().ok()?;
    Some(Duration::from_secs(seconds.max(1)))
}

fn next_retry_delay(
    attempt: usize,
    retry_after: Option<Duration>,
    policy: &KdsRetryPolicy,
) -> Duration {
    let jitter_unit = jitter_fraction();
    if let Some(server_delay) = retry_after {
        let clamped = server_delay.min(policy.max_retry_after);
        // Add small positive jitter (up to 15% of base_delay, capped at 500ms) so concurrent
        // clients waking on the same Retry-After don't synchronize.
        let spread_ms = ((policy.base_delay.as_millis() as f64) * 0.15).min(500.0);
        let extra = Duration::from_millis((spread_ms * jitter_unit) as u64);
        return clamped.saturating_add(extra);
    }
    let multiplier = 1u32.checked_shl(attempt.min(10) as u32).unwrap_or(u32::MAX);
    let base = policy
        .base_delay
        .saturating_mul(multiplier)
        .min(policy.max_delay);
    // Jitter in [0.75x, 1.25x].
    let factor = 0.75 + 0.5 * jitter_unit;
    let millis = ((base.as_millis() as f64) * factor).round() as u64;
    Duration::from_millis(millis.max(1))
}

fn jitter_fraction() -> f64 {
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64;
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut x = nanos ^ seq.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^= x >> 31;
    (x as f64) / (u64::MAX as f64)
}

fn default_kds_cache_dir() -> Option<PathBuf> {
    if let Ok(setting) = std::env::var("ATAKIT_AMD_KDS_CACHE") {
        let normalized = setting.trim();
        if normalized.eq_ignore_ascii_case("0")
            || normalized.eq_ignore_ascii_case("off")
            || normalized.eq_ignore_ascii_case("false")
        {
            return None;
        }
    }
    if let Ok(dir) = std::env::var("ATAKIT_CACHE_DIR") {
        let path = PathBuf::from(&dir);
        if path.is_absolute() {
            return Some(path.join("amd-kds"));
        }
    }
    if let Ok(xdg) = std::env::var("XDG_CACHE_HOME") {
        let path = PathBuf::from(&xdg);
        if path.is_absolute() {
            return Some(path.join("atakit").join("amd-kds"));
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let path = PathBuf::from(&home);
        if path.is_absolute() {
            return Some(path.join(".cache").join("atakit").join("amd-kds"));
        }
    }
    None
}

fn read_cached_file(path: &Path, max_age: Option<Duration>) -> Option<Vec<u8>> {
    let link_meta = std::fs::symlink_metadata(path).ok()?;
    if !link_meta.file_type().is_file() {
        return None;
    }
    if let Some(ttl) = max_age {
        let modified = link_meta.modified().ok()?;
        let age = SystemTime::now().duration_since(modified).ok()?;
        if age > ttl {
            return None;
        }
    }
    let mut open_options = std::fs::OpenOptions::new();
    open_options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_options.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
    }
    let file = open_options.open(path).ok()?;
    let open_meta = file.metadata().ok()?;
    if !open_meta.is_file() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (link_meta.dev(), link_meta.ino()) != (open_meta.dev(), open_meta.ino()) {
            return None;
        }
    }
    if open_meta.len() > MAX_AMD_COLLATERAL_BYTES as u64 {
        return None;
    }
    let mut bytes = Vec::with_capacity(open_meta.len() as usize);
    file.take((MAX_AMD_COLLATERAL_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.is_empty() || bytes.len() > MAX_AMD_COLLATERAL_BYTES {
        return None;
    }
    Some(bytes)
}

fn write_cached_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    let parent = path.parent().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "cache path has no parent")
    })?;
    let mut dir_builder = std::fs::DirBuilder::new();
    dir_builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        dir_builder.mode(0o700);
    }
    dir_builder.create(parent)?;
    let filename = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("entry");
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{filename}.{}.{seq}.tmp", std::process::id()));

    let mut open_options = std::fs::OpenOptions::new();
    open_options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_options.mode(0o600);
    }
    let mut file = open_options.open(&tmp_path)?;
    let write_result = (|| -> std::io::Result<()> {
        use std::io::Write;
        file.write_all(bytes)?;
        file.sync_data()?;
        Ok(())
    })();
    drop(file);
    if let Err(error) = write_result {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(error);
    }
    if let Err(error) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(error);
    }
    Ok(())
}

pub(crate) async fn resolve_amd_snp_collateral(
    response: &TlsAttestationResponse,
    configured_crls: Vec<Vec<u8>>,
) -> Result<Option<AmdSnpVerificationCollateral>, String> {
    if !response.platform.tee.eq_ignore_ascii_case("sev-snp") {
        return Ok(None);
    }
    let is_azure = response.platform.cloud.eq_ignore_ascii_case("azure");
    let is_gcp = response.platform.cloud.eq_ignore_ascii_case("gcp");
    let is_aws = response.platform.cloud.eq_ignore_ascii_case("aws");
    if !is_azure && !is_gcp && !is_aws {
        return Ok(None);
    }
    let needs_network = is_azure || is_aws || configured_crls.is_empty();
    let fetcher = if needs_network {
        Some(KdsFetcher::production()?)
    } else {
        None
    };
    resolve_amd_snp_collateral_with_fetcher(response, configured_crls, fetcher.as_ref()).await
}

async fn resolve_amd_snp_collateral_with_fetcher(
    response: &TlsAttestationResponse,
    configured_crls: Vec<Vec<u8>>,
    fetcher: Option<&KdsFetcher>,
) -> Result<Option<AmdSnpVerificationCollateral>, String> {
    let is_azure = response.platform.cloud.eq_ignore_ascii_case("azure");
    let is_gcp = response.platform.cloud.eq_ignore_ascii_case("gcp");
    let is_aws = response.platform.cloud.eq_ignore_ascii_case("aws");
    let crls = resolve_amd_snp_crls(response, configured_crls, fetcher).await?;
    if is_azure {
        let fetcher = fetcher.ok_or_else(|| "missing AMD KDS fetcher for Azure SNP".to_string())?;
        return fetch_azure_snp_collateral(response, crls, fetcher)
            .await
            .map(Some);
    }
    if is_gcp {
        let evidence = response
            .tee_evidence
            .as_ref()
            .ok_or_else(|| "SNP response is missing teeEvidence".to_string())?;
        return gcp_snp_collateral(evidence.auxiliary.as_deref(), crls).map(Some);
    }
    if is_aws {
        let fetcher = fetcher.ok_or_else(|| "missing AMD KDS fetcher for AWS SNP".to_string())?;
        return fetch_aws_snp_collateral(response, crls, fetcher)
            .await
            .map(Some);
    }
    unreachable!("supported AMD SEV-SNP cloud checked above")
}

pub(crate) fn gcp_snp_collateral(
    auxiliary: Option<&str>,
    crls: Vec<Vec<u8>>,
) -> Result<AmdSnpVerificationCollateral, String> {
    let auxiliary =
        auxiliary.ok_or_else(|| "SNP response is missing teeEvidence.auxiliary".to_string())?;
    let certificate_table = decode_base64url_limited(
        auxiliary,
        "SNP auxiliary certificate table",
        MAX_AMD_COLLATERAL_BYTES,
    )?;
    AmdSnpVerificationCollateral::from_certificate_table(&certificate_table, crls)
        .map_err(|error| error.to_string())
}

/// Resolve AMD SEV-SNP collateral for a committed session evidence bundle.
///
/// The collateral resolver consumes only the platform and raw TEE evidence.
/// Projecting those fields into its existing input keeps the network and
/// certificate handling identical to portal TLS verification.
pub(crate) async fn resolve_amd_snp_collateral_for_session_bundle(
    bundle: &SessionEvidenceBundle,
    configured_crls: Vec<Vec<u8>>,
) -> Result<Option<AmdSnpVerificationCollateral>, String> {
    let response = TlsAttestationResponse {
        format: bundle.format,
        nonce: String::new(),
        tls_cert_der: String::new(),
        tls_cert_sha256: String::new(),
        qualifying_data: String::new(),
        platform: atakit_attestation::PlatformEvidence {
            cloud: bundle.platform.cloud.clone(),
            tee: bundle.platform.tee.clone(),
            machine_type: bundle.platform.machine_type.clone(),
        },
        tpm: atakit_attestation::TpmEvidence {
            ak_public: String::new(),
            quote: String::new(),
            signature: String::new(),
            pcr0_startup_locality: 0,
            pcrs: Vec::new(),
            event_log_hashes: Vec::new(),
        },
        tee_evidence: Some(atakit_attestation::TeeEvidence {
            kind: bundle.tee_evidence.kind.clone(),
            report: bundle.tee_evidence.report.clone(),
            auxiliary: bundle.tee_evidence.auxiliary.clone(),
        }),
        ak_binding: None,
        collateral: serde_json::Value::Null,
    };
    resolve_amd_snp_collateral(&response, configured_crls).await
}

async fn fetch_aws_snp_collateral(
    response: &TlsAttestationResponse,
    crls: Vec<Vec<u8>>,
    fetcher: &KdsFetcher,
) -> Result<AmdSnpVerificationCollateral, String> {
    let evidence = response
        .tee_evidence
        .as_ref()
        .ok_or_else(|| "AWS SNP response is missing teeEvidence".to_string())?;
    let report =
        decode_base64url_limited(&evidence.report, "AWS SNP report", MAX_AMD_REPORT_BYTES)?;
    let auxiliary = evidence
        .auxiliary
        .as_ref()
        .ok_or_else(|| "AWS SNP response is missing teeEvidence.auxiliary".to_string())?;
    let certificate_table = decode_base64url_limited(
        auxiliary,
        "AWS SNP auxiliary certificate table",
        MAX_AMD_COLLATERAL_BYTES,
    )?;
    let vlek = amd_snp_vlek_from_certificate_table(&certificate_table)
        .map_err(|error| error.to_string())?;
    let product = amd_snp_kds_product(&report)?;
    let certs = fetcher
        .fetch_cert_chain(
            "vlek",
            product,
            &format!("AMD {product} VLEK certificate chain"),
        )
        .await?;
    let [asvk, ark] = certs.as_slice() else {
        return Err(format!(
            "AMD {product} VLEK certificate chain contains {} certificates, expected ASVK then ARK",
            certs.len()
        ));
    };
    Ok(AmdSnpVerificationCollateral::from_vlek_chain(
        ark.clone(),
        asvk.clone(),
        vlek,
        crls,
    ))
}

async fn fetch_azure_snp_collateral(
    response: &TlsAttestationResponse,
    crls: Vec<Vec<u8>>,
    fetcher: &KdsFetcher,
) -> Result<AmdSnpVerificationCollateral, String> {
    let evidence = response
        .tee_evidence
        .as_ref()
        .ok_or_else(|| "Azure SNP response is missing teeEvidence".to_string())?;
    let report =
        decode_base64url_limited(&evidence.report, "Azure SNP report", MAX_AMD_REPORT_BYTES)?;
    let request = amd_snp_vcek_request(&report)?;
    let product = amd_snp_kds_product(&report)?;
    let vcek = fetcher.fetch_vcek(product, &request).await?;
    let certs = fetcher
        .fetch_cert_chain("vcek", product, &format!("AMD {product} certificate chain"))
        .await?;
    let [ask, ark] = certs.as_slice() else {
        return Err(format!(
            "AMD {product} certificate chain contains {} certificates, expected ASK then ARK",
            certs.len()
        ));
    };
    Ok(AmdSnpVerificationCollateral::from_vcek_chain(
        ark.clone(),
        ask.clone(),
        vcek,
        crls,
    ))
}

async fn resolve_amd_snp_crls(
    response: &TlsAttestationResponse,
    configured_crls: Vec<Vec<u8>>,
    fetcher: Option<&KdsFetcher>,
) -> Result<Vec<Vec<u8>>, String> {
    if !configured_crls.is_empty() {
        return Ok(configured_crls);
    }
    let evidence = response
        .tee_evidence
        .as_ref()
        .ok_or_else(|| "SNP response is missing teeEvidence".to_string())?;
    let report = decode_base64url_limited(
        &evidence.report,
        "SNP report for AMD CRL lookup",
        MAX_AMD_REPORT_BYTES,
    )?;
    let product = amd_snp_kds_product(&report)?;
    let signing_key_type = amd_snp_signing_key_type(&report)?;
    let fetcher = fetcher.ok_or_else(|| "missing AMD KDS fetcher for CRL lookup".to_string())?;
    let crl = fetcher.fetch_crl(product, signing_key_type).await?;
    Ok(vec![crl])
}

fn decode_base64url_limited(
    encoded: &str,
    label: &str,
    maximum_bytes: usize,
) -> Result<Vec<u8>, String> {
    let maximum_encoded_length = maximum_bytes
        .checked_mul(4)
        .map(|length| length.div_ceil(3))
        .unwrap_or(usize::MAX);
    if encoded.len() > maximum_encoded_length {
        return Err(format!(
            "decode {label}: encoded value exceeds the {maximum_bytes}-byte decoded limit"
        ));
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|error| format!("decode {label}: {error}"))?;
    if decoded.len() > maximum_bytes {
        return Err(format!(
            "decode {label}: decoded value exceeds the {maximum_bytes}-byte limit"
        ));
    }
    Ok(decoded)
}

#[cfg(test)]
fn amd_snp_crl_endpoint(
    product: &str,
    signing_key_type: AmdSnpSigningKeyType,
) -> (String, &'static str) {
    amd_snp_crl_endpoint_for_base(AMD_KDS_BASE_URL, product, signing_key_type)
}

fn amd_snp_crl_endpoint_for_base(
    base_url: &str,
    product: &str,
    signing_key_type: AmdSnpSigningKeyType,
) -> (String, &'static str) {
    let (path, signing_key_name) = match signing_key_type {
        AmdSnpSigningKeyType::Vcek => ("vcek", "VCEK"),
        AmdSnpSigningKeyType::Vlek => ("vlek", "VLEK"),
    };
    (
        format!("{}/{path}/v1/{product}/crl", base_url.trim_end_matches('/')),
        signing_key_name,
    )
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;
    use std::sync::Arc;

    use axum::extract::State;
    use axum::http::HeaderMap;
    use axum::response::IntoResponse;
    use axum::routing::get;
    use axum::Router;

    use super::*;

    fn test_cert_der_and_pem(cn: &str) -> (Vec<u8>, String) {
        let cert = rcgen::generate_simple_self_signed(vec![cn.to_string()]).unwrap();
        (cert.cert.der().to_vec(), cert.cert.pem())
    }

    fn test_azure_milan_response(chip_byte: u8) -> TlsAttestationResponse {
        let mut report = vec![0u8; 0x4a0];
        // VCEK signing key (bits 4:2 == 0).
        report[0x188] = 0x19;
        report[0x189] = 0x01; // Milan
        report[0x180] = 3; // blSPL
        report[0x181] = 0; // teeSPL
        report[0x186] = 22; // snpSPL
        report[0x187] = 213; // ucodeSPL
        report[0x1a0..0x1e0].fill(chip_byte);

        TlsAttestationResponse {
            format: 3,
            nonce: String::new(),
            tls_cert_der: String::new(),
            tls_cert_sha256: String::new(),
            qualifying_data: String::new(),
            platform: atakit_attestation::PlatformEvidence {
                cloud: "azure".to_string(),
                tee: "sev-snp".to_string(),
                machine_type: String::new(),
            },
            tpm: atakit_attestation::TpmEvidence {
                ak_public: String::new(),
                quote: String::new(),
                signature: String::new(),
                pcr0_startup_locality: 0,
                pcrs: vec![],
                event_log_hashes: vec![],
            },
            tee_evidence: Some(atakit_attestation::TeeEvidence {
                kind: "sev-snp".to_string(),
                report: URL_SAFE_NO_PAD.encode(&report),
                auxiliary: None,
            }),
            ak_binding: None,
            collateral: serde_json::Value::Null,
        }
    }

    fn fast_retry_policy() -> KdsRetryPolicy {
        KdsRetryPolicy {
            max_retries: 3,
            base_delay: Duration::from_millis(5),
            max_delay: Duration::from_millis(20),
            max_retry_after: Duration::from_millis(20),
            max_total_wait: Duration::from_secs(2),
        }
    }

    async fn spawn_mock_router(router: Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        format!("http://{addr}")
    }

    #[test]
    fn azure_snp_verification_collateral_stays_separate_from_portal_collateral() {
        let response = TlsAttestationResponse {
            format: 2,
            nonce: String::new(),
            tls_cert_der: String::new(),
            tls_cert_sha256: String::new(),
            qualifying_data: String::new(),
            platform: atakit_attestation::PlatformEvidence {
                cloud: "azure".to_string(),
                tee: "sev-snp".to_string(),
                machine_type: String::new(),
            },
            tpm: atakit_attestation::TpmEvidence {
                ak_public: String::new(),
                quote: String::new(),
                signature: String::new(),
                pcr0_startup_locality: 0,
                pcrs: vec![],
                event_log_hashes: vec![],
            },
            tee_evidence: None,
            ak_binding: None,
            collateral: serde_json::json!({
                "existing": true
            }),
        };

        let collateral = AmdSnpVerificationCollateral::from_vcek_chain(
            b"ark".to_vec(),
            b"ask".to_vec(),
            b"vcek".to_vec(),
            vec![b"crl".to_vec()],
        );

        assert_eq!(response.collateral["existing"], true);
        assert!(response.collateral.get("azureSnpCertTable").is_none());
        assert_eq!(collateral.ark_der(), b"ark");
        assert_eq!(collateral.crls_der(), &[b"crl".to_vec()]);
    }

    #[test]
    fn selects_amd_kds_product_for_supported_cpuid() {
        let mut report = vec![0u8; 0x4a0];
        report[0x188] = 0x19;
        report[0x189] = 0x01;
        assert_eq!(amd_snp_kds_product(&report).unwrap(), "Milan");
        report[0x189] = 0x11;
        assert_eq!(amd_snp_kds_product(&report).unwrap(), "Genoa");
        report[0x188] = 0x1a;
        assert!(amd_snp_kds_product(&report).is_err());
    }

    #[test]
    fn selects_amd_kds_crl_endpoint_for_report_signing_key() {
        assert_eq!(
            amd_snp_crl_endpoint("Milan", AmdSnpSigningKeyType::Vcek),
            (
                "https://kdsintf.amd.com/vcek/v1/Milan/crl".to_string(),
                "VCEK"
            )
        );
        assert_eq!(
            amd_snp_crl_endpoint("Genoa", AmdSnpSigningKeyType::Vlek),
            (
                "https://kdsintf.amd.com/vlek/v1/Genoa/crl".to_string(),
                "VLEK"
            )
        );
    }

    #[tokio::test]
    async fn online_checks_request_a_crl_each_time_even_with_a_packed_list() {
        use crate::pack::fixture::{collateral_builder, crl_der, round_trip, Publisher};
        use crate::{PackCollateralPolicy, PackTrustSource, TrustPackKind, TrustSource};

        let mut builder = collateral_builder("amd");
        let packed = crl_der();
        builder
            .insert("payload/amd-snp-crl/milan.der", packed.clone())
            .unwrap();
        let pack = round_trip(
            &builder,
            TrustPackKind::CollateralTrust,
            &Publisher::new(0x11),
        )
        .unwrap();
        let source = PackTrustSource::new(vec![pack], vec![], Default::default()).unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let router = Router::new().route(
            "/vcek/v1/Milan/crl",
            get({
                let hits = hits.clone();
                move || async move { vec![hits.fetch_add(1, Ordering::SeqCst) as u8] }
            }),
        );
        let fetcher = KdsFetcher {
            client: reqwest::Client::new(),
            base_url: spawn_mock_router(router).await,
            cache_dir: None,
            cert_chain_ttl: CERT_CHAIN_CACHE_TTL,
            retry_policy: fast_retry_policy(),
        };
        let response = test_azure_milan_response(0xab);
        let online = TrustSource::Packs(
            source
                .clone()
                .with_collateral_policy(PackCollateralPolicy::Online),
        );
        for i in 0..2 {
            let lists = resolve_amd_snp_crls(&response, online.amd_snp_crls(), Some(&fetcher))
                .await
                .unwrap();
            assert_eq!(lists, vec![vec![i as u8]]);
        }
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        assert!(resolve_amd_snp_crls(&response, online.amd_snp_crls(), None)
            .await
            .is_err());
        assert_eq!(TrustSource::Packs(source).amd_snp_crls(), vec![packed]);
    }

    #[tokio::test]
    async fn vcek_and_cert_chain_are_cached_on_disk_and_corrupted_entries_refetch() {
        let (vcek_der, _) = test_cert_der_and_pem("vcek.test");
        let (_, ask_pem) = test_cert_der_and_pem("ask.test");
        let (ark_der, ark_pem) = test_cert_der_and_pem("ark.test");
        let chain_pem = format!("{ask_pem}{ark_pem}");

        #[derive(Clone)]
        struct MockState {
            vcek_hits: Arc<AtomicUsize>,
            chain_hits: Arc<AtomicUsize>,
            vcek_der: Vec<u8>,
            chain_pem: Vec<u8>,
        }

        let state = MockState {
            vcek_hits: Arc::new(AtomicUsize::new(0)),
            chain_hits: Arc::new(AtomicUsize::new(0)),
            vcek_der: vcek_der.clone(),
            chain_pem: chain_pem.into_bytes(),
        };

        let chip_hex = hex::encode([0xab; 64]);
        let router = Router::new()
            .route(
                &format!("/vcek/v1/Milan/{chip_hex}"),
                get(|State(s): State<MockState>| async move {
                    s.vcek_hits.fetch_add(1, Ordering::SeqCst);
                    s.vcek_der
                }),
            )
            .route(
                "/vcek/v1/Milan/cert_chain",
                get(|State(s): State<MockState>| async move {
                    s.chain_hits.fetch_add(1, Ordering::SeqCst);
                    s.chain_pem
                }),
            )
            .with_state(state.clone());

        let base_url = spawn_mock_router(router).await;
        let cache = tempfile::tempdir().unwrap();
        let fetcher = KdsFetcher {
            client: reqwest::Client::new(),
            base_url,
            cache_dir: Some(cache.path().to_path_buf()),
            cert_chain_ttl: CERT_CHAIN_CACHE_TTL,
            retry_policy: fast_retry_policy(),
        };
        let response = test_azure_milan_response(0xab);

        // First call populates both VCEK and cert_chain caches.
        let first = resolve_amd_snp_collateral_with_fetcher(
            &response,
            vec![b"crl".to_vec()],
            Some(&fetcher),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(first.ark_der(), ark_der.as_slice());
        assert_eq!(state.vcek_hits.load(Ordering::SeqCst), 1);
        assert_eq!(state.chain_hits.load(Ordering::SeqCst), 1);

        // Second call hits disk cache with zero network requests.
        let second = resolve_amd_snp_collateral_with_fetcher(
            &response,
            vec![b"crl".to_vec()],
            Some(&fetcher),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(second.ark_der(), ark_der.as_slice());
        assert_eq!(state.vcek_hits.load(Ordering::SeqCst), 1);
        assert_eq!(state.chain_hits.load(Ordering::SeqCst), 1);

        // Corrupt cached VCEK and verify it refetches cleanly and repairs the cache.
        let cached_vcek = cache
            .path()
            .join("vcek/v1/Milan")
            .join(&chip_hex)
            .join("bl3_tee0_snp22_ucode213.der");
        assert_eq!(std::fs::read(&cached_vcek).unwrap(), vcek_der);
        std::fs::write(&cached_vcek, b"not-a-valid-der-cert").unwrap();
        let third = resolve_amd_snp_collateral_with_fetcher(
            &response,
            vec![b"crl".to_vec()],
            Some(&fetcher),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(third.ark_der(), ark_der.as_slice());
        assert_eq!(state.vcek_hits.load(Ordering::SeqCst), 2);
        assert_eq!(state.chain_hits.load(Ordering::SeqCst), 1);
        assert_eq!(std::fs::read(&cached_vcek).unwrap(), vcek_der);
    }

    #[tokio::test]
    async fn kds_fetch_retries_429_and_503_and_does_not_retry_404() {
        let attempts_429 = Arc::new(AtomicUsize::new(0));
        let attempts_404 = Arc::new(AtomicUsize::new(0));
        let router = Router::new()
            .route(
                "/flaky",
                get({
                    let attempts = Arc::clone(&attempts_429);
                    move || async move {
                        let n = attempts.fetch_add(1, Ordering::SeqCst);
                        if n == 0 {
                            let mut headers = HeaderMap::new();
                            headers.insert("retry-after", "1".parse().unwrap());
                            (
                                StatusCode::TOO_MANY_REQUESTS,
                                headers,
                                b"rate limited".to_vec(),
                            )
                                .into_response()
                        } else if n == 1 {
                            (StatusCode::SERVICE_UNAVAILABLE, b"busy".to_vec()).into_response()
                        } else {
                            (StatusCode::OK, b"vcek-ok".to_vec()).into_response()
                        }
                    }
                }),
            )
            .route(
                "/missing",
                get({
                    let attempts = Arc::clone(&attempts_404);
                    move || async move {
                        attempts.fetch_add(1, Ordering::SeqCst);
                        (StatusCode::NOT_FOUND, b"not found".to_vec()).into_response()
                    }
                }),
            );

        let base_url = spawn_mock_router(router).await;
        let client = reqwest::Client::new();
        let policy = fast_retry_policy();

        let bytes = fetch_kds_bytes_with_policy(
            &client,
            &format!("{base_url}/flaky"),
            "AMD Milan VCEK",
            &policy,
        )
        .await
        .unwrap();
        assert_eq!(bytes, b"vcek-ok");
        assert_eq!(attempts_429.load(Ordering::SeqCst), 3);

        let err = fetch_kds_bytes_with_policy(
            &client,
            &format!("{base_url}/missing"),
            "AMD Milan VCEK",
            &policy,
        )
        .await
        .unwrap_err();
        assert!(err.contains("404"), "{err}");
        assert_eq!(attempts_404.load(Ordering::SeqCst), 1);
    }

    #[cfg(unix)]
    #[test]
    fn cache_reader_rejects_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target.der");
        let link = dir.path().join("link.der");
        std::fs::write(&target, b"secret").unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(read_cached_file(&link, None).is_none());
    }
}
