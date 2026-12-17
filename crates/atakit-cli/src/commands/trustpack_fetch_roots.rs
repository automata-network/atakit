//! Fetch official vendor attestation trust roots and CRLs for offline
//! explicit-trust verification and `.atatp` collateral trust-pack creation.
//!
//! Fetching roots over HTTPS is trust-on-first-use against WebPKI. Every
//! downloaded root certificate and AMD CRL is cryptographically validated
//! (validity window, CA BasicConstraints/KeyUsage, root self-signature, and
//! AMD CRL signature against the fetched ARK), written in the exact PEM/DER
//! format expected by `atakit trust-pack build collateral` and
//! `--*-cert` / `--amd-snp-crl`, and printed with both its SHA-256 and
//! Keccak-256 fingerprints so the operator can independently cross-check them
//! before trusting or signing them.

use std::collections::BTreeSet;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use atakit_attestation::{verify_amd_snp_crl_against_ark_der, verify_self_signed_root_ca_der};
use atakit_attestation_client::collateral::amd_snp::fetch_kds_bytes;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use chrono::{DateTime, Utc};
use clap::Args;
use flate2::read::DeflateDecoder;
use owo_colors::OwoColorize;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use sha3::Keccak256;
use x509_cert::crl::CertificateList;
use x509_cert::der::{Decode, Encode};
use x509_cert::Certificate;

const AMD_KDS_BASE_URL: &str = "https://kdsintf.amd.com";
const GCP_V2_EK_AK_ROOT_URL: &str = "https://privateca-content-62d71773-0000-21da-852e-f4f5e80d7778.storage.googleapis.com/032bf9d39db4fa06aade/ca.crt";
const AWS_NITRO_ROOT_G1_ZIP_URL: &str =
    "https://aws-nitro-enclaves.amazonaws.com/AWS_NitroEnclaves_Root-G1.zip";
const MAX_VENDOR_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const HTTP_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_HTTPS_REDIRECTS: usize = 3;

const SUPPORTED_PLATFORMS: &[&str] = &[
    "gcp-sev",
    "gcp-tdx",
    "gcp-sev-snp",
    "azure-tdx",
    "azure-sev-snp",
    "aws-sev-snp",
];

#[derive(Args)]
pub struct FetchRootsArgs {
    /// Directory to write fetched PEM root certificates and DER CRLs into
    #[arg(long, value_name = "DIR")]
    pub out_dir: PathBuf,

    /// Platforms to fetch vendor roots for (repeatable or comma-separated:
    /// gcp-sev, gcp-tdx, gcp-sev-snp, azure-tdx, azure-sev-snp, aws-sev-snp).
    /// Defaults to all non-region-specific roots (GCP, AWS, AMD Milan & Genoa),
    /// plus Azure MAA when --azure-maa-url is supplied.
    #[arg(long = "platform", value_name = "PLATFORM", value_delimiter = ',')]
    pub platforms: Vec<String>,

    /// AMD SEV-SNP processor products to fetch ARK and CRLs for (repeatable or
    /// comma-separated: Milan, Genoa). Defaults to Milan,Genoa when any
    /// SEV-SNP platform is selected.
    #[arg(long = "amd-product", value_name = "PRODUCT", value_delimiter = ',')]
    pub amd_products: Vec<String>,

    /// Azure MAA provider base URL or /certs JWKS endpoint (repeatable, HTTPS only),
    /// e.g. https://sharedeus.eus.attest.azure.net
    #[arg(long = "azure-maa-url", value_name = "URL")]
    pub azure_maa_urls: Vec<String>,

    /// Also write a starter collateral.toml in --out-dir referencing the fetched files
    #[arg(long)]
    pub write_collateral_config: bool,

    /// Overwrite existing files in --out-dir
    #[arg(long)]
    pub force: bool,
}

#[derive(Clone, Debug)]
struct VendorEndpoints {
    amd_kds_base: String,
    gcp_root_url: String,
    aws_nitro_zip_url: String,
}

impl Default for VendorEndpoints {
    fn default() -> Self {
        Self {
            amd_kds_base: AMD_KDS_BASE_URL.to_string(),
            gcp_root_url: GCP_V2_EK_AK_ROOT_URL.to_string(),
            aws_nitro_zip_url: AWS_NITRO_ROOT_G1_ZIP_URL.to_string(),
        }
    }
}

#[derive(Debug)]
struct FetchedArtifact {
    kind: &'static str,
    file_name: String,
    source_url: String,
    subject: String,
    validity: String,
    sha256_hex: String,
    keccak256_hex: String,
    bytes: Vec<u8>,
}

#[derive(Debug, Default)]
struct FetchedSet {
    platforms: Vec<String>,
    gcp_ak_root_cert: Option<String>,
    aws_nitro_root_cert: Option<String>,
    amd_ark_root_certs: Vec<String>,
    amd_snp_crls: Vec<String>,
    azure_maa_certs: Vec<String>,
    artifacts: Vec<FetchedArtifact>,
    skipped_azure_note: bool,
}

fn build_vendor_http_client(require_https: bool) -> Result<reqwest::Client> {
    let redirect_policy = reqwest::redirect::Policy::custom(move |attempt| {
        if require_https && attempt.url().scheme() != "https" {
            return attempt.error(std::io::Error::other(
                "refusing non-HTTPS redirect while fetching vendor trust roots",
            ));
        }
        if attempt.previous().len() > MAX_HTTPS_REDIRECTS {
            return attempt.error(std::io::Error::other("too many HTTP redirects"));
        }
        attempt.follow()
    });
    let mut builder = reqwest::Client::builder()
        .timeout(HTTP_TIMEOUT)
        .redirect(redirect_policy);
    if require_https {
        builder = builder.https_only(true);
    }
    builder.build().context("build HTTP client")
}

pub async fn run(args: FetchRootsArgs) -> Result<()> {
    let client = build_vendor_http_client(true)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock before UNIX epoch")?
        .as_secs();
    let endpoints = VendorEndpoints::default();
    let fetched = fetch_all(&client, &args, &endpoints, now, true).await?;
    write_fetched_set(&args, &fetched)?;
    print_summary(&args, &fetched);
    Ok(())
}

async fn fetch_all(
    client: &reqwest::Client,
    args: &FetchRootsArgs,
    endpoints: &VendorEndpoints,
    now: u64,
    require_https: bool,
) -> Result<FetchedSet> {
    let explicit_platforms = !args.platforms.is_empty();
    let selected_platforms = resolve_platforms(&args.platforms, !args.azure_maa_urls.is_empty())?;

    let wants_gcp = selected_platforms.iter().any(|p| p.starts_with("gcp-"));
    let wants_aws = selected_platforms.iter().any(|p| p == "aws-sev-snp");
    let wants_snp = selected_platforms.iter().any(|p| p.ends_with("-sev-snp"));
    let wants_vcek_crl = selected_platforms
        .iter()
        .any(|p| p == "gcp-sev-snp" || p == "azure-sev-snp");
    let wants_vlek_crl = wants_aws;
    let wants_azure = selected_platforms.iter().any(|p| p.starts_with("azure-"));

    if wants_azure && args.azure_maa_urls.is_empty() && explicit_platforms {
        bail!(
            "Azure platform selected without --azure-maa-url; pass one or more MAA endpoints \
             (for example: --azure-maa-url https://sharedeus.eus.attest.azure.net)"
        );
    }
    if !wants_azure && !args.azure_maa_urls.is_empty() {
        bail!("--azure-maa-url requires an Azure platform (azure-tdx or azure-sev-snp)");
    }

    let amd_products = if wants_snp {
        resolve_amd_products(&args.amd_products)?
    } else if !args.amd_products.is_empty() {
        bail!("--amd-product requires at least one SEV-SNP platform");
    } else {
        Vec::new()
    };

    let mut set = FetchedSet {
        platforms: selected_platforms,
        skipped_azure_note: !explicit_platforms && args.azure_maa_urls.is_empty(),
        ..Default::default()
    };

    if wants_gcp {
        let artifact = fetch_gcp_root(client, &endpoints.gcp_root_url, now, require_https).await?;
        set.gcp_ak_root_cert = Some(artifact.file_name.clone());
        set.artifacts.push(artifact);
    }

    if wants_aws {
        let artifact =
            fetch_aws_nitro_root(client, &endpoints.aws_nitro_zip_url, now, require_https).await?;
        set.aws_nitro_root_cert = Some(artifact.file_name.clone());
        set.artifacts.push(artifact);
    }

    let mut seen_crl_der: BTreeSet<Vec<u8>> = BTreeSet::new();
    for product in &amd_products {
        let (ark, ark_der) =
            fetch_amd_ark(client, &endpoints.amd_kds_base, product, now, require_https).await?;
        set.amd_ark_root_certs.push(ark.file_name.clone());
        set.artifacts.push(ark);

        if wants_vcek_crl {
            let crl = fetch_amd_crl(
                client,
                &endpoints.amd_kds_base,
                "vcek",
                product,
                &ark_der,
                now,
                require_https,
            )
            .await?;
            if seen_crl_der.insert(crl.bytes.clone()) {
                set.amd_snp_crls.push(crl.file_name.clone());
                set.artifacts.push(crl);
            }
        }
        if wants_vlek_crl {
            let crl = fetch_amd_crl(
                client,
                &endpoints.amd_kds_base,
                "vlek",
                product,
                &ark_der,
                now,
                require_https,
            )
            .await?;
            if seen_crl_der.insert(crl.bytes.clone()) {
                set.amd_snp_crls.push(crl.file_name.clone());
                set.artifacts.push(crl);
            }
        }
    }

    if wants_azure && !args.azure_maa_urls.is_empty() {
        let mut seen_der: BTreeSet<Vec<u8>> = BTreeSet::new();
        for raw_url in &args.azure_maa_urls {
            let certs =
                fetch_azure_maa_certs(client, raw_url, now, require_https, &mut seen_der).await?;
            for artifact in certs {
                set.azure_maa_certs.push(artifact.file_name.clone());
                set.artifacts.push(artifact);
            }
        }
    }

    Ok(set)
}

fn resolve_platforms(requested: &[String], has_azure_maa_url: bool) -> Result<Vec<String>> {
    if requested.is_empty() {
        let mut defaults = vec![
            "gcp-sev".to_string(),
            "gcp-tdx".to_string(),
            "gcp-sev-snp".to_string(),
            "aws-sev-snp".to_string(),
        ];
        if has_azure_maa_url {
            defaults.push("azure-tdx".to_string());
            defaults.push("azure-sev-snp".to_string());
        }
        return Ok(defaults);
    }
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for raw in requested {
        let normalized = raw.trim().to_ascii_lowercase();
        if !SUPPORTED_PLATFORMS.contains(&normalized.as_str()) {
            bail!(
                "unsupported platform '{raw}'; expected one of: {}",
                SUPPORTED_PLATFORMS.join(", ")
            );
        }
        if seen.insert(normalized.clone()) {
            out.push(normalized);
        }
    }
    Ok(out)
}

fn resolve_amd_products(requested: &[String]) -> Result<Vec<&'static str>> {
    if requested.is_empty() {
        return Ok(vec!["Milan", "Genoa"]);
    }
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for raw in requested {
        let canonical = match raw.trim().to_ascii_lowercase().as_str() {
            "milan" => "Milan",
            "genoa" => "Genoa",
            _ => bail!("unsupported AMD product '{raw}'; supported products: Milan, Genoa"),
        };
        if seen.insert(canonical) {
            out.push(canonical);
        }
    }
    Ok(out)
}

fn ensure_url_scheme(url: &str, require_https: bool) -> Result<()> {
    if require_https && !url.starts_with("https://") {
        bail!(
            "vendor root URL '{}' must use https://",
            sanitize_url_for_display(url)
        );
    }
    if !url.starts_with("https://") && !url.starts_with("http://") {
        bail!(
            "vendor root URL '{}' must start with https://",
            sanitize_url_for_display(url)
        );
    }
    Ok(())
}

fn sanitize_url_for_display(raw: &str) -> String {
    match reqwest::Url::parse(raw) {
        Ok(mut parsed) => {
            let _ = parsed.set_username("");
            let _ = parsed.set_password(None);
            parsed.set_query(None);
            parsed.set_fragment(None);
            parsed.into()
        }
        Err(_) if raw.contains('@') || raw.contains('?') || raw.contains('#') => {
            "<invalid URL>".to_string()
        }
        Err(_) => raw.to_string(),
    }
}

async fn fetch_http_bytes_limited(
    client: &reqwest::Client,
    url: &str,
    label: &str,
    require_https: bool,
) -> Result<(Vec<u8>, String)> {
    ensure_url_scheme(url, require_https)?;
    let safe_url = sanitize_url_for_display(url);
    let mut response = client
        .get(url)
        .send()
        .await
        .map_err(|error| error.without_url())
        .with_context(|| format!("fetch {label} from {safe_url}"))?
        .error_for_status()
        .map_err(|error| error.without_url())
        .with_context(|| format!("fetch {label} from {safe_url}"))?;
    let final_url = response.url().clone();
    if require_https && final_url.scheme() != "https" {
        bail!(
            "{label} redirected to non-HTTPS URL '{}'",
            sanitize_url_for_display(final_url.as_str())
        );
    }
    let display_final = sanitize_url_for_display(final_url.as_str());
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|error| error.without_url())
        .with_context(|| format!("read {label} from {display_final}"))?
    {
        if bytes.len().saturating_add(chunk.len()) > MAX_VENDOR_RESPONSE_BYTES {
            bail!("{label} exceeds {MAX_VENDOR_RESPONSE_BYTES}-byte limit");
        }
        bytes.extend_from_slice(&chunk);
    }
    if bytes.is_empty() {
        bail!("{label} returned an empty response");
    }
    Ok((bytes, display_final))
}

async fn fetch_gcp_root(
    client: &reqwest::Client,
    url: &str,
    now: u64,
    require_https: bool,
) -> Result<FetchedArtifact> {
    let (raw, final_url) =
        fetch_http_bytes_limited(client, url, "GCP vTPM AK root", require_https).await?;
    let der = single_cert_der_from_pem_or_der(&raw, "GCP vTPM AK root")?;
    verify_self_signed_root_ca_der(&der, now, false, "GCP vTPM AK root")
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    build_cert_artifact(
        "GCP vTPM AK Root",
        "gcp-ak-root.pem".to_string(),
        final_url,
        &der,
        now,
    )
}

async fn fetch_aws_nitro_root(
    client: &reqwest::Client,
    url: &str,
    now: u64,
    require_https: bool,
) -> Result<FetchedArtifact> {
    let (raw, final_url) =
        fetch_http_bytes_limited(client, url, "AWS Nitro Root-G1", require_https).await?;
    let cert_bytes = if raw.starts_with(b"PK\x03\x04") {
        extract_single_zip_file(&raw, "root.pem")
            .context("extract root.pem from AWS Nitro Root-G1 zip")?
    } else {
        raw
    };
    let der = single_cert_der_from_pem_or_der(&cert_bytes, "AWS Nitro Root-G1")?;
    verify_self_signed_root_ca_der(&der, now, false, "AWS Nitro Root-G1")
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    build_cert_artifact(
        "AWS Nitro Root-G1",
        "aws-nitro-root-g1.pem".to_string(),
        final_url,
        &der,
        now,
    )
}

async fn fetch_amd_ark(
    client: &reqwest::Client,
    kds_base: &str,
    product: &str,
    now: u64,
    require_https: bool,
) -> Result<(FetchedArtifact, Vec<u8>)> {
    let url = format!(
        "{}/vcek/v1/{product}/cert_chain",
        kds_base.trim_end_matches('/')
    );
    ensure_url_scheme(&url, require_https)?;
    let label = format!("AMD {product} certificate chain");
    let chain = fetch_kds_bytes(client, &url, &label)
        .await
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    let certs =
        parse_pem_certificates(&chain).map_err(|error| anyhow::anyhow!("{label}: {error}"))?;
    let [_ask, ark] = certs.as_slice() else {
        bail!(
            "AMD {product} certificate chain contains {} certificates, expected ASK then ARK",
            certs.len()
        );
    };
    verify_self_signed_root_ca_der(ark, now, true, &format!("AMD {product} ARK"))
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let artifact = build_cert_artifact(
        "AMD ARK Root",
        format!("amd-ark-{}.pem", product.to_ascii_lowercase()),
        sanitize_url_for_display(&url),
        ark,
        now,
    )?;
    Ok((artifact, ark.clone()))
}

async fn fetch_amd_crl(
    client: &reqwest::Client,
    kds_base: &str,
    signing_path: &str,
    product: &str,
    ark_der: &[u8],
    now: u64,
    require_https: bool,
) -> Result<FetchedArtifact> {
    let url = format!(
        "{}/{signing_path}/v1/{product}/crl",
        kds_base.trim_end_matches('/')
    );
    ensure_url_scheme(&url, require_https)?;
    let label = format!("AMD {product} {} CRL", signing_path.to_ascii_uppercase());
    let der = fetch_kds_bytes(client, &url, &label)
        .await
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    verify_amd_snp_crl_against_ark_der(&der, ark_der, now)
        .map_err(|e| anyhow::anyhow!("{label}: {e}"))?;
    let crl = CertificateList::from_der(&der).with_context(|| format!("parse {label} DER"))?;
    let next_update = crl
        .tbs_cert_list
        .next_update
        .as_ref()
        .context("AMD CRL is missing nextUpdate")?
        .to_unix_duration()
        .as_secs();
    let this_update = crl.tbs_cert_list.this_update.to_unix_duration().as_secs();
    let issuer = crl.tbs_cert_list.issuer.to_string();
    Ok(FetchedArtifact {
        kind: if signing_path == "vlek" {
            "AMD VLEK CRL"
        } else {
            "AMD VCEK CRL"
        },
        file_name: format!(
            "amd-snp-{signing_path}-{}.crl.der",
            product.to_ascii_lowercase()
        ),
        source_url: sanitize_url_for_display(&url),
        subject: issuer,
        validity: format!(
            "{} .. {}",
            format_unix(this_update),
            format_unix(next_update)
        ),
        sha256_hex: format!("0x{}", hex::encode(Sha256::digest(&der))),
        keccak256_hex: format!("0x{}", hex::encode(Keccak256::digest(&der))),
        bytes: der,
    })
}

async fn fetch_azure_maa_certs(
    client: &reqwest::Client,
    raw_url: &str,
    now: u64,
    require_https: bool,
    seen_der: &mut BTreeSet<Vec<u8>>,
) -> Result<Vec<FetchedArtifact>> {
    let trimmed = raw_url.trim().trim_end_matches('/');
    let url = if trimmed.ends_with("/certs") {
        trimmed.to_string()
    } else {
        format!("{trimmed}/certs")
    };
    ensure_url_scheme(&url, require_https)?;

    let (body, final_url) =
        fetch_http_bytes_limited(client, &url, "Azure MAA JWKS", require_https).await?;
    let host_slug = sanitize_host_slug(&final_url);

    #[derive(Deserialize)]
    struct Jwks {
        keys: Vec<JwkKey>,
    }
    #[derive(Deserialize)]
    struct JwkKey {
        #[serde(default)]
        kty: String,
        #[serde(rename = "use", default)]
        key_use: Option<String>,
        #[serde(default)]
        x5c: Vec<String>,
    }

    let jwks: Jwks = serde_json::from_slice(&body)
        .with_context(|| format!("parse Azure MAA JWKS from {final_url}"))?;
    let mut out = Vec::new();
    let mut valid_keys_seen = 0usize;
    for (idx, key) in jwks.keys.into_iter().enumerate() {
        if !key.kty.eq_ignore_ascii_case("RSA") {
            continue;
        }
        if let Some(ref key_use) = key.key_use {
            if !key_use.eq_ignore_ascii_case("sig") {
                continue;
            }
        }
        let Some(leaf_b64) = key.x5c.first() else {
            continue;
        };
        let der = match BASE64_STANDARD.decode(leaf_b64.trim()) {
            Ok(bytes) => bytes,
            Err(error) => {
                eprintln!(
                    "Warning: skipping Azure MAA JWKS entry #{idx} from {final_url}: invalid base64 ({error})"
                );
                continue;
            }
        };
        let sha_prefix = &hex::encode(Sha256::digest(&der))[..12];
        let file_name = format!("azure-maa-{host_slug}-{sha_prefix}.pem");
        let artifact = match build_cert_artifact(
            "Azure MAA Signing Cert",
            file_name,
            final_url.clone(),
            &der,
            now,
        ) {
            Ok(artifact) => artifact,
            Err(error) => {
                eprintln!(
                    "Warning: skipping Azure MAA JWKS entry #{idx} from {final_url}: {error}"
                );
                continue;
            }
        };
        valid_keys_seen += 1;
        if seen_der.insert(der) {
            out.push(artifact);
        }
    }
    if valid_keys_seen == 0 {
        bail!("Azure MAA endpoint {final_url} returned no currently valid RSA signing certificates in x5c");
    }
    Ok(out)
}

fn build_cert_artifact(
    kind: &'static str,
    file_name: String,
    source_url: String,
    der: &[u8],
    now: u64,
) -> Result<FetchedArtifact> {
    let cert = Certificate::from_der(der).with_context(|| format!("parse {kind} X.509 DER"))?;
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
    if not_before > now {
        bail!("{kind} ({file_name}) is not valid yet (notBefore={not_before})");
    }
    if not_after <= now {
        bail!("{kind} ({file_name}) is expired (notAfter={not_after})");
    }
    let canonical_der = cert
        .to_der()
        .with_context(|| format!("re-encode {kind} DER"))?;
    let pem_text = pem::encode(&pem::Pem::new("CERTIFICATE", canonical_der.clone()));
    Ok(FetchedArtifact {
        kind,
        file_name,
        source_url,
        subject: cert.tbs_certificate.subject.to_string(),
        validity: format!("{} .. {}", format_unix(not_before), format_unix(not_after)),
        sha256_hex: format!("0x{}", hex::encode(Sha256::digest(&canonical_der))),
        keccak256_hex: format!("0x{}", hex::encode(Keccak256::digest(&canonical_der))),
        bytes: pem_text.into_bytes(),
    })
}

fn parse_pem_certificates(input: &[u8]) -> Result<Vec<Vec<u8>>> {
    let blocks = pem::parse_many(input).context("parse PEM certificates")?;
    let mut certs = Vec::new();
    for block in blocks {
        if block.tag() != "CERTIFICATE" {
            bail!(
                "unexpected PEM block '{}', expected CERTIFICATE",
                block.tag()
            );
        }
        certs.push(block.into_contents());
    }
    if certs.is_empty() {
        bail!("no CERTIFICATE PEM blocks found");
    }
    Ok(certs)
}

fn single_cert_der_from_pem_or_der(raw: &[u8], label: &str) -> Result<Vec<u8>> {
    if raw.windows(b"-----BEGIN".len()).any(|w| w == b"-----BEGIN") {
        let certs =
            parse_pem_certificates(raw).map_err(|error| anyhow::anyhow!("{label}: {error}"))?;
        if certs.len() != 1 {
            bail!("{label} expected 1 PEM certificate, found {}", certs.len());
        }
        Ok(certs.into_iter().next().unwrap())
    } else {
        Ok(raw.to_vec())
    }
}

/// Minimal, bounded ZIP single-file extractor (Stored or Deflate) using the
/// Central Directory and verifying CRC-32 without adding a new external crate.
fn extract_single_zip_file(zip_bytes: &[u8], expected_name: &str) -> Result<Vec<u8>> {
    const EOCD_SIG: &[u8; 4] = b"PK\x05\x06";
    const CD_SIG: &[u8; 4] = b"PK\x01\x02";
    const LFH_SIG: &[u8; 4] = b"PK\x03\x04";

    if zip_bytes.len() < 22 {
        bail!("ZIP archive is truncated");
    }
    let search_start = zip_bytes.len().saturating_sub(22 + 65_535);
    let eocd_pos = (search_start..=zip_bytes.len() - 22)
        .rev()
        .find(|&i| {
            if &zip_bytes[i..i + 4] != EOCD_SIG {
                return false;
            }
            let comment_len = u16::from_le_bytes([zip_bytes[i + 20], zip_bytes[i + 21]]) as usize;
            i.checked_add(22).and_then(|v| v.checked_add(comment_len)) == Some(zip_bytes.len())
        })
        .context("ZIP end-of-central-directory record not found")?;

    let entry_count = u16::from_le_bytes([zip_bytes[eocd_pos + 10], zip_bytes[eocd_pos + 11]]);
    let cd_size = u32::from_le_bytes([
        zip_bytes[eocd_pos + 12],
        zip_bytes[eocd_pos + 13],
        zip_bytes[eocd_pos + 14],
        zip_bytes[eocd_pos + 15],
    ]) as usize;
    let cd_offset = u32::from_le_bytes([
        zip_bytes[eocd_pos + 16],
        zip_bytes[eocd_pos + 17],
        zip_bytes[eocd_pos + 18],
        zip_bytes[eocd_pos + 19],
    ]) as usize;

    if entry_count != 1 {
        bail!("expected 1 entry in ZIP archive, found {entry_count}");
    }
    let cd_end = cd_offset
        .checked_add(cd_size)
        .filter(|&end| end <= eocd_pos && cd_size >= 46)
        .context("ZIP central directory out of bounds")?;
    if &zip_bytes[cd_offset..cd_offset + 4] != CD_SIG {
        bail!("invalid ZIP central directory signature");
    }
    let flags = u16::from_le_bytes([zip_bytes[cd_offset + 8], zip_bytes[cd_offset + 9]]);
    if flags & 0x0001 != 0 {
        bail!("encrypted ZIP entries are not supported");
    }
    let method = u16::from_le_bytes([zip_bytes[cd_offset + 10], zip_bytes[cd_offset + 11]]);
    let expected_crc = u32::from_le_bytes([
        zip_bytes[cd_offset + 16],
        zip_bytes[cd_offset + 17],
        zip_bytes[cd_offset + 18],
        zip_bytes[cd_offset + 19],
    ]);
    let comp_size = u32::from_le_bytes([
        zip_bytes[cd_offset + 20],
        zip_bytes[cd_offset + 21],
        zip_bytes[cd_offset + 22],
        zip_bytes[cd_offset + 23],
    ]) as usize;
    let uncomp_size = u32::from_le_bytes([
        zip_bytes[cd_offset + 24],
        zip_bytes[cd_offset + 25],
        zip_bytes[cd_offset + 26],
        zip_bytes[cd_offset + 27],
    ]) as usize;
    let name_len =
        u16::from_le_bytes([zip_bytes[cd_offset + 28], zip_bytes[cd_offset + 29]]) as usize;
    let local_offset = u32::from_le_bytes([
        zip_bytes[cd_offset + 42],
        zip_bytes[cd_offset + 43],
        zip_bytes[cd_offset + 44],
        zip_bytes[cd_offset + 45],
    ]) as usize;

    let cd_name_end = cd_offset
        .checked_add(46)
        .and_then(|v| v.checked_add(name_len))
        .filter(|&end| end <= cd_end)
        .context("ZIP central directory filename out of bounds")?;
    let name = std::str::from_utf8(&zip_bytes[cd_offset + 46..cd_name_end])
        .context("ZIP entry filename is not UTF-8")?;
    if name != expected_name {
        bail!("unexpected ZIP entry '{name}', expected '{expected_name}'");
    }
    if uncomp_size > MAX_VENDOR_RESPONSE_BYTES {
        bail!("ZIP entry '{name}' exceeds {MAX_VENDOR_RESPONSE_BYTES}-byte limit");
    }

    let lfh_end = local_offset
        .checked_add(30)
        .filter(|&end| end <= zip_bytes.len())
        .context("ZIP local file header out of bounds")?;
    if &zip_bytes[local_offset..local_offset + 4] != LFH_SIG {
        bail!("invalid ZIP local file header");
    }
    let lfh_name_len =
        u16::from_le_bytes([zip_bytes[local_offset + 26], zip_bytes[local_offset + 27]]) as usize;
    let lfh_extra_len =
        u16::from_le_bytes([zip_bytes[local_offset + 28], zip_bytes[local_offset + 29]]) as usize;
    let data_start = lfh_end
        .checked_add(lfh_name_len)
        .and_then(|v| v.checked_add(lfh_extra_len))
        .context("ZIP data offset overflow")?;
    let data_end = data_start
        .checked_add(comp_size)
        .filter(|&end| end <= cd_offset)
        .context("ZIP compressed data out of bounds")?;
    let compressed = &zip_bytes[data_start..data_end];

    let out = match method {
        0 => compressed.to_vec(),
        8 => {
            let decoder = DeflateDecoder::new(compressed);
            let mut out = Vec::with_capacity(uncomp_size);
            decoder
                .take((MAX_VENDOR_RESPONSE_BYTES + 1) as u64)
                .read_to_end(&mut out)
                .context("inflate ZIP entry")?;
            out
        }
        other => bail!("unsupported ZIP compression method {other}"),
    };
    if out.len() != uncomp_size {
        bail!(
            "ZIP entry '{name}' inflated to {} bytes, expected {uncomp_size}",
            out.len()
        );
    }
    let mut crc = flate2::Crc::new();
    crc.update(&out);
    if crc.sum() != expected_crc {
        bail!(
            "ZIP entry '{name}' CRC-32 mismatch (got 0x{:08x}, expected 0x{:08x})",
            crc.sum(),
            expected_crc
        );
    }
    Ok(out)
}

fn sanitize_host_slug(url: &str) -> String {
    let without_scheme = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .unwrap_or(url);
    let host = without_scheme
        .split('/')
        .next()
        .unwrap_or("maa")
        .split('@')
        .next_back()
        .unwrap_or("maa")
        .split(':')
        .next()
        .unwrap_or("maa");
    let slug: String = host
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = slug.trim_matches('-');
    if trimmed.is_empty() {
        "maa".to_string()
    } else {
        trimmed.to_string()
    }
}

fn format_unix(secs: u64) -> String {
    DateTime::<Utc>::from_timestamp(secs as i64, 0)
        .map(|dt| dt.format("%Y-%m-%dT%H:%M:%SZ").to_string())
        .unwrap_or_else(|| secs.to_string())
}

fn write_fetched_set(args: &FetchRootsArgs, fetched: &FetchedSet) -> Result<()> {
    std::fs::create_dir_all(&args.out_dir)
        .with_context(|| format!("create output directory {}", args.out_dir.display()))?;

    let mut targets: Vec<(PathBuf, Vec<u8>)> = fetched
        .artifacts
        .iter()
        .map(|artifact| {
            (
                args.out_dir.join(&artifact.file_name),
                artifact.bytes.clone(),
            )
        })
        .collect();

    // Always write collateral.toml last so a partial failure never publishes a config
    // referencing missing artifacts.
    if args.write_collateral_config {
        let toml = render_collateral_config(fetched);
        targets.push((args.out_dir.join("collateral.toml"), toml.into_bytes()));
    }

    if !args.force {
        for (path, _) in &targets {
            if path.try_exists()? {
                bail!(
                    "refusing to overwrite existing file {} (pass --force to replace)",
                    path.display()
                );
            }
        }
    }

    for (path, bytes) in &targets {
        write_public_file(path, bytes, args.force)?;
    }
    Ok(())
}

fn write_public_file(path: &Path, bytes: &[u8], force: bool) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut temp = tempfile::NamedTempFile::new_in(parent)
        .with_context(|| format!("create temporary file in {}", parent.display()))?;
    std::io::Write::write_all(temp.as_file_mut(), bytes)
        .with_context(|| format!("write {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        temp.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o644))
            .with_context(|| format!("set permissions on {}", path.display()))?;
    }
    if force {
        temp.persist(path)
            .map_err(|error| error.error)
            .with_context(|| format!("persist {}", path.display()))?;
    } else {
        temp.persist_noclobber(path).map_err(|error| {
            if error.error.kind() == std::io::ErrorKind::AlreadyExists {
                anyhow::anyhow!(
                    "refusing to overwrite existing file {} (pass --force to replace)",
                    path.display()
                )
            } else {
                anyhow::Error::from(error.error).context(format!("persist {}", path.display()))
            }
        })?;
    }
    Ok(())
}

fn render_collateral_config(fetched: &FetchedSet) -> String {
    let mut out = String::new();
    out.push_str("# Starter collateral.toml generated by `atakit trust-pack fetch-roots`.\n");
    out.push_str(
        "# Cross-check every root fingerprint independently before signing a trust pack.\n",
    );
    out.push_str(&format!(
        "platforms = [{}]\n",
        fetched
            .platforms
            .iter()
            .map(|p| format!("\"{p}\""))
            .collect::<Vec<_>>()
            .join(", ")
    ));
    if let Some(ref gcp) = fetched.gcp_ak_root_cert {
        out.push_str(&format!("gcp_ak_root_cert = \"{gcp}\"\n"));
    }
    if let Some(ref aws) = fetched.aws_nitro_root_cert {
        out.push_str(&format!("aws_nitro_root_cert = \"{aws}\"\n"));
        out.push_str(
            "# aws_document_limits = \"aws-document-limits.json\" # required for aws-sev-snp\n",
        );
    }
    if !fetched.amd_ark_root_certs.is_empty() {
        out.push_str(&format!(
            "amd_ark_root_cert = [{}]\n",
            fetched
                .amd_ark_root_certs
                .iter()
                .map(|p| format!("\"{p}\""))
                .collect::<Vec<_>>()
                .join(", ")
        ));
        out.push_str(
            "# amd_snp_security_policy = [\"amd-snp-policy.json\"] # required for *-sev-snp\n",
        );
    }
    if !fetched.amd_snp_crls.is_empty() {
        out.push_str(&format!(
            "amd_snp_crl = [{}]\n",
            fetched
                .amd_snp_crls
                .iter()
                .map(|p| format!("\"{p}\""))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if !fetched.azure_maa_certs.is_empty() {
        out.push_str(&format!(
            "azure_maa_cert = [{}]\n",
            fetched
                .azure_maa_certs
                .iter()
                .map(|p| format!("\"{p}\""))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    out
}

fn print_summary(args: &FetchRootsArgs, fetched: &FetchedSet) {
    println!(
        "{} {} artifact(s) into {}",
        "Fetched".green().bold(),
        fetched.artifacts.len(),
        args.out_dir.display()
    );
    for artifact in &fetched.artifacts {
        println!();
        println!(
            "  {} ({})",
            args.out_dir.join(&artifact.file_name).display().bold(),
            artifact.kind
        );
        println!("    Source:     {}", artifact.source_url);
        println!("    Subject:    {}", artifact.subject);
        println!("    Validity:   {}", artifact.validity);
        println!("    SHA-256:    {}", artifact.sha256_hex);
        println!("    Keccak-256: {}", artifact.keccak256_hex);
    }
    if args.write_collateral_config {
        println!();
        println!(
            "  {} (starter collateral trust-pack config)",
            args.out_dir.join("collateral.toml").display().bold()
        );
    }
    if fetched.skipped_azure_note {
        println!();
        println!(
            "{} Azure MAA signing certificates are region-specific; pass --azure-maa-url <URL> (e.g. https://sharedeus.eus.attest.azure.net) to fetch them.",
            "Note:".cyan().bold()
        );
    }
    println!();
    println!(
        "{} Roots were fetched over HTTPS (trust-on-first-use). Independently verify the SHA-256 / Keccak-256 fingerprints above against vendor documentation or on-chain registries before trusting or signing them.",
        "Security:".yellow().bold()
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use flate2::write::DeflateEncoder;
    use flate2::Compression;
    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, KeyUsagePurpose};
    use std::io::Write;

    #[derive(Parser)]
    struct TestCli {
        #[command(subcommand)]
        command: crate::commands::trustpack::TrustPackCommand,
    }

    fn make_self_signed_ca(cn: &str) -> rcgen::Certificate {
        let mut params = CertificateParams::new(vec![cn.to_string()]).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let key = KeyPair::generate().unwrap();
        params.self_signed(&key).unwrap()
    }

    fn make_single_file_zip(name: &str, payload: &[u8], deflate: bool) -> Vec<u8> {
        let mut crc = flate2::Crc::new();
        crc.update(payload);
        let crc32 = crc.sum();

        let (method, compressed) = if deflate {
            let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
            enc.write_all(payload).unwrap();
            (8u16, enc.finish().unwrap())
        } else {
            (0u16, payload.to_vec())
        };

        let mut buf = Vec::new();
        let lfh_offset = buf.len() as u32;
        buf.extend_from_slice(b"PK\x03\x04");
        buf.extend_from_slice(&20u16.to_le_bytes()); // version
        buf.extend_from_slice(&0u16.to_le_bytes()); // flags
        buf.extend_from_slice(&method.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes()); // mod time/date
        buf.extend_from_slice(&crc32.to_le_bytes());
        buf.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
        buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        buf.extend_from_slice(&(name.len() as u16).to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes()); // extra len
        buf.extend_from_slice(name.as_bytes());
        buf.extend_from_slice(&compressed);

        let cd_offset = buf.len() as u32;
        buf.extend_from_slice(b"PK\x01\x02");
        buf.extend_from_slice(&20u16.to_le_bytes());
        buf.extend_from_slice(&20u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&method.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&crc32.to_le_bytes());
        buf.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
        buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        buf.extend_from_slice(&(name.len() as u16).to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&lfh_offset.to_le_bytes());
        buf.extend_from_slice(name.as_bytes());
        let cd_size = (buf.len() as u32) - cd_offset;

        buf.extend_from_slice(b"PK\x05\x06");
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&1u16.to_le_bytes());
        buf.extend_from_slice(&1u16.to_le_bytes());
        buf.extend_from_slice(&cd_size.to_le_bytes());
        buf.extend_from_slice(&cd_offset.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf
    }

    #[test]
    fn extract_single_zip_file_verifies_crc_and_rejects_wrong_name_or_corrupt_crc() {
        let payload = b"-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n";
        let stored = make_single_file_zip("root.pem", payload, false);
        assert_eq!(
            extract_single_zip_file(&stored, "root.pem").unwrap(),
            payload
        );

        let deflated = make_single_file_zip("root.pem", payload, true);
        assert_eq!(
            extract_single_zip_file(&deflated, "root.pem").unwrap(),
            payload
        );

        // Corrupt a byte of the stored payload so CRC-32 fails.
        let mut corrupted = stored.clone();
        corrupted[45] ^= 0xff;
        let err = extract_single_zip_file(&corrupted, "root.pem").unwrap_err();
        assert!(err.to_string().contains("CRC-32 mismatch"), "{err}");

        let wrong_name = make_single_file_zip("evil.pem", payload, true);
        assert!(extract_single_zip_file(&wrong_name, "root.pem").is_err());
    }

    #[test]
    fn cli_parses_fetch_roots_arguments() {
        let parsed = TestCli::try_parse_from([
            "test",
            "fetch-roots",
            "--out-dir",
            "/tmp/roots",
            "--platform",
            "gcp-tdx,aws-sev-snp",
            "--amd-product",
            "Milan",
            "--azure-maa-url",
            "https://sharedeus.eus.attest.azure.net",
            "--write-collateral-config",
            "--force",
        ])
        .expect("fetch-roots args");
        let crate::commands::trustpack::TrustPackCommand::FetchRoots(args) = parsed.command else {
            panic!("expected fetch-roots");
        };
        assert_eq!(args.out_dir, PathBuf::from("/tmp/roots"));
        assert_eq!(args.platforms, vec!["gcp-tdx", "aws-sev-snp"]);
        assert_eq!(args.amd_products, vec!["Milan"]);
        assert_eq!(
            args.azure_maa_urls,
            vec!["https://sharedeus.eus.attest.azure.net"]
        );
        assert!(args.write_collateral_config);
        assert!(args.force);
    }

    #[tokio::test]
    async fn fetch_all_validates_ca_roots_skips_bad_maa_entries_and_enforces_https() {
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let gcp_cert = make_self_signed_ca("gcp-root.test");
        let aws_cert = make_self_signed_ca("aws-root.test");
        let non_ca_leaf = rcgen::generate_simple_self_signed(vec!["not-a-ca.test".into()]).unwrap();
        let maa_cert = rcgen::generate_simple_self_signed(vec!["maa.test".into()]).unwrap();

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let aws_zip = make_single_file_zip("root.pem", aws_cert.pem().as_bytes(), true);
        let maa_jwks = serde_json::json!({
            "keys": [
                {
                    "kty": "RSA",
                    "use": "sig",
                    "kid": "bad-entry",
                    "x5c": ["not-valid-base64!!!"]
                },
                {
                    "kty": "RSA",
                    "use": "sig",
                    "kid": "good-entry",
                    "x5c": [BASE64_STANDARD.encode(maa_cert.cert.der())]
                }
            ]
        })
        .to_string()
        .into_bytes();

        struct MockData {
            gcp_der: Vec<u8>,
            non_ca_der: Vec<u8>,
            aws_zip: Vec<u8>,
            maa_jwks: Vec<u8>,
        }
        let data = Arc::new(MockData {
            gcp_der: gcp_cert.der().to_vec(),
            non_ca_der: non_ca_leaf.cert.der().to_vec(),
            aws_zip,
            maa_jwks,
        });

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_data = Arc::clone(&data);
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let d = Arc::clone(&server_data);
                tokio::spawn(async move {
                    let mut req_buf = vec![0u8; 4096];
                    let Ok(n) = stream.read(&mut req_buf).await else {
                        return;
                    };
                    let req_line = std::str::from_utf8(&req_buf[..n])
                        .unwrap_or_default()
                        .lines()
                        .next()
                        .unwrap_or_default();
                    let path = req_line.split_whitespace().nth(1).unwrap_or_default();
                    let (status, body) = match path {
                        "/gcp/ca.crt" => ("200 OK", d.gcp_der.as_slice()),
                        "/gcp/non-ca.crt" => ("200 OK", d.non_ca_der.as_slice()),
                        "/aws/root.zip" => ("200 OK", d.aws_zip.as_slice()),
                        "/maa/certs" => ("200 OK", d.maa_jwks.as_slice()),
                        _ => ("404 Not Found", b"not found".as_slice()),
                    };
                    let header = format!(
                        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(header.as_bytes()).await;
                    let _ = stream.write_all(body).await;
                });
            }
        });

        let out_dir = tempfile::tempdir().unwrap();
        let args = FetchRootsArgs {
            out_dir: out_dir.path().to_path_buf(),
            platforms: vec!["gcp-tdx".into(), "azure-tdx".into()],
            amd_products: Vec::new(),
            // Repeating the same MAA endpoint must succeed via deduplication.
            azure_maa_urls: vec![format!("http://{addr}/maa"), format!("http://{addr}/maa")],
            write_collateral_config: true,
            force: false,
        };
        let endpoints = VendorEndpoints {
            amd_kds_base: format!("http://{addr}"),
            gcp_root_url: format!("http://{addr}/gcp/ca.crt"),
            aws_nitro_zip_url: format!("http://{addr}/aws/root.zip"),
        };

        let client = build_vendor_http_client(false).unwrap();
        let fetched = fetch_all(&client, &args, &endpoints, now, false)
            .await
            .unwrap();
        write_fetched_set(&args, &fetched).unwrap();

        assert_eq!(fetched.artifacts.len(), 2);
        assert!(out_dir.path().join("gcp-ak-root.pem").exists());
        assert_eq!(fetched.azure_maa_certs.len(), 1);
        assert!(out_dir.path().join(&fetched.azure_maa_certs[0]).exists());

        // Refuses non-CA cert as root.
        let bad_endpoints = VendorEndpoints {
            gcp_root_url: format!("http://{addr}/gcp/non-ca.crt"),
            ..endpoints.clone()
        };
        let err = fetch_all(&client, &args, &bad_endpoints, now, false)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("not a certificate authority")
                || err.to_string().contains("Basic Constraints"),
            "{err}"
        );

        // Refuses overwrite without --force.
        let err = write_fetched_set(&args, &fetched).unwrap_err();
        assert!(err.to_string().contains("refusing to overwrite"), "{err}");

        // Rejects http:// when require_https = true.
        let https_client = build_vendor_http_client(true).unwrap();
        let err = fetch_all(&https_client, &args, &endpoints, now, true)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("must use https://"), "{err}");

        // Rejects --azure-maa-url when Azure platform is explicitly excluded.
        let non_azure_args = FetchRootsArgs {
            platforms: vec!["gcp-tdx".into()],
            ..args
        };
        let err = fetch_all(&client, &non_azure_args, &endpoints, now, false)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("requires an Azure platform"),
            "{err}"
        );
    }

    #[test]
    fn sanitize_url_strips_and_redacts_userinfo() {
        assert_eq!(
            sanitize_url_for_display("https://user:secret@example.com/certs?sig=token#frag"),
            "https://example.com/certs"
        );
        let malformed = sanitize_url_for_display("https://user:secret@bad host/certs");
        assert!(!malformed.contains("secret"), "{malformed}");
        assert_eq!(malformed, "<invalid URL>");
        let malformed_query = sanitize_url_for_display("https://bad host/certs?sig=secret");
        assert!(!malformed_query.contains("secret"), "{malformed_query}");
        assert_eq!(malformed_query, "<invalid URL>");
    }
}
