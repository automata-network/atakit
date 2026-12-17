use std::path::PathBuf;

use clap::{Args, Subcommand};

/// Cloud deployment subcommand.
#[allow(clippy::large_enum_variant)]
#[derive(Subcommand)]
pub enum CloudCommand {
    /// Replace owner-provided files on the next VM reboot
    #[command(subcommand)]
    UnmeasuredData(UnmeasuredDataCommand),
    /// Stage CPU choices and disk queue modes; disk modes apply on the next VM reboot
    Configure(ConfigureArgs),
    /// Deploy a workload to a cloud CVM
    #[command(arg_required_else_help = true)]
    Deploy(DeployArgs),
    /// Destroy a cloud deployment
    Destroy(DestroyArgs),
    /// Show deployment status
    Status(StatusArgs),
    /// Diagnose a saved deployment without changing it
    Diagnose(DiagnoseArgs),
    /// Reboot a saved AWS deployment
    Reboot(RebootArgs),
    /// List all deployments
    #[command(alias = "list")]
    Ls(ListArgs),
    /// SSH into a deployed instance
    Ssh(SshArgs),
    /// View serial console output
    Serial(SerialArgs),
    /// Manage cloud images
    #[command(subcommand)]
    Image(CloudImageCommand),
    /// Manage cloud providers
    #[command(subcommand)]
    Provider(CloudProviderCommand),
    /// Initialize a deployed instance with a workload
    #[command(arg_required_else_help = true)]
    Init(InitArgs),
    /// Continue an interrupted deployment command without repeating accepted initialization
    Resume(ResumeArgs),
    /// Verify current session evidence without deployment policy or a transaction
    #[command(arg_required_else_help = true)]
    VerifySession(VerifySessionArgs),
    /// Collect public NVIDIA reference files and OCSP responses without verifying the peer.
    NvidiaCollateral(NvidiaCollateralArgs),
    /// Create, rotate, renew, recover, or inspect portal sessions
    #[command(subcommand)]
    Session(SessionCommand),
    /// Unlock workload disks on first initialization or after reboot
    #[command(subcommand)]
    Disk(DiskCommand),
}

#[derive(Subcommand)]
pub enum DiskCommand {
    /// Privately prompt for one disk's passphrase
    Unlock(DiskUnlockArgs),
}

#[derive(Subcommand)]
pub enum UnmeasuredDataCommand {
    /// Preview and save a complete local folder for the next VM reboot
    Update(UnmeasuredDataUpdateArgs),
    /// Show update progress without stored contents or content IDs
    Status(UnmeasuredDataInstanceArgs),
    /// Cancel the pending replacement; keep active data
    Discard(UnmeasuredDataInstanceArgs),
}
#[derive(Args)]
pub struct UnmeasuredDataInstanceArgs {
    pub instance: String,
    #[arg(long)]
    pub target: Option<String>,
    #[arg(long)]
    pub owner_key: Option<String>,
    #[arg(long)]
    pub json: bool,
    #[command(flatten)]
    pub verification: SessionVerificationArgs,
}
#[derive(Args)]
pub struct UnmeasuredDataUpdateArgs {
    #[command(flatten)]
    pub instance: UnmeasuredDataInstanceArgs,
    /// Complete replacement folder; undeclared local files are skipped
    #[arg(long, default_value = "./unmeasured-data")]
    pub unmeasured_data_root: PathBuf,
    /// Fetch the manifest and preview locally; do not load the owner key or upload
    #[arg(long)]
    pub check: bool,
}

#[derive(Args)]
pub struct DiskUnlockArgs {
    pub instance: String,
    #[arg(long)]
    pub target: Option<String>,
    #[arg(long)]
    pub disk: String,
    #[arg(long)]
    pub owner_key: Option<String>,
    /// Read the disk passphrase from a private file (permissions 0600 or 0400) instead of /dev/tty
    #[arg(long, value_name = "PATH", conflicts_with = "passphrase_fd")]
    pub passphrase_file: Option<PathBuf>,
    /// Read the disk passphrase from an open file descriptor (e.g. 0 or 3) instead of /dev/tty
    #[arg(long, value_name = "FD", conflicts_with = "passphrase_file")]
    pub passphrase_fd: Option<u32>,
    #[command(flatten)]
    pub verification: SessionVerificationArgs,
}

/// Portal session lifecycle subcommands.
#[derive(Subcommand)]
pub enum SessionCommand {
    /// Create a new session
    New(SessionMutationArgs),
    /// Rotate the current session key
    RotateKey(SessionMutationArgs),
    /// Renew the current session
    Renew(SessionMutationArgs),
    /// Recover an older session into a new current session
    Recover(SessionRecoverArgs),
    /// Show one lifecycle request or the portal's selected request
    Status(SessionStatusArgs),
}

/// Cloud image subcommands.
#[derive(Subcommand)]
pub enum CloudImageCommand {
    /// List uploaded cloud images
    #[command(alias = "list")]
    Ls(CloudImageLsArgs),
    /// Upload a base image to a cloud provider
    Upload(CloudImageUploadArgs),
    /// Remove an uploaded cloud image
    Rm(CloudImageRmArgs),
    /// Remove images not referenced by any target or active deployment
    Gc(CloudImageGcArgs),
}

/// Cloud provider subcommands.
#[derive(Subcommand)]
pub enum CloudProviderCommand {
    /// List configured cloud providers
    #[command(alias = "list")]
    Ls,
}

/// Arguments for `cloud deploy`.
#[derive(Args, Clone, serde::Serialize)]
pub struct DeployArgs {
    #[command(flatten)]
    #[serde(flatten)]
    pub trust_pack: TrustPackArgs,
    #[command(flatten)]
    pub runtime: RuntimeCpuArgs,
    /// Check deployment inputs, cloud access, registry records and supported CPU quotas, then exit
    #[arg(long)]
    pub check_only: bool,

    /// Erase and initialize every disk declared by the workload (never the boot disk)
    #[arg(long, conflicts_with_all = ["disk_setup", "image_only", "attach_disk"])]
    pub overwrite_all_disks: bool,
    /// Authorize one-time disk initialization: NAME=create (rejects detected disk metadata; may erase raw data) or NAME=overwrite (erases detected formats too)
    #[arg(long = "disk-setup", value_name = "NAME=ACTION")]
    pub disk_setup: Vec<String>,
    /// Attach an existing cloud disk to a declared workload disk instead of creating a new one: NAME=DISK (GCP disk name, AWS vol-... ID, or Azure RG/DISK; never auto-formatted or deleted on destroy)
    #[arg(
        long = "attach-disk",
        value_name = "NAME=DISK",
        conflicts_with_all = ["overwrite_all_disks", "image_only"]
    )]
    pub attach_disk: Vec<String>,
    /// Workload source: name:version (store ref), path to .atawl file, or omit for dir mode
    pub source: Option<String>,

    /// URI the portal should use to download the ATAWL instead of receiving
    /// the local archive. Requires --atawl-sha256.
    #[arg(
        long,
        value_name = "URI",
        requires = "atawl_sha256",
        conflicts_with_all = ["image_only", "skip_init"]
    )]
    pub atawl_uri: Option<String>,

    /// SHA-256 of the complete remote ATAWL. Must match the locally resolved
    /// workload archive used for cloud planning.
    #[arg(long, value_name = "SHA256", requires = "atawl_uri")]
    pub atawl_sha256: Option<String>,

    /// Target name(s) from [cloud.targets.<name>]. Repeatable, or comma-separated.
    /// Passing multiple targets fans out into a concurrent multi-target deploy
    /// (instance names auto-generated per target; --name and interactive
    /// confirmation are not supported in multi mode).
    #[arg(long, value_delimiter = ',')]
    pub target: Vec<String>,

    /// Instance name (default: {workload}-{target})
    #[arg(long)]
    pub name: Option<String>,

    /// Base image: repository:tag (from image store), path to .atabi file, or existing GCE image name
    #[arg(long)]
    pub image: Option<String>,

    /// Force re-upload of base image even if it exists
    #[arg(long)]
    pub force_image: bool,

    /// CC types for image registration (comma-separated: SEV,SEV_SNP,TDX).
    /// Overrides [cloud.images] lookup. Default: inferred from vmtype.
    #[arg(long, value_delimiter = ',')]
    pub cc_types: Vec<String>,

    /// Additional metadata key=value pairs
    #[arg(long, value_name = "KEY=VALUE")]
    pub metadata: Vec<String>,

    /// Chain config name override (references [chains.<name>])
    #[arg(long, conflicts_with = "no_chain")]
    pub chain: Option<String>,

    /// Ignore any configured target or default chain (for explicit or trust-pack verification)
    #[arg(long, conflicts_with = "chain")]
    pub no_chain: bool,

    /// Provisioned es256k owner key for initialization, even with registration off (references [keys.<name>])
    #[arg(long)]
    pub owner_key: Option<String>,

    /// Gas wallet key name override (references [keys.<name>])
    #[arg(long)]
    pub gas_wallet: Option<String>,

    /// Workload directory (default: current directory)
    #[arg(short, long, conflicts_with = "source")]
    pub dir: Option<PathBuf>,

    /// Skip confirmation prompt
    #[arg(short, long)]
    pub yes: bool,

    /// Keep going on non-fatal errors
    #[arg(short = 'k', long)]
    pub keep_going: bool,

    /// Skip CVM agent initialization (steps 6-7)
    #[arg(long)]
    pub skip_init: bool,

    /// Provision without an initialization key; anyone who can reach /init can initialize the VM
    #[arg(long)]
    pub unauthenticated_init: bool,

    /// Timeout in seconds for the ATAWL upload or portal download only.
    #[arg(long, default_value = "300", value_name = "SECONDS")]
    pub init_upload_timeout: u64,

    /// Timeout in seconds for non-transfer /init work and waiting for portal Running.
    /// Defaults to 900 seconds plus owner_operations.op_expiry_seconds plus 60 seconds.
    #[arg(long, value_name = "SECONDS")]
    pub init_timeout: Option<u64>,

    /// Deploy only the base image VM without a workload (for measurements)
    #[arg(long)]
    pub image_only: bool,

    /// Skip workload freshness check (deploy even if source files are newer than the archive)
    #[arg(long)]
    pub skip_freshness_check: bool,

    /// Source directory for unmeasured data; uses <workload-dir>/unmeasured-data when present, otherwise prompts
    #[arg(long, value_name = "DIR", conflicts_with = "unmeasured_data_dir")]
    pub unmeasured_data_root: Option<PathBuf>,

    /// Deprecated alias for --unmeasured-data-root
    #[arg(long, value_name = "DIR")]
    pub unmeasured_data_dir: Option<PathBuf>,

    /// Continue without uploading unmeasured data (never prompt for a source)
    #[arg(long, conflicts_with_all = ["unmeasured_data_root", "unmeasured_data_dir"])]
    pub no_unmeasured_data: bool,

    /// Removed: use the per-boot disk-unlock command instead.
    #[arg(long, value_name = "NAME=VALUE", hide = true)]
    pub disk_passphrase: Vec<String>,

    /// Supply a disk passphrase from a private file (0600 or 0400) during post-/init unlock: NAME=PATH
    #[arg(
        long = "disk-passphrase-file",
        value_name = "NAME=PATH",
        conflicts_with_all = ["image_only", "skip_init"]
    )]
    #[serde(skip_serializing)]
    pub disk_passphrase_file: Vec<String>,

    /// Supply a disk passphrase from an open file descriptor during post-/init unlock: NAME=FD
    #[arg(
        long = "disk-passphrase-fd",
        value_name = "NAME=FD",
        conflicts_with_all = ["image_only", "skip_init"]
    )]
    #[serde(skip_serializing)]
    pub disk_passphrase_fd: Vec<String>,

    /// Override OS boot disk size (e.g. "100GB", "1TB"). Default is 4GB.
    /// Takes precedence over the target's `boot_disk_size` and the workload
    /// manifest's minimum. Must be >= the workload minimum.
    #[arg(long, value_name = "SIZE")]
    pub boot_disk_size: Option<String>,

    /// Existing operator-managed static public IP resource to attach.
    /// GCP: reserved address name. Azure: Public IP name. AWS: Elastic IP
    /// allocation ID (eipalloc-...). The address must be unassociated.
    #[arg(long, value_name = "REF")]
    pub static_ip: Option<String>,

    /// Azure resource group containing --static-ip.
    #[arg(long, value_name = "RG")]
    pub static_ip_resource_group: Option<String>,

    /// CVM portal /init port. Default: 1024.
    #[arg(long, value_name = "PORT")]
    pub init_port: Option<u16>,

    /// CVM portal /status port. Default: 2024.
    #[arg(long, value_name = "PORT")]
    pub status_port: Option<u16>,

    /// Optional expected base-image assertion for portal TLS attestation.
    #[arg(long, value_name = "PUBLISHER/NAME:VERSION")]
    pub base_image: Option<String>,

    /// Explicit signed measurement pack for offline portal TLS verification.
    #[arg(long, value_name = "PATH")]
    pub measurements: Option<PathBuf>,

    /// PCR collection policy used only when effective chain registration is off.
    #[arg(long, value_name = "PATH")]
    pub pcr_policy: Option<PathBuf>,

    /// Trusted measurement-pack publisher public key, as SEC1 ES256K hex.
    #[arg(long, value_name = "HEX")]
    pub measurement_publisher_key: Vec<String>,

    /// Trusted Azure MAA signing certificate file, PEM or DER. The public key
    /// and its expiry are both taken from the certificate.
    #[arg(long, value_name = "PATH")]
    pub azure_maa_cert: Vec<PathBuf>,

    /// Trusted GCP vTPM AK root certificate file, PEM or DER.
    #[arg(long, value_name = "PATH")]
    pub gcp_ak_root_cert: Vec<PathBuf>,

    /// Trusted AWS Nitro Enclaves root certificate file, PEM or DER.
    #[arg(long, value_name = "PATH")]
    pub aws_nitro_root_cert: Vec<PathBuf>,

    /// Maximum accepted age of an AWS NitroTPM attestation document.
    #[arg(
        long,
        value_name = "SECONDS",
        requires = "aws_document_allowed_future_clock_difference_seconds"
    )]
    pub aws_document_maximum_age_seconds: Option<u64>,

    /// Maximum accepted future clock difference for an AWS NitroTPM attestation document.
    #[arg(
        long,
        value_name = "SECONDS",
        requires = "aws_document_maximum_age_seconds"
    )]
    pub aws_document_allowed_future_clock_difference_seconds: Option<u64>,

    /// Trusted AMD SEV-SNP ARK root certificate file, PEM or DER.
    #[arg(long, value_name = "PATH")]
    pub amd_ark_root_cert: Vec<PathBuf>,

    /// AMD SEV-SNP certificate revocation list file, PEM or DER.
    #[arg(long, value_name = "PATH")]
    pub amd_snp_crl: Vec<PathBuf>,

    /// Trusted AMD SEV-SNP policy file. Selects explicit trust mode, which
    /// cannot be combined with a configured chain.
    #[arg(long, value_name = "PATH")]
    pub amd_snp_security_policy: Option<PathBuf>,

    /// atakit Intel TDX DCAP collateral version 1 JSON file for offline verification.
    #[arg(long, value_name = "PATH")]
    pub tdx_dcap_collateral: Option<PathBuf>,

    /// Direct HTTP PCCS/PCS URL for verifier-side Intel TDX DCAP collateral fetch.
    #[arg(long, value_name = "URL")]
    pub tdx_dcap_pccs_url: Option<String>,

    /// Automata on-chain collateral RPC URL for verifier-side Intel TDX DCAP lookup.
    #[arg(long = "tdx-dcap-automata-collateral-rpc-url", value_name = "URL")]
    pub tdx_dcap_automata_collateral_rpc_url: Option<String>,

    /// Automata PCS DAO address override for verifier-side Intel TDX DCAP collateral lookup.
    #[arg(long = "tdx-dcap-automata-pcs-dao", value_name = "ADDRESS")]
    pub tdx_dcap_automata_pcs_dao: Option<String>,

    /// Automata PCCS read strategy. Direct concurrent calls are the default.
    #[arg(
        long = "tdx-dcap-automata-read-strategy",
        value_parser = ["direct-concurrent", "multicall3"],
        default_value = "direct-concurrent"
    )]
    pub tdx_dcap_automata_read_strategy: String,

    /// Multicall3 address override for Automata PCCS reads.
    #[arg(long = "tdx-dcap-automata-multicall3-address", value_name = "ADDRESS")]
    pub tdx_dcap_automata_multicall3_address: Option<String>,

    /// One-shot override: trust only this live TLS certificate SHA-256.
    #[arg(
        long,
        value_name = "0xSHA256",
        conflicts_with = "collateral_trust_pack"
    )]
    pub trust_tls_cert_sha256: Option<String>,

    /// UNSAFE: skip TLS attestation and accept the portal self-signed certificate.
    #[arg(long, conflicts_with = "trust_tls_cert_sha256")]
    pub unsafe_skip_tls_attestation: bool,
}

/// Arguments for `cloud destroy`.
#[derive(Args, Clone)]
pub struct DestroyArgs {
    /// Instance name(s) (or target/instance). Repeatable: multiple instances
    /// destroy concurrently.
    #[arg(required = true)]
    pub instance: Vec<String>,

    /// Target name (for disambiguation, applied to all listed instances)
    #[arg(long)]
    pub target: Option<String>,

    /// Resources to preserve (comma-separated: disks, firewall). Images are
    /// always preserved by default; pass `--clean-image` to opt in to deletion.
    #[arg(long, value_delimiter = ',')]
    pub preserve: Vec<String>,

    /// Delete the base image (and its staging bucket on GCP/AWS) when
    /// destroying. Default is to preserve the image so it can be reused by
    /// future deploys. The image is auto-preserved if any other active
    /// deployment still references it.
    #[arg(long)]
    pub clean_image: bool,

    /// Skip the normal confirmation prompt. Disks without creation records
    /// still require interactive approval.
    #[arg(short, long)]
    pub yes: bool,
}

/// Arguments for `cloud status`.
#[derive(Args)]
pub struct StatusArgs {
    /// Instance name (or target/instance)
    pub instance: String,

    /// Target name (for disambiguation)
    #[arg(long)]
    pub target: Option<String>,

    /// Query current cloud and portal status (unverified unless --verify is supplied)
    #[arg(long)]
    pub live: bool,

    /// Verify portal attestation and the current session on every refresh.
    #[arg(long, requires = "live")]
    pub verify: bool,

    /// Refresh until Ctrl+C. Each refresh replaces the previous check results.
    #[arg(long, requires = "live")]
    pub watch: bool,

    /// Delay between completed refreshes.
    #[arg(long, requires = "watch", default_value = "5", value_name = "SECONDS", value_parser = clap::value_parser!(u64).range(1..))]
    pub interval: u64,

    /// Maximum duration of each network or verification check.
    #[arg(long, requires = "live", default_value = "60", value_name = "SECONDS", value_parser = clap::value_parser!(u64).range(1..))]
    pub check_timeout: u64,

    #[command(flatten)]
    pub verification: SessionVerificationArgs,

    /// Write JSON to stdout; --watch emits one JSON object per line.
    #[arg(long)]
    pub json: bool,
}

/// Arguments for `cloud reboot`.
#[derive(Args)]
pub struct RebootArgs {
    /// Instance name (or target/instance)
    pub instance: String,

    /// Target name (for disambiguation)
    #[arg(long)]
    pub target: Option<String>,

    /// Skip confirmation prompt
    #[arg(short, long)]
    pub yes: bool,
}

/// Arguments for `cloud list`.
#[derive(Args)]
pub struct ListArgs {
    /// Filter by target name
    #[arg(long)]
    pub target: Option<String>,

    /// Write structured JSON to stdout
    #[arg(long)]
    pub json: bool,
}

/// Arguments for `cloud ssh`.
#[derive(Args)]
pub struct SshArgs {
    /// Instance name (or target/instance)
    pub instance: String,

    /// Target name (for disambiguation)
    #[arg(long)]
    pub target: Option<String>,
}

/// Arguments for `cloud image ls`.
#[derive(Args)]
pub struct CloudImageLsArgs {
    /// Verify images exist in cloud (queries provider APIs)
    #[arg(long)]
    pub live: bool,
}

/// Arguments for `cloud image upload`.
#[derive(Args)]
pub struct CloudImageUploadArgs {
    /// Image to upload (repository:tag or .atabi path)
    pub image: String,

    /// Provider name from [cloud.providers.<name>]
    #[arg(long)]
    pub provider: String,

    /// Delete and re-upload if the image already exists
    #[arg(long)]
    pub force: bool,

    /// CC types for image registration (comma-separated: SEV,SEV_SNP,TDX).
    /// Overrides [cloud.images] lookup.
    #[arg(long, value_delimiter = ',')]
    pub cc_types: Vec<String>,

    /// Skip confirmation prompt
    #[arg(short, long)]
    pub yes: bool,
}

/// Arguments for `cloud image rm`.
#[derive(Args)]
pub struct CloudImageRmArgs {
    /// Image reference to remove (e.g. example-image:v0.0.1-debug)
    pub image: String,

    /// Provider to remove from
    #[arg(long)]
    pub provider: String,

    /// Skip confirmation prompt
    #[arg(short, long)]
    pub yes: bool,
}

/// Arguments for `cloud image gc`.
#[derive(Args)]
pub struct CloudImageGcArgs {
    /// Skip confirmation prompt
    #[arg(short, long)]
    pub yes: bool,
}

/// Arguments for `cloud init`.
#[derive(Args, serde::Serialize)]
pub struct InitArgs {
    #[command(flatten)]
    #[serde(flatten)]
    pub trust_pack: TrustPackArgs,
    #[command(flatten)]
    pub runtime: RuntimeCpuArgs,
    /// Erase and initialize every disk declared by the workload (never the boot disk)
    #[arg(long, conflicts_with = "disk_setup")]
    pub overwrite_all_disks: bool,
    /// Authorize one-time disk initialization: NAME=create (rejects detected disk metadata; may erase raw data) or NAME=overwrite (erases detected formats too)
    #[arg(long = "disk-setup", value_name = "NAME=ACTION")]
    pub disk_setup: Vec<String>,
    /// Instance name (or target/instance)
    pub instance: String,

    /// Workload source: name:version (store ref) or path to .atawl file
    pub source: Option<String>,

    /// URI the portal should use to download the ATAWL instead of receiving
    /// the local archive. Requires --atawl-sha256.
    #[arg(long, value_name = "URI", requires = "atawl_sha256")]
    pub atawl_uri: Option<String>,

    /// SHA-256 of the complete remote ATAWL. Must match the locally resolved
    /// workload archive used for manifest and policy planning.
    #[arg(long, value_name = "SHA256", requires = "atawl_uri")]
    pub atawl_sha256: Option<String>,

    /// Target name (for disambiguation)
    #[arg(long)]
    pub target: Option<String>,

    /// Workload directory (default: current directory)
    #[arg(short, long, conflicts_with = "source")]
    pub dir: Option<PathBuf>,

    /// Chain config name override (references [chains.<name>])
    #[arg(long, conflicts_with = "no_chain")]
    pub chain: Option<String>,

    /// Ignore any configured target, default or saved chain for explicit or trust-pack verification
    #[arg(long, conflicts_with = "chain")]
    pub no_chain: bool,

    /// Provisioned es256k owner key for initialization, even with registration off (references [keys.<name>])
    #[arg(long)]
    pub owner_key: Option<String>,

    /// Gas wallet key name override (references [keys.<name>])
    #[arg(long)]
    pub gas_wallet: Option<String>,

    /// Timeout in seconds for non-transfer /init work and waiting for portal Running.
    /// Defaults to 900 seconds plus owner_operations.op_expiry_seconds plus 60 seconds.
    #[arg(long, value_name = "SECONDS")]
    pub init_timeout: Option<u64>,

    /// Timeout in seconds for the ATAWL upload or portal download only.
    #[arg(long, default_value = "300", value_name = "SECONDS")]
    pub init_upload_timeout: u64,

    /// Skip confirmation prompt
    #[arg(short, long)]
    pub yes: bool,

    /// Skip workload freshness check
    #[arg(long)]
    pub skip_freshness_check: bool,

    /// Source directory for unmeasured data; uses <workload-dir>/unmeasured-data when present, otherwise prompts
    #[arg(long, value_name = "DIR", conflicts_with = "unmeasured_data_dir")]
    pub unmeasured_data_root: Option<PathBuf>,

    /// Deprecated alias for --unmeasured-data-root
    #[arg(long, value_name = "DIR")]
    pub unmeasured_data_dir: Option<PathBuf>,

    /// Continue without uploading unmeasured data (never prompt for a source)
    #[arg(long, conflicts_with_all = ["unmeasured_data_root", "unmeasured_data_dir"])]
    pub no_unmeasured_data: bool,

    /// Removed: use the per-boot disk-unlock command instead.
    #[arg(long, value_name = "NAME=VALUE", hide = true)]
    pub disk_passphrase: Vec<String>,

    /// Supply a disk passphrase from a private file (0600 or 0400) during post-/init unlock: NAME=PATH
    #[arg(long = "disk-passphrase-file", value_name = "NAME=PATH")]
    #[serde(skip_serializing)]
    pub disk_passphrase_file: Vec<String>,

    /// Supply a disk passphrase from an open file descriptor during post-/init unlock: NAME=FD
    #[arg(long = "disk-passphrase-fd", value_name = "NAME=FD")]
    #[serde(skip_serializing)]
    pub disk_passphrase_fd: Vec<String>,

    /// Optional expected base-image assertion for portal TLS attestation.
    #[arg(long, value_name = "PUBLISHER/NAME:VERSION")]
    pub base_image: Option<String>,

    /// Explicit signed measurement pack for offline portal TLS verification.
    #[arg(long, value_name = "PATH")]
    pub measurements: Option<PathBuf>,

    /// PCR collection policy used only when effective chain registration is off.
    #[arg(long, value_name = "PATH")]
    pub pcr_policy: Option<PathBuf>,

    /// Trusted measurement-pack publisher public key, as SEC1 ES256K hex.
    #[arg(long, value_name = "HEX")]
    pub measurement_publisher_key: Vec<String>,

    /// Trusted Azure MAA signing certificate file, PEM or DER. The public key
    /// and its expiry are both taken from the certificate.
    #[arg(long, value_name = "PATH")]
    pub azure_maa_cert: Vec<PathBuf>,

    /// Trusted GCP vTPM AK root certificate file, PEM or DER.
    #[arg(long, value_name = "PATH")]
    pub gcp_ak_root_cert: Vec<PathBuf>,

    /// Trusted AWS Nitro Enclaves root certificate file, PEM or DER.
    #[arg(long, value_name = "PATH")]
    pub aws_nitro_root_cert: Vec<PathBuf>,

    /// Maximum accepted age of an AWS NitroTPM attestation document.
    #[arg(
        long,
        value_name = "SECONDS",
        requires = "aws_document_allowed_future_clock_difference_seconds"
    )]
    pub aws_document_maximum_age_seconds: Option<u64>,

    /// Maximum accepted future clock difference for an AWS NitroTPM attestation document.
    #[arg(
        long,
        value_name = "SECONDS",
        requires = "aws_document_maximum_age_seconds"
    )]
    pub aws_document_allowed_future_clock_difference_seconds: Option<u64>,

    /// Trusted AMD SEV-SNP ARK root certificate file, PEM or DER.
    #[arg(long, value_name = "PATH")]
    pub amd_ark_root_cert: Vec<PathBuf>,

    /// AMD SEV-SNP certificate revocation list file, PEM or DER.
    #[arg(long, value_name = "PATH")]
    pub amd_snp_crl: Vec<PathBuf>,

    /// Trusted AMD SEV-SNP policy file. Selects explicit trust mode, which
    /// cannot be combined with a configured chain.
    #[arg(long, value_name = "PATH")]
    pub amd_snp_security_policy: Option<PathBuf>,

    /// atakit Intel TDX DCAP collateral version 1 JSON file for offline verification.
    #[arg(long, value_name = "PATH")]
    pub tdx_dcap_collateral: Option<PathBuf>,

    /// Direct HTTP PCCS/PCS URL for verifier-side Intel TDX DCAP collateral fetch.
    #[arg(long, value_name = "URL")]
    pub tdx_dcap_pccs_url: Option<String>,

    /// Automata on-chain collateral RPC URL for verifier-side Intel TDX DCAP lookup.
    #[arg(long = "tdx-dcap-automata-collateral-rpc-url", value_name = "URL")]
    pub tdx_dcap_automata_collateral_rpc_url: Option<String>,

    /// Automata PCS DAO address override for verifier-side Intel TDX DCAP collateral lookup.
    #[arg(long = "tdx-dcap-automata-pcs-dao", value_name = "ADDRESS")]
    pub tdx_dcap_automata_pcs_dao: Option<String>,

    /// Automata PCCS read strategy. Direct concurrent calls are the default.
    #[arg(
        long = "tdx-dcap-automata-read-strategy",
        value_parser = ["direct-concurrent", "multicall3"],
        default_value = "direct-concurrent"
    )]
    pub tdx_dcap_automata_read_strategy: String,

    /// Multicall3 address override for Automata PCCS reads.
    #[arg(long = "tdx-dcap-automata-multicall3-address", value_name = "ADDRESS")]
    pub tdx_dcap_automata_multicall3_address: Option<String>,

    /// One-shot override: trust only this live TLS certificate SHA-256.
    #[arg(
        long,
        value_name = "0xSHA256",
        conflicts_with = "collateral_trust_pack"
    )]
    pub trust_tls_cert_sha256: Option<String>,

    /// UNSAFE: skip TLS attestation and accept the portal self-signed certificate.
    #[arg(long, conflicts_with = "trust_tls_cert_sha256")]
    pub unsafe_skip_tls_attestation: bool,
}

/// Arguments for `cloud verify-session`.
#[derive(Args)]
pub struct VerifySessionArgs {
    /// Require a verified NVIDIA report bound to this session and challenge.
    #[arg(long)]
    pub require_gpu: bool,
    /// Use only the NVIDIA collateral in this JSON file.
    #[arg(long, requires = "require_gpu", value_name = "PATH")]
    pub nvidia_collateral: Option<PathBuf>,
    /// Optional local deployment name (or target/instance) used only to fill
    /// missing subject identity fields.
    pub instance: Option<String>,

    /// Target name for disambiguating a local deployment shortcut.
    #[arg(long)]
    pub target: Option<String>,

    /// Portal host or IP supplied by the verifier.
    #[arg(long, value_name = "HOST")]
    pub host: Option<String>,

    /// Portal HTTPS status port. Defaults to 2024 with --host.
    #[arg(long, value_name = "PORT")]
    pub status_port: Option<u16>,

    /// Expected canonical workload reference.
    #[arg(long, value_name = "PUBLISHER/NAME:VERSION")]
    pub workload_ref: Option<String>,

    /// Verification report output path.
    #[arg(long, value_name = "PATH")]
    pub report: Option<PathBuf>,

    #[command(flatten)]
    pub verification: SessionVerificationArgs,
}

#[derive(Args)]
pub struct NvidiaCollateralArgs {
    #[arg(required_unless_present = "host", conflicts_with = "host")]
    pub instance: Option<String>,
    #[arg(long, required_unless_present = "instance")]
    pub host: Option<String>,
    #[arg(long, requires = "instance")]
    pub target: Option<String>,
    #[arg(long)]
    pub status_port: Option<u16>,
    /// New file for the collected collateral. An existing path is refused.
    #[arg(long, value_name = "PATH")]
    pub out: PathBuf,
}

/// Observe an existing request or submit a recorded, never-sent initialization.
#[derive(Args)]
pub struct ResumeArgs {
    pub instance: String,
    #[arg(long)]
    pub target: Option<String>,
    /// Maximum time this command runs. Does not change any portal timer.
    #[arg(long, default_value = "900", value_name = "SECONDS", value_parser = clap::value_parser!(u64).range(1..))]
    pub wait_timeout: u64,
}

#[derive(Args)]
pub struct DiagnoseArgs {
    pub instance: String,
    #[arg(long)]
    pub target: Option<String>,
    /// Maximum duration of each diagnostic check. Does not change portal timers.
    #[arg(long, default_value = "60", value_name = "SECONDS", value_parser = clap::value_parser!(u64).range(1..))]
    pub check_timeout: u64,
    /// Write a public JSON diagnostic report, including when checks fail.
    #[arg(long, value_name = "PATH")]
    pub report: Option<PathBuf>,
    /// Include an already-collected local workload log in the separate log export.
    #[arg(long, value_name = "PATH", requires = "log_report")]
    pub workload_log: Vec<PathBuf>,
    /// Write selected logs to a separate private JSON file. Logs are not redacted.
    #[arg(long, value_name = "PATH", requires_all = ["workload_log", "report"])]
    pub log_report: Option<PathBuf>,
    #[command(flatten)]
    pub verification: SessionVerificationArgs,
}

/// Signed packs used for workload deployment and session verification.
#[derive(Args, Clone, Default, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct TrustPackArgs {
    /// Signed collateral-trust .atatp containing platform certificates and policies.
    #[arg(long, value_name = "PATH", requires_all = ["collateral_publisher_key", "workload_trust_pack", "workload_publisher_key"])]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub collateral_trust_pack: Option<PathBuf>,

    /// Trusted collateral-trust publisher public key, as SEC1 ES256K hex.
    #[arg(long, value_name = "HEX", requires = "collateral_trust_pack")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub collateral_publisher_key: Option<String>,

    /// Signed workload-trust .atatp containing workload and base-image policies.
    #[arg(long, value_name = "PATH", requires = "collateral_trust_pack")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workload_trust_pack: Option<PathBuf>,

    /// Trusted workload-trust publisher public key, as SEC1 ES256K hex.
    #[arg(long, value_name = "HEX", requires = "collateral_trust_pack")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workload_publisher_key: Option<String>,
}

/// Trust inputs shared by session verification and lifecycle commands.
#[derive(Args, Clone, Default, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct SessionVerificationArgs {
    #[command(flatten)]
    #[serde(flatten)]
    pub trust_pack: TrustPackArgs,
    /// Chain config used only for read-only trust, collateral, and session-state checks.
    #[arg(long, conflicts_with = "no_chain")]
    pub chain: Option<String>,

    /// Ignore any configured target, default, or saved chain (for explicit or trust-pack verification).
    #[arg(long, default_value_t = false, conflicts_with = "chain")]
    pub no_chain: bool,

    /// Manually trusted SHA-256 PCR23 value for the workload manifest.
    /// This must be supplied with --trusted-workload-pcr23-sha384.
    #[arg(
        long,
        value_name = "0xBYTES32",
        requires = "trusted_workload_pcr23_sha384"
    )]
    pub trusted_workload_pcr23_sha256: Option<String>,

    /// Manually trusted SHA-384 PCR23 value for the workload manifest.
    /// This must be supplied with --trusted-workload-pcr23-sha256.
    #[arg(
        long,
        value_name = "0xBYTES48",
        requires = "trusted_workload_pcr23_sha256"
    )]
    pub trusted_workload_pcr23_sha384: Option<String>,

    /// Expected base image for the signed measurement policy.
    #[arg(long, value_name = "PUBLISHER/NAME:VERSION")]
    pub base_image: Option<String>,

    /// Signed measurement pack JSON file or directory.
    #[arg(long, value_name = "PATH")]
    pub measurements: Option<PathBuf>,

    /// Trusted measurement-pack publisher public key, as SEC1 ES256K hex.
    #[arg(long, value_name = "HEX")]
    pub measurement_publisher_key: Vec<String>,

    /// Trusted Azure MAA signing certificate file, PEM or DER. The public key
    /// and its expiry are both taken from the certificate.
    #[arg(long, value_name = "PATH")]
    pub azure_maa_cert: Vec<PathBuf>,

    /// Trusted GCP vTPM AK root certificate file, PEM or DER.
    #[arg(long, value_name = "PATH")]
    pub gcp_ak_root_cert: Vec<PathBuf>,

    /// Trusted AWS Nitro Enclaves root certificate file, PEM or DER.
    #[arg(long, value_name = "PATH")]
    pub aws_nitro_root_cert: Vec<PathBuf>,

    /// Maximum accepted age of an AWS NitroTPM attestation document.
    #[arg(
        long,
        value_name = "SECONDS",
        requires = "aws_document_allowed_future_clock_difference_seconds"
    )]
    pub aws_document_maximum_age_seconds: Option<u64>,

    /// Maximum accepted future clock difference for an AWS NitroTPM attestation document.
    #[arg(
        long,
        value_name = "SECONDS",
        requires = "aws_document_maximum_age_seconds"
    )]
    pub aws_document_allowed_future_clock_difference_seconds: Option<u64>,

    /// Trusted AMD SEV-SNP ARK root certificate file, PEM or DER.
    #[arg(long, value_name = "PATH")]
    pub amd_ark_root_cert: Vec<PathBuf>,

    /// AMD SEV-SNP certificate revocation list file, PEM or DER.
    #[arg(long, value_name = "PATH")]
    pub amd_snp_crl: Vec<PathBuf>,

    /// Trusted AMD SEV-SNP policy file. Selects explicit trust mode, which
    /// cannot be combined with a configured chain.
    #[arg(long, value_name = "PATH")]
    pub amd_snp_security_policy: Option<PathBuf>,

    /// TDX DCAP collateral JSON file.
    #[arg(long, value_name = "PATH")]
    pub tdx_dcap_collateral: Option<PathBuf>,

    /// Direct HTTP PCCS/PCS URL for GCP TDX collateral.
    #[arg(long, value_name = "URL")]
    pub tdx_dcap_pccs_url: Option<String>,

    /// Automata on-chain collateral RPC URL for read-only GCP TDX lookup.
    #[arg(long = "tdx-dcap-automata-collateral-rpc-url", value_name = "URL")]
    pub tdx_dcap_automata_collateral_rpc_url: Option<String>,

    /// Automata PCS DAO address override for read-only GCP TDX lookup.
    #[arg(long = "tdx-dcap-automata-pcs-dao", value_name = "ADDRESS")]
    pub tdx_dcap_automata_pcs_dao: Option<String>,

    /// Automata PCCS read strategy. Direct concurrent calls are the default.
    #[arg(
        long = "tdx-dcap-automata-read-strategy",
        value_parser = ["direct-concurrent", "multicall3"],
        default_value = "direct-concurrent"
    )]
    pub tdx_dcap_automata_read_strategy: String,

    /// Multicall3 address override for Automata PCCS reads.
    #[arg(long = "tdx-dcap-automata-multicall3-address", value_name = "ADDRESS")]
    pub tdx_dcap_automata_multicall3_address: Option<String>,
}

/// Common arguments for a session-changing operation.
#[derive(Args, Clone)]
pub struct SessionMutationArgs {
    /// Instance name (or target/instance)
    pub instance: String,

    /// Target name (for disambiguation)
    #[arg(long)]
    pub target: Option<String>,

    /// Owner key name override (references [keys.<name>])
    #[arg(long)]
    pub owner_key: Option<String>,

    /// Complete owner-authorization window in seconds.
    /// Defaults to 900 seconds plus [owner_operations] op_expiry_seconds.
    /// An explicit value replaces that calculated default.
    #[arg(long, value_name = "SECONDS")]
    pub op_expiry_seconds: Option<u64>,

    /// Maximum time to wait for completion. Defaults to the complete owner-
    /// authorization window plus 60 seconds.
    #[arg(long, value_name = "SECONDS")]
    pub timeout: Option<u64>,

    #[command(flatten)]
    pub verification: SessionVerificationArgs,
}

/// Arguments for `cloud session recover`.
#[derive(Args, Clone)]
pub struct SessionRecoverArgs {
    #[command(flatten)]
    pub mutation: SessionMutationArgs,

    /// Older chain session to recover.
    #[arg(long, value_name = "0xBYTES32")]
    pub old_session_id: String,
}

/// Arguments for `cloud session status`.
#[derive(Args, Clone)]
pub struct SessionStatusArgs {
    /// Instance name (or target/instance)
    pub instance: String,

    /// Target name (for disambiguation)
    #[arg(long)]
    pub target: Option<String>,

    /// Exact lifecycle request hash. Omit to read `/session/status`.
    #[arg(long, value_name = "0xBYTES32")]
    pub request_hash: Option<String>,

    /// Wait until the selected request completes or fails.
    #[arg(long)]
    pub wait: bool,

    /// Maximum wait time in seconds.
    #[arg(long, default_value = "300", value_name = "SECONDS")]
    pub timeout: u64,

    #[command(flatten)]
    pub verification: SessionVerificationArgs,
}

/// Arguments for `cloud serial`.
#[derive(Args)]
pub struct SerialArgs {
    /// Instance name (or target/instance)
    pub instance: String,

    /// Target name (for disambiguation)
    #[arg(long)]
    pub target: Option<String>,
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::*;

    #[test]
    fn unmeasured_data_commands_use_a_folder_and_never_offer_remote_values() {
        #[derive(Parser)]
        struct DataCli {
            #[command(subcommand)]
            command: CloudCommand,
        }
        let parsed = DataCli::try_parse_from([
            "atakit cloud",
            "unmeasured-data",
            "update",
            "my-aws/tool-node",
            "--check",
        ])
        .unwrap();
        let CloudCommand::UnmeasuredData(UnmeasuredDataCommand::Update(args)) = parsed.command
        else {
            panic!("expected update");
        };
        assert!(args.check);
        assert_eq!(
            args.unmeasured_data_root,
            PathBuf::from("./unmeasured-data")
        );
        for command in ["status", "discard"] {
            assert!(DataCli::try_parse_from([
                "atakit cloud",
                "unmeasured-data",
                command,
                "tool-node",
                "--target",
                "my-aws",
                "--json"
            ])
            .is_ok());
        }
        for forbidden in ["--show-values", "--delete", "--only"] {
            assert!(DataCli::try_parse_from([
                "atakit cloud",
                "unmeasured-data",
                "update",
                "my-aws/tool-node",
                forbidden
            ])
            .is_err());
        }
        for forbidden in ["show", "diff", "apply"] {
            assert!(DataCli::try_parse_from([
                "atakit cloud",
                "unmeasured-data",
                forbidden,
                "my-aws/tool-node"
            ])
            .is_err());
        }
    }

    #[test]
    fn cloud_commands_accept_only_complete_trust_pack_inputs() {
        let pairs = [
            ["--collateral-trust-pack", "roots.atatp"],
            ["--collateral-publisher-key", "root-key"],
            ["--workload-trust-pack", "policy.atatp"],
            ["--workload-publisher-key", "workload-key"],
        ];
        for command in [
            "init vm example.atawl",
            "configure vm --reset",
            "diagnose vm",
            "status vm --live --verify",
            "status vm --live --verify --watch",
            "unmeasured-data update vm --check",
            "unmeasured-data status vm",
            "unmeasured-data discard vm",
            "session new vm",
            "session status vm",
            "disk unlock vm --disk data",
            "verify-session vm",
        ] {
            let parse = |skip| {
                let mut argv = vec!["cloud"];
                argv.extend(command.split_whitespace());
                for (i, pair) in pairs.iter().enumerate() {
                    if skip != Some(i) {
                        argv.extend(pair);
                    }
                }
                TestCli::try_parse_from(argv)
            };
            let command = parse(None)
                .unwrap_or_else(|err| panic!("{command}: {err}"))
                .command;
            let packs = match command {
                CloudCommand::Init(a) => {
                    let saved: SessionVerificationArgs =
                        serde_json::from_value(serde_json::to_value(a).unwrap()).unwrap();
                    saved.trust_pack
                }
                CloudCommand::Configure(a) => a.verification.trust_pack,
                CloudCommand::Diagnose(a) => a.verification.trust_pack,
                CloudCommand::Status(a) => a.verification.trust_pack,
                CloudCommand::UnmeasuredData(UnmeasuredDataCommand::Update(a)) => {
                    a.instance.verification.trust_pack
                }
                CloudCommand::UnmeasuredData(
                    UnmeasuredDataCommand::Status(a) | UnmeasuredDataCommand::Discard(a),
                ) => a.verification.trust_pack,
                CloudCommand::Session(SessionCommand::New(a)) => a.verification.trust_pack,
                CloudCommand::Session(SessionCommand::Status(a)) => a.verification.trust_pack,
                CloudCommand::Disk(DiskCommand::Unlock(a)) => a.verification.trust_pack,
                CloudCommand::VerifySession(a) => a.verification.trust_pack,
                _ => panic!("unexpected command"),
            };
            assert_eq!(packs.workload_trust_pack, Some("policy.atatp".into()));
            assert_eq!(packs.collateral_trust_pack, Some("roots.atatp".into()));
            assert_eq!(
                packs.workload_publisher_key.as_deref(),
                Some("workload-key")
            );
            assert_eq!(packs.collateral_publisher_key.as_deref(), Some("root-key"));
            for i in 0..pairs.len() {
                assert!(parse(Some(i)).is_err());
            }
        }
    }

    #[derive(Parser)]
    struct TestCli {
        #[command(subcommand)]
        command: CloudCommand,
    }

    #[test]
    fn operator_cpu_cli_exposes_configuration_and_reset_conflicts() {
        let cli = TestCli::try_parse_from([
            "test",
            "configure",
            "my-vm",
            "--runtime-config",
            "runtime.toml",
            "--cpu-idle-governor",
            "teo",
            "--cpu-idle-disabled-states",
            "",
            "--cpuset",
            "0-3",
            "--check",
        ])
        .unwrap();
        let CloudCommand::Configure(args) = cli.command else {
            panic!("expected configure");
        };
        assert!(args.check);
        assert_eq!(args.runtime.cpu_idle_disabled_states.as_deref(), Some(""));
        assert_eq!(args.runtime.cpuset.as_deref(), Some("0-3"));
        assert!(TestCli::try_parse_from(["test", "configure", "my-vm", "--reset"]).is_ok());
        assert!(TestCli::try_parse_from([
            "test",
            "configure",
            "my-vm",
            "--reset",
            "--cpuset",
            "0"
        ])
        .is_err());
        for argv in [
            vec![
                "test",
                "deploy",
                "app:v1",
                "--target",
                "c4",
                "--runtime-config",
                "runtime.toml",
            ],
            vec![
                "test",
                "init",
                "my-vm",
                "app:v1",
                "--runtime-config",
                "runtime.toml",
            ],
        ] {
            assert!(TestCli::try_parse_from(argv).is_ok());
        }
    }

    #[test]
    fn resume_has_an_independent_positive_wait_timeout() {
        let cli = TestCli::try_parse_from([
            "test",
            "resume",
            "vm",
            "--target",
            "azure",
            "--wait-timeout",
            "45",
        ])
        .unwrap();
        let CloudCommand::Resume(args) = cli.command else {
            panic!("expected resume");
        };
        assert_eq!(args.instance, "vm");
        assert_eq!(args.target.as_deref(), Some("azure"));
        assert_eq!(args.wait_timeout, 45);
        assert!(TestCli::try_parse_from(["test", "resume", "vm", "--wait-timeout", "0"]).is_err());
        assert!(TestCli::try_parse_from(["test", "resume", "vm", "--init-timeout", "60"]).is_err());
    }

    #[test]
    fn status_verification_and_watch_require_live_and_positive_timers() {
        for args in [
            vec!["test", "status", "vm"],
            vec!["test", "status", "vm", "--live"],
            vec![
                "test",
                "status",
                "vm",
                "--live",
                "--verify",
                "--watch",
                "--json",
                "--interval",
                "2",
                "--check-timeout",
                "3",
            ],
        ] {
            assert!(TestCli::try_parse_from(args).is_ok());
        }
        for args in [
            vec!["test", "status", "vm", "--verify"],
            vec!["test", "status", "vm", "--watch"],
            vec!["test", "status", "vm", "--live", "--interval", "2"],
            vec![
                "test",
                "status",
                "vm",
                "--live",
                "--watch",
                "--interval",
                "0",
            ],
            vec!["test", "status", "vm", "--live", "--check-timeout", "0"],
        ] {
            assert!(TestCli::try_parse_from(args).is_err());
        }
    }

    #[test]
    fn diagnose_report_and_optional_local_logs_require_separate_explicit_outputs() {
        for args in [
            vec!["test", "diagnose", "vm"],
            vec!["test", "diagnose", "vm", "--report", "report.json"],
            vec![
                "test",
                "diagnose",
                "vm",
                "--report",
                "report.json",
                "--workload-log",
                "web.log",
                "--workload-log",
                "worker.log",
                "--log-report",
                "logs.json",
            ],
        ] {
            assert!(TestCli::try_parse_from(args).is_ok());
        }
        for args in [
            vec!["test", "diagnose", "vm", "--workload-log", "web.log"],
            vec!["test", "diagnose", "vm", "--log-report", "logs.json"],
            vec![
                "test",
                "diagnose",
                "vm",
                "--workload-log",
                "web.log",
                "--log-report",
                "logs.json",
            ],
        ] {
            assert!(TestCli::try_parse_from(args).is_err());
        }
    }

    #[test]
    fn reboot_accepts_exact_instance_target_and_confirmation_arguments() {
        let cli = TestCli::try_parse_from([
            "test",
            "reboot",
            "aws-vm",
            "--target",
            "aws-m6a-large",
            "--yes",
        ])
        .expect("reboot arguments");

        let CloudCommand::Reboot(args) = cli.command else {
            panic!("expected reboot command");
        };
        assert_eq!(args.instance, "aws-vm");
        assert_eq!(args.target.as_deref(), Some("aws-m6a-large"));
        assert!(args.yes);
    }

    #[test]
    fn cloud_init_accepts_complete_aws_explicit_trust_inputs() {
        let cli = TestCli::try_parse_from([
            "test",
            "init",
            "aws-vm",
            "--aws-nitro-root-cert",
            "root.pem",
            "--aws-document-maximum-age-seconds",
            "300",
            "--aws-document-allowed-future-clock-difference-seconds",
            "60",
        ])
        .expect("AWS explicit trust arguments");

        let CloudCommand::Init(args) = cli.command else {
            panic!("expected cloud init command");
        };
        assert_eq!(args.aws_nitro_root_cert, [PathBuf::from("root.pem")]);
        assert_eq!(args.aws_document_maximum_age_seconds, Some(300));
        assert_eq!(
            args.aws_document_allowed_future_clock_difference_seconds,
            Some(60)
        );

        assert!(TestCli::try_parse_from([
            "test",
            "init",
            "aws-vm",
            "--aws-document-maximum-age-seconds",
            "300",
        ])
        .is_err());
    }

    #[test]
    fn nvidia_collateral_commands_require_a_subject_and_explicit_gpu_verification() {
        assert!(TestCli::try_parse_from([
            "test",
            "verify-session",
            "vm",
            "--nvidia-collateral",
            "files.json"
        ])
        .is_err());
        assert!(TestCli::try_parse_from([
            "test",
            "verify-session",
            "vm",
            "--require-gpu",
            "--nvidia-collateral",
            "files.json"
        ])
        .is_ok());
        assert!(TestCli::try_parse_from([
            "test",
            "nvidia-collateral",
            "vm",
            "--out",
            "files.json"
        ])
        .is_ok());
        assert!(TestCli::try_parse_from([
            "test",
            "nvidia-collateral",
            "--host",
            "example.org",
            "--out",
            "files.json"
        ])
        .is_ok());
        assert!(
            TestCli::try_parse_from(["test", "nvidia-collateral", "--out", "files.json"]).is_err()
        );
        assert!(TestCli::try_parse_from([
            "test",
            "nvidia-collateral",
            "vm",
            "--host",
            "example.org",
            "--out",
            "files.json"
        ])
        .is_err());
    }

    #[test]
    fn verify_session_requires_both_signed_packs_and_their_publishers() {
        let argv = [
            "test",
            "verify-session",
            "vm",
            "--require-gpu",
            "--workload-trust-pack",
            "workload.atatp",
            "--workload-publisher-key",
            "aa",
            "--collateral-trust-pack",
            "collateral.atatp",
            "--collateral-publisher-key",
            "bb",
        ];
        let CloudCommand::VerifySession(args) = TestCli::try_parse_from(argv).unwrap().command
        else {
            panic!("expected verify-session");
        };
        assert_eq!(
            args.verification.trust_pack.workload_trust_pack,
            Some("workload.atatp".into())
        );
        for start in [4, 6, 8, 10] {
            let mut incomplete = argv.to_vec();
            incomplete.drain(start..start + 2);
            assert!(TestCli::try_parse_from(incomplete).is_err());
        }
    }

    #[test]
    fn verify_session_accepts_repeatable_manual_azure_maa_keys() {
        let cli = TestCli::try_parse_from([
            "test",
            "verify-session",
            "azure-vm",
            "--azure-maa-cert",
            "aa",
            "--azure-maa-cert",
            "bb",
        ])
        .expect("verify-session arguments");

        let CloudCommand::VerifySession(args) = cli.command else {
            panic!("expected verify-session command");
        };
        assert_eq!(
            args.verification.azure_maa_cert,
            [PathBuf::from("aa"), PathBuf::from("bb")]
        );
    }

    #[test]
    fn verify_session_accepts_explicit_remote_subject() {
        let cli = TestCli::try_parse_from([
            "test",
            "verify-session",
            "--host",
            "203.0.113.10",
            "--status-port",
            "2024",
            "--base-image",
            "automata-linux:v1",
            "--workload-ref",
            "example:v1",
            "--chain",
            "hoodi",
        ])
        .expect("verify-session arguments");
        let CloudCommand::VerifySession(args) = cli.command else {
            panic!("expected verify-session command");
        };
        assert_eq!(args.instance, None);
        assert_eq!(args.host.as_deref(), Some("203.0.113.10"));
        assert_eq!(args.status_port, Some(2024));
        assert_eq!(args.workload_ref.as_deref(), Some("example:v1"));
        assert_eq!(
            args.verification.base_image.as_deref(),
            Some("automata-linux:v1")
        );
        assert_eq!(args.verification.chain.as_deref(), Some("hoodi"));
    }

    #[test]
    fn verify_session_accepts_automata_multicall3_options() {
        let cli = TestCli::try_parse_from([
            "test",
            "verify-session",
            "gcp-vm",
            "--tdx-dcap-automata-read-strategy",
            "multicall3",
            "--tdx-dcap-automata-multicall3-address",
            "0x1111111111111111111111111111111111111111",
        ])
        .expect("verify-session arguments");
        let CloudCommand::VerifySession(args) = cli.command else {
            panic!("expected verify-session command");
        };
        assert_eq!(
            args.verification.tdx_dcap_automata_read_strategy,
            "multicall3"
        );
        assert_eq!(
            args.verification
                .tdx_dcap_automata_multicall3_address
                .as_deref(),
            Some("0x1111111111111111111111111111111111111111")
        );
    }

    #[test]
    fn trusted_workload_pcr23_banks_are_shared_by_verification_and_lifecycle_commands() {
        let sha256 = format!("0x{}", "55".repeat(32));
        let sha384 = format!("0x{}", "66".repeat(48));
        let cli = TestCli::try_parse_from([
            "test",
            "verify-session",
            "gcp-vm",
            "--trusted-workload-pcr23-sha256",
            &sha256,
            "--trusted-workload-pcr23-sha384",
            &sha384,
        ])
        .expect("verify-session arguments");
        let CloudCommand::VerifySession(args) = cli.command else {
            panic!("expected verify-session command");
        };
        assert_eq!(
            args.verification.trusted_workload_pcr23_sha256.as_deref(),
            Some(sha256.as_str())
        );
        assert_eq!(
            args.verification.trusted_workload_pcr23_sha384.as_deref(),
            Some(sha384.as_str())
        );

        let cli = TestCli::try_parse_from([
            "test",
            "session",
            "renew",
            "gcp-vm",
            "--trusted-workload-pcr23-sha256",
            &sha256,
            "--trusted-workload-pcr23-sha384",
            &sha384,
        ])
        .expect("session renew arguments");
        let CloudCommand::Session(SessionCommand::Renew(args)) = cli.command else {
            panic!("expected session renew command");
        };
        assert_eq!(
            args.verification.trusted_workload_pcr23_sha256.as_deref(),
            Some(sha256.as_str())
        );
        assert_eq!(
            args.verification.trusted_workload_pcr23_sha384.as_deref(),
            Some(sha384.as_str())
        );

        let help = TestCli::try_parse_from(["test", "verify-session", "--help"])
            .err()
            .expect("verify-session help response")
            .to_string();
        assert!(help.contains("--trusted-workload-pcr23-sha256 <0xBYTES32>"));
        assert!(help.contains("--trusted-workload-pcr23-sha384 <0xBYTES48>"));
    }

    #[test]
    fn session_lifecycle_commands_parse_exact_arguments() {
        let cli =
            TestCli::try_parse_from(["test", "session", "new", "gcp-vm"]).expect("new arguments");
        assert!(matches!(
            cli.command,
            CloudCommand::Session(SessionCommand::New(_))
        ));

        let cli = TestCli::try_parse_from([
            "test",
            "session",
            "rotate-key",
            "gcp-vm",
            "--owner-key",
            "owner",
            "--chain",
            "test-chain",
        ])
        .expect("rotate-key arguments");
        let CloudCommand::Session(SessionCommand::RotateKey(args)) = cli.command else {
            panic!("expected session rotate-key command");
        };
        assert_eq!(args.instance, "gcp-vm");
        assert_eq!(args.owner_key.as_deref(), Some("owner"));
        assert_eq!(args.verification.chain.as_deref(), Some("test-chain"));

        let cli = TestCli::try_parse_from(["test", "session", "renew", "gcp-vm"])
            .expect("renew arguments");
        assert!(matches!(
            cli.command,
            CloudCommand::Session(SessionCommand::Renew(_))
        ));

        let cli = TestCli::try_parse_from([
            "test",
            "session",
            "recover",
            "gcp-vm",
            "--old-session-id",
            "0x11",
        ])
        .expect("recover arguments");
        let CloudCommand::Session(SessionCommand::Recover(args)) = cli.command else {
            panic!("expected session recover command");
        };
        assert_eq!(args.old_session_id, "0x11");

        let cli = TestCli::try_parse_from([
            "test",
            "session",
            "status",
            "gcp-vm",
            "--request-hash",
            "0x22",
            "--wait",
        ])
        .expect("status arguments");
        let CloudCommand::Session(SessionCommand::Status(args)) = cli.command else {
            panic!("expected session status command");
        };
        assert!(args.wait);
        assert_eq!(args.request_hash.as_deref(), Some("0x22"));
    }

    #[test]
    fn lifecycle_help_explains_proof_aware_deadline_and_wait() {
        let help = TestCli::try_parse_from(["test", "session", "new", "--help"])
            .err()
            .expect("session new help response")
            .to_string();
        assert!(help.contains("--op-expiry-seconds <SECONDS>"));
        assert!(help.contains("900 seconds plus [owner_operations] op_expiry_seconds"));
        assert!(help.contains("explicit value replaces that calculated default"));
        assert!(help.contains("authorization window plus 60 seconds"));
    }

    #[test]
    fn session_relay_commands_are_not_available() {
        assert!(TestCli::try_parse_from(["test", "relay-session", "example-vm"]).is_err());
        assert!(TestCli::try_parse_from(["test", "register", "example-vm"]).is_err());
        assert!(TestCli::try_parse_from([
            "test",
            "session",
            "new",
            "example-vm",
            "--gas-wallet",
            "gas"
        ])
        .is_err());
        assert!(TestCli::try_parse_from([
            "test",
            "session",
            "new",
            "example-vm",
            "--unsafe-skip-tls-attestation"
        ])
        .is_err());
    }

    #[test]
    fn deploy_initialization_timeout_is_separate_and_reaches_every_target() {
        let cli = TestCli::try_parse_from([
            "test",
            "deploy",
            "workload:v1",
            "--target",
            "gcp-tdx,azure-sev-snp",
            "--init-timeout",
            "1500",
        ])
        .expect("deploy arguments");
        let CloudCommand::Deploy(args) = cli.command else {
            panic!("expected deploy command");
        };

        assert_eq!(args.init_timeout, Some(1500));
        assert_eq!(args.target, ["gcp-tdx", "azure-sev-snp"]);
        for target in args.target.iter().cloned() {
            let mut single_target_args = args.clone();
            single_target_args.target = vec![target];
            assert_eq!(single_target_args.init_timeout, Some(1500));
        }
    }

    #[test]
    fn overwrite_all_disks_is_explicit_and_conflicts_with_per_disk_setup() {
        for argv in [
            vec!["test", "deploy", "workload:v1", "--target", "gcp-tdx"],
            vec!["test", "init", "gcp-vm", "workload:v1"],
        ] {
            let cli = TestCli::try_parse_from(argv.clone()).unwrap();
            match cli.command {
                CloudCommand::Deploy(args) => assert!(!args.overwrite_all_disks),
                CloudCommand::Init(args) => assert!(!args.overwrite_all_disks),
                _ => panic!(),
            }
            let mut all = argv;
            all.push("--overwrite-all-disks");
            let cli = TestCli::try_parse_from(all.clone()).unwrap();
            match cli.command {
                CloudCommand::Deploy(args) => assert!(args.overwrite_all_disks),
                CloudCommand::Init(args) => assert!(args.overwrite_all_disks),
                _ => panic!(),
            }
            all.extend(["--disk-setup", "data=create"]);
            assert!(TestCli::try_parse_from(all).is_err());
        }
        assert!(TestCli::try_parse_from([
            "test",
            "deploy",
            "--target",
            "gcp-tdx",
            "--image-only",
            "--overwrite-all-disks"
        ])
        .is_err());
    }

    #[test]
    fn attach_disk_parses_repeatably_and_conflicts_with_overwrite_all_and_image_only() {
        let cli = TestCli::try_parse_from([
            "test",
            "deploy",
            "workload:v1",
            "--target",
            "gcp-g4",
            "--attach-disk",
            "models=shared-models",
            "--attach-disk",
            "cache=shared-cache",
        ])
        .unwrap();
        let CloudCommand::Deploy(args) = cli.command else {
            panic!("expected deploy");
        };
        assert_eq!(
            args.attach_disk,
            vec!["models=shared-models", "cache=shared-cache"]
        );

        assert!(TestCli::try_parse_from([
            "test",
            "deploy",
            "workload:v1",
            "--target",
            "gcp-g4",
            "--attach-disk",
            "models=disk1",
            "--overwrite-all-disks"
        ])
        .is_err());

        assert!(TestCli::try_parse_from([
            "test",
            "deploy",
            "--target",
            "gcp-g4",
            "--image-only",
            "--attach-disk",
            "models=disk1"
        ])
        .is_err());
    }

    #[test]
    fn unauthenticated_init_is_an_explicit_deploy_choice() {
        for (extra, expected) in [
            (vec![], false),
            (vec!["--unauthenticated-init"], true),
            (vec!["--unauthenticated-init", "--skip-init"], true),
        ] {
            let mut argv = vec!["test", "deploy", "workload:v1", "--target", "gcp-tdx"];
            argv.extend(extra);
            let cli = TestCli::try_parse_from(argv).unwrap();
            let CloudCommand::Deploy(args) = cli.command else {
                panic!("expected deploy")
            };
            assert_eq!(args.unauthenticated_init, expected);
        }
    }

    #[test]
    fn initialization_timeouts_use_calculated_defaults_until_overridden() {
        let cli = TestCli::try_parse_from(["test", "deploy", "workload:v1", "--target", "gcp-tdx"])
            .expect("deploy arguments");
        let CloudCommand::Deploy(args) = cli.command else {
            panic!("expected deploy command");
        };
        assert_eq!(args.init_timeout, None);

        let cli = TestCli::try_parse_from(["test", "init", "gcp-vm", "workload:v1"])
            .expect("init arguments");
        let CloudCommand::Init(args) = cli.command else {
            panic!("expected init command");
        };
        assert_eq!(args.init_timeout, None);

        let cli = TestCli::try_parse_from([
            "test",
            "init",
            "gcp-vm",
            "workload:v1",
            "--init-timeout",
            "1400",
        ])
        .expect("init arguments");
        let CloudCommand::Init(args) = cli.command else {
            panic!("expected init command");
        };
        assert_eq!(args.init_timeout, Some(1400));

        assert!(TestCli::try_parse_from([
            "test",
            "init",
            "gcp-vm",
            "workload:v1",
            "--timeout",
            "1400",
        ])
        .is_err());
    }

    #[test]
    fn portal_readiness_timeout_remains_300_seconds() {
        assert_eq!(crate::init::PORTAL_READINESS_TIMEOUT_SECONDS, 300);
    }

    #[test]
    fn command_help_distinguishes_initialization_and_upload_timeouts() {
        let deploy_help = TestCli::try_parse_from(["test", "deploy", "--help"])
            .err()
            .expect("deploy help response")
            .to_string();
        assert!(deploy_help.contains("--init-timeout <SECONDS>"));
        assert!(deploy_help.contains("non-transfer /init work and waiting for portal Running"));
        assert!(deploy_help.contains("--init-upload-timeout <SECONDS>"));

        let init_help = TestCli::try_parse_from(["test", "init", "--help"])
            .err()
            .expect("init help response")
            .to_string();
        assert!(init_help.contains("--init-timeout <SECONDS>"));
        assert!(init_help.contains("non-transfer /init work and waiting for portal Running"));
        assert!(init_help.contains("--init-upload-timeout <SECONDS>"));
    }

    #[test]
    fn remote_atawl_flags_must_be_supplied_together() {
        let hash = "11".repeat(32);
        let deploy = TestCli::try_parse_from([
            "test",
            "deploy",
            "workload:v1",
            "--target",
            "gcp-tdx",
            "--atawl-uri",
            "https://repo.example/workload.atawl",
            "--atawl-sha256",
            &hash,
        ])
        .expect("remote ATAWL deploy arguments");
        let CloudCommand::Deploy(args) = deploy.command else {
            panic!("expected deploy command");
        };
        assert!(args.atawl_uri.is_some());
        assert_eq!(args.atawl_sha256.as_deref(), Some(hash.as_str()));

        assert!(TestCli::try_parse_from([
            "test",
            "init",
            "gcp-vm",
            "workload:v1",
            "--atawl-uri",
            "https://repo.example/workload.atawl",
        ])
        .is_err());
        assert!(TestCli::try_parse_from([
            "test",
            "deploy",
            "workload:v1",
            "--target",
            "gcp-tdx",
            "--atawl-uri",
            "https://repo.example/workload.atawl",
            "--atawl-sha256",
            &hash,
            "--skip-init",
        ])
        .is_err());
    }

    #[test]
    fn no_chain_is_accepted_and_conflicts_with_chain_across_cloud_commands() {
        let deploy = TestCli::try_parse_from(["test", "deploy", "--target", "t1", "--no-chain"])
            .expect("deploy --no-chain");
        let CloudCommand::Deploy(deploy) = deploy.command else {
            panic!("expected deploy");
        };
        assert!(deploy.no_chain);
        assert!(deploy.chain.is_none());
        assert!(TestCli::try_parse_from([
            "test",
            "deploy",
            "--target",
            "t1",
            "--chain",
            "hoodi",
            "--no-chain",
        ])
        .is_err());

        let init = TestCli::try_parse_from(["test", "init", "vm1", "--no-chain"])
            .expect("init --no-chain");
        let CloudCommand::Init(init) = init.command else {
            panic!("expected init");
        };
        assert!(init.no_chain);
        assert!(init.chain.is_none());
        assert!(
            TestCli::try_parse_from(["test", "init", "vm1", "--chain", "hoodi", "--no-chain"])
                .is_err()
        );

        let verify = TestCli::try_parse_from(["test", "verify-session", "vm1", "--no-chain"])
            .expect("verify-session --no-chain");
        let CloudCommand::VerifySession(verify) = verify.command else {
            panic!("expected verify-session");
        };
        assert!(verify.verification.no_chain);
        assert!(TestCli::try_parse_from([
            "test",
            "verify-session",
            "vm1",
            "--chain",
            "hoodi",
            "--no-chain",
        ])
        .is_err());

        let disk = TestCli::try_parse_from([
            "test",
            "disk",
            "unlock",
            "vm1",
            "--disk",
            "data",
            "--no-chain",
        ])
        .expect("disk unlock --no-chain");
        let CloudCommand::Disk(DiskCommand::Unlock(disk)) = disk.command else {
            panic!("expected disk unlock");
        };
        assert!(disk.verification.no_chain);
        assert!(TestCli::try_parse_from([
            "test",
            "disk",
            "unlock",
            "vm1",
            "--disk",
            "data",
            "--chain",
            "hoodi",
            "--no-chain",
        ])
        .is_err());

        let unmeasured =
            TestCli::try_parse_from(["test", "unmeasured-data", "status", "vm1", "--no-chain"])
                .expect("unmeasured-data status --no-chain");
        let CloudCommand::UnmeasuredData(UnmeasuredDataCommand::Status(unmeasured)) =
            unmeasured.command
        else {
            panic!("expected unmeasured-data status");
        };
        assert!(unmeasured.verification.no_chain);
        assert!(TestCli::try_parse_from([
            "test",
            "unmeasured-data",
            "status",
            "vm1",
            "--chain",
            "hoodi",
            "--no-chain",
        ])
        .is_err());

        let configure =
            TestCli::try_parse_from(["test", "configure", "vm1", "--check", "--no-chain"])
                .expect("configure --no-chain");
        let CloudCommand::Configure(configure) = configure.command else {
            panic!("expected configure");
        };
        assert!(configure.verification.no_chain);
        assert!(TestCli::try_parse_from([
            "test",
            "configure",
            "vm1",
            "--check",
            "--chain",
            "hoodi",
            "--no-chain",
        ])
        .is_err());

        let diagnose = TestCli::try_parse_from(["test", "diagnose", "vm1", "--no-chain"])
            .expect("diagnose --no-chain");
        let CloudCommand::Diagnose(diagnose) = diagnose.command else {
            panic!("expected diagnose");
        };
        assert!(diagnose.verification.no_chain);
        assert!(TestCli::try_parse_from([
            "test",
            "diagnose",
            "vm1",
            "--chain",
            "hoodi",
            "--no-chain",
        ])
        .is_err());

        let session = TestCli::try_parse_from(["test", "session", "status", "vm1", "--no-chain"])
            .expect("session status --no-chain");
        let CloudCommand::Session(SessionCommand::Status(session)) = session.command else {
            panic!("expected session status");
        };
        assert!(session.verification.no_chain);
        assert!(TestCli::try_parse_from([
            "test",
            "session",
            "status",
            "vm1",
            "--chain",
            "hoodi",
            "--no-chain",
        ])
        .is_err());
    }

    #[test]
    fn session_verification_args_preserves_no_chain_and_defaults_missing_field_false() {
        let deploy = TestCli::try_parse_from(["test", "deploy", "--target", "t1", "--no-chain"])
            .expect("deploy --no-chain");
        let CloudCommand::Deploy(deploy) = deploy.command else {
            panic!("expected deploy");
        };
        let saved: SessionVerificationArgs =
            serde_json::from_value(serde_json::to_value(&deploy).unwrap()).unwrap();
        assert!(saved.no_chain);
        assert!(saved.chain.is_none());

        let legacy: SessionVerificationArgs = serde_json::from_str("{}").unwrap();
        assert!(!legacy.no_chain);
    }

    #[test]
    fn disk_passphrase_file_and_fd_flags_parse_and_enforce_conflicts() {
        let unlock_file = TestCli::try_parse_from([
            "test",
            "disk",
            "unlock",
            "vm1",
            "--disk",
            "data",
            "--passphrase-file",
            "/run/secrets/data.pass",
        ])
        .expect("disk unlock --passphrase-file");
        let CloudCommand::Disk(DiskCommand::Unlock(unlock_file)) = unlock_file.command else {
            panic!("expected disk unlock");
        };
        assert_eq!(
            unlock_file.passphrase_file,
            Some(PathBuf::from("/run/secrets/data.pass"))
        );
        assert_eq!(unlock_file.passphrase_fd, None);

        let unlock_fd = TestCli::try_parse_from([
            "test",
            "disk",
            "unlock",
            "vm1",
            "--disk",
            "data",
            "--passphrase-fd",
            "3",
        ])
        .expect("disk unlock --passphrase-fd");
        let CloudCommand::Disk(DiskCommand::Unlock(unlock_fd)) = unlock_fd.command else {
            panic!("expected disk unlock");
        };
        assert_eq!(unlock_fd.passphrase_fd, Some(3));

        // --passphrase-file and --passphrase-fd are mutually exclusive.
        assert!(TestCli::try_parse_from([
            "test",
            "disk",
            "unlock",
            "vm1",
            "--disk",
            "data",
            "--passphrase-file",
            "/run/secrets/data.pass",
            "--passphrase-fd",
            "3",
        ])
        .is_err());

        // deploy accepts repeatable --disk-passphrase-file / --disk-passphrase-fd,
        // skips them from serialized verification state, and rejects them with --skip-init.
        let deploy = TestCli::try_parse_from([
            "test",
            "deploy",
            "--target",
            "t1",
            "--disk-passphrase-file",
            "data=/run/secrets/data.pass",
            "--disk-passphrase-fd",
            "logs=3",
        ])
        .expect("deploy disk passphrase sources");
        let CloudCommand::Deploy(deploy) = deploy.command else {
            panic!("expected deploy");
        };
        assert_eq!(
            deploy.disk_passphrase_file,
            vec!["data=/run/secrets/data.pass"]
        );
        assert_eq!(deploy.disk_passphrase_fd, vec!["logs=3"]);
        let serialized = serde_json::to_value(&deploy).unwrap();
        assert!(serialized.get("disk_passphrase_file").is_none());
        assert!(serialized.get("disk_passphrase_fd").is_none());

        assert!(TestCli::try_parse_from([
            "test",
            "deploy",
            "--target",
            "t1",
            "--skip-init",
            "--disk-passphrase-file",
            "data=/run/secrets/data.pass",
        ])
        .is_err());
    }
}

#[derive(Args, Clone, Default, serde::Serialize)]
pub struct RuntimeCpuArgs {
    /// CPU and THP choices in TOML; overrides target and shared configuration
    #[arg(long)]
    pub runtime_config: Option<PathBuf>,
    #[arg(long)]
    pub cpu_idle_governor: Option<String>,
    /// Comma-separated state names; an empty string clears the lower-priority list
    #[arg(long)]
    pub cpu_idle_disabled_states: Option<String>,
    #[arg(long)]
    pub cpu_frequency_governor: Option<String>,
    /// Guest CPUs for the main workload, for example 0-3
    #[arg(long)]
    pub cpuset: Option<String>,
    #[arg(long, value_name = "NAME=CPUS")]
    pub dependency_cpuset: Vec<String>,
    #[arg(long, value_name = "SLOT=CPUS")]
    pub baby_cpuset: Vec<String>,
}
#[derive(Args)]
pub struct ConfigureArgs {
    pub instance: String,
    #[arg(long)]
    pub target: Option<String>,
    #[arg(long)]
    pub owner_key: Option<String>,
    /// Check CPU permissions, disk queues and THP support without saving or applying
    #[arg(long)]
    pub check: bool,
    /// Reset CPU choices, disk queues and THP; publisher-fixed CPU settings still apply
    #[arg(long, conflicts_with_all = ["runtime_config", "cpu_idle_governor", "cpu_idle_disabled_states", "cpu_frequency_governor", "cpuset", "dependency_cpuset", "baby_cpuset"])]
    pub reset: bool,
    #[command(flatten)]
    pub runtime: RuntimeCpuArgs,
    #[command(flatten)]
    pub verification: SessionVerificationArgs,
}
