use atakit_verifierd::{config::load, server::Verifierd};
use clap::Parser;

#[derive(Parser)]
struct Args {
    /// Read startup settings from this TOML file instead of VERIFIERD_* variables.
    #[arg(long)]
    config: Option<std::path::PathBuf>,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    atakit_attestation_client::portal::channel::install_default_crypto_provider();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "atakit_verifierd=info".into()),
        )
        .init();
    let args = Args::parse();
    let config = load(&std::env::vars().collect(), args.config.as_deref())?;
    Verifierd::from_config(config).serve().await?;
    Ok(())
}
