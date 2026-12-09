use std::path::PathBuf;

use clap::Parser;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(name = "sigward-signer", version, about = "Sigward isolated signing daemon")]
struct Args {
    /// Unix domain socket path to listen on.
    #[arg(long, env = "SIGWARD_SIGNER_SOCKET", default_value = "/tmp/sigward-signer.sock")]
    socket: PathBuf,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .init();

    let args = Args::parse();
    tracing::info!(
        socket = %args.socket.display(),
        "sigward-signer scaffold ready (Wave 2 implements full isolated signing daemon)"
    );
    Ok(())
}
