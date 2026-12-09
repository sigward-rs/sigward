use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use clap::{Parser, Subcommand};
use sigward_chains::ChainRegistry;
use sigward_core::VaultCore;
use sigward_db::{Database, DbConfig};
use sigward_models::{AssetRegistry, NetworkMode};
use sigward_monitor::MonitorConfig;
use sigward_server::ServerConfig;
use sigward_signer::UnixSocketSignerClient;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "sigward",
    version,
    about = "Self-hosted, institutional-grade multi-chain crypto custody vault"
)]
struct Cli {
    /// Network mode (`mainnet` or `testnet`).
    #[arg(long, env = "SIGWARD_NETWORK", default_value = "testnet")]
    network: NetworkMode,

    /// Optional path to a custom asset registry TOML file.
    #[arg(long, env = "SIGWARD_ASSETS_CONFIG")]
    assets_config: Option<PathBuf>,

    /// PostgreSQL connection string.
    #[arg(long, env = "DATABASE_URL")]
    database_url: Option<String>,

    /// Path to the isolated `sigward-signer` Unix domain socket.
    #[arg(
        long,
        env = "SIGWARD_SIGNER_SOCKET",
        default_value = "/tmp/sigward-signer.sock"
    )]
    signer_socket: PathBuf,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Run the Sigward REST API server.
    Serve {
        #[arg(long, env = "SIGWARD_BIND_ADDR", default_value = "127.0.0.1:8950")]
        bind: SocketAddr,
    },
    /// Run the deposit monitor, sweeper, and webhook dispatcher.
    Monitor,
    /// Run both the REST API server and monitor together in one process.
    All {
        #[arg(long, env = "SIGWARD_BIND_ADDR", default_value = "127.0.0.1:8950")]
        bind: SocketAddr,
    },
    /// Apply embedded PostgreSQL migrations and exit.
    Migrate,
    /// Administrative & operational utilities.
    Admin {
        #[command(subcommand)]
        action: AdminCommands,
    },
}

#[derive(Debug, Subcommand)]
enum AdminCommands {
    /// Print all configured assets from the active TOML registry.
    ListAssets,
    /// Verify database connectivity and migration state.
    CheckDb,
}

fn load_assets(network: NetworkMode, path: Option<&PathBuf>) -> anyhow::Result<Arc<AssetRegistry>> {
    let registry = match path {
        Some(p) => AssetRegistry::from_toml_file(p)?,
        None => AssetRegistry::for_network(network)?,
    };
    Ok(Arc::new(registry))
}

async fn connect_db(database_url: Option<&String>) -> anyhow::Result<Database> {
    let url = database_url
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("DATABASE_URL must be provided"))?;
    let db = Database::connect(&DbConfig::new(url)).await?;
    Ok(db)
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let _ = dotenvy::dotenv();
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .init();

    let cli = Cli::parse();
    let assets = load_assets(cli.network, cli.assets_config.as_ref())?;

    match cli.command {
        Commands::Migrate => {
            let db = connect_db(cli.database_url.as_ref()).await?;
            db.migrate().await?;
            tracing::info!("database migrations applied successfully");
        }
        Commands::Serve { bind } => {
            let db = connect_db(cli.database_url.as_ref()).await?;
            let chains = Arc::new(ChainRegistry::new());
            let signer = Arc::new(UnixSocketSignerClient::new(cli.signer_socket));
            let core = Arc::new(VaultCore::new(db, assets, chains, signer));
            sigward_server::serve(ServerConfig { bind_addr: bind }, core).await?;
        }
        Commands::Monitor => {
            let db = connect_db(cli.database_url.as_ref()).await?;
            let chains = Arc::new(ChainRegistry::new());
            let signer = Arc::new(UnixSocketSignerClient::new(cli.signer_socket));
            let core = Arc::new(VaultCore::new(db, assets, chains, signer));
            sigward_monitor::run_monitor(MonitorConfig::default(), core).await?;
        }
        Commands::All { bind } => {
            let db = connect_db(cli.database_url.as_ref()).await?;
            let chains = Arc::new(ChainRegistry::new());
            let signer = Arc::new(UnixSocketSignerClient::new(cli.signer_socket));
            let core = Arc::new(VaultCore::new(db, assets, chains, signer));

            let monitor_core = Arc::clone(&core);
            let monitor_handle = tokio::spawn(async move {
                sigward_monitor::run_monitor(MonitorConfig::default(), monitor_core).await
            });
            sigward_server::serve(ServerConfig { bind_addr: bind }, core).await?;
            monitor_handle.await??;
        }
        Commands::Admin { action } => match action {
            AdminCommands::ListAssets => {
                println!(
                    "Loaded {} assets for {}:",
                    assets.len(),
                    assets.network()
                );
                for asset in assets.all() {
                    println!(
                        "  {:10} {:10} decimals={:<2} strategy={:<24} fee={}",
                        asset.asset_id,
                        asset.chain,
                        asset.decimals,
                        asset.address_strategy,
                        asset.fee_asset_id
                    );
                }
            }
            AdminCommands::CheckDb => {
                let db = connect_db(cli.database_url.as_ref()).await?;
                db.health_check().await?;
                println!("Database connectivity OK");
            }
        },
    }

    Ok(())
}
