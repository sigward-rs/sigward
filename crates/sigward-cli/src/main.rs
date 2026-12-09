//! Unified `sigward` control-plane and administration CLI binary.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context};
use clap::{Parser, Subcommand, ValueEnum};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use sigward_core::{
    build_chain_registry_from_env, ApprovalService, AttestationKeyConfig, CoreStore, CustodyConfig,
    CustodyService, PostgresCoreStore,
};
use sigward_db::{Database, DbConfig, NewApiKey, NewMasterSeed};
use sigward_keys::{
    Argon2AesGcmCipher, AsyncEnvelopeCipher, HttpKmsClient, HttpKmsConfig, KmsEnvelopeWrapper,
    MasterSeed, SecretPassphrase, VaultTransitConfig, VaultTransitEnvelopeCipher,
};
use sigward_models::{ApiKeyRole, AssetRegistry, NetworkMode};
use sigward_monitor::{MonitorConfig, MonitorRunner};
use sigward_server::{
    parse_cors_origins, serve_with_shutdown, ApiKeyAuthenticator, AppState, PostgresApiKeyStore,
    ServerConfig,
};
use sigward_signer::{MtlsSignerClient, SignerClient, UnixSocketSignerClient};
use tokio::sync::Notify;
use tracing_subscriber::EnvFilter;
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum KeystoreMode {
    Local,
    #[value(name = "vault-transit")]
    VaultTransit,
    Kms,
}

#[derive(Debug, Parser)]
#[command(
    name = "sigward",
    version,
    about = "Self-hosted, institutional-grade multi-chain crypto custody vault"
)]
struct Cli {
    /// Network mode (`mainnet` or `testnet`).
    #[arg(
        long,
        global = true,
        env = "SIGWARD_NETWORK",
        default_value = "testnet"
    )]
    network: NetworkMode,

    /// Optional path to a custom asset registry TOML file.
    #[arg(long, global = true, env = "SIGWARD_ASSETS_CONFIG")]
    assets_config: Option<PathBuf>,

    /// PostgreSQL connection string (`DATABASE_URL` or `SIGWARD_DATABASE_URL`).
    #[arg(long, env = "DATABASE_URL")]
    database_url: Option<String>,

    /// Path to the isolated `sigward-signer` Unix domain socket (`SIGWARD_SIGNER_SOCKET` or `SIGWARD_SIGNER_UNIX_SOCKET`).
    #[arg(long, env = "SIGWARD_SIGNER_SOCKET")]
    signer_socket: Option<PathBuf>,

    /// Optional mTLS endpoint (`host:port`) for `sigward-signer` (overrides Unix socket when set; `SIGWARD_SIGNER_MTLS_ADDR` or `SIGWARD_SIGNER_MTLS_ENDPOINT`).
    #[arg(long, alias = "signer-mtls-endpoint", env = "SIGWARD_SIGNER_MTLS_ADDR")]
    signer_mtls_addr: Option<String>,

    /// Client certificate PEM path for mTLS signer transport.
    #[arg(long, env = "SIGWARD_SIGNER_MTLS_CLIENT_CERT")]
    signer_mtls_client_cert: Option<PathBuf>,

    /// Client private key PEM path for mTLS signer transport.
    #[arg(long, env = "SIGWARD_SIGNER_MTLS_CLIENT_KEY")]
    signer_mtls_client_key: Option<PathBuf>,

    /// CA certificate PEM path pinning the mTLS signer server certificate.
    #[arg(long, env = "SIGWARD_SIGNER_MTLS_CA_CERT")]
    signer_mtls_ca_cert: Option<PathBuf>,

    /// Passphrase used to encrypt/decrypt API key HMAC secrets in PostgreSQL.
    #[arg(long, env = "SIGWARD_API_KEY_ENCRYPTION_KEY", hide_env_values = true)]
    api_key_encryption_key: Option<String>,

    /// Service HMAC secret for signing operator `ApprovalAttestation`s sent to `sigward-signer`.
    #[arg(long, env = "SIGWARD_ATTESTATION_SECRET", hide_env_values = true)]
    attestation_secret: Option<String>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Run the Sigward REST API server.
    Serve {
        /// Bind socket address for the HTTP API server.
        #[arg(long, env = "SIGWARD_BIND_ADDR", default_value = "127.0.0.1:8950")]
        bind: SocketAddr,

        /// Comma-separated allowed CORS origins (empty denies all cross-origin requests).
        #[arg(long, env = "SIGWARD_CORS_ORIGINS")]
        cors_origins: Option<String>,

        /// Disable the thin Fireblocks compatibility facade at `/compat/fireblocks/*`.
        #[arg(long, default_value_t = false)]
        disable_fireblocks_compat: bool,
    },
    /// Run the background deposit monitor, sweeper, and webhook dispatcher.
    Monitor {
        #[arg(long, env = "SIGWARD_MONITOR_POLL_SECS", default_value_t = 15)]
        poll_secs: u64,
        #[arg(long, env = "SIGWARD_MONITOR_SWEEP_SECS", default_value_t = 60)]
        sweep_secs: u64,
        #[arg(long, env = "SIGWARD_MONITOR_WEBHOOK_SECS", default_value_t = 5)]
        webhook_secs: u64,
    },
    /// Run both the REST API server and background monitor concurrently with graceful shutdown.
    All {
        /// Bind socket address for the HTTP API server.
        #[arg(long, env = "SIGWARD_BIND_ADDR", default_value = "127.0.0.1:8950")]
        bind: SocketAddr,

        /// Comma-separated allowed CORS origins (empty denies all cross-origin requests).
        #[arg(long, env = "SIGWARD_CORS_ORIGINS")]
        cors_origins: Option<String>,

        /// Disable the thin Fireblocks compatibility facade at `/compat/fireblocks/*`.
        #[arg(long, default_value_t = false)]
        disable_fireblocks_compat: bool,

        #[arg(long, env = "SIGWARD_MONITOR_POLL_SECS", default_value_t = 15)]
        poll_secs: u64,
        #[arg(long, env = "SIGWARD_MONITOR_SWEEP_SECS", default_value_t = 60)]
        sweep_secs: u64,
        #[arg(long, env = "SIGWARD_MONITOR_WEBHOOK_SECS", default_value_t = 5)]
        webhook_secs: u64,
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
    /// Print all configured assets from the active TOML registry (no DB or signer required).
    ListAssets,
    /// Verify database connectivity.
    CheckDb,
    /// Generate a cryptographically random API key + HMAC secret, encrypt, and store in PostgreSQL.
    CreateApiKey {
        /// Human-readable name for the API key (e.g. "prod-gateway").
        #[arg(long)]
        name: String,
        /// RBAC role (`gateway`, `operator`, or `approver`).
        #[arg(long)]
        role: ApiKeyRole,
    },
    /// Generate or import a BIP-39 master seed, encrypt via sigward-keys (fail-closed), and store in PostgreSQL.
    InitSeed(Box<InitSeedArgs>),
}

#[derive(Debug, clap::Args)]
struct InitSeedArgs {
    /// Logical seed identifier in `master_seeds` (must be unique).
    #[arg(long, default_value = "primary")]
    name: String,

    /// Optional existing BIP-39 mnemonic phrase to import (generates a fresh 24-word mnemonic if omitted).
    #[arg(long, hide_env_values = true)]
    import_mnemonic: Option<String>,

    /// Optional BIP-39 mnemonic passphrase (defaults to empty string per BIP-39 standard).
    #[arg(long, default_value = "", hide_env_values = true)]
    bip39_passphrase: String,

    /// Envelope encryption / keystore mode (`local`, `vault-transit`, `kms`).
    #[arg(long, value_enum, env = "SIGWARD_KEYSTORE_MODE", default_value_t = KeystoreMode::Local)]
    keystore_mode: KeystoreMode,

    /// Encryption passphrase for `--keystore-mode local` (REQUIRED; fail-closed, NO default).
    #[arg(long, env = "SIGWARD_SEED_PASSPHRASE", hide_env_values = true)]
    seed_passphrase: Option<String>,

    /// HashiCorp Vault address (required for `--keystore-mode vault-transit`).
    #[arg(long, env = "VAULT_ADDR")]
    vault_addr: Option<String>,

    /// HashiCorp Vault token (required for `--keystore-mode vault-transit`).
    #[arg(long, env = "VAULT_TOKEN", hide_env_values = true)]
    vault_token: Option<String>,

    /// HashiCorp Vault Transit mount path.
    #[arg(long, env = "VAULT_TRANSIT_MOUNT", default_value = "transit")]
    vault_mount: String,

    /// HashiCorp Vault Transit key name (required for `--keystore-mode vault-transit`).
    #[arg(long, env = "VAULT_TRANSIT_KEY")]
    vault_key_name: Option<String>,

    /// Optional Vault Enterprise namespace.
    #[arg(long, env = "VAULT_NAMESPACE")]
    vault_namespace: Option<String>,

    /// External KMS HTTP endpoint (required for `--keystore-mode kms`).
    #[arg(long, env = "SIGWARD_KMS_ENDPOINT")]
    kms_endpoint: Option<String>,

    /// External KMS key ID / ARN (required for `--keystore-mode kms`).
    #[arg(long, env = "SIGWARD_KMS_KEY_ID")]
    kms_key_id: Option<String>,

    /// External KMS auth bearer token (required for `--keystore-mode kms`).
    #[arg(long, env = "SIGWARD_KMS_AUTH_TOKEN", hide_env_values = true)]
    kms_auth_token: Option<String>,
}

fn load_assets(network: NetworkMode, path: Option<&PathBuf>) -> anyhow::Result<Arc<AssetRegistry>> {
    let registry = match path {
        Some(p) => AssetRegistry::from_toml_file(p)?,
        None => AssetRegistry::for_network(network)?,
    };
    Ok(Arc::new(registry))
}

fn resolve_database_url(cli: &Cli) -> anyhow::Result<String> {
    if let Some(ref url) = cli.database_url {
        if !url.trim().is_empty() {
            return Ok(url.trim().to_string());
        }
    }
    if let Ok(url) = std::env::var("SIGWARD_DATABASE_URL") {
        if !url.trim().is_empty() {
            return Ok(url.trim().to_string());
        }
    }
    bail!("DATABASE_URL (or SIGWARD_DATABASE_URL) must be provided")
}

async fn connect_db(cli: &Cli) -> anyhow::Result<Database> {
    let url = resolve_database_url(cli)?;
    let db = Database::connect(&DbConfig::new(url))
        .await
        .context("failed to connect to PostgreSQL")?;
    Ok(db)
}

const DEFAULT_SIGNER_SOCKET: &str = "/run/sigward/signer.sock";

fn resolve_signer_socket(cli: &Cli) -> PathBuf {
    if let Some(ref path) = cli.signer_socket {
        if !path.as_os_str().is_empty() {
            return path.clone();
        }
    }
    if let Ok(path) = std::env::var("SIGWARD_SIGNER_UNIX_SOCKET") {
        if !path.trim().is_empty() {
            return PathBuf::from(path.trim());
        }
    }
    PathBuf::from(DEFAULT_SIGNER_SOCKET)
}

fn resolve_signer_mtls_addr(cli: &Cli) -> Option<String> {
    if let Some(ref addr) = cli.signer_mtls_addr {
        if !addr.trim().is_empty() {
            return Some(addr.trim().to_string());
        }
    }
    if let Ok(addr) = std::env::var("SIGWARD_SIGNER_MTLS_ENDPOINT") {
        if !addr.trim().is_empty() {
            return Some(addr.trim().to_string());
        }
    }
    None
}

fn build_signer_client(cli: &Cli) -> anyhow::Result<Arc<dyn SignerClient>> {
    if let Some(endpoint) = resolve_signer_mtls_addr(cli) {
        let client_cert = cli.signer_mtls_client_cert.clone().ok_or_else(|| {
            anyhow::anyhow!(
                "fail-closed: --signer-mtls-client-cert / SIGWARD_SIGNER_MTLS_CLIENT_CERT is required when mTLS address is set"
            )
        })?;
        let client_key = cli.signer_mtls_client_key.clone().ok_or_else(|| {
            anyhow::anyhow!(
                "fail-closed: --signer-mtls-client-key / SIGWARD_SIGNER_MTLS_CLIENT_KEY is required when mTLS address is set"
            )
        })?;
        let ca_cert = cli.signer_mtls_ca_cert.clone().ok_or_else(|| {
            anyhow::anyhow!(
                "fail-closed: --signer-mtls-ca-cert / SIGWARD_SIGNER_MTLS_CA_CERT is required when mTLS address is set"
            )
        })?;
        tracing::info!(endpoint = %endpoint, "using mTLS TCP signer transport");
        return Ok(Arc::new(MtlsSignerClient::new(
            endpoint,
            client_cert,
            client_key,
            ca_cert,
        )));
    }

    let socket = resolve_signer_socket(cli);
    tracing::info!(
        socket = %socket.display(),
        "using Unix domain socket signer transport"
    );
    Ok(Arc::new(UnixSocketSignerClient::new(socket)))
}

fn build_server_config(
    bind: SocketAddr,
    cors_origins: Option<&str>,
    disable_fireblocks_compat: bool,
) -> ServerConfig {
    let mut cfg = ServerConfig::from_env();
    cfg.bind_addr = bind;
    if let Some(raw) = cors_origins {
        cfg.cors_allowed_origins = parse_cors_origins(raw);
    }
    if disable_fireblocks_compat {
        cfg.enable_fireblocks_compat = false;
    }
    cfg
}

fn build_app_state(
    cli: &Cli,
    db: Database,
    assets: Arc<AssetRegistry>,
    chains: Arc<sigward_chains::ChainRegistry>,
    signer: Arc<dyn SignerClient>,
    server_cfg: ServerConfig,
) -> anyhow::Result<Arc<AppState>> {
    let store: Arc<dyn CoreStore> = Arc::new(PostgresCoreStore::new(db.clone()));
    let custody = Arc::new(CustodyService::new(
        Arc::clone(&store),
        assets,
        chains,
        signer,
        CustodyConfig {
            network: cli.network,
            ..Default::default()
        },
    ));

    let att_secret_bytes = match cli.attestation_secret.as_deref() {
        Some(raw) if !raw.trim().is_empty() => {
            let trimmed = raw.trim();
            hex::decode(trimmed).unwrap_or_else(|_| trimmed.as_bytes().to_vec())
        }
        _ => {
            tracing::warn!(
                "SIGWARD_ATTESTATION_SECRET is unset; generating ephemeral runtime HMAC attestation key"
            );
            let mut buf = [0u8; 32];
            OsRng.fill_bytes(&mut buf);
            buf.to_vec()
        }
    };
    let att_cfg = AttestationKeyConfig::from_service_secret(&att_secret_bytes)
        .context("failed to initialize ApprovalService attestation key")?;
    let approvals = Arc::new(ApprovalService::new(store, Arc::clone(&custody), att_cfg));

    let authenticator: Arc<dyn ApiKeyAuthenticator> = match cli.api_key_encryption_key.as_deref() {
        Some(pass) if !pass.trim().is_empty() => {
            Arc::new(PostgresApiKeyStore::from_passphrase(db, pass.trim()))
        }
        _ => {
            tracing::warn!(
                "SIGWARD_API_KEY_ENCRYPTION_KEY is unset; encrypted API keys cannot be decrypted until configured"
            );
            let mut ephemeral_key = [0u8; 32];
            OsRng.fill_bytes(&mut ephemeral_key);
            Arc::new(PostgresApiKeyStore::new(db, ephemeral_key))
        }
    };

    Ok(Arc::new(AppState::new(
        custody,
        approvals,
        authenticator,
        server_cfg,
    )))
}

fn build_monitor_config(poll_secs: u64, sweep_secs: u64, webhook_secs: u64) -> MonitorConfig {
    MonitorConfig {
        poll_interval: Duration::from_secs(poll_secs.max(1)),
        sweep_interval: Duration::from_secs(sweep_secs.max(1)),
        webhook_interval: Duration::from_secs(webhook_secs.max(1)),
        ..Default::default()
    }
}

async fn wait_for_shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sigterm) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sigterm.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => tracing::info!("received SIGINT; initiating graceful shutdown"),
        _ = terminate => tracing::info!("received SIGTERM; initiating graceful shutdown"),
    }
}

#[allow(clippy::too_many_arguments)]
fn build_seed_cipher(
    mode: KeystoreMode,
    seed_passphrase: Option<String>,
    vault_addr: Option<String>,
    vault_token: Option<String>,
    vault_mount: String,
    vault_key_name: Option<String>,
    vault_namespace: Option<String>,
    kms_endpoint: Option<String>,
    kms_key_id: Option<String>,
    kms_auth_token: Option<String>,
) -> anyhow::Result<Arc<dyn AsyncEnvelopeCipher>> {
    match mode {
        KeystoreMode::Local => {
            let raw = seed_passphrase.ok_or_else(|| {
                anyhow::anyhow!(
                    "fail-closed: --seed-passphrase / SIGWARD_SEED_PASSPHRASE is required in local keystore mode (no default)"
                )
            })?;
            let pass =
                SecretPassphrase::new(raw).map_err(|e| anyhow::anyhow!("fail-closed: {e}"))?;
            let cipher = Argon2AesGcmCipher::new(pass)
                .map_err(|e| anyhow::anyhow!("failed to initialize Argon2id cipher: {e}"))?;
            Ok(Arc::new(cipher))
        }
        KeystoreMode::VaultTransit => {
            let address = vault_addr.ok_or_else(|| {
                anyhow::anyhow!("fail-closed: --vault-addr / VAULT_ADDR is required")
            })?;
            let token = vault_token.ok_or_else(|| {
                anyhow::anyhow!("fail-closed: --vault-token / VAULT_TOKEN is required")
            })?;
            let key_name = vault_key_name.ok_or_else(|| {
                anyhow::anyhow!("fail-closed: --vault-key-name / VAULT_TRANSIT_KEY is required")
            })?;
            let cipher = VaultTransitEnvelopeCipher::new(VaultTransitConfig {
                address,
                token: Zeroizing::new(token),
                mount_path: vault_mount,
                key_name,
                namespace: vault_namespace,
            })
            .map_err(|e| anyhow::anyhow!("failed to initialize Vault Transit cipher: {e}"))?;
            Ok(Arc::new(cipher))
        }
        KeystoreMode::Kms => {
            let endpoint = kms_endpoint.ok_or_else(|| {
                anyhow::anyhow!("fail-closed: --kms-endpoint / SIGWARD_KMS_ENDPOINT is required")
            })?;
            let key_id = kms_key_id.ok_or_else(|| {
                anyhow::anyhow!("fail-closed: --kms-key-id / SIGWARD_KMS_KEY_ID is required")
            })?;
            let auth_token = kms_auth_token.ok_or_else(|| {
                anyhow::anyhow!(
                    "fail-closed: --kms-auth-token / SIGWARD_KMS_AUTH_TOKEN is required"
                )
            })?;
            let client = Arc::new(
                HttpKmsClient::new(HttpKmsConfig {
                    endpoint,
                    key_id,
                    auth_token: Zeroizing::new(auth_token),
                })
                .map_err(|e| anyhow::anyhow!("failed to initialize KMS client: {e}"))?,
            );
            Ok(Arc::new(KmsEnvelopeWrapper::new(client)))
        }
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let _ = dotenvy::dotenv();
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .init();

    let cli = Cli::parse();
    let assets = load_assets(cli.network, cli.assets_config.as_ref())?;

    match &cli.command {
        Commands::Migrate => {
            let db = connect_db(&cli).await?;
            db.migrate()
                .await
                .context("failed to apply PostgreSQL migrations")?;
            tracing::info!("database migrations applied successfully");
        }
        Commands::Serve {
            bind,
            cors_origins,
            disable_fireblocks_compat,
        } => {
            let db = connect_db(&cli).await?;
            let chains = Arc::new(build_chain_registry_from_env(cli.network, &assets));
            let signer = build_signer_client(&cli)?;
            let server_cfg =
                build_server_config(*bind, cors_origins.as_deref(), *disable_fireblocks_compat);
            let state = build_app_state(&cli, db, assets, chains, signer, server_cfg.clone())?;
            serve_with_shutdown(server_cfg, state, wait_for_shutdown_signal()).await?;
        }
        Commands::Monitor {
            poll_secs,
            sweep_secs,
            webhook_secs,
        } => {
            let db = connect_db(&cli).await?;
            let chains = Arc::new(build_chain_registry_from_env(cli.network, &assets));
            let signer = build_signer_client(&cli)?;
            let monitor_cfg = build_monitor_config(*poll_secs, *sweep_secs, *webhook_secs);
            let shutdown = Arc::new(Notify::new());
            let sd_trigger = Arc::clone(&shutdown);
            tokio::spawn(async move {
                wait_for_shutdown_signal().await;
                sd_trigger.notify_waiters();
            });
            let runner = MonitorRunner::new(monitor_cfg, db.pool().clone(), chains, signer, assets);
            runner.run(shutdown).await?;
        }
        Commands::All {
            bind,
            cors_origins,
            disable_fireblocks_compat,
            poll_secs,
            sweep_secs,
            webhook_secs,
        } => {
            let db = connect_db(&cli).await?;
            let chains = Arc::new(build_chain_registry_from_env(cli.network, &assets));
            let signer = build_signer_client(&cli)?;

            let server_cfg =
                build_server_config(*bind, cors_origins.as_deref(), *disable_fireblocks_compat);
            let state = build_app_state(
                &cli,
                db.clone(),
                Arc::clone(&assets),
                Arc::clone(&chains),
                Arc::clone(&signer),
                server_cfg.clone(),
            )?;

            let monitor_cfg = build_monitor_config(*poll_secs, *sweep_secs, *webhook_secs);
            let (shutdown_tx, mut http_shutdown_rx) = tokio::sync::watch::channel(false);
            let monitor_notify = Arc::new(Notify::new());

            let sig_tx = shutdown_tx.clone();
            let sig_notify = Arc::clone(&monitor_notify);
            tokio::spawn(async move {
                wait_for_shutdown_signal().await;
                let _ = sig_tx.send(true);
                sig_notify.notify_waiters();
            });

            let monitor_shutdown = Arc::clone(&monitor_notify);
            let monitor_exit_tx = shutdown_tx.clone();
            let runner = MonitorRunner::new(monitor_cfg, db.pool().clone(), chains, signer, assets);
            let monitor_handle = tokio::spawn(async move {
                let res = runner.run(monitor_shutdown).await;
                let _ = monitor_exit_tx.send(true);
                res
            });

            let serve_res = serve_with_shutdown(server_cfg, state, async move {
                let _ = http_shutdown_rx.wait_for(|&stopped| stopped).await;
            })
            .await;

            // Ensure monitor stops if HTTP server exited first.
            let _ = shutdown_tx.send(true);
            monitor_notify.notify_waiters();
            let monitor_res = monitor_handle.await.context("monitor task panicked")?;

            serve_res?;
            monitor_res?;
        }
        Commands::Admin { action } => match action {
            AdminCommands::ListAssets => {
                println!("Loaded {} assets for {}:", assets.len(), assets.network());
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
                let db = connect_db(&cli).await?;
                db.health_check().await?;
                println!("Database connectivity OK");
            }
            AdminCommands::CreateApiKey { name, role } => {
                let enc_pass = cli
                    .api_key_encryption_key
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "fail-closed: --api-key-encryption-key / SIGWARD_API_KEY_ENCRYPTION_KEY is required to encrypt API key secrets"
                        )
                    })?;

                let db = connect_db(&cli).await?;

                let mut id_bytes = [0u8; 8];
                let mut secret_bytes = Zeroizing::new([0u8; 32]);
                let mut nonce = [0u8; 12];
                OsRng.fill_bytes(&mut id_bytes);
                OsRng.fill_bytes(&mut *secret_bytes);
                OsRng.fill_bytes(&mut nonce);

                let key_id = format!("sw_{}", hex::encode(id_bytes));
                let secret_hex = Zeroizing::new(hex::encode(*secret_bytes));

                let mut hasher = Sha256::new();
                hasher.update(key_id.as_bytes());
                hasher.update(b":");
                hasher.update(secret_hex.as_bytes());
                let key_hash = hex::encode(hasher.finalize());

                let key_digest = Sha256::digest(enc_pass.as_bytes());
                let mut aes_key = Zeroizing::new([0u8; 32]);
                aes_key.copy_from_slice(&key_digest);

                let encrypted_secret =
                    PostgresApiKeyStore::encrypt_secret(&aes_key, &nonce, secret_hex.as_bytes())
                        .map_err(|e| anyhow::anyhow!("failed to encrypt API key secret: {e}"))?;

                let row = db
                    .api_keys()
                    .create(&NewApiKey {
                        key_id: key_id.clone(),
                        name: name.clone(),
                        key_hash,
                        hmac_secret_encrypted: encrypted_secret,
                        hmac_secret_nonce: nonce.to_vec(),
                        role: *role,
                        expires_at: None,
                    })
                    .await
                    .context("failed to persist API key in PostgreSQL")?;

                println!("API key created successfully (SAVE THIS SECRET NOW — IT WILL NOT BE SHOWN AGAIN):");
                println!("  id:         {}", row.id);
                println!("  name:       {}", row.name);
                println!("  role:       {}", row.role);
                println!("  api_key:    {}", row.key_id);
                println!("  api_secret: {}", secret_hex.as_str());
            }
            AdminCommands::InitSeed(args) => {
                // Fail-closed: validate cipher credentials BEFORE generating/storing any seed.
                let cipher = build_seed_cipher(
                    args.keystore_mode,
                    args.seed_passphrase.clone(),
                    args.vault_addr.clone(),
                    args.vault_token.clone(),
                    args.vault_mount.clone(),
                    args.vault_key_name.clone(),
                    args.vault_namespace.clone(),
                    args.kms_endpoint.clone(),
                    args.kms_key_id.clone(),
                    args.kms_auth_token.clone(),
                )?;

                let db = connect_db(&cli).await?;

                let (generated_phrase, master_seed) = match args.import_mnemonic.as_deref() {
                    Some(phrase) => (
                        None,
                        MasterSeed::from_phrase(phrase, &args.bip39_passphrase)
                            .map_err(|e| anyhow::anyhow!("invalid BIP-39 mnemonic: {e}"))?,
                    ),
                    None => {
                        let (phrase, seed) = MasterSeed::generate(&args.bip39_passphrase)
                            .map_err(|e| anyhow::anyhow!("failed to generate BIP-39 seed: {e}"))?;
                        (Some(phrase), seed)
                    }
                };

                let fingerprint = master_seed.fingerprint();
                let encrypted = cipher
                    .encrypt_async(master_seed.as_bytes())
                    .await
                    .map_err(|e| anyhow::anyhow!("seed envelope encryption failed: {e}"))?;
                let kdf_params = serde_json::to_value(&encrypted.kdf_params)
                    .context("failed to serialize KDF params")?;

                let row = db
                    .seeds()
                    .create(&NewMasterSeed {
                        name: args.name.clone(),
                        encrypted_seed: encrypted.ciphertext,
                        nonce: encrypted.nonce.to_vec(),
                        salt: encrypted.salt,
                        seed_fingerprint: fingerprint.clone(),
                        kdf_params,
                        encryption_version: encrypted.version as i32,
                    })
                    .await
                    .context("failed to persist encrypted master seed in PostgreSQL")?;

                println!("Master seed initialized and encrypted in PostgreSQL:");
                println!("  seed_id:     {}", row.id);
                println!("  name:        {}", row.name);
                println!("  fingerprint: {}", row.seed_fingerprint);
                if let Some(phrase) = generated_phrase {
                    println!();
                    println!("  RECOVERY MNEMONIC (WRITE OFFLINE NOW — NEVER SHOWN AGAIN):");
                    println!("  {}", phrase.as_str());
                }
            }
        },
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_all_subcommands_and_global_network_flag() {
        let cli = Cli::try_parse_from(["sigward", "--network", "mainnet", "admin", "list-assets"])
            .expect("list-assets with leading --network");
        assert_eq!(cli.network, NetworkMode::Mainnet);
        assert!(matches!(
            cli.command,
            Commands::Admin {
                action: AdminCommands::ListAssets
            }
        ));

        let cli_trailing =
            Cli::try_parse_from(["sigward", "admin", "list-assets", "--network", "testnet"])
                .expect("list-assets with trailing --network");
        assert_eq!(cli_trailing.network, NetworkMode::Testnet);

        let migrate = Cli::try_parse_from([
            "sigward",
            "--database-url",
            "postgres://u:p@localhost/sigward",
            "migrate",
        ])
        .expect("migrate subcommand");
        assert!(matches!(migrate.command, Commands::Migrate));
        assert_eq!(
            resolve_database_url(&migrate).unwrap(),
            "postgres://u:p@localhost/sigward"
        );

        let serve = Cli::try_parse_from([
            "sigward",
            "serve",
            "--bind",
            "0.0.0.0:9000",
            "--disable-fireblocks-compat",
        ])
        .expect("serve subcommand");
        assert!(matches!(
            serve.command,
            Commands::Serve {
                disable_fireblocks_compat: true,
                ..
            }
        ));

        let monitor = Cli::try_parse_from([
            "sigward",
            "monitor",
            "--poll-secs",
            "10",
            "--sweep-secs",
            "30",
            "--webhook-secs",
            "2",
        ])
        .expect("monitor subcommand");
        assert!(matches!(
            monitor.command,
            Commands::Monitor {
                poll_secs: 10,
                sweep_secs: 30,
                webhook_secs: 2
            }
        ));

        let all = Cli::try_parse_from(["sigward", "all", "--bind", "127.0.0.1:8950"])
            .expect("all subcommand");
        assert!(matches!(all.command, Commands::All { .. }));

        for (role_str, expected) in [
            ("gateway", ApiKeyRole::Gateway),
            ("operator", ApiKeyRole::Operator),
            ("approver", ApiKeyRole::Approver),
        ] {
            let create_key = Cli::try_parse_from([
                "sigward",
                "admin",
                "create-api-key",
                "--name",
                "svc",
                "--role",
                role_str,
            ])
            .expect("create-api-key subcommand");
            match create_key.command {
                Commands::Admin {
                    action: AdminCommands::CreateApiKey { role, .. },
                } => assert_eq!(role, expected),
                other => panic!("unexpected parsed command: {other:?}"),
            }
        }
    }

    #[test]
    fn offline_asset_loading_succeeds_for_mainnet_and_testnet() {
        let mainnet = load_assets(NetworkMode::Mainnet, None).expect("mainnet assets");
        assert_eq!(mainnet.network(), NetworkMode::Mainnet);
        assert!(!mainnet.is_empty());

        let testnet = load_assets(NetworkMode::Testnet, None).expect("testnet assets");
        assert_eq!(testnet.network(), NetworkMode::Testnet);
        assert!(!testnet.is_empty());
    }

    #[test]
    fn signer_client_fails_closed_when_mtls_certs_missing() {
        let missing_certs = Cli::try_parse_from([
            "sigward",
            "--signer-mtls-addr",
            "127.0.0.1:9443",
            "admin",
            "list-assets",
        ])
        .expect("cli parse");
        assert!(build_signer_client(&missing_certs).is_err());

        let complete_mtls = Cli::try_parse_from([
            "sigward",
            "--signer-mtls-addr",
            "127.0.0.1:9443",
            "--signer-mtls-client-cert",
            "/tmp/client.crt",
            "--signer-mtls-client-key",
            "/tmp/client.key",
            "--signer-mtls-ca-cert",
            "/tmp/ca.crt",
            "admin",
            "list-assets",
        ])
        .expect("cli parse");
        assert!(build_signer_client(&complete_mtls).is_ok());

        let unix_socket = Cli::try_parse_from([
            "sigward",
            "--signer-socket",
            "/tmp/test-signer.sock",
            "admin",
            "list-assets",
        ])
        .expect("cli parse");
        assert!(build_signer_client(&unix_socket).is_ok());
    }

    #[tokio::test]
    async fn init_seed_cipher_is_fail_closed_and_roundtrips_argon2id() {
        // Local mode with no passphrase MUST fail closed.
        assert!(build_seed_cipher(
            KeystoreMode::Local,
            None,
            None,
            None,
            "transit".to_string(),
            None,
            None,
            None,
            None,
            None,
        )
        .is_err());

        // Local mode with blank passphrase MUST fail closed.
        assert!(build_seed_cipher(
            KeystoreMode::Local,
            Some("   ".to_string()),
            None,
            None,
            "transit".to_string(),
            None,
            None,
            None,
            None,
            None,
        )
        .is_err());

        // Vault Transit and KMS modes MUST fail closed without credentials.
        assert!(build_seed_cipher(
            KeystoreMode::VaultTransit,
            None,
            None,
            None,
            "transit".to_string(),
            None,
            None,
            None,
            None,
            None,
        )
        .is_err());
        assert!(build_seed_cipher(
            KeystoreMode::Kms,
            None,
            None,
            None,
            "transit".to_string(),
            None,
            None,
            None,
            None,
            None,
        )
        .is_err());

        // Valid passphrase encrypts & decrypts a generated BIP-39 MasterSeed cleanly.
        let cipher = build_seed_cipher(
            KeystoreMode::Local,
            Some("unit-test-high-entropy-passphrase".to_string()),
            None,
            None,
            "transit".to_string(),
            None,
            None,
            None,
            None,
            None,
        )
        .expect("valid Argon2id cipher");

        let (_phrase, seed) = MasterSeed::generate("").expect("generate bip39 seed");
        let encrypted = cipher
            .encrypt_async(seed.as_bytes())
            .await
            .expect("encrypt seed");
        let decrypted = cipher
            .decrypt_async(&encrypted)
            .await
            .expect("decrypt seed");
        assert_eq!(decrypted.as_slice(), seed.as_bytes());
    }
}
