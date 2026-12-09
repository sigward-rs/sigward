//! Isolated `sigward-signer` daemon binary.
//!
//! Fails closed if required transport, key material, or passphrase configuration
//! is absent.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context};
use clap::{Parser, ValueEnum};
use sigward_db::{Database, DbConfig};
use sigward_keys::{
    Argon2AesGcmCipher, AsyncEnvelopeCipher, HttpKmsClient, HttpKmsConfig, KmsEnvelopeWrapper,
    LocalEncryptedKeyStore, SecretPassphrase, VaultTransitConfig, VaultTransitEnvelopeCipher,
};
use sigward_signer::{
    CircuitBreakerGuard, MtlsServerConfig, MtlsSignerServer, PostgresSeedBackend,
    SignerPolicyConfig, SignerService, UnixSocketSignerServer,
};
use tokio::sync::watch;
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
    name = "sigward-signer",
    version,
    about = "Sigward isolated signing daemon (Unix socket and/or mTLS TCP)"
)]
struct Args {
    /// Unix domain socket path to listen on (e.g. /run/sigward/signer.sock).
    #[arg(long, env = "SIGWARD_SIGNER_UNIX_SOCKET")]
    unix_socket: Option<PathBuf>,

    /// Mutual-TLS TCP bind address (e.g. 127.0.0.1:9443).
    #[arg(long, env = "SIGWARD_SIGNER_MTLS_ADDR")]
    mtls_addr: Option<String>,

    /// Server certificate PEM path (required when --mtls-addr is set).
    #[arg(long, env = "SIGWARD_SIGNER_MTLS_SERVER_CERT")]
    mtls_server_cert: Option<PathBuf>,

    /// Server private key PEM path (required when --mtls-addr is set).
    #[arg(long, env = "SIGWARD_SIGNER_MTLS_SERVER_KEY")]
    mtls_server_key: Option<PathBuf>,

    /// Client CA certificate PEM path (required when --mtls-addr is set).
    #[arg(long, env = "SIGWARD_SIGNER_MTLS_CLIENT_CA")]
    mtls_client_ca: Option<PathBuf>,

    /// Path to signer-side JSON policy & circuit-breaker config.
    #[arg(long, env = "SIGWARD_SIGNER_POLICY_CONFIG")]
    policy_config: Option<PathBuf>,

    /// Envelope encryption / keystore mode.
    #[arg(long, value_enum, env = "SIGWARD_KEYSTORE_MODE", default_value_t = KeystoreMode::Local)]
    keystore_mode: KeystoreMode,

    /// PostgreSQL connection URL holding `master_seeds`.
    #[arg(long, env = "DATABASE_URL")]
    database_url: Option<String>,

    /// Passphrase for local Argon2id + AES-256-GCM encryption (REQUIRED for --keystore-mode local; NO default).
    #[arg(long, env = "SIGWARD_SEED_PASSPHRASE", hide_env_values = true)]
    seed_passphrase: Option<String>,

    /// HashiCorp Vault address (required for --keystore-mode vault-transit).
    #[arg(long, env = "VAULT_ADDR")]
    vault_addr: Option<String>,

    /// HashiCorp Vault token (required for --keystore-mode vault-transit; NO default).
    #[arg(long, env = "VAULT_TOKEN", hide_env_values = true)]
    vault_token: Option<String>,

    /// HashiCorp Vault Transit mount path.
    #[arg(long, env = "VAULT_TRANSIT_MOUNT", default_value = "transit")]
    vault_mount: String,

    /// HashiCorp Vault Transit key name (required for --keystore-mode vault-transit).
    #[arg(long, env = "VAULT_TRANSIT_KEY")]
    vault_key_name: Option<String>,

    /// Optional Vault Enterprise namespace.
    #[arg(long, env = "VAULT_NAMESPACE")]
    vault_namespace: Option<String>,

    /// External KMS HTTP endpoint (required for --keystore-mode kms).
    #[arg(long, env = "SIGWARD_KMS_ENDPOINT")]
    kms_endpoint: Option<String>,

    /// External KMS key ID / ARN (required for --keystore-mode kms).
    #[arg(long, env = "SIGWARD_KMS_KEY_ID")]
    kms_key_id: Option<String>,

    /// External KMS auth bearer token (required for --keystore-mode kms; NO default).
    #[arg(long, env = "SIGWARD_KMS_AUTH_TOKEN", hide_env_values = true)]
    kms_auth_token: Option<String>,

    /// Decrypted seed cache TTL in seconds.
    #[arg(long, env = "SIGWARD_SEED_CACHE_TTL_SECS", default_value_t = 300)]
    cache_ttl_secs: u64,

    /// Maximum cached decrypted seeds in memory.
    #[arg(long, env = "SIGWARD_SEED_CACHE_MAX_ENTRIES", default_value_t = 16)]
    cache_max_entries: usize,
}

fn build_envelope_cipher(args: &Args) -> anyhow::Result<Arc<dyn AsyncEnvelopeCipher>> {
    match args.keystore_mode {
        KeystoreMode::Local => {
            let raw_pass = args.seed_passphrase.clone().ok_or_else(|| {
                anyhow::anyhow!(
                    "fail-closed: --seed-passphrase / SIGWARD_SEED_PASSPHRASE is required in local keystore mode"
                )
            })?;
            let pass =
                SecretPassphrase::new(raw_pass).map_err(|e| anyhow::anyhow!("fail-closed: {e}"))?;
            let cipher = Argon2AesGcmCipher::new(pass)
                .map_err(|e| anyhow::anyhow!("failed to initialize Argon2id cipher: {e}"))?;
            Ok(Arc::new(cipher))
        }
        KeystoreMode::VaultTransit => {
            let address = args.vault_addr.clone().ok_or_else(|| {
                anyhow::anyhow!(
                    "fail-closed: --vault-addr / VAULT_ADDR is required for vault-transit mode"
                )
            })?;
            let token = args.vault_token.clone().ok_or_else(|| {
                anyhow::anyhow!(
                    "fail-closed: --vault-token / VAULT_TOKEN is required for vault-transit mode"
                )
            })?;
            let key_name = args.vault_key_name.clone().ok_or_else(|| {
                anyhow::anyhow!(
                    "fail-closed: --vault-key-name / VAULT_TRANSIT_KEY is required for vault-transit mode"
                )
            })?;
            let cipher = VaultTransitEnvelopeCipher::new(VaultTransitConfig {
                address,
                token: Zeroizing::new(token),
                mount_path: args.vault_mount.clone(),
                key_name,
                namespace: args.vault_namespace.clone(),
            })
            .map_err(|e| anyhow::anyhow!("failed to initialize Vault Transit cipher: {e}"))?;
            Ok(Arc::new(cipher))
        }
        KeystoreMode::Kms => {
            let endpoint = args.kms_endpoint.clone().ok_or_else(|| {
                anyhow::anyhow!(
                    "fail-closed: --kms-endpoint / SIGWARD_KMS_ENDPOINT is required for kms mode"
                )
            })?;
            let key_id = args.kms_key_id.clone().ok_or_else(|| {
                anyhow::anyhow!(
                    "fail-closed: --kms-key-id / SIGWARD_KMS_KEY_ID is required for kms mode"
                )
            })?;
            let auth_token = args.kms_auth_token.clone().ok_or_else(|| {
                anyhow::anyhow!(
                    "fail-closed: --kms-auth-token / SIGWARD_KMS_AUTH_TOKEN is required for kms mode"
                )
            })?;
            let kms_client = Arc::new(
                HttpKmsClient::new(HttpKmsConfig {
                    endpoint,
                    key_id,
                    auth_token: Zeroizing::new(auth_token),
                })
                .map_err(|e| anyhow::anyhow!("failed to initialize KMS client: {e}"))?,
            );
            Ok(Arc::new(KmsEnvelopeWrapper::new(kms_client)))
        }
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .init();

    let args = Args::parse();

    if args.unix_socket.is_none() && args.mtls_addr.is_none() {
        bail!(
            "fail-closed: at least one listener (--unix-socket or --mtls-addr) must be configured"
        );
    }

    // Fail-closed: validate key material / cipher credentials BEFORE opening sockets or DB.
    let cipher = build_envelope_cipher(&args)?;

    // Fail-closed: require DATABASE_URL for master_seeds persistence.
    let db_url = args
        .database_url
        .clone()
        .ok_or_else(|| anyhow::anyhow!("fail-closed: --database-url / DATABASE_URL is required"))?;

    // Load signer-side policy config (or strict default if omitted).
    let policy = match &args.policy_config {
        Some(path) => SignerPolicyConfig::from_json_file(path)
            .with_context(|| format!("failed to load policy config '{}'", path.display()))?,
        None => SignerPolicyConfig::default(),
    };
    let guard = Arc::new(CircuitBreakerGuard::new(policy));

    let db = Database::connect(&DbConfig::new(db_url))
        .await
        .context("failed to connect to PostgreSQL master_seeds database")?;
    let keystore = Arc::new(LocalEncryptedKeyStore::new(
        PostgresSeedBackend::new(db),
        cipher,
        Duration::from_secs(args.cache_ttl_secs),
        args.cache_max_entries,
    ));

    let service = Arc::new(SignerService::new(keystore, guard));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let mut handles = Vec::new();

    if let Some(socket_path) = &args.unix_socket {
        let server = UnixSocketSignerServer::bind(socket_path, Arc::clone(&service))
            .map_err(|e| anyhow::anyhow!("failed to bind Unix socket signer: {e}"))?;
        tracing::info!(socket = %socket_path.display(), "sigward-signer listening on Unix socket");
        let rx = shutdown_rx.clone();
        handles.push(tokio::spawn(async move {
            if let Err(e) = server.serve(rx).await {
                tracing::error!(error = %e, "Unix socket signer exited with error");
            }
        }));
    }

    if let Some(mtls_addr) = &args.mtls_addr {
        let server_cert_path = args.mtls_server_cert.clone().ok_or_else(|| {
            anyhow::anyhow!("fail-closed: --mtls-server-cert is required with --mtls-addr")
        })?;
        let server_key_path = args.mtls_server_key.clone().ok_or_else(|| {
            anyhow::anyhow!("fail-closed: --mtls-server-key is required with --mtls-addr")
        })?;
        let client_ca_cert_path = args.mtls_client_ca.clone().ok_or_else(|| {
            anyhow::anyhow!("fail-closed: --mtls-client-ca is required with --mtls-addr")
        })?;

        let mtls_server = MtlsSignerServer::bind(
            &MtlsServerConfig {
                bind_addr: mtls_addr.clone(),
                server_cert_path,
                server_key_path,
                client_ca_cert_path,
            },
            Arc::clone(&service),
        )
        .await
        .map_err(|e| anyhow::anyhow!("failed to bind mTLS signer: {e}"))?;

        tracing::info!(addr = %mtls_server.local_addr(), "sigward-signer listening on mTLS TCP");
        let rx = shutdown_rx.clone();
        handles.push(tokio::spawn(async move {
            if let Err(e) = mtls_server.serve(rx).await {
                tracing::error!(error = %e, "mTLS signer exited with error");
            }
        }));
    }

    tokio::signal::ctrl_c()
        .await
        .context("failed to listen for shutdown signal")?;
    tracing::info!("shutdown signal received; stopping sigward-signer");
    let _ = shutdown_tx.send(true);

    for handle in handles {
        let _ = handle.await;
    }
    Ok(())
}
