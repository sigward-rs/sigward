//! Length-prefixed JSON RPC framing and Unix Domain Socket + Mutual-TLS TCP
//! server & client transports for `sigward-signer`.

use std::fs::File;
use std::io::BufReader;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use serde::{de::DeserializeOwned, Serialize};
use sigward_models::{
    DerivePublicKeyRequest, DerivePublicKeyResponse, ErrorCode, SignTransactionRequest,
    SignTransactionResponse, SignerRequest, SignerResponse, SignerStatusResponse, SigwardError,
    SigwardResult,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};
use tokio::sync::watch;
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::service::SignerService;
use crate::SignerClient;

/// Maximum framed RPC payload size (4 MiB) to prevent memory exhaustion DoS.
pub const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;

// ---------------------------------------------------------------------------
// Length-Prefixed JSON Framing
// ---------------------------------------------------------------------------

pub async fn write_json_frame<W, T>(writer: &mut W, payload: &T) -> SigwardResult<()>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let bytes = serde_json::to_vec(payload)
        .map_err(|e| SigwardError::Internal(format!("RPC JSON encode failed: {e}")))?;
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(SigwardError::Validation(format!(
            "RPC frame size {} exceeds max {MAX_FRAME_BYTES}",
            bytes.len()
        )));
    }
    let len_prefix = (bytes.len() as u32).to_be_bytes();
    writer
        .write_all(&len_prefix)
        .await
        .map_err(|e| SigwardError::SignerUnavailable(format!("RPC write header failed: {e}")))?;
    writer
        .write_all(&bytes)
        .await
        .map_err(|e| SigwardError::SignerUnavailable(format!("RPC write payload failed: {e}")))?;
    writer
        .flush()
        .await
        .map_err(|e| SigwardError::SignerUnavailable(format!("RPC flush failed: {e}")))?;
    Ok(())
}

pub async fn read_json_frame<R, T>(reader: &mut R) -> SigwardResult<Option<T>>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => {
            return Err(SigwardError::SignerUnavailable(format!(
                "RPC read header failed: {e}"
            )));
        }
    }

    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_FRAME_BYTES {
        return Err(SigwardError::Validation(format!(
            "invalid RPC frame length {len} (max {MAX_FRAME_BYTES})"
        )));
    }

    let mut payload = vec![0u8; len];
    reader
        .read_exact(&mut payload)
        .await
        .map_err(|e| SigwardError::SignerUnavailable(format!("RPC read payload failed: {e}")))?;

    let decoded = serde_json::from_slice(&payload)
        .map_err(|e| SigwardError::Validation(format!("RPC JSON decode failed: {e}")))?;
    Ok(Some(decoded))
}

async fn serve_framed_connection<S>(mut stream: S, service: Arc<SignerService>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    loop {
        match read_json_frame::<_, SignerRequest>(&mut stream).await {
            Ok(Some(req)) => {
                let resp = service.handle_request(req).await;
                if let Err(e) = write_json_frame(&mut stream, &resp).await {
                    tracing::warn!(error = %e, "failed to write signer RPC response");
                    break;
                }
            }
            Ok(None) => break, // clean client EOF
            Err(e) => {
                let err_resp = SignerResponse::Error {
                    code: e.code(),
                    message: e.to_string(),
                };
                let _ = write_json_frame(&mut stream, &err_resp).await;
                break;
            }
        }
    }
}

fn map_error_response(code: ErrorCode, message: String) -> SigwardError {
    match code {
        ErrorCode::ValidationError => SigwardError::Validation(message),
        ErrorCode::Unauthorized => SigwardError::Unauthorized(message),
        ErrorCode::Forbidden => SigwardError::Forbidden(message),
        ErrorCode::NotFound => SigwardError::NotFound(message),
        ErrorCode::Conflict => SigwardError::Conflict(message),
        ErrorCode::IdempotencyConflict => SigwardError::IdempotencyConflict(message),
        ErrorCode::InvalidAddress => SigwardError::InvalidAddress(message),
        ErrorCode::AssetNotSupported => SigwardError::AssetNotSupported(message),
        ErrorCode::ChainNotSupported => SigwardError::ChainNotSupported(message),
        ErrorCode::TransactionBlocked => SigwardError::TransactionBlocked(message),
        ErrorCode::ApprovalRequired => SigwardError::ApprovalRequired(message),
        ErrorCode::CircuitBreakerTripped => SigwardError::CircuitBreakerTripped(message),
        ErrorCode::SignerUnavailable => SigwardError::SignerUnavailable(message),
        ErrorCode::SigningFailed => SigwardError::SigningFailed(message),
        ErrorCode::BroadcastFailed => SigwardError::BroadcastFailed(message),
        ErrorCode::RpcError => SigwardError::Rpc(message),
        ErrorCode::DatabaseError => SigwardError::Database(message),
        ErrorCode::RateLimited => SigwardError::RateLimited(message),
        ErrorCode::InsufficientBalance | ErrorCode::InternalError => {
            SigwardError::Internal(message)
        }
    }
}

async fn exchange_rpc<S>(mut stream: S, req: &SignerRequest) -> SigwardResult<SignerResponse>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    write_json_frame(&mut stream, req).await?;
    read_json_frame::<_, SignerResponse>(&mut stream)
        .await?
        .ok_or_else(|| {
            SigwardError::SignerUnavailable(
                "signer closed connection before returning response".to_string(),
            )
        })
}

// ---------------------------------------------------------------------------
// Unix Domain Socket Server & Client
// ---------------------------------------------------------------------------

/// Isolated Unix Domain Socket server serving length-prefixed JSON RPC frames.
pub struct UnixSocketSignerServer {
    socket_path: PathBuf,
    listener: UnixListener,
    service: Arc<SignerService>,
}

impl UnixSocketSignerServer {
    /// Binds a Unix domain socket at `socket_path` (cleaning up any stale socket
    /// file and restricting permissions to `0600` on Unix).
    pub fn bind(
        socket_path: impl Into<PathBuf>,
        service: Arc<SignerService>,
    ) -> SigwardResult<Self> {
        let socket_path = socket_path.into();
        if let Some(parent) = socket_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| {
                    SigwardError::Configuration(format!(
                        "failed to create Unix socket parent dir '{}': {e}",
                        parent.display()
                    ))
                })?;
            }
        }
        if socket_path.exists() {
            std::fs::remove_file(&socket_path).map_err(|e| {
                SigwardError::Configuration(format!(
                    "failed to remove stale Unix socket '{}': {e}",
                    socket_path.display()
                ))
            })?;
        }

        let listener = UnixListener::bind(&socket_path).map_err(|e| {
            SigwardError::Configuration(format!(
                "failed to bind Unix socket '{}': {e}",
                socket_path.display()
            ))
        })?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perms = std::fs::Permissions::from_mode(0o600);
            std::fs::set_permissions(&socket_path, perms).map_err(|e| {
                SigwardError::Configuration(format!(
                    "failed to chmod 0600 Unix socket '{}': {e}",
                    socket_path.display()
                ))
            })?;
        }

        Ok(Self {
            socket_path,
            listener,
            service,
        })
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Runs the accept loop until `shutdown` transitions to `true`.
    pub async fn serve(self, mut shutdown: watch::Receiver<bool>) -> SigwardResult<()> {
        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                accept_res = self.listener.accept() => {
                    match accept_res {
                        Ok((stream, _addr)) => {
                            let svc = Arc::clone(&self.service);
                            tokio::spawn(async move {
                                serve_framed_connection(stream, svc).await;
                            });
                        }
                        Err(e) => {
                            tracing::error!(error = %e, "Unix socket accept error");
                        }
                    }
                }
            }
        }
        let _ = std::fs::remove_file(&self.socket_path);
        Ok(())
    }
}

/// Unix domain socket implementation of [`SignerClient`].
#[derive(Debug, Clone)]
pub struct UnixSocketSignerClient {
    socket_path: PathBuf,
}

impl UnixSocketSignerClient {
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
        }
    }

    pub fn socket_path(&self) -> &PathBuf {
        &self.socket_path
    }

    async fn call(&self, req: &SignerRequest) -> SigwardResult<SignerResponse> {
        let stream = UnixStream::connect(&self.socket_path).await.map_err(|e| {
            SigwardError::SignerUnavailable(format!(
                "failed to connect to signer Unix socket '{}': {e}",
                self.socket_path.display()
            ))
        })?;
        exchange_rpc(stream, req).await
    }
}

#[async_trait]
impl SignerClient for UnixSocketSignerClient {
    async fn ping(&self) -> SigwardResult<(String, String)> {
        match self.call(&SignerRequest::Ping).await? {
            SignerResponse::Pong {
                signer_version,
                seed_fingerprint,
            } => Ok((signer_version, seed_fingerprint)),
            SignerResponse::Error { code, message } => Err(map_error_response(code, message)),
            other => Err(SigwardError::Internal(format!(
                "unexpected signer response to Ping: {other:?}"
            ))),
        }
    }

    async fn status(&self) -> SigwardResult<SignerStatusResponse> {
        match self.call(&SignerRequest::GetStatus).await? {
            SignerResponse::Status(s) => Ok(s),
            SignerResponse::Error { code, message } => Err(map_error_response(code, message)),
            other => Err(SigwardError::Internal(format!(
                "unexpected signer response to GetStatus: {other:?}"
            ))),
        }
    }

    async fn derive_public_key(
        &self,
        req: DerivePublicKeyRequest,
    ) -> SigwardResult<DerivePublicKeyResponse> {
        match self.call(&SignerRequest::DerivePublicKey(req)).await? {
            SignerResponse::PublicKey(resp) => Ok(resp),
            SignerResponse::Error { code, message } => Err(map_error_response(code, message)),
            other => Err(SigwardError::Internal(format!(
                "unexpected signer response to DerivePublicKey: {other:?}"
            ))),
        }
    }

    async fn sign_transaction(
        &self,
        req: SignTransactionRequest,
    ) -> SigwardResult<SignTransactionResponse> {
        match self.call(&SignerRequest::SignTransaction(req)).await? {
            SignerResponse::Signed(resp) => Ok(resp),
            SignerResponse::Error { code, message } => Err(map_error_response(code, message)),
            other => Err(SigwardError::Internal(format!(
                "unexpected signer response to SignTransaction: {other:?}"
            ))),
        }
    }
}

// ---------------------------------------------------------------------------
// Mutual-TLS over TCP Server & Client (`tokio-rustls` + `rustls`)
// ---------------------------------------------------------------------------

fn ensure_rustls_crypto_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

fn load_certs_pem(path: &Path) -> SigwardResult<Vec<CertificateDer<'static>>> {
    let file = File::open(path).map_err(|e| {
        SigwardError::Configuration(format!("failed to open cert PEM '{}': {e}", path.display()))
    })?;
    let mut reader = BufReader::new(file);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| {
            SigwardError::Configuration(format!(
                "failed to parse cert PEM '{}': {e}",
                path.display()
            ))
        })?;
    if certs.is_empty() {
        return Err(SigwardError::Configuration(format!(
            "no certificates found in '{}'",
            path.display()
        )));
    }
    Ok(certs)
}

fn load_private_key_pem(path: &Path) -> SigwardResult<PrivateKeyDer<'static>> {
    let file = File::open(path).map_err(|e| {
        SigwardError::Configuration(format!("failed to open key PEM '{}': {e}", path.display()))
    })?;
    let mut reader = BufReader::new(file);
    rustls_pemfile::private_key(&mut reader)
        .map_err(|e| {
            SigwardError::Configuration(format!(
                "failed to parse key PEM '{}': {e}",
                path.display()
            ))
        })?
        .ok_or_else(|| {
            SigwardError::Configuration(format!("no private key found in '{}'", path.display()))
        })
}

/// Configuration for [`MtlsSignerServer`].
#[derive(Debug, Clone)]
pub struct MtlsServerConfig {
    pub bind_addr: String,
    pub server_cert_path: PathBuf,
    pub server_key_path: PathBuf,
    pub client_ca_cert_path: PathBuf,
}

/// Mutual-TLS TCP server enforcing client certificate verification against a pinned CA.
pub struct MtlsSignerServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    acceptor: TlsAcceptor,
    service: Arc<SignerService>,
}

impl MtlsSignerServer {
    pub async fn bind(cfg: &MtlsServerConfig, service: Arc<SignerService>) -> SigwardResult<Self> {
        ensure_rustls_crypto_provider();

        let server_certs = load_certs_pem(&cfg.server_cert_path)?;
        let server_key = load_private_key_pem(&cfg.server_key_path)?;
        let client_ca_certs = load_certs_pem(&cfg.client_ca_cert_path)?;

        let mut root_store = RootCertStore::empty();
        for cert in client_ca_certs {
            root_store.add(cert).map_err(|e| {
                SigwardError::Configuration(format!("invalid client CA certificate: {e}"))
            })?;
        }

        let client_verifier = WebPkiClientVerifier::builder(Arc::new(root_store))
            .build()
            .map_err(|e| {
                SigwardError::Configuration(format!("failed to build mTLS client verifier: {e}"))
            })?;

        let tls_cfg = ServerConfig::builder()
            .with_client_cert_verifier(client_verifier)
            .with_single_cert(server_certs, server_key)
            .map_err(|e| {
                SigwardError::Configuration(format!("invalid mTLS server TLS config: {e}"))
            })?;

        let listener = TcpListener::bind(&cfg.bind_addr).await.map_err(|e| {
            SigwardError::Configuration(format!(
                "failed to bind mTLS TCP address '{}': {e}",
                cfg.bind_addr
            ))
        })?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| SigwardError::Internal(format!("failed to query mTLS local addr: {e}")))?;

        Ok(Self {
            listener,
            local_addr,
            acceptor: TlsAcceptor::from(Arc::new(tls_cfg)),
            service,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub async fn serve(self, mut shutdown: watch::Receiver<bool>) -> SigwardResult<()> {
        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                accept_res = self.listener.accept() => {
                    match accept_res {
                        Ok((tcp_stream, peer)) => {
                            let acceptor = self.acceptor.clone();
                            let svc = Arc::clone(&self.service);
                            tokio::spawn(async move {
                                match acceptor.accept(tcp_stream).await {
                                    Ok(tls_stream) => serve_framed_connection(tls_stream, svc).await,
                                    Err(e) => {
                                        tracing::warn!(%peer, error = %e, "mTLS handshake rejected");
                                    }
                                }
                            });
                        }
                        Err(e) => {
                            tracing::error!(error = %e, "mTLS TCP accept error");
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

/// Mutual-TLS TCP implementation of [`SignerClient`].
#[derive(Debug, Clone)]
pub struct MtlsSignerClient {
    endpoint: String,
    client_cert_path: PathBuf,
    client_key_path: PathBuf,
    ca_cert_path: PathBuf,
}

impl MtlsSignerClient {
    pub fn new(
        endpoint: impl Into<String>,
        client_cert_path: impl Into<PathBuf>,
        client_key_path: impl Into<PathBuf>,
        ca_cert_path: impl Into<PathBuf>,
    ) -> Self {
        Self {
            endpoint: endpoint.into(),
            client_cert_path: client_cert_path.into(),
            client_key_path: client_key_path.into(),
            ca_cert_path: ca_cert_path.into(),
        }
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    pub fn tls_paths(&self) -> (&PathBuf, &PathBuf, &PathBuf) {
        (
            &self.client_cert_path,
            &self.client_key_path,
            &self.ca_cert_path,
        )
    }

    fn build_tls_connector(&self) -> SigwardResult<(TlsConnector, ServerName<'static>)> {
        ensure_rustls_crypto_provider();

        let ca_certs = load_certs_pem(&self.ca_cert_path)?;
        let client_certs = load_certs_pem(&self.client_cert_path)?;
        let client_key = load_private_key_pem(&self.client_key_path)?;

        let mut root_store = RootCertStore::empty();
        for cert in ca_certs {
            root_store.add(cert).map_err(|e| {
                SigwardError::Configuration(format!("invalid signer CA certificate: {e}"))
            })?;
        }

        let tls_cfg = ClientConfig::builder()
            .with_root_certificates(root_store)
            .with_client_auth_cert(client_certs, client_key)
            .map_err(|e| {
                SigwardError::Configuration(format!("invalid mTLS client auth config: {e}"))
            })?;

        let host = extract_host_from_endpoint(&self.endpoint)?;
        let server_name = ServerName::try_from(host).map_err(|e| {
            SigwardError::Configuration(format!(
                "invalid TLS ServerName from endpoint '{}': {e}",
                self.endpoint
            ))
        })?;

        Ok((TlsConnector::from(Arc::new(tls_cfg)), server_name))
    }

    async fn call(&self, req: &SignerRequest) -> SigwardResult<SignerResponse> {
        let (connector, server_name) = self.build_tls_connector()?;
        let tcp = TcpStream::connect(&self.endpoint).await.map_err(|e| {
            SigwardError::SignerUnavailable(format!(
                "failed to connect to mTLS signer '{}': {e}",
                self.endpoint
            ))
        })?;
        let tls_stream = connector.connect(server_name, tcp).await.map_err(|e| {
            SigwardError::SignerUnavailable(format!(
                "mTLS handshake with '{}' failed: {e}",
                self.endpoint
            ))
        })?;
        exchange_rpc(tls_stream, req).await
    }
}

fn extract_host_from_endpoint(endpoint: &str) -> SigwardResult<String> {
    let trimmed = endpoint.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        let end = rest.find(']').ok_or_else(|| {
            SigwardError::Configuration(format!("malformed IPv6 endpoint '{endpoint}'"))
        })?;
        return Ok(rest[..end].to_string());
    }
    match trimmed.rsplit_once(':') {
        Some((host, _port)) if !host.is_empty() => Ok(host.to_string()),
        _ => Err(SigwardError::Configuration(format!(
            "endpoint '{endpoint}' must be formatted as host:port"
        ))),
    }
}

#[async_trait]
impl SignerClient for MtlsSignerClient {
    async fn ping(&self) -> SigwardResult<(String, String)> {
        match self.call(&SignerRequest::Ping).await? {
            SignerResponse::Pong {
                signer_version,
                seed_fingerprint,
            } => Ok((signer_version, seed_fingerprint)),
            SignerResponse::Error { code, message } => Err(map_error_response(code, message)),
            other => Err(SigwardError::Internal(format!(
                "unexpected signer response to Ping: {other:?}"
            ))),
        }
    }

    async fn status(&self) -> SigwardResult<SignerStatusResponse> {
        match self.call(&SignerRequest::GetStatus).await? {
            SignerResponse::Status(s) => Ok(s),
            SignerResponse::Error { code, message } => Err(map_error_response(code, message)),
            other => Err(SigwardError::Internal(format!(
                "unexpected signer response to GetStatus: {other:?}"
            ))),
        }
    }

    async fn derive_public_key(
        &self,
        req: DerivePublicKeyRequest,
    ) -> SigwardResult<DerivePublicKeyResponse> {
        match self.call(&SignerRequest::DerivePublicKey(req)).await? {
            SignerResponse::PublicKey(resp) => Ok(resp),
            SignerResponse::Error { code, message } => Err(map_error_response(code, message)),
            other => Err(SigwardError::Internal(format!(
                "unexpected signer response to DerivePublicKey: {other:?}"
            ))),
        }
    }

    async fn sign_transaction(
        &self,
        req: SignTransactionRequest,
    ) -> SigwardResult<SignTransactionResponse> {
        match self.call(&SignerRequest::SignTransaction(req)).await? {
            SignerResponse::Signed(resp) => Ok(resp),
            SignerResponse::Error { code, message } => Err(map_error_response(code, message)),
            other => Err(SigwardError::Internal(format!(
                "unexpected signer response to SignTransaction: {other:?}"
            ))),
        }
    }
}
