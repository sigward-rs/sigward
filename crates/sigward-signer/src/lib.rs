//! Isolated signing process library and [`SignerClient`] transport abstractions.
//!
//! Control-plane services (`sigward-core`, `sigward-server`, `sigward-monitor`)
//! hold NO private keys and communicate with `sigward-signer` exclusively through
//! [`SignerClient`] over Unix domain sockets or mTLS.

use std::path::PathBuf;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use sigward_models::{
    DerivePublicKeyRequest, DerivePublicKeyResponse, SignTransactionRequest,
    SignTransactionResponse, SignerStatusResponse, SigwardError, SigwardResult,
};

/// Client interface used by `sigward-core` to call the isolated `sigward-signer` daemon.
#[async_trait]
pub trait SignerClient: Send + Sync {
    async fn ping(&self) -> SigwardResult<(String, String)>;

    async fn status(&self) -> SigwardResult<SignerStatusResponse>;

    async fn derive_public_key(
        &self,
        req: DerivePublicKeyRequest,
    ) -> SigwardResult<DerivePublicKeyResponse>;

    async fn sign_transaction(
        &self,
        req: SignTransactionRequest,
    ) -> SigwardResult<SignTransactionResponse>;
}

/// Transport configuration connecting control-plane services to `sigward-signer`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "transport", rename_all = "snake_case")]
pub enum SignerTransportConfig {
    UnixSocket {
        socket_path: PathBuf,
    },
    MtlsTcp {
        endpoint: String,
        client_cert_path: PathBuf,
        client_key_path: PathBuf,
        ca_cert_path: PathBuf,
    },
}

/// Unix domain socket implementation of [`SignerClient`] (transport wired in Wave 2).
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
}

#[async_trait]
impl SignerClient for UnixSocketSignerClient {
    async fn ping(&self) -> SigwardResult<(String, String)> {
        Err(SigwardError::SignerUnavailable(format!(
            "UnixSocketSignerClient transport not yet connected ({})",
            self.socket_path.display()
        )))
    }

    async fn status(&self) -> SigwardResult<SignerStatusResponse> {
        Err(SigwardError::SignerUnavailable(format!(
            "UnixSocketSignerClient transport not yet connected ({})",
            self.socket_path.display()
        )))
    }

    async fn derive_public_key(
        &self,
        _req: DerivePublicKeyRequest,
    ) -> SigwardResult<DerivePublicKeyResponse> {
        Err(SigwardError::SignerUnavailable(format!(
            "UnixSocketSignerClient transport not yet connected ({})",
            self.socket_path.display()
        )))
    }

    async fn sign_transaction(
        &self,
        _req: SignTransactionRequest,
    ) -> SigwardResult<SignTransactionResponse> {
        Err(SigwardError::SignerUnavailable(format!(
            "UnixSocketSignerClient transport not yet connected ({})",
            self.socket_path.display()
        )))
    }
}

/// Mutual-TLS TCP implementation of [`SignerClient`] (transport wired in Wave 2).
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
        (&self.client_cert_path, &self.client_key_path, &self.ca_cert_path)
    }
}

#[async_trait]
impl SignerClient for MtlsSignerClient {
    async fn ping(&self) -> SigwardResult<(String, String)> {
        Err(SigwardError::SignerUnavailable(format!(
            "MtlsSignerClient transport not yet connected ({})",
            self.endpoint
        )))
    }

    async fn status(&self) -> SigwardResult<SignerStatusResponse> {
        Err(SigwardError::SignerUnavailable(format!(
            "MtlsSignerClient transport not yet connected ({})",
            self.endpoint
        )))
    }

    async fn derive_public_key(
        &self,
        _req: DerivePublicKeyRequest,
    ) -> SigwardResult<DerivePublicKeyResponse> {
        Err(SigwardError::SignerUnavailable(format!(
            "MtlsSignerClient transport not yet connected ({})",
            self.endpoint
        )))
    }

    async fn sign_transaction(
        &self,
        _req: SignTransactionRequest,
    ) -> SigwardResult<SignTransactionResponse> {
        Err(SigwardError::SignerUnavailable(format!(
            "MtlsSignerClient transport not yet connected ({})",
            self.endpoint
        )))
    }
}
