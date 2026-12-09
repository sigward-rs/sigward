//! Core isolated [`SignerService`] and [`InProcessSignerClient`] for deterministic tests.

use std::str::FromStr;
use std::sync::Arc;
use std::time::Instant;

use async_trait::async_trait;
use chrono::Utc;
use sigward_keys::{DerivationPath, HdKeyDeriver, MasterSeedProvider};
use sigward_models::{
    DerivePublicKeyRequest, DerivePublicKeyResponse, SignTransactionRequest,
    SignTransactionResponse, SignerRequest, SignerResponse, SignerStatusResponse, SigwardError,
    SigwardResult,
};

use crate::dispatch::sign_chain_transaction;
use crate::policy::CircuitBreakerGuard;
use crate::SignerClient;

pub const SIGNER_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Core isolated signing engine holding key-store access, HD key derivation,
/// and independent defense-in-depth circuit breakers.
pub struct SignerService {
    seeds: Arc<dyn MasterSeedProvider>,
    guard: Arc<CircuitBreakerGuard>,
    deriver: HdKeyDeriver,
    started_at: Instant,
}

impl SignerService {
    pub fn new(seeds: Arc<dyn MasterSeedProvider>, guard: Arc<CircuitBreakerGuard>) -> Self {
        Self {
            seeds,
            guard,
            deriver: HdKeyDeriver::new(),
            started_at: Instant::now(),
        }
    }

    pub fn guard(&self) -> &Arc<CircuitBreakerGuard> {
        &self.guard
    }

    pub fn seeds(&self) -> &Arc<dyn MasterSeedProvider> {
        &self.seeds
    }

    /// Processes a single RPC [`SignerRequest`] into a [`SignerResponse`].
    pub async fn handle_request(&self, req: SignerRequest) -> SignerResponse {
        match req {
            SignerRequest::Ping => match self.ping_inner().await {
                Ok((signer_version, seed_fingerprint)) => SignerResponse::Pong {
                    signer_version,
                    seed_fingerprint,
                },
                Err(e) => error_to_response(e),
            },
            SignerRequest::GetStatus => match self.status_inner().await {
                Ok(status) => SignerResponse::Status(status),
                Err(e) => error_to_response(e),
            },
            SignerRequest::DerivePublicKey(r) => match self.derive_public_key_inner(r).await {
                Ok(resp) => SignerResponse::PublicKey(resp),
                Err(e) => error_to_response(e),
            },
            SignerRequest::SignTransaction(r) => match self.sign_transaction_inner(r).await {
                Ok(resp) => SignerResponse::Signed(resp),
                Err(e) => error_to_response(e),
            },
        }
    }

    async fn active_fingerprint(&self) -> SigwardResult<String> {
        if let Some(active_id) = self.seeds.active_seed_id().await? {
            return self.seeds.seed_fingerprint(active_id).await;
        }
        let ids = self.seeds.list_seed_ids().await?;
        if let Some(first_id) = ids.first() {
            return self.seeds.seed_fingerprint(*first_id).await;
        }
        Ok("none".to_string())
    }

    pub async fn ping_inner(&self) -> SigwardResult<(String, String)> {
        let fp = self.active_fingerprint().await?;
        Ok((SIGNER_VERSION.to_string(), fp))
    }

    pub async fn status_inner(&self) -> SigwardResult<SignerStatusResponse> {
        let ids = self.seeds.list_seed_ids().await?;
        let fp = self.active_fingerprint().await?;
        Ok(SignerStatusResponse {
            signer_version: SIGNER_VERSION.to_string(),
            seed_fingerprint: fp,
            circuit_breaker_tripped: self.guard.is_tripped(),
            loaded_seed_count: ids.len(),
            uptime_seconds: self.started_at.elapsed().as_secs(),
        })
    }

    pub async fn derive_public_key_inner(
        &self,
        req: DerivePublicKeyRequest,
    ) -> SigwardResult<DerivePublicKeyResponse> {
        let path = DerivationPath::from_str(&req.derivation_path)?;
        let seed = self.seeds.load_master_seed(req.seed_id).await?;
        let derived = self
            .deriver
            .derive_public_key(&seed, req.chain, req.network, &path)?;

        Ok(DerivePublicKeyResponse {
            chain: derived.chain,
            curve: derived.curve,
            derivation_path: derived.derivation_path.to_string(),
            public_key_hex: hex::encode(derived.public_key),
            address: derived.address,
        })
    }

    pub async fn sign_transaction_inner(
        &self,
        req: SignTransactionRequest,
    ) -> SigwardResult<SignTransactionResponse> {
        // Defense-in-depth policy, velocity, destination list & M-of-N attestation check.
        self.guard.check_request(&req)?;

        // Load decrypted master seed (ZeroizeOnDrop on both success and error paths).
        let seed = self.seeds.load_master_seed(req.seed_id).await?;

        // Chain-specific cryptographic signing dispatch.
        let output = sign_chain_transaction(&self.deriver, &seed, &req)?;

        // Record signed outflow in rolling 1h/24h velocity & per-minute windows.
        self.guard.record_signed(&req);

        Ok(SignTransactionResponse {
            request_id: req.request_id,
            transaction_id: req.transaction_id,
            signed_payload_hex: hex::encode(&output.signed_payload),
            signatures_hex: output.signatures_hex,
            tx_hash: output.tx_hash,
            signed_at: Utc::now(),
        })
    }
}

fn error_to_response(err: SigwardError) -> SignerResponse {
    SignerResponse::Error {
        code: err.code(),
        message: err.to_string(),
    }
}

/// In-process [`SignerClient`] backed directly by a [`SignerService`] for fast
/// deterministic unit & integration testing without socket/TLS setup.
#[derive(Clone)]
pub struct InProcessSignerClient {
    service: Arc<SignerService>,
}

impl InProcessSignerClient {
    pub fn new(service: Arc<SignerService>) -> Self {
        Self { service }
    }

    pub fn service(&self) -> &Arc<SignerService> {
        &self.service
    }
}

#[async_trait]
impl SignerClient for InProcessSignerClient {
    async fn ping(&self) -> SigwardResult<(String, String)> {
        self.service.ping_inner().await
    }

    async fn status(&self) -> SigwardResult<SignerStatusResponse> {
        self.service.status_inner().await
    }

    async fn derive_public_key(
        &self,
        req: DerivePublicKeyRequest,
    ) -> SigwardResult<DerivePublicKeyResponse> {
        self.service.derive_public_key_inner(req).await
    }

    async fn sign_transaction(
        &self,
        req: SignTransactionRequest,
    ) -> SigwardResult<SignTransactionResponse> {
        self.service.sign_transaction_inner(req).await
    }
}
