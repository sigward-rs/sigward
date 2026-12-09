use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{ApprovalDecision, ChainId, ErrorCode, KeyCurve, NetworkMode};

/// RPC request envelope sent from control-plane services (`sigward-core`)
/// to the isolated signing process (`sigward-signer`) over Unix socket or mTLS.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum SignerRequest {
    Ping,
    GetStatus,
    DerivePublicKey(DerivePublicKeyRequest),
    SignTransaction(SignTransactionRequest),
}

/// RPC response envelope returned by `sigward-signer`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SignerResponse {
    Pong {
        signer_version: String,
        seed_fingerprint: String,
    },
    Status(SignerStatusResponse),
    PublicKey(DerivePublicKeyResponse),
    Signed(SignTransactionResponse),
    Error {
        code: ErrorCode,
        message: String,
    },
}

/// Requests derivation of a public key and chain-formatted address without exposing private material.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DerivePublicKeyRequest {
    pub seed_id: Uuid,
    pub chain: ChainId,
    pub network: NetworkMode,
    pub derivation_path: String,
}

/// Derived public key and formatted chain address returned by `sigward-signer`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DerivePublicKeyResponse {
    pub chain: ChainId,
    pub curve: KeyCurve,
    pub derivation_path: String,
    pub public_key_hex: String,
    pub address: String,
}

/// Cryptographic approval attestation verified by `sigward-signer` before signing
/// high-value transactions.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalAttestation {
    pub transaction_id: Uuid,
    pub approver_key_id: String,
    pub decision: ApprovalDecision,
    pub approved_at: DateTime<Utc>,
    /// Signature over canonical transaction + approval payload using the approver's signing key.
    pub attestation_signature: String,
}

/// Request to sign an unsigned blockchain transaction inside `sigward-signer`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignTransactionRequest {
    pub request_id: Uuid,
    pub transaction_id: Uuid,
    pub seed_id: Uuid,
    pub chain: ChainId,
    pub network: NetworkMode,
    pub asset_id: String,
    /// Ordered derivation paths corresponding to signing inputs (single entry for account chains,
    /// per-input deposit paths for UTXO transactions).
    pub derivation_paths: Vec<String>,
    pub to_address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memo_tag: Option<String>,
    #[serde(with = "rust_decimal::serde::str")]
    pub amount: Decimal,
    #[serde(with = "rust_decimal::serde::str_option")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fee: Option<Decimal>,
    /// Hex-encoded chain-specific unsigned transaction payload (e.g. PSBT, RLP tx, Solana message).
    pub unsigned_payload_hex: String,
    /// Chain-specific signing context (UTXO input scripts/amounts, EVM chain_id, recent blockhash, etc.).
    #[serde(default)]
    pub signing_metadata: serde_json::Value,
    /// Verified approval attestations attached to this transaction.
    #[serde(default)]
    pub approvals: Vec<ApprovalAttestation>,
}

/// Signed transaction payload returned by `sigward-signer`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignTransactionResponse {
    pub request_id: Uuid,
    pub transaction_id: Uuid,
    /// Hex-encoded signed raw transaction ready for broadcast.
    pub signed_payload_hex: String,
    /// Individual signatures produced (useful for multi-input UTXO / multisig diagnostics).
    #[serde(default)]
    pub signatures_hex: Vec<String>,
    /// Deterministic transaction hash when known prior to broadcast.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_hash: Option<String>,
    pub signed_at: DateTime<Utc>,
}

/// Signer-enforced hard velocity and amount circuit breakers.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CircuitBreakerPolicy {
    pub enabled: bool,
    /// Maximum per-transaction limit per asset (asset_id -> decimal string amount).
    #[serde(default)]
    pub max_single_tx_per_asset: BTreeMap<String, String>,
    /// Maximum rolling hourly cumulative outflow per asset (asset_id -> decimal string amount).
    #[serde(default)]
    pub max_hourly_outflow_per_asset: BTreeMap<String, String>,
    /// Maximum rolling 24-hour cumulative outflow per asset (asset_id -> decimal string amount).
    #[serde(default)]
    pub max_daily_outflow_per_asset: BTreeMap<String, String>,
    /// Maximum signing operations permitted per minute across all chains.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_signatures_per_minute: Option<u32>,
    /// Minimum required valid approval attestations when an asset threshold is exceeded.
    #[serde(default)]
    pub min_attestations_above_threshold: u32,
    /// Per-asset threshold above which `min_attestations_above_threshold` is enforced by the signer.
    #[serde(default)]
    pub attestation_threshold_per_asset: BTreeMap<String, String>,
}

impl Default for CircuitBreakerPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            max_single_tx_per_asset: BTreeMap::new(),
            max_hourly_outflow_per_asset: BTreeMap::new(),
            max_daily_outflow_per_asset: BTreeMap::new(),
            max_signatures_per_minute: Some(60),
            min_attestations_above_threshold: 1,
            attestation_threshold_per_asset: BTreeMap::new(),
        }
    }
}

/// Signer runtime health and policy status.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignerStatusResponse {
    pub signer_version: String,
    pub seed_fingerprint: String,
    pub circuit_breaker_tripped: bool,
    pub loaded_seed_count: usize,
    pub uptime_seconds: u64,
}
