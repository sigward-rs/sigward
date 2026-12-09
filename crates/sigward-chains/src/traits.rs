//! FROZEN shared chain trait surface for Sigward.
//!
//! All 6 chain family modules (`utxo`, `evm`, `solana`, `tron`, `ton`, `xrpl`)
//! implement these traits independently and register themselves into [`ChainRegistry`].

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use sigward_models::{AssetConfig, ChainId, FeeLevel, NetworkMode, SigwardError, SigwardResult};

// ---------------------------------------------------------------------------
// Core Transfer, Balance, Fee, Status, Monitor & Sweep Data Types
// ---------------------------------------------------------------------------

/// Spendable UTXO input supplied when building UTXO-family transactions.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UtxoInput {
    pub tx_hash: String,
    pub vout: u32,
    pub address: String,
    pub derivation_path: String,
    pub script_pubkey: String,
    pub amount_satoshis: u64,
}

/// Parameters for estimating transaction network fees.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeeEstimateRequest {
    pub asset: AssetConfig,
    pub from_address: Option<String>,
    pub to_address: String,
    #[serde(with = "rust_decimal::serde::str")]
    pub amount: Decimal,
    pub fee_level: FeeLevel,
}

/// Tiered fee quote returned by a [`ChainAdapter`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeeEstimate {
    pub chain: ChainId,
    pub fee_asset_id: String,
    #[serde(with = "rust_decimal::serde::str")]
    pub economy: Decimal,
    #[serde(with = "rust_decimal::serde::str")]
    pub standard: Decimal,
    #[serde(with = "rust_decimal::serde::str")]
    pub priority: Decimal,
    /// Optional chain-specific unit price string (e.g. sat/vB, gwei, microlamports/CU).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit_price: Option<String>,
    /// Optional gas / compute unit limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gas_limit: Option<u64>,
}

impl FeeEstimate {
    pub fn for_level(&self, level: FeeLevel) -> Decimal {
        match level {
            FeeLevel::Economy => self.economy,
            FeeLevel::Standard => self.standard,
            FeeLevel::Priority => self.priority,
        }
    }
}

/// Parameters for constructing an unsigned chain transaction.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BuildTxRequest {
    pub asset: AssetConfig,
    pub from_address: String,
    pub from_derivation_path: String,
    pub to_address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memo_tag: Option<String>,
    #[serde(with = "rust_decimal::serde::str")]
    pub amount: Decimal,
    pub fee_level: FeeLevel,
    /// Optional reserved nonce/sequence number (used by EVM, TON, XRPL).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<u64>,
    /// Locked UTXOs to spend (used by UTXO chains).
    #[serde(default)]
    pub utxos: Vec<UtxoInput>,
    /// Optional change address (used by UTXO chains).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change_address: Option<String>,
    /// Optional chain-specific overrides.
    #[serde(default)]
    pub metadata: serde_json::Value,
}

/// Chain-specific unsigned transaction ready to be sent to `sigward-signer`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnsignedTx {
    pub chain: ChainId,
    pub asset_id: String,
    /// Raw unsigned payload bytes (e.g. PSBT, RLP-encoded EIP-1559 tx, Solana message, TRON tx JSON/proto, TON BoC, XRPL tx JSON).
    pub unsigned_payload: Vec<u8>,
    /// Ordered derivation paths needed to sign this payload.
    pub derivation_paths: Vec<String>,
    #[serde(with = "rust_decimal::serde::str")]
    pub estimated_fee: Decimal,
    pub fee_asset_id: String,
    /// Chain-specific signing metadata forwarded to `sigward-signer`.
    #[serde(default)]
    pub metadata: serde_json::Value,
}

/// Signed transaction payload returned by `sigward-signer` and ready for broadcast.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedTx {
    pub chain: ChainId,
    pub signed_payload: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_hash: Option<String>,
    #[serde(default)]
    pub metadata: serde_json::Value,
}

/// Broadcast confirmation returned by a chain RPC node.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TxBroadcastResult {
    pub chain: ChainId,
    pub tx_hash: String,
    pub accepted_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_response: Option<serde_json::Value>,
}

/// On-chain balance snapshot for a single `(address, asset)`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainBalance {
    pub chain: ChainId,
    pub asset_id: String,
    pub address: String,
    #[serde(with = "rust_decimal::serde::str")]
    pub confirmed: Decimal,
    #[serde(with = "rust_decimal::serde::str")]
    pub unconfirmed: Decimal,
    pub atomic_confirmed: u128,
}

/// Canonical on-chain confirmation status for a broadcast transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OnChainTxState {
    Unknown,
    Pending,
    Confirming,
    Confirmed,
    Failed,
    Dropped,
}

/// Result of querying a transaction's on-chain status.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TxStatusResult {
    pub chain: ChainId,
    pub tx_hash: String,
    pub state: OnChainTxState,
    pub confirmations: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_height: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_hash: Option<String>,
    #[serde(with = "rust_decimal::serde::str_option")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fee_paid: Option<Decimal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_reason: Option<String>,
}

/// Deposit address watched by a [`ChainMonitor`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchedAddress {
    pub address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memo_tag: Option<String>,
    pub asset_id: String,
    pub derivation_path: String,
}

/// Persistent block cursor passed to and returned from [`ChainMonitor::poll_deposits`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncCursor {
    pub last_block_height: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_block_hash: Option<String>,
}

/// Incoming deposit discovered on-chain by a [`ChainMonitor`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ObservedDeposit {
    pub chain: ChainId,
    pub asset_id: String,
    pub tx_hash: String,
    /// Output index (`vout`) for UTXO deposits or log index for token transfers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_index: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_address: Option<String>,
    pub to_address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memo_tag: Option<String>,
    #[serde(with = "rust_decimal::serde::str")]
    pub amount: Decimal,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amount_atomic: Option<u128>,
    /// Populated for UTXO deposits so future spends have exact scriptPubKey bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub script_pubkey: Option<String>,
    pub confirmations: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_height: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_hash: Option<String>,
    pub observed_at: DateTime<Utc>,
}

/// Batch result from a single [`ChainMonitor::poll_deposits`] iteration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MonitorPollResult {
    pub deposits: Vec<ObservedDeposit>,
    pub new_cursor: SyncCursor,
}

/// Deposit address candidate to sweep into the omnibus/hot wallet.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SweepSource {
    pub address: String,
    pub derivation_path: String,
    #[serde(with = "rust_decimal::serde::str")]
    pub balance: Decimal,
    #[serde(default)]
    pub utxos: Vec<UtxoInput>,
}

/// Request passed to [`ChainSweeper::plan_sweep`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SweepRequest {
    pub asset: AssetConfig,
    pub fee_asset: AssetConfig,
    pub sources: Vec<SweepSource>,
    pub omnibus_address: String,
    pub fee_level: FeeLevel,
}

/// Indicates that a token deposit address needs native gas funding before sweeping.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GasFundingRequirement {
    pub target_address: String,
    pub fee_asset_id: String,
    #[serde(with = "rust_decimal::serde::str")]
    pub required_amount: Decimal,
}

/// Actionable sweep plan produced by a [`ChainSweeper`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SweepPlan {
    pub chain: ChainId,
    pub asset_id: String,
    pub source_addresses: Vec<String>,
    pub dest_address: String,
    #[serde(with = "rust_decimal::serde::str")]
    pub total_amount: Decimal,
    #[serde(with = "rust_decimal::serde::str")]
    pub estimated_fee: Decimal,
    pub fee_asset_id: String,
    /// When set, the monitor must fund gas to the deposit address first before signing/sweeping.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub needs_gas_funding: Option<GasFundingRequirement>,
    /// Populated when the sweep can be signed and broadcast immediately.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unsigned_tx: Option<UnsignedTx>,
}

// ---------------------------------------------------------------------------
// Frozen Chain Traits
// ---------------------------------------------------------------------------

/// Primary RPC & transaction-building interface implemented by every supported chain.
#[async_trait]
pub trait ChainAdapter: Send + Sync {
    fn chain_id(&self) -> ChainId;

    fn network(&self) -> NetworkMode;

    /// Validates chain-specific address syntax and checksum (if applicable).
    fn validate_address(&self, address: &str) -> bool;

    /// Fetches confirmed and unconfirmed on-chain balances for `(address, asset)`.
    async fn get_balance(&self, address: &str, asset: &AssetConfig) -> SigwardResult<ChainBalance>;

    /// Estimates tiered network fees for a transfer.
    async fn estimate_fee(&self, req: &FeeEstimateRequest) -> SigwardResult<FeeEstimate>;

    /// Constructs an unsigned transaction payload suitable for `sigward-signer`.
    async fn build_unsigned_tx(&self, req: &BuildTxRequest) -> SigwardResult<UnsignedTx>;

    /// Broadcasts a signed transaction payload to the blockchain network.
    async fn broadcast_tx(&self, signed: &SignedTx) -> SigwardResult<TxBroadcastResult>;

    /// Queries confirmation count and execution state for a transaction hash.
    async fn get_tx_status(&self, tx_hash: &str) -> SigwardResult<TxStatusResult>;

    /// Returns the latest finalized/head block height from the chain node.
    async fn get_latest_block_height(&self) -> SigwardResult<u64>;
}

/// Deposit discovery and confirmation tracking interface implemented per chain.
#[async_trait]
pub trait ChainMonitor: Send + Sync {
    fn chain_id(&self) -> ChainId;

    /// Scans for new deposits to `watched_addresses` starting from `cursor`.
    async fn poll_deposits(
        &self,
        watched_addresses: &[WatchedAddress],
        cursor: Option<&SyncCursor>,
    ) -> SigwardResult<MonitorPollResult>;

    /// Queries confirmation status for an in-flight deposit or withdrawal hash.
    async fn get_tx_status(&self, tx_hash: &str) -> SigwardResult<TxStatusResult>;
}

/// Deposit consolidation & omnibus sweeping planner implemented per chain.
#[async_trait]
pub trait ChainSweeper: Send + Sync {
    fn chain_id(&self) -> ChainId;

    /// Evaluates deposit sources and returns `Ok(Some(SweepPlan))` if a sweep or gas funding
    /// action should be executed, or `Ok(None)` if balances are below sweep thresholds.
    async fn plan_sweep(&self, req: &SweepRequest) -> SigwardResult<Option<SweepPlan>>;
}

// ---------------------------------------------------------------------------
// Chain Registry
// ---------------------------------------------------------------------------

/// Runtime registry mapping [`ChainId`] to its configured adapter, monitor, and sweeper.
#[derive(Default)]
pub struct ChainRegistry {
    adapters: HashMap<ChainId, Arc<dyn ChainAdapter>>,
    monitors: HashMap<ChainId, Arc<dyn ChainMonitor>>,
    sweepers: HashMap<ChainId, Arc<dyn ChainSweeper>>,
}

impl ChainRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_adapter(&mut self, adapter: Arc<dyn ChainAdapter>) -> &mut Self {
        self.adapters.insert(adapter.chain_id(), adapter);
        self
    }

    pub fn register_monitor(&mut self, monitor: Arc<dyn ChainMonitor>) -> &mut Self {
        self.monitors.insert(monitor.chain_id(), monitor);
        self
    }

    pub fn register_sweeper(&mut self, sweeper: Arc<dyn ChainSweeper>) -> &mut Self {
        self.sweepers.insert(sweeper.chain_id(), sweeper);
        self
    }

    pub fn adapter(&self, chain: ChainId) -> SigwardResult<Arc<dyn ChainAdapter>> {
        self.adapters
            .get(&chain)
            .cloned()
            .ok_or_else(|| SigwardError::ChainNotSupported(chain.to_string()))
    }

    pub fn monitor(&self, chain: ChainId) -> SigwardResult<Arc<dyn ChainMonitor>> {
        self.monitors
            .get(&chain)
            .cloned()
            .ok_or_else(|| SigwardError::ChainNotSupported(chain.to_string()))
    }

    pub fn sweeper(&self, chain: ChainId) -> SigwardResult<Arc<dyn ChainSweeper>> {
        self.sweepers
            .get(&chain)
            .cloned()
            .ok_or_else(|| SigwardError::ChainNotSupported(chain.to_string()))
    }

    pub fn supported_chains(&self) -> Vec<ChainId> {
        let mut chains: Vec<ChainId> = self.adapters.keys().copied().collect();
        chains.sort();
        chains
    }

    pub fn adapters(&self) -> &HashMap<ChainId, Arc<dyn ChainAdapter>> {
        &self.adapters
    }

    pub fn monitors(&self) -> &HashMap<ChainId, Arc<dyn ChainMonitor>> {
        &self.monitors
    }

    pub fn sweepers(&self) -> &HashMap<ChainId, Arc<dyn ChainSweeper>> {
        &self.sweepers
    }
}
