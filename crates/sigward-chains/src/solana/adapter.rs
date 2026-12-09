//! Solana [`ChainAdapter`] implementation for native `SOL` and SPL tokens.

use std::collections::HashMap;
use std::str::FromStr;
use std::sync::Arc;

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use chrono::Utc;
use rust_decimal::Decimal;
use serde_json::json;
use sigward_models::{AssetConfig, ChainId, FeeLevel, NetworkMode, SigwardError, SigwardResult};

use crate::solana::rpc::{SolanaRpcClient, SolanaRpcConfig};
use crate::solana::wire::{
    self, compute_budget_set_limit_instruction, compute_budget_set_price_instruction,
    create_associated_token_account_idempotent_instruction, decode_signed_transaction,
    get_associated_token_address, parse_blockhash, parse_solana_pubkey, parse_solana_signature,
    spl_transfer_checked_instruction, system_transfer_instruction, Message, Pubkey,
};
use crate::traits::{
    BuildTxRequest, ChainAdapter, ChainBalance, FeeEstimate, FeeEstimateRequest, OnChainTxState,
    SignedTx, TxBroadcastResult, TxStatusResult, UnsignedTx,
};

/// Base Solana transaction fee per Ed25519 signature (5,000 lamports = 0.000005 SOL).
pub const BASE_FEE_PER_SIGNATURE_LAMPORTS: u64 = 5_000;
/// Number of decimal places for native SOL (1 SOL = 10^9 lamports).
pub const SOL_DECIMALS: u32 = 9;
/// Default compute unit limit for a native SOL transfer (+ ComputeBudget instructions).
pub const DEFAULT_NATIVE_CU_LIMIT: u32 = 20_000;
/// Default compute unit limit for an SPL `TransferChecked` transfer (+ ComputeBudget instructions).
pub const DEFAULT_SPL_CU_LIMIT: u32 = 100_000;
/// Default fallback economy priority fee (micro-lamports / CU) when RPC history is empty.
pub const DEFAULT_ECONOMY_MICRO_LAMPORTS: u64 = 0;
/// Default fallback standard priority fee (micro-lamports / CU) when RPC history is empty.
pub const DEFAULT_STANDARD_MICRO_LAMPORTS: u64 = 1_000;
/// Default fallback priority fee (micro-lamports / CU) when RPC history is empty.
pub const DEFAULT_PRIORITY_MICRO_LAMPORTS: u64 = 10_000;

/// Configuration for [`SolanaAdapter`].
#[derive(Debug, Clone)]
pub struct SolanaAdapterConfig {
    pub rpc: SolanaRpcConfig,
    pub network: NetworkMode,
    /// Commitment level used for reads and preflight (`"confirmed"` or `"finalized"`).
    pub commitment: String,
    /// Passed to `sendTransaction.skipPreflight` (defaults to `false`).
    pub skip_preflight: bool,
    pub native_compute_unit_limit: u32,
    pub spl_compute_unit_limit: u32,
    /// Confirmation count reported when a transaction reaches `"finalized"` status.
    pub finalized_confirmations: u32,
}

impl SolanaAdapterConfig {
    pub fn new(rpc_url: impl Into<String>, network: NetworkMode) -> Self {
        Self {
            rpc: SolanaRpcConfig::new(rpc_url),
            network,
            commitment: "confirmed".to_string(),
            skip_preflight: false,
            native_compute_unit_limit: DEFAULT_NATIVE_CU_LIMIT,
            spl_compute_unit_limit: DEFAULT_SPL_CU_LIMIT,
            finalized_confirmations: ChainId::Solana.default_required_confirmations(),
        }
    }

    pub fn with_commitment(mut self, commitment: impl Into<String>) -> Self {
        self.commitment = commitment.into();
        self
    }

    pub fn with_skip_preflight(mut self, skip_preflight: bool) -> Self {
        self.skip_preflight = skip_preflight;
        self
    }

    pub fn with_compute_unit_limits(mut self, native: u32, spl: u32) -> Self {
        self.native_compute_unit_limit = native;
        self.spl_compute_unit_limit = spl;
        self
    }
}

/// Tiered priority fees in micro-lamports per compute unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PriorityFeeTiers {
    pub economy: u64,
    pub standard: u64,
    pub priority: u64,
}

impl PriorityFeeTiers {
    pub const fn for_level(&self, level: FeeLevel) -> u64 {
        match level {
            FeeLevel::Economy => self.economy,
            FeeLevel::Standard => self.standard,
            FeeLevel::Priority => self.priority,
        }
    }
}

/// Converts lamports (`u64`) to a normalized SOL [`Decimal`].
pub fn lamports_to_sol(lamports: u64) -> Decimal {
    let mut d = Decimal::from(lamports);
    d.set_scale(SOL_DECIMALS).ok();
    d.normalize()
}

/// Computes total transaction fee in lamports:
/// `5,000 * num_signatures + ceil(cu_limit * micro_lamports_per_cu / 1_000_000)`.
pub fn compute_total_fee_lamports(
    num_signatures: u64,
    cu_limit: u32,
    micro_lamports_per_cu: u64,
) -> u64 {
    let base = BASE_FEE_PER_SIGNATURE_LAMPORTS.saturating_mul(num_signatures);
    let priority_micro = u128::from(cu_limit).saturating_mul(u128::from(micro_lamports_per_cu));
    let priority_lamports = priority_micro.div_ceil(1_000_000);
    base.saturating_add(u64::try_from(priority_lamports).unwrap_or(u64::MAX))
}

/// Computes `(p25, p50, p90)` priority fee tiers in micro-lamports/CU from recent RPC samples.
pub fn compute_priority_fee_tiers(mut samples: Vec<u64>) -> PriorityFeeTiers {
    if samples.is_empty() {
        return PriorityFeeTiers {
            economy: DEFAULT_ECONOMY_MICRO_LAMPORTS,
            standard: DEFAULT_STANDARD_MICRO_LAMPORTS,
            priority: DEFAULT_PRIORITY_MICRO_LAMPORTS,
        };
    }

    samples.sort_unstable();
    let n = samples.len();
    let percentile = |p: usize| -> u64 {
        let idx = ((n - 1) * p) / 100;
        samples[idx]
    };

    PriorityFeeTiers {
        economy: percentile(25),
        standard: percentile(50),
        priority: percentile(90),
    }
}

/// Solana [`ChainAdapter`] supporting native `SOL` and SPL token transfers over JSON-RPC.
#[derive(Debug, Clone)]
pub struct SolanaAdapter {
    rpc: Arc<SolanaRpcClient>,
    config: SolanaAdapterConfig,
}

impl SolanaAdapter {
    pub fn new(config: SolanaAdapterConfig) -> SigwardResult<Self> {
        let rpc = Arc::new(SolanaRpcClient::new(config.rpc.clone())?);
        Ok(Self { rpc, config })
    }

    pub fn from_rpc_url(rpc_url: impl Into<String>, network: NetworkMode) -> SigwardResult<Self> {
        Self::new(SolanaAdapterConfig::new(rpc_url, network))
    }

    pub fn rpc(&self) -> &Arc<SolanaRpcClient> {
        &self.rpc
    }

    pub fn config(&self) -> &SolanaAdapterConfig {
        &self.config
    }

    /// Queries `getRecentPrioritizationFees` and returns `(economy, standard, priority)` tiers.
    pub async fn fetch_priority_fee_tiers(
        &self,
        addresses: &[String],
    ) -> SigwardResult<PriorityFeeTiers> {
        let entries = self.rpc.get_recent_prioritization_fees(addresses).await?;
        let samples = entries.into_iter().map(|e| e.prioritization_fee).collect();
        Ok(compute_priority_fee_tiers(samples))
    }

    fn ensure_solana_asset(asset: &AssetConfig) -> SigwardResult<()> {
        if asset.chain != ChainId::Solana {
            return Err(SigwardError::AssetNotSupported(format!(
                "asset {} belongs to chain {}, expected solana",
                asset.asset_id, asset.chain
            )));
        }
        Ok(())
    }

    fn compute_unit_limit_for_asset(&self, asset: &AssetConfig) -> u32 {
        if asset.is_native() {
            self.config.native_compute_unit_limit
        } else {
            self.config.spl_compute_unit_limit
        }
    }
}

#[async_trait]
impl ChainAdapter for SolanaAdapter {
    fn chain_id(&self) -> ChainId {
        ChainId::Solana
    }

    fn network(&self) -> NetworkMode {
        self.config.network
    }

    fn validate_address(&self, address: &str) -> bool {
        wire::validate_solana_address(address)
    }

    async fn get_balance(&self, address: &str, asset: &AssetConfig) -> SigwardResult<ChainBalance> {
        Self::ensure_solana_asset(asset)?;
        parse_solana_pubkey(address)?;

        if asset.is_native() {
            let lamports = self
                .rpc
                .get_balance(address, &self.config.commitment)
                .await?;
            let atomic = u128::from(lamports);
            return Ok(ChainBalance {
                chain: ChainId::Solana,
                asset_id: asset.asset_id.clone(),
                address: address.to_string(),
                confirmed: asset.from_atomic(atomic),
                unconfirmed: Decimal::ZERO,
                atomic_confirmed: atomic,
            });
        }

        let mint = asset.contract_address.as_deref().ok_or_else(|| {
            SigwardError::Configuration(format!(
                "SPL asset {} missing contract_address (mint)",
                asset.asset_id
            ))
        })?;
        parse_solana_pubkey(mint)?;

        let accounts = self
            .rpc
            .get_token_accounts_by_owner(address, mint, &self.config.commitment)
            .await?;

        let mut total_atomic: u128 = 0;
        for entry in accounts {
            let amount_str = &entry.account.data.parsed.info.token_amount.amount;
            let amt = amount_str.parse::<u128>().map_err(|e| {
                SigwardError::Rpc(format!(
                    "invalid SPL tokenAmount '{amount_str}' for {}: {e}",
                    entry.pubkey
                ))
            })?;
            total_atomic = total_atomic.saturating_add(amt);
        }

        Ok(ChainBalance {
            chain: ChainId::Solana,
            asset_id: asset.asset_id.clone(),
            address: address.to_string(),
            confirmed: asset.from_atomic(total_atomic),
            unconfirmed: Decimal::ZERO,
            atomic_confirmed: total_atomic,
        })
    }

    async fn estimate_fee(&self, req: &FeeEstimateRequest) -> SigwardResult<FeeEstimate> {
        Self::ensure_solana_asset(&req.asset)?;
        parse_solana_pubkey(&req.to_address)?;
        if let Some(from) = &req.from_address {
            parse_solana_pubkey(from)?;
        }

        let mut lock_accounts = Vec::new();
        if let Some(from) = &req.from_address {
            lock_accounts.push(from.clone());
        }
        lock_accounts.push(req.to_address.clone());
        if let Some(mint) = &req.asset.contract_address {
            parse_solana_pubkey(mint)?;
            lock_accounts.push(mint.clone());
        }

        let tiers = self.fetch_priority_fee_tiers(&lock_accounts).await?;
        let cu_limit = self.compute_unit_limit_for_asset(&req.asset);
        let num_sigs = 1u64;

        let economy_lamports = compute_total_fee_lamports(num_sigs, cu_limit, tiers.economy);
        let standard_lamports = compute_total_fee_lamports(num_sigs, cu_limit, tiers.standard);
        let priority_lamports = compute_total_fee_lamports(num_sigs, cu_limit, tiers.priority);
        let selected_micro = tiers.for_level(req.fee_level);

        Ok(FeeEstimate {
            chain: ChainId::Solana,
            fee_asset_id: req.asset.fee_asset_id.clone(),
            economy: lamports_to_sol(economy_lamports),
            standard: lamports_to_sol(standard_lamports),
            priority: lamports_to_sol(priority_lamports),
            unit_price: Some(format!("{selected_micro} microlamports/CU")),
            gas_limit: Some(u64::from(cu_limit)),
        })
    }

    async fn build_unsigned_tx(&self, req: &BuildTxRequest) -> SigwardResult<UnsignedTx> {
        Self::ensure_solana_asset(&req.asset)?;

        let from_pk = parse_solana_pubkey(&req.from_address)?;
        let to_pk = parse_solana_pubkey(&req.to_address)?;

        if req.from_derivation_path.trim().is_empty() {
            return Err(SigwardError::Validation(
                "from_derivation_path cannot be empty".to_string(),
            ));
        }

        let atomic_u128 = req.asset.to_atomic(req.amount)?;
        if atomic_u128 == 0 {
            return Err(SigwardError::Validation(
                "transfer amount must be greater than zero".to_string(),
            ));
        }
        let amount_atomic = u64::try_from(atomic_u128).map_err(|_| {
            SigwardError::Validation(format!(
                "transfer amount {atomic_u128} exceeds u64 max for Solana"
            ))
        })?;

        // Optional fee-payer sponsorship via metadata (`fee_payer_address` + `fee_payer_derivation_path`).
        let (fee_payer_pk, fee_payer_path) = match req
            .metadata
            .get("fee_payer_address")
            .and_then(|v| v.as_str())
        {
            Some(payer_str) => {
                let payer_pk = parse_solana_pubkey(payer_str)?;
                let payer_path = req
                    .metadata
                    .get("fee_payer_derivation_path")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| {
                        SigwardError::Validation(
                            "fee_payer_derivation_path is required when fee_payer_address is set"
                                .to_string(),
                        )
                    })?
                    .to_string();
                (payer_pk, payer_path)
            }
            None => (from_pk, req.from_derivation_path.clone()),
        };

        // Recent blockhash: allow deterministic override via `req.metadata["recent_blockhash"]`.
        let blockhash_override = req
            .metadata
            .get("recent_blockhash")
            .and_then(|v| v.as_str())
            .map(ToString::to_string);

        let recent_blockhash_str = match &blockhash_override {
            Some(bh) => bh.clone(),
            None => {
                self.rpc
                    .get_latest_blockhash(&self.config.commitment)
                    .await?
                    .blockhash
            }
        };
        let recent_blockhash = parse_blockhash(&recent_blockhash_str)?;

        let cu_limit = req
            .metadata
            .get("compute_unit_limit")
            .and_then(|v| v.as_u64())
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or_else(|| self.compute_unit_limit_for_asset(&req.asset));

        let micro_lamports_per_cu = match req
            .metadata
            .get("priority_fee_micro_lamports")
            .and_then(|v| v.as_u64())
        {
            Some(explicit) => explicit,
            None if blockhash_override.is_some() => {
                // Deterministic mode without live RPC fee lookup.
                PriorityFeeTiers {
                    economy: DEFAULT_ECONOMY_MICRO_LAMPORTS,
                    standard: DEFAULT_STANDARD_MICRO_LAMPORTS,
                    priority: DEFAULT_PRIORITY_MICRO_LAMPORTS,
                }
                .for_level(req.fee_level)
            }
            None => {
                let mut accounts = vec![req.from_address.clone(), req.to_address.clone()];
                if let Some(mint) = &req.asset.contract_address {
                    accounts.push(mint.clone());
                }
                let tiers = self.fetch_priority_fee_tiers(&accounts).await?;
                tiers.for_level(req.fee_level)
            }
        };

        let mut instructions = Vec::new();
        instructions.push(compute_budget_set_limit_instruction(cu_limit));
        if micro_lamports_per_cu > 0 {
            instructions.push(compute_budget_set_price_instruction(micro_lamports_per_cu));
        }

        let mut tx_meta = serde_json::Map::new();
        tx_meta.insert("recent_blockhash".to_string(), json!(recent_blockhash_str));
        tx_meta.insert("fee_payer".to_string(), json!(fee_payer_pk.to_base58()));
        tx_meta.insert("compute_unit_limit".to_string(), json!(cu_limit));
        tx_meta.insert(
            "priority_fee_micro_lamports".to_string(),
            json!(micro_lamports_per_cu),
        );

        if req.asset.is_native() {
            instructions.push(system_transfer_instruction(&from_pk, &to_pk, amount_atomic));
        } else {
            let mint_str = req.asset.contract_address.as_deref().ok_or_else(|| {
                SigwardError::Configuration(format!(
                    "SPL asset {} missing contract_address (mint)",
                    req.asset.asset_id
                ))
            })?;
            let mint_pk = Pubkey::from_str(mint_str)?;

            let source_ata = match req
                .metadata
                .get("source_token_account")
                .and_then(|v| v.as_str())
            {
                Some(override_ata) => parse_solana_pubkey(override_ata)?,
                None => get_associated_token_address(&from_pk, &mint_pk)?,
            };
            let dest_ata = match req
                .metadata
                .get("dest_token_account")
                .and_then(|v| v.as_str())
            {
                Some(override_ata) => parse_solana_pubkey(override_ata)?,
                None => get_associated_token_address(&to_pk, &mint_pk)?,
            };

            if req
                .metadata
                .get("create_dest_ata")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            {
                instructions.push(create_associated_token_account_idempotent_instruction(
                    &fee_payer_pk,
                    &to_pk,
                    &mint_pk,
                )?);
            }

            instructions.push(spl_transfer_checked_instruction(
                &source_ata,
                &mint_pk,
                &dest_ata,
                &from_pk,
                amount_atomic,
                req.asset.decimals,
            ));

            tx_meta.insert("mint".to_string(), json!(mint_pk.to_base58()));
            tx_meta.insert("source_ata".to_string(), json!(source_ata.to_base58()));
            tx_meta.insert("dest_ata".to_string(), json!(dest_ata.to_base58()));
        }

        let message = Message::compile(&instructions, &fee_payer_pk, recent_blockhash)?;

        // Map signer pubkeys to derivation paths in exact message required-signer order.
        let mut path_by_pubkey: HashMap<Pubkey, String> = HashMap::new();
        path_by_pubkey.insert(fee_payer_pk, fee_payer_path);
        path_by_pubkey.insert(from_pk, req.from_derivation_path.clone());

        let mut derivation_paths =
            Vec::with_capacity(usize::from(message.header.num_required_signatures));
        for signer_pk in message.signer_keys() {
            let path = path_by_pubkey.get(signer_pk).cloned().ok_or_else(|| {
                SigwardError::Internal(format!(
                    "missing derivation path for required signer {signer_pk}"
                ))
            })?;
            derivation_paths.push(path);
        }

        let num_sigs = u64::from(message.header.num_required_signatures);
        let fee_lamports = compute_total_fee_lamports(num_sigs, cu_limit, micro_lamports_per_cu);
        let unsigned_payload = message.serialize();

        tx_meta.insert(
            "num_required_signatures".to_string(),
            json!(message.header.num_required_signatures),
        );

        Ok(UnsignedTx {
            chain: ChainId::Solana,
            asset_id: req.asset.asset_id.clone(),
            unsigned_payload,
            derivation_paths,
            estimated_fee: lamports_to_sol(fee_lamports),
            fee_asset_id: req.asset.fee_asset_id.clone(),
            metadata: serde_json::Value::Object(tx_meta),
        })
    }

    async fn broadcast_tx(&self, signed: &SignedTx) -> SigwardResult<TxBroadcastResult> {
        if signed.chain != ChainId::Solana {
            return Err(SigwardError::ChainNotSupported(format!(
                "SolanaAdapter cannot broadcast transaction for chain {}",
                signed.chain
            )));
        }
        if signed.signed_payload.is_empty() {
            return Err(SigwardError::BroadcastFailed(
                "signed Solana transaction payload is empty".to_string(),
            ));
        }

        // Validate canonical wire structure (`compact_u16(num_sigs) || sigs || message`) prior to RPC.
        let decoded = decode_signed_transaction(&signed.signed_payload).map_err(|e| {
            SigwardError::BroadcastFailed(format!("malformed signed Solana transaction: {e}"))
        })?;
        let expected_sig = decoded.tx_hash()?;

        let encoded_b64 = BASE64_STANDARD.encode(&signed.signed_payload);
        let rpc_sig = self
            .rpc
            .send_transaction(
                &encoded_b64,
                self.config.skip_preflight,
                &self.config.commitment,
            )
            .await?;

        Ok(TxBroadcastResult {
            chain: ChainId::Solana,
            tx_hash: if rpc_sig.is_empty() {
                expected_sig
            } else {
                rpc_sig.clone()
            },
            accepted_at: Utc::now(),
            raw_response: Some(json!({ "signature": rpc_sig })),
        })
    }

    async fn get_tx_status(&self, tx_hash: &str) -> SigwardResult<TxStatusResult> {
        parse_solana_signature(tx_hash)?;

        let statuses = self
            .rpc
            .get_signature_statuses(&[tx_hash.to_string()], true)
            .await?;

        let entry = statuses.into_iter().next().flatten();
        match entry {
            None => Ok(TxStatusResult {
                chain: ChainId::Solana,
                tx_hash: tx_hash.to_string(),
                state: OnChainTxState::Unknown,
                confirmations: 0,
                block_height: None,
                block_hash: None,
                fee_paid: None,
                failure_reason: None,
            }),
            Some(status) => {
                if let Some(err) = status.err {
                    return Ok(TxStatusResult {
                        chain: ChainId::Solana,
                        tx_hash: tx_hash.to_string(),
                        state: OnChainTxState::Failed,
                        confirmations: status
                            .confirmations
                            .map(|c| u32::try_from(c).unwrap_or(u32::MAX))
                            .unwrap_or(0),
                        block_height: Some(status.slot),
                        block_hash: None,
                        fee_paid: None,
                        failure_reason: Some(err.to_string()),
                    });
                }

                let (state, confirmations) = match status.confirmation_status.as_deref() {
                    Some("finalized") => (
                        OnChainTxState::Confirmed,
                        status
                            .confirmations
                            .map(|c| {
                                u32::try_from(c).unwrap_or(self.config.finalized_confirmations)
                            })
                            .unwrap_or(self.config.finalized_confirmations),
                    ),
                    Some("confirmed") => {
                        let confs = status
                            .confirmations
                            .map(|c| u32::try_from(c).unwrap_or(u32::MAX))
                            .unwrap_or(1);
                        if confs >= self.config.finalized_confirmations {
                            (OnChainTxState::Confirmed, confs)
                        } else {
                            (OnChainTxState::Confirming, confs)
                        }
                    }
                    Some("processed") => (
                        OnChainTxState::Pending,
                        status
                            .confirmations
                            .map(|c| u32::try_from(c).unwrap_or(0))
                            .unwrap_or(0),
                    ),
                    _ => (OnChainTxState::Pending, 0),
                };

                Ok(TxStatusResult {
                    chain: ChainId::Solana,
                    tx_hash: tx_hash.to_string(),
                    state,
                    confirmations,
                    block_height: Some(status.slot),
                    block_hash: None,
                    fee_paid: None,
                    failure_reason: None,
                })
            }
        }
    }

    async fn get_latest_block_height(&self) -> SigwardResult<u64> {
        self.rpc.get_slot(&self.config.commitment).await
    }
}
