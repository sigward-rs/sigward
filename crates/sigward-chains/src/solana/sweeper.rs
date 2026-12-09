//! Solana [`ChainSweeper`] implementation using native **fee-payer sponsored sweeping**.
//!
//! Because Solana natively decouples the transaction fee payer (signer #0) from the
//! transfer authority (signer #1..N), captive `SOL` and SPL token deposit addresses can be
//! swept 100% into the omnibus wallet in a single atomic transaction with **zero gas-funding hop**
//! (`needs_gas_funding: None`).

use std::collections::{HashMap, HashSet};
use std::str::FromStr;
use std::sync::Arc;

use async_trait::async_trait;
use serde_json::json;
use sigward_models::{ChainId, SigwardError, SigwardResult};

use crate::solana::adapter::{compute_total_fee_lamports, lamports_to_sol, SolanaAdapter};
use crate::solana::wire::{
    compute_budget_set_limit_instruction, compute_budget_set_price_instruction,
    create_associated_token_account_idempotent_instruction, get_associated_token_address,
    parse_blockhash, parse_solana_pubkey, spl_transfer_checked_instruction,
    system_transfer_instruction, Message, Pubkey,
};
use crate::traits::{ChainSweeper, SweepPlan, SweepRequest, SweepSource, UnsignedTx};

/// Maximum Solana compute unit ceiling per transaction.
const MAX_SOLANA_COMPUTE_UNITS: u32 = 1_400_000;
/// Safe default batch size so multi-source sponsored sweeps fit comfortably inside Solana's 1,232-byte packet MTU.
pub const DEFAULT_MAX_SWEEP_SOURCES_PER_TX: usize = 8;

/// Configuration for [`SolanaSweeper`].
#[derive(Debug, Clone)]
pub struct SolanaSweeperConfig {
    /// Omnibus or gas-reserve Solana account that pays the transaction fee (signer #0).
    pub fee_payer_address: String,
    /// Derivation path of `fee_payer_address` (placed at index 0 of `UnsignedTx.derivation_paths`).
    pub fee_payer_derivation_path: String,
    /// Optional lamport reserve kept on native `SOL` deposit accounts (defaults to `0` to sweep 100%).
    pub rent_exempt_reserve_lamports: u64,
    /// Maximum number of captive deposit sources swept in a single Solana transaction.
    pub max_sources_per_tx: usize,
    /// When `true`, prepends an idempotent ATA creation instruction for the omnibus destination on SPL sweeps.
    pub create_omnibus_ata_if_needed: bool,
}

impl SolanaSweeperConfig {
    pub fn new(
        fee_payer_address: impl Into<String>,
        fee_payer_derivation_path: impl Into<String>,
    ) -> Self {
        Self {
            fee_payer_address: fee_payer_address.into(),
            fee_payer_derivation_path: fee_payer_derivation_path.into(),
            rent_exempt_reserve_lamports: 0,
            max_sources_per_tx: DEFAULT_MAX_SWEEP_SOURCES_PER_TX,
            create_omnibus_ata_if_needed: false,
        }
    }

    pub fn with_rent_exempt_reserve_lamports(mut self, lamports: u64) -> Self {
        self.rent_exempt_reserve_lamports = lamports;
        self
    }

    pub fn with_max_sources_per_tx(mut self, max_sources: usize) -> Self {
        self.max_sources_per_tx = max_sources.max(1);
        self
    }

    pub fn with_create_omnibus_ata_if_needed(mut self, create: bool) -> Self {
        self.create_omnibus_ata_if_needed = create;
        self
    }
}

/// Fee-payer sponsored [`ChainSweeper`] for native `SOL` and SPL tokens.
#[derive(Debug, Clone)]
pub struct SolanaSweeper {
    adapter: Arc<SolanaAdapter>,
    config: SolanaSweeperConfig,
}

impl SolanaSweeper {
    pub fn new(adapter: Arc<SolanaAdapter>, config: SolanaSweeperConfig) -> SigwardResult<Self> {
        parse_solana_pubkey(&config.fee_payer_address)?;
        if config.fee_payer_derivation_path.trim().is_empty() {
            return Err(SigwardError::Configuration(
                "SolanaSweeper fee_payer_derivation_path cannot be empty".to_string(),
            ));
        }
        Ok(Self { adapter, config })
    }

    pub fn config(&self) -> &SolanaSweeperConfig {
        &self.config
    }
}

#[async_trait]
impl ChainSweeper for SolanaSweeper {
    fn chain_id(&self) -> ChainId {
        ChainId::Solana
    }

    async fn plan_sweep(&self, req: &SweepRequest) -> SigwardResult<Option<SweepPlan>> {
        if req.asset.chain != ChainId::Solana {
            return Err(SigwardError::AssetNotSupported(format!(
                "SolanaSweeper cannot sweep asset {} on chain {}",
                req.asset.asset_id, req.asset.chain
            )));
        }
        if req.fee_asset.chain != ChainId::Solana {
            return Err(SigwardError::AssetNotSupported(format!(
                "SolanaSweeper fee asset {} belongs to chain {}",
                req.fee_asset.asset_id, req.fee_asset.chain
            )));
        }

        let omnibus_pk = parse_solana_pubkey(&req.omnibus_address)?;
        let fee_payer_pk = parse_solana_pubkey(&self.config.fee_payer_address)?;

        // Collect eligible sweep sources respecting `asset.min_sweep` and optional rent reserve.
        let mut eligible: Vec<(&SweepSource, Pubkey, u64)> = Vec::new();
        let mut seen_sources: HashSet<Pubkey> = HashSet::new();

        for source in &req.sources {
            if eligible.len() >= self.config.max_sources_per_tx {
                break;
            }
            let source_pk = parse_solana_pubkey(&source.address)?;
            if source_pk == omnibus_pk {
                continue;
            }
            if !seen_sources.insert(source_pk) {
                continue;
            }
            if source.derivation_path.trim().is_empty() {
                return Err(SigwardError::Validation(format!(
                    "sweep source {} has empty derivation_path",
                    source.address
                )));
            }

            let atomic = req.asset.to_atomic(source.balance)?;
            let sweepable_atomic = if req.asset.is_native() {
                atomic.saturating_sub(u128::from(self.config.rent_exempt_reserve_lamports))
            } else {
                atomic
            };

            if sweepable_atomic == 0 {
                continue;
            }
            let sweepable_dec = req.asset.from_atomic(sweepable_atomic);
            if sweepable_dec < req.asset.min_sweep {
                continue;
            }

            let sweepable_u64 = u64::try_from(sweepable_atomic).map_err(|_| {
                SigwardError::Validation(format!(
                    "sweep amount {sweepable_atomic} exceeds u64 max for {}",
                    source.address
                ))
            })?;

            eligible.push((source, source_pk, sweepable_u64));
        }

        if eligible.is_empty() {
            return Ok(None);
        }

        let commitment = self.adapter.config().commitment.as_str();
        let latest_bh = self.adapter.rpc().get_latest_blockhash(commitment).await?;
        let recent_blockhash = parse_blockhash(&latest_bh.blockhash)?;

        let mut lock_accounts = vec![
            self.config.fee_payer_address.clone(),
            req.omnibus_address.clone(),
        ];
        for (src, _, _) in &eligible {
            lock_accounts.push(src.address.clone());
        }
        if let Some(mint) = &req.asset.contract_address {
            parse_solana_pubkey(mint)?;
            lock_accounts.push(mint.clone());
        }

        let tiers = self
            .adapter
            .fetch_priority_fee_tiers(&lock_accounts)
            .await?;
        let micro_lamports_per_cu = tiers.for_level(req.fee_level);

        let per_transfer_cu = if req.asset.is_native() {
            self.adapter.config().native_compute_unit_limit
        } else {
            self.adapter.config().spl_compute_unit_limit
        };
        let cu_limit = per_transfer_cu
            .saturating_mul(eligible.len() as u32)
            .min(MAX_SOLANA_COMPUTE_UNITS);

        let mut instructions = Vec::with_capacity(eligible.len() + 3);
        instructions.push(compute_budget_set_limit_instruction(cu_limit));
        if micro_lamports_per_cu > 0 {
            instructions.push(compute_budget_set_price_instruction(micro_lamports_per_cu));
        }

        let mut total_atomic: u128 = 0;
        let mut source_addresses = Vec::with_capacity(eligible.len());
        let mut path_by_pubkey: HashMap<Pubkey, String> = HashMap::new();
        path_by_pubkey.insert(fee_payer_pk, self.config.fee_payer_derivation_path.clone());

        let mut tx_meta = serde_json::Map::new();
        tx_meta.insert("sponsored_sweep".to_string(), json!(true));
        tx_meta.insert("recent_blockhash".to_string(), json!(latest_bh.blockhash));
        tx_meta.insert("fee_payer".to_string(), json!(fee_payer_pk.to_base58()));
        tx_meta.insert("compute_unit_limit".to_string(), json!(cu_limit));
        tx_meta.insert(
            "priority_fee_micro_lamports".to_string(),
            json!(micro_lamports_per_cu),
        );

        if req.asset.is_native() {
            for (src, src_pk, amount_lamports) in &eligible {
                instructions.push(system_transfer_instruction(
                    src_pk,
                    &omnibus_pk,
                    *amount_lamports,
                ));
                total_atomic = total_atomic.saturating_add(u128::from(*amount_lamports));
                source_addresses.push(src.address.clone());
                path_by_pubkey.insert(*src_pk, src.derivation_path.clone());
            }
            tx_meta.insert(
                "rent_exempt_reserve_lamports".to_string(),
                json!(self.config.rent_exempt_reserve_lamports),
            );
        } else {
            let mint_str = req.asset.contract_address.as_deref().ok_or_else(|| {
                SigwardError::Configuration(format!(
                    "SPL asset {} missing contract_address (mint)",
                    req.asset.asset_id
                ))
            })?;
            let mint_pk = Pubkey::from_str(mint_str)?;
            let omnibus_ata = get_associated_token_address(&omnibus_pk, &mint_pk)?;

            if self.config.create_omnibus_ata_if_needed {
                instructions.push(create_associated_token_account_idempotent_instruction(
                    &fee_payer_pk,
                    &omnibus_pk,
                    &mint_pk,
                )?);
            }

            let mut source_atas = Vec::with_capacity(eligible.len());
            for (src, src_pk, amount_tokens) in &eligible {
                let source_ata = get_associated_token_address(src_pk, &mint_pk)?;
                instructions.push(spl_transfer_checked_instruction(
                    &source_ata,
                    &mint_pk,
                    &omnibus_ata,
                    src_pk,
                    *amount_tokens,
                    req.asset.decimals,
                ));
                total_atomic = total_atomic.saturating_add(u128::from(*amount_tokens));
                source_addresses.push(src.address.clone());
                source_atas.push(source_ata.to_base58());
                path_by_pubkey.insert(*src_pk, src.derivation_path.clone());
            }

            tx_meta.insert("mint".to_string(), json!(mint_pk.to_base58()));
            tx_meta.insert("omnibus_ata".to_string(), json!(omnibus_ata.to_base58()));
            tx_meta.insert("source_atas".to_string(), json!(source_atas));
        }

        // Compile message with `fee_payer_pk` as signer #0 and deposit source(s) as signer #1..N.
        let message = Message::compile(&instructions, &fee_payer_pk, recent_blockhash)?;

        let mut derivation_paths =
            Vec::with_capacity(usize::from(message.header.num_required_signatures));
        for signer_pk in message.signer_keys() {
            let path = path_by_pubkey.get(signer_pk).cloned().ok_or_else(|| {
                SigwardError::Internal(format!(
                    "missing derivation path for sweep signer {signer_pk}"
                ))
            })?;
            derivation_paths.push(path);
        }

        let num_sigs = u64::from(message.header.num_required_signatures);
        let fee_lamports = compute_total_fee_lamports(num_sigs, cu_limit, micro_lamports_per_cu);
        let estimated_fee = lamports_to_sol(fee_lamports);
        let total_amount = req.asset.from_atomic(total_atomic);

        tx_meta.insert(
            "num_required_signatures".to_string(),
            json!(message.header.num_required_signatures),
        );

        let unsigned_tx = UnsignedTx {
            chain: ChainId::Solana,
            asset_id: req.asset.asset_id.clone(),
            unsigned_payload: message.serialize(),
            derivation_paths,
            estimated_fee,
            fee_asset_id: req.fee_asset.asset_id.clone(),
            metadata: serde_json::Value::Object(tx_meta),
        };

        Ok(Some(SweepPlan {
            chain: ChainId::Solana,
            asset_id: req.asset.asset_id.clone(),
            source_addresses,
            dest_address: req.omnibus_address.clone(),
            total_amount,
            estimated_fee,
            fee_asset_id: req.fee_asset.asset_id.clone(),
            // Fee payer sponsors the transaction directly — zero gas-funding hop needed.
            needs_gas_funding: None,
            unsigned_tx: Some(unsigned_tx),
        }))
    }
}
