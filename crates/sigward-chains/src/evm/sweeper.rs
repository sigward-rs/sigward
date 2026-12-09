//! Unified EVM [`ChainSweeper`] supporting native (`ETH` / `BNB_BSC`) sweeping
//! and ERC-20 / BEP-20 sweeping with automatic Gas-Tank funding requirement detection.

use std::sync::Arc;

use async_trait::async_trait;
use rust_decimal::Decimal;
use serde_json::json;
use sigward_models::{ChainId, SigwardError, SigwardResult};
use tracing::warn;

use crate::traits::{
    BuildTxRequest, ChainAdapter, ChainSweeper, GasFundingRequirement, SweepPlan, SweepRequest,
    SweepSource,
};

use super::abi::{
    atomic_to_decimal, gwei_to_wei, parse_evm_address, to_checksum_address, wei_to_gwei_decimal,
    wei_to_native_decimal,
};
use super::adapter::EvmAdapter;

/// Deposit consolidation & omnibus sweeper for Ethereum and BNB Smart Chain.
#[derive(Debug)]
pub struct EvmSweeper {
    adapter: Arc<EvmAdapter>,
}

impl EvmSweeper {
    /// Creates a new [`EvmSweeper`] backed by the given [`EvmAdapter`].
    pub fn new(adapter: Arc<EvmAdapter>) -> Self {
        Self { adapter }
    }

    /// Returns the underlying [`EvmAdapter`].
    pub fn adapter(&self) -> &Arc<EvmAdapter> {
        &self.adapter
    }
}

#[async_trait]
impl ChainSweeper for EvmSweeper {
    fn chain_id(&self) -> ChainId {
        self.adapter.chain_id()
    }

    async fn plan_sweep(&self, req: &SweepRequest) -> SigwardResult<Option<SweepPlan>> {
        let chain = self.adapter.chain_id();
        if req.asset.chain != chain {
            return Err(SigwardError::AssetNotSupported(format!(
                "sweep asset {} belongs to chain {}, expected {chain}",
                req.asset.asset_id, req.asset.chain
            )));
        }
        if req.fee_asset.chain != chain || !req.fee_asset.is_native() {
            return Err(SigwardError::Configuration(format!(
                "sweep fee_asset {} must be the native gas asset on {chain}",
                req.fee_asset.asset_id
            )));
        }

        let omnibus_addr = parse_evm_address(&req.omnibus_address)?;
        let omnibus_checksummed = to_checksum_address(&omnibus_addr);

        // Select highest-balance eligible deposit source above `asset.min_sweep`.
        let mut eligible: Vec<&SweepSource> = req
            .sources
            .iter()
            .filter(|src| {
                src.balance > Decimal::ZERO
                    && src.balance >= req.asset.min_sweep
                    && parse_evm_address(&src.address).is_ok_and(|a| a != omnibus_addr)
            })
            .collect();

        if eligible.is_empty() {
            return Ok(None);
        }
        eligible.sort_by_key(|a| std::cmp::Reverse(a.balance));
        let source = eligible[0];

        let source_addr = parse_evm_address(&source.address)?;
        let source_checksummed = to_checksum_address(&source_addr);
        if source.derivation_path.trim().is_empty() {
            return Err(SigwardError::Validation(format!(
                "sweep source {} is missing derivation_path",
                source_checksummed
            )));
        }

        // Fetch live gas quote and enforce `max_gas_price_gwei` ceiling (deferring sweep if exceeded).
        let quote = self
            .adapter
            .quote_gas(
                &req.asset,
                Some(&source_checksummed),
                &omnibus_checksummed,
                source.balance,
            )
            .await?;

        let selected = quote.for_level(req.fee_level);
        let ceiling_wei = gwei_to_wei(self.adapter.config().max_gas_price_gwei);
        if selected.max_price_wei() > ceiling_wei {
            let live_gwei = wei_to_gwei_decimal(selected.max_price_wei())?;
            warn!(
                chain = %chain,
                asset = %req.asset.asset_id,
                live_gwei = %live_gwei,
                max_gwei = self.adapter.config().max_gas_price_gwei,
                "deferring EVM sweep because live gas price exceeds configured ceiling"
            );
            return Ok(None);
        }

        let gas_cost_wei = u128::from(quote.gas_limit)
            .checked_mul(selected.max_price_wei())
            .ok_or_else(|| SigwardError::Validation("sweep gas cost overflow".to_string()))?;
        let estimated_fee = wei_to_native_decimal(gas_cost_wei)?;

        // Native sweep (`ETH` / `BNB_BSC`): transfer `balance - exact_gas_cost`.
        if req.asset.is_native() {
            let balance_wei = req.asset.to_atomic(source.balance)?;
            if balance_wei <= gas_cost_wei {
                return Ok(None);
            }
            let sweep_amount_wei = balance_wei - gas_cost_wei;
            let sweep_amount = atomic_to_decimal(sweep_amount_wei, req.asset.decimals)?;

            let build_req = BuildTxRequest {
                asset: req.asset.clone(),
                from_address: source_checksummed.clone(),
                from_derivation_path: source.derivation_path.clone(),
                to_address: omnibus_checksummed.clone(),
                memo_tag: None,
                amount: sweep_amount,
                fee_level: req.fee_level,
                nonce: None,
                utxos: Vec::new(),
                change_address: None,
                metadata: json!({ "operation": "sweep" }),
            };

            let unsigned_tx = self
                .adapter
                .build_unsigned_tx_with_quote(&build_req, quote)
                .await?;

            return Ok(Some(SweepPlan {
                chain,
                asset_id: req.asset.asset_id.clone(),
                source_addresses: vec![source_checksummed],
                dest_address: omnibus_checksummed,
                total_amount: sweep_amount,
                estimated_fee,
                fee_asset_id: req.fee_asset.asset_id.clone(),
                needs_gas_funding: None,
                unsigned_tx: Some(unsigned_tx),
            }));
        }

        // Token sweep (`ERC-20` / `BEP-20`): check captive address's native gas balance first.
        let native_balance = self
            .adapter
            .get_balance(&source_checksummed, &req.fee_asset)
            .await?;

        let buffer_bps = u128::from(self.adapter.config().gas_funding_buffer_bps);
        let required_gas_wei = gas_cost_wei
            .checked_mul(buffer_bps)
            .ok_or_else(|| SigwardError::Validation("gas funding buffer overflow".to_string()))?
            .div_ceil(10_000);

        if native_balance.atomic_confirmed < required_gas_wei {
            let shortfall_wei = required_gas_wei - native_balance.atomic_confirmed;
            let required_amount = atomic_to_decimal(shortfall_wei, req.fee_asset.decimals)?;
            return Ok(Some(SweepPlan {
                chain,
                asset_id: req.asset.asset_id.clone(),
                source_addresses: vec![source_checksummed.clone()],
                dest_address: omnibus_checksummed,
                total_amount: source.balance,
                estimated_fee,
                fee_asset_id: req.fee_asset.asset_id.clone(),
                needs_gas_funding: Some(GasFundingRequirement {
                    target_address: source_checksummed,
                    fee_asset_id: req.fee_asset.asset_id.clone(),
                    required_amount,
                }),
                unsigned_tx: None,
            }));
        }

        // Captive deposit address has sufficient gas: build ready-to-sign ERC-20 / BEP-20 transfer.
        let build_req = BuildTxRequest {
            asset: req.asset.clone(),
            from_address: source_checksummed.clone(),
            from_derivation_path: source.derivation_path.clone(),
            to_address: omnibus_checksummed.clone(),
            memo_tag: None,
            amount: source.balance,
            fee_level: req.fee_level,
            nonce: None,
            utxos: Vec::new(),
            change_address: None,
            metadata: json!({ "operation": "sweep" }),
        };

        let unsigned_tx = self
            .adapter
            .build_unsigned_tx_with_quote(&build_req, quote)
            .await?;

        Ok(Some(SweepPlan {
            chain,
            asset_id: req.asset.asset_id.clone(),
            source_addresses: vec![source_checksummed],
            dest_address: omnibus_checksummed,
            total_amount: source.balance,
            estimated_fee,
            fee_asset_id: req.fee_asset.asset_id.clone(),
            needs_gas_funding: None,
            unsigned_tx: Some(unsigned_tx),
        }))
    }
}
