//! [`ChainSweeper`] implementation for TRON (`TRX` and TRC-20 Gas-Tank auto-funding workflow).

use std::sync::Arc;

use async_trait::async_trait;
use rust_decimal::Decimal;
use sigward_models::{ChainId, SigwardError, SigwardResult};

use crate::traits::{
    BuildTxRequest, ChainAdapter, ChainSweeper, FeeEstimateRequest, GasFundingRequirement,
    SweepPlan, SweepRequest,
};

use super::adapter::TronAdapter;
use super::address::{sun_to_trx, trx_to_sun_ceil, validate_tron_address};

/// Tuning parameters for [`TronSweeper`].
#[derive(Debug, Clone)]
pub struct TronSweepConfig {
    /// Safety multiplier applied to estimated TRC-20 TRX burn fees when checking
    /// whether a captive deposit address holds enough `TRX` to sweep (default `1.20`).
    pub gas_buffer_multiplier: Decimal,
    /// Optional minimum `TRX` floor required on a captive deposit address before sweeping TRC-20
    /// (default `0`, so the threshold tracks `estimated_fee * gas_buffer_multiplier`).
    pub min_trc20_trx_buffer: Decimal,
}

impl Default for TronSweepConfig {
    fn default() -> Self {
        Self {
            gas_buffer_multiplier: Decimal::new(120, 2), // 1.20x safety margin
            min_trc20_trx_buffer: Decimal::ZERO,
        }
    }
}

impl TronSweepConfig {
    pub fn with_gas_buffer_multiplier(mut self, multiplier: Decimal) -> Self {
        self.gas_buffer_multiplier = multiplier.max(Decimal::ONE);
        self
    }

    pub fn with_min_trc20_trx_buffer(mut self, min_trx: Decimal) -> Self {
        self.min_trc20_trx_buffer = min_trx.max(Decimal::ZERO);
        self
    }
}

/// Deposit consolidation & omnibus sweeper for TRON (`TRX` and TRC-20 tokens).
#[derive(Debug, Clone)]
pub struct TronSweeper {
    adapter: Arc<TronAdapter>,
    config: TronSweepConfig,
}

impl TronSweeper {
    /// Creates a new [`TronSweeper`] with default [`TronSweepConfig`].
    pub fn new(adapter: Arc<TronAdapter>) -> Self {
        Self {
            adapter,
            config: TronSweepConfig::default(),
        }
    }

    /// Creates a new [`TronSweeper`] with custom [`TronSweepConfig`].
    pub fn with_config(adapter: Arc<TronAdapter>, config: TronSweepConfig) -> Self {
        Self { adapter, config }
    }

    /// Returns the sweeper's [`TronSweepConfig`].
    pub fn config(&self) -> &TronSweepConfig {
        &self.config
    }
}

#[async_trait]
impl ChainSweeper for TronSweeper {
    fn chain_id(&self) -> ChainId {
        ChainId::Tron
    }

    async fn plan_sweep(&self, req: &SweepRequest) -> SigwardResult<Option<SweepPlan>> {
        if req.asset.chain != ChainId::Tron {
            return Err(SigwardError::ChainNotSupported(format!(
                "TronSweeper cannot sweep asset {} on chain {}",
                req.asset.asset_id, req.asset.chain
            )));
        }
        if req.fee_asset.chain != ChainId::Tron {
            return Err(SigwardError::Validation(format!(
                "TronSweeper fee_asset {} must belong to tron, got {}",
                req.fee_asset.asset_id, req.fee_asset.chain
            )));
        }
        if !validate_tron_address(&req.omnibus_address) {
            return Err(SigwardError::InvalidAddress(format!(
                "invalid TRON omnibus address: {}",
                req.omnibus_address
            )));
        }

        // Select the highest-balance eligible source meeting min_sweep (excluding the omnibus itself).
        let Some(source) = req
            .sources
            .iter()
            .filter(|s| {
                s.balance > Decimal::ZERO
                    && s.balance >= req.asset.min_sweep
                    && s.address != req.omnibus_address
            })
            .max_by(|a, b| a.balance.cmp(&b.balance))
        else {
            return Ok(None);
        };

        if !validate_tron_address(&source.address) {
            return Err(SigwardError::InvalidAddress(format!(
                "invalid TRON sweep source address: {}",
                source.address
            )));
        }

        let fee_quote = self
            .adapter
            .estimate_fee(&FeeEstimateRequest {
                asset: req.asset.clone(),
                from_address: Some(source.address.clone()),
                to_address: req.omnibus_address.clone(),
                amount: source.balance,
                fee_level: req.fee_level,
            })
            .await?;
        let estimated_fee = fee_quote.for_level(req.fee_level);

        if req.asset.is_native() {
            let sweep_amount = source.balance - estimated_fee;
            if sweep_amount <= Decimal::ZERO {
                return Ok(None);
            }

            let unsigned_tx = self
                .adapter
                .build_unsigned_tx(&BuildTxRequest {
                    asset: req.asset.clone(),
                    from_address: source.address.clone(),
                    from_derivation_path: source.derivation_path.clone(),
                    to_address: req.omnibus_address.clone(),
                    memo_tag: None,
                    amount: sweep_amount,
                    fee_level: req.fee_level,
                    nonce: None,
                    utxos: Vec::new(),
                    change_address: None,
                    metadata: serde_json::Value::Null,
                })
                .await?;

            return Ok(Some(SweepPlan {
                chain: ChainId::Tron,
                asset_id: req.asset.asset_id.clone(),
                source_addresses: vec![source.address.clone()],
                dest_address: req.omnibus_address.clone(),
                total_amount: sweep_amount,
                estimated_fee: unsigned_tx.estimated_fee,
                fee_asset_id: req.fee_asset.asset_id.clone(),
                needs_gas_funding: None,
                unsigned_tx: Some(unsigned_tx),
            }));
        }

        // TRC-20 sweep: check captive deposit address's native TRX energy/bandwidth burn buffer first.
        let buffered_trx = (estimated_fee * self.config.gas_buffer_multiplier)
            .max(self.config.min_trc20_trx_buffer);
        let required_trx = sun_to_trx(u128::from(trx_to_sun_ceil(buffered_trx)?));

        let trx_balance = self
            .adapter
            .get_balance(&source.address, &req.fee_asset)
            .await?;

        if trx_balance.confirmed < required_trx {
            let deficit_raw = required_trx - trx_balance.confirmed;
            let required_amount = sun_to_trx(u128::from(trx_to_sun_ceil(deficit_raw)?));

            return Ok(Some(SweepPlan {
                chain: ChainId::Tron,
                asset_id: req.asset.asset_id.clone(),
                source_addresses: vec![source.address.clone()],
                dest_address: req.omnibus_address.clone(),
                total_amount: source.balance,
                estimated_fee,
                fee_asset_id: req.fee_asset.asset_id.clone(),
                needs_gas_funding: Some(GasFundingRequirement {
                    target_address: source.address.clone(),
                    fee_asset_id: req.fee_asset.asset_id.clone(),
                    required_amount,
                }),
                unsigned_tx: None,
            }));
        }

        let unsigned_tx = self
            .adapter
            .build_unsigned_tx(&BuildTxRequest {
                asset: req.asset.clone(),
                from_address: source.address.clone(),
                from_derivation_path: source.derivation_path.clone(),
                to_address: req.omnibus_address.clone(),
                memo_tag: None,
                amount: source.balance,
                fee_level: req.fee_level,
                nonce: None,
                utxos: Vec::new(),
                change_address: None,
                metadata: serde_json::Value::Null,
            })
            .await?;

        Ok(Some(SweepPlan {
            chain: ChainId::Tron,
            asset_id: req.asset.asset_id.clone(),
            source_addresses: vec![source.address.clone()],
            dest_address: req.omnibus_address.clone(),
            total_amount: source.balance,
            estimated_fee: unsigned_tx.estimated_fee,
            fee_asset_id: req.fee_asset.asset_id.clone(),
            needs_gas_funding: None,
            unsigned_tx: Some(unsigned_tx),
        }))
    }
}
