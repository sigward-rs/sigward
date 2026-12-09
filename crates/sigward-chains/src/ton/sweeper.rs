//! TON captive deposit sweeper implementing [`ChainSweeper`].

use std::sync::Arc;

use async_trait::async_trait;
use rust_decimal::Decimal;
use sigward_models::{ChainId, SigwardError, SigwardResult};

use crate::traits::{
    BuildTxRequest, ChainAdapter, ChainSweeper, FeeEstimateRequest, SweepPlan, SweepRequest,
};

use super::adapter::TonAdapter;
use super::boc::{
    SEND_MODE_CARRY_ALL_REMAINING_BALANCE, SEND_MODE_PAY_FEES_SEPARATELY_IGNORE_ERRORS,
};

/// Sweeps captive TON deposit wallets above `min_sweep` into the omnibus wallet.
///
/// Supports either explicit fee subtraction (`send_mode = 3`) or TON carry-all-remaining-balance
/// mode (`send_mode = 128`).
#[derive(Debug, Clone)]
pub struct TonSweeper {
    adapter: Arc<TonAdapter>,
    carry_all_mode: bool,
}

impl TonSweeper {
    /// Creates a new `TonSweeper` using fee-subtracted transfer mode (`send_mode = 3`).
    pub fn new(adapter: Arc<TonAdapter>) -> Self {
        Self {
            adapter,
            carry_all_mode: false,
        }
    }

    /// Enables or disables TON carry-all-remaining-balance mode (`send_mode = 128`).
    pub fn with_carry_all_mode(mut self, carry_all: bool) -> Self {
        self.carry_all_mode = carry_all;
        self
    }

    pub fn is_carry_all_mode(&self) -> bool {
        self.carry_all_mode
    }
}

#[async_trait]
impl ChainSweeper for TonSweeper {
    fn chain_id(&self) -> ChainId {
        ChainId::Ton
    }

    async fn plan_sweep(&self, req: &SweepRequest) -> SigwardResult<Option<SweepPlan>> {
        if req.asset.chain != ChainId::Ton {
            return Err(SigwardError::AssetNotSupported(format!(
                "TonSweeper cannot sweep asset {} on chain {}",
                req.asset.asset_id, req.asset.chain
            )));
        }
        if !self.adapter.validate_address(&req.omnibus_address) {
            return Err(SigwardError::InvalidAddress(format!(
                "invalid TON omnibus address: {}",
                req.omnibus_address
            )));
        }

        for source in &req.sources {
            if source.balance <= Decimal::ZERO || source.balance < req.asset.min_sweep {
                continue;
            }
            if !self.adapter.validate_address(&source.address) {
                return Err(SigwardError::InvalidAddress(format!(
                    "invalid TON sweep source address: {}",
                    source.address
                )));
            }

            let fee_est = self
                .adapter
                .estimate_fee(&FeeEstimateRequest {
                    asset: req.asset.clone(),
                    from_address: Some(source.address.clone()),
                    to_address: req.omnibus_address.clone(),
                    amount: source.balance,
                    fee_level: req.fee_level,
                })
                .await?;
            let estimated_fee = fee_est.for_level(req.fee_level);

            if source.balance <= estimated_fee {
                continue;
            }

            let net_amount = (source.balance - estimated_fee).normalize();
            let (tx_amount, send_mode) = if self.carry_all_mode {
                (Decimal::ZERO, SEND_MODE_CARRY_ALL_REMAINING_BALANCE)
            } else {
                (net_amount, SEND_MODE_PAY_FEES_SEPARATELY_IGNORE_ERRORS)
            };

            let unsigned_tx = self
                .adapter
                .build_unsigned_tx(&BuildTxRequest {
                    asset: req.asset.clone(),
                    from_address: source.address.clone(),
                    from_derivation_path: source.derivation_path.clone(),
                    to_address: req.omnibus_address.clone(),
                    memo_tag: None,
                    amount: tx_amount,
                    fee_level: req.fee_level,
                    nonce: None,
                    utxos: Vec::new(),
                    change_address: None,
                    metadata: serde_json::json!({
                        "send_mode": send_mode,
                        "bounce": false,
                    }),
                })
                .await?;

            return Ok(Some(SweepPlan {
                chain: ChainId::Ton,
                asset_id: req.asset.asset_id.clone(),
                source_addresses: vec![source.address.clone()],
                dest_address: req.omnibus_address.clone(),
                total_amount: net_amount,
                estimated_fee,
                fee_asset_id: req.fee_asset.asset_id.clone(),
                needs_gas_funding: None,
                unsigned_tx: Some(unsigned_tx),
            }));
        }

        Ok(None)
    }
}
