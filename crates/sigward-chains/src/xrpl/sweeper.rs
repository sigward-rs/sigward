//! XRPL dedicated-address sweeper implementing [`ChainSweeper`] with base reserve preservation.

use std::sync::Arc;

use async_trait::async_trait;
use rust_decimal::Decimal;
use sigward_models::{ChainId, SigwardError, SigwardResult};

use crate::traits::{
    BuildTxRequest, ChainAdapter, ChainSweeper, FeeEstimateRequest, SweepPlan, SweepRequest,
};

use super::adapter::XrplAdapter;

/// Sweeps dedicated XRPL deposit addresses into the omnibus wallet while strictly preserving
/// the configurable XRPL account base reserve (default `1 XRP`) unless `sweep_to_close` is set.
#[derive(Debug, Clone)]
pub struct XrplSweeper {
    adapter: Arc<XrplAdapter>,
    base_reserve_xrp: Decimal,
    sweep_to_close: bool,
}

impl XrplSweeper {
    /// Creates a new `XrplSweeper` preserving a default base reserve of `1 XRP`.
    pub fn new(adapter: Arc<XrplAdapter>) -> Self {
        Self {
            adapter,
            base_reserve_xrp: Decimal::ONE,
            sweep_to_close: false,
        }
    }

    /// Configures the XRPL account base reserve to leave behind (e.g. `1 XRP` or `10 XRP`).
    pub fn with_base_reserve(mut self, reserve_xrp: Decimal) -> Self {
        self.base_reserve_xrp = reserve_xrp.max(Decimal::ZERO);
        self
    }

    /// When `true`, allows sweeping down to zero (ignoring the base reserve, e.g. for account closure).
    pub fn with_sweep_to_close(mut self, sweep_to_close: bool) -> Self {
        self.sweep_to_close = sweep_to_close;
        self
    }

    pub fn base_reserve_xrp(&self) -> Decimal {
        self.base_reserve_xrp
    }

    pub fn is_sweep_to_close(&self) -> bool {
        self.sweep_to_close
    }
}

#[async_trait]
impl ChainSweeper for XrplSweeper {
    fn chain_id(&self) -> ChainId {
        ChainId::Xrpl
    }

    async fn plan_sweep(&self, req: &SweepRequest) -> SigwardResult<Option<SweepPlan>> {
        if req.asset.chain != ChainId::Xrpl {
            return Err(SigwardError::AssetNotSupported(format!(
                "XrplSweeper cannot sweep asset {} on chain {}",
                req.asset.asset_id, req.asset.chain
            )));
        }
        if !self.adapter.validate_address(&req.omnibus_address) {
            return Err(SigwardError::InvalidAddress(format!(
                "invalid XRPL omnibus address: {}",
                req.omnibus_address
            )));
        }

        let reserve = if self.sweep_to_close {
            Decimal::ZERO
        } else {
            self.base_reserve_xrp
        };

        for source in &req.sources {
            if source.balance <= Decimal::ZERO {
                continue;
            }
            if !self.adapter.validate_address(&source.address) {
                return Err(SigwardError::InvalidAddress(format!(
                    "invalid XRPL sweep source address: {}",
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

            let spendable = (source.balance - reserve - estimated_fee).normalize();
            if spendable <= Decimal::ZERO || spendable < req.asset.min_sweep {
                continue;
            }

            let unsigned_tx = self
                .adapter
                .build_unsigned_tx(&BuildTxRequest {
                    asset: req.asset.clone(),
                    from_address: source.address.clone(),
                    from_derivation_path: source.derivation_path.clone(),
                    to_address: req.omnibus_address.clone(),
                    memo_tag: None,
                    amount: spendable,
                    fee_level: req.fee_level,
                    nonce: None,
                    utxos: Vec::new(),
                    change_address: None,
                    metadata: serde_json::json!({
                        "preserved_base_reserve_xrp": reserve.to_string(),
                        "sweep_to_close": self.sweep_to_close,
                    }),
                })
                .await?;

            return Ok(Some(SweepPlan {
                chain: ChainId::Xrpl,
                asset_id: req.asset.asset_id.clone(),
                source_addresses: vec![source.address.clone()],
                dest_address: req.omnibus_address.clone(),
                total_amount: spendable,
                estimated_fee,
                fee_asset_id: req.fee_asset.asset_id.clone(),
                needs_gas_funding: None,
                unsigned_tx: Some(unsigned_tx),
            }));
        }

        Ok(None)
    }
}
