//! [`ChainSweeper`] implementation for UTXO chains (`Bitcoin`, `Litecoin`, `Dogecoin`).

use std::collections::HashSet;
use std::sync::Arc;

use async_trait::async_trait;
use rust_decimal::Decimal;
use sigward_models::{ChainId, SigwardError, SigwardResult};

use crate::traits::{ChainAdapter, ChainSweeper, SweepPlan, SweepRequest, UnsignedTx, UtxoInput};
use crate::utxo::adapter::UtxoAdapter;
use crate::utxo::address::{address_to_script_pubkey_hex, validate_address};
use crate::utxo::params::{
    compute_fee_satoshis, decimal_to_satoshis, estimate_input_vbytes, satoshis_to_decimal,
    UtxoConfig,
};
use crate::utxo::tx_builder::{build_consolidation_tx, normalize_utxo_inputs, UnsignedUtxoInput};

/// Unified UTXO consolidation sweeper for Bitcoin, Litecoin, and Dogecoin.
///
/// Evaluates UTXOs across all `req.sources`, skips dust and uneconomic inputs
/// (where input value <= marginal input fee), verifies aggregate value against
/// `req.asset.min_sweep`, and builds a single batched consolidation `UnsignedTx`
/// preserving every input's exact `derivation_path` and `script_pubkey`.
#[derive(Debug, Clone)]
pub struct UtxoSweeper {
    adapter: Arc<UtxoAdapter>,
}

impl UtxoSweeper {
    pub fn new(config: UtxoConfig) -> SigwardResult<Self> {
        Ok(Self {
            adapter: Arc::new(UtxoAdapter::new(config)?),
        })
    }

    pub fn from_adapter(adapter: Arc<UtxoAdapter>) -> Self {
        Self { adapter }
    }
}

#[async_trait]
impl ChainSweeper for UtxoSweeper {
    fn chain_id(&self) -> ChainId {
        self.adapter.chain_id()
    }

    async fn plan_sweep(&self, req: &SweepRequest) -> SigwardResult<Option<SweepPlan>> {
        let params = self.adapter.params();

        if req.asset.chain != params.chain {
            return Err(SigwardError::AssetNotSupported(format!(
                "sweep asset {} belongs to chain {}, expected {}",
                req.asset.asset_id, req.asset.chain, params.chain
            )));
        }
        if !req.asset.is_native() {
            return Err(SigwardError::AssetNotSupported(format!(
                "UTXO sweeper only supports native currency, got {}",
                req.asset.asset_id
            )));
        }
        if !validate_address(&req.omnibus_address, params) {
            return Err(SigwardError::InvalidAddress(format!(
                "invalid {} ({}) omnibus address: {}",
                params.chain, params.network, req.omnibus_address
            )));
        }
        if req.sources.is_empty() {
            return Ok(None);
        }

        let rates = self.adapter.estimate_fee_rates().await?;
        let fee_rate = rates.for_level(req.fee_level);

        // Gather all candidate UTXOs across sources, retaining source address mapping.
        let mut candidate_utxos: Vec<UtxoInput> = Vec::new();
        let mut utxo_to_address: Vec<((String, u32), String)> = Vec::new();

        for source in &req.sources {
            if !validate_address(&source.address, params) {
                return Err(SigwardError::InvalidAddress(format!(
                    "invalid {} ({}) sweep source address: {}",
                    params.chain, params.network, source.address
                )));
            }

            if !source.utxos.is_empty() {
                for utxo in &source.utxos {
                    let mut filled = utxo.clone();
                    if filled.address.trim().is_empty() {
                        filled.address = source.address.clone();
                    }
                    if filled.derivation_path.trim().is_empty() {
                        filled.derivation_path = source.derivation_path.clone();
                    }
                    utxo_to_address.push((
                        (filled.tx_hash.trim().to_ascii_lowercase(), filled.vout),
                        filled.address.clone(),
                    ));
                    candidate_utxos.push(filled);
                }
            } else if source.balance > Decimal::ZERO {
                let live_utxos = self.adapter.list_utxos(&source.address).await?;
                let script_pubkey = address_to_script_pubkey_hex(&source.address, params)?;
                for live in live_utxos {
                    if !live.confirmed {
                        continue;
                    }
                    utxo_to_address.push((
                        (live.tx_hash.trim().to_ascii_lowercase(), live.vout),
                        source.address.clone(),
                    ));
                    candidate_utxos.push(UtxoInput {
                        tx_hash: live.tx_hash,
                        vout: live.vout,
                        address: source.address.clone(),
                        derivation_path: source.derivation_path.clone(),
                        script_pubkey: script_pubkey.clone(),
                        amount_satoshis: live.amount_satoshis,
                    });
                }
            }
        }

        if candidate_utxos.is_empty() {
            return Ok(None);
        }

        let normalized = normalize_utxo_inputs(&candidate_utxos, params)?;

        // Filter out dust and uneconomic inputs (where value <= marginal input fee cost).
        let mut qualifying: Vec<UnsignedUtxoInput> = Vec::with_capacity(normalized.len());
        let mut skipped_count: usize = 0;
        let mut total_qualifying_sats: u64 = 0;

        for input in normalized {
            let input_vbytes = estimate_input_vbytes(&input.script_pubkey, params);
            let marginal_input_fee = compute_fee_satoshis(input_vbytes, fee_rate)?;

            if input.amount_satoshis < params.dust_threshold_sats
                || input.amount_satoshis <= marginal_input_fee
            {
                skipped_count += 1;
                continue;
            }

            total_qualifying_sats = total_qualifying_sats
                .checked_add(input.amount_satoshis)
                .ok_or_else(|| {
                    SigwardError::Validation("qualifying sweep input sum overflow".to_string())
                })?;
            qualifying.push(input);
        }

        if qualifying.is_empty() {
            return Ok(None);
        }

        let min_sweep_sats = decimal_to_satoshis(req.asset.min_sweep)?;
        if total_qualifying_sats < min_sweep_sats {
            return Ok(None);
        }

        // Preserve deterministic ordering (largest first, then tx_hash, vout).
        qualifying.sort_by(|a, b| {
            b.amount_satoshis
                .cmp(&a.amount_satoshis)
                .then_with(|| a.tx_hash.cmp(&b.tx_hash))
                .then_with(|| a.vout.cmp(&b.vout))
        });

        let Some(built) =
            build_consolidation_tx(params, qualifying, &req.omnibus_address, fee_rate)?
        else {
            return Ok(None);
        };

        // Collect unique source addresses actually participating in this batched sweep.
        let mut seen_addrs = HashSet::new();
        let mut source_addresses = Vec::new();
        for input in &built.payload.inputs {
            if let Some((_, addr)) = utxo_to_address
                .iter()
                .find(|((h, v), _)| h == &input.tx_hash && *v == input.vout)
            {
                if seen_addrs.insert(addr.clone()) {
                    source_addresses.push(addr.clone());
                }
            }
        }

        let unsigned_payload = serde_json::to_vec(&built.payload).map_err(|e| {
            SigwardError::Internal(format!("failed to serialize sweep UTXO payload: {e}"))
        })?;

        let estimated_fee = satoshis_to_decimal(built.fee_satoshis);
        let total_amount = satoshis_to_decimal(built.send_amount_satoshis);

        let unsigned_tx = UnsignedTx {
            chain: params.chain,
            asset_id: req.asset.asset_id.clone(),
            unsigned_payload,
            derivation_paths: built.derivation_paths,
            estimated_fee,
            fee_asset_id: req.fee_asset.asset_id.clone(),
            metadata: serde_json::json!({
                "sweep": true,
                "network": params.network.as_str(),
                "is_segwit": built.payload.is_segwit,
                "fee_rate_sat_per_vb": fee_rate,
                "estimated_vbytes": built.estimated_vbytes,
                "total_input_satoshis": built.total_input_satoshis,
                "output_satoshis": built.send_amount_satoshis,
                "fee_satoshis": built.fee_satoshis,
                "input_count": built.payload.inputs.len(),
                "skipped_dust_or_uneconomic_inputs": skipped_count,
            }),
        };

        Ok(Some(SweepPlan {
            chain: params.chain,
            asset_id: req.asset.asset_id.clone(),
            source_addresses,
            dest_address: req.omnibus_address.clone(),
            total_amount,
            estimated_fee,
            fee_asset_id: req.fee_asset.asset_id.clone(),
            needs_gas_funding: None,
            unsigned_tx: Some(unsigned_tx),
        }))
    }
}
