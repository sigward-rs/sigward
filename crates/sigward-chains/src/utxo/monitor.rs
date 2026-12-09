//! [`ChainMonitor`] implementation for UTXO chains (`Bitcoin`, `Litecoin`, `Dogecoin`).

use std::collections::HashSet;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::Utc;
use sigward_models::{ChainId, SigwardResult};

use crate::traits::{
    ChainMonitor, MonitorPollResult, ObservedDeposit, SyncCursor, TxStatusResult, WatchedAddress,
};
use crate::utxo::adapter::UtxoAdapter;
use crate::utxo::address::{address_to_script_pubkey_hex, validate_address};
use crate::utxo::params::{satoshis_to_decimal, UtxoChainParams, UtxoConfig};

/// Unified UTXO deposit monitor supporting Esplora/Mempool.space and Blockbook v2.
///
/// Tracks persistent `SyncCursor` heights and ensures:
/// - Deposits across ANY number of elapsed blocks `(prev_height + 1 ..= current_tip]` are
///   discovered without skipping intermediate blocks.
/// - Deposits that had `< required_confirmations` at `prev_height` continue to emit updated
///   confirmation counts until finalized, while already-finalized historical deposits are skipped.
/// - Populates exact `output_index` (`vout`), `script_pubkey`, `amount_atomic`, `confirmations`,
///   and `block_height` for downstream UTXO tracking and spending.
#[derive(Debug, Clone)]
pub struct UtxoMonitor {
    adapter: Arc<UtxoAdapter>,
    required_confirmations: u32,
}

impl UtxoMonitor {
    pub fn new(config: UtxoConfig) -> SigwardResult<Self> {
        let required_confirmations = config.required_confirmations;
        let adapter = Arc::new(UtxoAdapter::new(config)?);
        Ok(Self {
            adapter,
            required_confirmations,
        })
    }

    pub fn from_adapter(adapter: Arc<UtxoAdapter>) -> Self {
        let required_confirmations = adapter.required_confirmations();
        Self {
            adapter,
            required_confirmations,
        }
    }

    pub fn with_required_confirmations(mut self, confirmations: u32) -> Self {
        self.required_confirmations = confirmations;
        self
    }

    pub fn params(&self) -> &UtxoChainParams {
        self.adapter.params()
    }
}

fn address_matches(params: &UtxoChainParams, expected: &str, candidate: &str) -> bool {
    if let Some(hrp) = params.bech32_hrp {
        let prefix = format!("{hrp}1");
        if expected.to_ascii_lowercase().starts_with(&prefix)
            && candidate.to_ascii_lowercase().starts_with(&prefix)
        {
            return expected.eq_ignore_ascii_case(candidate);
        }
    }
    expected == candidate
}

#[async_trait]
impl ChainMonitor for UtxoMonitor {
    fn chain_id(&self) -> ChainId {
        self.adapter.params().chain
    }

    async fn poll_deposits(
        &self,
        watched_addresses: &[WatchedAddress],
        cursor: Option<&SyncCursor>,
    ) -> SigwardResult<MonitorPollResult> {
        let params = self.adapter.params();
        let tip = self.adapter.client().get_tip().await?;
        let new_cursor = SyncCursor {
            last_block_height: tip.height,
            last_block_hash: tip.hash.clone(),
        };

        if watched_addresses.is_empty() {
            return Ok(MonitorPollResult {
                deposits: Vec::new(),
                new_cursor,
            });
        }

        let mut deposits = Vec::new();
        let mut seen_outputs: HashSet<(String, u32)> = HashSet::new();
        let observed_at = Utc::now();

        for watched in watched_addresses {
            if !validate_address(&watched.address, params) {
                continue;
            }

            let txs = self
                .adapter
                .client()
                .get_address_txs(&watched.address)
                .await?;

            let asset_id = if watched.asset_id.trim().is_empty() {
                params.native_asset_id().to_string()
            } else {
                watched.asset_id.clone()
            };

            for tx in txs {
                let (confirmations, block_height) = if tx.confirmed {
                    if let Some(height) = tx.block_height {
                        // Skip only deposits that had already reached finality at the previous cursor.
                        if let Some(prev) = cursor {
                            let prev_confs = if height <= prev.last_block_height {
                                prev.last_block_height
                                    .saturating_sub(height)
                                    .saturating_add(1)
                                    .min(u64::from(u32::MAX)) as u32
                            } else {
                                0
                            };
                            if prev_confs >= self.required_confirmations {
                                continue;
                            }
                        }

                        let confs = if height <= tip.height {
                            tip.height
                                .saturating_sub(height)
                                .saturating_add(1)
                                .min(u64::from(u32::MAX)) as u32
                        } else {
                            1
                        };
                        (confs, Some(height))
                    } else {
                        (1, None)
                    }
                } else {
                    (0, None)
                };

                for out in &tx.outputs {
                    if out.amount_satoshis == 0 {
                        continue;
                    }
                    let Some(ref out_addr) = out.address else {
                        continue;
                    };
                    if !address_matches(params, &watched.address, out_addr) {
                        continue;
                    }
                    if !seen_outputs.insert((tx.tx_hash.clone(), out.vout)) {
                        continue;
                    }

                    let script_pubkey = out
                        .script_pubkey
                        .clone()
                        .filter(|s| !s.is_empty())
                        .or_else(|| address_to_script_pubkey_hex(&watched.address, params).ok());

                    deposits.push(ObservedDeposit {
                        chain: params.chain,
                        asset_id: asset_id.clone(),
                        tx_hash: tx.tx_hash.clone(),
                        output_index: Some(out.vout),
                        from_address: tx.from_address.clone(),
                        to_address: watched.address.clone(),
                        memo_tag: None,
                        amount: satoshis_to_decimal(out.amount_satoshis),
                        amount_atomic: Some(u128::from(out.amount_satoshis)),
                        script_pubkey,
                        confirmations,
                        block_height,
                        block_hash: tx.block_hash.clone(),
                        observed_at,
                    });
                }
            }
        }

        // Deterministic ordering: lowest confirmed block height first, then mempool, then txid/vout.
        deposits.sort_by(|a, b| {
            a.block_height
                .unwrap_or(u64::MAX)
                .cmp(&b.block_height.unwrap_or(u64::MAX))
                .then_with(|| a.tx_hash.cmp(&b.tx_hash))
                .then_with(|| a.output_index.cmp(&b.output_index))
        });

        Ok(MonitorPollResult {
            deposits,
            new_cursor,
        })
    }

    async fn get_tx_status(&self, tx_hash: &str) -> SigwardResult<TxStatusResult> {
        self.adapter.query_tx_status(tx_hash).await
    }
}
