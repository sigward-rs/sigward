//! [`ChainMonitor`] implementation for TRON (`TRX` `TransferContract` and TRC-20 `Transfer` logs).

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use async_trait::async_trait;
use chrono::Utc;
use rust_decimal::Decimal;
use sigward_models::{
    normalize_asset_id, AssetConfig, ChainId, SigwardError, SigwardResult, TokenStandard,
};
use tracing::debug;

use crate::traits::{
    ChainAdapter, ChainMonitor, MonitorPollResult, ObservedDeposit, SyncCursor, TxStatusResult,
    WatchedAddress,
};

use super::adapter::TronAdapter;
use super::address::{
    decode_u256_hex_to_u128, normalize_to_base58, normalize_to_evm_hex_bare, strip_0x,
    topic_to_base58, TRC20_TRANSFER_TOPIC, TRX_DECIMALS,
};
use super::client::{TronBlock, TronTransactionInfo};

/// Block-scanning TRON deposit monitor supporting native `TRX` and configured TRC-20 contracts.
#[derive(Debug, Clone)]
pub struct TronMonitor {
    adapter: Arc<TronAdapter>,
    native_asset_id: String,
    native_decimals: u8,
    /// Map of 40-char lowercase EVM contract hex (no `0x`, no `41`) -> TRC-20 [`AssetConfig`].
    trc20_by_evm_hex: HashMap<String, AssetConfig>,
    max_blocks_per_poll: u64,
}

impl TronMonitor {
    /// Creates a new [`TronMonitor`] configured with the given TRON assets (native `TRX` and/or TRC-20 tokens).
    pub fn new(adapter: Arc<TronAdapter>, assets: Vec<AssetConfig>) -> SigwardResult<Self> {
        let mut native_asset_id = ChainId::Tron.native_asset_id().to_string();
        let mut native_decimals = TRX_DECIMALS as u8;
        let mut trc20_by_evm_hex = HashMap::new();

        for asset in assets {
            if asset.chain != ChainId::Tron {
                continue;
            }
            if asset.is_native() {
                native_asset_id = normalize_asset_id(&asset.asset_id);
                native_decimals = asset.decimals;
            } else if asset.token_standard == Some(TokenStandard::Trc20) {
                let contract = asset.contract_address.as_deref().ok_or_else(|| {
                    SigwardError::Configuration(format!(
                        "TRC-20 asset {} missing contract_address",
                        asset.asset_id
                    ))
                })?;
                let evm_hex = normalize_to_evm_hex_bare(contract)?;
                trc20_by_evm_hex.insert(evm_hex, asset);
            }
        }

        let max_blocks_per_poll = adapter.config().max_blocks_per_poll.max(1);
        Ok(Self {
            adapter,
            native_asset_id,
            native_decimals,
            trc20_by_evm_hex,
            max_blocks_per_poll,
        })
    }

    /// Overrides the maximum number of blocks scanned per [`ChainMonitor::poll_deposits`] call.
    pub fn with_max_blocks_per_poll(mut self, max_blocks: u64) -> Self {
        self.max_blocks_per_poll = max_blocks.max(1);
        self
    }

    /// Returns the number of configured TRC-20 contracts tracked by this monitor.
    pub fn tracked_trc20_count(&self) -> usize {
        self.trc20_by_evm_hex.len()
    }

    fn format_native_amount(&self, atomic: u128) -> Decimal {
        let mut d = Decimal::from(atomic);
        d.set_scale(u32::from(self.native_decimals)).ok();
        d.normalize()
    }

    fn extract_native_deposits(
        &self,
        block: &TronBlock,
        block_num: u64,
        confirmations: u32,
        watched: &HashSet<(String, String)>,
        out: &mut Vec<ObservedDeposit>,
    ) {
        let observed_at = Utc::now();

        for tx in &block.transactions {
            if !tx.is_success() {
                continue;
            }
            let Some(ref tx_hash) = tx.tx_id else {
                continue;
            };
            let Some(ref raw_data) = tx.raw_data else {
                continue;
            };

            for (idx, contract) in raw_data.contract.iter().enumerate() {
                if contract.contract_type.as_deref() != Some("TransferContract") {
                    continue;
                }
                let Some(ref param) = contract.parameter else {
                    continue;
                };
                let amount_atomic = match param.value.get("amount").and_then(|v| v.as_u64()) {
                    Some(a) if a > 0 => u128::from(a),
                    _ => continue,
                };
                let Some(raw_to) = param.value.get("to_address").and_then(|v| v.as_str()) else {
                    continue;
                };
                let Ok(to_base58) = normalize_to_base58(raw_to) else {
                    continue;
                };

                if !watched.contains(&(to_base58.clone(), self.native_asset_id.clone())) {
                    continue;
                }

                let from_address = param
                    .value
                    .get("owner_address")
                    .and_then(|v| v.as_str())
                    .and_then(|raw| normalize_to_base58(raw).ok());

                out.push(ObservedDeposit {
                    chain: ChainId::Tron,
                    asset_id: self.native_asset_id.clone(),
                    tx_hash: tx_hash.clone(),
                    output_index: Some(idx as u32),
                    from_address,
                    to_address: to_base58,
                    memo_tag: None,
                    amount: self.format_native_amount(amount_atomic),
                    amount_atomic: Some(amount_atomic),
                    script_pubkey: None,
                    confirmations,
                    block_height: Some(block_num),
                    block_hash: block.block_id.clone(),
                    observed_at,
                });
            }
        }
    }

    fn extract_trc20_deposits(
        &self,
        tx_infos: &[TronTransactionInfo],
        block_num: u64,
        block_hash: Option<&str>,
        confirmations: u32,
        watched: &HashSet<(String, String)>,
        out: &mut Vec<ObservedDeposit>,
    ) {
        let observed_at = Utc::now();

        for info in tx_infos {
            if info.result.as_deref() == Some("FAILED") {
                continue;
            }
            if let Some(res) = info.receipt.as_ref().and_then(|r| r.result.as_deref()) {
                if res != "SUCCESS" {
                    continue;
                }
            }
            let Some(ref tx_hash) = info.id else {
                continue;
            };

            for (log_idx, log) in info.log.iter().enumerate() {
                if log.topics.len() != 3 {
                    continue;
                }
                if !strip_0x(&log.topics[0]).eq_ignore_ascii_case(TRC20_TRANSFER_TOPIC) {
                    continue;
                }

                let Some(ref raw_contract) = log.address else {
                    continue;
                };
                let Ok(contract_evm_hex) = normalize_to_evm_hex_bare(raw_contract) else {
                    continue;
                };
                let Some(asset) = self.trc20_by_evm_hex.get(&contract_evm_hex) else {
                    continue;
                };

                let Ok(to_base58) = topic_to_base58(&log.topics[2]) else {
                    continue;
                };
                let asset_key = normalize_asset_id(&asset.asset_id);
                if !watched.contains(&(to_base58.clone(), asset_key.clone())) {
                    continue;
                }

                let amount_atomic = match decode_u256_hex_to_u128(&log.data) {
                    Ok(v) if v > 0 => v,
                    _ => continue,
                };
                let from_address = topic_to_base58(&log.topics[1]).ok();

                out.push(ObservedDeposit {
                    chain: ChainId::Tron,
                    asset_id: asset_key,
                    tx_hash: tx_hash.clone(),
                    output_index: Some(log_idx as u32),
                    from_address,
                    to_address: to_base58,
                    memo_tag: None,
                    amount: asset.from_atomic(amount_atomic),
                    amount_atomic: Some(amount_atomic),
                    script_pubkey: None,
                    confirmations,
                    block_height: Some(block_num),
                    block_hash: block_hash.map(ToString::to_string),
                    observed_at,
                });
            }
        }
    }
}

#[async_trait]
impl ChainMonitor for TronMonitor {
    fn chain_id(&self) -> ChainId {
        ChainId::Tron
    }

    async fn poll_deposits(
        &self,
        watched_addresses: &[WatchedAddress],
        cursor: Option<&SyncCursor>,
    ) -> SigwardResult<MonitorPollResult> {
        let now_block = self.adapter.client().get_now_block().await?;
        let latest_height = now_block.height().ok_or_else(|| {
            SigwardError::Rpc("TRON getnowblock missing block_header.raw_data.number".to_string())
        })?;

        let (start_block, end_block) = match cursor {
            Some(c) => {
                if c.last_block_height >= latest_height {
                    return Ok(MonitorPollResult {
                        deposits: Vec::new(),
                        new_cursor: c.clone(),
                    });
                }
                let start = c.last_block_height.saturating_add(1);
                let end =
                    latest_height.min(c.last_block_height.saturating_add(self.max_blocks_per_poll));
                (start, end)
            }
            None => {
                if watched_addresses.is_empty() {
                    return Ok(MonitorPollResult {
                        deposits: Vec::new(),
                        new_cursor: SyncCursor {
                            last_block_height: latest_height,
                            last_block_hash: now_block.block_id,
                        },
                    });
                }
                (latest_height, latest_height)
            }
        };

        let mut watched_set: HashSet<(String, String)> =
            HashSet::with_capacity(watched_addresses.len());
        let mut any_trc20_watched = false;

        for w in watched_addresses {
            if let Ok(base58) = normalize_to_base58(&w.address) {
                let asset_id = normalize_asset_id(&w.asset_id);
                if asset_id != self.native_asset_id {
                    any_trc20_watched = true;
                }
                watched_set.insert((base58, asset_id));
            }
        }

        let mut deposits = Vec::new();
        let mut last_scanned_height = cursor.map(|c| c.last_block_height).unwrap_or(latest_height);
        let mut last_scanned_hash = cursor.and_then(|c| c.last_block_hash.clone());

        let should_fetch_logs = !self.trc20_by_evm_hex.is_empty() && any_trc20_watched;

        for block_num in start_block..=end_block {
            let Some(block) = self.adapter.client().get_block_by_num(block_num).await? else {
                debug!(
                    block_num,
                    "TRON block not yet available; halting poll chunk"
                );
                break;
            };

            let confirmations =
                (latest_height.saturating_sub(block_num) + 1).min(u64::from(u32::MAX)) as u32;

            if !watched_set.is_empty() {
                self.extract_native_deposits(
                    &block,
                    block_num,
                    confirmations,
                    &watched_set,
                    &mut deposits,
                );

                if should_fetch_logs {
                    let tx_infos = self
                        .adapter
                        .client()
                        .get_transaction_info_by_block_num(block_num)
                        .await?;
                    self.extract_trc20_deposits(
                        &tx_infos,
                        block_num,
                        block.block_id.as_deref(),
                        confirmations,
                        &watched_set,
                        &mut deposits,
                    );
                }
            }

            last_scanned_height = block_num;
            last_scanned_hash = block.block_id;
        }

        Ok(MonitorPollResult {
            deposits,
            new_cursor: SyncCursor {
                last_block_height: last_scanned_height,
                last_block_hash: last_scanned_hash,
            },
        })
    }

    async fn get_tx_status(&self, tx_hash: &str) -> SigwardResult<TxStatusResult> {
        self.adapter.get_tx_status(tx_hash).await
    }
}
