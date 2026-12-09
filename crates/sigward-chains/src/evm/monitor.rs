//! Persistent block-range [`ChainMonitor`] for EVM chains (`Ethereum` and `Bsc`).
//!
//! Scans both native currency transfers (`eth_getBlockByNumber` + receipt status `0x1` check)
//! and ERC-20 / BEP-20 `Transfer(address,address,uint256)` event logs (`eth_getLogs`) across
//! all configured token contracts with zero hardcoded contract addresses.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use alloy::primitives::{Address, U256};
use async_trait::async_trait;
use chrono::Utc;
use serde_json::Value;
use sigward_models::{
    normalize_asset_id, AssetConfig, AssetRegistry, ChainId, SigwardError, SigwardResult,
};
use tracing::warn;

use crate::traits::{
    ChainAdapter, ChainMonitor, MonitorPollResult, ObservedDeposit, SyncCursor, TxStatusResult,
    WatchedAddress,
};

use super::abi::{
    atomic_to_decimal, decode_topic_address, decode_u256_hex, decode_u64_hex, encode_address_topic,
    parse_evm_address, to_checksum_address, u256_to_u128, ERC20_TRANSFER_TOPIC_HEX,
};
use super::adapter::EvmAdapter;
use super::rpc::RpcLogFilter;

/// Unified EVM deposit monitor implementing [`ChainMonitor`].
#[derive(Debug)]
pub struct EvmMonitor {
    adapter: Arc<EvmAdapter>,
    native_asset: Option<AssetConfig>,
    /// Token contracts indexed by canonical 20-byte contract [`Address`].
    token_assets_by_contract: HashMap<Address, AssetConfig>,
    /// Token contracts indexed by normalized uppercase `asset_id`.
    token_contracts_by_asset_id: HashMap<String, Address>,
}

impl EvmMonitor {
    /// Constructs an [`EvmMonitor`] from an [`EvmAdapter`] and an explicit list of configured
    /// [`AssetConfig`]s for this chain (native + arbitrary ERC-20 / BEP-20 tokens).
    pub fn new(adapter: Arc<EvmAdapter>, assets: Vec<AssetConfig>) -> SigwardResult<Self> {
        let chain = adapter.chain_id();
        let mut native_asset = None;
        let mut token_assets_by_contract = HashMap::new();
        let mut token_contracts_by_asset_id = HashMap::new();

        for asset in assets {
            if asset.chain != chain || !asset.enabled {
                continue;
            }
            if asset.is_native() {
                native_asset = Some(asset);
            } else if let Some(contract_str) = asset.contract_address.as_deref() {
                let contract_addr = parse_evm_address(contract_str).map_err(|e| {
                    SigwardError::Configuration(format!(
                        "invalid contract address for asset {}: {e}",
                        asset.asset_id
                    ))
                })?;
                let norm_id = normalize_asset_id(&asset.asset_id);
                token_contracts_by_asset_id.insert(norm_id, contract_addr);
                token_assets_by_contract.insert(contract_addr, asset);
            }
        }

        Ok(Self {
            adapter,
            native_asset,
            token_assets_by_contract,
            token_contracts_by_asset_id,
        })
    }

    /// Constructs an [`EvmMonitor`] directly from a [`sigward_models::AssetRegistry`].
    pub fn from_registry(
        adapter: Arc<EvmAdapter>,
        registry: &AssetRegistry,
    ) -> SigwardResult<Self> {
        let chain_assets = registry
            .by_chain(adapter.chain_id())
            .into_iter()
            .cloned()
            .collect();
        Self::new(adapter, chain_assets)
    }

    /// Returns the underlying [`EvmAdapter`].
    pub fn adapter(&self) -> &Arc<EvmAdapter> {
        &self.adapter
    }
}

#[async_trait]
impl ChainMonitor for EvmMonitor {
    fn chain_id(&self) -> ChainId {
        self.adapter.chain_id()
    }

    async fn poll_deposits(
        &self,
        watched_addresses: &[WatchedAddress],
        cursor: Option<&SyncCursor>,
    ) -> SigwardResult<MonitorPollResult> {
        let latest_block = self.adapter.rpc().eth_block_number().await?;

        let (from_block, to_block) = match cursor {
            Some(c) => {
                if c.last_block_height >= latest_block {
                    return Ok(MonitorPollResult {
                        deposits: Vec::new(),
                        new_cursor: c.clone(),
                    });
                }
                let start = c.last_block_height.saturating_add(1);
                let chunk = self.adapter.config().max_block_chunk_size;
                let end = latest_block.min(start.saturating_add(chunk.saturating_sub(1)));
                (start, end)
            }
            None => (latest_block, latest_block),
        };

        // Partition watched addresses by native vs specific configured token assets.
        let mut watched_native: HashSet<Address> = HashSet::new();
        let mut watched_by_token_asset: HashMap<String, HashSet<Address>> = HashMap::new();
        let mut watched_token_addresses_all: HashSet<Address> = HashSet::new();
        let mut active_token_contracts: HashSet<Address> = HashSet::new();

        for w in watched_addresses {
            let Ok(addr) = parse_evm_address(&w.address) else {
                warn!(address = %w.address, "skipping invalid watched EVM address");
                continue;
            };
            let asset_id = normalize_asset_id(&w.asset_id);
            if let Some(native) = &self.native_asset {
                if normalize_asset_id(&native.asset_id) == asset_id {
                    watched_native.insert(addr);
                    continue;
                }
            }
            if let Some(&contract_addr) = self.token_contracts_by_asset_id.get(&asset_id) {
                watched_by_token_asset
                    .entry(asset_id)
                    .or_default()
                    .insert(addr);
                watched_token_addresses_all.insert(addr);
                active_token_contracts.insert(contract_addr);
            }
        }

        let mut deposits = Vec::new();
        let mut last_block_hash: Option<String> = None;

        // 1. Scan native transfers across [from_block..=to_block] when native addresses are watched.
        if let Some(native_asset) = &self.native_asset {
            if !watched_native.is_empty() {
                for block_num in from_block..=to_block {
                    let Some(block) = self
                        .adapter
                        .rpc()
                        .eth_get_block_by_number(block_num, true)
                        .await?
                    else {
                        continue;
                    };

                    if block_num == to_block {
                        last_block_hash = block.hash.clone();
                    }

                    let confirmations =
                        u32::try_from(latest_block.saturating_sub(block_num).saturating_add(1))
                            .unwrap_or(u32::MAX);

                    for tx in &block.transactions {
                        let Some(to_raw) = tx.to.as_deref() else {
                            continue;
                        };
                        let Ok(to_addr) = parse_evm_address(to_raw) else {
                            continue;
                        };
                        if !watched_native.contains(&to_addr) {
                            continue;
                        }

                        let value_hex = tx.value.as_deref().unwrap_or("0x0");
                        let value_u256 = decode_u256_hex(value_hex)?;
                        if value_u256 == U256::ZERO {
                            continue;
                        }

                        // Verify transaction succeeded on-chain (receipt status == 0x1).
                        let Some(receipt) = self
                            .adapter
                            .rpc()
                            .eth_get_transaction_receipt(&tx.hash)
                            .await?
                        else {
                            continue;
                        };
                        let status_ok = match receipt.status.as_deref() {
                            Some(s) => decode_u64_hex(s)? == 1,
                            None => true,
                        };
                        if !status_ok {
                            continue;
                        }

                        let amount_atomic = u256_to_u128(value_u256)?;
                        let amount = atomic_to_decimal(amount_atomic, native_asset.decimals)?;
                        let from_address = tx
                            .from
                            .as_deref()
                            .and_then(|f| parse_evm_address(f).ok())
                            .map(|a| to_checksum_address(&a));

                        deposits.push(ObservedDeposit {
                            chain: self.adapter.chain_id(),
                            asset_id: native_asset.asset_id.clone(),
                            tx_hash: tx.hash.clone(),
                            output_index: None,
                            from_address,
                            to_address: to_checksum_address(&to_addr),
                            memo_tag: None,
                            amount,
                            amount_atomic: Some(amount_atomic),
                            script_pubkey: None,
                            confirmations,
                            block_height: Some(block_num),
                            block_hash: block.hash.clone().or(tx.block_hash.clone()),
                            observed_at: Utc::now(),
                        });
                    }
                }
            }
        }

        // 2. Scan ERC-20 / BEP-20 Transfer(address,address,uint256) logs via eth_getLogs.
        if !active_token_contracts.is_empty() && !watched_token_addresses_all.is_empty() {
            let mut contract_list: Vec<String> = active_token_contracts
                .iter()
                .map(to_checksum_address)
                .collect();
            contract_list.sort();

            let mut to_topics: Vec<Value> = watched_token_addresses_all
                .iter()
                .map(|a| Value::String(encode_address_topic(*a)))
                .collect();
            to_topics.sort_by(|a, b| a.as_str().cmp(&b.as_str()));

            let filter = RpcLogFilter {
                from_block: format!("0x{from_block:x}"),
                to_block: format!("0x{to_block:x}"),
                address: contract_list,
                topics: vec![
                    Value::String(ERC20_TRANSFER_TOPIC_HEX.to_string()),
                    Value::Null,
                    Value::Array(to_topics),
                ],
            };

            let logs = self.adapter.rpc().eth_get_logs(&filter).await?;
            for log in logs {
                if log.removed == Some(true) {
                    continue;
                }
                if log.topics.len() < 3
                    || !log.topics[0].eq_ignore_ascii_case(ERC20_TRANSFER_TOPIC_HEX)
                {
                    continue;
                }

                let Ok(contract_addr) = parse_evm_address(&log.address) else {
                    continue;
                };
                let Some(token_asset) = self.token_assets_by_contract.get(&contract_addr) else {
                    continue;
                };

                let from_addr = decode_topic_address(&log.topics[1])?;
                let to_addr = decode_topic_address(&log.topics[2])?;

                let norm_asset_id = normalize_asset_id(&token_asset.asset_id);
                let is_watched = watched_by_token_asset
                    .get(&norm_asset_id)
                    .is_some_and(|set| set.contains(&to_addr));
                if !is_watched {
                    continue;
                }

                let value_u256 = decode_u256_hex(&log.data)?;
                if value_u256 == U256::ZERO {
                    continue;
                }

                let amount_atomic = u256_to_u128(value_u256)?;
                let amount = atomic_to_decimal(amount_atomic, token_asset.decimals)?;

                let block_height = match log.block_number.as_deref() {
                    Some(bn) => decode_u64_hex(bn)?,
                    None => continue,
                };
                let Some(tx_hash) = log.transaction_hash else {
                    continue;
                };
                let log_index = match log.log_index.as_deref() {
                    Some(idx) => Some(u32::try_from(decode_u64_hex(idx)?).map_err(|_| {
                        SigwardError::Rpc(format!("EVM logIndex overflows u32: {idx}"))
                    })?),
                    None => None,
                };

                if block_height == to_block && last_block_hash.is_none() {
                    last_block_hash = log.block_hash.clone();
                }

                let confirmations =
                    u32::try_from(latest_block.saturating_sub(block_height).saturating_add(1))
                        .unwrap_or(u32::MAX);

                deposits.push(ObservedDeposit {
                    chain: self.adapter.chain_id(),
                    asset_id: token_asset.asset_id.clone(),
                    tx_hash,
                    output_index: log_index,
                    from_address: Some(to_checksum_address(&from_addr)),
                    to_address: to_checksum_address(&to_addr),
                    memo_tag: None,
                    amount,
                    amount_atomic: Some(amount_atomic),
                    script_pubkey: None,
                    confirmations,
                    block_height: Some(block_height),
                    block_hash: log.block_hash,
                    observed_at: Utc::now(),
                });
            }
        }

        Ok(MonitorPollResult {
            deposits,
            new_cursor: SyncCursor {
                last_block_height: to_block,
                last_block_hash,
            },
        })
    }

    async fn get_tx_status(&self, tx_hash: &str) -> SigwardResult<TxStatusResult> {
        self.adapter.get_tx_status(tx_hash).await
    }
}
