//! TON deposit monitor implementing [`ChainMonitor`] via Toncenter v2.

use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sigward_models::{ChainId, SigwardResult};

use crate::traits::{
    ChainAdapter, ChainMonitor, MonitorPollResult, ObservedDeposit, SyncCursor, TxStatusResult,
    WatchedAddress,
};

use super::adapter::TonAdapter;
use super::address::TonAddress;

const DEFAULT_TX_LIMIT: u32 = 50;

/// Persistent logical-time (`lt`) / masterchain-seqno deposit monitor for TON.
#[derive(Debug, Clone)]
pub struct TonMonitor {
    adapter: Arc<TonAdapter>,
    tx_limit: u32,
}

impl TonMonitor {
    /// Creates a new `TonMonitor` wrapping a [`TonAdapter`].
    pub fn new(adapter: Arc<TonAdapter>) -> Self {
        Self {
            adapter,
            tx_limit: DEFAULT_TX_LIMIT,
        }
    }

    /// Overrides the maximum transactions fetched per watched address per poll cycle.
    pub fn with_tx_limit(mut self, limit: u32) -> Self {
        self.tx_limit = limit.max(1);
        self
    }

    pub fn adapter(&self) -> &Arc<TonAdapter> {
        &self.adapter
    }
}

#[async_trait]
impl ChainMonitor for TonMonitor {
    fn chain_id(&self) -> ChainId {
        ChainId::Ton
    }

    async fn poll_deposits(
        &self,
        watched_addresses: &[WatchedAddress],
        cursor: Option<&SyncCursor>,
    ) -> SigwardResult<MonitorPollResult> {
        let cursor_lt = cursor.map(|c| c.last_block_height).unwrap_or(0);
        let mut max_lt = cursor_lt;
        let mut latest_hash = cursor.and_then(|c| c.last_block_hash.clone());

        if watched_addresses.is_empty() {
            return Ok(MonitorPollResult {
                deposits: Vec::new(),
                new_cursor: SyncCursor {
                    last_block_height: max_lt,
                    last_block_hash: latest_hash,
                },
            });
        }

        let head_mc_seqno = self
            .adapter
            .client()
            .get_masterchain_info()
            .await
            .map(|info| info.last.seqno)
            .ok();

        // Group watched entries by canonical TON raw address so shared-omnibus wallets with many
        // memo tags only issue a single Toncenter `getTransactions` request per physical address.
        let mut grouped: BTreeMap<String, (String, TonAddress, Vec<&WatchedAddress>)> =
            BTreeMap::new();
        for entry in watched_addresses {
            let Ok(parsed) = TonAddress::parse(&entry.address) else {
                continue;
            };
            let canonical_key = parsed.to_raw();
            grouped
                .entry(canonical_key)
                .or_insert_with(|| (entry.address.clone(), parsed, Vec::new()))
                .2
                .push(entry);
        }

        let mut deposits: Vec<ObservedDeposit> = Vec::new();

        for (_canonical_key, (query_address, canonical_addr, entries)) in grouped {
            let txs = self
                .adapter
                .client()
                .get_transactions(&query_address, self.tx_limit, None, None)
                .await?;

            for tx in txs {
                let tx_lt = tx.transaction_id.lt;
                if tx_lt <= cursor_lt {
                    continue;
                }

                if tx_lt > max_lt {
                    max_lt = tx_lt;
                    latest_hash = Some(tx.transaction_id.hash.clone());
                }

                if tx.aborted.unwrap_or(false) {
                    continue;
                }

                let Some(in_msg) = &tx.in_msg else {
                    continue;
                };
                if in_msg.value == 0 {
                    continue;
                }

                // External-in wallet messages have an empty source; genuine inbound deposits
                // always carry a non-empty internal source address.
                let from_address = in_msg
                    .source
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string);
                if from_address.is_none() {
                    continue;
                }

                // Verify destination matches this watched canonical address if present.
                if let Some(dest_str) = in_msg.destination.as_deref().filter(|s| !s.is_empty()) {
                    if let Ok(dest_addr) = TonAddress::parse(dest_str) {
                        if dest_addr != canonical_addr {
                            continue;
                        }
                    }
                }

                let memo_tag = in_msg.extract_comment();

                // Attribute deposit to a matching watched entry (exact memo match first, then wildcard).
                let matched_entry = entries
                    .iter()
                    .find(|w| w.memo_tag.is_some() && w.memo_tag == memo_tag)
                    .or_else(|| entries.iter().find(|w| w.memo_tag.is_none()));

                let Some(watched) = matched_entry else {
                    continue;
                };

                let confirmations = match (head_mc_seqno, tx.mc_seqno) {
                    (Some(head), Some(tx_mc)) if head >= tx_mc => {
                        (head - tx_mc + 1).min(u64::from(u32::MAX)) as u32
                    }
                    _ => 1,
                };

                let observed_at = if tx.utime > 0 {
                    DateTime::<Utc>::from_timestamp(tx.utime as i64, 0).unwrap_or_else(Utc::now)
                } else {
                    Utc::now()
                };

                deposits.push(ObservedDeposit {
                    chain: ChainId::Ton,
                    asset_id: watched.asset_id.clone(),
                    tx_hash: tx.transaction_id.hash.clone(),
                    output_index: Some(0),
                    from_address,
                    to_address: watched.address.clone(),
                    memo_tag,
                    amount: TonAdapter::nanotons_to_decimal(in_msg.value),
                    amount_atomic: Some(in_msg.value),
                    script_pubkey: None,
                    confirmations,
                    block_height: tx.mc_seqno.or(Some(tx_lt)),
                    block_hash: None,
                    observed_at,
                });
            }
        }

        // Deterministic chronological ordering
        deposits.sort_by(|a, b| {
            a.block_height
                .cmp(&b.block_height)
                .then_with(|| a.tx_hash.cmp(&b.tx_hash))
        });

        Ok(MonitorPollResult {
            deposits,
            new_cursor: SyncCursor {
                last_block_height: max_lt,
                last_block_hash: latest_hash,
            },
        })
    }

    async fn get_tx_status(&self, tx_hash: &str) -> SigwardResult<TxStatusResult> {
        self.adapter.get_tx_status(tx_hash).await
    }
}
