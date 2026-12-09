//! XRPL deposit monitor implementing [`ChainMonitor`] with `DestinationTag` attribution.

use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sigward_models::{ChainId, SigwardResult};

use crate::traits::{
    ChainAdapter, ChainMonitor, MonitorPollResult, ObservedDeposit, SyncCursor, TxStatusResult,
    WatchedAddress,
};

use super::adapter::XrplAdapter;
use super::address::validate_xrpl_address;
use super::codec::TF_PARTIAL_PAYMENT;

/// Ripple epoch offset (`2000-01-01T00:00:00Z` in Unix seconds).
const RIPPLE_EPOCH_UNIX_SECS: i64 = 946_684_800;
const DEFAULT_PAGE_LIMIT: u32 = 200;
const MAX_PAGES_PER_ADDRESS: usize = 10;

/// Persistent ledger-index deposit monitor for XRPL (`account_tx` + `DestinationTag`).
#[derive(Debug, Clone)]
pub struct XrplMonitor {
    adapter: Arc<XrplAdapter>,
    page_limit: u32,
}

impl XrplMonitor {
    /// Creates a new `XrplMonitor` wrapping an [`XrplAdapter`].
    pub fn new(adapter: Arc<XrplAdapter>) -> Self {
        Self {
            adapter,
            page_limit: DEFAULT_PAGE_LIMIT,
        }
    }

    /// Overrides the per-request transaction page size passed to `account_tx`.
    pub fn with_page_limit(mut self, limit: u32) -> Self {
        self.page_limit = limit.max(1);
        self
    }

    pub fn adapter(&self) -> &Arc<XrplAdapter> {
        &self.adapter
    }
}

#[async_trait]
impl ChainMonitor for XrplMonitor {
    fn chain_id(&self) -> ChainId {
        ChainId::Xrpl
    }

    async fn poll_deposits(
        &self,
        watched_addresses: &[WatchedAddress],
        cursor: Option<&SyncCursor>,
    ) -> SigwardResult<MonitorPollResult> {
        let cursor_ledger = cursor.map(|c| c.last_block_height).unwrap_or(0);
        let mut max_ledger = cursor_ledger;
        let mut latest_hash = cursor.and_then(|c| c.last_block_hash.clone());

        if watched_addresses.is_empty() {
            return Ok(MonitorPollResult {
                deposits: Vec::new(),
                new_cursor: SyncCursor {
                    last_block_height: max_ledger,
                    last_block_hash: latest_hash,
                },
            });
        }

        let head_ledger = self.adapter.client().ledger_current().await?;

        // Deduplicate watched addresses so shared-omnibus XRP accounts with many destination tags
        // only run a single `account_tx` scan per physical `r...` account.
        let mut grouped: BTreeMap<String, Vec<&WatchedAddress>> = BTreeMap::new();
        for entry in watched_addresses {
            let trimmed = entry.address.trim();
            if !validate_xrpl_address(trimmed) {
                continue;
            }
            grouped.entry(trimmed.to_string()).or_default().push(entry);
        }

        let ledger_min: i64 = if cursor_ledger == 0 {
            -1
        } else {
            i64::try_from(cursor_ledger.saturating_add(1)).unwrap_or(-1)
        };

        let mut deposits: Vec<ObservedDeposit> = Vec::new();

        for (account, entries) in grouped {
            let mut marker: Option<serde_json::Value> = None;

            for _page in 0..MAX_PAGES_PER_ADDRESS {
                let resp = self
                    .adapter
                    .client()
                    .account_tx(&account, ledger_min, -1, self.page_limit, marker.clone())
                    .await?;

                if let Some(lmax) = resp.ledger_index_max {
                    if lmax > max_ledger {
                        max_ledger = lmax;
                    }
                }

                for item in resp.transactions {
                    if !item.validated {
                        continue;
                    }
                    let tx_ledger = item.ledger_index.or(item.tx.ledger_index).unwrap_or(0);
                    if cursor_ledger > 0 && tx_ledger > 0 && tx_ledger <= cursor_ledger {
                        continue;
                    }

                    let tx_hash = item
                        .hash
                        .clone()
                        .or_else(|| item.tx.hash.clone())
                        .unwrap_or_default();

                    if tx_ledger > max_ledger {
                        max_ledger = tx_ledger;
                        if !tx_hash.is_empty() {
                            latest_hash = Some(tx_hash.clone());
                        }
                    }

                    let Some(meta) = &item.meta else {
                        continue;
                    };
                    if meta.transaction_result.as_deref() != Some("tesSUCCESS") {
                        continue;
                    }

                    if item.tx.transaction_type != "Payment" {
                        continue;
                    }
                    if item.tx.destination.as_deref() != Some(account.as_str()) {
                        continue;
                    }

                    // CRITICAL XRPL partial-payment protection:
                    // Always prefer `meta.delivered_amount` (or `DeliveredAmount`). Only fall back
                    // to `tx.Amount` if `tfPartialPayment` flag is NOT set. Native XRP is a string.
                    let delivered_val = match meta.effective_delivered_amount() {
                        Some(v) => Some(v),
                        None => {
                            let is_partial = (item.tx.flags.unwrap_or(0) & TF_PARTIAL_PAYMENT) != 0;
                            if is_partial {
                                None
                            } else {
                                item.tx.amount.as_ref()
                            }
                        }
                    };

                    let Some(drops_str) = delivered_val.and_then(|v| v.as_str()) else {
                        // Ignore non-native IOU payments or unavailable partial-payment amounts.
                        continue;
                    };
                    let Ok(drops) = drops_str.trim().parse::<u128>() else {
                        continue;
                    };
                    if drops == 0 {
                        continue;
                    }

                    let memo_tag = item.tx.destination_tag.map(|tag| tag.to_string());

                    // Attribute to exact DestinationTag entry if present, otherwise wildcard omnibus entry.
                    let matched_entry = entries
                        .iter()
                        .find(|w| w.memo_tag.is_some() && w.memo_tag == memo_tag)
                        .or_else(|| entries.iter().find(|w| w.memo_tag.is_none()));

                    let Some(watched) = matched_entry else {
                        continue;
                    };

                    let confirmations = if tx_ledger > 0 && head_ledger >= tx_ledger {
                        (head_ledger - tx_ledger + 1).min(u64::from(u32::MAX)) as u32
                    } else {
                        1
                    };

                    let observed_at = item
                        .tx
                        .date
                        .and_then(|d| {
                            DateTime::<Utc>::from_timestamp(
                                RIPPLE_EPOCH_UNIX_SECS.saturating_add(d as i64),
                                0,
                            )
                        })
                        .unwrap_or_else(Utc::now);

                    deposits.push(ObservedDeposit {
                        chain: ChainId::Xrpl,
                        asset_id: watched.asset_id.clone(),
                        tx_hash,
                        output_index: Some(0),
                        from_address: Some(item.tx.account.clone()).filter(|s| !s.is_empty()),
                        to_address: watched.address.clone(),
                        memo_tag,
                        amount: XrplAdapter::drops_to_decimal(drops),
                        amount_atomic: Some(drops),
                        script_pubkey: None,
                        confirmations,
                        block_height: if tx_ledger > 0 { Some(tx_ledger) } else { None },
                        block_hash: None,
                        observed_at,
                    });
                }

                marker = resp.marker;
                if marker.is_none() {
                    break;
                }
            }
        }

        deposits.sort_by(|a, b| {
            a.block_height
                .cmp(&b.block_height)
                .then_with(|| a.tx_hash.cmp(&b.tx_hash))
        });

        Ok(MonitorPollResult {
            deposits,
            new_cursor: SyncCursor {
                last_block_height: max_ledger,
                last_block_hash: latest_hash,
            },
        })
    }

    async fn get_tx_status(&self, tx_hash: &str) -> SigwardResult<TxStatusResult> {
        self.adapter.get_tx_status(tx_hash).await
    }
}
