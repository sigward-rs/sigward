//! Solana [`ChainMonitor`] implementation detecting native `SOL` and SPL token deposits.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::str::FromStr;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sigward_models::{AssetConfig, AssetRegistry, ChainId, SigwardError, SigwardResult};

use crate::solana::adapter::SolanaAdapter;
use crate::solana::rpc::{SignatureForAddressEntry, SolanaTransactionResponse};
use crate::solana::wire::{get_associated_token_address, Pubkey};
use crate::traits::{
    ChainAdapter, ChainMonitor, MonitorPollResult, ObservedDeposit, SyncCursor, TxStatusResult,
    WatchedAddress,
};

/// Default maximum number of recent signatures fetched per watched address per poll.
pub const DEFAULT_SIGNATURES_PER_ADDRESS: usize = 50;

/// Configuration for [`SolanaMonitor`].
#[derive(Debug, Clone)]
pub struct SolanaMonitorConfig {
    pub signatures_per_address: usize,
    /// When `true`, also polls derived Associated Token Accounts (ATAs) for watched SPL assets.
    pub scan_derived_atas: bool,
}

impl Default for SolanaMonitorConfig {
    fn default() -> Self {
        Self {
            signatures_per_address: DEFAULT_SIGNATURES_PER_ADDRESS,
            scan_derived_atas: true,
        }
    }
}

/// Solana [`ChainMonitor`] tracking native `SOL` and SPL token inflows using a slot [`SyncCursor`].
#[derive(Debug, Clone)]
pub struct SolanaMonitor {
    adapter: Arc<SolanaAdapter>,
    assets_by_id: HashMap<String, AssetConfig>,
    spl_assets_by_mint: HashMap<String, AssetConfig>,
    native_asset: Option<AssetConfig>,
    config: SolanaMonitorConfig,
}

impl SolanaMonitor {
    /// Creates a [`SolanaMonitor`] configured with an explicit list of Solana [`AssetConfig`]s.
    pub fn new(
        adapter: Arc<SolanaAdapter>,
        assets: Vec<AssetConfig>,
        config: SolanaMonitorConfig,
    ) -> SigwardResult<Self> {
        let mut assets_by_id = HashMap::new();
        let mut spl_assets_by_mint = HashMap::new();
        let mut native_asset = None;

        for asset in assets {
            if asset.chain != ChainId::Solana || !asset.enabled {
                continue;
            }
            let key = asset.asset_id.trim().to_ascii_uppercase();
            if asset.is_native() {
                native_asset = Some(asset.clone());
            } else if let Some(mint) = &asset.contract_address {
                spl_assets_by_mint.insert(mint.trim().to_string(), asset.clone());
            }
            assets_by_id.insert(key, asset);
        }

        Ok(Self {
            adapter,
            assets_by_id,
            spl_assets_by_mint,
            native_asset,
            config,
        })
    }

    /// Creates a [`SolanaMonitor`] directly from a loaded [`AssetRegistry`].
    pub fn from_registry(
        adapter: Arc<SolanaAdapter>,
        registry: &AssetRegistry,
        config: SolanaMonitorConfig,
    ) -> SigwardResult<Self> {
        let assets = registry
            .by_chain(ChainId::Solana)
            .into_iter()
            .cloned()
            .collect();
        Self::new(adapter, assets, config)
    }

    fn extract_account_keys(tx: &SolanaTransactionResponse) -> Vec<String> {
        let mut keys: Vec<String> = tx
            .transaction
            .message
            .account_keys
            .iter()
            .map(|entry| entry.pubkey().to_string())
            .collect();
        if let Some(meta) = &tx.meta {
            if let Some(loaded) = &meta.loaded_addresses {
                keys.extend(loaded.writable.iter().cloned());
                keys.extend(loaded.readonly.iter().cloned());
            }
        }
        keys
    }

    fn compute_confirmations(
        &self,
        tx_slot: u64,
        latest_slot: u64,
        sig_entry: &SignatureForAddressEntry,
    ) -> u32 {
        let finalized_target = self.adapter.config().finalized_confirmations;
        if sig_entry.confirmation_status.as_deref() == Some("finalized") {
            return finalized_target;
        }
        let raw = latest_slot.saturating_sub(tx_slot).saturating_add(1);
        u32::try_from(raw)
            .unwrap_or(finalized_target)
            .min(finalized_target)
    }
}

#[async_trait]
impl ChainMonitor for SolanaMonitor {
    fn chain_id(&self) -> ChainId {
        ChainId::Solana
    }

    async fn poll_deposits(
        &self,
        watched_addresses: &[WatchedAddress],
        cursor: Option<&SyncCursor>,
    ) -> SigwardResult<MonitorPollResult> {
        let commitment = self.adapter.config().commitment.as_str();
        let latest_slot = self.adapter.rpc().get_slot(commitment).await?;
        let from_slot = cursor.map(|c| c.last_block_height).unwrap_or(0);

        if watched_addresses.is_empty() {
            return Ok(MonitorPollResult {
                deposits: Vec::new(),
                new_cursor: SyncCursor {
                    last_block_height: latest_slot.max(from_slot),
                    last_block_hash: None,
                },
            });
        }

        // Index watched addresses by (address, UPPERCASE_ASSET_ID) and collect unique RPC poll targets.
        let mut watched_by_addr_asset: HashMap<(String, String), &WatchedAddress> = HashMap::new();
        let mut ata_to_watched: HashMap<(String, String), &WatchedAddress> = HashMap::new();
        let mut poll_targets: Vec<String> = Vec::new();
        let mut seen_targets: HashSet<String> = HashSet::new();

        for watched in watched_addresses {
            let asset_key = watched.asset_id.trim().to_ascii_uppercase();
            watched_by_addr_asset.insert((watched.address.clone(), asset_key.clone()), watched);

            if seen_targets.insert(watched.address.clone()) {
                poll_targets.push(watched.address.clone());
            }

            // For SPL assets, also poll the owner's derived ATA because inbound SPL transfers
            // reference the recipient's ATA rather than the wallet pubkey directly.
            if self.config.scan_derived_atas {
                if let Some(asset_cfg) = self.assets_by_id.get(&asset_key) {
                    if let Some(mint_str) = &asset_cfg.contract_address {
                        if let (Ok(owner_pk), Ok(mint_pk)) = (
                            Pubkey::from_str(&watched.address),
                            Pubkey::from_str(mint_str),
                        ) {
                            if let Ok(ata) = get_associated_token_address(&owner_pk, &mint_pk) {
                                let ata_str = ata.to_base58();
                                ata_to_watched.insert((ata_str.clone(), asset_key), watched);
                                if seen_targets.insert(ata_str.clone()) {
                                    poll_targets.push(ata_str);
                                }
                            }
                        }
                    }
                }
            }
        }

        // Fetch and deduplicate candidate signatures above `from_slot`, skipping failed signatures.
        let mut candidate_sigs: BTreeMap<String, SignatureForAddressEntry> = BTreeMap::new();
        let mut highest_slot = latest_slot.max(from_slot);

        for target in &poll_targets {
            let entries = self
                .adapter
                .rpc()
                .get_signatures_for_address(
                    target,
                    self.config.signatures_per_address,
                    None,
                    None,
                    commitment,
                )
                .await?;

            for entry in entries {
                if entry.slot > highest_slot {
                    highest_slot = entry.slot;
                }
                if entry.slot <= from_slot {
                    continue;
                }
                if entry.err.is_some() {
                    continue;
                }
                candidate_sigs
                    .entry(entry.signature.clone())
                    .or_insert(entry);
            }
        }

        let mut deposits = Vec::new();

        for (signature, sig_entry) in candidate_sigs {
            let Some(tx) = self
                .adapter
                .rpc()
                .get_transaction(&signature, commitment)
                .await?
            else {
                continue;
            };

            if tx.slot <= from_slot {
                continue;
            }
            if tx.slot > highest_slot {
                highest_slot = tx.slot;
            }

            let Some(meta) = &tx.meta else {
                continue;
            };
            // Strictly skip failed transactions.
            if meta.err.is_some() {
                continue;
            }

            let account_keys = Self::extract_account_keys(&tx);
            let confirmations = self.compute_confirmations(tx.slot, latest_slot, &sig_entry);
            let observed_at = tx
                .block_time
                .or(sig_entry.block_time)
                .and_then(|ts| DateTime::from_timestamp(ts, 0))
                .unwrap_or_else(Utc::now);

            // 1. Native SOL balance increases: postBalances[i] - preBalances[i]
            if let Some(sol_asset) = &self.native_asset {
                let native_sender = account_keys
                    .iter()
                    .enumerate()
                    .find_map(|(idx, addr)| {
                        let pre = meta.pre_balances.get(idx).copied().unwrap_or(0);
                        let post = meta.post_balances.get(idx).copied().unwrap_or(0);
                        (pre > post).then(|| addr.clone())
                    })
                    .or_else(|| account_keys.first().cloned());

                for (idx, addr) in account_keys.iter().enumerate() {
                    let Some(watched) =
                        watched_by_addr_asset.get(&(addr.clone(), sol_asset.asset_id.clone()))
                    else {
                        continue;
                    };

                    let pre = meta.pre_balances.get(idx).copied().unwrap_or(0);
                    let post = meta.post_balances.get(idx).copied().unwrap_or(0);
                    if post <= pre {
                        continue;
                    }

                    let delta = u128::from(post - pre);
                    let from_address = native_sender
                        .as_ref()
                        .filter(|sender| *sender != addr)
                        .cloned();

                    deposits.push(ObservedDeposit {
                        chain: ChainId::Solana,
                        asset_id: sol_asset.asset_id.clone(),
                        tx_hash: signature.clone(),
                        output_index: u32::try_from(idx).ok(),
                        from_address,
                        to_address: watched.address.clone(),
                        memo_tag: watched.memo_tag.clone(),
                        amount: sol_asset.from_atomic(delta),
                        amount_atomic: Some(delta),
                        script_pubkey: None,
                        confirmations,
                        block_height: Some(tx.slot),
                        block_hash: None,
                        observed_at,
                    });
                }
            }

            // 2. SPL token balance increases: postTokenBalances vs preTokenBalances
            let mut pre_token_by_idx_mint: HashMap<(u32, String), u128> = HashMap::new();
            let mut post_token_by_idx_mint: HashMap<(u32, String), u128> = HashMap::new();

            for pre_tb in &meta.pre_token_balances {
                let amt = pre_tb.ui_token_amount.amount.parse::<u128>().map_err(|e| {
                    SigwardError::Rpc(format!(
                        "invalid preTokenBalances amount '{}' in tx {signature}: {e}",
                        pre_tb.ui_token_amount.amount
                    ))
                })?;
                pre_token_by_idx_mint.insert((pre_tb.account_index, pre_tb.mint.clone()), amt);
            }

            for post_tb in &meta.post_token_balances {
                let amt = post_tb
                    .ui_token_amount
                    .amount
                    .parse::<u128>()
                    .map_err(|e| {
                        SigwardError::Rpc(format!(
                            "invalid postTokenBalances amount '{}' in tx {signature}: {e}",
                            post_tb.ui_token_amount.amount
                        ))
                    })?;
                post_token_by_idx_mint.insert((post_tb.account_index, post_tb.mint.clone()), amt);
            }

            // Identify SPL sender per mint (first owner whose token balance decreased).
            let mut spl_sender_by_mint: HashMap<String, String> = HashMap::new();
            for pre_tb in &meta.pre_token_balances {
                let pre_amt = pre_token_by_idx_mint
                    .get(&(pre_tb.account_index, pre_tb.mint.clone()))
                    .copied()
                    .unwrap_or(0);
                let post_amt = post_token_by_idx_mint
                    .get(&(pre_tb.account_index, pre_tb.mint.clone()))
                    .copied()
                    .unwrap_or(0);
                if pre_amt > post_amt {
                    if let Some(owner) = &pre_tb.owner {
                        spl_sender_by_mint
                            .entry(pre_tb.mint.clone())
                            .or_insert_with(|| owner.clone());
                    }
                }
            }

            for post_tb in &meta.post_token_balances {
                let Some(token_asset) = self.spl_assets_by_mint.get(&post_tb.mint) else {
                    continue;
                };

                let post_amt = post_token_by_idx_mint
                    .get(&(post_tb.account_index, post_tb.mint.clone()))
                    .copied()
                    .unwrap_or(0);
                let pre_amt = pre_token_by_idx_mint
                    .get(&(post_tb.account_index, post_tb.mint.clone()))
                    .copied()
                    .unwrap_or(0);

                if post_amt <= pre_amt {
                    continue;
                }

                // Match by token account owner first, then by ATA pubkey in account_keys.
                let matched_watched = post_tb
                    .owner
                    .as_ref()
                    .and_then(|owner| {
                        watched_by_addr_asset
                            .get(&(owner.clone(), token_asset.asset_id.clone()))
                            .copied()
                    })
                    .or_else(|| {
                        let acct_key = account_keys.get(post_tb.account_index as usize)?;
                        watched_by_addr_asset
                            .get(&(acct_key.clone(), token_asset.asset_id.clone()))
                            .copied()
                            .or_else(|| {
                                ata_to_watched
                                    .get(&(acct_key.clone(), token_asset.asset_id.clone()))
                                    .copied()
                            })
                    });

                let Some(watched) = matched_watched else {
                    continue;
                };

                let delta = post_amt - pre_amt;
                let from_address = spl_sender_by_mint
                    .get(&post_tb.mint)
                    .filter(|s| *s != &watched.address)
                    .cloned()
                    .or_else(|| {
                        account_keys
                            .first()
                            .filter(|s| *s != &watched.address)
                            .cloned()
                    });

                deposits.push(ObservedDeposit {
                    chain: ChainId::Solana,
                    asset_id: token_asset.asset_id.clone(),
                    tx_hash: signature.clone(),
                    output_index: Some(post_tb.account_index),
                    from_address,
                    to_address: watched.address.clone(),
                    memo_tag: watched.memo_tag.clone(),
                    amount: token_asset.from_atomic(delta),
                    amount_atomic: Some(delta),
                    script_pubkey: None,
                    confirmations,
                    block_height: Some(tx.slot),
                    block_hash: None,
                    observed_at,
                });
            }
        }

        deposits.sort_by(|a, b| {
            a.block_height
                .cmp(&b.block_height)
                .then_with(|| a.tx_hash.cmp(&b.tx_hash))
                .then_with(|| a.output_index.cmp(&b.output_index))
                .then_with(|| a.asset_id.cmp(&b.asset_id))
        });

        Ok(MonitorPollResult {
            deposits,
            new_cursor: SyncCursor {
                last_block_height: highest_slot,
                last_block_hash: None,
            },
        })
    }

    async fn get_tx_status(&self, tx_hash: &str) -> SigwardResult<TxStatusResult> {
        self.adapter.get_tx_status(tx_hash).await
    }
}
