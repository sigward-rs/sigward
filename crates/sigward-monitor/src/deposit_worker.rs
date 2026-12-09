//! Multi-chain deposit watcher and in-flight transaction confirmation tracker.
//!
//! Covers all 9 chains registered in [`ChainRegistry`]:
//! - Loads & persists `SyncCursor` per chain in `chain_sync_cursors` so restarts never skip blocks.
//! - Records observed deposits (`confirming` -> `confirmed`), persists UTXO `script_pubkey` & `vout`
//!   for UTXO chains, and handles multi-block jumps accurately (fixing the legacy `req && < req + 1` bug).
//! - Tracks in-flight `confirming` withdrawals via `ChainMonitor::get_tx_status`, advancing them to
//!   `completed` or `failed` and enqueueing canonical webhooks via [`WebhookDispatcher`].
//! - Advances in-flight `gas_tank_fundings` from `broadcasting` to `confirmed` / `failed`.

use std::str::FromStr;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::Utc;
use sigward_chains::{
    ChainMonitor, ChainRegistry, ObservedDeposit, OnChainTxState, SyncCursor, WatchedAddress,
};
use sigward_db::{
    ChainSyncCursorRow, Database, DbError, DbPool, DepositAddressRow, GasTankFundingRow,
    NewTransaction, TransactionRow, UpsertUtxo, UtxoRow,
};
use sigward_models::{
    AddressStrategy, AssetConfig, AssetRegistry, ChainFamily, ChainId, SigwardError, SigwardResult,
    TransactionDirection, TransactionStatus,
};
use uuid::Uuid;

use crate::webhook::{CustodyWebhookEvent, WebhookDispatcher, WebhookEventType};

/// Outcome of evaluating a deposit's confirmation state transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DepositTransition {
    /// Emit `deposit.confirming` (deposit is newly observed below `required_confirmations`
    /// or gained its first confirmation while still below threshold).
    EmitConfirming,
    /// Emit `deposit.confirmed` (deposit crossed `confirmations >= required_confirmations`,
    /// regardless of how many blocks elapsed in one poll jump).
    EmitConfirmed,
    /// No new webhook event should be emitted (already emitted for this phase or terminal).
    NoWebhook,
}

/// Pure, deterministic confirmation state-machine transition for deposits.
///
/// Fixes the legacy `confirmations >= req && confirmations < req + 1` bug: any transition
/// from a non-`Completed` state into `new_confirmations >= required_confirmations` emits
/// [`DepositTransition::EmitConfirmed`], even when multiple blocks elapse between polls.
pub fn evaluate_deposit_transition(
    previous_status: Option<TransactionStatus>,
    new_confirmations: u32,
    required_confirmations: u32,
) -> DepositTransition {
    let threshold = required_confirmations.max(1);
    let is_confirmed_now = new_confirmations >= threshold;

    match previous_status {
        None => {
            if is_confirmed_now {
                DepositTransition::EmitConfirmed
            } else {
                DepositTransition::EmitConfirming
            }
        }
        Some(TransactionStatus::Completed) => DepositTransition::NoWebhook,
        Some(prev) if prev.is_terminal() => DepositTransition::NoWebhook,
        Some(TransactionStatus::PendingConfirmation) => {
            if is_confirmed_now {
                DepositTransition::EmitConfirmed
            } else if new_confirmations > 0 {
                DepositTransition::EmitConfirming
            } else {
                DepositTransition::NoWebhook
            }
        }
        Some(_) => {
            if is_confirmed_now {
                DepositTransition::EmitConfirmed
            } else {
                DepositTransition::NoWebhook
            }
        }
    }
}

/// Pure confirmation state-machine transition for in-flight withdrawals.
pub fn evaluate_withdrawal_transition(
    previous_status: TransactionStatus,
    state: OnChainTxState,
    new_confirmations: u32,
    required_confirmations: u32,
) -> Option<WebhookEventType> {
    if previous_status.is_terminal() {
        return None;
    }
    match state {
        OnChainTxState::Failed | OnChainTxState::Dropped => {
            Some(WebhookEventType::WithdrawalFailed)
        }
        OnChainTxState::Confirmed => Some(WebhookEventType::WithdrawalCompleted),
        OnChainTxState::Confirming | OnChainTxState::Pending => {
            let threshold = required_confirmations.max(1);
            if new_confirmations >= threshold {
                Some(WebhookEventType::WithdrawalCompleted)
            } else if new_confirmations > 0 && previous_status != TransactionStatus::Confirming {
                Some(WebhookEventType::WithdrawalConfirming)
            } else {
                None
            }
        }
        OnChainTxState::Unknown => None,
    }
}

/// Summary metrics for a single chain poll iteration.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ChainPollSummary {
    pub chain: Option<ChainId>,
    pub deposits_observed: usize,
    pub deposits_confirmed: usize,
    pub withdrawals_completed: usize,
    pub withdrawals_failed: usize,
    pub gas_fundings_updated: usize,
    pub new_cursor_height: Option<u64>,
}

// ---------------------------------------------------------------------------
// Storage Abstraction (Postgres + In-Memory for Tests)
// ---------------------------------------------------------------------------

/// Persistence abstraction backing [`DepositWatcher`].
#[async_trait]
pub trait DepositStore: Send + Sync {
    async fn get_cursor(&self, chain: ChainId) -> SigwardResult<Option<ChainSyncCursorRow>>;

    async fn upsert_cursor(
        &self,
        chain: ChainId,
        last_block_height: i64,
        last_block_hash: Option<&str>,
    ) -> SigwardResult<ChainSyncCursorRow>;

    async fn list_active_deposit_addresses(
        &self,
        chain: ChainId,
    ) -> SigwardResult<Vec<DepositAddressRow>>;

    async fn mark_deposit_address_used(&self, id: Uuid) -> SigwardResult<()>;

    async fn create_transaction_idempotent(
        &self,
        input: &NewTransaction,
    ) -> SigwardResult<(TransactionRow, bool)>;

    async fn list_in_flight_transactions(
        &self,
        chain: ChainId,
    ) -> SigwardResult<Vec<TransactionRow>>;

    async fn update_transaction_confirmations(
        &self,
        id: Uuid,
        confirmations: i32,
        block_number: Option<i64>,
        block_hash: Option<&str>,
    ) -> SigwardResult<TransactionRow>;

    async fn mark_transaction_failed(
        &self,
        id: Uuid,
        reason: &str,
    ) -> SigwardResult<TransactionRow>;

    async fn upsert_utxo(&self, input: &UpsertUtxo) -> SigwardResult<UtxoRow>;

    async fn list_pending_gas_fundings(
        &self,
        chain: ChainId,
    ) -> SigwardResult<Vec<GasTankFundingRow>>;

    async fn mark_gas_funding_confirmed(&self, id: Uuid) -> SigwardResult<GasTankFundingRow>;

    async fn mark_gas_funding_failed(
        &self,
        id: Uuid,
        reason: &str,
    ) -> SigwardResult<GasTankFundingRow>;
}

fn map_db_err(err: DbError) -> SigwardError {
    SigwardError::Database(err.to_string())
}

/// PostgreSQL-backed [`DepositStore`] delegating to `sigward-db` repositories.
#[derive(Debug, Clone)]
pub struct PostgresDepositStore {
    db: Database,
}

impl PostgresDepositStore {
    pub fn new(pool: DbPool) -> Self {
        Self {
            db: Database::new(pool),
        }
    }
}

#[async_trait]
impl DepositStore for PostgresDepositStore {
    async fn get_cursor(&self, chain: ChainId) -> SigwardResult<Option<ChainSyncCursorRow>> {
        self.db.cursors().get(chain).await.map_err(map_db_err)
    }

    async fn upsert_cursor(
        &self,
        chain: ChainId,
        last_block_height: i64,
        last_block_hash: Option<&str>,
    ) -> SigwardResult<ChainSyncCursorRow> {
        self.db
            .cursors()
            .upsert(chain, last_block_height, last_block_hash)
            .await
            .map_err(map_db_err)
    }

    async fn list_active_deposit_addresses(
        &self,
        chain: ChainId,
    ) -> SigwardResult<Vec<DepositAddressRow>> {
        self.db
            .deposit_addresses()
            .list_active_by_chain(chain)
            .await
            .map_err(map_db_err)
    }

    async fn mark_deposit_address_used(&self, id: Uuid) -> SigwardResult<()> {
        self.db
            .deposit_addresses()
            .mark_used(id)
            .await
            .map_err(map_db_err)
    }

    async fn create_transaction_idempotent(
        &self,
        input: &NewTransaction,
    ) -> SigwardResult<(TransactionRow, bool)> {
        self.db
            .transactions()
            .create_idempotent(input)
            .await
            .map_err(map_db_err)
    }

    async fn list_in_flight_transactions(
        &self,
        chain: ChainId,
    ) -> SigwardResult<Vec<TransactionRow>> {
        self.db
            .transactions()
            .list_in_flight(chain)
            .await
            .map_err(map_db_err)
    }

    async fn update_transaction_confirmations(
        &self,
        id: Uuid,
        confirmations: i32,
        block_number: Option<i64>,
        block_hash: Option<&str>,
    ) -> SigwardResult<TransactionRow> {
        self.db
            .transactions()
            .update_confirmations(id, confirmations, block_number, block_hash)
            .await
            .map_err(map_db_err)
    }

    async fn mark_transaction_failed(
        &self,
        id: Uuid,
        reason: &str,
    ) -> SigwardResult<TransactionRow> {
        self.db
            .transactions()
            .mark_failed(id, reason)
            .await
            .map_err(map_db_err)
    }

    async fn upsert_utxo(&self, input: &UpsertUtxo) -> SigwardResult<UtxoRow> {
        self.db.utxos().upsert(input).await.map_err(map_db_err)
    }

    async fn list_pending_gas_fundings(
        &self,
        chain: ChainId,
    ) -> SigwardResult<Vec<GasTankFundingRow>> {
        self.db
            .gas_tank()
            .list_pending(chain)
            .await
            .map_err(map_db_err)
    }

    async fn mark_gas_funding_confirmed(&self, id: Uuid) -> SigwardResult<GasTankFundingRow> {
        self.db
            .gas_tank()
            .mark_confirmed(id)
            .await
            .map_err(map_db_err)
    }

    async fn mark_gas_funding_failed(
        &self,
        id: Uuid,
        reason: &str,
    ) -> SigwardResult<GasTankFundingRow> {
        self.db
            .gas_tank()
            .mark_failed(id, reason)
            .await
            .map_err(map_db_err)
    }
}

// ---------------------------------------------------------------------------
// DepositWatcher
// ---------------------------------------------------------------------------

/// Multi-chain deposit & confirmation watcher covering all registered [`ChainMonitor`]s.
pub struct DepositWatcher {
    store: Arc<dyn DepositStore>,
    registry: Arc<ChainRegistry>,
    assets: Arc<AssetRegistry>,
    webhooks: Arc<WebhookDispatcher>,
}

impl DepositWatcher {
    /// Creates a PostgreSQL-backed [`DepositWatcher`].
    pub fn new(
        pool: DbPool,
        registry: Arc<ChainRegistry>,
        assets: Arc<AssetRegistry>,
        webhooks: Arc<WebhookDispatcher>,
    ) -> Self {
        Self::with_store(
            Arc::new(PostgresDepositStore::new(pool)),
            registry,
            assets,
            webhooks,
        )
    }

    /// Creates a [`DepositWatcher`] backed by a custom [`DepositStore`] (e.g. for tests).
    pub fn with_store(
        store: Arc<dyn DepositStore>,
        registry: Arc<ChainRegistry>,
        assets: Arc<AssetRegistry>,
        webhooks: Arc<WebhookDispatcher>,
    ) -> Self {
        Self {
            store,
            registry,
            assets,
            webhooks,
        }
    }

    /// Polls every registered chain monitor once (in deterministic chain order).
    pub async fn poll_all_chains(&self) -> Vec<(ChainId, SigwardResult<ChainPollSummary>)> {
        let mut chains: Vec<ChainId> = self.registry.monitors().keys().copied().collect();
        chains.sort();

        let mut results = Vec::with_capacity(chains.len());
        for chain in chains {
            let res = self.poll_chain(chain).await;
            if let Err(ref err) = res {
                tracing::error!(chain = %chain, error = %err, "deposit monitor poll failed");
            }
            results.push((chain, res));
        }
        results
    }

    /// Runs a single poll + confirmation-refresh + gas-funding-refresh cycle for `chain`.
    pub async fn poll_chain(&self, chain: ChainId) -> SigwardResult<ChainPollSummary> {
        let monitor = self.registry.monitor(chain)?;
        let mut summary = ChainPollSummary {
            chain: Some(chain),
            ..Default::default()
        };

        // 1. Poll new deposits using persistent SyncCursor
        let watched_rows = self.store.list_active_deposit_addresses(chain).await?;
        if !watched_rows.is_empty() {
            let watched: Vec<WatchedAddress> = watched_rows
                .iter()
                .map(|r| WatchedAddress {
                    address: r.address.clone(),
                    memo_tag: r.memo_tag.clone(),
                    asset_id: r.asset_id.clone(),
                    derivation_path: r.derivation_path.clone(),
                })
                .collect();

            let stored_cursor = self.store.get_cursor(chain).await?;
            let current_cursor = stored_cursor.as_ref().map(|c| SyncCursor {
                last_block_height: u64::try_from(c.last_block_height).unwrap_or(0),
                last_block_hash: c.last_block_hash.clone(),
            });

            let poll_res = monitor
                .poll_deposits(&watched, current_cursor.as_ref())
                .await?;

            for deposit in &poll_res.deposits {
                if let Err(err) = self
                    .ingest_observed_deposit(deposit, &watched_rows, &mut summary)
                    .await
                {
                    tracing::error!(
                        chain = %chain,
                        tx_hash = %deposit.tx_hash,
                        asset = %deposit.asset_id,
                        error = %err,
                        "failed to ingest observed deposit"
                    );
                }
            }

            // Persist SyncCursor AFTER processing deposits so restarts never skip blocks.
            let prev_height = current_cursor
                .as_ref()
                .map(|c| c.last_block_height)
                .unwrap_or(0);
            let should_save =
                stored_cursor.is_none() || poll_res.new_cursor.last_block_height >= prev_height;
            if should_save {
                let height_i64 =
                    i64::try_from(poll_res.new_cursor.last_block_height).unwrap_or(i64::MAX);
                self.store
                    .upsert_cursor(
                        chain,
                        height_i64,
                        poll_res.new_cursor.last_block_hash.as_deref(),
                    )
                    .await?;
                summary.new_cursor_height = Some(poll_res.new_cursor.last_block_height);
            }
        }

        // 2. Refresh in-flight deposits & withdrawals via ChainMonitor::get_tx_status
        self.refresh_in_flight_transactions(chain, &monitor, &mut summary)
            .await?;

        // 3. Refresh broadcasting gas-tank fundings
        self.refresh_gas_tank_fundings(chain, &monitor, &mut summary)
            .await?;

        Ok(summary)
    }

    async fn ingest_observed_deposit(
        &self,
        deposit: &ObservedDeposit,
        watched_rows: &[DepositAddressRow],
        summary: &mut ChainPollSummary,
    ) -> SigwardResult<()> {
        let asset = self.assets.get(&deposit.asset_id);
        let required_confirmations = asset
            .map(|a| a.required_confirmations)
            .unwrap_or_else(|| deposit.chain.default_required_confirmations())
            .max(1);

        if let Some(cfg) = asset {
            if deposit.amount < cfg.min_deposit {
                tracing::debug!(
                    chain = %deposit.chain,
                    asset = %deposit.asset_id,
                    amount = %deposit.amount,
                    min_deposit = %cfg.min_deposit,
                    tx_hash = %deposit.tx_hash,
                    "ignoring deposit below min_deposit threshold"
                );
                return Ok(());
            }
        }

        let matched = find_matching_deposit_address(deposit, watched_rows, asset);
        if let Some(addr_row) = matched {
            if !addr_row.is_used {
                let _ = self.store.mark_deposit_address_used(addr_row.id).await;
            }
        }

        // Persist UTXO script_pubkey & vout for UTXO chains so Sweeper & Withdrawals can spend it.
        if deposit.chain.family() == ChainFamily::Utxo {
            let amount_satoshis = match deposit.amount_atomic {
                Some(atomic) => i64::try_from(atomic).unwrap_or(i64::MAX),
                None => asset
                    .and_then(|cfg| cfg.to_atomic(deposit.amount).ok())
                    .and_then(|v| i64::try_from(v).ok())
                    .unwrap_or(0),
            };
            if amount_satoshis > 0 {
                let derivation_path = matched
                    .map(|m| m.derivation_path.clone())
                    .unwrap_or_default();
                let utxo = UpsertUtxo {
                    chain: deposit.chain,
                    asset_id: deposit.asset_id.clone(),
                    account_id: matched.map(|m| m.account_id),
                    deposit_address_id: matched.map(|m| m.id),
                    tx_hash: deposit.tx_hash.clone(),
                    vout: i32::try_from(deposit.output_index.unwrap_or(0)).unwrap_or(0),
                    address: deposit.to_address.clone(),
                    derivation_path,
                    script_pubkey: deposit.script_pubkey.clone().unwrap_or_default(),
                    amount: deposit.amount,
                    amount_satoshis,
                    confirmations: i32::try_from(deposit.confirmations).unwrap_or(i32::MAX),
                    block_height: deposit
                        .block_height
                        .map(|h| i64::try_from(h).unwrap_or(i64::MAX)),
                };
                self.store.upsert_utxo(&utxo).await?;
            }
        }

        let idempotency_key = deposit_idempotency_key(deposit);
        let initial_status = if deposit.confirmations >= required_confirmations {
            TransactionStatus::Completed
        } else if deposit.confirmations > 0 {
            TransactionStatus::Confirming
        } else {
            TransactionStatus::PendingConfirmation
        };

        let mut metadata = serde_json::json!({
            "output_index": deposit.output_index,
            "script_pubkey": deposit.script_pubkey,
            "observed_at": deposit.observed_at.to_rfc3339(),
        });
        if let Some(addr_row) = matched {
            metadata["deposit_address_id"] = serde_json::json!(addr_row.id);
            metadata["derivation_path"] = serde_json::json!(addr_row.derivation_path);
            if let Some(ref ext_user) = addr_row.external_user_id {
                metadata["external_user_id"] = serde_json::json!(ext_user);
            }
        }

        let new_tx = NewTransaction {
            external_id: None,
            idempotency_key: Some(idempotency_key),
            direction: TransactionDirection::Deposit,
            chain: deposit.chain,
            asset_id: deposit.asset_id.clone(),
            source_account_id: None,
            source_address: deposit.from_address.clone(),
            dest_account_id: matched.map(|m| m.account_id),
            dest_address: deposit.to_address.clone(),
            memo_tag: deposit.memo_tag.clone(),
            amount: deposit.amount,
            fee: None,
            fee_asset_id: None,
            tx_hash: Some(deposit.tx_hash.clone()),
            confirmations: i32::try_from(deposit.confirmations).unwrap_or(i32::MAX),
            required_confirmations: i32::try_from(required_confirmations).unwrap_or(1),
            block_number: deposit
                .block_height
                .map(|h| i64::try_from(h).unwrap_or(i64::MAX)),
            block_hash: deposit.block_hash.clone(),
            status: initial_status,
            requires_approval: false,
            matched_rule_id: None,
            auto_approve_after: None,
            callback_url: matched.and_then(|m| m.callback_url.clone()),
            note: None,
            metadata,
        };

        let (existing_or_new, inserted) = self.store.create_transaction_idempotent(&new_tx).await?;
        let prev_status = if inserted {
            summary.deposits_observed += 1;
            None
        } else {
            TransactionStatus::from_str(&existing_or_new.status).ok()
        };

        // If already existed and gained confirmations, update the transaction row.
        let effective_row = if !inserted
            && i32::try_from(deposit.confirmations).unwrap_or(i32::MAX)
                > existing_or_new.confirmations
            && !prev_status.is_some_and(|s| s.is_terminal())
        {
            self.store
                .update_transaction_confirmations(
                    existing_or_new.id,
                    i32::try_from(deposit.confirmations).unwrap_or(i32::MAX),
                    deposit
                        .block_height
                        .map(|h| i64::try_from(h).unwrap_or(i64::MAX)),
                    deposit.block_hash.as_deref(),
                )
                .await?
        } else {
            existing_or_new
        };

        let transition =
            evaluate_deposit_transition(prev_status, deposit.confirmations, required_confirmations);
        match transition {
            DepositTransition::EmitConfirming => {
                self.enqueue_tx_webhook(
                    &effective_row,
                    WebhookEventType::DepositConfirming,
                    deposit.confirmations,
                    required_confirmations,
                    deposit.block_height,
                    None,
                )
                .await?;
            }
            DepositTransition::EmitConfirmed => {
                summary.deposits_confirmed += 1;
                self.enqueue_tx_webhook(
                    &effective_row,
                    WebhookEventType::DepositConfirmed,
                    deposit.confirmations,
                    required_confirmations,
                    deposit.block_height,
                    None,
                )
                .await?;
            }
            DepositTransition::NoWebhook => {}
        }

        Ok(())
    }

    async fn refresh_in_flight_transactions(
        &self,
        chain: ChainId,
        monitor: &Arc<dyn ChainMonitor>,
        summary: &mut ChainPollSummary,
    ) -> SigwardResult<()> {
        let in_flight = self.store.list_in_flight_transactions(chain).await?;
        for tx in in_flight {
            let Some(ref tx_hash) = tx.tx_hash else {
                continue;
            };
            let prev_status = match TransactionStatus::from_str(&tx.status) {
                Ok(s) => s,
                Err(_) => continue,
            };
            let direction = match TransactionDirection::from_str(&tx.direction) {
                Ok(d) => d,
                Err(_) => continue,
            };

            let status_res = match monitor.get_tx_status(tx_hash).await {
                Ok(s) => s,
                Err(err) => {
                    tracing::warn!(
                        chain = %chain,
                        tx_id = %tx.id,
                        tx_hash = %tx_hash,
                        error = %err,
                        "failed to query on-chain status for in-flight transaction"
                    );
                    continue;
                }
            };

            let required_confs = u32::try_from(tx.required_confirmations.max(1)).unwrap_or(1);

            match status_res.state {
                OnChainTxState::Failed | OnChainTxState::Dropped => {
                    let reason = status_res.failure_reason.clone().unwrap_or_else(|| {
                        if status_res.state == OnChainTxState::Dropped {
                            "transaction dropped from mempool".to_string()
                        } else {
                            "transaction failed on-chain".to_string()
                        }
                    });
                    let updated = self.store.mark_transaction_failed(tx.id, &reason).await?;
                    if direction == TransactionDirection::Withdrawal {
                        summary.withdrawals_failed += 1;
                        self.enqueue_tx_webhook(
                            &updated,
                            WebhookEventType::WithdrawalFailed,
                            status_res.confirmations,
                            required_confs,
                            status_res.block_height,
                            Some(reason),
                        )
                        .await?;
                    }
                }
                OnChainTxState::Confirmed
                | OnChainTxState::Confirming
                | OnChainTxState::Pending => {
                    let effective_confs = if status_res.state == OnChainTxState::Confirmed {
                        status_res.confirmations.max(required_confs)
                    } else {
                        status_res.confirmations
                    };

                    let block_num = status_res
                        .block_height
                        .map(|h| i64::try_from(h).unwrap_or(i64::MAX));
                    let updated = self
                        .store
                        .update_transaction_confirmations(
                            tx.id,
                            i32::try_from(effective_confs).unwrap_or(i32::MAX),
                            block_num,
                            status_res.block_hash.as_deref(),
                        )
                        .await?;

                    // Keep UTXO confirmation count synchronized for UTXO deposits.
                    if direction == TransactionDirection::Deposit
                        && chain.family() == ChainFamily::Utxo
                    {
                        self.sync_utxo_confirmations_for_tx(
                            chain,
                            &updated,
                            effective_confs,
                            block_num,
                        )
                        .await;
                    }

                    match direction {
                        TransactionDirection::Deposit => {
                            let transition = evaluate_deposit_transition(
                                Some(prev_status),
                                effective_confs,
                                required_confs,
                            );
                            match transition {
                                DepositTransition::EmitConfirming => {
                                    self.enqueue_tx_webhook(
                                        &updated,
                                        WebhookEventType::DepositConfirming,
                                        effective_confs,
                                        required_confs,
                                        status_res.block_height,
                                        None,
                                    )
                                    .await?;
                                }
                                DepositTransition::EmitConfirmed => {
                                    summary.deposits_confirmed += 1;
                                    self.enqueue_tx_webhook(
                                        &updated,
                                        WebhookEventType::DepositConfirmed,
                                        effective_confs,
                                        required_confs,
                                        status_res.block_height,
                                        None,
                                    )
                                    .await?;
                                }
                                DepositTransition::NoWebhook => {}
                            }
                        }
                        TransactionDirection::Withdrawal => {
                            if let Some(event_type) = evaluate_withdrawal_transition(
                                prev_status,
                                status_res.state,
                                effective_confs,
                                required_confs,
                            ) {
                                if event_type == WebhookEventType::WithdrawalCompleted {
                                    summary.withdrawals_completed += 1;
                                }
                                self.enqueue_tx_webhook(
                                    &updated,
                                    event_type,
                                    effective_confs,
                                    required_confs,
                                    status_res.block_height,
                                    None,
                                )
                                .await?;
                            }
                        }
                        _ => {}
                    }
                }
                OnChainTxState::Unknown => {
                    tracing::debug!(
                        chain = %chain,
                        tx_id = %tx.id,
                        tx_hash = %tx_hash,
                        "in-flight transaction not yet visible on RPC node"
                    );
                }
            }
        }
        Ok(())
    }

    async fn sync_utxo_confirmations_for_tx(
        &self,
        chain: ChainId,
        tx: &TransactionRow,
        confirmations: u32,
        block_height: Option<i64>,
    ) {
        let Some(ref tx_hash) = tx.tx_hash else {
            return;
        };
        let vout = tx
            .metadata
            .get("output_index")
            .and_then(|v| v.as_u64())
            .and_then(|v| i32::try_from(v).ok())
            .unwrap_or(0);
        let script_pubkey = tx
            .metadata
            .get("script_pubkey")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();
        let derivation_path = tx
            .metadata
            .get("derivation_path")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();
        let deposit_address_id = tx
            .metadata
            .get("deposit_address_id")
            .and_then(|v| v.as_str())
            .and_then(|s| Uuid::parse_str(s).ok());

        let amount_satoshis = self
            .assets
            .get(&tx.asset_id)
            .and_then(|cfg| cfg.to_atomic(tx.amount).ok())
            .and_then(|v| i64::try_from(v).ok())
            .unwrap_or(0);

        if amount_satoshis <= 0 {
            return;
        }

        let input = UpsertUtxo {
            chain,
            asset_id: tx.asset_id.clone(),
            account_id: tx.dest_account_id,
            deposit_address_id,
            tx_hash: tx_hash.clone(),
            vout,
            address: tx.dest_address.clone(),
            derivation_path,
            script_pubkey,
            amount: tx.amount,
            amount_satoshis,
            confirmations: i32::try_from(confirmations).unwrap_or(i32::MAX),
            block_height,
        };
        if let Err(err) = self.store.upsert_utxo(&input).await {
            tracing::warn!(
                chain = %chain,
                tx_hash = %tx_hash,
                error = %err,
                "failed to sync UTXO confirmations"
            );
        }
    }

    async fn refresh_gas_tank_fundings(
        &self,
        chain: ChainId,
        monitor: &Arc<dyn ChainMonitor>,
        summary: &mut ChainPollSummary,
    ) -> SigwardResult<()> {
        let pending = self.store.list_pending_gas_fundings(chain).await?;
        for funding in pending {
            let Some(ref tx_hash) = funding.tx_hash else {
                continue;
            };
            let status = match monitor.get_tx_status(tx_hash).await {
                Ok(s) => s,
                Err(err) => {
                    tracing::warn!(
                        chain = %chain,
                        funding_id = %funding.id,
                        tx_hash = %tx_hash,
                        error = %err,
                        "failed to query gas-tank funding status"
                    );
                    continue;
                }
            };

            match status.state {
                OnChainTxState::Confirmed => {
                    self.store.mark_gas_funding_confirmed(funding.id).await?;
                    summary.gas_fundings_updated += 1;
                }
                OnChainTxState::Confirming if status.confirmations >= 1 => {
                    self.store.mark_gas_funding_confirmed(funding.id).await?;
                    summary.gas_fundings_updated += 1;
                }
                OnChainTxState::Failed | OnChainTxState::Dropped => {
                    let reason = status
                        .failure_reason
                        .unwrap_or_else(|| "gas funding transaction failed".to_string());
                    self.store
                        .mark_gas_funding_failed(funding.id, &reason)
                        .await?;
                    summary.gas_fundings_updated += 1;
                }
                _ => {}
            }
        }
        Ok(())
    }

    async fn enqueue_tx_webhook(
        &self,
        tx: &TransactionRow,
        event_type: WebhookEventType,
        confirmations: u32,
        required_confirmations: u32,
        block_height: Option<u64>,
        failure_reason: Option<String>,
    ) -> SigwardResult<()> {
        let chain = ChainId::from_str(&tx.chain)?;
        let tx_hash = tx.tx_hash.clone().unwrap_or_default();
        let dedup_key = format!(
            "{}:{}:{}:{}:{}:{}:{}",
            event_type.as_str(),
            tx.id,
            chain.as_str(),
            tx_hash,
            tx.asset_id,
            tx.dest_address,
            tx.memo_tag.as_deref().unwrap_or("")
        );

        let event = CustodyWebhookEvent {
            event_type,
            asset_id: tx.asset_id.clone(),
            chain,
            to_address: tx.dest_address.clone(),
            memo_tag: tx.memo_tag.clone(),
            amount: tx.amount,
            tx_hash,
            confirmations,
            required_confirmations,
            timestamp: Utc::now(),
            transaction_id: Some(tx.id),
            external_id: tx.external_id.clone(),
            from_address: tx.source_address.clone(),
            block_height: block_height
                .or_else(|| tx.block_number.and_then(|b| u64::try_from(b).ok())),
            failure_reason,
            dedup_key: Some(dedup_key),
        };
        self.webhooks.enqueue_custody_event(&event).await?;
        Ok(())
    }
}

fn addresses_equal(chain: ChainId, a: &str, b: &str) -> bool {
    match chain.family() {
        ChainFamily::Evm => a.trim().eq_ignore_ascii_case(b.trim()),
        _ => a.trim() == b.trim(),
    }
}

fn find_matching_deposit_address<'a>(
    deposit: &ObservedDeposit,
    watched: &'a [DepositAddressRow],
    asset: Option<&AssetConfig>,
) -> Option<&'a DepositAddressRow> {
    let shared_tag_mode = asset
        .map(|a| a.address_strategy == AddressStrategy::SharedOmnibusWithTag)
        .unwrap_or_else(|| {
            deposit.chain.default_address_strategy() == AddressStrategy::SharedOmnibusWithTag
        });

    if shared_tag_mode {
        if let Some(ref tag) = deposit.memo_tag {
            if let Some(exact) = watched.iter().find(|w| {
                addresses_equal(deposit.chain, &w.address, &deposit.to_address)
                    && w.memo_tag.as_deref() == Some(tag.as_str())
            }) {
                return Some(exact);
            }
        }
    }

    watched.iter().find(|w| {
        addresses_equal(deposit.chain, &w.address, &deposit.to_address)
            && w.memo_tag == deposit.memo_tag
    })
}

fn deposit_idempotency_key(deposit: &ObservedDeposit) -> String {
    let addr = match deposit.chain.family() {
        ChainFamily::Evm => deposit.to_address.trim().to_ascii_lowercase(),
        _ => deposit.to_address.trim().to_string(),
    };
    format!(
        "deposit:{}:{}:{}:{}:{}",
        deposit.chain.as_str(),
        deposit.tx_hash.trim(),
        deposit.asset_id.trim(),
        addr,
        deposit.memo_tag.as_deref().unwrap_or("")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::webhook::test_support::InMemoryWebhookStore;
    use crate::webhook::WebhookConfig;
    use rust_decimal::Decimal;
    use sigward_chains::{MonitorPollResult, TxStatusResult};
    use sigward_models::{NetworkMode, SignatureAlgorithm};
    use std::collections::HashMap;
    use tokio::sync::Mutex;

    #[derive(Default)]
    struct InMemoryDepositStore {
        cursors: Mutex<HashMap<ChainId, ChainSyncCursorRow>>,
        addresses: Mutex<Vec<DepositAddressRow>>,
        transactions: Mutex<Vec<TransactionRow>>,
        utxos: Mutex<Vec<UtxoRow>>,
        gas_fundings: Mutex<Vec<GasTankFundingRow>>,
    }

    impl InMemoryDepositStore {
        fn new() -> Self {
            Self::default()
        }

        async fn add_deposit_address(
            &self,
            chain: ChainId,
            asset_id: &str,
            address: &str,
            memo_tag: Option<&str>,
            derivation_path: &str,
            strategy: AddressStrategy,
        ) -> DepositAddressRow {
            let now = Utc::now();
            let row = DepositAddressRow {
                id: Uuid::new_v4(),
                account_id: Uuid::new_v4(),
                chain: chain.as_str().to_string(),
                asset_id: asset_id.to_string(),
                external_user_id: Some("user-42".to_string()),
                address: address.to_string(),
                memo_tag: memo_tag.map(str::to_string),
                derivation_path: derivation_path.to_string(),
                derivation_index: 0,
                address_strategy: strategy.as_str().to_string(),
                callback_url: None,
                label: None,
                is_used: false,
                status: "active".to_string(),
                created_at: now,
                updated_at: now,
            };
            self.addresses.lock().await.push(row.clone());
            row
        }

        async fn insert_tx(&self, tx: TransactionRow) {
            self.transactions.lock().await.push(tx);
        }
    }

    #[async_trait]
    impl DepositStore for InMemoryDepositStore {
        async fn get_cursor(&self, chain: ChainId) -> SigwardResult<Option<ChainSyncCursorRow>> {
            Ok(self.cursors.lock().await.get(&chain).cloned())
        }

        async fn upsert_cursor(
            &self,
            chain: ChainId,
            last_block_height: i64,
            last_block_hash: Option<&str>,
        ) -> SigwardResult<ChainSyncCursorRow> {
            let row = ChainSyncCursorRow {
                chain: chain.as_str().to_string(),
                last_block_height,
                last_block_hash: last_block_hash.map(str::to_string),
                updated_at: Utc::now(),
            };
            self.cursors.lock().await.insert(chain, row.clone());
            Ok(row)
        }

        async fn list_active_deposit_addresses(
            &self,
            chain: ChainId,
        ) -> SigwardResult<Vec<DepositAddressRow>> {
            Ok(self
                .addresses
                .lock()
                .await
                .iter()
                .filter(|a| a.chain == chain.as_str() && a.status == "active")
                .cloned()
                .collect())
        }

        async fn mark_deposit_address_used(&self, id: Uuid) -> SigwardResult<()> {
            if let Some(a) = self.addresses.lock().await.iter_mut().find(|a| a.id == id) {
                a.is_used = true;
            }
            Ok(())
        }

        async fn create_transaction_idempotent(
            &self,
            input: &NewTransaction,
        ) -> SigwardResult<(TransactionRow, bool)> {
            let mut guard = self.transactions.lock().await;
            if let Some(ref key) = input.idempotency_key {
                if let Some(existing) = guard
                    .iter()
                    .find(|t| t.idempotency_key.as_deref() == Some(key.as_str()))
                {
                    return Ok((existing.clone(), false));
                }
            }
            let now = Utc::now();
            let completed_at = if input.status == TransactionStatus::Completed {
                Some(now)
            } else {
                None
            };
            let row = TransactionRow {
                id: Uuid::new_v4(),
                external_id: input.external_id.clone(),
                idempotency_key: input.idempotency_key.clone(),
                direction: input.direction.as_str().to_string(),
                chain: input.chain.as_str().to_string(),
                asset_id: input.asset_id.clone(),
                source_account_id: input.source_account_id,
                source_address: input.source_address.clone(),
                dest_account_id: input.dest_account_id,
                dest_address: input.dest_address.clone(),
                memo_tag: input.memo_tag.clone(),
                amount: input.amount,
                fee: input.fee,
                fee_asset_id: input.fee_asset_id.clone(),
                tx_hash: input.tx_hash.clone(),
                raw_tx: None,
                signed_tx: None,
                confirmations: input.confirmations,
                required_confirmations: input.required_confirmations,
                block_number: input.block_number,
                block_hash: input.block_hash.clone(),
                status: input.status.as_str().to_string(),
                sub_status: None,
                failure_reason: None,
                requires_approval: input.requires_approval,
                matched_rule_id: input.matched_rule_id,
                auto_approve_after: input.auto_approve_after,
                callback_url: input.callback_url.clone(),
                note: input.note.clone(),
                metadata: input.metadata.clone(),
                created_at: now,
                updated_at: now,
                signed_at: None,
                broadcast_at: None,
                confirmed_at: completed_at,
                completed_at,
            };
            guard.push(row.clone());
            Ok((row, true))
        }

        async fn list_in_flight_transactions(
            &self,
            chain: ChainId,
        ) -> SigwardResult<Vec<TransactionRow>> {
            Ok(self
                .transactions
                .lock()
                .await
                .iter()
                .filter(|t| {
                    t.chain == chain.as_str()
                        && matches!(
                            t.status.as_str(),
                            "broadcasting" | "pending_confirmation" | "confirming"
                        )
                })
                .cloned()
                .collect())
        }

        async fn update_transaction_confirmations(
            &self,
            id: Uuid,
            confirmations: i32,
            block_number: Option<i64>,
            block_hash: Option<&str>,
        ) -> SigwardResult<TransactionRow> {
            let mut guard = self.transactions.lock().await;
            let row = guard
                .iter_mut()
                .find(|t| t.id == id)
                .ok_or_else(|| SigwardError::NotFound(format!("tx {id}")))?;
            row.confirmations = confirmations;
            if let Some(b) = block_number {
                row.block_number = Some(b);
            }
            if let Some(h) = block_hash {
                row.block_hash = Some(h.to_string());
            }
            if confirmations >= row.required_confirmations {
                row.status = "completed".to_string();
                let now = Utc::now();
                if row.confirmed_at.is_none() {
                    row.confirmed_at = Some(now);
                }
                if row.completed_at.is_none() {
                    row.completed_at = Some(now);
                }
            } else if confirmations > 0 {
                row.status = "confirming".to_string();
            }
            Ok(row.clone())
        }

        async fn mark_transaction_failed(
            &self,
            id: Uuid,
            reason: &str,
        ) -> SigwardResult<TransactionRow> {
            let mut guard = self.transactions.lock().await;
            let row = guard
                .iter_mut()
                .find(|t| t.id == id)
                .ok_or_else(|| SigwardError::NotFound(format!("tx {id}")))?;
            row.status = "failed".to_string();
            row.failure_reason = Some(reason.to_string());
            row.completed_at = Some(Utc::now());
            Ok(row.clone())
        }

        async fn upsert_utxo(&self, input: &UpsertUtxo) -> SigwardResult<UtxoRow> {
            let mut guard = self.utxos.lock().await;
            if let Some(existing) = guard.iter_mut().find(|u| {
                u.chain == input.chain.as_str()
                    && u.tx_hash == input.tx_hash
                    && u.vout == input.vout
            }) {
                existing.confirmations = existing.confirmations.max(input.confirmations);
                if input.block_height.is_some() {
                    existing.block_height = input.block_height;
                }
                if existing.script_pubkey.is_empty() && !input.script_pubkey.is_empty() {
                    existing.script_pubkey = input.script_pubkey.clone();
                }
                return Ok(existing.clone());
            }
            let now = Utc::now();
            let row = UtxoRow {
                id: Uuid::new_v4(),
                chain: input.chain.as_str().to_string(),
                asset_id: input.asset_id.clone(),
                account_id: input.account_id,
                deposit_address_id: input.deposit_address_id,
                tx_hash: input.tx_hash.clone(),
                vout: input.vout,
                address: input.address.clone(),
                derivation_path: input.derivation_path.clone(),
                script_pubkey: input.script_pubkey.clone(),
                amount: input.amount,
                amount_satoshis: input.amount_satoshis,
                confirmations: input.confirmations,
                block_height: input.block_height,
                is_spent: false,
                spent_by_tx_id: None,
                locked_by_tx_id: None,
                locked_until: None,
                created_at: now,
                updated_at: now,
            };
            guard.push(row.clone());
            Ok(row)
        }

        async fn list_pending_gas_fundings(
            &self,
            chain: ChainId,
        ) -> SigwardResult<Vec<GasTankFundingRow>> {
            Ok(self
                .gas_fundings
                .lock()
                .await
                .iter()
                .filter(|g| {
                    g.chain == chain.as_str()
                        && matches!(g.status.as_str(), "pending" | "broadcasting")
                })
                .cloned()
                .collect())
        }

        async fn mark_gas_funding_confirmed(&self, id: Uuid) -> SigwardResult<GasTankFundingRow> {
            let mut guard = self.gas_fundings.lock().await;
            let row = guard
                .iter_mut()
                .find(|g| g.id == id)
                .ok_or_else(|| SigwardError::NotFound(format!("gas {id}")))?;
            row.status = "confirmed".to_string();
            row.confirmed_at = Some(Utc::now());
            Ok(row.clone())
        }

        async fn mark_gas_funding_failed(
            &self,
            id: Uuid,
            reason: &str,
        ) -> SigwardResult<GasTankFundingRow> {
            let mut guard = self.gas_fundings.lock().await;
            let row = guard
                .iter_mut()
                .find(|g| g.id == id)
                .ok_or_else(|| SigwardError::NotFound(format!("gas {id}")))?;
            row.status = "failed".to_string();
            row.failure_reason = Some(reason.to_string());
            Ok(row.clone())
        }
    }

    struct MockChainMonitor {
        chain: ChainId,
        poll_results: Mutex<Vec<MonitorPollResult>>,
        statuses: Mutex<HashMap<String, TxStatusResult>>,
        observed_cursors: Mutex<Vec<Option<u64>>>,
    }

    impl MockChainMonitor {
        fn new(chain: ChainId) -> Self {
            Self {
                chain,
                poll_results: Mutex::new(Vec::new()),
                statuses: Mutex::new(HashMap::new()),
                observed_cursors: Mutex::new(Vec::new()),
            }
        }
    }

    #[async_trait]
    impl ChainMonitor for MockChainMonitor {
        fn chain_id(&self) -> ChainId {
            self.chain
        }

        async fn poll_deposits(
            &self,
            _watched_addresses: &[WatchedAddress],
            cursor: Option<&SyncCursor>,
        ) -> SigwardResult<MonitorPollResult> {
            self.observed_cursors
                .lock()
                .await
                .push(cursor.map(|c| c.last_block_height));
            let mut guard = self.poll_results.lock().await;
            if guard.is_empty() {
                Ok(MonitorPollResult {
                    deposits: Vec::new(),
                    new_cursor: cursor.cloned().unwrap_or(SyncCursor {
                        last_block_height: 0,
                        last_block_hash: None,
                    }),
                })
            } else {
                Ok(guard.remove(0))
            }
        }

        async fn get_tx_status(&self, tx_hash: &str) -> SigwardResult<TxStatusResult> {
            self.statuses
                .lock()
                .await
                .get(tx_hash)
                .cloned()
                .ok_or_else(|| SigwardError::NotFound(format!("tx {tx_hash}")))
        }
    }

    #[test]
    fn deposit_transition_handles_multi_block_jumps_without_missing_confirmed() {
        // Required confirmations = 3
        // Newly observed at 1 conf -> confirming
        assert_eq!(
            evaluate_deposit_transition(None, 1, 3),
            DepositTransition::EmitConfirming
        );
        // Still 2 conf -> no duplicate confirming webhook
        assert_eq!(
            evaluate_deposit_transition(Some(TransactionStatus::Confirming), 2, 3),
            DepositTransition::NoWebhook
        );
        // Multi-block jump: 2 -> 7 conf (skips 3, 4, 5, 6!) -> MUST emit confirmed!
        assert_eq!(
            evaluate_deposit_transition(Some(TransactionStatus::Confirming), 7, 3),
            DepositTransition::EmitConfirmed
        );
        // Already completed -> never emit again
        assert_eq!(
            evaluate_deposit_transition(Some(TransactionStatus::Completed), 8, 3),
            DepositTransition::NoWebhook
        );
        // Observed for the first time already at 5 conf (>= 3) -> immediately confirmed!
        assert_eq!(
            evaluate_deposit_transition(None, 5, 3),
            DepositTransition::EmitConfirmed
        );
    }

    #[tokio::test]
    async fn deposit_watcher_persists_cursor_utxo_handles_multi_block_jump_and_tracks_withdrawals()
    {
        let deposit_store = Arc::new(InMemoryDepositStore::new());
        let webhook_store = Arc::new(InMemoryWebhookStore::new());
        webhook_store
            .add_endpoint(
                "gateway",
                "http://localhost:9999/webhook",
                "test-secret",
                SignatureAlgorithm::HmacSha256,
                vec!["*".to_string()],
            )
            .await;

        let addr = "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu";
        deposit_store
            .add_deposit_address(
                ChainId::Bitcoin,
                "BTC",
                addr,
                None,
                "m/84'/0'/0'/0/0",
                AddressStrategy::UniqueDerived,
            )
            .await;

        // Seed two in-flight withdrawals: one will complete, one will fail
        let wdr_ok_hash = "wdr_ok_hash_1111";
        let wdr_fail_hash = "wdr_fail_hash_2222";
        let now = Utc::now();
        for (hash, amt) in [(wdr_ok_hash, "0.5"), (wdr_fail_hash, "0.25")] {
            deposit_store
                .insert_tx(TransactionRow {
                    id: Uuid::new_v4(),
                    external_id: Some(format!("ext-{hash}")),
                    idempotency_key: Some(format!("idem-{hash}")),
                    direction: "withdrawal".to_string(),
                    chain: "bitcoin".to_string(),
                    asset_id: "BTC".to_string(),
                    source_account_id: None,
                    source_address: Some(addr.to_string()),
                    dest_account_id: None,
                    dest_address: "bc1qexternaldest0000000000000000000000000000".to_string(),
                    memo_tag: None,
                    amount: Decimal::from_str(amt).unwrap(),
                    fee: Some(Decimal::from_str("0.00005").unwrap()),
                    fee_asset_id: Some("BTC".to_string()),
                    tx_hash: Some(hash.to_string()),
                    raw_tx: None,
                    signed_tx: None,
                    confirmations: 0,
                    required_confirmations: 3,
                    block_number: None,
                    block_hash: None,
                    status: "confirming".to_string(),
                    sub_status: None,
                    failure_reason: None,
                    requires_approval: false,
                    matched_rule_id: None,
                    auto_approve_after: None,
                    callback_url: None,
                    note: None,
                    metadata: serde_json::json!({}),
                    created_at: now,
                    updated_at: now,
                    signed_at: Some(now),
                    broadcast_at: Some(now),
                    confirmed_at: None,
                    completed_at: None,
                })
                .await;
        }

        let dep_tx_hash = "dep_btc_tx_aaaa";
        let mock_monitor = Arc::new(MockChainMonitor::new(ChainId::Bitcoin));
        {
            let mut polls = mock_monitor.poll_results.lock().await;
            // Poll 1: deposit arrives with 1 confirmation at height 850_000 (BTC mainnet requires 3)
            polls.push(MonitorPollResult {
                deposits: vec![ObservedDeposit {
                    chain: ChainId::Bitcoin,
                    asset_id: "BTC".to_string(),
                    tx_hash: dep_tx_hash.to_string(),
                    output_index: Some(1),
                    from_address: Some("bc1qsender0000000000000000000000000000000000".to_string()),
                    to_address: addr.to_string(),
                    memo_tag: None,
                    amount: Decimal::from_str("0.015").unwrap(),
                    amount_atomic: Some(1_500_000),
                    script_pubkey: Some("0014c0cebc6c4e3d1c2e8a7e5c6b1e7b8d9a0f1e2d3c".to_string()),
                    confirmations: 1,
                    block_height: Some(850_000),
                    block_hash: Some("000000block850000".to_string()),
                    observed_at: now,
                }],
                new_cursor: SyncCursor {
                    last_block_height: 850_000,
                    last_block_hash: Some("000000block850000".to_string()),
                },
            });
            // Poll 2: 5 blocks elapsed (height 850_005), no new deposits
            polls.push(MonitorPollResult {
                deposits: Vec::new(),
                new_cursor: SyncCursor {
                    last_block_height: 850_005,
                    last_block_hash: Some("000000block850005".to_string()),
                },
            });
        }
        {
            let mut st = mock_monitor.statuses.lock().await;
            st.insert(
                dep_tx_hash.to_string(),
                TxStatusResult {
                    chain: ChainId::Bitcoin,
                    tx_hash: dep_tx_hash.to_string(),
                    state: OnChainTxState::Confirming,
                    confirmations: 1,
                    block_height: Some(850_000),
                    block_hash: Some("000000block850000".to_string()),
                    fee_paid: None,
                    failure_reason: None,
                },
            );
            st.insert(
                wdr_ok_hash.to_string(),
                TxStatusResult {
                    chain: ChainId::Bitcoin,
                    tx_hash: wdr_ok_hash.to_string(),
                    state: OnChainTxState::Confirming,
                    confirmations: 1,
                    block_height: Some(850_000),
                    block_hash: None,
                    fee_paid: None,
                    failure_reason: None,
                },
            );
            st.insert(
                wdr_fail_hash.to_string(),
                TxStatusResult {
                    chain: ChainId::Bitcoin,
                    tx_hash: wdr_fail_hash.to_string(),
                    state: OnChainTxState::Dropped,
                    confirmations: 0,
                    block_height: None,
                    block_hash: None,
                    fee_paid: None,
                    failure_reason: Some("evicted from mempool".to_string()),
                },
            );
        }

        let mut registry = ChainRegistry::new();
        registry.register_monitor(mock_monitor.clone());
        let assets = Arc::new(AssetRegistry::for_network(NetworkMode::Mainnet).unwrap());
        let webhooks = Arc::new(WebhookDispatcher::with_store(
            webhook_store.clone(),
            WebhookConfig::default(),
        ));
        let watcher =
            DepositWatcher::with_store(deposit_store.clone(), Arc::new(registry), assets, webhooks);

        // --- Poll 1 ---
        let s1 = watcher.poll_chain(ChainId::Bitcoin).await.unwrap();
        assert_eq!(s1.deposits_observed, 1);
        assert_eq!(s1.deposits_confirmed, 0);
        assert_eq!(s1.withdrawals_failed, 1);
        assert_eq!(s1.new_cursor_height, Some(850_000));

        // Verify UTXO was persisted with script_pubkey and vout=1
        {
            let utxos = deposit_store.utxos.lock().await;
            assert_eq!(utxos.len(), 1);
            assert_eq!(utxos[0].vout, 1);
            assert_eq!(
                utxos[0].script_pubkey,
                "0014c0cebc6c4e3d1c2e8a7e5c6b1e7b8d9a0f1e2d3c"
            );
            assert_eq!(utxos[0].amount_satoshis, 1_500_000);
            assert_eq!(utxos[0].confirmations, 1);
        }

        // Now jump 5 blocks ahead (confirmations jumps from 1 -> 6, skipping 2,3,4,5!)
        {
            let mut st = mock_monitor.statuses.lock().await;
            st.insert(
                dep_tx_hash.to_string(),
                TxStatusResult {
                    chain: ChainId::Bitcoin,
                    tx_hash: dep_tx_hash.to_string(),
                    state: OnChainTxState::Confirmed,
                    confirmations: 6,
                    block_height: Some(850_000),
                    block_hash: Some("000000block850000".to_string()),
                    fee_paid: None,
                    failure_reason: None,
                },
            );
            st.insert(
                wdr_ok_hash.to_string(),
                TxStatusResult {
                    chain: ChainId::Bitcoin,
                    tx_hash: wdr_ok_hash.to_string(),
                    state: OnChainTxState::Confirmed,
                    confirmations: 6,
                    block_height: Some(850_000),
                    block_hash: None,
                    fee_paid: None,
                    failure_reason: None,
                },
            );
        }

        // --- Poll 2 ---
        let s2 = watcher.poll_chain(ChainId::Bitcoin).await.unwrap();
        assert_eq!(s2.deposits_confirmed, 1);
        assert_eq!(s2.withdrawals_completed, 1);
        assert_eq!(s2.new_cursor_height, Some(850_005));

        // Cursor from poll 1 (850_000) was passed into poll 2!
        assert_eq!(
            *mock_monitor.observed_cursors.lock().await,
            vec![None, Some(850_000)]
        );

        // UTXO confirmations were also synchronized to 6!
        assert_eq!(deposit_store.utxos.lock().await[0].confirmations, 6);

        // Verify all 4 webhooks enqueued with complete canonical payloads:
        // deposit.confirming, withdrawal.failed, deposit.confirmed, withdrawal.completed
        let deliveries = webhook_store.all_deliveries().await;
        let event_types: Vec<&str> = deliveries.iter().map(|d| d.event_type.as_str()).collect();
        assert!(event_types.contains(&"deposit.confirming"));
        assert!(event_types.contains(&"deposit.confirmed"));
        assert!(event_types.contains(&"withdrawal.completed"));
        assert!(event_types.contains(&"withdrawal.failed"));

        let confirmed_delivery = deliveries
            .iter()
            .find(|d| d.event_type == "deposit.confirmed")
            .unwrap();
        assert_eq!(confirmed_delivery.payload["asset_id"], "BTC");
        assert_eq!(confirmed_delivery.payload["to_address"], addr);
        assert_eq!(confirmed_delivery.payload["amount"], "0.015");
        assert_eq!(confirmed_delivery.payload["confirmations"], 6);
        assert_eq!(confirmed_delivery.payload["required_confirmations"], 3);
    }

    #[tokio::test]
    async fn deposit_watcher_handles_shared_omnibus_memo_tag_and_gas_funding_confirmation() {
        let deposit_store = Arc::new(InMemoryDepositStore::new());
        let webhook_store = Arc::new(InMemoryWebhookStore::new());
        webhook_store
            .add_endpoint(
                "gateway",
                "http://localhost:9999/webhook",
                "test-secret",
                SignatureAlgorithm::HmacSha256,
                vec!["*".to_string()],
            )
            .await;

        let omnibus_xrp = "rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe";
        deposit_store
            .add_deposit_address(
                ChainId::Xrpl,
                "XRP",
                omnibus_xrp,
                Some("100042"),
                "m/44'/144'/0'/0/0",
                AddressStrategy::SharedOmnibusWithTag,
            )
            .await;

        // Seed an in-flight broadcasting gas-tank funding on XRPL (generic status refresh test)
        let now = Utc::now();
        let gas_tx_hash = "GAS_FUNDING_TX_HASH_999";
        deposit_store
            .gas_fundings
            .lock()
            .await
            .push(GasTankFundingRow {
                id: Uuid::new_v4(),
                chain: "xrpl".to_string(),
                fee_asset_id: "XRP".to_string(),
                source_address: "rSource".to_string(),
                target_address: "rTarget".to_string(),
                deposit_address_id: None,
                amount: Decimal::from_str("2").unwrap(),
                tx_hash: Some(gas_tx_hash.to_string()),
                status: "broadcasting".to_string(),
                failure_reason: None,
                created_at: now,
                updated_at: now,
                confirmed_at: None,
            });

        let mock_monitor = Arc::new(MockChainMonitor::new(ChainId::Xrpl));
        mock_monitor
            .poll_results
            .lock()
            .await
            .push(MonitorPollResult {
                deposits: vec![ObservedDeposit {
                    chain: ChainId::Xrpl,
                    asset_id: "XRP".to_string(),
                    tx_hash: "XRPL_DEP_TX_1".to_string(),
                    output_index: None,
                    from_address: Some("rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh".to_string()),
                    to_address: omnibus_xrp.to_string(),
                    memo_tag: Some("100042".to_string()),
                    amount: Decimal::from_str("25.5").unwrap(),
                    amount_atomic: Some(25_500_000),
                    script_pubkey: None,
                    confirmations: 2,
                    block_height: Some(90_000_010),
                    block_hash: None,
                    observed_at: now,
                }],
                new_cursor: SyncCursor {
                    last_block_height: 90_000_012,
                    last_block_hash: None,
                },
            });
        mock_monitor.statuses.lock().await.insert(
            gas_tx_hash.to_string(),
            TxStatusResult {
                chain: ChainId::Xrpl,
                tx_hash: gas_tx_hash.to_string(),
                state: OnChainTxState::Confirmed,
                confirmations: 3,
                block_height: Some(90_000_009),
                block_hash: None,
                fee_paid: None,
                failure_reason: None,
            },
        );

        let mut registry = ChainRegistry::new();
        registry.register_monitor(mock_monitor);
        let assets = Arc::new(AssetRegistry::for_network(NetworkMode::Mainnet).unwrap());
        let webhooks = Arc::new(WebhookDispatcher::with_store(
            webhook_store.clone(),
            WebhookConfig::default(),
        ));
        let watcher =
            DepositWatcher::with_store(deposit_store.clone(), Arc::new(registry), assets, webhooks);

        let summary = watcher.poll_chain(ChainId::Xrpl).await.unwrap();
        assert_eq!(summary.deposits_observed, 1);
        assert_eq!(summary.deposits_confirmed, 1);
        assert_eq!(summary.gas_fundings_updated, 1);

        // Gas funding transitioned to confirmed
        assert_eq!(
            deposit_store.gas_fundings.lock().await[0].status,
            "confirmed"
        );

        // Deposit webhook carries memo_tag = "100042" and confirmed status
        let deliveries = webhook_store.all_deliveries().await;
        assert_eq!(deliveries.len(), 1);
        assert_eq!(deliveries[0].event_type, "deposit.confirmed");
        assert_eq!(deliveries[0].payload["memo_tag"], "100042");
        assert_eq!(deliveries[0].payload["to_address"], omnibus_xrp);
        assert_eq!(deliveries[0].payload["amount"], "25.5");
        assert_eq!(deliveries[0].payload["chain"], "xrpl");
    }
}
