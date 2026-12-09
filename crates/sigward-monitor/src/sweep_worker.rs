//! Multi-chain automated sweep coordinator with Gas-Tank top-up orchestration,
//! real `SignerClient` signing, `ChainAdapter` broadcasting, and UTXO spend tracking.
//!
//! Fixes the legacy `sweep.rs` stub that only inserted DB records and never signed or
//! broadcast transactions.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use async_trait::async_trait;
use chrono::Duration as ChronoDuration;
use rust_decimal::Decimal;
use sigward_chains::{
    BuildTxRequest, ChainAdapter, ChainRegistry, GasFundingRequirement, SignedTx, SweepPlan,
    SweepRequest, SweepSource, UnsignedTx, UtxoInput,
};
use sigward_db::{
    Database, DbError, DbPool, DepositAddressRow, GasTankFundingRow, NewGasTankFunding,
    NewTransaction, TransactionRow, UtxoRow,
};
use sigward_models::{
    AddressStrategy, AssetConfig, AssetRegistry, ChainFamily, ChainId, FeeLevel,
    SignTransactionRequest, SigwardError, SigwardResult, TransactionDirection, TransactionStatus,
};
use sigward_signer::SignerClient;
use uuid::Uuid;

/// Gas-Tank source account used to fund native gas (`ETH`, `BNB_BSC`, `TRX`) onto captive
/// token deposit addresses before sweeping ERC-20 / BEP-20 / TRC-20 balances.
#[derive(Debug, Clone)]
pub struct GasTankAccount {
    pub address: String,
    pub derivation_path: String,
    /// Optional per-top-up safety ceiling in native fee asset units.
    pub max_single_funding: Option<Decimal>,
}

/// Configuration for [`SweepCoordinator`].
#[derive(Debug, Clone)]
pub struct SweepCoordinatorConfig {
    /// Destination omnibus/hot wallet address per chain.
    pub omnibus_addresses: HashMap<ChainId, String>,
    /// Gas-Tank source accounts per chain (required for ERC-20/BEP-20/TRC-20 gas top-ups).
    pub gas_tanks: HashMap<ChainId, GasTankAccount>,
    /// Optional explicit master seed UUID; when `None`, resolved from active `master_seeds`.
    pub active_seed_id: Option<Uuid>,
    /// Network fee priority tier used for sweeps and gas-tank top-ups.
    pub fee_level: FeeLevel,
    /// TTL applied when locking UTXOs during a UTXO consolidation sweep.
    pub utxo_lock_ttl: ChronoDuration,
}

impl Default for SweepCoordinatorConfig {
    fn default() -> Self {
        Self {
            omnibus_addresses: HashMap::new(),
            gas_tanks: HashMap::new(),
            active_seed_id: None,
            fee_level: FeeLevel::Standard,
            utxo_lock_ttl: ChronoDuration::minutes(15),
        }
    }
}

/// Action taken by [`SweepCoordinator`] for a single asset sweep evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SweepActionOutcome {
    /// Sweeper returned `Ok(None)` (below threshold or deferred).
    Skipped,
    /// An in-flight gas-tank funding already exists for the target address.
    GasFundingAlreadyInFlight { target_address: String },
    /// Broadcasted a new gas-tank top-up transaction.
    GasFundingBroadcast {
        funding_id: Uuid,
        target_address: String,
        tx_hash: String,
        amount: Decimal,
    },
    /// Signed and broadcast a deposit-to-omnibus sweep transaction.
    SweepBroadcast {
        transaction_id: Uuid,
        tx_hash: String,
        amount: Decimal,
        utxos_marked_spent: u64,
    },
}

/// Aggregated counters from sweeping one chain.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ChainSweepSummary {
    pub chain: Option<ChainId>,
    pub sweeps_broadcast: usize,
    pub gas_fundings_broadcast: usize,
    pub gas_fundings_skipped_in_flight: usize,
}

// ---------------------------------------------------------------------------
// Storage Abstraction (Postgres + In-Memory for Tests)
// ---------------------------------------------------------------------------

/// Persistence abstraction backing [`SweepCoordinator`].
#[async_trait]
pub trait SweepStore: Send + Sync {
    async fn get_active_seed_id(&self) -> SigwardResult<Option<Uuid>>;

    async fn list_active_deposit_addresses(
        &self,
        chain: ChainId,
    ) -> SigwardResult<Vec<DepositAddressRow>>;

    async fn release_expired_utxo_locks(&self) -> SigwardResult<u64>;

    async fn list_unspent_utxos(
        &self,
        chain: ChainId,
        min_confirmations: i32,
    ) -> SigwardResult<Vec<UtxoRow>>;

    async fn lock_utxos_for_tx(
        &self,
        chain: ChainId,
        tx_id: Uuid,
        target_satoshis: i64,
        min_confirmations: i32,
        lock_ttl: ChronoDuration,
    ) -> SigwardResult<Vec<UtxoRow>>;

    async fn mark_utxos_spent(&self, tx_id: Uuid) -> SigwardResult<u64>;

    async fn release_utxo_locks(&self, tx_id: Uuid) -> SigwardResult<u64>;

    async fn get_active_gas_funding(
        &self,
        chain: ChainId,
        target_address: &str,
    ) -> SigwardResult<Option<GasTankFundingRow>>;

    async fn create_gas_funding(
        &self,
        input: &NewGasTankFunding,
    ) -> SigwardResult<GasTankFundingRow>;

    async fn mark_gas_funding_broadcast(
        &self,
        id: Uuid,
        tx_hash: &str,
    ) -> SigwardResult<GasTankFundingRow>;

    async fn mark_gas_funding_failed(
        &self,
        id: Uuid,
        reason: &str,
    ) -> SigwardResult<GasTankFundingRow>;

    async fn create_transaction(&self, input: &NewTransaction) -> SigwardResult<TransactionRow>;

    async fn mark_transaction_signed(
        &self,
        id: Uuid,
        signed_tx: &str,
        tx_hash: Option<&str>,
    ) -> SigwardResult<TransactionRow>;

    async fn mark_transaction_broadcast(
        &self,
        id: Uuid,
        tx_hash: &str,
        fee: Option<Decimal>,
    ) -> SigwardResult<TransactionRow>;

    async fn mark_transaction_failed(
        &self,
        id: Uuid,
        reason: &str,
    ) -> SigwardResult<TransactionRow>;
}

fn map_db_err(err: DbError) -> SigwardError {
    SigwardError::Database(err.to_string())
}

/// PostgreSQL-backed [`SweepStore`] delegating to `sigward-db` repositories.
#[derive(Debug, Clone)]
pub struct PostgresSweepStore {
    db: Database,
}

impl PostgresSweepStore {
    pub fn new(pool: DbPool) -> Self {
        Self {
            db: Database::new(pool),
        }
    }
}

#[async_trait]
impl SweepStore for PostgresSweepStore {
    async fn get_active_seed_id(&self) -> SigwardResult<Option<Uuid>> {
        self.db
            .seeds()
            .get_active()
            .await
            .map(|opt| opt.map(|row| row.id))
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

    async fn release_expired_utxo_locks(&self) -> SigwardResult<u64> {
        self.db
            .utxos()
            .release_expired_locks()
            .await
            .map_err(map_db_err)
    }

    async fn list_unspent_utxos(
        &self,
        chain: ChainId,
        min_confirmations: i32,
    ) -> SigwardResult<Vec<UtxoRow>> {
        self.db
            .utxos()
            .list_unspent_for_chain(chain, min_confirmations)
            .await
            .map_err(map_db_err)
    }

    async fn lock_utxos_for_tx(
        &self,
        chain: ChainId,
        tx_id: Uuid,
        target_satoshis: i64,
        min_confirmations: i32,
        lock_ttl: ChronoDuration,
    ) -> SigwardResult<Vec<UtxoRow>> {
        self.db
            .utxos()
            .lock_unspent_for_tx(chain, tx_id, target_satoshis, min_confirmations, lock_ttl)
            .await
            .map_err(map_db_err)
    }

    async fn mark_utxos_spent(&self, tx_id: Uuid) -> SigwardResult<u64> {
        self.db
            .utxos()
            .mark_spent_by_tx(tx_id)
            .await
            .map_err(map_db_err)
    }

    async fn release_utxo_locks(&self, tx_id: Uuid) -> SigwardResult<u64> {
        self.db
            .utxos()
            .release_locks_for_tx(tx_id)
            .await
            .map_err(map_db_err)
    }

    async fn get_active_gas_funding(
        &self,
        chain: ChainId,
        target_address: &str,
    ) -> SigwardResult<Option<GasTankFundingRow>> {
        self.db
            .gas_tank()
            .get_active_for_target(chain, target_address)
            .await
            .map_err(map_db_err)
    }

    async fn create_gas_funding(
        &self,
        input: &NewGasTankFunding,
    ) -> SigwardResult<GasTankFundingRow> {
        self.db.gas_tank().create(input).await.map_err(map_db_err)
    }

    async fn mark_gas_funding_broadcast(
        &self,
        id: Uuid,
        tx_hash: &str,
    ) -> SigwardResult<GasTankFundingRow> {
        self.db
            .gas_tank()
            .mark_broadcast(id, tx_hash)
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

    async fn create_transaction(&self, input: &NewTransaction) -> SigwardResult<TransactionRow> {
        self.db
            .transactions()
            .create(input)
            .await
            .map_err(map_db_err)
    }

    async fn mark_transaction_signed(
        &self,
        id: Uuid,
        signed_tx: &str,
        tx_hash: Option<&str>,
    ) -> SigwardResult<TransactionRow> {
        self.db
            .transactions()
            .mark_signed(id, signed_tx, tx_hash)
            .await
            .map_err(map_db_err)
    }

    async fn mark_transaction_broadcast(
        &self,
        id: Uuid,
        tx_hash: &str,
        fee: Option<Decimal>,
    ) -> SigwardResult<TransactionRow> {
        self.db
            .transactions()
            .mark_broadcast(id, tx_hash, fee)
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
}

// ---------------------------------------------------------------------------
// SweepCoordinator
// ---------------------------------------------------------------------------

/// Coordinates automated deposit sweeping and Gas-Tank top-ups across all registered chains.
pub struct SweepCoordinator {
    store: Arc<dyn SweepStore>,
    registry: Arc<ChainRegistry>,
    signer: Arc<dyn SignerClient>,
    assets: Arc<AssetRegistry>,
    config: SweepCoordinatorConfig,
}

impl SweepCoordinator {
    /// Creates a PostgreSQL-backed [`SweepCoordinator`].
    pub fn new(
        pool: DbPool,
        registry: Arc<ChainRegistry>,
        signer: Arc<dyn SignerClient>,
        assets: Arc<AssetRegistry>,
        config: SweepCoordinatorConfig,
    ) -> Self {
        Self::with_store(
            Arc::new(PostgresSweepStore::new(pool)),
            registry,
            signer,
            assets,
            config,
        )
    }

    /// Creates a [`SweepCoordinator`] backed by a custom [`SweepStore`] (e.g. for tests).
    pub fn with_store(
        store: Arc<dyn SweepStore>,
        registry: Arc<ChainRegistry>,
        signer: Arc<dyn SignerClient>,
        assets: Arc<AssetRegistry>,
        config: SweepCoordinatorConfig,
    ) -> Self {
        Self {
            store,
            registry,
            signer,
            assets,
            config,
        }
    }

    /// Sweeps all chains that have a registered [`sigward_chains::ChainSweeper`].
    pub async fn sweep_all_chains(&self) -> Vec<(ChainId, SigwardResult<ChainSweepSummary>)> {
        let _ = self.store.release_expired_utxo_locks().await;

        let mut chains: Vec<ChainId> = self.registry.sweepers().keys().copied().collect();
        chains.sort();

        let mut results = Vec::with_capacity(chains.len());
        for chain in chains {
            let res = self.sweep_chain(chain).await;
            if let Err(ref err) = res {
                tracing::error!(chain = %chain, error = %err, "sweep cycle failed for chain");
            }
            results.push((chain, res));
        }
        results
    }

    /// Evaluates and executes sweeps (or gas-tank funding) for all enabled assets on `chain`.
    pub async fn sweep_chain(&self, chain: ChainId) -> SigwardResult<ChainSweepSummary> {
        let sweeper = self.registry.sweeper(chain)?;
        let adapter = self.registry.adapter(chain)?;
        let mut summary = ChainSweepSummary {
            chain: Some(chain),
            ..Default::default()
        };

        let Some(omnibus_address) = self.config.omnibus_addresses.get(&chain) else {
            tracing::debug!(chain = %chain, "skipping sweep: no omnibus_address configured");
            return Ok(summary);
        };

        let seed_id = match self.resolve_seed_id().await? {
            Some(id) => id,
            None => {
                tracing::debug!(chain = %chain, "skipping sweep: no active master seed configured");
                return Ok(summary);
            }
        };

        let chain_assets = self.assets.by_chain(chain);
        for asset in chain_assets {
            if asset.address_strategy == AddressStrategy::SharedOmnibusWithTag
                && asset.min_sweep.is_zero()
            {
                // Shared-omnibus memo-tag chains (TON, XRPL) deposit directly into omnibus.
                continue;
            }

            let fee_asset = self.assets.get_required(&asset.fee_asset_id)?;
            let sources = self
                .gather_sweep_sources(chain, asset, omnibus_address, &adapter)
                .await?;
            if sources.is_empty() {
                continue;
            }

            let req = SweepRequest {
                asset: asset.clone(),
                fee_asset: fee_asset.clone(),
                sources,
                omnibus_address: omnibus_address.clone(),
                fee_level: self.config.fee_level,
            };

            let Some(plan) = sweeper.plan_sweep(&req).await? else {
                continue;
            };

            match self
                .execute_plan(&plan, asset, fee_asset, seed_id, &adapter)
                .await
            {
                Ok(SweepActionOutcome::GasFundingBroadcast { .. }) => {
                    summary.gas_fundings_broadcast += 1;
                }
                Ok(SweepActionOutcome::GasFundingAlreadyInFlight { .. }) => {
                    summary.gas_fundings_skipped_in_flight += 1;
                }
                Ok(SweepActionOutcome::SweepBroadcast { .. }) => {
                    summary.sweeps_broadcast += 1;
                }
                Ok(SweepActionOutcome::Skipped) => {}
                Err(err) => {
                    tracing::error!(
                        chain = %chain,
                        asset = %asset.asset_id,
                        error = %err,
                        "failed to execute sweep plan"
                    );
                }
            }
        }

        Ok(summary)
    }

    async fn resolve_seed_id(&self) -> SigwardResult<Option<Uuid>> {
        if let Some(id) = self.config.active_seed_id {
            return Ok(Some(id));
        }
        self.store.get_active_seed_id().await
    }

    async fn gather_sweep_sources(
        &self,
        chain: ChainId,
        asset: &AssetConfig,
        omnibus_address: &str,
        adapter: &Arc<dyn ChainAdapter>,
    ) -> SigwardResult<Vec<SweepSource>> {
        if chain.family() == ChainFamily::Utxo {
            let min_confs = i32::try_from(asset.required_confirmations).unwrap_or(1);
            let unspent = self.store.list_unspent_utxos(chain, min_confs).await?;

            // Group unspent non-omnibus UTXOs by (address, derivation_path)
            let mut grouped: BTreeMap<(String, String), (Decimal, Vec<UtxoInput>)> =
                BTreeMap::new();
            for row in unspent {
                if addresses_equal(chain, &row.address, omnibus_address) {
                    continue;
                }
                let sats = u64::try_from(row.amount_satoshis).unwrap_or(0);
                if sats == 0 {
                    continue;
                }
                let entry = grouped
                    .entry((row.address.clone(), row.derivation_path.clone()))
                    .or_insert_with(|| (Decimal::ZERO, Vec::new()));
                entry.0 += row.amount;
                entry.1.push(UtxoInput {
                    tx_hash: row.tx_hash,
                    vout: u32::try_from(row.vout).unwrap_or(0),
                    address: row.address,
                    derivation_path: row.derivation_path,
                    script_pubkey: row.script_pubkey,
                    amount_satoshis: sats,
                });
            }

            return Ok(grouped
                .into_iter()
                .map(
                    |((address, derivation_path), (balance, utxos))| SweepSource {
                        address,
                        derivation_path,
                        balance,
                        utxos,
                    },
                )
                .collect());
        }

        // Account-based chains: query confirmed balance on unique active non-omnibus deposit addresses.
        let deposit_addrs = self.store.list_active_deposit_addresses(chain).await?;
        let mut seen = HashSet::new();
        let mut sources = Vec::new();

        for row in deposit_addrs {
            if addresses_equal(chain, &row.address, omnibus_address) {
                continue;
            }
            let dedup_key = normalize_addr_key(chain, &row.address);
            if !seen.insert(dedup_key) {
                continue;
            }

            match adapter.get_balance(&row.address, asset).await {
                Ok(bal) if bal.confirmed > Decimal::ZERO && bal.confirmed >= asset.min_sweep => {
                    sources.push(SweepSource {
                        address: row.address,
                        derivation_path: row.derivation_path,
                        balance: bal.confirmed,
                        utxos: Vec::new(),
                    });
                }
                Ok(_) => {}
                Err(err) => {
                    tracing::warn!(
                        chain = %chain,
                        asset = %asset.asset_id,
                        address = %row.address,
                        error = %err,
                        "failed to query deposit address balance during sweep scan"
                    );
                }
            }
        }

        Ok(sources)
    }

    async fn execute_plan(
        &self,
        plan: &SweepPlan,
        asset: &AssetConfig,
        fee_asset: &AssetConfig,
        seed_id: Uuid,
        adapter: &Arc<dyn ChainAdapter>,
    ) -> SigwardResult<SweepActionOutcome> {
        if let Some(ref gas_req) = plan.needs_gas_funding {
            return self
                .execute_gas_funding(plan.chain, gas_req, fee_asset, seed_id, adapter)
                .await;
        }

        if let Some(ref unsigned_tx) = plan.unsigned_tx {
            return self
                .execute_sweep_tx(plan, unsigned_tx, asset, seed_id, adapter)
                .await;
        }

        Ok(SweepActionOutcome::Skipped)
    }

    /// Executes the Gas-Tank top-up path when a token sweep requires native gas on the deposit address.
    async fn execute_gas_funding(
        &self,
        chain: ChainId,
        req: &GasFundingRequirement,
        fee_asset: &AssetConfig,
        seed_id: Uuid,
        adapter: &Arc<dyn ChainAdapter>,
    ) -> SigwardResult<SweepActionOutcome> {
        // 1. Prevent duplicate in-flight gas sends!
        if let Some(existing) = self
            .store
            .get_active_gas_funding(chain, &req.target_address)
            .await?
        {
            tracing::debug!(
                chain = %chain,
                target = %req.target_address,
                funding_id = %existing.id,
                status = %existing.status,
                "gas-tank funding already in flight; skipping duplicate send"
            );
            return Ok(SweepActionOutcome::GasFundingAlreadyInFlight {
                target_address: req.target_address.clone(),
            });
        }

        // 2. Validate Gas-Tank configuration & safety cap.
        let gas_tank = self.config.gas_tanks.get(&chain).ok_or_else(|| {
            SigwardError::Configuration(format!(
                "gas-tank account not configured for chain {chain} (needed to fund {})",
                req.target_address
            ))
        })?;
        if let Some(cap) = gas_tank.max_single_funding {
            if req.required_amount > cap {
                return Err(SigwardError::TransactionBlocked(format!(
                    "gas-tank funding {} {} exceeds configured max_single_funding cap {cap}",
                    req.required_amount, req.fee_asset_id
                )));
            }
        }

        // 3. Record `pending` funding row in `gas_tank_fundings`.
        let funding = self
            .store
            .create_gas_funding(&NewGasTankFunding {
                chain,
                fee_asset_id: req.fee_asset_id.clone(),
                source_address: gas_tank.address.clone(),
                target_address: req.target_address.clone(),
                deposit_address_id: None,
                amount: req.required_amount,
            })
            .await?;

        // 4. Build, sign via `SignerClient`, and broadcast the gas-funding tx.
        let build_req = BuildTxRequest {
            asset: fee_asset.clone(),
            from_address: gas_tank.address.clone(),
            from_derivation_path: gas_tank.derivation_path.clone(),
            to_address: req.target_address.clone(),
            memo_tag: None,
            amount: req.required_amount,
            fee_level: self.config.fee_level,
            nonce: None,
            utxos: Vec::new(),
            change_address: None,
            metadata: serde_json::json!({
                "operation": "gas_funding",
                "gas_tank_funding_id": funding.id,
            }),
        };

        let result: SigwardResult<(String, Decimal)> = async {
            let unsigned_tx = adapter.build_unsigned_tx(&build_req).await?;
            let sign_req = SignTransactionRequest {
                request_id: Uuid::new_v4(),
                transaction_id: funding.id,
                seed_id,
                chain,
                network: adapter.network(),
                asset_id: fee_asset.asset_id.clone(),
                derivation_paths: unsigned_tx.derivation_paths.clone(),
                to_address: req.target_address.clone(),
                memo_tag: None,
                amount: req.required_amount,
                fee: Some(unsigned_tx.estimated_fee),
                unsigned_payload_hex: hex::encode(&unsigned_tx.unsigned_payload),
                signing_metadata: unsigned_tx.metadata.clone(),
                approvals: Vec::new(),
            };
            let signed_resp = self.signer.sign_transaction(sign_req).await?;
            let signed_bytes = hex::decode(&signed_resp.signed_payload_hex).map_err(|e| {
                SigwardError::SigningFailed(format!("invalid hex from signer: {e}"))
            })?;
            let broadcast = adapter
                .broadcast_tx(&SignedTx {
                    chain,
                    signed_payload: signed_bytes,
                    tx_hash: signed_resp.tx_hash,
                    metadata: unsigned_tx.metadata,
                })
                .await?;
            Ok((broadcast.tx_hash, unsigned_tx.estimated_fee))
        }
        .await;

        match result {
            Ok((tx_hash, fee)) => {
                self.store
                    .mark_gas_funding_broadcast(funding.id, &tx_hash)
                    .await?;

                // Also record in `transactions` for full auditability & confirmation tracking.
                let _ = self
                    .store
                    .create_transaction(&NewTransaction {
                        external_id: None,
                        idempotency_key: Some(format!("gas_funding:{}", funding.id)),
                        direction: TransactionDirection::GasFunding,
                        chain,
                        asset_id: fee_asset.asset_id.clone(),
                        source_account_id: None,
                        source_address: Some(gas_tank.address.clone()),
                        dest_account_id: None,
                        dest_address: req.target_address.clone(),
                        memo_tag: None,
                        amount: req.required_amount,
                        fee: Some(fee),
                        fee_asset_id: Some(fee_asset.asset_id.clone()),
                        tx_hash: Some(tx_hash.clone()),
                        confirmations: 0,
                        required_confirmations: 1,
                        block_number: None,
                        block_hash: None,
                        status: TransactionStatus::PendingConfirmation,
                        requires_approval: false,
                        matched_rule_id: None,
                        auto_approve_after: None,
                        callback_url: None,
                        note: Some("Automated Gas-Tank top-up for token sweep".to_string()),
                        metadata: serde_json::json!({ "gas_tank_funding_id": funding.id }),
                    })
                    .await;

                tracing::info!(
                    chain = %chain,
                    funding_id = %funding.id,
                    target = %req.target_address,
                    amount = %req.required_amount,
                    fee_asset = %req.fee_asset_id,
                    tx_hash = %tx_hash,
                    "broadcast gas-tank funding transaction"
                );

                Ok(SweepActionOutcome::GasFundingBroadcast {
                    funding_id: funding.id,
                    target_address: req.target_address.clone(),
                    tx_hash,
                    amount: req.required_amount,
                })
            }
            Err(err) => {
                let _ = self
                    .store
                    .mark_gas_funding_failed(funding.id, &err.to_string())
                    .await;
                Err(err)
            }
        }
    }

    /// Executes the direct signed-broadcast sweep path, recording the sweep tx and marking UTXOs spent.
    async fn execute_sweep_tx(
        &self,
        plan: &SweepPlan,
        unsigned_tx: &UnsignedTx,
        asset: &AssetConfig,
        seed_id: Uuid,
        adapter: &Arc<dyn ChainAdapter>,
    ) -> SigwardResult<SweepActionOutcome> {
        let tx_row = self
            .store
            .create_transaction(&NewTransaction {
                external_id: None,
                idempotency_key: None,
                direction: TransactionDirection::Sweep,
                chain: plan.chain,
                asset_id: plan.asset_id.clone(),
                source_account_id: None,
                source_address: plan.source_addresses.first().cloned(),
                dest_account_id: None,
                dest_address: plan.dest_address.clone(),
                memo_tag: None,
                amount: plan.total_amount,
                fee: Some(plan.estimated_fee),
                fee_asset_id: Some(plan.fee_asset_id.clone()),
                tx_hash: None,
                confirmations: 0,
                required_confirmations: i32::try_from(asset.required_confirmations).unwrap_or(1),
                block_number: None,
                block_hash: None,
                status: TransactionStatus::PendingSignature,
                requires_approval: false,
                matched_rule_id: None,
                auto_approve_after: None,
                callback_url: None,
                note: Some(format!(
                    "Automated sweep from {} source address(es)",
                    plan.source_addresses.len()
                )),
                metadata: serde_json::json!({
                    "source_addresses": plan.source_addresses,
                    "sweep_metadata": unsigned_tx.metadata,
                }),
            })
            .await?;

        let is_utxo = plan.chain.family() == ChainFamily::Utxo;
        if is_utxo {
            let (planned_outpoints, total_input_sats) =
                extract_utxo_plan_inputs(unsigned_tx, plan.total_amount, plan.estimated_fee, asset);
            let min_confs = i32::try_from(asset.required_confirmations).unwrap_or(1);

            let locked = match self
                .store
                .lock_utxos_for_tx(
                    plan.chain,
                    tx_row.id,
                    total_input_sats,
                    min_confs,
                    self.config.utxo_lock_ttl,
                )
                .await
            {
                Ok(rows) => rows,
                Err(err) => {
                    let _ = self
                        .store
                        .mark_transaction_failed(tx_row.id, &err.to_string())
                        .await;
                    return Err(err);
                }
            };

            // Verify every planned input UTXO is actually locked by this sweep tx.
            if !planned_outpoints.is_empty() {
                let locked_set: HashSet<(String, u32)> = locked
                    .iter()
                    .map(|u| (u.tx_hash.to_ascii_lowercase(), u.vout as u32))
                    .collect();
                let missing = planned_outpoints.iter().any(|op| !locked_set.contains(op));
                if missing {
                    let reason =
                        "one or more planned sweep UTXOs were concurrently locked; deferring sweep";
                    let _ = self.store.release_utxo_locks(tx_row.id).await;
                    let _ = self.store.mark_transaction_failed(tx_row.id, reason).await;
                    return Ok(SweepActionOutcome::Skipped);
                }
            }
        }

        // Sign via isolated `SignerClient`
        let sign_req = SignTransactionRequest {
            request_id: Uuid::new_v4(),
            transaction_id: tx_row.id,
            seed_id,
            chain: plan.chain,
            network: adapter.network(),
            asset_id: plan.asset_id.clone(),
            derivation_paths: unsigned_tx.derivation_paths.clone(),
            to_address: plan.dest_address.clone(),
            memo_tag: None,
            amount: plan.total_amount,
            fee: Some(plan.estimated_fee),
            unsigned_payload_hex: hex::encode(&unsigned_tx.unsigned_payload),
            signing_metadata: unsigned_tx.metadata.clone(),
            approvals: Vec::new(),
        };

        let signed_resp = match self.signer.sign_transaction(sign_req).await {
            Ok(resp) => resp,
            Err(err) => {
                if is_utxo {
                    let _ = self.store.release_utxo_locks(tx_row.id).await;
                }
                let _ = self
                    .store
                    .mark_transaction_failed(tx_row.id, &err.to_string())
                    .await;
                return Err(err);
            }
        };

        let signed_bytes = match hex::decode(&signed_resp.signed_payload_hex) {
            Ok(bytes) => bytes,
            Err(err) => {
                let msg = format!("invalid signed_payload_hex from signer: {err}");
                if is_utxo {
                    let _ = self.store.release_utxo_locks(tx_row.id).await;
                }
                let _ = self.store.mark_transaction_failed(tx_row.id, &msg).await;
                return Err(SigwardError::SigningFailed(msg));
            }
        };

        self.store
            .mark_transaction_signed(
                tx_row.id,
                &signed_resp.signed_payload_hex,
                signed_resp.tx_hash.as_deref(),
            )
            .await?;

        // Broadcast via `ChainAdapter::broadcast_tx`
        let broadcast = match adapter
            .broadcast_tx(&SignedTx {
                chain: plan.chain,
                signed_payload: signed_bytes,
                tx_hash: signed_resp.tx_hash,
                metadata: unsigned_tx.metadata.clone(),
            })
            .await
        {
            Ok(res) => res,
            Err(err) => {
                if is_utxo {
                    let _ = self.store.release_utxo_locks(tx_row.id).await;
                }
                let _ = self
                    .store
                    .mark_transaction_failed(tx_row.id, &err.to_string())
                    .await;
                return Err(err);
            }
        };

        self.store
            .mark_transaction_broadcast(tx_row.id, &broadcast.tx_hash, Some(plan.estimated_fee))
            .await?;

        let utxos_marked_spent = if is_utxo {
            self.store.mark_utxos_spent(tx_row.id).await?
        } else {
            0
        };

        tracing::info!(
            chain = %plan.chain,
            asset = %plan.asset_id,
            tx_id = %tx_row.id,
            tx_hash = %broadcast.tx_hash,
            amount = %plan.total_amount,
            fee = %plan.estimated_fee,
            utxos_marked_spent = utxos_marked_spent,
            "signed and broadcast automated sweep transaction"
        );

        Ok(SweepActionOutcome::SweepBroadcast {
            transaction_id: tx_row.id,
            tx_hash: broadcast.tx_hash,
            amount: plan.total_amount,
            utxos_marked_spent,
        })
    }
}

fn addresses_equal(chain: ChainId, a: &str, b: &str) -> bool {
    match chain.family() {
        ChainFamily::Evm => a.trim().eq_ignore_ascii_case(b.trim()),
        _ => a.trim() == b.trim(),
    }
}

fn normalize_addr_key(chain: ChainId, addr: &str) -> String {
    match chain.family() {
        ChainFamily::Evm => addr.trim().to_ascii_lowercase(),
        _ => addr.trim().to_string(),
    }
}

fn extract_utxo_plan_inputs(
    unsigned_tx: &UnsignedTx,
    total_amount: Decimal,
    estimated_fee: Decimal,
    asset: &AssetConfig,
) -> (Vec<(String, u32)>, i64) {
    let mut outpoints = Vec::new();
    let mut sum_sats: i64 = 0;

    if let Ok(payload) = serde_json::from_slice::<serde_json::Value>(&unsigned_tx.unsigned_payload)
    {
        if let Some(inputs) = payload.get("inputs").and_then(|v| v.as_array()) {
            for inp in inputs {
                if let (Some(hash), Some(vout), Some(sats)) = (
                    inp.get("tx_hash").and_then(|v| v.as_str()),
                    inp.get("vout").and_then(|v| v.as_u64()),
                    inp.get("amount_satoshis").and_then(|v| v.as_u64()),
                ) {
                    outpoints.push((hash.trim().to_ascii_lowercase(), vout as u32));
                    sum_sats = sum_sats.saturating_add(i64::try_from(sats).unwrap_or(i64::MAX));
                }
            }
        }
    }

    if sum_sats == 0 {
        if let Some(meta_sats) = unsigned_tx
            .metadata
            .get("total_input_satoshis")
            .and_then(|v| v.as_u64())
        {
            sum_sats = i64::try_from(meta_sats).unwrap_or(i64::MAX);
        } else {
            let gross = total_amount + estimated_fee;
            sum_sats = asset
                .to_atomic(gross)
                .ok()
                .and_then(|v| i64::try_from(v).ok())
                .unwrap_or(1);
        }
    }

    (outpoints, sum_sats.max(1))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use sigward_chains::{
        ChainBalance, ChainSweeper, FeeEstimate, FeeEstimateRequest, OnChainTxState,
        TxBroadcastResult, TxStatusResult,
    };
    use sigward_keys::{
        Argon2AesGcmCipher, DerivationPath, HdKeyDeriver, LocalEncryptedKeyStore, MasterSeed,
        SecretPassphrase,
    };
    use sigward_models::NetworkMode;
    use sigward_signer::{
        CircuitBreakerGuard, InProcessSignerClient, SignerPolicyConfig, SignerService,
    };
    use std::str::FromStr;
    use std::time::Duration;
    use tokio::sync::Mutex;

    const TEST_MNEMONIC: &str =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    #[derive(Default)]
    struct InMemorySweepStore {
        active_seed_id: Mutex<Option<Uuid>>,
        deposit_addresses: Mutex<Vec<DepositAddressRow>>,
        utxos: Mutex<Vec<UtxoRow>>,
        gas_fundings: Mutex<Vec<GasTankFundingRow>>,
        transactions: Mutex<Vec<TransactionRow>>,
    }

    #[async_trait]
    impl SweepStore for InMemorySweepStore {
        async fn get_active_seed_id(&self) -> SigwardResult<Option<Uuid>> {
            Ok(*self.active_seed_id.lock().await)
        }

        async fn list_active_deposit_addresses(
            &self,
            chain: ChainId,
        ) -> SigwardResult<Vec<DepositAddressRow>> {
            Ok(self
                .deposit_addresses
                .lock()
                .await
                .iter()
                .filter(|a| a.chain == chain.as_str() && a.status == "active")
                .cloned()
                .collect())
        }

        async fn release_expired_utxo_locks(&self) -> SigwardResult<u64> {
            let now = Utc::now();
            let mut guard = self.utxos.lock().await;
            let mut count = 0;
            for u in guard.iter_mut() {
                if !u.is_spent && u.locked_until.is_some_and(|t| t < now) {
                    u.locked_by_tx_id = None;
                    u.locked_until = None;
                    count += 1;
                }
            }
            Ok(count)
        }

        async fn list_unspent_utxos(
            &self,
            chain: ChainId,
            min_confirmations: i32,
        ) -> SigwardResult<Vec<UtxoRow>> {
            let now = Utc::now();
            let mut rows: Vec<UtxoRow> = self
                .utxos
                .lock()
                .await
                .iter()
                .filter(|u| {
                    u.chain == chain.as_str()
                        && !u.is_spent
                        && u.confirmations >= min_confirmations
                        && u.locked_until.is_none_or(|t| t < now)
                })
                .cloned()
                .collect();
            rows.sort_by(|a, b| b.amount_satoshis.cmp(&a.amount_satoshis));
            Ok(rows)
        }

        async fn lock_utxos_for_tx(
            &self,
            chain: ChainId,
            tx_id: Uuid,
            target_satoshis: i64,
            min_confirmations: i32,
            lock_ttl: ChronoDuration,
        ) -> SigwardResult<Vec<UtxoRow>> {
            let now = Utc::now();
            let mut guard = self.utxos.lock().await;
            let mut idxs: Vec<usize> = guard
                .iter()
                .enumerate()
                .filter(|(_, u)| {
                    u.chain == chain.as_str()
                        && !u.is_spent
                        && u.confirmations >= min_confirmations
                        && u.locked_until.is_none_or(|t| t < now)
                })
                .map(|(i, _)| i)
                .collect();
            idxs.sort_by(|&a, &b| guard[b].amount_satoshis.cmp(&guard[a].amount_satoshis));

            let mut chosen = Vec::new();
            let mut total = 0i64;
            for idx in idxs {
                total = total.saturating_add(guard[idx].amount_satoshis);
                chosen.push(idx);
                if total >= target_satoshis {
                    break;
                }
            }
            if total < target_satoshis {
                return Err(SigwardError::Database(
                    "insufficient unlocked UTXOs".to_string(),
                ));
            }
            let until = now + lock_ttl;
            let mut locked = Vec::new();
            for idx in chosen {
                guard[idx].locked_by_tx_id = Some(tx_id);
                guard[idx].locked_until = Some(until);
                locked.push(guard[idx].clone());
            }
            Ok(locked)
        }

        async fn mark_utxos_spent(&self, tx_id: Uuid) -> SigwardResult<u64> {
            let mut guard = self.utxos.lock().await;
            let mut count = 0;
            for u in guard.iter_mut() {
                if u.locked_by_tx_id == Some(tx_id) {
                    u.is_spent = true;
                    u.spent_by_tx_id = Some(tx_id);
                    u.locked_by_tx_id = None;
                    u.locked_until = None;
                    count += 1;
                }
            }
            Ok(count)
        }

        async fn release_utxo_locks(&self, tx_id: Uuid) -> SigwardResult<u64> {
            let mut guard = self.utxos.lock().await;
            let mut count = 0;
            for u in guard.iter_mut() {
                if u.locked_by_tx_id == Some(tx_id) && !u.is_spent {
                    u.locked_by_tx_id = None;
                    u.locked_until = None;
                    count += 1;
                }
            }
            Ok(count)
        }

        async fn get_active_gas_funding(
            &self,
            chain: ChainId,
            target_address: &str,
        ) -> SigwardResult<Option<GasTankFundingRow>> {
            Ok(self
                .gas_fundings
                .lock()
                .await
                .iter()
                .rev()
                .find(|g| {
                    g.chain == chain.as_str()
                        && addresses_equal(chain, &g.target_address, target_address)
                        && matches!(g.status.as_str(), "pending" | "broadcasting")
                })
                .cloned())
        }

        async fn create_gas_funding(
            &self,
            input: &NewGasTankFunding,
        ) -> SigwardResult<GasTankFundingRow> {
            let now = Utc::now();
            let row = GasTankFundingRow {
                id: Uuid::new_v4(),
                chain: input.chain.as_str().to_string(),
                fee_asset_id: input.fee_asset_id.clone(),
                source_address: input.source_address.clone(),
                target_address: input.target_address.clone(),
                deposit_address_id: input.deposit_address_id,
                amount: input.amount,
                tx_hash: None,
                status: "pending".to_string(),
                failure_reason: None,
                created_at: now,
                updated_at: now,
                confirmed_at: None,
            };
            self.gas_fundings.lock().await.push(row.clone());
            Ok(row)
        }

        async fn mark_gas_funding_broadcast(
            &self,
            id: Uuid,
            tx_hash: &str,
        ) -> SigwardResult<GasTankFundingRow> {
            let mut guard = self.gas_fundings.lock().await;
            let row = guard
                .iter_mut()
                .find(|g| g.id == id)
                .ok_or_else(|| SigwardError::NotFound(format!("gas {id}")))?;
            row.status = "broadcasting".to_string();
            row.tx_hash = Some(tx_hash.to_string());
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

        async fn create_transaction(
            &self,
            input: &NewTransaction,
        ) -> SigwardResult<TransactionRow> {
            let now = Utc::now();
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
                confirmed_at: None,
                completed_at: None,
            };
            self.transactions.lock().await.push(row.clone());
            Ok(row)
        }

        async fn mark_transaction_signed(
            &self,
            id: Uuid,
            signed_tx: &str,
            tx_hash: Option<&str>,
        ) -> SigwardResult<TransactionRow> {
            let mut guard = self.transactions.lock().await;
            let row = guard
                .iter_mut()
                .find(|t| t.id == id)
                .ok_or_else(|| SigwardError::NotFound(format!("tx {id}")))?;
            row.status = "signed".to_string();
            row.signed_tx = Some(signed_tx.to_string());
            if let Some(h) = tx_hash {
                row.tx_hash = Some(h.to_string());
            }
            row.signed_at = Some(Utc::now());
            Ok(row.clone())
        }

        async fn mark_transaction_broadcast(
            &self,
            id: Uuid,
            tx_hash: &str,
            fee: Option<Decimal>,
        ) -> SigwardResult<TransactionRow> {
            let mut guard = self.transactions.lock().await;
            let row = guard
                .iter_mut()
                .find(|t| t.id == id)
                .ok_or_else(|| SigwardError::NotFound(format!("tx {id}")))?;
            row.status = "pending_confirmation".to_string();
            row.tx_hash = Some(tx_hash.to_string());
            if let Some(f) = fee {
                row.fee = Some(f);
            }
            row.broadcast_at = Some(Utc::now());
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
            Ok(row.clone())
        }
    }

    async fn setup_in_process_signer(
    ) -> (Arc<dyn SignerClient>, Uuid, sigward_keys::MasterSeedBytes) {
        let cipher = Arc::new(
            Argon2AesGcmCipher::new(SecretPassphrase::new("test-monitor-passphrase").unwrap())
                .unwrap(),
        );
        let keystore = Arc::new(LocalEncryptedKeyStore::in_memory(
            cipher,
            Duration::from_secs(60),
            8,
        ));
        let seed = MasterSeed::from_phrase(TEST_MNEMONIC, "")
            .unwrap()
            .to_seed_bytes();
        let seed_id = keystore
            .store_plaintext_seed("primary", &seed)
            .await
            .unwrap();
        let guard = Arc::new(CircuitBreakerGuard::new(SignerPolicyConfig::default()));
        let service = Arc::new(SignerService::new(keystore, guard));
        let client: Arc<dyn SignerClient> = Arc::new(InProcessSignerClient::new(service));
        (client, seed_id, seed)
    }

    type UnsignedBuilderFn =
        Box<dyn Fn(&BuildTxRequest) -> SigwardResult<UnsignedTx> + Send + Sync>;
    type SweepPlannerFn =
        Box<dyn Fn(&SweepRequest) -> SigwardResult<Option<SweepPlan>> + Send + Sync>;

    struct MockAdapter {
        chain: ChainId,
        network: NetworkMode,
        balances: Mutex<HashMap<(String, String), Decimal>>,
        unsigned_builder: UnsignedBuilderFn,
        broadcasts: Mutex<Vec<SignedTx>>,
        fail_broadcast: Mutex<bool>,
    }

    #[async_trait]
    impl ChainAdapter for MockAdapter {
        fn chain_id(&self) -> ChainId {
            self.chain
        }

        fn network(&self) -> NetworkMode {
            self.network
        }

        fn validate_address(&self, _address: &str) -> bool {
            true
        }

        async fn get_balance(
            &self,
            address: &str,
            asset: &AssetConfig,
        ) -> SigwardResult<ChainBalance> {
            let bal = self
                .balances
                .lock()
                .await
                .get(&(address.to_string(), asset.asset_id.clone()))
                .copied()
                .unwrap_or(Decimal::ZERO);
            Ok(ChainBalance {
                chain: self.chain,
                asset_id: asset.asset_id.clone(),
                address: address.to_string(),
                confirmed: bal,
                unconfirmed: Decimal::ZERO,
                atomic_confirmed: asset.to_atomic(bal).unwrap_or(0),
            })
        }

        async fn estimate_fee(&self, req: &FeeEstimateRequest) -> SigwardResult<FeeEstimate> {
            Ok(FeeEstimate {
                chain: self.chain,
                fee_asset_id: req.asset.fee_asset_id.clone(),
                economy: Decimal::from_str("0.0001").unwrap(),
                standard: Decimal::from_str("0.0002").unwrap(),
                priority: Decimal::from_str("0.0005").unwrap(),
                unit_price: None,
                gas_limit: Some(21_000),
            })
        }

        async fn build_unsigned_tx(&self, req: &BuildTxRequest) -> SigwardResult<UnsignedTx> {
            (self.unsigned_builder)(req)
        }

        async fn broadcast_tx(&self, signed: &SignedTx) -> SigwardResult<TxBroadcastResult> {
            if *self.fail_broadcast.lock().await {
                return Err(SigwardError::BroadcastFailed(
                    "simulated RPC rejection".to_string(),
                ));
            }
            self.broadcasts.lock().await.push(signed.clone());
            Ok(TxBroadcastResult {
                chain: self.chain,
                tx_hash: signed
                    .tx_hash
                    .clone()
                    .unwrap_or_else(|| "mock_broadcast_hash".to_string()),
                accepted_at: Utc::now(),
                raw_response: None,
            })
        }

        async fn get_tx_status(&self, tx_hash: &str) -> SigwardResult<TxStatusResult> {
            Ok(TxStatusResult {
                chain: self.chain,
                tx_hash: tx_hash.to_string(),
                state: OnChainTxState::Confirmed,
                confirmations: 12,
                block_height: Some(100),
                block_hash: None,
                fee_paid: None,
                failure_reason: None,
            })
        }

        async fn get_latest_block_height(&self) -> SigwardResult<u64> {
            Ok(100)
        }
    }

    struct StaticSweeper {
        chain: ChainId,
        planner: SweepPlannerFn,
    }

    #[async_trait]
    impl ChainSweeper for StaticSweeper {
        fn chain_id(&self) -> ChainId {
            self.chain
        }

        async fn plan_sweep(&self, req: &SweepRequest) -> SigwardResult<Option<SweepPlan>> {
            (self.planner)(req)
        }
    }

    #[tokio::test]
    async fn sweep_coordinator_funds_gas_tank_with_real_signer_and_prevents_duplicates() {
        let (signer, seed_id, _seed) = setup_in_process_signer().await;
        let store = Arc::new(InMemorySweepStore::default());
        *store.active_seed_id.lock().await = Some(seed_id);

        let deposit_addr = "0x000000000000000000000000000000000000dEaD";
        let omnibus_addr = "0x1111111111111111111111111111111111111111";
        let gas_tank_addr = "0x2222222222222222222222222222222222222222";
        let now = Utc::now();
        store
            .deposit_addresses
            .lock()
            .await
            .push(DepositAddressRow {
                id: Uuid::new_v4(),
                account_id: Uuid::new_v4(),
                chain: "ethereum".to_string(),
                asset_id: "USDT_ETH".to_string(),
                external_user_id: Some("u1".to_string()),
                address: deposit_addr.to_string(),
                memo_tag: None,
                derivation_path: "m/44'/60'/0'/0/1".to_string(),
                derivation_index: 1,
                address_strategy: "unique_derived".to_string(),
                callback_url: None,
                label: None,
                is_used: true,
                status: "active".to_string(),
                created_at: now,
                updated_at: now,
            });

        let mut balances = HashMap::new();
        balances.insert(
            (deposit_addr.to_string(), "USDT_ETH".to_string()),
            Decimal::from_str("100").unwrap(),
        );

        let mock_adapter = Arc::new(MockAdapter {
            chain: ChainId::Ethereum,
            network: NetworkMode::Mainnet,
            balances: Mutex::new(balances),
            unsigned_builder: Box::new(|req| {
                let evm_json = serde_json::json!({
                    "chain_id": 1,
                    "nonce": 0,
                    "to": req.to_address,
                    "value_wei": "3000000000000000",
                    "data_hex": "0x",
                    "gas_limit": 21000,
                    "max_fee_per_gas": "30000000000",
                    "max_priority_fee_per_gas": "1500000000"
                });
                Ok(UnsignedTx {
                    chain: ChainId::Ethereum,
                    asset_id: "ETH".to_string(),
                    unsigned_payload: serde_json::to_vec(&evm_json).unwrap(),
                    derivation_paths: vec![req.from_derivation_path.clone()],
                    estimated_fee: Decimal::from_str("0.00063").unwrap(),
                    fee_asset_id: "ETH".to_string(),
                    metadata: serde_json::json!({}),
                })
            }),
            broadcasts: Mutex::new(Vec::new()),
            fail_broadcast: Mutex::new(false),
        });

        let mock_sweeper = Arc::new(StaticSweeper {
            chain: ChainId::Ethereum,
            planner: Box::new(|req| {
                if req.asset.asset_id != "USDT_ETH" {
                    return Ok(None);
                }
                Ok(Some(SweepPlan {
                    chain: ChainId::Ethereum,
                    asset_id: "USDT_ETH".to_string(),
                    source_addresses: vec![req.sources[0].address.clone()],
                    dest_address: req.omnibus_address.clone(),
                    total_amount: req.sources[0].balance,
                    estimated_fee: Decimal::from_str("0.0025").unwrap(),
                    fee_asset_id: "ETH".to_string(),
                    needs_gas_funding: Some(GasFundingRequirement {
                        target_address: req.sources[0].address.clone(),
                        fee_asset_id: "ETH".to_string(),
                        required_amount: Decimal::from_str("0.003").unwrap(),
                    }),
                    unsigned_tx: None,
                }))
            }),
        });

        let mut registry = ChainRegistry::new();
        registry.register_adapter(mock_adapter.clone());
        registry.register_sweeper(mock_sweeper);

        let mut config = SweepCoordinatorConfig::default();
        config
            .omnibus_addresses
            .insert(ChainId::Ethereum, omnibus_addr.to_string());
        config.gas_tanks.insert(
            ChainId::Ethereum,
            GasTankAccount {
                address: gas_tank_addr.to_string(),
                derivation_path: "m/44'/60'/2'/0/0".to_string(),
                max_single_funding: Some(Decimal::from_str("0.05").unwrap()),
            },
        );

        let assets = Arc::new(AssetRegistry::for_network(NetworkMode::Mainnet).unwrap());
        let coordinator =
            SweepCoordinator::with_store(store.clone(), Arc::new(registry), signer, assets, config);

        // Pass 1: signs EIP-1559 gas-funding tx via InProcessSignerClient and broadcasts it!
        let s1 = coordinator.sweep_chain(ChainId::Ethereum).await.unwrap();
        assert_eq!(s1.gas_fundings_broadcast, 1);
        assert_eq!(s1.gas_fundings_skipped_in_flight, 0);

        let broadcasts = mock_adapter.broadcasts.lock().await;
        assert_eq!(broadcasts.len(), 1);
        assert_eq!(broadcasts[0].signed_payload[0], 0x02); // real signed EIP-1559 envelope!
        assert!(broadcasts[0].tx_hash.as_deref().unwrap().starts_with("0x"));
        drop(broadcasts);

        let fundings = store.gas_fundings.lock().await;
        assert_eq!(fundings.len(), 1);
        assert_eq!(fundings[0].status, "broadcasting");
        assert!(fundings[0].tx_hash.is_some());
        drop(fundings);

        // Pass 2: while funding is still in flight, MUST skip without duplicate gas send!
        let s2 = coordinator.sweep_chain(ChainId::Ethereum).await.unwrap();
        assert_eq!(s2.gas_fundings_broadcast, 0);
        assert_eq!(s2.gas_fundings_skipped_in_flight, 1);
        assert_eq!(mock_adapter.broadcasts.lock().await.len(), 1);
    }

    #[tokio::test]
    async fn sweep_coordinator_signs_broadcasts_utxo_sweep_marks_spent_and_rolls_back_on_error() {
        let (signer, seed_id, seed) = setup_in_process_signer().await;
        let deriver = HdKeyDeriver::new();
        let path = "m/84'/0'/0'/0/0";
        let derived = deriver
            .derive_public_key(
                &seed,
                ChainId::Bitcoin,
                NetworkMode::Mainnet,
                &DerivationPath::from_str(path).unwrap(),
            )
            .unwrap();
        let omnibus = deriver
            .derive_public_key(
                &seed,
                ChainId::Bitcoin,
                NetworkMode::Mainnet,
                &DerivationPath::from_str("m/84'/0'/1'/0/0").unwrap(),
            )
            .unwrap();

        let spk_in = sigward_chains::utxo::address::address_to_script_pubkey_hex(
            &derived.address,
            &sigward_chains::utxo::UtxoChainParams::bitcoin(NetworkMode::Mainnet),
        )
        .unwrap();
        let spk_out = sigward_chains::utxo::address::address_to_script_pubkey_hex(
            &omnibus.address,
            &sigward_chains::utxo::UtxoChainParams::bitcoin(NetworkMode::Mainnet),
        )
        .unwrap();

        let store = Arc::new(InMemorySweepStore::default());
        *store.active_seed_id.lock().await = Some(seed_id);
        let now = Utc::now();
        let utxo_tx_hash = "1111111111111111111111111111111111111111111111111111111111111111";
        store.utxos.lock().await.push(UtxoRow {
            id: Uuid::new_v4(),
            chain: "bitcoin".to_string(),
            asset_id: "BTC".to_string(),
            account_id: None,
            deposit_address_id: None,
            tx_hash: utxo_tx_hash.to_string(),
            vout: 0,
            address: derived.address.clone(),
            derivation_path: path.to_string(),
            script_pubkey: spk_in.clone(),
            amount: Decimal::from_str("0.002").unwrap(),
            amount_satoshis: 200_000,
            confirmations: 6,
            block_height: Some(850_000),
            is_spent: false,
            spent_by_tx_id: None,
            locked_by_tx_id: None,
            locked_until: None,
            created_at: now,
            updated_at: now,
        });

        let mock_adapter = Arc::new(MockAdapter {
            chain: ChainId::Bitcoin,
            network: NetworkMode::Mainnet,
            balances: Mutex::new(HashMap::new()),
            unsigned_builder: Box::new(|_| unreachable!("sweeper builds UTXO sweep tx directly")),
            broadcasts: Mutex::new(Vec::new()),
            fail_broadcast: Mutex::new(true), // First run simulates broadcast failure!
        });

        let spk_out_clone = spk_out.clone();
        let mock_sweeper = Arc::new(StaticSweeper {
            chain: ChainId::Bitcoin,
            planner: Box::new(move |req| {
                if req.sources.is_empty() {
                    return Ok(None);
                }
                let src = &req.sources[0];
                let u = &src.utxos[0];
                let payload = serde_json::json!({
                    "network": "mainnet",
                    "is_segwit": true,
                    "inputs": [{
                        "tx_hash": u.tx_hash,
                        "vout": u.vout,
                        "amount_satoshis": u.amount_satoshis,
                        "script_pubkey": u.script_pubkey,
                        "derivation_path": u.derivation_path
                    }],
                    "outputs": [{
                        "script_pubkey": spk_out_clone,
                        "amount_satoshis": u.amount_satoshis - 1_500
                    }],
                    "locktime": 0
                });
                Ok(Some(SweepPlan {
                    chain: ChainId::Bitcoin,
                    asset_id: "BTC".to_string(),
                    source_addresses: vec![src.address.clone()],
                    dest_address: req.omnibus_address.clone(),
                    total_amount: Decimal::from_str("0.001985").unwrap(),
                    estimated_fee: Decimal::from_str("0.000015").unwrap(),
                    fee_asset_id: "BTC".to_string(),
                    needs_gas_funding: None,
                    unsigned_tx: Some(UnsignedTx {
                        chain: ChainId::Bitcoin,
                        asset_id: "BTC".to_string(),
                        unsigned_payload: serde_json::to_vec(&payload).unwrap(),
                        derivation_paths: vec![u.derivation_path.clone()],
                        estimated_fee: Decimal::from_str("0.000015").unwrap(),
                        fee_asset_id: "BTC".to_string(),
                        metadata: serde_json::json!({ "total_input_satoshis": u.amount_satoshis }),
                    }),
                }))
            }),
        });

        let mut registry = ChainRegistry::new();
        registry.register_adapter(mock_adapter.clone());
        registry.register_sweeper(mock_sweeper);

        let mut config = SweepCoordinatorConfig::default();
        config
            .omnibus_addresses
            .insert(ChainId::Bitcoin, omnibus.address.clone());

        let assets = Arc::new(AssetRegistry::for_network(NetworkMode::Mainnet).unwrap());
        let coordinator =
            SweepCoordinator::with_store(store.clone(), Arc::new(registry), signer, assets, config);

        // Run 1: broadcast fails -> tx marked failed, UTXO lock released & remains unspent!
        let s_fail = coordinator.sweep_chain(ChainId::Bitcoin).await.unwrap();
        assert_eq!(s_fail.sweeps_broadcast, 0);
        {
            let utxos = store.utxos.lock().await;
            assert!(!utxos[0].is_spent);
            assert!(utxos[0].locked_by_tx_id.is_none());
            let txs = store.transactions.lock().await;
            assert_eq!(txs.len(), 1);
            assert_eq!(txs[0].status, "failed");
        }

        // Run 2: broadcast succeeds -> real BIP-143 signed tx broadcast, tx recorded, UTXO marked spent!
        *mock_adapter.fail_broadcast.lock().await = false;
        let s_ok = coordinator.sweep_chain(ChainId::Bitcoin).await.unwrap();
        assert_eq!(s_ok.sweeps_broadcast, 1);

        let broadcasts = mock_adapter.broadcasts.lock().await;
        assert_eq!(broadcasts.len(), 1);
        assert!(!broadcasts[0].signed_payload.is_empty());
        let tx_hash = broadcasts[0].tx_hash.clone().unwrap();
        assert_eq!(tx_hash.len(), 64);

        let utxos = store.utxos.lock().await;
        assert!(utxos[0].is_spent);
        assert!(utxos[0].spent_by_tx_id.is_some());

        let txs = store.transactions.lock().await;
        assert_eq!(txs.len(), 2);
        assert_eq!(txs[1].status, "pending_confirmation");
        assert_eq!(txs[1].tx_hash.as_deref(), Some(tx_hash.as_str()));
        assert_eq!(txs[1].direction, "sweep");
    }
}
