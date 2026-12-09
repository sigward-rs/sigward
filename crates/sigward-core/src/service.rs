//! Core custody orchestration service (`CustodyService`) and 9-chain environment
//! registry builder (`build_chain_registry_from_env`).

use std::collections::HashMap;
use std::str::FromStr;
use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use rust_decimal::Decimal;
use sigward_chains::evm::{EvmAdapter, EvmChainConfig, EvmMonitor, EvmSweeper};
use sigward_chains::solana::{
    SolanaAdapter, SolanaAdapterConfig, SolanaMonitor, SolanaMonitorConfig, SolanaSweeper,
    SolanaSweeperConfig,
};
use sigward_chains::ton::{TonAdapter, TonMonitor, TonSweeper};
use sigward_chains::tron::{TronAdapter, TronConfig, TronMonitor, TronSweeper};
use sigward_chains::utxo::{
    decimal_to_satoshis, UtxoAdapter, UtxoBackendKind, UtxoConfig, UtxoMonitor, UtxoSweeper,
};
use sigward_chains::xrpl::{XrplAdapter, XrplMonitor, XrplSweeper};
use sigward_chains::{
    BuildTxRequest, ChainRegistry, FeeEstimateRequest, OnChainTxState, SignedTx, UtxoInput,
};
use sigward_db::{
    AccountRow, AddressListRow, ApprovalRuleRow, AuditLogFilter, AuditLogRow, DepositAddressRow,
    NewAccount, NewAddressListEntry, NewApprovalRule, NewAuditLog, NewDepositAddress,
    NewTransaction, NewWebhookEndpoint, TransactionRow, WebhookEndpointRow,
};
use sigward_models::{
    AccountDto, AccountStatus, AccountType, AddressListEntryDto, AddressListKind, AddressStatus,
    AddressStrategy, ApiKeyRole, ApprovalAttestation, ApprovalDecision, ApprovalRuleDto,
    AssetBalanceDto, AssetConfig, AssetRegistry, AuditLogDto, BalanceResponse, ChainFamily,
    ChainId, ComponentHealth, CreateAccountRequest, CreateAddressListEntryRequest,
    CreateApprovalRuleRequest, CreateDepositAddressRequest, CreateWebhookEndpointRequest,
    CreateWithdrawalRequest, DepositAddressResponse, DerivePublicKeyRequest, EstimateFeeRequest,
    EstimateFeeResponse, FeeLevel, FeeTierDto, HealthResponse, ListAuditLogsQuery, NetworkMode,
    RuleAction, RuleConditions, SignTransactionRequest, SignatureAlgorithm, SigwardError,
    SigwardResult, TransactionDirection, TransactionDto, TransactionStatus, WebhookEndpointDto,
    WithdrawalResponse,
};
use sigward_signer::SignerClient;
use tracing::{info, warn};
use uuid::Uuid;

use crate::approval::AttestationKeyConfig;
use crate::policy::{PolicyConfig, PolicyDecision, PolicyEngine, PolicyEvalInput};
use crate::store::{CoreStore, PostgresCoreStore, UpdateApprovalRule};
use crate::VaultCore;

/// Authenticated caller context injected by HTTP auth middleware or CLI/internal callers.
#[derive(Debug, Clone)]
pub struct CallerContext {
    pub actor_type: String,
    pub key_id: String,
    pub role: ApiKeyRole,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
}

impl CallerContext {
    pub fn api_key(key_id: impl Into<String>, role: ApiKeyRole) -> Self {
        Self {
            actor_type: "api_key".to_string(),
            key_id: key_id.into(),
            role,
            ip_address: None,
            user_agent: None,
        }
    }

    pub fn system(component: impl Into<String>) -> Self {
        Self {
            actor_type: "system".to_string(),
            key_id: component.into(),
            role: ApiKeyRole::Operator,
            ip_address: None,
            user_agent: None,
        }
    }
}

/// Optional configured omnibus address + derivation path pair for a chain.
#[derive(Debug, Clone)]
pub struct ConfiguredOmnibus {
    pub address: String,
    pub derivation_path: String,
}

/// Runtime configuration for [`CustodyService`].
#[derive(Debug, Clone)]
pub struct CustodyConfig {
    pub network: NetworkMode,
    /// Starting numeric memo/destination tag for `SharedOmnibusWithTag` chains (XRP, TON).
    pub initial_destination_tag: i64,
    /// TTL (in seconds) for UTXO row locks acquired via `FOR UPDATE SKIP LOCKED`.
    pub utxo_lock_ttl_seconds: i64,
    /// Default HD account index for derived omnibus hot wallets.
    pub omnibus_account_index: u32,
    /// Default HD address index for derived omnibus hot wallets.
    pub omnibus_address_index: u32,
    /// Optional explicit per-chain omnibus addresses (used instead of deriving `(0, 0)`).
    pub omnibus_addresses: HashMap<ChainId, ConfiguredOmnibus>,
    /// Policy engine settings (24h velocity caps, whitelist enforcement, fallback quorum).
    pub policy: PolicyConfig,
}

impl Default for CustodyConfig {
    fn default() -> Self {
        Self {
            network: NetworkMode::Testnet,
            initial_destination_tag: 100_000,
            utxo_lock_ttl_seconds: 300,
            omnibus_account_index: 0,
            omnibus_address_index: 0,
            omnibus_addresses: HashMap::new(),
            policy: PolicyConfig::default(),
        }
    }
}

/// Canonical BIP-44 / BIP-84 / SLIP-0010 derivation path matching `sigward-keys`.
pub fn derivation_path_for_chain(
    chain: ChainId,
    network: NetworkMode,
    account_index: u32,
    address_index: u32,
) -> String {
    let coin = chain.coin_type(network);
    match chain {
        ChainId::Bitcoin | ChainId::Litecoin => {
            format!("m/84'/{coin}'/{account_index}'/0/{address_index}")
        }
        ChainId::Solana | ChainId::Ton => {
            format!("m/44'/{coin}'/{account_index}'/{address_index}'")
        }
        ChainId::Dogecoin | ChainId::Ethereum | ChainId::Bsc | ChainId::Tron | ChainId::Xrpl => {
            format!("m/44'/{coin}'/{account_index}'/0/{address_index}")
        }
    }
}

/// Primary custody orchestration facade handling address allocation, fee quoting,
/// balance aggregation, policy-gated withdrawals, transaction lookups, and admin CRUD.
#[derive(Clone)]
pub struct CustodyService {
    store: Arc<dyn CoreStore>,
    assets: Arc<AssetRegistry>,
    chains: Arc<ChainRegistry>,
    signer: Arc<dyn SignerClient>,
    policy: PolicyEngine,
    config: CustodyConfig,
}

impl CustodyService {
    pub fn new(
        store: Arc<dyn CoreStore>,
        assets: Arc<AssetRegistry>,
        chains: Arc<ChainRegistry>,
        signer: Arc<dyn SignerClient>,
        config: CustodyConfig,
    ) -> Self {
        let policy = PolicyEngine::new(Arc::clone(&store), config.policy.clone());
        Self {
            store,
            assets,
            chains,
            signer,
            policy,
            config,
        }
    }

    pub fn from_vault_core(core: &VaultCore, mut config: CustodyConfig) -> Self {
        config.network = core.assets.network();
        let store: Arc<dyn CoreStore> = Arc::new(PostgresCoreStore::new(core.db.clone()));
        Self::new(
            store,
            Arc::clone(&core.assets),
            Arc::clone(&core.chains),
            Arc::clone(&core.signer),
            config,
        )
    }

    pub fn store(&self) -> &Arc<dyn CoreStore> {
        &self.store
    }

    pub fn assets(&self) -> &Arc<AssetRegistry> {
        &self.assets
    }

    pub fn chains(&self) -> &Arc<ChainRegistry> {
        &self.chains
    }

    pub fn signer(&self) -> &Arc<dyn SignerClient> {
        &self.signer
    }

    pub fn policy(&self) -> &PolicyEngine {
        &self.policy
    }

    pub fn config(&self) -> &CustodyConfig {
        &self.config
    }

    // -----------------------------------------------------------------------
    // Health
    // -----------------------------------------------------------------------

    pub async fn health(&self, version: impl Into<String>) -> HealthResponse {
        let db_health = match self.store.health_check().await {
            Ok(()) => ComponentHealth {
                healthy: true,
                detail: None,
            },
            Err(e) => ComponentHealth {
                healthy: false,
                detail: Some(e.to_string()),
            },
        };

        let signer_health = match self.signer.ping().await {
            Ok((ver, _fp)) => ComponentHealth {
                healthy: true,
                detail: Some(format!("signer v{ver}")),
            },
            Err(e) => ComponentHealth {
                healthy: false,
                detail: Some(e.to_string()),
            },
        };

        let status = if db_health.healthy && signer_health.healthy {
            "ok"
        } else {
            "degraded"
        };

        HealthResponse {
            status: status.to_string(),
            version: version.into(),
            database: db_health,
            signer: signer_health,
            checked_at: Utc::now(),
        }
    }

    // -----------------------------------------------------------------------
    // Deposit Address Allocation
    // -----------------------------------------------------------------------

    /// Allocates a deposit address for `req.asset_id` using either:
    /// - [`AddressStrategy::UniqueDerived`]: derives the next HD index via `SignerClient::derive_public_key`
    /// - [`AddressStrategy::SharedOmnibusWithTag`]: returns the configured/derived omnibus address plus
    ///   an atomically allocated numeric `memo_tag` from `destination_tag_sequences` (XRP, TON).
    pub async fn allocate_deposit_address(
        &self,
        req: CreateDepositAddressRequest,
        caller: &CallerContext,
    ) -> SigwardResult<DepositAddressResponse> {
        let asset = self.resolve_asset(&req.asset_id, req.chain)?;
        let account = self
            .resolve_or_create_deposit_account(req.account_id)
            .await?;

        let new_addr = match asset.address_strategy {
            AddressStrategy::UniqueDerived => {
                let next_idx = self
                    .store
                    .next_derivation_index(account.id, asset.chain)
                    .await?;
                let derivation_path = derivation_path_for_chain(
                    asset.chain,
                    self.config.network,
                    u32::try_from(account.account_index).unwrap_or(0),
                    u32::try_from(next_idx).unwrap_or(0),
                );
                let derived = self
                    .signer
                    .derive_public_key(DerivePublicKeyRequest {
                        seed_id: account.master_seed_id,
                        chain: asset.chain,
                        network: self.config.network,
                        derivation_path: derivation_path.clone(),
                    })
                    .await?;

                NewDepositAddress {
                    account_id: account.id,
                    chain: asset.chain,
                    asset_id: asset.asset_id.clone(),
                    external_user_id: req.external_user_id.clone(),
                    address: derived.address,
                    memo_tag: None,
                    derivation_path,
                    derivation_index: next_idx,
                    address_strategy: AddressStrategy::UniqueDerived,
                    callback_url: req.callback_url.clone(),
                    label: req.label.clone(),
                }
            }
            AddressStrategy::SharedOmnibusWithTag => {
                let omnibus = self.resolve_omnibus(asset.chain).await?;
                let tag = self
                    .store
                    .allocate_destination_tag(
                        asset.chain,
                        &omnibus.address,
                        self.config.initial_destination_tag,
                    )
                    .await?;
                let derivation_index = i32::try_from(tag).unwrap_or(0);

                NewDepositAddress {
                    account_id: account.id,
                    chain: asset.chain,
                    asset_id: asset.asset_id.clone(),
                    external_user_id: req.external_user_id.clone(),
                    address: omnibus.address,
                    memo_tag: Some(tag.to_string()),
                    derivation_path: omnibus.derivation_path,
                    derivation_index,
                    address_strategy: AddressStrategy::SharedOmnibusWithTag,
                    callback_url: req.callback_url.clone(),
                    label: req.label.clone(),
                }
            }
        };

        let row = self.store.create_deposit_address(&new_addr).await?;

        self.store
            .append_audit_log(&NewAuditLog {
                event_type: "deposit_address.allocated".to_string(),
                actor_type: caller.actor_type.clone(),
                actor_id: Some(caller.key_id.clone()),
                actor_ip: caller.ip_address.clone(),
                resource_type: Some("deposit_address".to_string()),
                resource_id: Some(row.id.to_string()),
                action: "create".to_string(),
                old_values: None,
                new_values: Some(serde_json::json!({
                    "chain": row.chain,
                    "asset_id": row.asset_id,
                    "address": row.address,
                    "memo_tag": row.memo_tag,
                    "strategy": row.address_strategy,
                })),
                metadata: serde_json::json!({ "role": caller.role.as_str() }),
            })
            .await?;

        deposit_address_row_to_dto(row)
    }

    // -----------------------------------------------------------------------
    // Fee Estimation
    // -----------------------------------------------------------------------

    /// Estimates tiered network fees by delegating to `ChainRegistry::adapter(chain)`.
    pub async fn estimate_fee(
        &self,
        req: EstimateFeeRequest,
    ) -> SigwardResult<EstimateFeeResponse> {
        let asset = self.resolve_asset(&req.asset_id, req.chain)?;
        if req.amount <= Decimal::ZERO {
            return Err(SigwardError::Validation(
                "fee estimation amount must be strictly positive".to_string(),
            ));
        }

        let adapter = self.chains.adapter(asset.chain)?;
        if !adapter.validate_address(&req.to_address) {
            return Err(SigwardError::InvalidAddress(format!(
                "invalid {} destination address '{}'",
                asset.chain, req.to_address
            )));
        }

        let from_address = self
            .resolve_omnibus(asset.chain)
            .await
            .ok()
            .map(|o| o.address);
        let quote = adapter
            .estimate_fee(&FeeEstimateRequest {
                asset: asset.clone(),
                from_address,
                to_address: req.to_address,
                amount: req.amount,
                fee_level: req.fee_level,
            })
            .await?;

        Ok(EstimateFeeResponse {
            chain: quote.chain,
            asset_id: asset.asset_id.clone(),
            fee_asset_id: quote.fee_asset_id.clone(),
            selected_level: req.fee_level,
            estimated_fee: quote.for_level(req.fee_level),
            tiers: FeeTierDto {
                economy: quote.economy,
                standard: quote.standard,
                priority: quote.priority,
            },
            gas_limit: quote.gas_limit,
            quoted_at: Utc::now(),
        })
    }

    // -----------------------------------------------------------------------
    // Balances
    // -----------------------------------------------------------------------

    /// Queries live omnibus on-chain balance via `ChainAdapter::get_balance` and merges
    /// DB pending-sweep unconfirmed amounts and in-flight/pending withdrawal locked amounts.
    pub async fn get_balance(
        &self,
        asset_id: &str,
        chain_hint: Option<ChainId>,
    ) -> SigwardResult<BalanceResponse> {
        let asset = self.resolve_asset(asset_id, chain_hint)?;
        let adapter = self.chains.adapter(asset.chain)?;
        let omnibus = self.resolve_omnibus(asset.chain).await?;

        let chain_bal = adapter.get_balance(&omnibus.address, asset).await?;
        let pending_sweep = self
            .store
            .pending_sweep_unconfirmed_amount(asset.chain, &asset.asset_id)
            .await?;
        let locked = self
            .store
            .pending_withdrawal_locked_amount(asset.chain, &asset.asset_id)
            .await?;

        let total_confirmed = chain_bal.confirmed;
        let total_unconfirmed = chain_bal.unconfirmed + pending_sweep;
        let available = (total_confirmed - locked).max(Decimal::ZERO);
        let now = Utc::now();

        let wallet = AssetBalanceDto {
            chain: asset.chain,
            asset_id: asset.asset_id.clone(),
            address: omnibus.address,
            confirmed: total_confirmed,
            unconfirmed: total_unconfirmed,
            locked,
            available,
            updated_at: now,
        };

        Ok(BalanceResponse {
            asset_id: asset.asset_id.clone(),
            chain: asset.chain,
            total_confirmed,
            total_unconfirmed,
            total_locked: locked,
            available,
            wallets: vec![wallet],
        })
    }

    // -----------------------------------------------------------------------
    // Withdrawals (Idempotent + Policy Engine + Lock/Nonce + Sign + Broadcast)
    // -----------------------------------------------------------------------

    /// Processes an outbound withdrawal request:
    /// 1. Resolves asset & validates amount precision and destination address.
    /// 2. Enforces idempotency via `idempotency_key` / `external_id`.
    /// 3. Evaluates [`PolicyEngine`]:
    ///    - `Block` -> rejects with `SigwardError::TransactionBlocked` + writes audit log.
    ///    - `RequireApproval` -> persists `pending_approval` tx + writes audit log + returns `requires_approval: true`.
    ///    - `AutoApprove` -> locks UTXOs (`FOR UPDATE SKIP LOCKED`) or reserves EVM nonce (`FOR UPDATE`),
    ///      builds `UnsignedTx`, signs via isolated `SignerClient`, broadcasts via `ChainAdapter`,
    ///      persists `tx_hash` & status `confirming`, and writes audit log.
    pub async fn create_withdrawal(
        &self,
        req: CreateWithdrawalRequest,
        caller: &CallerContext,
    ) -> SigwardResult<WithdrawalResponse> {
        let asset = self.resolve_asset(&req.asset_id, req.chain)?;
        if req.amount <= Decimal::ZERO {
            return Err(SigwardError::Validation(
                "withdrawal amount must be strictly positive".to_string(),
            ));
        }
        // Validate decimal precision matches chain atomic units.
        let _ = asset.to_atomic(req.amount)?;

        // 1. Idempotency check (both idempotency_key and external_id).
        if let Some(ref key) = req.idempotency_key {
            if let Some(existing) = self.store.get_tx_by_idempotency_key(key).await? {
                Self::verify_idempotent_match(&existing, asset, &req)?;
                return tx_row_to_withdrawal_response(&existing);
            }
        }
        if let Some(ref ext) = req.external_id {
            if let Some(existing) = self.store.get_tx_by_external_id(ext).await? {
                Self::verify_idempotent_match(&existing, asset, &req)?;
                return tx_row_to_withdrawal_response(&existing);
            }
        }

        // 2. Validate destination address on the target chain.
        let adapter = self.chains.adapter(asset.chain)?;
        if !adapter.validate_address(&req.to_address) {
            return Err(SigwardError::InvalidAddress(format!(
                "invalid {} destination address '{}'",
                asset.chain, req.to_address
            )));
        }

        // 3. Evaluate PolicyEngine.
        let decision = self
            .policy
            .evaluate(&PolicyEvalInput {
                chain: asset.chain,
                asset_id: asset.asset_id.clone(),
                direction: TransactionDirection::Withdrawal,
                source_account_id: req.source_account_id,
                dest_address: req.to_address.clone(),
                amount: req.amount,
            })
            .await?;

        match decision {
            PolicyDecision::Block {
                rule_id,
                rule_name,
                reason,
            } => {
                self.store
                    .append_audit_log(&NewAuditLog {
                        event_type: "withdrawal.policy_blocked".to_string(),
                        actor_type: caller.actor_type.clone(),
                        actor_id: Some(caller.key_id.clone()),
                        actor_ip: caller.ip_address.clone(),
                        resource_type: Some("withdrawal".to_string()),
                        resource_id: req
                            .external_id
                            .clone()
                            .or_else(|| req.idempotency_key.clone()),
                        action: "block".to_string(),
                        old_values: None,
                        new_values: Some(serde_json::json!({
                            "chain": asset.chain,
                            "asset_id": asset.asset_id,
                            "to_address": req.to_address,
                            "amount": req.amount.normalize().to_string(),
                            "rule_id": rule_id,
                            "rule_name": rule_name,
                            "reason": reason,
                        })),
                        metadata: serde_json::json!({ "role": caller.role.as_str() }),
                    })
                    .await?;
                Err(SigwardError::TransactionBlocked(reason))
            }
            PolicyDecision::RequireApproval {
                rule_id,
                rule_name,
                required_approvals,
                auto_approve_delay_seconds,
                reason,
                ..
            } => {
                let omnibus = self.resolve_omnibus(asset.chain).await.ok();
                let auto_approve_after = auto_approve_delay_seconds
                    .map(|secs| Utc::now() + Duration::seconds(i64::from(secs)));

                let mut meta = req
                    .metadata
                    .clone()
                    .unwrap_or_else(|| serde_json::json!({}));
                if let Some(obj) = meta.as_object_mut() {
                    obj.insert(
                        "fee_level".to_string(),
                        serde_json::json!(req.fee_level.as_str()),
                    );
                    obj.insert(
                        "required_approvals".to_string(),
                        serde_json::json!(required_approvals),
                    );
                    if let Some(ref rn) = rule_name {
                        obj.insert("matched_rule_name".to_string(), serde_json::json!(rn));
                    }
                    obj.insert("policy_reason".to_string(), serde_json::json!(reason));
                }

                let (row, inserted) = self
                    .store
                    .create_tx_idempotent(&NewTransaction {
                        external_id: req.external_id.clone(),
                        idempotency_key: req.idempotency_key.clone(),
                        direction: TransactionDirection::Withdrawal,
                        chain: asset.chain,
                        asset_id: asset.asset_id.clone(),
                        source_account_id: req.source_account_id,
                        source_address: omnibus.map(|o| o.address),
                        dest_account_id: None,
                        dest_address: req.to_address.clone(),
                        memo_tag: req.memo_tag.clone(),
                        amount: req.amount,
                        fee: None,
                        fee_asset_id: Some(asset.fee_asset_id.clone()),
                        tx_hash: None,
                        confirmations: 0,
                        required_confirmations: asset.required_confirmations as i32,
                        block_number: None,
                        block_hash: None,
                        status: TransactionStatus::PendingApproval,
                        requires_approval: true,
                        matched_rule_id: rule_id,
                        auto_approve_after,
                        callback_url: req.callback_url.clone(),
                        note: req.note.clone(),
                        metadata: meta,
                    })
                    .await?;

                if inserted {
                    self.store
                        .append_audit_log(&NewAuditLog {
                            event_type: "withdrawal.pending_approval".to_string(),
                            actor_type: caller.actor_type.clone(),
                            actor_id: Some(caller.key_id.clone()),
                            actor_ip: caller.ip_address.clone(),
                            resource_type: Some("transaction".to_string()),
                            resource_id: Some(row.id.to_string()),
                            action: "create_pending_approval".to_string(),
                            old_values: None,
                            new_values: Some(serde_json::json!({
                                "chain": asset.chain,
                                "asset_id": asset.asset_id,
                                "to_address": req.to_address,
                                "amount": req.amount.normalize().to_string(),
                                "required_approvals": required_approvals,
                                "rule_id": rule_id,
                            })),
                            metadata: serde_json::json!({ "role": caller.role.as_str() }),
                        })
                        .await?;
                }

                tx_row_to_withdrawal_response(&row)
            }
            PolicyDecision::AutoApprove { rule_id, rule_name } => {
                let omnibus = self.resolve_omnibus(asset.chain).await?;

                let mut meta = req
                    .metadata
                    .clone()
                    .unwrap_or_else(|| serde_json::json!({}));
                if let Some(obj) = meta.as_object_mut() {
                    obj.insert(
                        "fee_level".to_string(),
                        serde_json::json!(req.fee_level.as_str()),
                    );
                    if let Some(ref rn) = rule_name {
                        obj.insert("matched_rule_name".to_string(), serde_json::json!(rn));
                    }
                }

                let (row, inserted) = self
                    .store
                    .create_tx_idempotent(&NewTransaction {
                        external_id: req.external_id.clone(),
                        idempotency_key: req.idempotency_key.clone(),
                        direction: TransactionDirection::Withdrawal,
                        chain: asset.chain,
                        asset_id: asset.asset_id.clone(),
                        source_account_id: req.source_account_id,
                        source_address: Some(omnibus.address.clone()),
                        dest_account_id: None,
                        dest_address: req.to_address.clone(),
                        memo_tag: req.memo_tag.clone(),
                        amount: req.amount,
                        fee: None,
                        fee_asset_id: Some(asset.fee_asset_id.clone()),
                        tx_hash: None,
                        confirmations: 0,
                        required_confirmations: asset.required_confirmations as i32,
                        block_number: None,
                        block_hash: None,
                        status: TransactionStatus::Approved,
                        requires_approval: false,
                        matched_rule_id: rule_id,
                        auto_approve_after: None,
                        callback_url: req.callback_url.clone(),
                        note: req.note.clone(),
                        metadata: meta,
                    })
                    .await?;

                if !inserted {
                    Self::verify_idempotent_match(&row, asset, &req)?;
                    return tx_row_to_withdrawal_response(&row);
                }

                let finalized = self
                    .sign_and_broadcast_internal(&row, asset, req.fee_level, &[], None, caller)
                    .await?;
                tx_row_to_withdrawal_response(&finalized)
            }
        }
    }

    /// Invoked by [`crate::ApprovalService`] once M-of-N approval quorum is reached.
    pub(crate) async fn execute_approved_withdrawal(
        &self,
        tx_id: Uuid,
        chain: ChainId,
        fee_level: FeeLevel,
        approved_by: &[(String, DateTime<Utc>)],
        attestation_keys: &AttestationKeyConfig,
        caller: &CallerContext,
    ) -> SigwardResult<TransactionRow> {
        let row = self
            .store
            .get_tx_by_id(tx_id)
            .await?
            .ok_or_else(|| SigwardError::NotFound(format!("transaction {tx_id}")))?;
        let asset = self.resolve_asset(&row.asset_id, Some(chain))?;
        self.sign_and_broadcast_internal(
            &row,
            asset,
            fee_level,
            approved_by,
            Some(attestation_keys),
            caller,
        )
        .await
    }

    /// Executes the atomic lock/nonce -> build -> attest -> sign -> broadcast -> persist pipeline.
    async fn sign_and_broadcast_internal(
        &self,
        tx: &TransactionRow,
        asset: &AssetConfig,
        fee_level: FeeLevel,
        approved_by: &[(String, DateTime<Utc>)],
        attestation_keys: Option<&AttestationKeyConfig>,
        caller: &CallerContext,
    ) -> SigwardResult<TransactionRow> {
        let adapter = self.chains.adapter(asset.chain)?;
        let seed_id = self.store.get_active_seed_id().await?;
        let omnibus = self.resolve_omnibus(asset.chain).await?;

        // 1. Chain-family atomic resource reservation:
        //    - UTXO chains: FOR UPDATE SKIP LOCKED coin locking
        //    - EVM chains:  FOR UPDATE monotonic nonce reservation
        let mut locked_utxos: Vec<UtxoInput> = Vec::new();
        let mut reserved_nonce: Option<u64> = None;

        match asset.chain.family() {
            ChainFamily::Utxo => {
                let fee_quote = adapter
                    .estimate_fee(&FeeEstimateRequest {
                        asset: asset.clone(),
                        from_address: Some(omnibus.address.clone()),
                        to_address: tx.dest_address.clone(),
                        amount: tx.amount,
                        fee_level,
                    })
                    .await?;
                let target_total = tx.amount + fee_quote.for_level(fee_level);
                let target_sats =
                    i64::try_from(decimal_to_satoshis(target_total)?).map_err(|_| {
                        SigwardError::Validation("target satoshis overflow i64".to_string())
                    })?;

                let utxo_rows = match self
                    .store
                    .lock_utxos_for_tx(
                        asset.chain,
                        tx.id,
                        target_sats,
                        1,
                        Duration::seconds(self.config.utxo_lock_ttl_seconds),
                    )
                    .await
                {
                    Ok(rows) => rows,
                    Err(e) => {
                        let _ = self.store.mark_tx_failed(tx.id, &e.to_string()).await;
                        return Err(e);
                    }
                };

                locked_utxos = utxo_rows
                    .into_iter()
                    .map(|u| UtxoInput {
                        tx_hash: u.tx_hash,
                        vout: u.vout as u32,
                        address: u.address,
                        derivation_path: u.derivation_path,
                        script_pubkey: u.script_pubkey,
                        amount_satoshis: u.amount_satoshis as u64,
                    })
                    .collect();
            }
            ChainFamily::Evm => {
                let nonce = self
                    .store
                    .reserve_evm_nonce(asset.chain, &omnibus.address, 0)
                    .await?;
                reserved_nonce = Some(nonce);
            }
            ChainFamily::Solana | ChainFamily::Tron | ChainFamily::Ton | ChainFamily::Xrpl => {}
        }

        // Helper closure to cleanly release UTXO locks & mark tx failed on error.
        let pipeline_result: SigwardResult<(String, Decimal, String)> = async {
            // 2. Build UnsignedTx via ChainAdapter.
            let unsigned = adapter
                .build_unsigned_tx(&BuildTxRequest {
                    asset: asset.clone(),
                    from_address: omnibus.address.clone(),
                    from_derivation_path: omnibus.derivation_path.clone(),
                    to_address: tx.dest_address.clone(),
                    memo_tag: tx.memo_tag.clone(),
                    amount: tx.amount,
                    fee_level,
                    nonce: reserved_nonce,
                    utxos: locked_utxos.clone(),
                    change_address: Some(omnibus.address.clone()),
                    metadata: tx.metadata.clone(),
                })
                .await?;

            // 3. Transition to pending_signature and construct SignTransactionRequest.
            self.store
                .update_tx_status(tx.id, TransactionStatus::PendingSignature, None)
                .await?;

            let mut sign_req = SignTransactionRequest {
                request_id: Uuid::new_v4(),
                transaction_id: tx.id,
                seed_id,
                chain: asset.chain,
                network: self.config.network,
                asset_id: asset.asset_id.clone(),
                derivation_paths: unsigned.derivation_paths.clone(),
                to_address: tx.dest_address.clone(),
                memo_tag: tx.memo_tag.clone(),
                amount: tx.amount,
                fee: Some(unsigned.estimated_fee),
                unsigned_payload_hex: hex::encode(&unsigned.unsigned_payload),
                signing_metadata: unsigned.metadata.clone(),
                approvals: Vec::new(),
            };

            // Bind cryptographic HMAC-SHA256 ApprovalAttestations to the exact SignTransactionRequest.
            if let Some(keys) = attestation_keys {
                let mut attestations: Vec<ApprovalAttestation> =
                    Vec::with_capacity(approved_by.len());
                for (approver_id, approved_at) in approved_by {
                    let att = keys.sign_tx_attestation(
                        &sign_req,
                        approver_id,
                        ApprovalDecision::Approved,
                        *approved_at,
                    )?;
                    attestations.push(att);
                }
                sign_req.approvals = attestations;
            }

            // 4. Sign via isolated SignerClient.
            let signed_resp = self.signer.sign_transaction(sign_req).await?;
            let signed_bytes = hex::decode(&signed_resp.signed_payload_hex).map_err(|e| {
                SigwardError::SigningFailed(format!("signer returned invalid hex payload: {e}"))
            })?;

            self.store
                .mark_tx_signed(
                    tx.id,
                    &signed_resp.signed_payload_hex,
                    signed_resp.tx_hash.as_deref(),
                )
                .await?;

            // 5. Broadcast via ChainAdapter.
            self.store
                .update_tx_status(tx.id, TransactionStatus::Broadcasting, None)
                .await?;

            let broadcast = adapter
                .broadcast_tx(&SignedTx {
                    chain: asset.chain,
                    signed_payload: signed_bytes,
                    tx_hash: signed_resp.tx_hash,
                    metadata: unsigned.metadata,
                })
                .await?;

            Ok((
                broadcast.tx_hash,
                unsigned.estimated_fee,
                signed_resp.signed_payload_hex,
            ))
        }
        .await;

        match pipeline_result {
            Ok((tx_hash, fee, _signed_hex)) => {
                if asset.chain.family() == ChainFamily::Utxo {
                    let _ = self.store.mark_utxos_spent_by_tx(tx.id).await;
                }
                let updated = self
                    .store
                    .mark_tx_broadcast(tx.id, &tx_hash, Some(fee), TransactionStatus::Confirming)
                    .await?;

                self.store
                    .append_audit_log(&NewAuditLog {
                        event_type: "withdrawal.broadcast".to_string(),
                        actor_type: caller.actor_type.clone(),
                        actor_id: Some(caller.key_id.clone()),
                        actor_ip: caller.ip_address.clone(),
                        resource_type: Some("transaction".to_string()),
                        resource_id: Some(tx.id.to_string()),
                        action: "broadcast".to_string(),
                        old_values: None,
                        new_values: Some(serde_json::json!({
                            "chain": asset.chain,
                            "asset_id": asset.asset_id,
                            "to_address": tx.dest_address,
                            "amount": tx.amount.normalize().to_string(),
                            "fee": fee.normalize().to_string(),
                            "tx_hash": tx_hash,
                            "status": "confirming",
                            "approvers_count": approved_by.len(),
                        })),
                        metadata: serde_json::json!({ "role": caller.role.as_str() }),
                    })
                    .await?;

                Ok(updated)
            }
            Err(err) => {
                if asset.chain.family() == ChainFamily::Utxo {
                    let _ = self.store.release_utxo_locks_for_tx(tx.id).await;
                }
                let _ = self.store.mark_tx_failed(tx.id, &err.to_string()).await;
                let _ = self
                    .store
                    .append_audit_log(&NewAuditLog {
                        event_type: "withdrawal.failed".to_string(),
                        actor_type: caller.actor_type.clone(),
                        actor_id: Some(caller.key_id.clone()),
                        actor_ip: caller.ip_address.clone(),
                        resource_type: Some("transaction".to_string()),
                        resource_id: Some(tx.id.to_string()),
                        action: "fail".to_string(),
                        old_values: None,
                        new_values: Some(serde_json::json!({ "error": err.to_string() })),
                        metadata: serde_json::json!({ "role": caller.role.as_str() }),
                    })
                    .await;
                Err(err)
            }
        }
    }

    // -----------------------------------------------------------------------
    // Transaction Lookup & Optional On-Chain Confirmation Refresh
    // -----------------------------------------------------------------------

    /// Looks up a transaction by internal UUID, `external_id`, or `tx_hash`.
    /// When `refresh_on_chain` is `true` and the tx is in-flight with a `tx_hash`,
    /// queries the chain adapter to refresh confirmation count and block height.
    pub async fn get_transaction(
        &self,
        id_or_hash: &str,
        refresh_on_chain: bool,
    ) -> SigwardResult<TransactionDto> {
        let needle = id_or_hash.trim();
        let mut found = if let Ok(uuid) = Uuid::parse_str(needle) {
            self.store.get_tx_by_id(uuid).await?
        } else {
            None
        };

        if found.is_none() {
            found = self.store.get_tx_by_external_id(needle).await?;
        }
        if found.is_none() {
            found = self.store.find_tx_by_hash(needle).await?;
        }

        let mut row = found
            .ok_or_else(|| SigwardError::NotFound(format!("transaction '{needle}' not found")))?;

        let status = TransactionStatus::from_str(&row.status)?;
        if refresh_on_chain && status.is_in_flight() {
            if let Some(ref tx_hash) = row.tx_hash {
                let chain = ChainId::from_str(&row.chain)?;
                if let Ok(adapter) = self.chains.adapter(chain) {
                    match adapter.get_tx_status(tx_hash).await {
                        Ok(on_chain) => match on_chain.state {
                            OnChainTxState::Failed | OnChainTxState::Dropped => {
                                let reason = on_chain.failure_reason.unwrap_or_else(|| {
                                    format!("on-chain state {:?}", on_chain.state)
                                });
                                row = self.store.mark_tx_failed(row.id, &reason).await?;
                            }
                            OnChainTxState::Confirming | OnChainTxState::Confirmed => {
                                let confs = on_chain.confirmations as i32;
                                row = self
                                    .store
                                    .update_tx_confirmations(
                                        row.id,
                                        confs,
                                        on_chain.block_height.map(|h| h as i64),
                                        on_chain.block_hash.as_deref(),
                                    )
                                    .await?;
                            }
                            OnChainTxState::Unknown | OnChainTxState::Pending => {}
                        },
                        Err(e) => {
                            warn!(tx_id = %row.id, error = %e, "failed to refresh on-chain tx status");
                        }
                    }
                }
            }
        }

        tx_row_to_dto(&row)
    }

    // -----------------------------------------------------------------------
    // Accounts (used by canonical admin & Fireblocks compatibility facade)
    // -----------------------------------------------------------------------

    pub async fn create_account(
        &self,
        req: CreateAccountRequest,
        caller: &CallerContext,
    ) -> SigwardResult<AccountDto> {
        let seed_id = self.store.get_active_seed_id().await?;
        let next_idx = self.store.next_account_index(seed_id).await?;
        let row = self
            .store
            .create_account(&NewAccount {
                external_id: req.external_id,
                name: req.name,
                account_type: req.account_type,
                master_seed_id: seed_id,
                account_index: next_idx,
                is_hidden: false,
                metadata: req.metadata.unwrap_or_else(|| serde_json::json!({})),
            })
            .await?;

        self.store
            .append_audit_log(&NewAuditLog {
                event_type: "account.created".to_string(),
                actor_type: caller.actor_type.clone(),
                actor_id: Some(caller.key_id.clone()),
                actor_ip: caller.ip_address.clone(),
                resource_type: Some("account".to_string()),
                resource_id: Some(row.id.to_string()),
                action: "create".to_string(),
                old_values: None,
                new_values: Some(serde_json::json!({
                    "name": row.name,
                    "account_type": row.account_type,
                    "account_index": row.account_index,
                })),
                metadata: serde_json::json!({ "role": caller.role.as_str() }),
            })
            .await?;

        account_row_to_dto(row)
    }

    pub async fn list_accounts(&self, limit: i64, offset: i64) -> SigwardResult<Vec<AccountDto>> {
        let rows = self.store.list_accounts(limit, offset).await?;
        rows.into_iter().map(account_row_to_dto).collect()
    }

    pub async fn get_account_by_id_or_external(
        &self,
        id_or_ext: &str,
    ) -> SigwardResult<AccountDto> {
        let found = if let Ok(uuid) = Uuid::parse_str(id_or_ext.trim()) {
            self.store.get_account(uuid).await?
        } else {
            None
        };
        let row = match found {
            Some(r) => r,
            None => self
                .store
                .get_account_by_external_id(id_or_ext.trim())
                .await?
                .ok_or_else(|| SigwardError::NotFound(format!("account '{id_or_ext}'")))?,
        };
        account_row_to_dto(row)
    }

    pub async fn list_account_addresses(
        &self,
        account_id: Uuid,
        asset_id: Option<&str>,
    ) -> SigwardResult<Vec<DepositAddressResponse>> {
        let rows = self
            .store
            .list_deposit_addresses_for_account(account_id, asset_id)
            .await?;
        rows.into_iter().map(deposit_address_row_to_dto).collect()
    }

    // -----------------------------------------------------------------------
    // Admin Resources: Rules, Address Lists, Webhooks, Audit Log
    // -----------------------------------------------------------------------

    pub async fn list_rules(&self) -> SigwardResult<Vec<ApprovalRuleDto>> {
        let rows = self.store.list_all_rules().await?;
        rows.into_iter().map(rule_row_to_dto).collect()
    }

    pub async fn create_rule(
        &self,
        req: CreateApprovalRuleRequest,
        caller: &CallerContext,
    ) -> SigwardResult<ApprovalRuleDto> {
        let conditions = serde_json::to_value(&req.conditions)
            .map_err(|e| SigwardError::Validation(format!("invalid rule conditions: {e}")))?;
        let row = self
            .store
            .create_rule(&NewApprovalRule {
                name: req.name,
                description: req.description,
                priority: req.priority,
                is_active: req.is_active,
                conditions,
                action: req.action,
                required_approvals: req.required_approvals,
                approver_key_ids: req.approver_key_ids,
                approver_role: req.approver_role,
                auto_approve_delay_seconds: req.auto_approve_delay_seconds,
                created_by: caller.key_id.clone(),
            })
            .await?;

        self.store
            .append_audit_log(&NewAuditLog {
                event_type: "approval_rule.created".to_string(),
                actor_type: caller.actor_type.clone(),
                actor_id: Some(caller.key_id.clone()),
                actor_ip: caller.ip_address.clone(),
                resource_type: Some("approval_rule".to_string()),
                resource_id: Some(row.id.to_string()),
                action: "create".to_string(),
                old_values: None,
                new_values: Some(serde_json::json!({
                    "name": row.name,
                    "priority": row.priority,
                    "action": row.action,
                })),
                metadata: serde_json::json!({ "role": caller.role.as_str() }),
            })
            .await?;

        rule_row_to_dto(row)
    }

    pub async fn update_rule(
        &self,
        id: Uuid,
        req: CreateApprovalRuleRequest,
        caller: &CallerContext,
    ) -> SigwardResult<ApprovalRuleDto> {
        let conditions = serde_json::to_value(&req.conditions)
            .map_err(|e| SigwardError::Validation(format!("invalid rule conditions: {e}")))?;
        let row = self
            .store
            .update_rule(
                id,
                &UpdateApprovalRule {
                    name: req.name,
                    description: req.description,
                    priority: req.priority,
                    is_active: req.is_active,
                    conditions,
                    action: req.action,
                    required_approvals: req.required_approvals,
                    approver_key_ids: req.approver_key_ids,
                    approver_role: req.approver_role,
                    auto_approve_delay_seconds: req.auto_approve_delay_seconds,
                },
            )
            .await?;

        self.store
            .append_audit_log(&NewAuditLog {
                event_type: "approval_rule.updated".to_string(),
                actor_type: caller.actor_type.clone(),
                actor_id: Some(caller.key_id.clone()),
                actor_ip: caller.ip_address.clone(),
                resource_type: Some("approval_rule".to_string()),
                resource_id: Some(row.id.to_string()),
                action: "update".to_string(),
                old_values: None,
                new_values: Some(serde_json::json!({
                    "name": row.name,
                    "priority": row.priority,
                    "action": row.action,
                    "is_active": row.is_active,
                })),
                metadata: serde_json::json!({ "role": caller.role.as_str() }),
            })
            .await?;

        rule_row_to_dto(row)
    }

    pub async fn delete_rule(&self, id: Uuid, caller: &CallerContext) -> SigwardResult<()> {
        let removed = self.store.delete_rule(id).await?;
        if !removed {
            return Err(SigwardError::NotFound(format!("approval_rule {id}")));
        }
        self.store
            .append_audit_log(&NewAuditLog {
                event_type: "approval_rule.deleted".to_string(),
                actor_type: caller.actor_type.clone(),
                actor_id: Some(caller.key_id.clone()),
                actor_ip: caller.ip_address.clone(),
                resource_type: Some("approval_rule".to_string()),
                resource_id: Some(id.to_string()),
                action: "delete".to_string(),
                old_values: None,
                new_values: None,
                metadata: serde_json::json!({ "role": caller.role.as_str() }),
            })
            .await?;
        Ok(())
    }

    pub async fn list_address_lists(
        &self,
        list_kind: Option<AddressListKind>,
        chain: Option<ChainId>,
    ) -> SigwardResult<Vec<AddressListEntryDto>> {
        let rows = self.store.list_address_lists(list_kind, chain).await?;
        rows.into_iter().map(address_list_row_to_dto).collect()
    }

    pub async fn add_address_list_entry(
        &self,
        req: CreateAddressListEntryRequest,
        caller: &CallerContext,
    ) -> SigwardResult<AddressListEntryDto> {
        if req.address.trim().is_empty() {
            return Err(SigwardError::Validation("address cannot be empty".into()));
        }
        let row = self
            .store
            .add_address_list_entry(&NewAddressListEntry {
                list_kind: req.list_kind,
                chain: req.chain,
                address: req.address,
                label: req.label,
                reason: req.reason,
                source: req.source,
                created_by: Some(caller.key_id.clone()),
            })
            .await?;

        self.store
            .append_audit_log(&NewAuditLog {
                event_type: "address_list.added".to_string(),
                actor_type: caller.actor_type.clone(),
                actor_id: Some(caller.key_id.clone()),
                actor_ip: caller.ip_address.clone(),
                resource_type: Some("address_list".to_string()),
                resource_id: Some(row.id.to_string()),
                action: "create".to_string(),
                old_values: None,
                new_values: Some(serde_json::json!({
                    "list_kind": row.list_kind,
                    "chain": row.chain,
                    "address": row.address,
                })),
                metadata: serde_json::json!({ "role": caller.role.as_str() }),
            })
            .await?;

        address_list_row_to_dto(row)
    }

    pub async fn remove_address_list_entry(
        &self,
        id: Uuid,
        caller: &CallerContext,
    ) -> SigwardResult<()> {
        let removed = self.store.remove_address_list_entry(id).await?;
        if !removed {
            return Err(SigwardError::NotFound(format!("address_list {id}")));
        }
        self.store
            .append_audit_log(&NewAuditLog {
                event_type: "address_list.removed".to_string(),
                actor_type: caller.actor_type.clone(),
                actor_id: Some(caller.key_id.clone()),
                actor_ip: caller.ip_address.clone(),
                resource_type: Some("address_list".to_string()),
                resource_id: Some(id.to_string()),
                action: "delete".to_string(),
                old_values: None,
                new_values: None,
                metadata: serde_json::json!({ "role": caller.role.as_str() }),
            })
            .await?;
        Ok(())
    }

    pub async fn list_webhooks(&self) -> SigwardResult<Vec<WebhookEndpointDto>> {
        let rows = self.store.list_webhook_endpoints().await?;
        rows.into_iter().map(webhook_row_to_dto).collect()
    }

    pub async fn create_webhook(
        &self,
        req: CreateWebhookEndpointRequest,
        caller: &CallerContext,
    ) -> SigwardResult<WebhookEndpointDto> {
        if req.url.trim().is_empty() || req.secret.trim().is_empty() {
            return Err(SigwardError::Validation(
                "webhook url and secret are required".into(),
            ));
        }
        let row = self
            .store
            .create_webhook_endpoint(&NewWebhookEndpoint {
                name: req.name,
                url: req.url,
                secret: req.secret,
                sig_alg: req.sig_alg,
                events: req.events,
            })
            .await?;

        self.store
            .append_audit_log(&NewAuditLog {
                event_type: "webhook_endpoint.created".to_string(),
                actor_type: caller.actor_type.clone(),
                actor_id: Some(caller.key_id.clone()),
                actor_ip: caller.ip_address.clone(),
                resource_type: Some("webhook_endpoint".to_string()),
                resource_id: Some(row.id.to_string()),
                action: "create".to_string(),
                old_values: None,
                new_values: Some(serde_json::json!({
                    "name": row.name,
                    "url": row.url,
                    "events": row.events,
                })),
                metadata: serde_json::json!({ "role": caller.role.as_str() }),
            })
            .await?;

        webhook_row_to_dto(row)
    }

    pub async fn delete_webhook(&self, id: Uuid, caller: &CallerContext) -> SigwardResult<()> {
        let removed = self.store.delete_webhook_endpoint(id).await?;
        if !removed {
            return Err(SigwardError::NotFound(format!("webhook_endpoint {id}")));
        }
        self.store
            .append_audit_log(&NewAuditLog {
                event_type: "webhook_endpoint.deleted".to_string(),
                actor_type: caller.actor_type.clone(),
                actor_id: Some(caller.key_id.clone()),
                actor_ip: caller.ip_address.clone(),
                resource_type: Some("webhook_endpoint".to_string()),
                resource_id: Some(id.to_string()),
                action: "delete".to_string(),
                old_values: None,
                new_values: None,
                metadata: serde_json::json!({ "role": caller.role.as_str() }),
            })
            .await?;
        Ok(())
    }

    pub async fn list_audit_logs(
        &self,
        query: ListAuditLogsQuery,
    ) -> SigwardResult<Vec<AuditLogDto>> {
        let rows = self
            .store
            .list_audit_logs(&AuditLogFilter {
                event_type: query.event_type,
                actor_id: query.actor_id,
                resource_type: query.resource_type,
                resource_id: query.resource_id,
                limit: query.limit.unwrap_or(100),
                offset: query.offset.unwrap_or(0),
            })
            .await?;
        Ok(rows.into_iter().map(audit_row_to_dto).collect())
    }

    // -----------------------------------------------------------------------
    // Internal Helpers
    // -----------------------------------------------------------------------

    fn resolve_asset(
        &self,
        asset_id: &str,
        chain_hint: Option<ChainId>,
    ) -> SigwardResult<&AssetConfig> {
        self.assets
            .resolve(asset_id, chain_hint)
            .ok_or_else(|| SigwardError::AssetNotSupported(asset_id.to_string()))
    }

    async fn resolve_or_create_deposit_account(
        &self,
        account_id: Option<Uuid>,
    ) -> SigwardResult<AccountRow> {
        if let Some(id) = account_id {
            return self
                .store
                .get_account(id)
                .await?
                .ok_or_else(|| SigwardError::NotFound(format!("account {id}")));
        }
        if let Some(acc) = self
            .store
            .find_default_account_by_type(AccountType::Captive)
            .await?
        {
            return Ok(acc);
        }
        if let Some(acc) = self
            .store
            .find_default_account_by_type(AccountType::Omnibus)
            .await?
        {
            return Ok(acc);
        }

        let seed_id = self.store.get_active_seed_id().await?;
        let next_idx = self.store.next_account_index(seed_id).await?;
        self.store
            .create_account(&NewAccount {
                external_id: Some("default-omnibus".to_string()),
                name: "Default Omnibus".to_string(),
                account_type: AccountType::Omnibus,
                master_seed_id: seed_id,
                account_index: next_idx,
                is_hidden: false,
                metadata: serde_json::json!({}),
            })
            .await
    }

    /// Resolves the hot/omnibus `(address, derivation_path)` for `chain`.
    pub async fn resolve_omnibus(&self, chain: ChainId) -> SigwardResult<ConfiguredOmnibus> {
        if let Some(configured) = self.config.omnibus_addresses.get(&chain) {
            return Ok(configured.clone());
        }
        let seed_id = self.store.get_active_seed_id().await?;
        let path = derivation_path_for_chain(
            chain,
            self.config.network,
            self.config.omnibus_account_index,
            self.config.omnibus_address_index,
        );
        let derived = self
            .signer
            .derive_public_key(DerivePublicKeyRequest {
                seed_id,
                chain,
                network: self.config.network,
                derivation_path: path.clone(),
            })
            .await?;
        Ok(ConfiguredOmnibus {
            address: derived.address,
            derivation_path: path,
        })
    }

    fn verify_idempotent_match(
        existing: &TransactionRow,
        asset: &AssetConfig,
        req: &CreateWithdrawalRequest,
    ) -> SigwardResult<()> {
        let dest_matches = match asset.chain.family() {
            ChainFamily::Evm => existing.dest_address.eq_ignore_ascii_case(&req.to_address),
            _ => existing.dest_address == req.to_address,
        };
        if existing.chain != asset.chain.as_str()
            || existing.asset_id != asset.asset_id
            || !dest_matches
            || existing.amount.normalize() != req.amount.normalize()
        {
            return Err(SigwardError::IdempotencyConflict(format!(
                "idempotency key / external_id already used for a different withdrawal (existing tx {})",
                existing.id
            )));
        }
        Ok(())
    }
}

// ===========================================================================
// 9-Chain Registry Builder from Environment / Defaults
// ===========================================================================

fn env_non_empty(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn parse_utxo_backend(env_key: &str) -> Option<UtxoBackendKind> {
    match env_non_empty(env_key)?.to_ascii_lowercase().as_str() {
        "esplora" | "mempool" => Some(UtxoBackendKind::Esplora),
        "blockbook" => Some(UtxoBackendKind::Blockbook),
        _ => None,
    }
}

/// Wires ALL 9 Sigward blockchains (`Bitcoin`, `Litecoin`, `Dogecoin`, `Ethereum`, `Bsc`,
/// `Solana`, `Tron`, `Ton`, `Xrpl`) into a [`ChainRegistry`] from environment variables
/// with clean mainnet and testnet defaults.
///
/// Recognized environment variables:
/// - `SIGWARD_BTC_RPC_URL` / `SIGWARD_BTC_BACKEND` (`esplora` | `blockbook`)
/// - `SIGWARD_LTC_RPC_URL` / `SIGWARD_LTC_BACKEND`
/// - `SIGWARD_DOGE_RPC_URL` / `SIGWARD_DOGE_BACKEND`
/// - `SIGWARD_ETH_RPC_URL`
/// - `SIGWARD_BSC_RPC_URL`
/// - `SIGWARD_SOL_RPC_URL`, optional `SIGWARD_SOL_FEE_PAYER_ADDRESS` & `SIGWARD_SOL_FEE_PAYER_PATH`
/// - `SIGWARD_TRON_RPC_URL`, optional `SIGWARD_TRON_API_KEY`
/// - `SIGWARD_TON_RPC_URL`, optional `SIGWARD_TON_API_KEY`
/// - `SIGWARD_XRPL_RPC_URL`
pub fn build_chain_registry_from_env(
    network: NetworkMode,
    assets: &AssetRegistry,
) -> ChainRegistry {
    let mut registry = ChainRegistry::new();

    // 1. Bitcoin
    let btc_url = env_non_empty("SIGWARD_BTC_RPC_URL").unwrap_or_else(|| match network {
        NetworkMode::Mainnet => "https://blockstream.info/api".to_string(),
        NetworkMode::Testnet => "https://blockstream.info/testnet/api".to_string(),
    });
    match UtxoConfig::new(ChainId::Bitcoin, network, btc_url)
        .map(|cfg| match parse_utxo_backend("SIGWARD_BTC_BACKEND") {
            Some(kind) => cfg.with_backend(kind),
            None => cfg,
        })
        .and_then(UtxoAdapter::new)
    {
        Ok(adapter) => {
            let adapter = Arc::new(adapter);
            registry
                .register_adapter(Arc::clone(&adapter) as Arc<dyn sigward_chains::ChainAdapter>)
                .register_monitor(Arc::new(UtxoMonitor::from_adapter(Arc::clone(&adapter))))
                .register_sweeper(Arc::new(UtxoSweeper::from_adapter(adapter)));
        }
        Err(e) => warn!(chain = "bitcoin", error = %e, "failed to initialize Bitcoin adapter"),
    }

    // 2. Litecoin
    let ltc_url = env_non_empty("SIGWARD_LTC_RPC_URL").unwrap_or_else(|| match network {
        NetworkMode::Mainnet => "https://ltc1.trezor.io".to_string(),
        NetworkMode::Testnet => "https://tltc1.trezor.io".to_string(),
    });
    match UtxoConfig::new(ChainId::Litecoin, network, ltc_url)
        .map(|cfg| match parse_utxo_backend("SIGWARD_LTC_BACKEND") {
            Some(kind) => cfg.with_backend(kind),
            None => cfg,
        })
        .and_then(UtxoAdapter::new)
    {
        Ok(adapter) => {
            let adapter = Arc::new(adapter);
            registry
                .register_adapter(Arc::clone(&adapter) as Arc<dyn sigward_chains::ChainAdapter>)
                .register_monitor(Arc::new(UtxoMonitor::from_adapter(Arc::clone(&adapter))))
                .register_sweeper(Arc::new(UtxoSweeper::from_adapter(adapter)));
        }
        Err(e) => warn!(chain = "litecoin", error = %e, "failed to initialize Litecoin adapter"),
    }

    // 3. Dogecoin
    let doge_url = env_non_empty("SIGWARD_DOGE_RPC_URL").unwrap_or_else(|| match network {
        NetworkMode::Mainnet => "https://doge1.trezor.io".to_string(),
        NetworkMode::Testnet => "https://tdoge1.trezor.io".to_string(),
    });
    match UtxoConfig::new(ChainId::Dogecoin, network, doge_url)
        .map(|cfg| match parse_utxo_backend("SIGWARD_DOGE_BACKEND") {
            Some(kind) => cfg.with_backend(kind),
            None => cfg,
        })
        .and_then(UtxoAdapter::new)
    {
        Ok(adapter) => {
            let adapter = Arc::new(adapter);
            registry
                .register_adapter(Arc::clone(&adapter) as Arc<dyn sigward_chains::ChainAdapter>)
                .register_monitor(Arc::new(UtxoMonitor::from_adapter(Arc::clone(&adapter))))
                .register_sweeper(Arc::new(UtxoSweeper::from_adapter(adapter)));
        }
        Err(e) => warn!(chain = "dogecoin", error = %e, "failed to initialize Dogecoin adapter"),
    }

    // 4. Ethereum
    let eth_url = env_non_empty("SIGWARD_ETH_RPC_URL").unwrap_or_else(|| match network {
        NetworkMode::Mainnet => "https://ethereum-rpc.publicnode.com".to_string(),
        NetworkMode::Testnet => "https://ethereum-sepolia-rpc.publicnode.com".to_string(),
    });
    match EvmChainConfig::for_chain(ChainId::Ethereum, network, eth_url).and_then(EvmAdapter::new) {
        Ok(adapter) => {
            let adapter = Arc::new(adapter);
            let eth_assets: Vec<AssetConfig> = assets
                .by_chain(ChainId::Ethereum)
                .into_iter()
                .cloned()
                .collect();
            registry
                .register_adapter(Arc::clone(&adapter) as Arc<dyn sigward_chains::ChainAdapter>);
            if let Ok(monitor) = EvmMonitor::new(Arc::clone(&adapter), eth_assets) {
                registry.register_monitor(Arc::new(monitor));
            }
            registry.register_sweeper(Arc::new(EvmSweeper::new(adapter)));
        }
        Err(e) => warn!(chain = "ethereum", error = %e, "failed to initialize Ethereum adapter"),
    }

    // 5. BNB Smart Chain (BSC)
    let bsc_url = env_non_empty("SIGWARD_BSC_RPC_URL").unwrap_or_else(|| match network {
        NetworkMode::Mainnet => "https://bsc-rpc.publicnode.com".to_string(),
        NetworkMode::Testnet => "https://bsc-testnet-rpc.publicnode.com".to_string(),
    });
    match EvmChainConfig::for_chain(ChainId::Bsc, network, bsc_url).and_then(EvmAdapter::new) {
        Ok(adapter) => {
            let adapter = Arc::new(adapter);
            let bsc_assets: Vec<AssetConfig> =
                assets.by_chain(ChainId::Bsc).into_iter().cloned().collect();
            registry
                .register_adapter(Arc::clone(&adapter) as Arc<dyn sigward_chains::ChainAdapter>);
            if let Ok(monitor) = EvmMonitor::new(Arc::clone(&adapter), bsc_assets) {
                registry.register_monitor(Arc::new(monitor));
            }
            registry.register_sweeper(Arc::new(EvmSweeper::new(adapter)));
        }
        Err(e) => warn!(chain = "bsc", error = %e, "failed to initialize BSC adapter"),
    }

    // 6. Solana
    let sol_url = env_non_empty("SIGWARD_SOL_RPC_URL").unwrap_or_else(|| match network {
        NetworkMode::Mainnet => "https://api.mainnet-beta.solana.com".to_string(),
        NetworkMode::Testnet => "https://api.devnet.solana.com".to_string(),
    });
    match SolanaAdapter::new(SolanaAdapterConfig::new(sol_url, network)) {
        Ok(adapter) => {
            let adapter = Arc::new(adapter);
            registry
                .register_adapter(Arc::clone(&adapter) as Arc<dyn sigward_chains::ChainAdapter>);
            if let Ok(monitor) = SolanaMonitor::from_registry(
                Arc::clone(&adapter),
                assets,
                SolanaMonitorConfig::default(),
            ) {
                registry.register_monitor(Arc::new(monitor));
            }
            if let Some(fee_payer) = env_non_empty("SIGWARD_SOL_FEE_PAYER_ADDRESS") {
                let fee_payer_path = env_non_empty("SIGWARD_SOL_FEE_PAYER_PATH")
                    .unwrap_or_else(|| derivation_path_for_chain(ChainId::Solana, network, 0, 0));
                if let Ok(sweeper) =
                    SolanaSweeper::new(adapter, SolanaSweeperConfig::new(fee_payer, fee_payer_path))
                {
                    registry.register_sweeper(Arc::new(sweeper));
                }
            }
        }
        Err(e) => warn!(chain = "solana", error = %e, "failed to initialize Solana adapter"),
    }

    // 7. TRON
    let tron_url = env_non_empty("SIGWARD_TRON_RPC_URL").unwrap_or_else(|| match network {
        NetworkMode::Mainnet => "https://api.trongrid.io".to_string(),
        NetworkMode::Testnet => "https://api.shasta.trongrid.io".to_string(),
    });
    let mut tron_cfg = TronConfig::new(tron_url, network);
    if let Some(api_key) = env_non_empty("SIGWARD_TRON_API_KEY") {
        tron_cfg = tron_cfg.with_api_key(api_key);
    }
    match TronAdapter::new(tron_cfg) {
        Ok(adapter) => {
            let adapter = Arc::new(adapter);
            let tron_assets: Vec<AssetConfig> = assets
                .by_chain(ChainId::Tron)
                .into_iter()
                .cloned()
                .collect();
            registry
                .register_adapter(Arc::clone(&adapter) as Arc<dyn sigward_chains::ChainAdapter>);
            if let Ok(monitor) = TronMonitor::new(Arc::clone(&adapter), tron_assets) {
                registry.register_monitor(Arc::new(monitor));
            }
            registry.register_sweeper(Arc::new(TronSweeper::new(adapter)));
        }
        Err(e) => warn!(chain = "tron", error = %e, "failed to initialize TRON adapter"),
    }

    // 8. TON
    let ton_url = env_non_empty("SIGWARD_TON_RPC_URL").unwrap_or_else(|| match network {
        NetworkMode::Mainnet => "https://toncenter.com/api/v2".to_string(),
        NetworkMode::Testnet => "https://testnet.toncenter.com/api/v2".to_string(),
    });
    let ton_api_key = env_non_empty("SIGWARD_TON_API_KEY");
    let ton_adapter = Arc::new(TonAdapter::new(ton_url, ton_api_key, network));
    registry
        .register_adapter(Arc::clone(&ton_adapter) as Arc<dyn sigward_chains::ChainAdapter>)
        .register_monitor(Arc::new(TonMonitor::new(Arc::clone(&ton_adapter))))
        .register_sweeper(Arc::new(TonSweeper::new(ton_adapter)));

    // 9. XRPL
    let xrpl_url = env_non_empty("SIGWARD_XRPL_RPC_URL").unwrap_or_else(|| match network {
        NetworkMode::Mainnet => "https://s1.ripple.com:51234".to_string(),
        NetworkMode::Testnet => "https://s.altnet.rippletest.net:51234".to_string(),
    });
    let xrpl_adapter = Arc::new(XrplAdapter::new(xrpl_url, network));
    registry
        .register_adapter(Arc::clone(&xrpl_adapter) as Arc<dyn sigward_chains::ChainAdapter>)
        .register_monitor(Arc::new(XrplMonitor::new(Arc::clone(&xrpl_adapter))))
        .register_sweeper(Arc::new(XrplSweeper::new(xrpl_adapter)));

    info!(
        network = %network,
        chains = registry.supported_chains().len(),
        "initialized multi-chain registry"
    );
    registry
}

// ===========================================================================
// Row -> Canonical DTO Converters
// ===========================================================================

pub fn account_row_to_dto(row: AccountRow) -> SigwardResult<AccountDto> {
    Ok(AccountDto {
        id: row.id,
        external_id: row.external_id,
        name: row.name,
        account_type: AccountType::from_str(&row.account_type)?,
        account_index: row.account_index,
        status: AccountStatus::from_str(&row.status)?,
        metadata: row.metadata,
        created_at: row.created_at,
        updated_at: row.updated_at,
    })
}

pub fn deposit_address_row_to_dto(row: DepositAddressRow) -> SigwardResult<DepositAddressResponse> {
    Ok(DepositAddressResponse {
        id: row.id,
        account_id: row.account_id,
        chain: ChainId::from_str(&row.chain)?,
        asset_id: row.asset_id,
        address: row.address,
        memo_tag: row.memo_tag,
        address_strategy: AddressStrategy::from_str(&row.address_strategy)?,
        derivation_path: row.derivation_path,
        derivation_index: row.derivation_index,
        status: AddressStatus::from_str(&row.status)?,
        external_user_id: row.external_user_id,
        created_at: row.created_at,
    })
}

pub fn tx_row_to_withdrawal_response(row: &TransactionRow) -> SigwardResult<WithdrawalResponse> {
    Ok(WithdrawalResponse {
        id: row.id,
        external_id: row.external_id.clone(),
        chain: ChainId::from_str(&row.chain)?,
        asset_id: row.asset_id.clone(),
        to_address: row.dest_address.clone(),
        memo_tag: row.memo_tag.clone(),
        amount: row.amount,
        fee: row.fee,
        fee_asset_id: row.fee_asset_id.clone(),
        tx_hash: row.tx_hash.clone(),
        status: TransactionStatus::from_str(&row.status)?,
        requires_approval: row.requires_approval,
        created_at: row.created_at,
    })
}

pub fn tx_row_to_dto(row: &TransactionRow) -> SigwardResult<TransactionDto> {
    Ok(TransactionDto {
        id: row.id,
        external_id: row.external_id.clone(),
        idempotency_key: row.idempotency_key.clone(),
        direction: TransactionDirection::from_str(&row.direction)?,
        chain: ChainId::from_str(&row.chain)?,
        asset_id: row.asset_id.clone(),
        source_account_id: row.source_account_id,
        source_address: row.source_address.clone(),
        dest_account_id: row.dest_account_id,
        dest_address: row.dest_address.clone(),
        memo_tag: row.memo_tag.clone(),
        amount: row.amount,
        fee: row.fee,
        fee_asset_id: row.fee_asset_id.clone(),
        tx_hash: row.tx_hash.clone(),
        confirmations: row.confirmations,
        required_confirmations: row.required_confirmations,
        block_number: row.block_number,
        status: TransactionStatus::from_str(&row.status)?,
        failure_reason: row.failure_reason.clone(),
        requires_approval: row.requires_approval,
        matched_rule_id: row.matched_rule_id,
        note: row.note.clone(),
        metadata: row.metadata.clone(),
        created_at: row.created_at,
        updated_at: row.updated_at,
        signed_at: row.signed_at,
        broadcast_at: row.broadcast_at,
        confirmed_at: row.confirmed_at,
        completed_at: row.completed_at,
    })
}

pub fn rule_row_to_dto(row: ApprovalRuleRow) -> SigwardResult<ApprovalRuleDto> {
    let conditions: RuleConditions = serde_json::from_value(row.conditions)
        .map_err(|e| SigwardError::Internal(format!("invalid rule conditions JSON: {e}")))?;
    Ok(ApprovalRuleDto {
        id: row.id,
        name: row.name,
        description: row.description,
        priority: row.priority,
        is_active: row.is_active,
        conditions,
        action: RuleAction::from_str(&row.action)?,
        required_approvals: row.required_approvals,
        approver_key_ids: row.approver_key_ids,
        approver_role: row.approver_role,
        auto_approve_delay_seconds: row.auto_approve_delay_seconds,
        created_by: row.created_by,
        created_at: row.created_at,
        updated_at: row.updated_at,
    })
}

pub fn address_list_row_to_dto(row: AddressListRow) -> SigwardResult<AddressListEntryDto> {
    Ok(AddressListEntryDto {
        id: row.id,
        list_kind: AddressListKind::from_str(&row.list_kind)?,
        chain: ChainId::from_str(&row.chain)?,
        address: row.address,
        label: row.label,
        reason: row.reason,
        source: row.source,
        created_by: row.created_by,
        created_at: row.created_at,
    })
}

pub fn webhook_row_to_dto(row: WebhookEndpointRow) -> SigwardResult<WebhookEndpointDto> {
    Ok(WebhookEndpointDto {
        id: row.id,
        name: row.name,
        url: row.url,
        sig_alg: SignatureAlgorithm::from_str(&row.sig_alg)?,
        events: row.events,
        active: row.active,
        created_at: row.created_at,
        updated_at: row.updated_at,
    })
}

pub fn audit_row_to_dto(row: AuditLogRow) -> AuditLogDto {
    AuditLogDto {
        id: row.id,
        event_type: row.event_type,
        actor_type: row.actor_type,
        actor_id: row.actor_id,
        actor_ip: row.actor_ip,
        resource_type: row.resource_type,
        resource_id: row.resource_id,
        action: row.action,
        old_values: row.old_values,
        new_values: row.new_values,
        metadata: row.metadata,
        created_at: row.created_at,
    }
}
