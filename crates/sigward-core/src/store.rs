//! Storage abstraction (`CoreStore`) decoupling domain orchestration from PostgreSQL
//! so `sigward-core`, `sigward-server`, and integration tests can run cleanly against
//! either [`PostgresCoreStore`] or [`InMemoryCoreStore`].

use std::collections::HashMap;
use std::sync::RwLock;

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use rust_decimal::Decimal;
use sigward_db::{
    AccountRow, AddressListRow, ApprovalRuleRow, AuditLogFilter, AuditLogRow, Database,
    DepositAddressRow, NewAccount, NewAddressListEntry, NewApprovalRule, NewAuditLog,
    NewDepositAddress, NewTransaction, NewTransactionApproval, NewWebhookEndpoint,
    TransactionApprovalRow, TransactionFilter, TransactionRow, UpsertUtxo, UtxoRow,
    WebhookEndpointRow,
};
use sigward_models::{
    AccountType, AddressListKind, ApprovalDecision, ChainFamily, ChainId, RuleAction, SigwardError,
    SigwardResult, TransactionDirection, TransactionStatus,
};
use uuid::Uuid;

/// Update payload for an existing approval rule.
#[derive(Debug, Clone)]
pub struct UpdateApprovalRule {
    pub name: String,
    pub description: Option<String>,
    pub priority: i32,
    pub is_active: bool,
    pub conditions: serde_json::Value,
    pub action: RuleAction,
    pub required_approvals: i32,
    pub approver_key_ids: Option<Vec<String>>,
    pub approver_role: Option<String>,
    pub auto_approve_delay_seconds: Option<i32>,
}

/// Async persistence contract consumed by [`crate::CustodyService`], [`crate::PolicyEngine`],
/// and [`crate::ApprovalService`].
#[async_trait]
pub trait CoreStore: Send + Sync {
    async fn health_check(&self) -> SigwardResult<()>;

    // -- Master seeds --
    async fn get_active_seed_id(&self) -> SigwardResult<Uuid>;

    // -- Accounts --
    async fn create_account(&self, input: &NewAccount) -> SigwardResult<AccountRow>;
    async fn get_account(&self, id: Uuid) -> SigwardResult<Option<AccountRow>>;
    async fn get_account_by_external_id(
        &self,
        external_id: &str,
    ) -> SigwardResult<Option<AccountRow>>;
    async fn find_default_account_by_type(
        &self,
        account_type: AccountType,
    ) -> SigwardResult<Option<AccountRow>>;
    async fn list_accounts(&self, limit: i64, offset: i64) -> SigwardResult<Vec<AccountRow>>;
    async fn next_account_index(&self, master_seed_id: Uuid) -> SigwardResult<i32>;

    // -- Deposit addresses & shared omnibus tag sequences --
    async fn create_deposit_address(
        &self,
        input: &NewDepositAddress,
    ) -> SigwardResult<DepositAddressRow>;
    async fn list_deposit_addresses_for_account(
        &self,
        account_id: Uuid,
        asset_id: Option<&str>,
    ) -> SigwardResult<Vec<DepositAddressRow>>;
    async fn list_active_deposit_addresses_by_chain(
        &self,
        chain: ChainId,
    ) -> SigwardResult<Vec<DepositAddressRow>>;
    async fn next_derivation_index(&self, account_id: Uuid, chain: ChainId) -> SigwardResult<i32>;
    async fn allocate_destination_tag(
        &self,
        chain: ChainId,
        omnibus_address: &str,
        initial_tag: i64,
    ) -> SigwardResult<i64>;

    // -- Transactions --
    async fn create_tx_idempotent(
        &self,
        input: &NewTransaction,
    ) -> SigwardResult<(TransactionRow, bool)>;
    async fn get_tx_by_id(&self, id: Uuid) -> SigwardResult<Option<TransactionRow>>;
    async fn get_tx_by_external_id(
        &self,
        external_id: &str,
    ) -> SigwardResult<Option<TransactionRow>>;
    async fn get_tx_by_idempotency_key(&self, key: &str) -> SigwardResult<Option<TransactionRow>>;
    async fn find_tx_by_hash(&self, tx_hash: &str) -> SigwardResult<Option<TransactionRow>>;
    async fn list_txs(&self, filter: &TransactionFilter) -> SigwardResult<Vec<TransactionRow>>;
    async fn list_pending_approval_txs(&self) -> SigwardResult<Vec<TransactionRow>>;
    async fn update_tx_status(
        &self,
        id: Uuid,
        status: TransactionStatus,
        sub_status: Option<&str>,
    ) -> SigwardResult<TransactionRow>;
    async fn mark_tx_signed(
        &self,
        id: Uuid,
        signed_tx: &str,
        tx_hash: Option<&str>,
    ) -> SigwardResult<TransactionRow>;
    async fn mark_tx_broadcast(
        &self,
        id: Uuid,
        tx_hash: &str,
        fee: Option<Decimal>,
        status: TransactionStatus,
    ) -> SigwardResult<TransactionRow>;
    async fn update_tx_confirmations(
        &self,
        id: Uuid,
        confirmations: i32,
        block_number: Option<i64>,
        block_hash: Option<&str>,
    ) -> SigwardResult<TransactionRow>;
    async fn mark_tx_failed(&self, id: Uuid, reason: &str) -> SigwardResult<TransactionRow>;
    async fn rolling_24h_outflow(
        &self,
        chain: ChainId,
        asset_id: &str,
        since: DateTime<Utc>,
    ) -> SigwardResult<Decimal>;
    async fn pending_withdrawal_locked_amount(
        &self,
        chain: ChainId,
        asset_id: &str,
    ) -> SigwardResult<Decimal>;
    async fn pending_sweep_unconfirmed_amount(
        &self,
        chain: ChainId,
        asset_id: &str,
    ) -> SigwardResult<Decimal>;

    // -- UTXOs --
    async fn lock_utxos_for_tx(
        &self,
        chain: ChainId,
        tx_id: Uuid,
        target_satoshis: i64,
        min_confirmations: i32,
        lock_ttl: Duration,
    ) -> SigwardResult<Vec<UtxoRow>>;
    async fn release_utxo_locks_for_tx(&self, tx_id: Uuid) -> SigwardResult<u64>;
    async fn mark_utxos_spent_by_tx(&self, tx_id: Uuid) -> SigwardResult<u64>;

    // -- EVM nonces --
    async fn reserve_evm_nonce(
        &self,
        chain: ChainId,
        address: &str,
        on_chain_pending_nonce: u64,
    ) -> SigwardResult<u64>;

    // -- Approval rules & votes --
    async fn create_rule(&self, input: &NewApprovalRule) -> SigwardResult<ApprovalRuleRow>;
    async fn get_rule(&self, id: Uuid) -> SigwardResult<Option<ApprovalRuleRow>>;
    async fn update_rule(
        &self,
        id: Uuid,
        input: &UpdateApprovalRule,
    ) -> SigwardResult<ApprovalRuleRow>;
    async fn list_active_rules(&self) -> SigwardResult<Vec<ApprovalRuleRow>>;
    async fn list_all_rules(&self) -> SigwardResult<Vec<ApprovalRuleRow>>;
    async fn delete_rule(&self, id: Uuid) -> SigwardResult<bool>;
    async fn record_approval(
        &self,
        input: &NewTransactionApproval,
    ) -> SigwardResult<TransactionApprovalRow>;
    async fn list_approvals_for_tx(
        &self,
        transaction_id: Uuid,
    ) -> SigwardResult<Vec<TransactionApprovalRow>>;
    async fn count_approvals_by_decision(
        &self,
        transaction_id: Uuid,
        decision: ApprovalDecision,
    ) -> SigwardResult<i64>;

    // -- Address lists --
    async fn add_address_list_entry(
        &self,
        input: &NewAddressListEntry,
    ) -> SigwardResult<AddressListRow>;
    async fn remove_address_list_entry(&self, id: Uuid) -> SigwardResult<bool>;
    async fn list_address_lists(
        &self,
        list_kind: Option<AddressListKind>,
        chain: Option<ChainId>,
    ) -> SigwardResult<Vec<AddressListRow>>;
    async fn is_blacklisted(&self, chain: ChainId, address: &str) -> SigwardResult<bool>;
    async fn is_whitelisted(&self, chain: ChainId, address: &str) -> SigwardResult<bool>;
    async fn has_whitelist_entries(&self, chain: ChainId) -> SigwardResult<bool>;

    // -- Webhooks --
    async fn create_webhook_endpoint(
        &self,
        input: &NewWebhookEndpoint,
    ) -> SigwardResult<WebhookEndpointRow>;
    async fn list_webhook_endpoints(&self) -> SigwardResult<Vec<WebhookEndpointRow>>;
    async fn delete_webhook_endpoint(&self, id: Uuid) -> SigwardResult<bool>;

    // -- Audit logs --
    async fn append_audit_log(&self, entry: &NewAuditLog) -> SigwardResult<AuditLogRow>;
    async fn list_audit_logs(&self, filter: &AuditLogFilter) -> SigwardResult<Vec<AuditLogRow>>;
}

// ===========================================================================
// PostgreSQL implementation
// ===========================================================================

/// Production [`CoreStore`] backed by [`sigward_db::Database`].
#[derive(Debug, Clone)]
pub struct PostgresCoreStore {
    db: Database,
}

impl PostgresCoreStore {
    pub fn new(db: Database) -> Self {
        Self { db }
    }

    pub fn database(&self) -> &Database {
        &self.db
    }
}

#[async_trait]
impl CoreStore for PostgresCoreStore {
    async fn health_check(&self) -> SigwardResult<()> {
        self.db.health_check().await.map_err(SigwardError::from)
    }

    async fn get_active_seed_id(&self) -> SigwardResult<Uuid> {
        let seed = self
            .db
            .seeds()
            .get_active()
            .await
            .map_err(SigwardError::from)?
            .ok_or_else(|| {
                SigwardError::Configuration("no active master seed configured in database".into())
            })?;
        Ok(seed.id)
    }

    async fn create_account(&self, input: &NewAccount) -> SigwardResult<AccountRow> {
        self.db
            .accounts()
            .create(input)
            .await
            .map_err(SigwardError::from)
    }

    async fn get_account(&self, id: Uuid) -> SigwardResult<Option<AccountRow>> {
        self.db
            .accounts()
            .get_by_id(id)
            .await
            .map_err(SigwardError::from)
    }

    async fn get_account_by_external_id(
        &self,
        external_id: &str,
    ) -> SigwardResult<Option<AccountRow>> {
        self.db
            .accounts()
            .get_by_external_id(external_id)
            .await
            .map_err(SigwardError::from)
    }

    async fn find_default_account_by_type(
        &self,
        account_type: AccountType,
    ) -> SigwardResult<Option<AccountRow>> {
        self.db
            .accounts()
            .find_default_by_type(account_type)
            .await
            .map_err(SigwardError::from)
    }

    async fn list_accounts(&self, limit: i64, offset: i64) -> SigwardResult<Vec<AccountRow>> {
        self.db
            .accounts()
            .list(limit, offset)
            .await
            .map_err(SigwardError::from)
    }

    async fn next_account_index(&self, master_seed_id: Uuid) -> SigwardResult<i32> {
        self.db
            .accounts()
            .next_account_index(master_seed_id)
            .await
            .map_err(SigwardError::from)
    }

    async fn create_deposit_address(
        &self,
        input: &NewDepositAddress,
    ) -> SigwardResult<DepositAddressRow> {
        self.db
            .deposit_addresses()
            .create(input)
            .await
            .map_err(SigwardError::from)
    }

    async fn list_deposit_addresses_for_account(
        &self,
        account_id: Uuid,
        asset_id: Option<&str>,
    ) -> SigwardResult<Vec<DepositAddressRow>> {
        let rows = sqlx::query_as::<_, DepositAddressRow>(
            r#"
            SELECT * FROM deposit_addresses
            WHERE account_id = $1
              AND ($2::text IS NULL OR asset_id = $2)
              AND status = 'active'
            ORDER BY created_at ASC
            "#,
        )
        .bind(account_id)
        .bind(asset_id)
        .fetch_all(self.db.pool())
        .await
        .map_err(|e| SigwardError::Database(e.to_string()))?;
        Ok(rows)
    }

    async fn list_active_deposit_addresses_by_chain(
        &self,
        chain: ChainId,
    ) -> SigwardResult<Vec<DepositAddressRow>> {
        self.db
            .deposit_addresses()
            .list_active_by_chain(chain)
            .await
            .map_err(SigwardError::from)
    }

    async fn next_derivation_index(&self, account_id: Uuid, chain: ChainId) -> SigwardResult<i32> {
        self.db
            .deposit_addresses()
            .next_derivation_index(account_id, chain)
            .await
            .map_err(SigwardError::from)
    }

    async fn allocate_destination_tag(
        &self,
        chain: ChainId,
        omnibus_address: &str,
        initial_tag: i64,
    ) -> SigwardResult<i64> {
        self.db
            .deposit_addresses()
            .allocate_destination_tag(chain, omnibus_address, initial_tag)
            .await
            .map_err(SigwardError::from)
    }

    async fn create_tx_idempotent(
        &self,
        input: &NewTransaction,
    ) -> SigwardResult<(TransactionRow, bool)> {
        self.db
            .transactions()
            .create_idempotent(input)
            .await
            .map_err(SigwardError::from)
    }

    async fn get_tx_by_id(&self, id: Uuid) -> SigwardResult<Option<TransactionRow>> {
        self.db
            .transactions()
            .get_by_id(id)
            .await
            .map_err(SigwardError::from)
    }

    async fn get_tx_by_external_id(
        &self,
        external_id: &str,
    ) -> SigwardResult<Option<TransactionRow>> {
        self.db
            .transactions()
            .get_by_external_id(external_id)
            .await
            .map_err(SigwardError::from)
    }

    async fn get_tx_by_idempotency_key(&self, key: &str) -> SigwardResult<Option<TransactionRow>> {
        self.db
            .transactions()
            .get_by_idempotency_key(key)
            .await
            .map_err(SigwardError::from)
    }

    async fn find_tx_by_hash(&self, tx_hash: &str) -> SigwardResult<Option<TransactionRow>> {
        let row = sqlx::query_as::<_, TransactionRow>(
            "SELECT * FROM transactions WHERE tx_hash = $1 ORDER BY created_at DESC LIMIT 1",
        )
        .bind(tx_hash)
        .fetch_optional(self.db.pool())
        .await
        .map_err(|e| SigwardError::Database(e.to_string()))?;
        Ok(row)
    }

    async fn list_txs(&self, filter: &TransactionFilter) -> SigwardResult<Vec<TransactionRow>> {
        self.db
            .transactions()
            .list(filter)
            .await
            .map_err(SigwardError::from)
    }

    async fn list_pending_approval_txs(&self) -> SigwardResult<Vec<TransactionRow>> {
        self.db
            .transactions()
            .list_pending_approval()
            .await
            .map_err(SigwardError::from)
    }

    async fn update_tx_status(
        &self,
        id: Uuid,
        status: TransactionStatus,
        sub_status: Option<&str>,
    ) -> SigwardResult<TransactionRow> {
        self.db
            .transactions()
            .update_status(id, status, sub_status)
            .await
            .map_err(SigwardError::from)
    }

    async fn mark_tx_signed(
        &self,
        id: Uuid,
        signed_tx: &str,
        tx_hash: Option<&str>,
    ) -> SigwardResult<TransactionRow> {
        self.db
            .transactions()
            .mark_signed(id, signed_tx, tx_hash)
            .await
            .map_err(SigwardError::from)
    }

    async fn mark_tx_broadcast(
        &self,
        id: Uuid,
        tx_hash: &str,
        fee: Option<Decimal>,
        status: TransactionStatus,
    ) -> SigwardResult<TransactionRow> {
        let row = sqlx::query_as::<_, TransactionRow>(
            r#"
            UPDATE transactions
            SET status = $4,
                tx_hash = $2,
                fee = COALESCE($3, fee),
                broadcast_at = NOW()
            WHERE id = $1
            RETURNING *
            "#,
        )
        .bind(id)
        .bind(tx_hash)
        .bind(fee)
        .bind(status.as_str())
        .fetch_optional(self.db.pool())
        .await
        .map_err(|e| SigwardError::Database(e.to_string()))?
        .ok_or_else(|| SigwardError::NotFound(format!("transaction {id}")))?;
        Ok(row)
    }

    async fn update_tx_confirmations(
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
            .map_err(SigwardError::from)
    }

    async fn mark_tx_failed(&self, id: Uuid, reason: &str) -> SigwardResult<TransactionRow> {
        self.db
            .transactions()
            .mark_failed(id, reason)
            .await
            .map_err(SigwardError::from)
    }

    async fn rolling_24h_outflow(
        &self,
        chain: ChainId,
        asset_id: &str,
        since: DateTime<Utc>,
    ) -> SigwardResult<Decimal> {
        let sum: Decimal = sqlx::query_scalar(
            r#"
            SELECT COALESCE(SUM(amount), 0)
            FROM transactions
            WHERE chain = $1
              AND asset_id = $2
              AND direction = 'withdrawal'
              AND status NOT IN ('rejected', 'blocked', 'failed', 'cancelled')
              AND created_at >= $3
            "#,
        )
        .bind(chain.as_str())
        .bind(asset_id)
        .bind(since)
        .fetch_one(self.db.pool())
        .await
        .map_err(|e| SigwardError::Database(e.to_string()))?;
        Ok(sum)
    }

    async fn pending_withdrawal_locked_amount(
        &self,
        chain: ChainId,
        asset_id: &str,
    ) -> SigwardResult<Decimal> {
        let sum: Decimal = sqlx::query_scalar(
            r#"
            SELECT COALESCE(SUM(amount), 0)
            FROM transactions
            WHERE chain = $1
              AND asset_id = $2
              AND direction = 'withdrawal'
              AND status IN (
                  'pending_authorization',
                  'pending_approval',
                  'approved',
                  'pending_signature',
                  'signed',
                  'broadcasting',
                  'pending_confirmation',
                  'confirming'
              )
            "#,
        )
        .bind(chain.as_str())
        .bind(asset_id)
        .fetch_one(self.db.pool())
        .await
        .map_err(|e| SigwardError::Database(e.to_string()))?;
        Ok(sum)
    }

    async fn pending_sweep_unconfirmed_amount(
        &self,
        chain: ChainId,
        asset_id: &str,
    ) -> SigwardResult<Decimal> {
        let sum: Decimal = sqlx::query_scalar(
            r#"
            SELECT COALESCE(SUM(amount), 0)
            FROM transactions
            WHERE chain = $1
              AND asset_id = $2
              AND direction IN ('deposit', 'sweep')
              AND status IN ('broadcasting', 'pending_confirmation', 'confirming')
            "#,
        )
        .bind(chain.as_str())
        .bind(asset_id)
        .fetch_one(self.db.pool())
        .await
        .map_err(|e| SigwardError::Database(e.to_string()))?;
        Ok(sum)
    }

    async fn lock_utxos_for_tx(
        &self,
        chain: ChainId,
        tx_id: Uuid,
        target_satoshis: i64,
        min_confirmations: i32,
        lock_ttl: Duration,
    ) -> SigwardResult<Vec<UtxoRow>> {
        self.db
            .utxos()
            .lock_unspent_for_tx(chain, tx_id, target_satoshis, min_confirmations, lock_ttl)
            .await
            .map_err(|e| match e {
                sigward_db::DbError::InvalidData(msg) => SigwardError::InsufficientBalance {
                    required: Decimal::from(target_satoshis),
                    available: Decimal::ZERO,
                }
                .with_context(msg),
                other => SigwardError::from(other),
            })
    }

    async fn release_utxo_locks_for_tx(&self, tx_id: Uuid) -> SigwardResult<u64> {
        self.db
            .utxos()
            .release_locks_for_tx(tx_id)
            .await
            .map_err(SigwardError::from)
    }

    async fn mark_utxos_spent_by_tx(&self, tx_id: Uuid) -> SigwardResult<u64> {
        self.db
            .utxos()
            .mark_spent_by_tx(tx_id)
            .await
            .map_err(SigwardError::from)
    }

    async fn reserve_evm_nonce(
        &self,
        chain: ChainId,
        address: &str,
        on_chain_pending_nonce: u64,
    ) -> SigwardResult<u64> {
        self.db
            .evm_nonces()
            .reserve_next_nonce(chain, address, on_chain_pending_nonce)
            .await
            .map_err(SigwardError::from)
    }

    async fn create_rule(&self, input: &NewApprovalRule) -> SigwardResult<ApprovalRuleRow> {
        self.db
            .approvals()
            .create_rule(input)
            .await
            .map_err(SigwardError::from)
    }

    async fn get_rule(&self, id: Uuid) -> SigwardResult<Option<ApprovalRuleRow>> {
        self.db
            .approvals()
            .get_rule(id)
            .await
            .map_err(SigwardError::from)
    }

    async fn update_rule(
        &self,
        id: Uuid,
        input: &UpdateApprovalRule,
    ) -> SigwardResult<ApprovalRuleRow> {
        let row = sqlx::query_as::<_, ApprovalRuleRow>(
            r#"
            UPDATE approval_rules
            SET name = $2,
                description = $3,
                priority = $4,
                is_active = $5,
                conditions = $6,
                action = $7,
                required_approvals = $8,
                approver_key_ids = $9,
                approver_role = $10,
                auto_approve_delay_seconds = $11
            WHERE id = $1
            RETURNING *
            "#,
        )
        .bind(id)
        .bind(&input.name)
        .bind(&input.description)
        .bind(input.priority)
        .bind(input.is_active)
        .bind(&input.conditions)
        .bind(input.action.as_str())
        .bind(input.required_approvals)
        .bind(&input.approver_key_ids)
        .bind(&input.approver_role)
        .bind(input.auto_approve_delay_seconds)
        .fetch_optional(self.db.pool())
        .await
        .map_err(|e| {
            SigwardError::from(sigward_db::DbError::from_sqlx_with_conflict(
                e,
                "approval_rules",
            ))
        })?
        .ok_or_else(|| SigwardError::NotFound(format!("approval_rule {id}")))?;
        Ok(row)
    }

    async fn list_active_rules(&self) -> SigwardResult<Vec<ApprovalRuleRow>> {
        self.db
            .approvals()
            .list_active_rules()
            .await
            .map_err(SigwardError::from)
    }

    async fn list_all_rules(&self) -> SigwardResult<Vec<ApprovalRuleRow>> {
        self.db
            .approvals()
            .list_all_rules()
            .await
            .map_err(SigwardError::from)
    }

    async fn delete_rule(&self, id: Uuid) -> SigwardResult<bool> {
        self.db
            .approvals()
            .delete_rule(id)
            .await
            .map_err(SigwardError::from)
    }

    async fn record_approval(
        &self,
        input: &NewTransactionApproval,
    ) -> SigwardResult<TransactionApprovalRow> {
        self.db
            .approvals()
            .record_approval(input)
            .await
            .map_err(SigwardError::from)
    }

    async fn list_approvals_for_tx(
        &self,
        transaction_id: Uuid,
    ) -> SigwardResult<Vec<TransactionApprovalRow>> {
        self.db
            .approvals()
            .list_approvals_for_tx(transaction_id)
            .await
            .map_err(SigwardError::from)
    }

    async fn count_approvals_by_decision(
        &self,
        transaction_id: Uuid,
        decision: ApprovalDecision,
    ) -> SigwardResult<i64> {
        self.db
            .approvals()
            .count_by_decision(transaction_id, decision)
            .await
            .map_err(SigwardError::from)
    }

    async fn add_address_list_entry(
        &self,
        input: &NewAddressListEntry,
    ) -> SigwardResult<AddressListRow> {
        self.db
            .address_lists()
            .add(input)
            .await
            .map_err(SigwardError::from)
    }

    async fn remove_address_list_entry(&self, id: Uuid) -> SigwardResult<bool> {
        self.db
            .address_lists()
            .remove(id)
            .await
            .map_err(SigwardError::from)
    }

    async fn list_address_lists(
        &self,
        list_kind: Option<AddressListKind>,
        chain: Option<ChainId>,
    ) -> SigwardResult<Vec<AddressListRow>> {
        self.db
            .address_lists()
            .list(list_kind, chain)
            .await
            .map_err(SigwardError::from)
    }

    async fn is_blacklisted(&self, chain: ChainId, address: &str) -> SigwardResult<bool> {
        self.db
            .address_lists()
            .is_blacklisted(chain, address)
            .await
            .map_err(SigwardError::from)
    }

    async fn is_whitelisted(&self, chain: ChainId, address: &str) -> SigwardResult<bool> {
        self.db
            .address_lists()
            .is_whitelisted(chain, address)
            .await
            .map_err(SigwardError::from)
    }

    async fn has_whitelist_entries(&self, chain: ChainId) -> SigwardResult<bool> {
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM address_lists WHERE list_kind = 'whitelist' AND chain = $1)",
        )
        .bind(chain.as_str())
        .fetch_one(self.db.pool())
        .await
        .map_err(|e| SigwardError::Database(e.to_string()))?;
        Ok(exists)
    }

    async fn create_webhook_endpoint(
        &self,
        input: &NewWebhookEndpoint,
    ) -> SigwardResult<WebhookEndpointRow> {
        self.db
            .webhooks()
            .create_endpoint(input)
            .await
            .map_err(SigwardError::from)
    }

    async fn list_webhook_endpoints(&self) -> SigwardResult<Vec<WebhookEndpointRow>> {
        self.db
            .webhooks()
            .list_endpoints()
            .await
            .map_err(SigwardError::from)
    }

    async fn delete_webhook_endpoint(&self, id: Uuid) -> SigwardResult<bool> {
        let res = sqlx::query("DELETE FROM webhook_endpoints WHERE id = $1")
            .bind(id)
            .execute(self.db.pool())
            .await
            .map_err(|e| SigwardError::Database(e.to_string()))?;
        Ok(res.rows_affected() > 0)
    }

    async fn append_audit_log(&self, entry: &NewAuditLog) -> SigwardResult<AuditLogRow> {
        self.db
            .audit()
            .append(entry)
            .await
            .map_err(SigwardError::from)
    }

    async fn list_audit_logs(&self, filter: &AuditLogFilter) -> SigwardResult<Vec<AuditLogRow>> {
        self.db
            .audit()
            .list(filter)
            .await
            .map_err(SigwardError::from)
    }
}

trait ErrorContextExt {
    fn with_context(self, _detail: String) -> Self;
}

impl ErrorContextExt for SigwardError {
    fn with_context(self, _detail: String) -> Self {
        self
    }
}

// ===========================================================================
// Thread-safe In-Memory Store (for deterministic unit & integration tests)
// ===========================================================================

#[derive(Default)]
struct MemoryState {
    active_seed_id: Option<Uuid>,
    accounts: Vec<AccountRow>,
    deposit_addresses: Vec<DepositAddressRow>,
    destination_tag_sequences: HashMap<(String, String), i64>,
    transactions: Vec<TransactionRow>,
    utxos: Vec<UtxoRow>,
    evm_nonces: HashMap<(String, String), u64>,
    rules: Vec<ApprovalRuleRow>,
    approvals: Vec<TransactionApprovalRow>,
    address_lists: Vec<AddressListRow>,
    webhooks: Vec<WebhookEndpointRow>,
    audit_logs: Vec<AuditLogRow>,
    next_audit_id: i64,
}

/// Thread-safe in-memory [`CoreStore`] mirroring PostgreSQL constraints and atomic
/// locking semantics for tests without requiring a running database instance.
#[derive(Default)]
pub struct InMemoryCoreStore {
    state: RwLock<MemoryState>,
}

impl InMemoryCoreStore {
    pub fn new(active_seed_id: Uuid) -> Self {
        let state = MemoryState {
            active_seed_id: Some(active_seed_id),
            next_audit_id: 1,
            ..Default::default()
        };
        Self {
            state: RwLock::new(state),
        }
    }

    /// Inserts or updates a UTXO directly for UTXO coin-selection testing.
    pub fn insert_utxo(&self, input: &UpsertUtxo) -> UtxoRow {
        let mut st = self.state.write().expect("in-memory store lock poisoned");
        let now = Utc::now();
        if let Some(existing) = st.utxos.iter_mut().find(|u| {
            u.chain == input.chain.as_str() && u.tx_hash == input.tx_hash && u.vout == input.vout
        }) {
            existing.confirmations = existing.confirmations.max(input.confirmations);
            existing.updated_at = now;
            return existing.clone();
        }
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
        st.utxos.push(row.clone());
        row
    }

    /// Returns a snapshot of all stored UTXOs (helpful for verifying lock/spend transitions).
    pub fn utxos_snapshot(&self) -> Vec<UtxoRow> {
        self.state
            .read()
            .expect("in-memory store lock poisoned")
            .utxos
            .clone()
    }

    /// Returns the stored next nonce for `(chain, address)` if initialized.
    pub fn evm_nonce_snapshot(&self, chain: ChainId, address: &str) -> Option<u64> {
        let key = (
            chain.as_str().to_string(),
            address.trim().to_ascii_lowercase(),
        );
        self.state
            .read()
            .expect("in-memory store lock poisoned")
            .evm_nonces
            .get(&key)
            .copied()
    }

    /// Returns all audit log rows currently stored.
    pub fn audit_logs_snapshot(&self) -> Vec<AuditLogRow> {
        self.state
            .read()
            .expect("in-memory store lock poisoned")
            .audit_logs
            .clone()
    }

    fn normalize_list_addr(chain: ChainId, address: &str) -> String {
        match chain.family() {
            ChainFamily::Evm => address.trim().to_ascii_lowercase(),
            _ => address.trim().to_string(),
        }
    }
}

#[async_trait]
impl CoreStore for InMemoryCoreStore {
    async fn health_check(&self) -> SigwardResult<()> {
        Ok(())
    }

    async fn get_active_seed_id(&self) -> SigwardResult<Uuid> {
        self.state
            .read()
            .map_err(|_| SigwardError::Internal("store lock poisoned".into()))?
            .active_seed_id
            .ok_or_else(|| SigwardError::Configuration("no active master seed configured".into()))
    }

    async fn create_account(&self, input: &NewAccount) -> SigwardResult<AccountRow> {
        let mut st = self
            .state
            .write()
            .map_err(|_| SigwardError::Internal("store lock poisoned".into()))?;
        if let Some(ref ext) = input.external_id {
            if st
                .accounts
                .iter()
                .any(|a| a.external_id.as_deref() == Some(ext.as_str()))
            {
                return Err(SigwardError::Conflict(format!(
                    "duplicate account external_id '{ext}'"
                )));
            }
        }
        if st.accounts.iter().any(|a| {
            a.master_seed_id == input.master_seed_id && a.account_index == input.account_index
        }) {
            return Err(SigwardError::Conflict(
                "duplicate (master_seed_id, account_index)".into(),
            ));
        }
        let now = Utc::now();
        let row = AccountRow {
            id: Uuid::new_v4(),
            external_id: input.external_id.clone(),
            name: input.name.clone(),
            account_type: input.account_type.as_str().to_string(),
            master_seed_id: input.master_seed_id,
            account_index: input.account_index,
            is_hidden: input.is_hidden,
            status: "active".to_string(),
            metadata: input.metadata.clone(),
            created_at: now,
            updated_at: now,
        };
        st.accounts.push(row.clone());
        Ok(row)
    }

    async fn get_account(&self, id: Uuid) -> SigwardResult<Option<AccountRow>> {
        let st = self
            .state
            .read()
            .map_err(|_| SigwardError::Internal("store lock poisoned".into()))?;
        Ok(st.accounts.iter().find(|a| a.id == id).cloned())
    }

    async fn get_account_by_external_id(
        &self,
        external_id: &str,
    ) -> SigwardResult<Option<AccountRow>> {
        let st = self
            .state
            .read()
            .map_err(|_| SigwardError::Internal("store lock poisoned".into()))?;
        Ok(st
            .accounts
            .iter()
            .find(|a| a.external_id.as_deref() == Some(external_id))
            .cloned())
    }

    async fn find_default_account_by_type(
        &self,
        account_type: AccountType,
    ) -> SigwardResult<Option<AccountRow>> {
        let st = self
            .state
            .read()
            .map_err(|_| SigwardError::Internal("store lock poisoned".into()))?;
        let mut matches: Vec<&AccountRow> = st
            .accounts
            .iter()
            .filter(|a| a.account_type == account_type.as_str() && a.status == "active")
            .collect();
        matches.sort_by_key(|a| a.account_index);
        Ok(matches.first().cloned().cloned())
    }

    async fn list_accounts(&self, limit: i64, offset: i64) -> SigwardResult<Vec<AccountRow>> {
        let st = self
            .state
            .read()
            .map_err(|_| SigwardError::Internal("store lock poisoned".into()))?;
        let start = offset.max(0) as usize;
        let lim = if limit <= 0 { 50 } else { limit as usize };
        Ok(st.accounts.iter().skip(start).take(lim).cloned().collect())
    }

    async fn next_account_index(&self, master_seed_id: Uuid) -> SigwardResult<i32> {
        let st = self
            .state
            .read()
            .map_err(|_| SigwardError::Internal("store lock poisoned".into()))?;
        let next = st
            .accounts
            .iter()
            .filter(|a| a.master_seed_id == master_seed_id)
            .map(|a| a.account_index + 1)
            .max()
            .unwrap_or(0);
        Ok(next)
    }

    async fn create_deposit_address(
        &self,
        input: &NewDepositAddress,
    ) -> SigwardResult<DepositAddressRow> {
        let mut st = self
            .state
            .write()
            .map_err(|_| SigwardError::Internal("store lock poisoned".into()))?;
        let dup = st.deposit_addresses.iter().any(|d| {
            d.chain == input.chain.as_str()
                && d.address == input.address
                && d.memo_tag == input.memo_tag
        });
        if dup {
            return Err(SigwardError::Conflict(
                "deposit address already exists".into(),
            ));
        }
        let now = Utc::now();
        let row = DepositAddressRow {
            id: Uuid::new_v4(),
            account_id: input.account_id,
            chain: input.chain.as_str().to_string(),
            asset_id: input.asset_id.clone(),
            external_user_id: input.external_user_id.clone(),
            address: input.address.clone(),
            memo_tag: input.memo_tag.clone(),
            derivation_path: input.derivation_path.clone(),
            derivation_index: input.derivation_index,
            address_strategy: input.address_strategy.as_str().to_string(),
            callback_url: input.callback_url.clone(),
            label: input.label.clone(),
            is_used: false,
            status: "active".to_string(),
            created_at: now,
            updated_at: now,
        };
        st.deposit_addresses.push(row.clone());
        Ok(row)
    }

    async fn list_deposit_addresses_for_account(
        &self,
        account_id: Uuid,
        asset_id: Option<&str>,
    ) -> SigwardResult<Vec<DepositAddressRow>> {
        let st = self
            .state
            .read()
            .map_err(|_| SigwardError::Internal("store lock poisoned".into()))?;
        Ok(st
            .deposit_addresses
            .iter()
            .filter(|d| {
                d.account_id == account_id
                    && d.status == "active"
                    && asset_id.is_none_or(|a| d.asset_id == a)
            })
            .cloned()
            .collect())
    }

    async fn list_active_deposit_addresses_by_chain(
        &self,
        chain: ChainId,
    ) -> SigwardResult<Vec<DepositAddressRow>> {
        let st = self
            .state
            .read()
            .map_err(|_| SigwardError::Internal("store lock poisoned".into()))?;
        Ok(st
            .deposit_addresses
            .iter()
            .filter(|d| d.chain == chain.as_str() && d.status == "active")
            .cloned()
            .collect())
    }

    async fn next_derivation_index(&self, account_id: Uuid, chain: ChainId) -> SigwardResult<i32> {
        let st = self
            .state
            .read()
            .map_err(|_| SigwardError::Internal("store lock poisoned".into()))?;
        let next = st
            .deposit_addresses
            .iter()
            .filter(|d| d.account_id == account_id && d.chain == chain.as_str())
            .map(|d| d.derivation_index + 1)
            .max()
            .unwrap_or(0);
        Ok(next)
    }

    async fn allocate_destination_tag(
        &self,
        chain: ChainId,
        omnibus_address: &str,
        initial_tag: i64,
    ) -> SigwardResult<i64> {
        let mut st = self
            .state
            .write()
            .map_err(|_| SigwardError::Internal("store lock poisoned".into()))?;
        let key = (chain.as_str().to_string(), omnibus_address.to_string());
        let entry = st
            .destination_tag_sequences
            .entry(key)
            .or_insert(initial_tag);
        let allocated = *entry;
        *entry += 1;
        Ok(allocated)
    }

    async fn create_tx_idempotent(
        &self,
        input: &NewTransaction,
    ) -> SigwardResult<(TransactionRow, bool)> {
        let mut st = self
            .state
            .write()
            .map_err(|_| SigwardError::Internal("store lock poisoned".into()))?;
        if let Some(ref key) = input.idempotency_key {
            if let Some(existing) = st
                .transactions
                .iter()
                .find(|t| t.idempotency_key.as_deref() == Some(key.as_str()))
            {
                return Ok((existing.clone(), false));
            }
        }
        if let Some(ref ext) = input.external_id {
            if let Some(existing) = st
                .transactions
                .iter()
                .find(|t| t.external_id.as_deref() == Some(ext.as_str()))
            {
                return Ok((existing.clone(), false));
            }
        }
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
        st.transactions.push(row.clone());
        Ok((row, true))
    }

    async fn get_tx_by_id(&self, id: Uuid) -> SigwardResult<Option<TransactionRow>> {
        let st = self
            .state
            .read()
            .map_err(|_| SigwardError::Internal("store lock poisoned".into()))?;
        Ok(st.transactions.iter().find(|t| t.id == id).cloned())
    }

    async fn get_tx_by_external_id(
        &self,
        external_id: &str,
    ) -> SigwardResult<Option<TransactionRow>> {
        let st = self
            .state
            .read()
            .map_err(|_| SigwardError::Internal("store lock poisoned".into()))?;
        Ok(st
            .transactions
            .iter()
            .find(|t| t.external_id.as_deref() == Some(external_id))
            .cloned())
    }

    async fn get_tx_by_idempotency_key(&self, key: &str) -> SigwardResult<Option<TransactionRow>> {
        let st = self
            .state
            .read()
            .map_err(|_| SigwardError::Internal("store lock poisoned".into()))?;
        Ok(st
            .transactions
            .iter()
            .find(|t| t.idempotency_key.as_deref() == Some(key))
            .cloned())
    }

    async fn find_tx_by_hash(&self, tx_hash: &str) -> SigwardResult<Option<TransactionRow>> {
        let st = self
            .state
            .read()
            .map_err(|_| SigwardError::Internal("store lock poisoned".into()))?;
        Ok(st
            .transactions
            .iter()
            .rev()
            .find(|t| t.tx_hash.as_deref() == Some(tx_hash))
            .cloned())
    }

    async fn list_txs(&self, filter: &TransactionFilter) -> SigwardResult<Vec<TransactionRow>> {
        let st = self
            .state
            .read()
            .map_err(|_| SigwardError::Internal("store lock poisoned".into()))?;
        let lim = if filter.limit <= 0 {
            50
        } else {
            filter.limit.min(500) as usize
        };
        let off = filter.offset.max(0) as usize;
        Ok(st
            .transactions
            .iter()
            .rev()
            .filter(|t| {
                filter.chain.is_none_or(|c| t.chain == c.as_str())
                    && filter.asset_id.as_deref().is_none_or(|a| t.asset_id == a)
                    && filter.direction.is_none_or(|d| t.direction == d.as_str())
                    && filter.status.is_none_or(|s| t.status == s.as_str())
                    && filter.account_id.is_none_or(|acc| {
                        t.source_account_id == Some(acc) || t.dest_account_id == Some(acc)
                    })
            })
            .skip(off)
            .take(lim)
            .cloned()
            .collect())
    }

    async fn list_pending_approval_txs(&self) -> SigwardResult<Vec<TransactionRow>> {
        let st = self
            .state
            .read()
            .map_err(|_| SigwardError::Internal("store lock poisoned".into()))?;
        Ok(st
            .transactions
            .iter()
            .filter(|t| t.status == TransactionStatus::PendingApproval.as_str())
            .cloned()
            .collect())
    }

    async fn update_tx_status(
        &self,
        id: Uuid,
        status: TransactionStatus,
        sub_status: Option<&str>,
    ) -> SigwardResult<TransactionRow> {
        let mut st = self
            .state
            .write()
            .map_err(|_| SigwardError::Internal("store lock poisoned".into()))?;
        let tx = st
            .transactions
            .iter_mut()
            .find(|t| t.id == id)
            .ok_or_else(|| SigwardError::NotFound(format!("transaction {id}")))?;
        tx.status = status.as_str().to_string();
        if let Some(sub) = sub_status {
            tx.sub_status = Some(sub.to_string());
        }
        tx.updated_at = Utc::now();
        Ok(tx.clone())
    }

    async fn mark_tx_signed(
        &self,
        id: Uuid,
        signed_tx: &str,
        tx_hash: Option<&str>,
    ) -> SigwardResult<TransactionRow> {
        let mut st = self
            .state
            .write()
            .map_err(|_| SigwardError::Internal("store lock poisoned".into()))?;
        let tx = st
            .transactions
            .iter_mut()
            .find(|t| t.id == id)
            .ok_or_else(|| SigwardError::NotFound(format!("transaction {id}")))?;
        let now = Utc::now();
        tx.status = TransactionStatus::Signed.as_str().to_string();
        tx.signed_tx = Some(signed_tx.to_string());
        if let Some(h) = tx_hash {
            tx.tx_hash = Some(h.to_string());
        }
        tx.signed_at = Some(now);
        tx.updated_at = now;
        Ok(tx.clone())
    }

    async fn mark_tx_broadcast(
        &self,
        id: Uuid,
        tx_hash: &str,
        fee: Option<Decimal>,
        status: TransactionStatus,
    ) -> SigwardResult<TransactionRow> {
        let mut st = self
            .state
            .write()
            .map_err(|_| SigwardError::Internal("store lock poisoned".into()))?;
        let tx = st
            .transactions
            .iter_mut()
            .find(|t| t.id == id)
            .ok_or_else(|| SigwardError::NotFound(format!("transaction {id}")))?;
        let now = Utc::now();
        tx.status = status.as_str().to_string();
        tx.tx_hash = Some(tx_hash.to_string());
        if let Some(f) = fee {
            tx.fee = Some(f);
        }
        tx.broadcast_at = Some(now);
        tx.updated_at = now;
        Ok(tx.clone())
    }

    async fn update_tx_confirmations(
        &self,
        id: Uuid,
        confirmations: i32,
        block_number: Option<i64>,
        block_hash: Option<&str>,
    ) -> SigwardResult<TransactionRow> {
        let mut st = self
            .state
            .write()
            .map_err(|_| SigwardError::Internal("store lock poisoned".into()))?;
        let tx = st
            .transactions
            .iter_mut()
            .find(|t| t.id == id)
            .ok_or_else(|| SigwardError::NotFound(format!("transaction {id}")))?;
        let now = Utc::now();
        tx.confirmations = confirmations;
        if let Some(bn) = block_number {
            tx.block_number = Some(bn);
        }
        if let Some(bh) = block_hash {
            tx.block_hash = Some(bh.to_string());
        }
        if confirmations >= tx.required_confirmations {
            tx.status = TransactionStatus::Completed.as_str().to_string();
            if tx.confirmed_at.is_none() {
                tx.confirmed_at = Some(now);
            }
            if tx.completed_at.is_none() {
                tx.completed_at = Some(now);
            }
        } else if confirmations > 0 {
            tx.status = TransactionStatus::Confirming.as_str().to_string();
        }
        tx.updated_at = now;
        Ok(tx.clone())
    }

    async fn mark_tx_failed(&self, id: Uuid, reason: &str) -> SigwardResult<TransactionRow> {
        let mut st = self
            .state
            .write()
            .map_err(|_| SigwardError::Internal("store lock poisoned".into()))?;
        let tx = st
            .transactions
            .iter_mut()
            .find(|t| t.id == id)
            .ok_or_else(|| SigwardError::NotFound(format!("transaction {id}")))?;
        let now = Utc::now();
        tx.status = TransactionStatus::Failed.as_str().to_string();
        tx.failure_reason = Some(reason.to_string());
        tx.completed_at = Some(now);
        tx.updated_at = now;
        Ok(tx.clone())
    }

    async fn rolling_24h_outflow(
        &self,
        chain: ChainId,
        asset_id: &str,
        since: DateTime<Utc>,
    ) -> SigwardResult<Decimal> {
        let st = self
            .state
            .read()
            .map_err(|_| SigwardError::Internal("store lock poisoned".into()))?;
        let total = st
            .transactions
            .iter()
            .filter(|t| {
                t.chain == chain.as_str()
                    && t.asset_id == asset_id
                    && t.direction == TransactionDirection::Withdrawal.as_str()
                    && !matches!(
                        t.status.as_str(),
                        "rejected" | "blocked" | "failed" | "cancelled"
                    )
                    && t.created_at >= since
            })
            .fold(Decimal::ZERO, |acc, t| acc + t.amount);
        Ok(total)
    }

    async fn pending_withdrawal_locked_amount(
        &self,
        chain: ChainId,
        asset_id: &str,
    ) -> SigwardResult<Decimal> {
        let st = self
            .state
            .read()
            .map_err(|_| SigwardError::Internal("store lock poisoned".into()))?;
        let total = st
            .transactions
            .iter()
            .filter(|t| {
                t.chain == chain.as_str()
                    && t.asset_id == asset_id
                    && t.direction == TransactionDirection::Withdrawal.as_str()
                    && matches!(
                        t.status.as_str(),
                        "pending_authorization"
                            | "pending_approval"
                            | "approved"
                            | "pending_signature"
                            | "signed"
                            | "broadcasting"
                            | "pending_confirmation"
                            | "confirming"
                    )
            })
            .fold(Decimal::ZERO, |acc, t| acc + t.amount);
        Ok(total)
    }

    async fn pending_sweep_unconfirmed_amount(
        &self,
        chain: ChainId,
        asset_id: &str,
    ) -> SigwardResult<Decimal> {
        let st = self
            .state
            .read()
            .map_err(|_| SigwardError::Internal("store lock poisoned".into()))?;
        let total = st
            .transactions
            .iter()
            .filter(|t| {
                t.chain == chain.as_str()
                    && t.asset_id == asset_id
                    && matches!(t.direction.as_str(), "deposit" | "sweep")
                    && matches!(
                        t.status.as_str(),
                        "broadcasting" | "pending_confirmation" | "confirming"
                    )
            })
            .fold(Decimal::ZERO, |acc, t| acc + t.amount);
        Ok(total)
    }

    async fn lock_utxos_for_tx(
        &self,
        chain: ChainId,
        tx_id: Uuid,
        target_satoshis: i64,
        min_confirmations: i32,
        lock_ttl: Duration,
    ) -> SigwardResult<Vec<UtxoRow>> {
        let mut st = self
            .state
            .write()
            .map_err(|_| SigwardError::Internal("store lock poisoned".into()))?;
        let now = Utc::now();
        let mut candidate_indices: Vec<usize> = st
            .utxos
            .iter()
            .enumerate()
            .filter(|(_, u)| {
                u.chain == chain.as_str()
                    && !u.is_spent
                    && u.confirmations >= min_confirmations
                    && u.locked_until.is_none_or(|until| until < now)
            })
            .map(|(idx, _)| idx)
            .collect();
        candidate_indices.sort_by(|&a, &b| {
            st.utxos[b]
                .amount_satoshis
                .cmp(&st.utxos[a].amount_satoshis)
        });

        let mut selected = Vec::new();
        let mut total: i64 = 0;
        for idx in candidate_indices {
            total = total.saturating_add(st.utxos[idx].amount_satoshis);
            selected.push(idx);
            if total >= target_satoshis {
                break;
            }
        }
        if total < target_satoshis {
            return Err(SigwardError::InsufficientBalance {
                required: Decimal::from(target_satoshis),
                available: Decimal::from(total),
            });
        }
        let until = now + lock_ttl;
        let mut locked = Vec::with_capacity(selected.len());
        for idx in selected {
            st.utxos[idx].locked_by_tx_id = Some(tx_id);
            st.utxos[idx].locked_until = Some(until);
            st.utxos[idx].updated_at = now;
            locked.push(st.utxos[idx].clone());
        }
        Ok(locked)
    }

    async fn release_utxo_locks_for_tx(&self, tx_id: Uuid) -> SigwardResult<u64> {
        let mut st = self
            .state
            .write()
            .map_err(|_| SigwardError::Internal("store lock poisoned".into()))?;
        let mut count = 0u64;
        for u in &mut st.utxos {
            if u.locked_by_tx_id == Some(tx_id) && !u.is_spent {
                u.locked_by_tx_id = None;
                u.locked_until = None;
                count += 1;
            }
        }
        Ok(count)
    }

    async fn mark_utxos_spent_by_tx(&self, tx_id: Uuid) -> SigwardResult<u64> {
        let mut st = self
            .state
            .write()
            .map_err(|_| SigwardError::Internal("store lock poisoned".into()))?;
        let mut count = 0u64;
        for u in &mut st.utxos {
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

    async fn reserve_evm_nonce(
        &self,
        chain: ChainId,
        address: &str,
        on_chain_pending_nonce: u64,
    ) -> SigwardResult<u64> {
        let mut st = self
            .state
            .write()
            .map_err(|_| SigwardError::Internal("store lock poisoned".into()))?;
        let key = (
            chain.as_str().to_string(),
            address.trim().to_ascii_lowercase(),
        );
        let entry = st.evm_nonces.entry(key).or_insert(on_chain_pending_nonce);
        let allocated = (*entry).max(on_chain_pending_nonce);
        *entry = allocated + 1;
        Ok(allocated)
    }

    async fn create_rule(&self, input: &NewApprovalRule) -> SigwardResult<ApprovalRuleRow> {
        let mut st = self
            .state
            .write()
            .map_err(|_| SigwardError::Internal("store lock poisoned".into()))?;
        if st.rules.iter().any(|r| r.name == input.name) {
            return Err(SigwardError::Conflict(format!(
                "approval rule '{}' already exists",
                input.name
            )));
        }
        let now = Utc::now();
        let row = ApprovalRuleRow {
            id: Uuid::new_v4(),
            name: input.name.clone(),
            description: input.description.clone(),
            priority: input.priority,
            is_active: input.is_active,
            conditions: input.conditions.clone(),
            action: input.action.as_str().to_string(),
            required_approvals: input.required_approvals,
            approver_key_ids: input.approver_key_ids.clone(),
            approver_role: input.approver_role.clone(),
            auto_approve_delay_seconds: input.auto_approve_delay_seconds,
            created_by: input.created_by.clone(),
            created_at: now,
            updated_at: now,
        };
        st.rules.push(row.clone());
        Ok(row)
    }

    async fn get_rule(&self, id: Uuid) -> SigwardResult<Option<ApprovalRuleRow>> {
        let st = self
            .state
            .read()
            .map_err(|_| SigwardError::Internal("store lock poisoned".into()))?;
        Ok(st.rules.iter().find(|r| r.id == id).cloned())
    }

    async fn update_rule(
        &self,
        id: Uuid,
        input: &UpdateApprovalRule,
    ) -> SigwardResult<ApprovalRuleRow> {
        let mut st = self
            .state
            .write()
            .map_err(|_| SigwardError::Internal("store lock poisoned".into()))?;
        if st.rules.iter().any(|r| r.id != id && r.name == input.name) {
            return Err(SigwardError::Conflict(format!(
                "approval rule '{}' already exists",
                input.name
            )));
        }
        let rule = st
            .rules
            .iter_mut()
            .find(|r| r.id == id)
            .ok_or_else(|| SigwardError::NotFound(format!("approval_rule {id}")))?;
        rule.name = input.name.clone();
        rule.description = input.description.clone();
        rule.priority = input.priority;
        rule.is_active = input.is_active;
        rule.conditions = input.conditions.clone();
        rule.action = input.action.as_str().to_string();
        rule.required_approvals = input.required_approvals;
        rule.approver_key_ids = input.approver_key_ids.clone();
        rule.approver_role = input.approver_role.clone();
        rule.auto_approve_delay_seconds = input.auto_approve_delay_seconds;
        rule.updated_at = Utc::now();
        Ok(rule.clone())
    }

    async fn list_active_rules(&self) -> SigwardResult<Vec<ApprovalRuleRow>> {
        let st = self
            .state
            .read()
            .map_err(|_| SigwardError::Internal("store lock poisoned".into()))?;
        let mut rows: Vec<ApprovalRuleRow> =
            st.rules.iter().filter(|r| r.is_active).cloned().collect();
        rows.sort_by(|a, b| {
            a.priority
                .cmp(&b.priority)
                .then(a.created_at.cmp(&b.created_at))
        });
        Ok(rows)
    }

    async fn list_all_rules(&self) -> SigwardResult<Vec<ApprovalRuleRow>> {
        let st = self
            .state
            .read()
            .map_err(|_| SigwardError::Internal("store lock poisoned".into()))?;
        let mut rows = st.rules.clone();
        rows.sort_by(|a, b| {
            a.priority
                .cmp(&b.priority)
                .then(a.created_at.cmp(&b.created_at))
        });
        Ok(rows)
    }

    async fn delete_rule(&self, id: Uuid) -> SigwardResult<bool> {
        let mut st = self
            .state
            .write()
            .map_err(|_| SigwardError::Internal("store lock poisoned".into()))?;
        let before = st.rules.len();
        st.rules.retain(|r| r.id != id);
        Ok(st.rules.len() < before)
    }

    async fn record_approval(
        &self,
        input: &NewTransactionApproval,
    ) -> SigwardResult<TransactionApprovalRow> {
        let mut st = self
            .state
            .write()
            .map_err(|_| SigwardError::Internal("store lock poisoned".into()))?;
        let dup = st.approvals.iter().any(|a| {
            a.transaction_id == input.transaction_id && a.approver_key_id == input.approver_key_id
        });
        if dup {
            return Err(SigwardError::Conflict(format!(
                "approver '{}' already voted on transaction {}",
                input.approver_key_id, input.transaction_id
            )));
        }
        let row = TransactionApprovalRow {
            id: Uuid::new_v4(),
            transaction_id: input.transaction_id,
            approver_key_id: input.approver_key_id.clone(),
            decision: input.decision.as_str().to_string(),
            reason: input.reason.clone(),
            attestation_signature: input.attestation_signature.clone(),
            ip_address: input.ip_address.clone(),
            user_agent: input.user_agent.clone(),
            created_at: Utc::now(),
        };
        st.approvals.push(row.clone());
        Ok(row)
    }

    async fn list_approvals_for_tx(
        &self,
        transaction_id: Uuid,
    ) -> SigwardResult<Vec<TransactionApprovalRow>> {
        let st = self
            .state
            .read()
            .map_err(|_| SigwardError::Internal("store lock poisoned".into()))?;
        Ok(st
            .approvals
            .iter()
            .filter(|a| a.transaction_id == transaction_id)
            .cloned()
            .collect())
    }

    async fn count_approvals_by_decision(
        &self,
        transaction_id: Uuid,
        decision: ApprovalDecision,
    ) -> SigwardResult<i64> {
        let st = self
            .state
            .read()
            .map_err(|_| SigwardError::Internal("store lock poisoned".into()))?;
        let count = st
            .approvals
            .iter()
            .filter(|a| a.transaction_id == transaction_id && a.decision == decision.as_str())
            .count() as i64;
        Ok(count)
    }

    async fn add_address_list_entry(
        &self,
        input: &NewAddressListEntry,
    ) -> SigwardResult<AddressListRow> {
        let mut st = self
            .state
            .write()
            .map_err(|_| SigwardError::Internal("store lock poisoned".into()))?;
        let norm = Self::normalize_list_addr(input.chain, &input.address);
        let dup = st.address_lists.iter().any(|e| {
            e.list_kind == input.list_kind.as_str()
                && e.chain == input.chain.as_str()
                && e.address == norm
        });
        if dup {
            return Err(SigwardError::Conflict(
                "address list entry already exists".into(),
            ));
        }
        let now = Utc::now();
        let row = AddressListRow {
            id: Uuid::new_v4(),
            list_kind: input.list_kind.as_str().to_string(),
            chain: input.chain.as_str().to_string(),
            address: norm,
            label: input.label.clone(),
            reason: input.reason.clone(),
            source: input.source.clone(),
            created_by: input.created_by.clone(),
            created_at: now,
            updated_at: now,
        };
        st.address_lists.push(row.clone());
        Ok(row)
    }

    async fn remove_address_list_entry(&self, id: Uuid) -> SigwardResult<bool> {
        let mut st = self
            .state
            .write()
            .map_err(|_| SigwardError::Internal("store lock poisoned".into()))?;
        let before = st.address_lists.len();
        st.address_lists.retain(|e| e.id != id);
        Ok(st.address_lists.len() < before)
    }

    async fn list_address_lists(
        &self,
        list_kind: Option<AddressListKind>,
        chain: Option<ChainId>,
    ) -> SigwardResult<Vec<AddressListRow>> {
        let st = self
            .state
            .read()
            .map_err(|_| SigwardError::Internal("store lock poisoned".into()))?;
        Ok(st
            .address_lists
            .iter()
            .rev()
            .filter(|e| {
                list_kind.is_none_or(|k| e.list_kind == k.as_str())
                    && chain.is_none_or(|c| e.chain == c.as_str())
            })
            .cloned()
            .collect())
    }

    async fn is_blacklisted(&self, chain: ChainId, address: &str) -> SigwardResult<bool> {
        let st = self
            .state
            .read()
            .map_err(|_| SigwardError::Internal("store lock poisoned".into()))?;
        let norm = Self::normalize_list_addr(chain, address);
        Ok(st.address_lists.iter().any(|e| {
            e.list_kind == AddressListKind::Blacklist.as_str()
                && e.chain == chain.as_str()
                && e.address == norm
        }))
    }

    async fn is_whitelisted(&self, chain: ChainId, address: &str) -> SigwardResult<bool> {
        let st = self
            .state
            .read()
            .map_err(|_| SigwardError::Internal("store lock poisoned".into()))?;
        let norm = Self::normalize_list_addr(chain, address);
        Ok(st.address_lists.iter().any(|e| {
            e.list_kind == AddressListKind::Whitelist.as_str()
                && e.chain == chain.as_str()
                && e.address == norm
        }))
    }

    async fn has_whitelist_entries(&self, chain: ChainId) -> SigwardResult<bool> {
        let st = self
            .state
            .read()
            .map_err(|_| SigwardError::Internal("store lock poisoned".into()))?;
        Ok(st.address_lists.iter().any(|e| {
            e.list_kind == AddressListKind::Whitelist.as_str() && e.chain == chain.as_str()
        }))
    }

    async fn create_webhook_endpoint(
        &self,
        input: &NewWebhookEndpoint,
    ) -> SigwardResult<WebhookEndpointRow> {
        let mut st = self
            .state
            .write()
            .map_err(|_| SigwardError::Internal("store lock poisoned".into()))?;
        let now = Utc::now();
        let row = WebhookEndpointRow {
            id: Uuid::new_v4(),
            name: input.name.clone(),
            url: input.url.clone(),
            secret: input.secret.clone(),
            sig_alg: input.sig_alg.as_str().to_string(),
            events: input.events.clone(),
            active: true,
            created_at: now,
            updated_at: now,
        };
        st.webhooks.push(row.clone());
        Ok(row)
    }

    async fn list_webhook_endpoints(&self) -> SigwardResult<Vec<WebhookEndpointRow>> {
        let st = self
            .state
            .read()
            .map_err(|_| SigwardError::Internal("store lock poisoned".into()))?;
        Ok(st.webhooks.iter().rev().cloned().collect())
    }

    async fn delete_webhook_endpoint(&self, id: Uuid) -> SigwardResult<bool> {
        let mut st = self
            .state
            .write()
            .map_err(|_| SigwardError::Internal("store lock poisoned".into()))?;
        let before = st.webhooks.len();
        st.webhooks.retain(|w| w.id != id);
        Ok(st.webhooks.len() < before)
    }

    async fn append_audit_log(&self, entry: &NewAuditLog) -> SigwardResult<AuditLogRow> {
        let mut st = self
            .state
            .write()
            .map_err(|_| SigwardError::Internal("store lock poisoned".into()))?;
        let id = st.next_audit_id;
        st.next_audit_id += 1;
        let row = AuditLogRow {
            id,
            event_type: entry.event_type.clone(),
            actor_type: entry.actor_type.clone(),
            actor_id: entry.actor_id.clone(),
            actor_ip: entry.actor_ip.clone(),
            resource_type: entry.resource_type.clone(),
            resource_id: entry.resource_id.clone(),
            action: entry.action.clone(),
            old_values: entry.old_values.clone(),
            new_values: entry.new_values.clone(),
            metadata: entry.metadata.clone(),
            created_at: Utc::now(),
        };
        st.audit_logs.push(row.clone());
        Ok(row)
    }

    async fn list_audit_logs(&self, filter: &AuditLogFilter) -> SigwardResult<Vec<AuditLogRow>> {
        let st = self
            .state
            .read()
            .map_err(|_| SigwardError::Internal("store lock poisoned".into()))?;
        let lim = if filter.limit <= 0 {
            100
        } else {
            filter.limit.min(1000) as usize
        };
        let off = filter.offset.max(0) as usize;
        Ok(st
            .audit_logs
            .iter()
            .rev()
            .filter(|a| {
                filter
                    .event_type
                    .as_deref()
                    .is_none_or(|v| a.event_type == v)
                    && filter
                        .actor_id
                        .as_deref()
                        .is_none_or(|v| a.actor_id.as_deref() == Some(v))
                    && filter
                        .resource_type
                        .as_deref()
                        .is_none_or(|v| a.resource_type.as_deref() == Some(v))
                    && filter
                        .resource_id
                        .as_deref()
                        .is_none_or(|v| a.resource_id.as_deref() == Some(v))
            })
            .skip(off)
            .take(lim)
            .cloned()
            .collect())
    }
}
