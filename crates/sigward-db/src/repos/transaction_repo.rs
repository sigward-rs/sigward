use chrono::{DateTime, Utc};
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use sigward_models::{ChainId, TransactionDirection, TransactionStatus};
use sqlx::FromRow;
use uuid::Uuid;

use crate::{DbError, DbPool, DbResult};

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct TransactionRow {
    pub id: Uuid,
    pub external_id: Option<String>,
    pub idempotency_key: Option<String>,
    pub direction: String,
    pub chain: String,
    pub asset_id: String,
    pub source_account_id: Option<Uuid>,
    pub source_address: Option<String>,
    pub dest_account_id: Option<Uuid>,
    pub dest_address: String,
    pub memo_tag: Option<String>,
    pub amount: Decimal,
    pub fee: Option<Decimal>,
    pub fee_asset_id: Option<String>,
    pub tx_hash: Option<String>,
    pub raw_tx: Option<String>,
    pub signed_tx: Option<String>,
    pub confirmations: i32,
    pub required_confirmations: i32,
    pub block_number: Option<i64>,
    pub block_hash: Option<String>,
    pub status: String,
    pub sub_status: Option<String>,
    pub failure_reason: Option<String>,
    pub requires_approval: bool,
    pub matched_rule_id: Option<Uuid>,
    pub auto_approve_after: Option<DateTime<Utc>>,
    pub callback_url: Option<String>,
    pub note: Option<String>,
    pub metadata: serde_json::Value,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub signed_at: Option<DateTime<Utc>>,
    pub broadcast_at: Option<DateTime<Utc>>,
    pub confirmed_at: Option<DateTime<Utc>>,
    pub completed_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone)]
pub struct NewTransaction {
    pub external_id: Option<String>,
    pub idempotency_key: Option<String>,
    pub direction: TransactionDirection,
    pub chain: ChainId,
    pub asset_id: String,
    pub source_account_id: Option<Uuid>,
    pub source_address: Option<String>,
    pub dest_account_id: Option<Uuid>,
    pub dest_address: String,
    pub memo_tag: Option<String>,
    pub amount: Decimal,
    pub fee: Option<Decimal>,
    pub fee_asset_id: Option<String>,
    pub tx_hash: Option<String>,
    pub confirmations: i32,
    pub required_confirmations: i32,
    pub block_number: Option<i64>,
    pub block_hash: Option<String>,
    pub status: TransactionStatus,
    pub requires_approval: bool,
    pub matched_rule_id: Option<Uuid>,
    pub auto_approve_after: Option<DateTime<Utc>>,
    pub callback_url: Option<String>,
    pub note: Option<String>,
    pub metadata: serde_json::Value,
}

#[derive(Debug, Clone, Default)]
pub struct TransactionFilter {
    pub chain: Option<ChainId>,
    pub asset_id: Option<String>,
    pub direction: Option<TransactionDirection>,
    pub status: Option<TransactionStatus>,
    pub account_id: Option<Uuid>,
    pub limit: i64,
    pub offset: i64,
}

#[derive(Debug, Clone, Copy)]
pub struct TransactionRepo<'a> {
    pool: &'a DbPool,
}

impl<'a> TransactionRepo<'a> {
    pub fn new(pool: &'a DbPool) -> Self {
        Self { pool }
    }

    pub async fn create(&self, input: &NewTransaction) -> DbResult<TransactionRow> {
        sqlx::query_as::<_, TransactionRow>(
            r#"
            INSERT INTO transactions (
                external_id, idempotency_key, direction, chain, asset_id,
                source_account_id, source_address, dest_account_id, dest_address, memo_tag,
                amount, fee, fee_asset_id, tx_hash, confirmations, required_confirmations,
                block_number, block_hash, status, requires_approval, matched_rule_id,
                auto_approve_after, callback_url, note, metadata
            )
            VALUES (
                $1, $2, $3, $4, $5,
                $6, $7, $8, $9, $10,
                $11, $12, $13, $14, $15, $16,
                $17, $18, $19, $20, $21,
                $22, $23, $24, $25
            )
            RETURNING *
            "#,
        )
        .bind(&input.external_id)
        .bind(&input.idempotency_key)
        .bind(input.direction.as_str())
        .bind(input.chain.as_str())
        .bind(&input.asset_id)
        .bind(input.source_account_id)
        .bind(&input.source_address)
        .bind(input.dest_account_id)
        .bind(&input.dest_address)
        .bind(&input.memo_tag)
        .bind(input.amount)
        .bind(input.fee)
        .bind(&input.fee_asset_id)
        .bind(&input.tx_hash)
        .bind(input.confirmations)
        .bind(input.required_confirmations)
        .bind(input.block_number)
        .bind(&input.block_hash)
        .bind(input.status.as_str())
        .bind(input.requires_approval)
        .bind(input.matched_rule_id)
        .bind(input.auto_approve_after)
        .bind(&input.callback_url)
        .bind(&input.note)
        .bind(&input.metadata)
        .fetch_one(self.pool)
        .await
        .map_err(|e| DbError::from_sqlx_with_conflict(e, "transactions"))
    }

    /// Creates a transaction idempotently using `idempotency_key` (or `external_id`).
    /// Returns `(row, true)` when newly inserted, or `(existing_row, false)` when replayed.
    pub async fn create_idempotent(
        &self,
        input: &NewTransaction,
    ) -> DbResult<(TransactionRow, bool)> {
        if let Some(ref key) = input.idempotency_key {
            if let Some(existing) = self.get_by_idempotency_key(key).await? {
                return Ok((existing, false));
            }
        }
        if let Some(ref ext) = input.external_id {
            if let Some(existing) = self.get_by_external_id(ext).await? {
                return Ok((existing, false));
            }
        }

        match self.create(input).await {
            Ok(row) => Ok((row, true)),
            Err(DbError::Conflict(_)) => {
                if let Some(ref key) = input.idempotency_key {
                    if let Some(existing) = self.get_by_idempotency_key(key).await? {
                        return Ok((existing, false));
                    }
                }
                if let Some(ref ext) = input.external_id {
                    if let Some(existing) = self.get_by_external_id(ext).await? {
                        return Ok((existing, false));
                    }
                }
                Err(DbError::Conflict("duplicate transaction".to_string()))
            }
            Err(e) => Err(e),
        }
    }

    pub async fn get_by_id(&self, id: Uuid) -> DbResult<Option<TransactionRow>> {
        let row = sqlx::query_as::<_, TransactionRow>("SELECT * FROM transactions WHERE id = $1")
            .bind(id)
            .fetch_optional(self.pool)
            .await?;
        Ok(row)
    }

    pub async fn get_by_external_id(&self, external_id: &str) -> DbResult<Option<TransactionRow>> {
        let row = sqlx::query_as::<_, TransactionRow>(
            "SELECT * FROM transactions WHERE external_id = $1",
        )
        .bind(external_id)
        .fetch_optional(self.pool)
        .await?;
        Ok(row)
    }

    pub async fn get_by_idempotency_key(&self, key: &str) -> DbResult<Option<TransactionRow>> {
        let row = sqlx::query_as::<_, TransactionRow>(
            "SELECT * FROM transactions WHERE idempotency_key = $1",
        )
        .bind(key)
        .fetch_optional(self.pool)
        .await?;
        Ok(row)
    }

    pub async fn find_by_tx_hash(
        &self,
        chain: ChainId,
        tx_hash: &str,
    ) -> DbResult<Vec<TransactionRow>> {
        let rows = sqlx::query_as::<_, TransactionRow>(
            "SELECT * FROM transactions WHERE chain = $1 AND tx_hash = $2",
        )
        .bind(chain.as_str())
        .bind(tx_hash)
        .fetch_all(self.pool)
        .await?;
        Ok(rows)
    }

    pub async fn list(&self, filter: &TransactionFilter) -> DbResult<Vec<TransactionRow>> {
        let limit = if filter.limit <= 0 {
            50
        } else {
            filter.limit.min(500)
        };
        let offset = filter.offset.max(0);
        let rows = sqlx::query_as::<_, TransactionRow>(
            r#"
            SELECT * FROM transactions
            WHERE ($1::text IS NULL OR chain = $1)
              AND ($2::text IS NULL OR asset_id = $2)
              AND ($3::text IS NULL OR direction = $3)
              AND ($4::text IS NULL OR status = $4)
              AND ($5::uuid IS NULL OR source_account_id = $5 OR dest_account_id = $5)
            ORDER BY created_at DESC
            LIMIT $6 OFFSET $7
            "#,
        )
        .bind(filter.chain.map(|c| c.as_str()))
        .bind(filter.asset_id.as_deref())
        .bind(filter.direction.map(|d| d.as_str()))
        .bind(filter.status.map(|s| s.as_str()))
        .bind(filter.account_id)
        .bind(limit)
        .bind(offset)
        .fetch_all(self.pool)
        .await?;
        Ok(rows)
    }

    pub async fn list_in_flight(&self, chain: ChainId) -> DbResult<Vec<TransactionRow>> {
        let rows = sqlx::query_as::<_, TransactionRow>(
            r#"
            SELECT * FROM transactions
            WHERE chain = $1
              AND status IN ('broadcasting', 'pending_confirmation', 'confirming')
            ORDER BY created_at ASC
            "#,
        )
        .bind(chain.as_str())
        .fetch_all(self.pool)
        .await?;
        Ok(rows)
    }

    pub async fn list_pending_approval(&self) -> DbResult<Vec<TransactionRow>> {
        let rows = sqlx::query_as::<_, TransactionRow>(
            "SELECT * FROM transactions WHERE status = 'pending_approval' ORDER BY created_at ASC",
        )
        .fetch_all(self.pool)
        .await?;
        Ok(rows)
    }

    pub async fn update_status(
        &self,
        id: Uuid,
        status: TransactionStatus,
        sub_status: Option<&str>,
    ) -> DbResult<TransactionRow> {
        sqlx::query_as::<_, TransactionRow>(
            "UPDATE transactions SET status = $2, sub_status = COALESCE($3, sub_status) WHERE id = $1 RETURNING *",
        )
        .bind(id)
        .bind(status.as_str())
        .bind(sub_status)
        .fetch_optional(self.pool)
        .await?
        .ok_or_else(|| DbError::NotFound(format!("transaction {id}")))
    }

    pub async fn mark_signed(
        &self,
        id: Uuid,
        signed_tx: &str,
        tx_hash: Option<&str>,
    ) -> DbResult<TransactionRow> {
        sqlx::query_as::<_, TransactionRow>(
            r#"
            UPDATE transactions
            SET status = 'signed',
                signed_tx = $2,
                tx_hash = COALESCE($3, tx_hash),
                signed_at = NOW()
            WHERE id = $1
            RETURNING *
            "#,
        )
        .bind(id)
        .bind(signed_tx)
        .bind(tx_hash)
        .fetch_optional(self.pool)
        .await?
        .ok_or_else(|| DbError::NotFound(format!("transaction {id}")))
    }

    pub async fn mark_broadcast(
        &self,
        id: Uuid,
        tx_hash: &str,
        fee: Option<Decimal>,
    ) -> DbResult<TransactionRow> {
        sqlx::query_as::<_, TransactionRow>(
            r#"
            UPDATE transactions
            SET status = 'pending_confirmation',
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
        .fetch_optional(self.pool)
        .await?
        .ok_or_else(|| DbError::NotFound(format!("transaction {id}")))
    }

    pub async fn update_confirmations(
        &self,
        id: Uuid,
        confirmations: i32,
        block_number: Option<i64>,
        block_hash: Option<&str>,
    ) -> DbResult<TransactionRow> {
        sqlx::query_as::<_, TransactionRow>(
            r#"
            UPDATE transactions
            SET confirmations = $2,
                block_number = COALESCE($3, block_number),
                block_hash = COALESCE($4, block_hash),
                status = CASE
                    WHEN $2 >= required_confirmations THEN 'completed'
                    WHEN $2 > 0 THEN 'confirming'
                    ELSE status
                END,
                confirmed_at = CASE
                    WHEN $2 >= required_confirmations AND confirmed_at IS NULL THEN NOW()
                    ELSE confirmed_at
                END,
                completed_at = CASE
                    WHEN $2 >= required_confirmations AND completed_at IS NULL THEN NOW()
                    ELSE completed_at
                END
            WHERE id = $1
            RETURNING *
            "#,
        )
        .bind(id)
        .bind(confirmations)
        .bind(block_number)
        .bind(block_hash)
        .fetch_optional(self.pool)
        .await?
        .ok_or_else(|| DbError::NotFound(format!("transaction {id}")))
    }

    pub async fn mark_failed(&self, id: Uuid, reason: &str) -> DbResult<TransactionRow> {
        sqlx::query_as::<_, TransactionRow>(
            r#"
            UPDATE transactions
            SET status = 'failed', failure_reason = $2, completed_at = NOW()
            WHERE id = $1
            RETURNING *
            "#,
        )
        .bind(id)
        .bind(reason)
        .fetch_optional(self.pool)
        .await?
        .ok_or_else(|| DbError::NotFound(format!("transaction {id}")))
    }
}
