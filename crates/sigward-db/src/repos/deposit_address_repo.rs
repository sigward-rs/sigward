use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sigward_models::{AddressStrategy, ChainId};
use sqlx::FromRow;
use uuid::Uuid;

use crate::{DbError, DbPool, DbResult};

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct DepositAddressRow {
    pub id: Uuid,
    pub account_id: Uuid,
    pub chain: String,
    pub asset_id: String,
    pub external_user_id: Option<String>,
    pub address: String,
    pub memo_tag: Option<String>,
    pub derivation_path: String,
    pub derivation_index: i32,
    pub address_strategy: String,
    pub callback_url: Option<String>,
    pub label: Option<String>,
    pub is_used: bool,
    pub status: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct NewDepositAddress {
    pub account_id: Uuid,
    pub chain: ChainId,
    pub asset_id: String,
    pub external_user_id: Option<String>,
    pub address: String,
    pub memo_tag: Option<String>,
    pub derivation_path: String,
    pub derivation_index: i32,
    pub address_strategy: AddressStrategy,
    pub callback_url: Option<String>,
    pub label: Option<String>,
}

#[derive(Debug, Clone, Copy)]
pub struct DepositAddressRepo<'a> {
    pool: &'a DbPool,
}

impl<'a> DepositAddressRepo<'a> {
    pub fn new(pool: &'a DbPool) -> Self {
        Self { pool }
    }

    pub async fn create(&self, input: &NewDepositAddress) -> DbResult<DepositAddressRow> {
        sqlx::query_as::<_, DepositAddressRow>(
            r#"
            INSERT INTO deposit_addresses (
                account_id, chain, asset_id, external_user_id, address, memo_tag,
                derivation_path, derivation_index, address_strategy, callback_url, label
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
            RETURNING *
            "#,
        )
        .bind(input.account_id)
        .bind(input.chain.as_str())
        .bind(&input.asset_id)
        .bind(&input.external_user_id)
        .bind(&input.address)
        .bind(&input.memo_tag)
        .bind(&input.derivation_path)
        .bind(input.derivation_index)
        .bind(input.address_strategy.as_str())
        .bind(&input.callback_url)
        .bind(&input.label)
        .fetch_one(self.pool)
        .await
        .map_err(|e| DbError::from_sqlx_with_conflict(e, "deposit_addresses"))
    }

    pub async fn get_by_id(&self, id: Uuid) -> DbResult<Option<DepositAddressRow>> {
        let row = sqlx::query_as::<_, DepositAddressRow>(
            "SELECT * FROM deposit_addresses WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(self.pool)
        .await?;
        Ok(row)
    }

    pub async fn find_by_address(
        &self,
        chain: ChainId,
        address: &str,
    ) -> DbResult<Option<DepositAddressRow>> {
        let row = sqlx::query_as::<_, DepositAddressRow>(
            "SELECT * FROM deposit_addresses WHERE chain = $1 AND address = $2 AND memo_tag IS NULL LIMIT 1",
        )
        .bind(chain.as_str())
        .bind(address)
        .fetch_optional(self.pool)
        .await?;
        Ok(row)
    }

    pub async fn find_by_address_and_tag(
        &self,
        chain: ChainId,
        address: &str,
        memo_tag: Option<&str>,
    ) -> DbResult<Option<DepositAddressRow>> {
        let row = match memo_tag {
            Some(tag) => {
                sqlx::query_as::<_, DepositAddressRow>(
                    "SELECT * FROM deposit_addresses WHERE chain = $1 AND address = $2 AND memo_tag = $3 LIMIT 1",
                )
                .bind(chain.as_str())
                .bind(address)
                .bind(tag)
                .fetch_optional(self.pool)
                .await?
            }
            None => self.find_by_address(chain, address).await?,
        };
        Ok(row)
    }

    pub async fn find_for_user(
        &self,
        external_user_id: &str,
        asset_id: &str,
    ) -> DbResult<Option<DepositAddressRow>> {
        let row = sqlx::query_as::<_, DepositAddressRow>(
            r#"
            SELECT * FROM deposit_addresses
            WHERE external_user_id = $1 AND asset_id = $2 AND status = 'active'
            ORDER BY created_at DESC
            LIMIT 1
            "#,
        )
        .bind(external_user_id)
        .bind(asset_id)
        .fetch_optional(self.pool)
        .await?;
        Ok(row)
    }

    pub async fn list_active_by_chain(&self, chain: ChainId) -> DbResult<Vec<DepositAddressRow>> {
        let rows = sqlx::query_as::<_, DepositAddressRow>(
            "SELECT * FROM deposit_addresses WHERE chain = $1 AND status = 'active' ORDER BY created_at ASC",
        )
        .bind(chain.as_str())
        .fetch_all(self.pool)
        .await?;
        Ok(rows)
    }

    pub async fn next_derivation_index(
        &self,
        account_id: Uuid,
        chain: ChainId,
    ) -> DbResult<i32> {
        let next: i32 = sqlx::query_scalar(
            r#"
            SELECT COALESCE(MAX(derivation_index) + 1, 0)
            FROM deposit_addresses
            WHERE account_id = $1 AND chain = $2
            "#,
        )
        .bind(account_id)
        .bind(chain.as_str())
        .fetch_one(self.pool)
        .await?;
        Ok(next)
    }

    pub async fn mark_used(&self, id: Uuid) -> DbResult<()> {
        sqlx::query("UPDATE deposit_addresses SET is_used = TRUE WHERE id = $1")
            .bind(id)
            .execute(self.pool)
            .await?;
        Ok(())
    }

    /// Atomically allocates the next monotonic destination tag for a shared omnibus address
    /// (e.g. TON / XRPL) via `destination_tag_sequences`.
    pub async fn allocate_destination_tag(
        &self,
        chain: ChainId,
        omnibus_address: &str,
        initial_tag: i64,
    ) -> DbResult<i64> {
        let allocated: i64 = sqlx::query_scalar(
            r#"
            INSERT INTO destination_tag_sequences (chain, address, next_tag)
            VALUES ($1, $2, $3 + 1)
            ON CONFLICT (chain, address)
            DO UPDATE SET next_tag = destination_tag_sequences.next_tag + 1
            RETURNING next_tag - 1
            "#,
        )
        .bind(chain.as_str())
        .bind(omnibus_address)
        .bind(initial_tag)
        .fetch_one(self.pool)
        .await?;
        Ok(allocated)
    }
}
