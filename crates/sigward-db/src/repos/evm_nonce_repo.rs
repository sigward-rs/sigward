use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sigward_models::ChainId;
use sqlx::FromRow;

use crate::{DbPool, DbResult};

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct EvmNonceRow {
    pub chain: String,
    pub address: String,
    pub next_nonce: i64,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy)]
pub struct EvmNonceRepo<'a> {
    pool: &'a DbPool,
}

impl<'a> EvmNonceRepo<'a> {
    pub fn new(pool: &'a DbPool) -> Self {
        Self { pool }
    }

    /// Atomically reserves the next nonce for `(chain, address)` using a row-level
    /// `FOR UPDATE` lock.
    ///
    /// `on_chain_pending_nonce` acts as a lower bound so concurrent external sends or
    /// fresh cold starts never reuse an already-mined nonce.
    pub async fn reserve_next_nonce(
        &self,
        chain: ChainId,
        address: &str,
        on_chain_pending_nonce: u64,
    ) -> DbResult<u64> {
        let normalized = address.trim().to_ascii_lowercase();
        let floor = i64::try_from(on_chain_pending_nonce).unwrap_or(i64::MAX);

        let mut db_tx = self.pool.begin().await?;

        sqlx::query(
            r#"
            INSERT INTO evm_nonces (chain, address, next_nonce)
            VALUES ($1, $2, $3)
            ON CONFLICT (chain, address) DO NOTHING
            "#,
        )
        .bind(chain.as_str())
        .bind(&normalized)
        .bind(floor)
        .execute(&mut *db_tx)
        .await?;

        let current: i64 = sqlx::query_scalar(
            "SELECT next_nonce FROM evm_nonces WHERE chain = $1 AND address = $2 FOR UPDATE",
        )
        .bind(chain.as_str())
        .bind(&normalized)
        .fetch_one(&mut *db_tx)
        .await?;

        let allocated = current.max(floor);

        sqlx::query(
            "UPDATE evm_nonces SET next_nonce = $3 WHERE chain = $1 AND address = $2",
        )
        .bind(chain.as_str())
        .bind(&normalized)
        .bind(allocated + 1)
        .execute(&mut *db_tx)
        .await?;

        db_tx.commit().await?;
        Ok(allocated as u64)
    }

    /// Advances the stored nonce floor if on-chain state has moved ahead.
    pub async fn sync_nonce_floor(
        &self,
        chain: ChainId,
        address: &str,
        on_chain_nonce: u64,
    ) -> DbResult<EvmNonceRow> {
        let normalized = address.trim().to_ascii_lowercase();
        let floor = i64::try_from(on_chain_nonce).unwrap_or(i64::MAX);
        let row = sqlx::query_as::<_, EvmNonceRow>(
            r#"
            INSERT INTO evm_nonces (chain, address, next_nonce)
            VALUES ($1, $2, $3)
            ON CONFLICT (chain, address)
            DO UPDATE SET next_nonce = GREATEST(evm_nonces.next_nonce, EXCLUDED.next_nonce)
            RETURNING *
            "#,
        )
        .bind(chain.as_str())
        .bind(&normalized)
        .bind(floor)
        .fetch_one(self.pool)
        .await?;
        Ok(row)
    }

    pub async fn get(&self, chain: ChainId, address: &str) -> DbResult<Option<EvmNonceRow>> {
        let normalized = address.trim().to_ascii_lowercase();
        let row = sqlx::query_as::<_, EvmNonceRow>(
            "SELECT * FROM evm_nonces WHERE chain = $1 AND address = $2",
        )
        .bind(chain.as_str())
        .bind(&normalized)
        .fetch_optional(self.pool)
        .await?;
        Ok(row)
    }
}
