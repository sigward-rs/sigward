use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sigward_models::ChainId;
use sqlx::FromRow;

use crate::{DbPool, DbResult};

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct ChainSyncCursorRow {
    pub chain: String,
    pub last_block_height: i64,
    pub last_block_hash: Option<String>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy)]
pub struct CursorRepo<'a> {
    pool: &'a DbPool,
}

impl<'a> CursorRepo<'a> {
    pub fn new(pool: &'a DbPool) -> Self {
        Self { pool }
    }

    pub async fn get(&self, chain: ChainId) -> DbResult<Option<ChainSyncCursorRow>> {
        let row = sqlx::query_as::<_, ChainSyncCursorRow>(
            "SELECT * FROM chain_sync_cursors WHERE chain = $1",
        )
        .bind(chain.as_str())
        .fetch_optional(self.pool)
        .await?;
        Ok(row)
    }

    pub async fn upsert(
        &self,
        chain: ChainId,
        last_block_height: i64,
        last_block_hash: Option<&str>,
    ) -> DbResult<ChainSyncCursorRow> {
        let row = sqlx::query_as::<_, ChainSyncCursorRow>(
            r#"
            INSERT INTO chain_sync_cursors (chain, last_block_height, last_block_hash)
            VALUES ($1, $2, $3)
            ON CONFLICT (chain)
            DO UPDATE SET
                last_block_height = EXCLUDED.last_block_height,
                last_block_hash = EXCLUDED.last_block_hash
            RETURNING *
            "#,
        )
        .bind(chain.as_str())
        .bind(last_block_height)
        .bind(last_block_hash)
        .fetch_one(self.pool)
        .await?;
        Ok(row)
    }

    pub async fn list_all(&self) -> DbResult<Vec<ChainSyncCursorRow>> {
        let rows = sqlx::query_as::<_, ChainSyncCursorRow>(
            "SELECT * FROM chain_sync_cursors ORDER BY chain ASC",
        )
        .fetch_all(self.pool)
        .await?;
        Ok(rows)
    }
}
