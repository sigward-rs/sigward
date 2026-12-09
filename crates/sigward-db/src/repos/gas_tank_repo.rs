use chrono::{DateTime, Utc};
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use sigward_models::ChainId;
use sqlx::FromRow;
use uuid::Uuid;

use crate::{DbError, DbPool, DbResult};

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct GasTankFundingRow {
    pub id: Uuid,
    pub chain: String,
    pub fee_asset_id: String,
    pub source_address: String,
    pub target_address: String,
    pub deposit_address_id: Option<Uuid>,
    pub amount: Decimal,
    pub tx_hash: Option<String>,
    pub status: String,
    pub failure_reason: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub confirmed_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone)]
pub struct NewGasTankFunding {
    pub chain: ChainId,
    pub fee_asset_id: String,
    pub source_address: String,
    pub target_address: String,
    pub deposit_address_id: Option<Uuid>,
    pub amount: Decimal,
}

#[derive(Debug, Clone, Copy)]
pub struct GasTankRepo<'a> {
    pool: &'a DbPool,
}

impl<'a> GasTankRepo<'a> {
    pub fn new(pool: &'a DbPool) -> Self {
        Self { pool }
    }

    pub async fn create(&self, input: &NewGasTankFunding) -> DbResult<GasTankFundingRow> {
        let row = sqlx::query_as::<_, GasTankFundingRow>(
            r#"
            INSERT INTO gas_tank_fundings (
                chain, fee_asset_id, source_address, target_address, deposit_address_id, amount
            )
            VALUES ($1, $2, $3, $4, $5, $6)
            RETURNING *
            "#,
        )
        .bind(input.chain.as_str())
        .bind(&input.fee_asset_id)
        .bind(&input.source_address)
        .bind(&input.target_address)
        .bind(input.deposit_address_id)
        .bind(input.amount)
        .fetch_one(self.pool)
        .await?;
        Ok(row)
    }

    pub async fn get_active_for_target(
        &self,
        chain: ChainId,
        target_address: &str,
    ) -> DbResult<Option<GasTankFundingRow>> {
        let row = sqlx::query_as::<_, GasTankFundingRow>(
            r#"
            SELECT * FROM gas_tank_fundings
            WHERE chain = $1 AND target_address = $2 AND status IN ('pending', 'broadcasting')
            ORDER BY created_at DESC
            LIMIT 1
            "#,
        )
        .bind(chain.as_str())
        .bind(target_address)
        .fetch_optional(self.pool)
        .await?;
        Ok(row)
    }

    pub async fn mark_broadcast(&self, id: Uuid, tx_hash: &str) -> DbResult<GasTankFundingRow> {
        sqlx::query_as::<_, GasTankFundingRow>(
            "UPDATE gas_tank_fundings SET status = 'broadcasting', tx_hash = $2 WHERE id = $1 RETURNING *",
        )
        .bind(id)
        .bind(tx_hash)
        .fetch_optional(self.pool)
        .await?
        .ok_or_else(|| DbError::NotFound(format!("gas_tank_funding {id}")))
    }

    pub async fn mark_confirmed(&self, id: Uuid) -> DbResult<GasTankFundingRow> {
        sqlx::query_as::<_, GasTankFundingRow>(
            "UPDATE gas_tank_fundings SET status = 'confirmed', confirmed_at = NOW() WHERE id = $1 RETURNING *",
        )
        .bind(id)
        .fetch_optional(self.pool)
        .await?
        .ok_or_else(|| DbError::NotFound(format!("gas_tank_funding {id}")))
    }

    pub async fn mark_failed(&self, id: Uuid, reason: &str) -> DbResult<GasTankFundingRow> {
        sqlx::query_as::<_, GasTankFundingRow>(
            "UPDATE gas_tank_fundings SET status = 'failed', failure_reason = $2 WHERE id = $1 RETURNING *",
        )
        .bind(id)
        .bind(reason)
        .fetch_optional(self.pool)
        .await?
        .ok_or_else(|| DbError::NotFound(format!("gas_tank_funding {id}")))
    }

    pub async fn list_pending(&self, chain: ChainId) -> DbResult<Vec<GasTankFundingRow>> {
        let rows = sqlx::query_as::<_, GasTankFundingRow>(
            "SELECT * FROM gas_tank_fundings WHERE chain = $1 AND status IN ('pending', 'broadcasting') ORDER BY created_at ASC",
        )
        .bind(chain.as_str())
        .fetch_all(self.pool)
        .await?;
        Ok(rows)
    }
}
