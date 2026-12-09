use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sigward_models::MasterSeedStatus;
use sqlx::FromRow;
use uuid::Uuid;

use crate::{DbError, DbPool, DbResult};

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct MasterSeedRow {
    pub id: Uuid,
    pub name: String,
    pub encrypted_seed: Vec<u8>,
    pub nonce: Vec<u8>,
    pub salt: Vec<u8>,
    pub seed_fingerprint: String,
    pub kdf_params: serde_json::Value,
    pub encryption_version: i32,
    pub status: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub rotated_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone)]
pub struct NewMasterSeed {
    pub name: String,
    pub encrypted_seed: Vec<u8>,
    pub nonce: Vec<u8>,
    pub salt: Vec<u8>,
    pub seed_fingerprint: String,
    pub kdf_params: serde_json::Value,
    pub encryption_version: i32,
}

#[derive(Debug, Clone, Copy)]
pub struct SeedRepo<'a> {
    pool: &'a DbPool,
}

impl<'a> SeedRepo<'a> {
    pub fn new(pool: &'a DbPool) -> Self {
        Self { pool }
    }

    pub async fn create(&self, input: &NewMasterSeed) -> DbResult<MasterSeedRow> {
        sqlx::query_as::<_, MasterSeedRow>(
            r#"
            INSERT INTO master_seeds (
                name, encrypted_seed, nonce, salt, seed_fingerprint, kdf_params, encryption_version
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7)
            RETURNING *
            "#,
        )
        .bind(&input.name)
        .bind(&input.encrypted_seed)
        .bind(&input.nonce)
        .bind(&input.salt)
        .bind(&input.seed_fingerprint)
        .bind(&input.kdf_params)
        .bind(input.encryption_version)
        .fetch_one(self.pool)
        .await
        .map_err(|e| DbError::from_sqlx_with_conflict(e, "master_seeds"))
    }

    pub async fn get_by_id(&self, id: Uuid) -> DbResult<Option<MasterSeedRow>> {
        let row = sqlx::query_as::<_, MasterSeedRow>("SELECT * FROM master_seeds WHERE id = $1")
            .bind(id)
            .fetch_optional(self.pool)
            .await?;
        Ok(row)
    }

    pub async fn get_active(&self) -> DbResult<Option<MasterSeedRow>> {
        let row = sqlx::query_as::<_, MasterSeedRow>(
            "SELECT * FROM master_seeds WHERE status = 'active' ORDER BY created_at DESC LIMIT 1",
        )
        .fetch_optional(self.pool)
        .await?;
        Ok(row)
    }

    pub async fn list(&self) -> DbResult<Vec<MasterSeedRow>> {
        let rows = sqlx::query_as::<_, MasterSeedRow>(
            "SELECT * FROM master_seeds ORDER BY created_at DESC",
        )
        .fetch_all(self.pool)
        .await?;
        Ok(rows)
    }

    pub async fn update_status(
        &self,
        id: Uuid,
        status: MasterSeedStatus,
    ) -> DbResult<MasterSeedRow> {
        let rotated_at = if matches!(
            status,
            MasterSeedStatus::Archived | MasterSeedStatus::Rotating
        ) {
            Some(Utc::now())
        } else {
            None
        };
        sqlx::query_as::<_, MasterSeedRow>(
            r#"
            UPDATE master_seeds
            SET status = $2, rotated_at = COALESCE($3, rotated_at)
            WHERE id = $1
            RETURNING *
            "#,
        )
        .bind(id)
        .bind(status.as_str())
        .bind(rotated_at)
        .fetch_optional(self.pool)
        .await?
        .ok_or_else(|| DbError::NotFound(format!("master_seed {id}")))
    }
}
