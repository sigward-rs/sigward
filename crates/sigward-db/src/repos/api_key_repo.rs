use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sigward_models::ApiKeyRole;
use sqlx::FromRow;
use uuid::Uuid;

use crate::{DbError, DbPool, DbResult};

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct ApiKeyRow {
    pub id: Uuid,
    pub key_id: String,
    pub name: String,
    pub key_hash: String,
    pub hmac_secret_encrypted: Vec<u8>,
    pub hmac_secret_nonce: Vec<u8>,
    pub role: String,
    pub active: bool,
    pub last_used_at: Option<DateTime<Utc>>,
    pub expires_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct NewApiKey {
    pub key_id: String,
    pub name: String,
    pub key_hash: String,
    pub hmac_secret_encrypted: Vec<u8>,
    pub hmac_secret_nonce: Vec<u8>,
    pub role: ApiKeyRole,
    pub expires_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Copy)]
pub struct ApiKeyRepo<'a> {
    pool: &'a DbPool,
}

impl<'a> ApiKeyRepo<'a> {
    pub fn new(pool: &'a DbPool) -> Self {
        Self { pool }
    }

    pub async fn create(&self, input: &NewApiKey) -> DbResult<ApiKeyRow> {
        sqlx::query_as::<_, ApiKeyRow>(
            r#"
            INSERT INTO api_keys (
                key_id, name, key_hash, hmac_secret_encrypted, hmac_secret_nonce, role, expires_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7)
            RETURNING *
            "#,
        )
        .bind(&input.key_id)
        .bind(&input.name)
        .bind(&input.key_hash)
        .bind(&input.hmac_secret_encrypted)
        .bind(&input.hmac_secret_nonce)
        .bind(input.role.as_str())
        .bind(input.expires_at)
        .fetch_one(self.pool)
        .await
        .map_err(|e| DbError::from_sqlx_with_conflict(e, "api_keys"))
    }

    pub async fn get_by_key_id(&self, key_id: &str) -> DbResult<Option<ApiKeyRow>> {
        let row = sqlx::query_as::<_, ApiKeyRow>(
            "SELECT * FROM api_keys WHERE key_id = $1 AND active = TRUE",
        )
        .bind(key_id)
        .fetch_optional(self.pool)
        .await?;
        Ok(row)
    }

    pub async fn list(&self) -> DbResult<Vec<ApiKeyRow>> {
        let rows =
            sqlx::query_as::<_, ApiKeyRow>("SELECT * FROM api_keys ORDER BY created_at DESC")
                .fetch_all(self.pool)
                .await?;
        Ok(rows)
    }

    pub async fn touch_last_used(&self, key_id: &str) -> DbResult<()> {
        sqlx::query("UPDATE api_keys SET last_used_at = NOW() WHERE key_id = $1")
            .bind(key_id)
            .execute(self.pool)
            .await?;
        Ok(())
    }

    pub async fn set_active(&self, key_id: &str, active: bool) -> DbResult<ApiKeyRow> {
        sqlx::query_as::<_, ApiKeyRow>(
            "UPDATE api_keys SET active = $2 WHERE key_id = $1 RETURNING *",
        )
        .bind(key_id)
        .bind(active)
        .fetch_optional(self.pool)
        .await?
        .ok_or_else(|| DbError::NotFound(format!("api_key {key_id}")))
    }
}
