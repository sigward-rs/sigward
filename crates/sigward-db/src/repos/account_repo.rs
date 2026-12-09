use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sigward_models::{AccountStatus, AccountType};
use sqlx::FromRow;
use uuid::Uuid;

use crate::{DbError, DbPool, DbResult};

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct AccountRow {
    pub id: Uuid,
    pub external_id: Option<String>,
    pub name: String,
    pub account_type: String,
    pub master_seed_id: Uuid,
    pub account_index: i32,
    pub is_hidden: bool,
    pub status: String,
    pub metadata: serde_json::Value,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct NewAccount {
    pub external_id: Option<String>,
    pub name: String,
    pub account_type: AccountType,
    pub master_seed_id: Uuid,
    pub account_index: i32,
    pub is_hidden: bool,
    pub metadata: serde_json::Value,
}

#[derive(Debug, Clone, Copy)]
pub struct AccountRepo<'a> {
    pool: &'a DbPool,
}

impl<'a> AccountRepo<'a> {
    pub fn new(pool: &'a DbPool) -> Self {
        Self { pool }
    }

    pub async fn create(&self, input: &NewAccount) -> DbResult<AccountRow> {
        sqlx::query_as::<_, AccountRow>(
            r#"
            INSERT INTO accounts (
                external_id, name, account_type, master_seed_id, account_index, is_hidden, metadata
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7)
            RETURNING *
            "#,
        )
        .bind(&input.external_id)
        .bind(&input.name)
        .bind(input.account_type.as_str())
        .bind(input.master_seed_id)
        .bind(input.account_index)
        .bind(input.is_hidden)
        .bind(&input.metadata)
        .fetch_one(self.pool)
        .await
        .map_err(|e| DbError::from_sqlx_with_conflict(e, "accounts"))
    }

    pub async fn get_by_id(&self, id: Uuid) -> DbResult<Option<AccountRow>> {
        let row = sqlx::query_as::<_, AccountRow>("SELECT * FROM accounts WHERE id = $1")
            .bind(id)
            .fetch_optional(self.pool)
            .await?;
        Ok(row)
    }

    pub async fn get_by_external_id(&self, external_id: &str) -> DbResult<Option<AccountRow>> {
        let row =
            sqlx::query_as::<_, AccountRow>("SELECT * FROM accounts WHERE external_id = $1")
                .bind(external_id)
                .fetch_optional(self.pool)
                .await?;
        Ok(row)
    }

    pub async fn find_default_by_type(&self, account_type: AccountType) -> DbResult<Option<AccountRow>> {
        let row = sqlx::query_as::<_, AccountRow>(
            "SELECT * FROM accounts WHERE account_type = $1 AND status = 'active' ORDER BY account_index ASC LIMIT 1",
        )
        .bind(account_type.as_str())
        .fetch_optional(self.pool)
        .await?;
        Ok(row)
    }

    pub async fn list(&self, limit: i64, offset: i64) -> DbResult<Vec<AccountRow>> {
        let rows = sqlx::query_as::<_, AccountRow>(
            "SELECT * FROM accounts ORDER BY created_at ASC LIMIT $1 OFFSET $2",
        )
        .bind(limit)
        .bind(offset)
        .fetch_all(self.pool)
        .await?;
        Ok(rows)
    }

    pub async fn next_account_index(&self, master_seed_id: Uuid) -> DbResult<i32> {
        let next: i32 = sqlx::query_scalar(
            "SELECT COALESCE(MAX(account_index) + 1, 0) FROM accounts WHERE master_seed_id = $1",
        )
        .bind(master_seed_id)
        .fetch_one(self.pool)
        .await?;
        Ok(next)
    }

    pub async fn update_status(&self, id: Uuid, status: AccountStatus) -> DbResult<AccountRow> {
        sqlx::query_as::<_, AccountRow>(
            "UPDATE accounts SET status = $2 WHERE id = $1 RETURNING *",
        )
        .bind(id)
        .bind(status.as_str())
        .fetch_optional(self.pool)
        .await?
        .ok_or_else(|| DbError::NotFound(format!("account {id}")))
    }
}
