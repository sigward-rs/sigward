use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sigward_models::{AddressListKind, ChainFamily, ChainId};
use sqlx::FromRow;
use uuid::Uuid;

use crate::{DbError, DbPool, DbResult};

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct AddressListRow {
    pub id: Uuid,
    pub list_kind: String,
    pub chain: String,
    pub address: String,
    pub label: Option<String>,
    pub reason: Option<String>,
    pub source: Option<String>,
    pub created_by: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct NewAddressListEntry {
    pub list_kind: AddressListKind,
    pub chain: ChainId,
    pub address: String,
    pub label: Option<String>,
    pub reason: Option<String>,
    pub source: Option<String>,
    pub created_by: Option<String>,
}

#[derive(Debug, Clone, Copy)]
pub struct AddressListRepo<'a> {
    pool: &'a DbPool,
}

impl<'a> AddressListRepo<'a> {
    pub fn new(pool: &'a DbPool) -> Self {
        Self { pool }
    }

    fn normalize_address(chain: ChainId, address: &str) -> String {
        match chain.family() {
            ChainFamily::Evm => address.trim().to_ascii_lowercase(),
            _ => address.trim().to_string(),
        }
    }

    pub async fn add(&self, input: &NewAddressListEntry) -> DbResult<AddressListRow> {
        let addr = Self::normalize_address(input.chain, &input.address);
        sqlx::query_as::<_, AddressListRow>(
            r#"
            INSERT INTO address_lists (list_kind, chain, address, label, reason, source, created_by)
            VALUES ($1, $2, $3, $4, $5, $6, $7)
            RETURNING *
            "#,
        )
        .bind(input.list_kind.as_str())
        .bind(input.chain.as_str())
        .bind(&addr)
        .bind(&input.label)
        .bind(&input.reason)
        .bind(&input.source)
        .bind(&input.created_by)
        .fetch_one(self.pool)
        .await
        .map_err(|e| DbError::from_sqlx_with_conflict(e, "address_lists"))
    }

    pub async fn remove(&self, id: Uuid) -> DbResult<bool> {
        let res = sqlx::query("DELETE FROM address_lists WHERE id = $1")
            .bind(id)
            .execute(self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn list(
        &self,
        list_kind: Option<AddressListKind>,
        chain: Option<ChainId>,
    ) -> DbResult<Vec<AddressListRow>> {
        let rows = sqlx::query_as::<_, AddressListRow>(
            r#"
            SELECT * FROM address_lists
            WHERE ($1::text IS NULL OR list_kind = $1)
              AND ($2::text IS NULL OR chain = $2)
            ORDER BY created_at DESC
            "#,
        )
        .bind(list_kind.map(|k| k.as_str()))
        .bind(chain.map(|c| c.as_str()))
        .fetch_all(self.pool)
        .await?;
        Ok(rows)
    }

    pub async fn contains(
        &self,
        list_kind: AddressListKind,
        chain: ChainId,
        address: &str,
    ) -> DbResult<bool> {
        let addr = Self::normalize_address(chain, address);
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM address_lists WHERE list_kind = $1 AND chain = $2 AND address = $3)",
        )
        .bind(list_kind.as_str())
        .bind(chain.as_str())
        .bind(&addr)
        .fetch_one(self.pool)
        .await?;
        Ok(exists)
    }

    pub async fn is_blacklisted(&self, chain: ChainId, address: &str) -> DbResult<bool> {
        self.contains(AddressListKind::Blacklist, chain, address)
            .await
    }

    pub async fn is_whitelisted(&self, chain: ChainId, address: &str) -> DbResult<bool> {
        self.contains(AddressListKind::Whitelist, chain, address)
            .await
    }
}
