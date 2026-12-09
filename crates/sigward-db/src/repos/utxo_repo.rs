use chrono::{DateTime, Duration, Utc};
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use sigward_models::ChainId;
use sqlx::FromRow;
use uuid::Uuid;

use crate::{DbError, DbPool, DbResult};

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct UtxoRow {
    pub id: Uuid,
    pub chain: String,
    pub asset_id: String,
    pub account_id: Option<Uuid>,
    pub deposit_address_id: Option<Uuid>,
    pub tx_hash: String,
    pub vout: i32,
    pub address: String,
    pub derivation_path: String,
    pub script_pubkey: String,
    pub amount: Decimal,
    pub amount_satoshis: i64,
    pub confirmations: i32,
    pub block_height: Option<i64>,
    pub is_spent: bool,
    pub spent_by_tx_id: Option<Uuid>,
    pub locked_by_tx_id: Option<Uuid>,
    pub locked_until: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct UpsertUtxo {
    pub chain: ChainId,
    pub asset_id: String,
    pub account_id: Option<Uuid>,
    pub deposit_address_id: Option<Uuid>,
    pub tx_hash: String,
    pub vout: i32,
    pub address: String,
    pub derivation_path: String,
    pub script_pubkey: String,
    pub amount: Decimal,
    pub amount_satoshis: i64,
    pub confirmations: i32,
    pub block_height: Option<i64>,
}

#[derive(Debug, Clone, Copy)]
pub struct UtxoRepo<'a> {
    pool: &'a DbPool,
}

impl<'a> UtxoRepo<'a> {
    pub fn new(pool: &'a DbPool) -> Self {
        Self { pool }
    }

    pub async fn upsert(&self, input: &UpsertUtxo) -> DbResult<UtxoRow> {
        let row = sqlx::query_as::<_, UtxoRow>(
            r#"
            INSERT INTO utxos (
                chain, asset_id, account_id, deposit_address_id,
                tx_hash, vout, address, derivation_path, script_pubkey,
                amount, amount_satoshis, confirmations, block_height
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
            ON CONFLICT (chain, tx_hash, vout)
            DO UPDATE SET
                confirmations = GREATEST(utxos.confirmations, EXCLUDED.confirmations),
                block_height = COALESCE(EXCLUDED.block_height, utxos.block_height),
                script_pubkey = CASE WHEN utxos.script_pubkey = '' THEN EXCLUDED.script_pubkey ELSE utxos.script_pubkey END
            RETURNING *
            "#,
        )
        .bind(input.chain.as_str())
        .bind(&input.asset_id)
        .bind(input.account_id)
        .bind(input.deposit_address_id)
        .bind(&input.tx_hash)
        .bind(input.vout)
        .bind(&input.address)
        .bind(&input.derivation_path)
        .bind(&input.script_pubkey)
        .bind(input.amount)
        .bind(input.amount_satoshis)
        .bind(input.confirmations)
        .bind(input.block_height)
        .fetch_one(self.pool)
        .await?;
        Ok(row)
    }

    pub async fn list_unspent_for_chain(
        &self,
        chain: ChainId,
        min_confirmations: i32,
    ) -> DbResult<Vec<UtxoRow>> {
        let rows = sqlx::query_as::<_, UtxoRow>(
            r#"
            SELECT * FROM utxos
            WHERE chain = $1
              AND NOT is_spent
              AND confirmations >= $2
              AND (locked_until IS NULL OR locked_until < NOW())
            ORDER BY amount_satoshis DESC
            "#,
        )
        .bind(chain.as_str())
        .bind(min_confirmations)
        .fetch_all(self.pool)
        .await?;
        Ok(rows)
    }

    /// Atomically selects and locks spendable UTXOs using `FOR UPDATE SKIP LOCKED`
    /// until their sum covers at least `target_satoshis`.
    ///
    /// Returns `Ok(vec)` with the locked UTXOs, or `Err(DbError::InvalidData)` if
    /// available unlocked UTXOs cannot cover `target_satoshis` (rolling back the lock).
    pub async fn lock_unspent_for_tx(
        &self,
        chain: ChainId,
        tx_id: Uuid,
        target_satoshis: i64,
        min_confirmations: i32,
        lock_ttl: Duration,
    ) -> DbResult<Vec<UtxoRow>> {
        let mut db_tx = self.pool.begin().await?;

        let candidates = sqlx::query_as::<_, UtxoRow>(
            r#"
            SELECT * FROM utxos
            WHERE chain = $1
              AND NOT is_spent
              AND confirmations >= $2
              AND (locked_until IS NULL OR locked_until < NOW())
            ORDER BY amount_satoshis DESC
            FOR UPDATE SKIP LOCKED
            "#,
        )
        .bind(chain.as_str())
        .bind(min_confirmations)
        .fetch_all(&mut *db_tx)
        .await?;

        let mut selected = Vec::new();
        let mut total: i64 = 0;
        for utxo in candidates {
            total = total.saturating_add(utxo.amount_satoshis);
            selected.push(utxo);
            if total >= target_satoshis {
                break;
            }
        }

        if total < target_satoshis {
            db_tx.rollback().await?;
            return Err(DbError::InvalidData(format!(
                "insufficient unlocked UTXOs on {chain}: needed {target_satoshis} sats, available {total} sats"
            )));
        }

        let lock_until = Utc::now() + lock_ttl;
        let ids: Vec<Uuid> = selected.iter().map(|u| u.id).collect();
        let locked = sqlx::query_as::<_, UtxoRow>(
            r#"
            UPDATE utxos
            SET locked_by_tx_id = $1, locked_until = $2
            WHERE id = ANY($3)
            RETURNING *
            "#,
        )
        .bind(tx_id)
        .bind(lock_until)
        .bind(&ids)
        .fetch_all(&mut *db_tx)
        .await?;

        db_tx.commit().await?;
        Ok(locked)
    }

    pub async fn release_locks_for_tx(&self, tx_id: Uuid) -> DbResult<u64> {
        let res = sqlx::query(
            "UPDATE utxos SET locked_by_tx_id = NULL, locked_until = NULL WHERE locked_by_tx_id = $1 AND NOT is_spent",
        )
        .bind(tx_id)
        .execute(self.pool)
        .await?;
        Ok(res.rows_affected())
    }

    pub async fn release_expired_locks(&self) -> DbResult<u64> {
        let res = sqlx::query(
            "UPDATE utxos SET locked_by_tx_id = NULL, locked_until = NULL WHERE NOT is_spent AND locked_until IS NOT NULL AND locked_until < NOW()",
        )
        .execute(self.pool)
        .await?;
        Ok(res.rows_affected())
    }

    pub async fn mark_spent_by_tx(&self, tx_id: Uuid) -> DbResult<u64> {
        let res = sqlx::query(
            r#"
            UPDATE utxos
            SET is_spent = TRUE, spent_by_tx_id = $1, locked_by_tx_id = NULL, locked_until = NULL
            WHERE locked_by_tx_id = $1
            "#,
        )
        .bind(tx_id)
        .execute(self.pool)
        .await?;
        Ok(res.rows_affected())
    }
}
