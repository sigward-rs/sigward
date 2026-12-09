use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sigward_models::SignatureAlgorithm;
use sqlx::FromRow;
use uuid::Uuid;

use crate::{DbError, DbPool, DbResult};

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct WebhookEndpointRow {
    pub id: Uuid,
    pub name: String,
    pub url: String,
    pub secret: String,
    pub sig_alg: String,
    pub events: Vec<String>,
    pub active: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct NewWebhookEndpoint {
    pub name: String,
    pub url: String,
    pub secret: String,
    pub sig_alg: SignatureAlgorithm,
    pub events: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct WebhookDeliveryRow {
    pub id: Uuid,
    pub event_id: String,
    pub endpoint_id: Uuid,
    pub event_type: String,
    pub payload: serde_json::Value,
    pub status: String,
    pub attempts: i32,
    pub max_attempts: i32,
    pub http_status: Option<i32>,
    pub last_error: Option<String>,
    pub last_attempt_at: Option<DateTime<Utc>>,
    pub next_attempt_at: DateTime<Utc>,
    pub delivered_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct NewWebhookDelivery {
    pub event_id: String,
    pub endpoint_id: Uuid,
    pub event_type: String,
    pub payload: serde_json::Value,
    pub max_attempts: i32,
}

#[derive(Debug, Clone, Copy)]
pub struct WebhookRepo<'a> {
    pool: &'a DbPool,
}

impl<'a> WebhookRepo<'a> {
    pub fn new(pool: &'a DbPool) -> Self {
        Self { pool }
    }

    pub async fn create_endpoint(
        &self,
        input: &NewWebhookEndpoint,
    ) -> DbResult<WebhookEndpointRow> {
        let row = sqlx::query_as::<_, WebhookEndpointRow>(
            r#"
            INSERT INTO webhook_endpoints (name, url, secret, sig_alg, events)
            VALUES ($1, $2, $3, $4, $5)
            RETURNING *
            "#,
        )
        .bind(&input.name)
        .bind(&input.url)
        .bind(&input.secret)
        .bind(input.sig_alg.as_str())
        .bind(&input.events)
        .fetch_one(self.pool)
        .await?;
        Ok(row)
    }

    pub async fn list_endpoints(&self) -> DbResult<Vec<WebhookEndpointRow>> {
        let rows = sqlx::query_as::<_, WebhookEndpointRow>(
            "SELECT * FROM webhook_endpoints ORDER BY created_at DESC",
        )
        .fetch_all(self.pool)
        .await?;
        Ok(rows)
    }

    pub async fn list_active_endpoints_for_event(
        &self,
        event_type: &str,
    ) -> DbResult<Vec<WebhookEndpointRow>> {
        let rows = sqlx::query_as::<_, WebhookEndpointRow>(
            r#"
            SELECT * FROM webhook_endpoints
            WHERE active = TRUE AND ($1 = ANY(events) OR '*' = ANY(events))
            ORDER BY created_at ASC
            "#,
        )
        .bind(event_type)
        .fetch_all(self.pool)
        .await?;
        Ok(rows)
    }

    pub async fn set_endpoint_active(&self, id: Uuid, active: bool) -> DbResult<WebhookEndpointRow> {
        sqlx::query_as::<_, WebhookEndpointRow>(
            "UPDATE webhook_endpoints SET active = $2 WHERE id = $1 RETURNING *",
        )
        .bind(id)
        .bind(active)
        .fetch_optional(self.pool)
        .await?
        .ok_or_else(|| DbError::NotFound(format!("webhook_endpoint {id}")))
    }

    /// Idempotently enqueues a webhook delivery keyed by unique `event_id`.
    /// Returns `Ok(None)` if an event with the same `event_id` was already enqueued.
    pub async fn enqueue_delivery(
        &self,
        input: &NewWebhookDelivery,
    ) -> DbResult<Option<WebhookDeliveryRow>> {
        let row = sqlx::query_as::<_, WebhookDeliveryRow>(
            r#"
            INSERT INTO webhook_deliveries (event_id, endpoint_id, event_type, payload, max_attempts)
            VALUES ($1, $2, $3, $4, $5)
            ON CONFLICT (event_id) DO NOTHING
            RETURNING *
            "#,
        )
        .bind(&input.event_id)
        .bind(input.endpoint_id)
        .bind(&input.event_type)
        .bind(&input.payload)
        .bind(input.max_attempts)
        .fetch_optional(self.pool)
        .await?;
        Ok(row)
    }

    /// Atomically claims due pending deliveries for dispatch using `FOR UPDATE SKIP LOCKED`.
    pub async fn claim_due_deliveries(&self, limit: i64) -> DbResult<Vec<WebhookDeliveryRow>> {
        let rows = sqlx::query_as::<_, WebhookDeliveryRow>(
            r#"
            SELECT * FROM webhook_deliveries
            WHERE status = 'pending' AND next_attempt_at <= NOW()
            ORDER BY next_attempt_at ASC
            LIMIT $1
            FOR UPDATE SKIP LOCKED
            "#,
        )
        .bind(limit)
        .fetch_all(self.pool)
        .await?;
        Ok(rows)
    }

    pub async fn mark_delivered(
        &self,
        id: Uuid,
        http_status: i32,
    ) -> DbResult<WebhookDeliveryRow> {
        sqlx::query_as::<_, WebhookDeliveryRow>(
            r#"
            UPDATE webhook_deliveries
            SET status = 'delivered',
                attempts = attempts + 1,
                http_status = $2,
                last_error = NULL,
                last_attempt_at = NOW(),
                delivered_at = NOW()
            WHERE id = $1
            RETURNING *
            "#,
        )
        .bind(id)
        .bind(http_status)
        .fetch_optional(self.pool)
        .await?
        .ok_or_else(|| DbError::NotFound(format!("webhook_delivery {id}")))
    }

    pub async fn mark_attempt_failed(
        &self,
        id: Uuid,
        http_status: Option<i32>,
        error: &str,
        next_attempt_at: Option<DateTime<Utc>>,
    ) -> DbResult<WebhookDeliveryRow> {
        sqlx::query_as::<_, WebhookDeliveryRow>(
            r#"
            UPDATE webhook_deliveries
            SET attempts = attempts + 1,
                http_status = COALESCE($2, http_status),
                last_error = $3,
                last_attempt_at = NOW(),
                status = CASE
                    WHEN attempts + 1 >= max_attempts OR $4 IS NULL THEN 'failed'
                    ELSE 'pending'
                END,
                next_attempt_at = COALESCE($4, next_attempt_at)
            WHERE id = $1
            RETURNING *
            "#,
        )
        .bind(id)
        .bind(http_status)
        .bind(error)
        .bind(next_attempt_at)
        .fetch_optional(self.pool)
        .await?
        .ok_or_else(|| DbError::NotFound(format!("webhook_delivery {id}")))
    }
}
