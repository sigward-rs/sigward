//! Reliable, DB-backed HMAC webhook dispatcher for Sigward custody events.
//!
//! Fixes legacy reliability bugs:
//! - Single delivery row per `(endpoint, event_id)` updated in-place across retries (never double-inserted).
//! - Stable `X-Custody-Event-Id` UUID across all retry attempts for consumer idempotency.
//! - Canonical `X-Custody-Signature` (`sha256=<hex>` or `sha512=<hex>`) computed over `"{timestamp}.{raw_body}"`.
//! - Complete canonical payload on every lifecycle state (`confirming`, `confirmed`, `completed`, `failed`).
//! - Exponential backoff with symmetric jitter and dead-lettering after `max_attempts`.

use std::collections::HashMap;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use reqwest::Client;
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use sigward_db::{
    Database, DbPool, DbResult, NewWebhookDelivery, WebhookDeliveryRow, WebhookEndpointRow,
};
use sigward_models::{ChainId, SignatureAlgorithm, SigwardError, SigwardResult};
use uuid::Uuid;

/// Header carrying the canonical event name (e.g. `deposit.confirmed`).
pub const HEADER_CUSTODY_EVENT: &str = "X-Custody-Event";
/// Header carrying the stable event UUID for receiver idempotency across retries.
pub const HEADER_CUSTODY_EVENT_ID: &str = "X-Custody-Event-Id";
/// Header carrying the Unix epoch timestamp (seconds) included in the HMAC preimage.
pub const HEADER_CUSTODY_TIMESTAMP: &str = "X-Custody-Timestamp";
/// Header carrying `sha256=<hex>` or `sha512=<hex>` computed over `"{timestamp}.{raw_body}"`.
pub const HEADER_CUSTODY_SIGNATURE: &str = "X-Custody-Signature";

type HmacSha256 = Hmac<Sha256>;
type HmacSha512 = Hmac<Sha512>;

/// Canonical custody webhook event types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum WebhookEventType {
    #[serde(rename = "deposit.confirming")]
    DepositConfirming,
    #[serde(rename = "deposit.confirmed")]
    DepositConfirmed,
    #[serde(rename = "withdrawal.confirming")]
    WithdrawalConfirming,
    #[serde(rename = "withdrawal.completed")]
    WithdrawalCompleted,
    #[serde(rename = "withdrawal.failed")]
    WithdrawalFailed,
}

impl WebhookEventType {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::DepositConfirming => "deposit.confirming",
            Self::DepositConfirmed => "deposit.confirmed",
            Self::WithdrawalConfirming => "withdrawal.confirming",
            Self::WithdrawalCompleted => "withdrawal.completed",
            Self::WithdrawalFailed => "withdrawal.failed",
        }
    }

    pub const fn canonical_status(&self) -> &'static str {
        match self {
            Self::DepositConfirming | Self::WithdrawalConfirming => "confirming",
            Self::DepositConfirmed => "confirmed",
            Self::WithdrawalCompleted => "completed",
            Self::WithdrawalFailed => "failed",
        }
    }
}

impl std::fmt::Display for WebhookEventType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Complete canonical webhook payload delivered to Custody Gateway consumers (including Phoenix).
///
/// Every lifecycle event (`deposit.confirming`, `deposit.confirmed`, `withdrawal.confirming`,
/// `withdrawal.completed`, `withdrawal.failed`) ALWAYS populates all canonical fields —
/// never dropping `to_address`, `amount`, `asset_id`, `memo_tag`, or `tx_hash`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustodyWebhookPayload {
    pub event_id: String,
    pub event_type: String,
    pub status: String,
    pub asset_id: String,
    pub chain: ChainId,
    pub to_address: String,
    pub memo_tag: Option<String>,
    #[serde(with = "rust_decimal::serde::str")]
    pub amount: Decimal,
    pub tx_hash: String,
    pub confirmations: u32,
    pub required_confirmations: u32,
    pub timestamp: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transaction_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_height: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_reason: Option<String>,
}

/// Input parameters for creating a canonical custody webhook event across subscribed endpoints.
#[derive(Debug, Clone)]
pub struct CustodyWebhookEvent {
    pub event_type: WebhookEventType,
    pub asset_id: String,
    pub chain: ChainId,
    pub to_address: String,
    pub memo_tag: Option<String>,
    pub amount: Decimal,
    pub tx_hash: String,
    pub confirmations: u32,
    pub required_confirmations: u32,
    pub timestamp: DateTime<Utc>,
    pub transaction_id: Option<Uuid>,
    pub external_id: Option<String>,
    pub from_address: Option<String>,
    pub block_height: Option<u64>,
    pub failure_reason: Option<String>,
    /// Logical deduplication key (e.g. `deposit:ethereum:0xabc:USDT_ETH:0x123:confirmed`).
    /// Combined deterministically with each endpoint's UUID to derive a stable, unique `event_id`.
    pub dedup_key: Option<String>,
}

impl CustodyWebhookEvent {
    /// Builds the complete [`CustodyWebhookPayload`] bound to a specific `event_id`.
    pub fn to_payload(&self, event_id: String) -> CustodyWebhookPayload {
        CustodyWebhookPayload {
            event_id,
            event_type: self.event_type.as_str().to_string(),
            status: self.event_type.canonical_status().to_string(),
            asset_id: self.asset_id.clone(),
            chain: self.chain,
            to_address: self.to_address.clone(),
            memo_tag: self.memo_tag.clone(),
            amount: self.amount,
            tx_hash: self.tx_hash.clone(),
            confirmations: self.confirmations,
            required_confirmations: self.required_confirmations,
            timestamp: self.timestamp,
            transaction_id: self.transaction_id,
            external_id: self.external_id.clone(),
            from_address: self.from_address.clone(),
            block_height: self.block_height,
            failure_reason: self.failure_reason.clone(),
        }
    }
}

/// Configuration for [`WebhookDispatcher`] retry, backoff, timeout, and batching behavior.
#[derive(Debug, Clone)]
pub struct WebhookConfig {
    pub request_timeout: Duration,
    pub max_attempts: i32,
    pub base_backoff: Duration,
    pub max_backoff: Duration,
    /// Symmetric jitter fraction in `[0.0, 0.5]` (e.g. `0.2` => ±20%).
    pub jitter_ratio: f64,
    pub batch_size: i64,
}

impl Default for WebhookConfig {
    fn default() -> Self {
        Self {
            request_timeout: Duration::from_secs(15),
            max_attempts: 8,
            base_backoff: Duration::from_secs(10),
            max_backoff: Duration::from_secs(3600),
            jitter_ratio: 0.2,
            batch_size: 50,
        }
    }
}

/// Summary counts returned by a single [`WebhookDispatcher::dispatch_due`] batch.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DispatchBatchReport {
    pub claimed: usize,
    pub delivered: usize,
    pub rescheduled: usize,
    pub dead_lettered: usize,
}

/// Computes the canonical `X-Custody-Signature` header value (`sha256=<hex>` or `sha512=<hex>`)
/// over `"{timestamp}.{raw_body}"`.
pub fn compute_webhook_signature(
    algorithm: SignatureAlgorithm,
    secret: &str,
    timestamp: i64,
    raw_body: &str,
) -> String {
    let preimage = format!("{timestamp}.{raw_body}");
    match algorithm {
        SignatureAlgorithm::HmacSha256 => {
            let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
                .expect("HMAC-SHA256 accepts keys of any length");
            mac.update(preimage.as_bytes());
            format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
        }
        SignatureAlgorithm::HmacSha512 => {
            let mut mac = HmacSha512::new_from_slice(secret.as_bytes())
                .expect("HMAC-SHA512 accepts keys of any length");
            mac.update(preimage.as_bytes());
            format!("sha512={}", hex::encode(mac.finalize().into_bytes()))
        }
    }
}

/// Verifies a received `X-Custody-Signature` header in constant time.
pub fn verify_webhook_signature(
    algorithm: SignatureAlgorithm,
    secret: &str,
    timestamp: i64,
    raw_body: &str,
    signature_header: &str,
) -> bool {
    let expected_prefix = match algorithm {
        SignatureAlgorithm::HmacSha256 => "sha256=",
        SignatureAlgorithm::HmacSha512 => "sha512=",
    };
    let Some(sig_hex) = signature_header.trim().strip_prefix(expected_prefix) else {
        return false;
    };
    let Ok(provided_bytes) = hex::decode(sig_hex) else {
        return false;
    };
    let preimage = format!("{timestamp}.{raw_body}");
    match algorithm {
        SignatureAlgorithm::HmacSha256 => {
            let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
                .expect("HMAC-SHA256 accepts keys of any length");
            mac.update(preimage.as_bytes());
            mac.verify_slice(&provided_bytes).is_ok()
        }
        SignatureAlgorithm::HmacSha512 => {
            let mut mac = HmacSha512::new_from_slice(secret.as_bytes())
                .expect("HMAC-SHA512 accepts keys of any length");
            mac.update(preimage.as_bytes());
            mac.verify_slice(&provided_bytes).is_ok()
        }
    }
}

/// Derives a deterministic RFC-4122 UUID string for `(endpoint_id, dedup_key)` so
/// re-enqueuing the same logical event for the same endpoint is idempotent while
/// distinct endpoints each get their own unique `event_id`.
pub fn deterministic_event_uuid(endpoint_id: Uuid, dedup_key: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"sigward:webhook:event:v1:");
    hasher.update(endpoint_id.as_bytes());
    hasher.update(b":");
    hasher.update(dedup_key.as_bytes());
    let digest = hasher.finalize();

    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    // Set RFC 4122 version 5 & variant bits so it is a strictly valid UUID.
    bytes[6] = (bytes[6] & 0x0f) | 0x50;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Uuid::from_bytes(bytes).to_string()
}

/// Computes bounded exponential backoff with symmetric jitter.
///
/// - `failed_attempts`: 1-based count of failed attempts (1 => `base`, 2 => `2 * base`, 3 => `4 * base`, ...).
/// - `jitter_unit`: value in `[-1.0, 1.0]` scaling `±jitter_ratio` (pass `0.0` for unjittered delay).
pub fn compute_backoff_delay(
    failed_attempts: i32,
    base: Duration,
    max: Duration,
    jitter_ratio: f64,
    jitter_unit: f64,
) -> Duration {
    let exp = u32::try_from(failed_attempts.saturating_sub(1).max(0))
        .unwrap_or(0)
        .min(30);
    let factor = 1_u128 << exp;
    let base_ms = base.as_millis().max(1);
    let max_ms = max.as_millis().max(base_ms);
    let capped_ms = base_ms.saturating_mul(factor).min(max_ms);

    let clamped_ratio = jitter_ratio.clamp(0.0, 0.5);
    let clamped_unit = jitter_unit.clamp(-1.0, 1.0);
    let multiplier = 1.0 + (clamped_ratio * clamped_unit);
    let jittered_ms = ((capped_ms as f64) * multiplier).round().max(1.0) as u64;
    Duration::from_millis(jittered_ms)
}

fn random_jitter_unit() -> f64 {
    let bytes = *Uuid::new_v4().as_bytes();
    let sample = u64::from_le_bytes(bytes[..8].try_into().expect("8 bytes"));
    let unit_0_to_1 = (sample as f64) / (u64::MAX as f64);
    (unit_0_to_1 * 2.0) - 1.0
}

// ---------------------------------------------------------------------------
// Storage Abstraction (Postgres + In-Memory for Tests)
// ---------------------------------------------------------------------------

/// Persistence abstraction backing [`WebhookDispatcher`].
#[async_trait]
pub trait WebhookStore: Send + Sync {
    async fn list_active_endpoints_for_event(
        &self,
        event_type: &str,
    ) -> SigwardResult<Vec<WebhookEndpointRow>>;

    async fn list_all_endpoints(&self) -> SigwardResult<Vec<WebhookEndpointRow>>;

    async fn enqueue_delivery(
        &self,
        input: &NewWebhookDelivery,
    ) -> SigwardResult<Option<WebhookDeliveryRow>>;

    async fn claim_due_deliveries(&self, limit: i64) -> SigwardResult<Vec<WebhookDeliveryRow>>;

    async fn mark_delivered(&self, id: Uuid, http_status: i32)
        -> SigwardResult<WebhookDeliveryRow>;

    async fn mark_attempt_failed(
        &self,
        id: Uuid,
        http_status: Option<i32>,
        error: &str,
        next_attempt_at: Option<DateTime<Utc>>,
    ) -> SigwardResult<WebhookDeliveryRow>;
}

/// PostgreSQL implementation of [`WebhookStore`] backed by `sigward-db`.
#[derive(Debug, Clone)]
pub struct PostgresWebhookStore {
    db: Database,
}

impl PostgresWebhookStore {
    pub fn new(pool: DbPool) -> Self {
        Self {
            db: Database::new(pool),
        }
    }

    pub fn from_database(db: Database) -> Self {
        Self { db }
    }
}

fn map_db_err(err: sigward_db::DbError) -> SigwardError {
    SigwardError::Database(err.to_string())
}

#[async_trait]
impl WebhookStore for PostgresWebhookStore {
    async fn list_active_endpoints_for_event(
        &self,
        event_type: &str,
    ) -> SigwardResult<Vec<WebhookEndpointRow>> {
        self.db
            .webhooks()
            .list_active_endpoints_for_event(event_type)
            .await
            .map_err(map_db_err)
    }

    async fn list_all_endpoints(&self) -> SigwardResult<Vec<WebhookEndpointRow>> {
        self.db
            .webhooks()
            .list_endpoints()
            .await
            .map_err(map_db_err)
    }

    async fn enqueue_delivery(
        &self,
        input: &NewWebhookDelivery,
    ) -> SigwardResult<Option<WebhookDeliveryRow>> {
        self.db
            .webhooks()
            .enqueue_delivery(input)
            .await
            .map_err(map_db_err)
    }

    async fn claim_due_deliveries(&self, limit: i64) -> SigwardResult<Vec<WebhookDeliveryRow>> {
        self.db
            .webhooks()
            .claim_due_deliveries(limit)
            .await
            .map_err(map_db_err)
    }

    async fn mark_delivered(
        &self,
        id: Uuid,
        http_status: i32,
    ) -> SigwardResult<WebhookDeliveryRow> {
        self.db
            .webhooks()
            .mark_delivered(id, http_status)
            .await
            .map_err(map_db_err)
    }

    async fn mark_attempt_failed(
        &self,
        id: Uuid,
        http_status: Option<i32>,
        error: &str,
        next_attempt_at: Option<DateTime<Utc>>,
    ) -> SigwardResult<WebhookDeliveryRow> {
        self.db
            .webhooks()
            .mark_attempt_failed(id, http_status, error, next_attempt_at)
            .await
            .map_err(map_db_err)
    }
}

// ---------------------------------------------------------------------------
// WebhookDispatcher
// ---------------------------------------------------------------------------

/// Reliable webhook enqueue & delivery engine.
#[derive(Clone)]
pub struct WebhookDispatcher {
    store: Arc<dyn WebhookStore>,
    client: Client,
    config: WebhookConfig,
}

impl WebhookDispatcher {
    /// Creates a PostgreSQL-backed [`WebhookDispatcher`].
    pub fn new(pool: DbPool, config: WebhookConfig) -> Self {
        Self::with_store(Arc::new(PostgresWebhookStore::new(pool)), config)
    }

    /// Creates a [`WebhookDispatcher`] backed by a custom [`WebhookStore`] (e.g. for tests).
    pub fn with_store(store: Arc<dyn WebhookStore>, config: WebhookConfig) -> Self {
        let client = Client::builder()
            .timeout(config.request_timeout)
            .build()
            .unwrap_or_else(|_| Client::new());
        Self {
            store,
            client,
            config,
        }
    }

    pub fn config(&self) -> &WebhookConfig {
        &self.config
    }

    /// Enqueues a canonical custody event to all active endpoints subscribed to `event.event_type`.
    ///
    /// Returns the newly created delivery rows (idempotently skipping already-enqueued `(endpoint, dedup_key)` pairs).
    pub async fn enqueue_custody_event(
        &self,
        event: &CustodyWebhookEvent,
    ) -> SigwardResult<Vec<WebhookDeliveryRow>> {
        let event_type_str = event.event_type.as_str();
        let endpoints = self
            .store
            .list_active_endpoints_for_event(event_type_str)
            .await?;

        let mut enqueued = Vec::new();
        for endpoint in endpoints {
            let event_id = match &event.dedup_key {
                Some(key) if !key.trim().is_empty() => deterministic_event_uuid(endpoint.id, key),
                _ => Uuid::new_v4().to_string(),
            };
            let payload_struct = event.to_payload(event_id.clone());
            let payload_json = serde_json::to_value(&payload_struct).map_err(|e| {
                SigwardError::Internal(format!("failed to serialize webhook payload: {e}"))
            })?;

            let input = NewWebhookDelivery {
                event_id,
                endpoint_id: endpoint.id,
                event_type: event_type_str.to_string(),
                payload: payload_json,
                max_attempts: self.config.max_attempts.max(1),
            };

            if let Some(row) = self.store.enqueue_delivery(&input).await? {
                enqueued.push(row);
            }
        }

        Ok(enqueued)
    }

    /// Claims due pending deliveries and dispatches each once, updating status/backoff in place.
    pub async fn dispatch_due(&self) -> SigwardResult<DispatchBatchReport> {
        let due = self
            .store
            .claim_due_deliveries(self.config.batch_size.max(1))
            .await?;
        let mut report = DispatchBatchReport {
            claimed: due.len(),
            ..Default::default()
        };
        if due.is_empty() {
            return Ok(report);
        }

        let endpoints: HashMap<Uuid, WebhookEndpointRow> = self
            .store
            .list_all_endpoints()
            .await?
            .into_iter()
            .map(|ep| (ep.id, ep))
            .collect();

        for delivery in due {
            let Some(endpoint) = endpoints.get(&delivery.endpoint_id) else {
                self.store
                    .mark_attempt_failed(
                        delivery.id,
                        None,
                        "webhook endpoint no longer exists",
                        None,
                    )
                    .await?;
                report.dead_lettered += 1;
                continue;
            };

            if !endpoint.active {
                self.store
                    .mark_attempt_failed(delivery.id, None, "webhook endpoint disabled", None)
                    .await?;
                report.dead_lettered += 1;
                continue;
            }

            match self.deliver_one(endpoint, &delivery).await {
                Ok(status_code) => {
                    self.store.mark_delivered(delivery.id, status_code).await?;
                    report.delivered += 1;
                }
                Err((status_code, err_msg)) => {
                    let next_attempt_num = delivery.attempts + 1;
                    let next_attempt_at = if next_attempt_num >= delivery.max_attempts {
                        None
                    } else {
                        let delay = compute_backoff_delay(
                            next_attempt_num,
                            self.config.base_backoff,
                            self.config.max_backoff,
                            self.config.jitter_ratio,
                            random_jitter_unit(),
                        );
                        let chrono_delay = chrono::Duration::from_std(delay)
                            .unwrap_or_else(|_| chrono::Duration::seconds(60));
                        Some(Utc::now() + chrono_delay)
                    };

                    let updated = self
                        .store
                        .mark_attempt_failed(delivery.id, status_code, &err_msg, next_attempt_at)
                        .await?;

                    if updated.status == "failed" {
                        tracing::error!(
                            delivery_id = %delivery.id,
                            event_id = %delivery.event_id,
                            endpoint_id = %endpoint.id,
                            attempts = updated.attempts,
                            error = %err_msg,
                            "webhook delivery dead-lettered after exhausting max attempts"
                        );
                        report.dead_lettered += 1;
                    } else {
                        tracing::warn!(
                            delivery_id = %delivery.id,
                            event_id = %delivery.event_id,
                            endpoint_id = %endpoint.id,
                            attempts = updated.attempts,
                            next_attempt_at = %updated.next_attempt_at,
                            error = %err_msg,
                            "webhook delivery failed; scheduled retry"
                        );
                        report.rescheduled += 1;
                    }
                }
            }
        }

        Ok(report)
    }

    /// Sends a single HTTP POST attempt for a claimed delivery row.
    ///
    /// Computes `X-Custody-Signature` over `"{timestamp}.{raw_body}"` while preserving
    /// the stored JSON payload and stable `X-Custody-Event-Id` across all retries.
    async fn deliver_one(
        &self,
        endpoint: &WebhookEndpointRow,
        delivery: &WebhookDeliveryRow,
    ) -> Result<i32, (Option<i32>, String)> {
        let alg = SignatureAlgorithm::from_str(&endpoint.sig_alg)
            .unwrap_or(SignatureAlgorithm::HmacSha256);

        let raw_body = serde_json::to_string(&delivery.payload)
            .map_err(|e| (None, format!("failed to serialize stored payload: {e}")))?;

        let timestamp = Utc::now().timestamp();
        let signature = compute_webhook_signature(alg, &endpoint.secret, timestamp, &raw_body);

        let response = self
            .client
            .post(&endpoint.url)
            .header("Content-Type", "application/json")
            .header(HEADER_CUSTODY_EVENT, &delivery.event_type)
            .header(HEADER_CUSTODY_EVENT_ID, &delivery.event_id)
            .header(HEADER_CUSTODY_TIMESTAMP, timestamp.to_string())
            .header(HEADER_CUSTODY_SIGNATURE, signature)
            .body(raw_body)
            .send()
            .await
            .map_err(|e| (None, format!("HTTP transport error: {e}")))?;

        let status = response.status();
        let status_code = i32::from(status.as_u16());
        if status.is_success() {
            Ok(status_code)
        } else {
            let body_snippet = response
                .text()
                .await
                .unwrap_or_default()
                .chars()
                .take(512)
                .collect::<String>();
            Err((
                Some(status_code),
                format!("endpoint returned HTTP {status_code}: {body_snippet}"),
            ))
        }
    }
}

/// Ensures `DbResult` remains usable if callers construct direct helpers.
#[allow(dead_code)]
fn _assert_db_result_import(_: DbResult<()>) {}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use tokio::sync::Mutex;

    #[derive(Debug, Default)]
    pub struct InMemoryWebhookStore {
        pub endpoints: Mutex<Vec<WebhookEndpointRow>>,
        pub deliveries: Mutex<Vec<WebhookDeliveryRow>>,
    }

    impl InMemoryWebhookStore {
        pub fn new() -> Self {
            Self::default()
        }

        pub async fn add_endpoint(
            &self,
            name: &str,
            url: &str,
            secret: &str,
            sig_alg: SignatureAlgorithm,
            events: Vec<String>,
        ) -> WebhookEndpointRow {
            let now = Utc::now();
            let row = WebhookEndpointRow {
                id: Uuid::new_v4(),
                name: name.to_string(),
                url: url.to_string(),
                secret: secret.to_string(),
                sig_alg: sig_alg.as_str().to_string(),
                events,
                active: true,
                created_at: now,
                updated_at: now,
            };
            self.endpoints.lock().await.push(row.clone());
            row
        }

        pub async fn all_deliveries(&self) -> Vec<WebhookDeliveryRow> {
            self.deliveries.lock().await.clone()
        }

        pub async fn force_all_due_now(&self) {
            let mut guard = self.deliveries.lock().await;
            let past = Utc::now() - chrono::Duration::seconds(1);
            for d in guard.iter_mut() {
                if d.status == "pending" {
                    d.next_attempt_at = past;
                }
            }
        }
    }

    #[async_trait]
    impl WebhookStore for InMemoryWebhookStore {
        async fn list_active_endpoints_for_event(
            &self,
            event_type: &str,
        ) -> SigwardResult<Vec<WebhookEndpointRow>> {
            let guard = self.endpoints.lock().await;
            Ok(guard
                .iter()
                .filter(|ep| {
                    ep.active
                        && (ep.events.iter().any(|e| e == event_type)
                            || ep.events.iter().any(|e| e == "*"))
                })
                .cloned()
                .collect())
        }

        async fn list_all_endpoints(&self) -> SigwardResult<Vec<WebhookEndpointRow>> {
            Ok(self.endpoints.lock().await.clone())
        }

        async fn enqueue_delivery(
            &self,
            input: &NewWebhookDelivery,
        ) -> SigwardResult<Option<WebhookDeliveryRow>> {
            let mut guard = self.deliveries.lock().await;
            if guard.iter().any(|d| d.event_id == input.event_id) {
                return Ok(None);
            }
            let now = Utc::now();
            let row = WebhookDeliveryRow {
                id: Uuid::new_v4(),
                event_id: input.event_id.clone(),
                endpoint_id: input.endpoint_id,
                event_type: input.event_type.clone(),
                payload: input.payload.clone(),
                status: "pending".to_string(),
                attempts: 0,
                max_attempts: input.max_attempts,
                http_status: None,
                last_error: None,
                last_attempt_at: None,
                next_attempt_at: now,
                delivered_at: None,
                created_at: now,
                updated_at: now,
            };
            guard.push(row.clone());
            Ok(Some(row))
        }

        async fn claim_due_deliveries(&self, limit: i64) -> SigwardResult<Vec<WebhookDeliveryRow>> {
            let now = Utc::now();
            let guard = self.deliveries.lock().await;
            let mut due: Vec<WebhookDeliveryRow> = guard
                .iter()
                .filter(|d| d.status == "pending" && d.next_attempt_at <= now)
                .cloned()
                .collect();
            due.sort_by_key(|d| d.next_attempt_at);
            due.truncate(limit.max(0) as usize);
            Ok(due)
        }

        async fn mark_delivered(
            &self,
            id: Uuid,
            http_status: i32,
        ) -> SigwardResult<WebhookDeliveryRow> {
            let mut guard = self.deliveries.lock().await;
            let row = guard
                .iter_mut()
                .find(|d| d.id == id)
                .ok_or_else(|| SigwardError::NotFound(format!("webhook_delivery {id}")))?;
            let now = Utc::now();
            row.status = "delivered".to_string();
            row.attempts += 1;
            row.http_status = Some(http_status);
            row.last_error = None;
            row.last_attempt_at = Some(now);
            row.delivered_at = Some(now);
            row.updated_at = now;
            Ok(row.clone())
        }

        async fn mark_attempt_failed(
            &self,
            id: Uuid,
            http_status: Option<i32>,
            error: &str,
            next_attempt_at: Option<DateTime<Utc>>,
        ) -> SigwardResult<WebhookDeliveryRow> {
            let mut guard = self.deliveries.lock().await;
            let row = guard
                .iter_mut()
                .find(|d| d.id == id)
                .ok_or_else(|| SigwardError::NotFound(format!("webhook_delivery {id}")))?;
            let now = Utc::now();
            row.attempts += 1;
            if let Some(code) = http_status {
                row.http_status = Some(code);
            }
            row.last_error = Some(error.to_string());
            row.last_attempt_at = Some(now);
            if row.attempts >= row.max_attempts || next_attempt_at.is_none() {
                row.status = "failed".to_string();
            } else {
                row.status = "pending".to_string();
            }
            if let Some(next) = next_attempt_at {
                row.next_attempt_at = next;
            }
            row.updated_at = now;
            Ok(row.clone())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::InMemoryWebhookStore;
    use super::*;
    use std::str::FromStr;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn sample_deposit_event(
        event_type: WebhookEventType,
        confirmations: u32,
        dedup_key: &str,
    ) -> CustodyWebhookEvent {
        CustodyWebhookEvent {
            event_type,
            asset_id: "USDT_ETH".to_string(),
            chain: ChainId::Ethereum,
            to_address: "0x000000000000000000000000000000000000dEaD".to_string(),
            memo_tag: None,
            amount: Decimal::from_str("250.50").unwrap(),
            tx_hash: "0xabc123def456".to_string(),
            confirmations,
            required_confirmations: 12,
            timestamp: Utc::now(),
            transaction_id: Some(Uuid::new_v4()),
            external_id: None,
            from_address: Some("0x1111111111111111111111111111111111111111".to_string()),
            block_height: Some(21_000_000),
            failure_reason: None,
            dedup_key: Some(dedup_key.to_string()),
        }
    }

    #[test]
    fn hmac_sha256_and_sha512_sign_and_verify_over_timestamp_dot_body() {
        let secret = "whsec_super_secret_key";
        let ts = 1_733_740_000_i64;
        let body = r#"{"event_id":"123","amount":"10.5"}"#;

        let sig256 = compute_webhook_signature(SignatureAlgorithm::HmacSha256, secret, ts, body);
        assert!(sig256.starts_with("sha256="));
        assert_eq!(sig256.len(), "sha256=".len() + 64);
        assert!(verify_webhook_signature(
            SignatureAlgorithm::HmacSha256,
            secret,
            ts,
            body,
            &sig256
        ));
        // Wrong timestamp, body, secret, or algorithm must fail verification
        assert!(!verify_webhook_signature(
            SignatureAlgorithm::HmacSha256,
            secret,
            ts + 1,
            body,
            &sig256
        ));
        assert!(!verify_webhook_signature(
            SignatureAlgorithm::HmacSha256,
            secret,
            ts,
            r#"{"event_id":"123","amount":"99.5"}"#,
            &sig256
        ));
        assert!(!verify_webhook_signature(
            SignatureAlgorithm::HmacSha512,
            secret,
            ts,
            body,
            &sig256
        ));

        let sig512 = compute_webhook_signature(SignatureAlgorithm::HmacSha512, secret, ts, body);
        assert!(sig512.starts_with("sha512="));
        assert_eq!(sig512.len(), "sha512=".len() + 128);
        assert!(verify_webhook_signature(
            SignatureAlgorithm::HmacSha512,
            secret,
            ts,
            body,
            &sig512
        ));
        assert!(!verify_webhook_signature(
            SignatureAlgorithm::HmacSha512,
            "wrong_secret",
            ts,
            body,
            &sig512
        ));
    }

    #[test]
    fn exponential_backoff_schedule_caps_and_applies_bounded_jitter() {
        let base = Duration::from_secs(10);
        let max = Duration::from_secs(100);

        // Unjittered progression: 10s, 20s, 40s, 80s, 100s (capped), 100s
        assert_eq!(
            compute_backoff_delay(1, base, max, 0.2, 0.0),
            Duration::from_secs(10)
        );
        assert_eq!(
            compute_backoff_delay(2, base, max, 0.2, 0.0),
            Duration::from_secs(20)
        );
        assert_eq!(
            compute_backoff_delay(3, base, max, 0.2, 0.0),
            Duration::from_secs(40)
        );
        assert_eq!(
            compute_backoff_delay(4, base, max, 0.2, 0.0),
            Duration::from_secs(80)
        );
        assert_eq!(
            compute_backoff_delay(5, base, max, 0.2, 0.0),
            Duration::from_secs(100)
        );
        assert_eq!(
            compute_backoff_delay(12, base, max, 0.2, 0.0),
            Duration::from_secs(100)
        );

        // Jitter ±20% on 40s => [32s, 48s]
        assert_eq!(
            compute_backoff_delay(3, base, max, 0.2, -1.0),
            Duration::from_secs(32)
        );
        assert_eq!(
            compute_backoff_delay(3, base, max, 0.2, 1.0),
            Duration::from_secs(48)
        );
    }

    #[tokio::test]
    async fn wiremock_delivers_sha256_and_sha512_with_complete_payload_on_confirming_and_confirmed()
    {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/hook-256"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/hook-512"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;

        let store = Arc::new(InMemoryWebhookStore::new());
        store
            .add_endpoint(
                "phoenix-256",
                &format!("{}/hook-256", server.uri()),
                "secret-256",
                SignatureAlgorithm::HmacSha256,
                vec![
                    "deposit.confirming".to_string(),
                    "deposit.confirmed".to_string(),
                ],
            )
            .await;
        store
            .add_endpoint(
                "enterprise-512",
                &format!("{}/hook-512", server.uri()),
                "secret-512",
                SignatureAlgorithm::HmacSha512,
                vec!["*".to_string()],
            )
            .await;

        let dispatcher = WebhookDispatcher::with_store(store.clone(), WebhookConfig::default());

        let confirming = sample_deposit_event(
            WebhookEventType::DepositConfirming,
            3,
            "dep:eth:0xabc:confirming",
        );
        let confirmed = sample_deposit_event(
            WebhookEventType::DepositConfirmed,
            12,
            "dep:eth:0xabc:confirmed",
        );

        // Enqueue both (and duplicate-enqueue confirmed to verify idempotency)
        assert_eq!(
            dispatcher
                .enqueue_custody_event(&confirming)
                .await
                .unwrap()
                .len(),
            2
        );
        assert_eq!(
            dispatcher
                .enqueue_custody_event(&confirmed)
                .await
                .unwrap()
                .len(),
            2
        );
        assert_eq!(
            dispatcher
                .enqueue_custody_event(&confirmed)
                .await
                .unwrap()
                .len(),
            0,
            "re-enqueuing same logical event must be a no-op"
        );

        let report = dispatcher.dispatch_due().await.unwrap();
        assert_eq!(report.claimed, 4);
        assert_eq!(report.delivered, 4);
        assert_eq!(report.rescheduled, 0);
        assert_eq!(report.dead_lettered, 0);

        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 4);

        for req in &requests {
            let raw_body = std::str::from_utf8(&req.body).unwrap();
            let event_hdr = req
                .headers
                .get(HEADER_CUSTODY_EVENT)
                .unwrap()
                .to_str()
                .unwrap();
            let event_id_hdr = req
                .headers
                .get(HEADER_CUSTODY_EVENT_ID)
                .unwrap()
                .to_str()
                .unwrap();
            let ts_hdr: i64 = req
                .headers
                .get(HEADER_CUSTODY_TIMESTAMP)
                .unwrap()
                .to_str()
                .unwrap()
                .parse()
                .unwrap();
            let sig_hdr = req
                .headers
                .get(HEADER_CUSTODY_SIGNATURE)
                .unwrap()
                .to_str()
                .unwrap();

            // Event ID must be a valid UUID matching payload.event_id
            assert!(Uuid::parse_str(event_id_hdr).is_ok());

            // Verify signature algorithm & exact HMAC over "{timestamp}.{raw_body}"
            if req.url.path() == "/hook-256" {
                assert!(sig_hdr.starts_with("sha256="));
                assert!(verify_webhook_signature(
                    SignatureAlgorithm::HmacSha256,
                    "secret-256",
                    ts_hdr,
                    raw_body,
                    sig_hdr
                ));
            } else {
                assert!(sig_hdr.starts_with("sha512="));
                assert!(verify_webhook_signature(
                    SignatureAlgorithm::HmacSha512,
                    "secret-512",
                    ts_hdr,
                    raw_body,
                    sig_hdr
                ));
            }

            // Assert complete canonical JSON payload on BOTH confirming AND confirmed!
            let json: serde_json::Value = serde_json::from_str(raw_body).unwrap();
            assert_eq!(json["event_id"], event_id_hdr);
            assert_eq!(json["event_type"], event_hdr);
            assert_eq!(json["asset_id"], "USDT_ETH");
            assert_eq!(json["chain"], "ethereum");
            assert_eq!(
                json["to_address"],
                "0x000000000000000000000000000000000000dEaD"
            );
            assert!(
                json.get("memo_tag").is_some(),
                "memo_tag key must always be present"
            );
            assert_eq!(json["amount"], "250.50");
            assert_eq!(json["tx_hash"], "0xabc123def456");
            assert_eq!(json["required_confirmations"], 12);
            assert!(json["timestamp"].is_string());

            if event_hdr == "deposit.confirming" {
                assert_eq!(json["status"], "confirming");
                assert_eq!(json["confirmations"], 3);
            } else {
                assert_eq!(event_hdr, "deposit.confirmed");
                assert_eq!(json["status"], "confirmed");
                assert_eq!(json["confirmations"], 12);
            }
        }
    }

    #[tokio::test]
    async fn wiremock_retries_preserve_stable_event_id_avoid_double_insert_and_dead_letter() {
        let server = MockServer::start().await;

        // First attempt fails with 503, second succeeds with 200
        Mock::given(method("POST"))
            .and(path("/flaky"))
            .respond_with(ResponseTemplate::new(503).set_body_string("upstream overloaded"))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/flaky"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;

        // Dead endpoint always returns 500
        Mock::given(method("POST"))
            .and(path("/dead"))
            .respond_with(ResponseTemplate::new(500).set_body_string("internal error"))
            .mount(&server)
            .await;

        let store = Arc::new(InMemoryWebhookStore::new());
        let flaky_ep = store
            .add_endpoint(
                "flaky",
                &format!("{}/flaky", server.uri()),
                "flaky-secret",
                SignatureAlgorithm::HmacSha256,
                vec!["deposit.confirmed".to_string()],
            )
            .await;
        let dead_ep = store
            .add_endpoint(
                "dead",
                &format!("{}/dead", server.uri()),
                "dead-secret",
                SignatureAlgorithm::HmacSha256,
                vec!["deposit.confirmed".to_string()],
            )
            .await;

        let dispatcher = WebhookDispatcher::with_store(
            store.clone(),
            WebhookConfig {
                max_attempts: 3,
                base_backoff: Duration::from_millis(50),
                max_backoff: Duration::from_secs(1),
                jitter_ratio: 0.1,
                ..Default::default()
            },
        );

        let ev = sample_deposit_event(
            WebhookEventType::DepositConfirmed,
            12,
            "dep:eth:0xretry:confirmed",
        );
        dispatcher.enqueue_custody_event(&ev).await.unwrap();
        assert_eq!(store.all_deliveries().await.len(), 2);

        // Attempt 1: both fail and are rescheduled
        let r1 = dispatcher.dispatch_due().await.unwrap();
        assert_eq!(r1.claimed, 2);
        assert_eq!(r1.delivered, 0);
        assert_eq!(r1.rescheduled, 2);
        assert_eq!(r1.dead_lettered, 0);

        // Attempt 2: flaky succeeds, dead fails again (attempt 2/3 -> pending)
        store.force_all_due_now().await;
        let r2 = dispatcher.dispatch_due().await.unwrap();
        assert_eq!(r2.claimed, 2);
        assert_eq!(r2.delivered, 1);
        assert_eq!(r2.rescheduled, 1);
        assert_eq!(r2.dead_lettered, 0);

        // Attempt 3: dead fails 3rd time -> dead-lettered (`failed`)
        store.force_all_due_now().await;
        let r3 = dispatcher.dispatch_due().await.unwrap();
        assert_eq!(r3.claimed, 1);
        assert_eq!(r3.delivered, 0);
        assert_eq!(r3.rescheduled, 0);
        assert_eq!(r3.dead_lettered, 1);

        // Verify NO double-insert: still exactly 2 delivery rows total!
        let all = store.all_deliveries().await;
        assert_eq!(all.len(), 2);

        let flaky_row = all.iter().find(|d| d.endpoint_id == flaky_ep.id).unwrap();
        assert_eq!(flaky_row.status, "delivered");
        assert_eq!(flaky_row.attempts, 2);
        assert_eq!(flaky_row.http_status, Some(200));

        let dead_row = all.iter().find(|d| d.endpoint_id == dead_ep.id).unwrap();
        assert_eq!(dead_row.status, "failed");
        assert_eq!(dead_row.attempts, 3);
        assert_eq!(dead_row.http_status, Some(500));

        // Verify X-Custody-Event-Id & JSON body stayed identical across flaky retries
        let reqs = server.received_requests().await.unwrap();
        let flaky_reqs: Vec<_> = reqs.iter().filter(|r| r.url.path() == "/flaky").collect();
        assert_eq!(flaky_reqs.len(), 2);
        let id_0 = flaky_reqs[0]
            .headers
            .get(HEADER_CUSTODY_EVENT_ID)
            .unwrap()
            .to_str()
            .unwrap();
        let id_1 = flaky_reqs[1]
            .headers
            .get(HEADER_CUSTODY_EVENT_ID)
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(id_0, id_1);
        assert_eq!(flaky_reqs[0].body, flaky_reqs[1].body);
    }
}
