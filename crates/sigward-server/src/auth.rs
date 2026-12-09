//! Constant-time HMAC-SHA256 request authentication and role-based access control (RBAC)
//! middleware for `sigward-server`.
//!
//! Canonical signing string:
//! `"{METHOD}\n{PATH_AND_QUERY}\n{TIMESTAMP}\n{HEX_SHA256_BODY}"`
//!
//! Required headers:
//! - `X-API-Key`: key identifier
//! - `X-Timestamp`: Unix epoch seconds (must be within ±300s of server time)
//! - `X-Signature`: `sha256=<64-char-lowercase-hex-hmac>`

use std::collections::HashMap;
use std::str::FromStr;
use std::sync::{Arc, RwLock};

use aes_gcm::aead::{Aead, KeyInit as AeadKeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use async_trait::async_trait;
use axum::body::{to_bytes, Body};
use axum::extract::{OriginalUri, Request, State};
use axum::http::HeaderMap;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use sigward_core::CallerContext;
use sigward_db::Database;
use sigward_models::{ApiKeyRole, SigwardError, SigwardResult};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::error::ApiError;

type HmacSha256 = Hmac<Sha256>;

/// Maximum allowed clock skew / replay window in seconds (±300s).
pub const REPLAY_WINDOW_SECS: i64 = 300;

/// Header carrying the caller's API key identifier.
pub const HEADER_API_KEY: &str = "x-api-key";
/// Header carrying the Unix timestamp (seconds) of the signed request.
pub const HEADER_TIMESTAMP: &str = "x-timestamp";
/// Header carrying the HMAC signature (`sha256=<hex>`).
pub const HEADER_SIGNATURE: &str = "x-signature";

/// Authenticated caller injected into Axum request extensions by [`hmac_auth_middleware`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedCaller {
    pub key_id: String,
    pub role: ApiKeyRole,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
}

impl AuthenticatedCaller {
    pub fn to_caller_context(&self) -> CallerContext {
        CallerContext {
            actor_type: "api_key".to_string(),
            key_id: self.key_id.clone(),
            role: self.role,
            ip_address: self.ip_address.clone(),
            user_agent: self.user_agent.clone(),
        }
    }
}

/// Decrypted API key credential record returned by an [`ApiKeyAuthenticator`].
#[derive(Clone)]
pub struct ApiKeyRecord {
    pub key_id: String,
    pub role: ApiKeyRole,
    pub hmac_secret: Zeroizing<Vec<u8>>,
    pub active: bool,
    pub expires_at: Option<DateTime<Utc>>,
}

impl std::fmt::Debug for ApiKeyRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApiKeyRecord")
            .field("key_id", &self.key_id)
            .field("role", &self.role)
            .field("hmac_secret", &"[REDACTED]")
            .field("active", &self.active)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Pluggable API key store queried during request authentication.
#[async_trait]
pub trait ApiKeyAuthenticator: Send + Sync {
    async fn lookup_key(&self, key_id: &str) -> SigwardResult<Option<ApiKeyRecord>>;

    async fn touch_last_used(&self, _key_id: &str) {}
}

/// Production [`ApiKeyAuthenticator`] backed by PostgreSQL `api_keys` table with
/// AES-256-GCM encrypted HMAC secrets.
#[derive(Clone)]
pub struct PostgresApiKeyStore {
    db: Database,
    encryption_key: Zeroizing<[u8; 32]>,
}

impl PostgresApiKeyStore {
    /// Creates a store decrypting `api_keys.hmac_secret_encrypted` using a 32-byte AES-256-GCM key.
    pub fn new(db: Database, encryption_key: [u8; 32]) -> Self {
        Self {
            db,
            encryption_key: Zeroizing::new(encryption_key),
        }
    }

    /// Derives a 32-byte key from a passphrase/secret string using SHA-256.
    pub fn from_passphrase(db: Database, passphrase: &str) -> Self {
        let digest = Sha256::digest(passphrase.as_bytes());
        let mut key = [0u8; 32];
        key.copy_from_slice(&digest);
        Self::new(db, key)
    }

    /// Encrypts an HMAC secret into `(ciphertext, nonce_12)` suitable for `NewApiKey`.
    pub fn encrypt_secret(
        encryption_key: &[u8; 32],
        nonce_12: &[u8; 12],
        plaintext_secret: &[u8],
    ) -> SigwardResult<Vec<u8>> {
        let cipher = <Aes256Gcm as AeadKeyInit>::new_from_slice(encryption_key)
            .map_err(|e| SigwardError::Encryption(format!("AES-256-GCM init failed: {e}")))?;
        let nonce = Nonce::from_slice(nonce_12);
        cipher
            .encrypt(nonce, plaintext_secret)
            .map_err(|e| SigwardError::Encryption(format!("API key secret encryption failed: {e}")))
    }

    fn decrypt_secret(&self, ciphertext: &[u8], nonce_bytes: &[u8]) -> SigwardResult<Vec<u8>> {
        if nonce_bytes.is_empty() {
            // Support unencrypted bootstrap secrets if explicitly stored with empty nonce.
            return Ok(ciphertext.to_vec());
        }
        if nonce_bytes.len() != 12 {
            return Err(SigwardError::Decryption(format!(
                "invalid API key AES-GCM nonce length: expected 12, got {}",
                nonce_bytes.len()
            )));
        }
        let cipher = <Aes256Gcm as AeadKeyInit>::new_from_slice(&*self.encryption_key)
            .map_err(|e| SigwardError::Decryption(format!("AES-256-GCM init failed: {e}")))?;
        let nonce = Nonce::from_slice(nonce_bytes);
        cipher
            .decrypt(nonce, ciphertext)
            .map_err(|e| SigwardError::Decryption(format!("API key secret decryption failed: {e}")))
    }
}

#[async_trait]
impl ApiKeyAuthenticator for PostgresApiKeyStore {
    async fn lookup_key(&self, key_id: &str) -> SigwardResult<Option<ApiKeyRecord>> {
        let Some(row) = self
            .db
            .api_keys()
            .get_by_key_id(key_id)
            .await
            .map_err(SigwardError::from)?
        else {
            return Ok(None);
        };

        let role = ApiKeyRole::from_str(&row.role)?;
        let secret = self.decrypt_secret(&row.hmac_secret_encrypted, &row.hmac_secret_nonce)?;

        Ok(Some(ApiKeyRecord {
            key_id: row.key_id,
            role,
            hmac_secret: Zeroizing::new(secret),
            active: row.active,
            expires_at: row.expires_at,
        }))
    }

    async fn touch_last_used(&self, key_id: &str) {
        let _ = self.db.api_keys().touch_last_used(key_id).await;
    }
}

/// Thread-safe in-memory [`ApiKeyAuthenticator`] for unit & integration tests.
#[derive(Debug, Default)]
pub struct InMemoryApiKeyStore {
    keys: RwLock<HashMap<String, ApiKeyRecord>>,
}

impl InMemoryApiKeyStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert_key(
        &self,
        key_id: impl Into<String>,
        secret: impl AsRef<[u8]>,
        role: ApiKeyRole,
    ) -> &Self {
        let id = key_id.into();
        let record = ApiKeyRecord {
            key_id: id.clone(),
            role,
            hmac_secret: Zeroizing::new(secret.as_ref().to_vec()),
            active: true,
            expires_at: None,
        };
        self.keys
            .write()
            .expect("in-memory api key store lock poisoned")
            .insert(id, record);
        self
    }

    pub fn insert_record(&self, record: ApiKeyRecord) -> &Self {
        self.keys
            .write()
            .expect("in-memory api key store lock poisoned")
            .insert(record.key_id.clone(), record);
        self
    }
}

#[async_trait]
impl ApiKeyAuthenticator for InMemoryApiKeyStore {
    async fn lookup_key(&self, key_id: &str) -> SigwardResult<Option<ApiKeyRecord>> {
        let guard = self
            .keys
            .read()
            .map_err(|_| SigwardError::Internal("api key store lock poisoned".into()))?;
        Ok(guard.get(key_id).filter(|k| k.active).cloned())
    }
}

/// Computes the canonical signing payload string:
/// `"{METHOD}\n{PATH_AND_QUERY}\n{TIMESTAMP}\n{HEX_SHA256_BODY}"`.
pub fn canonical_signing_string(
    method: &str,
    path_and_query: &str,
    timestamp: i64,
    body: &[u8],
) -> String {
    let body_hash = hex::encode(Sha256::digest(body));
    format!(
        "{}\n{}\n{}\n{}",
        method.to_ascii_uppercase(),
        path_and_query,
        timestamp,
        body_hash
    )
}

/// Computes `sha256=<hex>` HMAC-SHA256 signature over the canonical signing string.
pub fn compute_canonical_signature(
    secret: &[u8],
    method: &str,
    path_and_query: &str,
    timestamp: i64,
    body: &[u8],
) -> SigwardResult<String> {
    let canonical = canonical_signing_string(method, path_and_query, timestamp, body);
    let mut mac = <HmacSha256 as Mac>::new_from_slice(secret)
        .map_err(|e| SigwardError::Internal(format!("HMAC init failed: {e}")))?;
    mac.update(canonical.as_bytes());
    let tag = mac.finalize().into_bytes();
    Ok(format!("sha256={}", hex::encode(tag)))
}

/// Verifies a signed HTTP request using constant-time HMAC comparison and ±300s replay protection.
pub fn verify_hmac_signature(
    secret: &[u8],
    method: &str,
    path_and_query: &str,
    timestamp: i64,
    body: &[u8],
    provided_header: &str,
    now_unix_secs: i64,
) -> SigwardResult<()> {
    if (now_unix_secs - timestamp).abs() > REPLAY_WINDOW_SECS {
        return Err(SigwardError::Unauthorized(format!(
            "request timestamp outside ±{REPLAY_WINDOW_SECS}s replay window"
        )));
    }

    let provided_hex = provided_header
        .trim()
        .strip_prefix("sha256=")
        .ok_or_else(|| {
            SigwardError::Unauthorized(
                "X-Signature header must use 'sha256=<hex>' format".to_string(),
            )
        })?;
    let provided_bytes = hex::decode(provided_hex).map_err(|_| {
        SigwardError::Unauthorized("X-Signature contains invalid hex encoding".to_string())
    })?;

    let canonical = canonical_signing_string(method, path_and_query, timestamp, body);
    let mut mac = <HmacSha256 as Mac>::new_from_slice(secret)
        .map_err(|e| SigwardError::Internal(format!("HMAC init failed: {e}")))?;
    mac.update(canonical.as_bytes());
    let expected = mac.finalize().into_bytes();

    let matches = provided_bytes.len() == expected.len()
        && bool::from(provided_bytes.as_slice().ct_eq(expected.as_slice()));
    if !matches {
        return Err(SigwardError::Unauthorized(
            "invalid HMAC request signature".to_string(),
        ));
    }

    Ok(())
}

/// Shared state passed to [`hmac_auth_middleware`].
#[derive(Clone)]
pub struct AuthLayerState {
    pub authenticator: Arc<dyn ApiKeyAuthenticator>,
    pub max_body_bytes: usize,
}

/// Axum middleware authenticating requests via `X-API-Key`, `X-Timestamp`, and `X-Signature`,
/// then injecting [`AuthenticatedCaller`] into request extensions.
pub async fn hmac_auth_middleware(
    State(auth_state): State<AuthLayerState>,
    req: Request,
    next: Next,
) -> Response {
    match authenticate_request(&auth_state, req).await {
        Ok(authed_req) => next.run(authed_req).await,
        Err(err) => ApiError(err).into_response(),
    }
}

async fn authenticate_request(auth_state: &AuthLayerState, req: Request) -> SigwardResult<Request> {
    let (parts, body) = req.into_parts();

    let api_key = header_str(&parts.headers, HEADER_API_KEY)?
        .ok_or_else(|| SigwardError::Unauthorized("missing X-API-Key header".to_string()))?;
    let ts_str = header_str(&parts.headers, HEADER_TIMESTAMP)?
        .ok_or_else(|| SigwardError::Unauthorized("missing X-Timestamp header".to_string()))?;
    let signature = header_str(&parts.headers, HEADER_SIGNATURE)?
        .ok_or_else(|| SigwardError::Unauthorized("missing X-Signature header".to_string()))?;

    let timestamp: i64 = ts_str.trim().parse().map_err(|_| {
        SigwardError::Unauthorized("X-Timestamp must be a valid integer unix timestamp".to_string())
    })?;

    let now = Utc::now();
    if (now.timestamp() - timestamp).abs() > REPLAY_WINDOW_SECS {
        return Err(SigwardError::Unauthorized(format!(
            "request timestamp outside ±{REPLAY_WINDOW_SECS}s replay window"
        )));
    }

    let record = auth_state
        .authenticator
        .lookup_key(api_key)
        .await?
        .ok_or_else(|| SigwardError::Unauthorized("invalid or inactive API key".to_string()))?;

    if !record.active {
        return Err(SigwardError::Unauthorized(
            "API key is inactive".to_string(),
        ));
    }
    if let Some(exp) = record.expires_at {
        if exp <= now {
            return Err(SigwardError::Unauthorized(
                "API key has expired".to_string(),
            ));
        }
    }

    let body_bytes = to_bytes(body, auth_state.max_body_bytes)
        .await
        .map_err(|e| {
            SigwardError::Validation(format!(
                "failed to read request body within size limit: {e}"
            ))
        })?;

    let full_uri = parts
        .extensions
        .get::<OriginalUri>()
        .map(|u| u.0.clone())
        .unwrap_or_else(|| parts.uri.clone());
    let path_and_query = full_uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");

    verify_hmac_signature(
        record.hmac_secret.as_slice(),
        parts.method.as_str(),
        path_and_query,
        timestamp,
        &body_bytes,
        signature,
        now.timestamp(),
    )?;

    auth_state
        .authenticator
        .touch_last_used(&record.key_id)
        .await;

    let ip_address = parts
        .headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .map(|s| s.trim().to_string());
    let user_agent = parts
        .headers
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    let mut reconstructed = Request::from_parts(parts, Body::from(body_bytes));
    reconstructed.extensions_mut().insert(AuthenticatedCaller {
        key_id: record.key_id,
        role: record.role,
        ip_address,
        user_agent,
    });
    Ok(reconstructed)
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> SigwardResult<Option<&'a str>> {
    match headers.get(name) {
        None => Ok(None),
        Some(val) => {
            let s = val.to_str().map_err(|_| {
                SigwardError::Unauthorized(format!("header '{name}' is not valid UTF-8"))
            })?;
            let trimmed = s.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                Ok(Some(trimmed))
            }
        }
    }
}

/// RBAC middleware enforcing `ApiKeyRole::Gateway` on `/v1/*` and `/compat/fireblocks/*`.
pub async fn require_gateway_role(req: Request, next: Next) -> Response {
    enforce_roles(req, next, &[ApiKeyRole::Gateway]).await
}

/// RBAC middleware enforcing `ApiKeyRole::Operator` or `ApiKeyRole::Approver` on `/v1/admin/*`.
pub async fn require_admin_role(req: Request, next: Next) -> Response {
    enforce_roles(req, next, &[ApiKeyRole::Operator, ApiKeyRole::Approver]).await
}

async fn enforce_roles(req: Request, next: Next, allowed: &[ApiKeyRole]) -> Response {
    match req.extensions().get::<AuthenticatedCaller>() {
        Some(caller) if allowed.contains(&caller.role) => next.run(req).await,
        Some(caller) => ApiError(SigwardError::Forbidden(format!(
            "API key role '{}' is not permitted on this endpoint",
            caller.role
        )))
        .into_response(),
        None => ApiError(SigwardError::Unauthorized(
            "missing authenticated caller context".to_string(),
        ))
        .into_response(),
    }
}
