//! Typed async Rust HTTP client SDK for interacting with a Sigward REST API server.
//!
//! Signs every authenticated request with canonical HMAC-SHA256 over:
//! `"{METHOD}\n{PATH_AND_QUERY}\n{TIMESTAMP}\n{HEX_SHA256_BODY}"`
//! using `X-API-Key`, `X-Timestamp`, and `X-Signature: sha256=<hex>` headers.

use std::time::Duration;

use chrono::Utc;
use hmac::{Hmac, Mac};
use reqwest::Method;
use serde::de::DeserializeOwned;
use serde::Serialize;
use sha2::{Digest, Sha256, Sha512};
use sigward_models::{
    ApiErrorResponse, BalanceResponse, ChainId, CreateDepositAddressRequest,
    CreateWithdrawalRequest, DepositAddressResponse, ErrorCode, EstimateFeeRequest,
    EstimateFeeResponse, HealthResponse, SignatureAlgorithm, SigwardError, SigwardResult,
    TransactionDto, WithdrawalResponse,
};

type HmacSha256 = Hmac<Sha256>;
type HmacSha512 = Hmac<Sha512>;

/// Configuration for [`SigwardClient`].
#[derive(Clone)]
pub struct ClientConfig {
    pub base_url: String,
    pub api_key: String,
    pub api_secret: String,
    pub signature_algorithm: SignatureAlgorithm,
    pub timeout: Duration,
}

impl std::fmt::Debug for ClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientConfig")
            .field("base_url", &self.base_url)
            .field("api_key", &self.api_key)
            .field("api_secret", &"[REDACTED]")
            .field("signature_algorithm", &self.signature_algorithm)
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl ClientConfig {
    pub fn new(
        base_url: impl Into<String>,
        api_key: impl Into<String>,
        api_secret: impl Into<String>,
    ) -> Self {
        Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            api_key: api_key.into(),
            api_secret: api_secret.into(),
            signature_algorithm: SignatureAlgorithm::HmacSha256,
            timeout: Duration::from_secs(15),
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn with_signature_algorithm(mut self, alg: SignatureAlgorithm) -> Self {
        self.signature_algorithm = alg;
        self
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

/// Computes the `X-Signature` header value (`sha256=<hex>` or `sha512=<hex>`).
pub fn sign_request_payload(
    algorithm: SignatureAlgorithm,
    secret: &[u8],
    method: &str,
    path_and_query: &str,
    timestamp: i64,
    body: &[u8],
) -> SigwardResult<String> {
    let canonical = canonical_signing_string(method, path_and_query, timestamp, body);
    match algorithm {
        SignatureAlgorithm::HmacSha256 => {
            let mut mac = HmacSha256::new_from_slice(secret)
                .map_err(|e| SigwardError::Internal(format!("HMAC-SHA256 init failed: {e}")))?;
            mac.update(canonical.as_bytes());
            Ok(format!(
                "sha256={}",
                hex::encode(mac.finalize().into_bytes())
            ))
        }
        SignatureAlgorithm::HmacSha512 => {
            let mut mac = HmacSha512::new_from_slice(secret)
                .map_err(|e| SigwardError::Internal(format!("HMAC-SHA512 init failed: {e}")))?;
            mac.update(canonical.as_bytes());
            Ok(format!(
                "sha512={}",
                hex::encode(mac.finalize().into_bytes())
            ))
        }
    }
}

/// Standalone async Rust client for Sigward's canonical REST API.
#[derive(Debug, Clone)]
pub struct SigwardClient {
    config: ClientConfig,
    http: reqwest::Client,
}

impl SigwardClient {
    pub fn new(config: ClientConfig) -> SigwardResult<Self> {
        let http = reqwest::Client::builder()
            .timeout(config.timeout)
            .build()
            .map_err(|e| SigwardError::Internal(format!("failed to build HTTP client: {e}")))?;
        Ok(Self { config, http })
    }

    pub fn config(&self) -> &ClientConfig {
        &self.config
    }

    /// Queries `GET /health` (unauthenticated operational probe).
    pub async fn health(&self) -> SigwardResult<HealthResponse> {
        let url = format!("{}/health", self.config.base_url);
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| SigwardError::Rpc(format!("health request failed: {e}")))?;
        let status = resp.status();
        if status.is_success() || status == reqwest::StatusCode::SERVICE_UNAVAILABLE {
            return resp
                .json::<HealthResponse>()
                .await
                .map_err(|e| SigwardError::Rpc(format!("invalid health response: {e}")));
        }
        Err(decode_error_response(resp).await)
    }

    /// Calls `POST /v1/addresses` to allocate a deposit address or shared omnibus destination tag.
    pub async fn allocate_address(
        &self,
        req: &CreateDepositAddressRequest,
    ) -> SigwardResult<DepositAddressResponse> {
        self.send_json(Method::POST, "/v1/addresses", Some(req), None)
            .await
    }

    /// Calls `POST /v1/fees/estimate` to obtain tiered network fee estimates.
    pub async fn estimate_fee(
        &self,
        req: &EstimateFeeRequest,
    ) -> SigwardResult<EstimateFeeResponse> {
        self.send_json(Method::POST, "/v1/fees/estimate", Some(req), None)
            .await
    }

    /// Calls `GET /v1/balances/{asset_id}` with an optional `?chain=...` hint.
    pub async fn get_balance(
        &self,
        asset_id: &str,
        chain: Option<ChainId>,
    ) -> SigwardResult<BalanceResponse> {
        let path_and_query = match chain {
            Some(c) => format!("/v1/balances/{asset_id}?chain={}", c.as_str()),
            None => format!("/v1/balances/{asset_id}"),
        };
        self.send_empty(Method::GET, &path_and_query).await
    }

    /// Calls `POST /v1/withdrawals`, sending `Idempotency-Key` header when supplied
    /// (or falling back to `req.idempotency_key`).
    pub async fn create_withdrawal(
        &self,
        req: &CreateWithdrawalRequest,
        idempotency_key: Option<&str>,
    ) -> SigwardResult<WithdrawalResponse> {
        let idem = idempotency_key.or(req.idempotency_key.as_deref());
        self.send_json(Method::POST, "/v1/withdrawals", Some(req), idem)
            .await
    }

    /// Calls `GET /v1/transactions/{id_or_hash}` to retrieve transaction status and metadata.
    pub async fn get_transaction(&self, id_or_hash: &str) -> SigwardResult<TransactionDto> {
        let path_and_query = format!("/v1/transactions/{id_or_hash}");
        self.send_empty(Method::GET, &path_and_query).await
    }

    /// Calls `GET /v1/transactions/{id_or_hash}?refresh=true` to force an on-chain status refresh.
    pub async fn get_transaction_refreshed(
        &self,
        id_or_hash: &str,
    ) -> SigwardResult<TransactionDto> {
        let path_and_query = format!("/v1/transactions/{id_or_hash}?refresh=true");
        self.send_empty(Method::GET, &path_and_query).await
    }

    async fn send_empty<R: DeserializeOwned>(
        &self,
        method: Method,
        path_and_query: &str,
    ) -> SigwardResult<R> {
        self.send_raw(method, path_and_query, Vec::new(), None)
            .await
    }

    async fn send_json<B: Serialize, R: DeserializeOwned>(
        &self,
        method: Method,
        path_and_query: &str,
        body: Option<&B>,
        idempotency_key: Option<&str>,
    ) -> SigwardResult<R> {
        let body_bytes = match body {
            Some(payload) => serde_json::to_vec(payload).map_err(|e| {
                SigwardError::Validation(format!("request serialization failed: {e}"))
            })?,
            None => Vec::new(),
        };
        self.send_raw(method, path_and_query, body_bytes, idempotency_key)
            .await
    }

    async fn send_raw<R: DeserializeOwned>(
        &self,
        method: Method,
        path_and_query: &str,
        body_bytes: Vec<u8>,
        idempotency_key: Option<&str>,
    ) -> SigwardResult<R> {
        let timestamp = Utc::now().timestamp();
        let signature = sign_request_payload(
            self.config.signature_algorithm,
            self.config.api_secret.as_bytes(),
            method.as_str(),
            path_and_query,
            timestamp,
            &body_bytes,
        )?;

        let url = format!("{}{}", self.config.base_url, path_and_query);
        let mut req_builder = self
            .http
            .request(method, &url)
            .header("X-API-Key", &self.config.api_key)
            .header("X-Timestamp", timestamp.to_string())
            .header("X-Signature", signature);

        if let Some(key) = idempotency_key {
            if !key.trim().is_empty() {
                req_builder = req_builder.header("Idempotency-Key", key.trim());
            }
        }

        if !body_bytes.is_empty() {
            req_builder = req_builder
                .header("Content-Type", "application/json")
                .body(body_bytes);
        }

        let resp = req_builder
            .send()
            .await
            .map_err(|e| SigwardError::Rpc(format!("HTTP request failed: {e}")))?;

        if !resp.status().is_success() {
            return Err(decode_error_response(resp).await);
        }

        resp.json::<R>()
            .await
            .map_err(|e| SigwardError::Rpc(format!("failed to deserialize response: {e}")))
    }
}

async fn decode_error_response(resp: reqwest::Response) -> SigwardError {
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if let Ok(env) = serde_json::from_str::<ApiErrorResponse>(&text) {
        return map_api_error(env);
    }
    match status.as_u16() {
        400 => SigwardError::Validation(text),
        401 => SigwardError::Unauthorized(text),
        403 => SigwardError::Forbidden(text),
        404 => SigwardError::NotFound(text),
        409 => SigwardError::Conflict(text),
        429 => SigwardError::RateLimited(text),
        _ => SigwardError::Rpc(format!("HTTP {status}: {text}")),
    }
}

fn map_api_error(env: ApiErrorResponse) -> SigwardError {
    let msg = env.message;
    match env.code {
        ErrorCode::ValidationError => SigwardError::Validation(msg),
        ErrorCode::Unauthorized => SigwardError::Unauthorized(msg),
        ErrorCode::Forbidden => SigwardError::Forbidden(msg),
        ErrorCode::NotFound => SigwardError::NotFound(msg),
        ErrorCode::Conflict => SigwardError::Conflict(msg),
        ErrorCode::IdempotencyConflict => SigwardError::IdempotencyConflict(msg),
        ErrorCode::InsufficientBalance => SigwardError::Validation(msg),
        ErrorCode::InvalidAddress => SigwardError::InvalidAddress(msg),
        ErrorCode::AssetNotSupported => SigwardError::AssetNotSupported(msg),
        ErrorCode::ChainNotSupported => SigwardError::ChainNotSupported(msg),
        ErrorCode::TransactionBlocked => SigwardError::TransactionBlocked(msg),
        ErrorCode::ApprovalRequired => SigwardError::ApprovalRequired(msg),
        ErrorCode::CircuitBreakerTripped => SigwardError::CircuitBreakerTripped(msg),
        ErrorCode::SignerUnavailable => SigwardError::SignerUnavailable(msg),
        ErrorCode::SigningFailed => SigwardError::SigningFailed(msg),
        ErrorCode::BroadcastFailed => SigwardError::BroadcastFailed(msg),
        ErrorCode::RpcError => SigwardError::Rpc(msg),
        ErrorCode::DatabaseError => SigwardError::Database(msg),
        ErrorCode::RateLimited => SigwardError::RateLimited(msg),
        ErrorCode::InternalError => SigwardError::Internal(msg),
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use rust_decimal::Decimal;
    use sigward_models::{
        AddressStatus, AddressStrategy, ComponentHealth, FeeLevel, FeeTierDto, TransactionStatus,
    };
    use uuid::Uuid;
    use wiremock::matchers::{header, header_exists, method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;

    #[test]
    fn canonical_signature_matches_expected_hmac_sha256() {
        let body = br#"{"asset_id":"ETH"}"#;
        let ts = 1_700_000_000i64;
        let canonical = canonical_signing_string("POST", "/v1/addresses", ts, body);
        let expected_hash = hex::encode(Sha256::digest(body));
        assert_eq!(
            canonical,
            format!("POST\n/v1/addresses\n1700000000\n{expected_hash}")
        );

        let sig = sign_request_payload(
            SignatureAlgorithm::HmacSha256,
            b"super-secret",
            "post",
            "/v1/addresses",
            ts,
            body,
        )
        .unwrap();
        assert!(sig.starts_with("sha256="));
        assert_eq!(sig.len(), "sha256=".len() + 64);
    }

    #[tokio::test]
    async fn client_sends_signed_headers_and_maps_api_errors() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/health"))
            .respond_with(ResponseTemplate::new(200).set_body_json(HealthResponse {
                status: "ok".to_string(),
                version: "0.1.0".to_string(),
                database: ComponentHealth {
                    healthy: true,
                    detail: None,
                },
                signer: ComponentHealth {
                    healthy: true,
                    detail: None,
                },
                checked_at: Utc::now(),
            }))
            .mount(&server)
            .await;

        let addr_resp = DepositAddressResponse {
            id: Uuid::new_v4(),
            account_id: Uuid::new_v4(),
            chain: ChainId::Xrpl,
            asset_id: "XRP".to_string(),
            address: "rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe".to_string(),
            memo_tag: Some("100000".to_string()),
            address_strategy: AddressStrategy::SharedOmnibusWithTag,
            derivation_path: "m/44'/144'/0'/0/0".to_string(),
            derivation_index: 100_000,
            status: AddressStatus::Active,
            external_user_id: Some("usr-1".to_string()),
            created_at: Utc::now(),
        };

        Mock::given(method("POST"))
            .and(path("/v1/addresses"))
            .and(header("X-API-Key", "gw-key"))
            .and(header_exists("X-Timestamp"))
            .and(header_exists("X-Signature"))
            .respond_with(ResponseTemplate::new(201).set_body_json(&addr_resp))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/v1/fees/estimate"))
            .and(header("X-API-Key", "gw-key"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(EstimateFeeResponse {
                    chain: ChainId::Ethereum,
                    asset_id: "ETH".to_string(),
                    fee_asset_id: "ETH".to_string(),
                    selected_level: FeeLevel::Standard,
                    estimated_fee: Decimal::from_str("0.0005").unwrap(),
                    tiers: FeeTierDto {
                        economy: Decimal::from_str("0.0003").unwrap(),
                        standard: Decimal::from_str("0.0005").unwrap(),
                        priority: Decimal::from_str("0.0008").unwrap(),
                    },
                    gas_limit: Some(21_000),
                    quoted_at: Utc::now(),
                }),
            )
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/v1/balances/USDT_ETH"))
            .and(query_param("chain", "ethereum"))
            .and(header("X-API-Key", "gw-key"))
            .respond_with(ResponseTemplate::new(200).set_body_json(BalanceResponse {
                asset_id: "USDT_ETH".to_string(),
                chain: ChainId::Ethereum,
                total_confirmed: Decimal::from_str("500").unwrap(),
                total_unconfirmed: Decimal::ZERO,
                total_locked: Decimal::from_str("50").unwrap(),
                available: Decimal::from_str("450").unwrap(),
                wallets: Vec::new(),
            }))
            .mount(&server)
            .await;

        let wdr_id = Uuid::new_v4();
        Mock::given(method("POST"))
            .and(path("/v1/withdrawals"))
            .and(header("X-API-Key", "gw-key"))
            .and(header("Idempotency-Key", "idem-abc"))
            .respond_with(
                ResponseTemplate::new(201).set_body_json(WithdrawalResponse {
                    id: wdr_id,
                    external_id: Some("ext-1".to_string()),
                    chain: ChainId::Ethereum,
                    asset_id: "ETH".to_string(),
                    to_address: "0x000000000000000000000000000000000000dEaD".to_string(),
                    memo_tag: None,
                    amount: Decimal::from_str("0.1").unwrap(),
                    fee: Some(Decimal::from_str("0.0005").unwrap()),
                    fee_asset_id: Some("ETH".to_string()),
                    tx_hash: Some("0xabc".to_string()),
                    status: TransactionStatus::Confirming,
                    requires_approval: false,
                    created_at: Utc::now(),
                }),
            )
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/v1/transactions/blocked-tx"))
            .respond_with(ResponseTemplate::new(403).set_body_json(ApiErrorResponse {
                code: ErrorCode::TransactionBlocked,
                message: "blacklisted".to_string(),
                request_id: None,
                details: None,
            }))
            .mount(&server)
            .await;

        let client =
            SigwardClient::new(ClientConfig::new(server.uri(), "gw-key", "gw-secret-123")).unwrap();

        let h = client.health().await.unwrap();
        assert_eq!(h.status, "ok");

        let a = client
            .allocate_address(&CreateDepositAddressRequest {
                asset_id: "XRP".to_string(),
                chain: Some(ChainId::Xrpl),
                account_id: None,
                external_user_id: Some("usr-1".to_string()),
                callback_url: None,
                label: None,
            })
            .await
            .unwrap();
        assert_eq!(a.memo_tag.as_deref(), Some("100000"));

        let fee = client
            .estimate_fee(&EstimateFeeRequest {
                asset_id: "ETH".to_string(),
                chain: Some(ChainId::Ethereum),
                to_address: "0x000000000000000000000000000000000000dEaD".to_string(),
                amount: Decimal::from_str("0.1").unwrap(),
                fee_level: FeeLevel::Standard,
            })
            .await
            .unwrap();
        assert_eq!(fee.estimated_fee, Decimal::from_str("0.0005").unwrap());

        let bal = client
            .get_balance("USDT_ETH", Some(ChainId::Ethereum))
            .await
            .unwrap();
        assert_eq!(bal.available, Decimal::from_str("450").unwrap());

        let wdr = client
            .create_withdrawal(
                &CreateWithdrawalRequest {
                    external_id: Some("ext-1".to_string()),
                    idempotency_key: None,
                    source_account_id: None,
                    asset_id: "ETH".to_string(),
                    chain: Some(ChainId::Ethereum),
                    to_address: "0x000000000000000000000000000000000000dEaD".to_string(),
                    memo_tag: None,
                    amount: Decimal::from_str("0.1").unwrap(),
                    fee_level: FeeLevel::Standard,
                    callback_url: None,
                    note: None,
                    metadata: None,
                },
                Some("idem-abc"),
            )
            .await
            .unwrap();
        assert_eq!(wdr.id, wdr_id);
        assert_eq!(wdr.status, TransactionStatus::Confirming);

        let err = client.get_transaction("blocked-tx").await.unwrap_err();
        assert_eq!(err.code(), ErrorCode::TransactionBlocked);
    }
}
