use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Machine-readable canonical API error codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorCode {
    ValidationError,
    Unauthorized,
    Forbidden,
    NotFound,
    Conflict,
    IdempotencyConflict,
    InsufficientBalance,
    InvalidAddress,
    AssetNotSupported,
    ChainNotSupported,
    TransactionBlocked,
    ApprovalRequired,
    CircuitBreakerTripped,
    SignerUnavailable,
    SigningFailed,
    BroadcastFailed,
    RpcError,
    DatabaseError,
    RateLimited,
    InternalError,
}

impl ErrorCode {
    /// Canonical HTTP status code for this error category.
    pub const fn http_status(&self) -> u16 {
        match self {
            ErrorCode::ValidationError
            | ErrorCode::InvalidAddress
            | ErrorCode::AssetNotSupported
            | ErrorCode::ChainNotSupported => 400,
            ErrorCode::Unauthorized => 401,
            ErrorCode::Forbidden | ErrorCode::TransactionBlocked => 403,
            ErrorCode::NotFound => 404,
            ErrorCode::Conflict | ErrorCode::IdempotencyConflict => 409,
            ErrorCode::InsufficientBalance | ErrorCode::ApprovalRequired => 422,
            ErrorCode::RateLimited => 429,
            ErrorCode::CircuitBreakerTripped | ErrorCode::SignerUnavailable => 503,
            ErrorCode::SigningFailed | ErrorCode::BroadcastFailed | ErrorCode::RpcError => 502,
            ErrorCode::DatabaseError | ErrorCode::InternalError => 500,
        }
    }
}

/// Standard HTTP error envelope returned by all Sigward REST endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiErrorResponse {
    pub code: ErrorCode,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<serde_json::Value>,
}

/// Unified domain error type across Sigward crates.
#[derive(Debug, Error)]
pub enum SigwardError {
    #[error("validation error: {0}")]
    Validation(String),

    #[error("unauthorized: {0}")]
    Unauthorized(String),

    #[error("forbidden: {0}")]
    Forbidden(String),

    #[error("resource not found: {0}")]
    NotFound(String),

    #[error("conflict: {0}")]
    Conflict(String),

    #[error("idempotency conflict: {0}")]
    IdempotencyConflict(String),

    #[error("insufficient balance: required {required}, available {available}")]
    InsufficientBalance {
        required: Decimal,
        available: Decimal,
    },

    #[error("invalid address: {0}")]
    InvalidAddress(String),

    #[error("asset not supported: {0}")]
    AssetNotSupported(String),

    #[error("chain not supported: {0}")]
    ChainNotSupported(String),

    #[error("transaction blocked by policy: {0}")]
    TransactionBlocked(String),

    #[error("approval required: {0}")]
    ApprovalRequired(String),

    #[error("signer circuit breaker tripped: {0}")]
    CircuitBreakerTripped(String),

    #[error("signer unavailable: {0}")]
    SignerUnavailable(String),

    #[error("key derivation error: {0}")]
    KeyDerivation(String),

    #[error("encryption error: {0}")]
    Encryption(String),

    #[error("decryption error: {0}")]
    Decryption(String),

    #[error("signing failed: {0}")]
    SigningFailed(String),

    #[error("broadcast failed: {0}")]
    BroadcastFailed(String),

    #[error("chain RPC error: {0}")]
    Rpc(String),

    #[error("database error: {0}")]
    Database(String),

    #[error("configuration error: {0}")]
    Configuration(String),

    #[error("webhook error: {0}")]
    Webhook(String),

    #[error("rate limited: {0}")]
    RateLimited(String),

    #[error("internal error: {0}")]
    Internal(String),
}

impl SigwardError {
    pub const fn code(&self) -> ErrorCode {
        match self {
            SigwardError::Validation(_) | SigwardError::KeyDerivation(_) => {
                ErrorCode::ValidationError
            }
            SigwardError::Unauthorized(_) => ErrorCode::Unauthorized,
            SigwardError::Forbidden(_) => ErrorCode::Forbidden,
            SigwardError::NotFound(_) => ErrorCode::NotFound,
            SigwardError::Conflict(_) => ErrorCode::Conflict,
            SigwardError::IdempotencyConflict(_) => ErrorCode::IdempotencyConflict,
            SigwardError::InsufficientBalance { .. } => ErrorCode::InsufficientBalance,
            SigwardError::InvalidAddress(_) => ErrorCode::InvalidAddress,
            SigwardError::AssetNotSupported(_) => ErrorCode::AssetNotSupported,
            SigwardError::ChainNotSupported(_) => ErrorCode::ChainNotSupported,
            SigwardError::TransactionBlocked(_) => ErrorCode::TransactionBlocked,
            SigwardError::ApprovalRequired(_) => ErrorCode::ApprovalRequired,
            SigwardError::CircuitBreakerTripped(_) => ErrorCode::CircuitBreakerTripped,
            SigwardError::SignerUnavailable(_) => ErrorCode::SignerUnavailable,
            SigwardError::SigningFailed(_) => ErrorCode::SigningFailed,
            SigwardError::BroadcastFailed(_) => ErrorCode::BroadcastFailed,
            SigwardError::Rpc(_) => ErrorCode::RpcError,
            SigwardError::Database(_) => ErrorCode::DatabaseError,
            SigwardError::RateLimited(_) => ErrorCode::RateLimited,
            SigwardError::Encryption(_)
            | SigwardError::Decryption(_)
            | SigwardError::Configuration(_)
            | SigwardError::Webhook(_)
            | SigwardError::Internal(_) => ErrorCode::InternalError,
        }
    }

    pub fn to_api_response(&self, request_id: Option<String>) -> ApiErrorResponse {
        ApiErrorResponse {
            code: self.code(),
            message: self.to_string(),
            request_id,
            details: None,
        }
    }
}

pub type SigwardResult<T> = Result<T, SigwardError>;
