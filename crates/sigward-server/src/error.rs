//! HTTP error envelope mapping [`SigwardError`] onto canonical status codes and JSON bodies.

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use sigward_models::SigwardError;

/// Axum-compatible wrapper around [`SigwardError`].
#[derive(Debug)]
pub struct ApiError(pub SigwardError);

impl From<SigwardError> for ApiError {
    fn from(err: SigwardError) -> Self {
        Self(err)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let code = self.0.code();
        let status =
            StatusCode::from_u16(code.http_status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let body = self.0.to_api_response(None);
        (status, Json(body)).into_response()
    }
}

pub type ApiResult<T> = Result<T, ApiError>;
