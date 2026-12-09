//! Public operational endpoints (`/health`, `/metrics`, `/openapi.json`).

use std::sync::Arc;

use axum::extract::State;
use axum::http::header::CONTENT_TYPE;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};

use crate::openapi::openapi_spec;
use crate::AppState;

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/health", get(health_handler))
        .route("/metrics", get(metrics_handler))
        .route("/openapi.json", get(openapi_handler))
}

async fn health_handler(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let resp = state.custody.health(env!("CARGO_PKG_VERSION")).await;
    let status = if resp.status == "ok" {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (status, Json(resp))
}

async fn metrics_handler(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let text = state.metrics.render_prometheus_text();
    (
        StatusCode::OK,
        [(CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8")],
        text,
    )
}

async fn openapi_handler() -> Json<serde_json::Value> {
    Json(openapi_spec())
}
