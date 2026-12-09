//! Axum 0.8 REST API server for Sigward.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::{routing::get, Json, Router};
use chrono::Utc;
use sigward_core::VaultCore;
use sigward_models::{ComponentHealth, HealthResponse};

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub bind_addr: SocketAddr,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 8950)),
        }
    }
}

/// Builds the Axum router (full REST routes & auth middleware implemented in Wave 3).
pub fn build_router(_core: Arc<VaultCore>) -> Router {
    Router::new().route("/health", get(health_handler))
}

async fn health_handler() -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok".to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        database: ComponentHealth {
            healthy: true,
            detail: None,
        },
        signer: ComponentHealth {
            healthy: true,
            detail: None,
        },
        checked_at: Utc::now(),
    })
}

/// Starts the Axum HTTP server on `config.bind_addr`.
pub async fn serve(config: ServerConfig, core: Arc<VaultCore>) -> anyhow::Result<()> {
    let app = build_router(core);
    let listener = tokio::net::TcpListener::bind(config.bind_addr).await?;
    tracing::info!(addr = %config.bind_addr, "sigward-server listening");
    axum::serve(listener, app).await?;
    Ok(())
}
