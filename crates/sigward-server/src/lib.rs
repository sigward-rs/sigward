//! Axum 0.8 REST API server, HMAC-SHA256 + RBAC authentication middleware,
//! hardened CORS, Prometheus metrics, OpenAPI 3.1 spec, and optional Fireblocks
//! compatibility facade for Sigward.

pub mod auth;
pub mod error;
pub mod metrics;
pub mod openapi;
pub mod routes;

use std::net::SocketAddr;
use std::sync::Arc;

use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::{HeaderName, HeaderValue, Method};
use axum::{middleware, Router};
use sigward_core::{ApprovalService, CustodyService};
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::trace::TraceLayer;

pub use auth::{
    canonical_signing_string, compute_canonical_signature, hmac_auth_middleware,
    require_admin_role, require_gateway_role, verify_hmac_signature, ApiKeyAuthenticator,
    ApiKeyRecord, AuthLayerState, AuthenticatedCaller, InMemoryApiKeyStore, PostgresApiKeyStore,
    HEADER_API_KEY, HEADER_SIGNATURE, HEADER_TIMESTAMP, REPLAY_WINDOW_SECS,
};
pub use error::{ApiError, ApiResult};
pub use metrics::ServerMetrics;
pub use openapi::openapi_spec;

/// Default maximum HTTP request body size (1 MiB).
pub const DEFAULT_MAX_BODY_BYTES: usize = 1024 * 1024;

/// Runtime configuration for the Sigward HTTP server.
#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub bind_addr: SocketAddr,
    /// Explicit CORS allowed origins (`SIGWARD_CORS_ORIGINS`, comma-separated).
    /// Empty by default = deny all cross-origin requests (NEVER `Any`).
    pub cors_allowed_origins: Vec<String>,
    /// Enables the thin Fireblocks compatibility facade at `/compat/fireblocks/*` (default `true`).
    pub enable_fireblocks_compat: bool,
    /// Maximum allowed HTTP request body size in bytes.
    pub max_body_bytes: usize,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 8950)),
            cors_allowed_origins: Vec::new(),
            enable_fireblocks_compat: true,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
        }
    }
}

impl ServerConfig {
    /// Builds [`ServerConfig`] reading `SIGWARD_BIND_ADDR`, `SIGWARD_CORS_ORIGINS`,
    /// and `SIGWARD_ENABLE_FIREBLOCKS_COMPAT` from environment variables.
    pub fn from_env() -> Self {
        let mut cfg = Self::default();
        if let Ok(raw_bind) = std::env::var("SIGWARD_BIND_ADDR") {
            if let Ok(addr) = raw_bind.trim().parse::<SocketAddr>() {
                cfg.bind_addr = addr;
            }
        }
        if let Ok(raw_origins) = std::env::var("SIGWARD_CORS_ORIGINS") {
            cfg.cors_allowed_origins = parse_cors_origins(&raw_origins);
        }
        if let Ok(raw_fb) = std::env::var("SIGWARD_ENABLE_FIREBLOCKS_COMPAT") {
            cfg.enable_fireblocks_compat = !matches!(
                raw_fb.trim().to_ascii_lowercase().as_str(),
                "0" | "false" | "no" | "off"
            );
        }
        cfg
    }
}

/// Parses a comma-separated list of CORS origin strings, ignoring empty entries and `*` wildcards.
pub fn parse_cors_origins(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "*")
        .map(ToString::to_string)
        .collect()
}

/// Shared dependency container wired into [`build_router`].
#[derive(Clone)]
pub struct AppState {
    pub custody: Arc<CustodyService>,
    pub approvals: Arc<ApprovalService>,
    pub authenticator: Arc<dyn ApiKeyAuthenticator>,
    pub config: ServerConfig,
    pub metrics: Arc<ServerMetrics>,
}

impl AppState {
    pub fn new(
        custody: Arc<CustodyService>,
        approvals: Arc<ApprovalService>,
        authenticator: Arc<dyn ApiKeyAuthenticator>,
        config: ServerConfig,
    ) -> Self {
        Self {
            custody,
            approvals,
            authenticator,
            config,
            metrics: Arc::new(ServerMetrics::new()),
        }
    }
}

/// Builds a hardened [`CorsLayer`] permitting ONLY explicitly configured origins.
/// When `allowed_origins` is empty, cross-origin requests are denied (never `Any`).
pub fn build_cors_layer(allowed_origins: &[String]) -> CorsLayer {
    let parsed_origins: Vec<HeaderValue> = allowed_origins
        .iter()
        .filter(|o| o.trim() != "*")
        .filter_map(|o| HeaderValue::from_str(o.trim()).ok())
        .collect();

    CorsLayer::new()
        .allow_origin(AllowOrigin::list(parsed_origins))
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .allow_headers([
            CONTENT_TYPE,
            AUTHORIZATION,
            HeaderName::from_static(HEADER_API_KEY),
            HeaderName::from_static(HEADER_TIMESTAMP),
            HeaderName::from_static(HEADER_SIGNATURE),
            HeaderName::from_static("idempotency-key"),
        ])
}

/// Builds the full Axum 0.8 router with public ops routes, HMAC-authenticated + RBAC-gated
/// `/v1/*` gateway routes, `/v1/admin/*` operator/approver routes, optional `/compat/fireblocks/*`
/// routes, Prometheus metrics instrumentation, body size limit, and hardened CORS.
pub fn build_router(state: Arc<AppState>) -> Router {
    let auth_state = AuthLayerState {
        authenticator: Arc::clone(&state.authenticator),
        max_body_bytes: state.config.max_body_bytes,
    };

    // Public operational routes (no HMAC auth required).
    let ops_routes = routes::ops::router();

    // Gateway-role routes (`/v1/*` + optional `/compat/fireblocks/*`).
    let mut gateway_routes = routes::v1::router();
    if state.config.enable_fireblocks_compat {
        gateway_routes = gateway_routes.merge(routes::fireblocks::router());
    }
    let gateway_routes = gateway_routes
        .route_layer(middleware::from_fn(require_gateway_role))
        .route_layer(middleware::from_fn_with_state(
            auth_state.clone(),
            hmac_auth_middleware,
        ));

    // Operator / Approver routes (`/v1/admin/*`).
    let admin_routes = routes::admin::router()
        .route_layer(middleware::from_fn(require_admin_role))
        .route_layer(middleware::from_fn_with_state(
            auth_state,
            hmac_auth_middleware,
        ));

    let cors = build_cors_layer(&state.config.cors_allowed_origins);

    Router::new()
        .merge(ops_routes)
        .merge(gateway_routes)
        .merge(admin_routes)
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state.metrics),
            metrics::metrics_middleware,
        ))
        .layer(RequestBodyLimitLayer::new(state.config.max_body_bytes))
        .layer(cors)
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

/// Starts the Axum 0.8 HTTP server on `config.bind_addr`.
pub async fn serve(config: ServerConfig, state: Arc<AppState>) -> anyhow::Result<()> {
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind(config.bind_addr).await?;
    tracing::info!(
        addr = %config.bind_addr,
        fireblocks_compat = config.enable_fireblocks_compat,
        cors_origins = config.cors_allowed_origins.len(),
        "sigward-server listening"
    );
    axum::serve(listener, app).await?;
    Ok(())
}

/// Starts the Axum 0.8 HTTP server on `config.bind_addr` with a graceful shutdown signal.
pub async fn serve_with_shutdown<F>(
    config: ServerConfig,
    state: Arc<AppState>,
    shutdown: F,
) -> anyhow::Result<()>
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind(config.bind_addr).await?;
    tracing::info!(
        addr = %config.bind_addr,
        fireblocks_compat = config.enable_fireblocks_compat,
        cors_origins = config.cors_allowed_origins.len(),
        "sigward-server listening"
    );
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_cors_origins_strips_wildcards_and_blanks() {
        let origins = parse_cors_origins("https://a.example, *, , https://b.example ");
        assert_eq!(origins, vec!["https://a.example", "https://b.example"]);
        assert!(parse_cors_origins("*").is_empty());
    }

    #[test]
    fn postgres_api_key_secret_aes_gcm_roundtrip() {
        use aes_gcm::aead::{Aead, KeyInit};
        use aes_gcm::{Aes256Gcm, Nonce};

        let key = [0x42u8; 32];
        let nonce = [0x11u8; 12];
        let plaintext = b"super-secret-hmac-key";
        let ct = PostgresApiKeyStore::encrypt_secret(&key, &nonce, plaintext).unwrap();
        assert_ne!(ct.as_slice(), plaintext);

        let cipher = Aes256Gcm::new_from_slice(&key).unwrap();
        let dec = cipher
            .decrypt(Nonce::from_slice(&nonce), ct.as_slice())
            .unwrap();
        assert_eq!(dec.as_slice(), plaintext);
    }
}
