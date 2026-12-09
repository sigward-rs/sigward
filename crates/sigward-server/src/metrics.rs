//! Prometheus metrics registry and HTTP request instrumentation for `sigward-server`.

use std::sync::Arc;
use std::time::Instant;

use axum::extract::{MatchedPath, Request, State};
use axum::middleware::Next;
use axum::response::Response;
use prometheus::{
    Encoder, HistogramOpts, HistogramVec, IntCounterVec, Opts, Registry, TextEncoder,
};

/// Server-scoped Prometheus metrics container.
#[derive(Clone)]
pub struct ServerMetrics {
    registry: Registry,
    http_requests_total: IntCounterVec,
    http_request_duration_seconds: HistogramVec,
    withdrawals_total: IntCounterVec,
}

impl Default for ServerMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl ServerMetrics {
    pub fn new() -> Self {
        let registry = Registry::new();

        let http_requests_total = IntCounterVec::new(
            Opts::new(
                "sigward_http_requests_total",
                "Total HTTP requests processed by sigward-server",
            ),
            &["method", "route", "status"],
        )
        .expect("valid http_requests_total metric");

        let http_request_duration_seconds = HistogramVec::new(
            HistogramOpts::new(
                "sigward_http_request_duration_seconds",
                "HTTP request latency in seconds",
            )
            .buckets(vec![
                0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0,
            ]),
            &["method", "route"],
        )
        .expect("valid http_request_duration_seconds metric");

        let withdrawals_total = IntCounterVec::new(
            Opts::new(
                "sigward_withdrawals_total",
                "Total withdrawal requests processed by chain and status",
            ),
            &["chain", "status"],
        )
        .expect("valid withdrawals_total metric");

        registry
            .register(Box::new(http_requests_total.clone()))
            .expect("register http_requests_total");
        registry
            .register(Box::new(http_request_duration_seconds.clone()))
            .expect("register http_request_duration_seconds");
        registry
            .register(Box::new(withdrawals_total.clone()))
            .expect("register withdrawals_total");

        Self {
            registry,
            http_requests_total,
            http_request_duration_seconds,
            withdrawals_total,
        }
    }

    pub fn record_withdrawal(&self, chain: &str, status: &str) {
        self.withdrawals_total
            .with_label_values(&[chain, status])
            .inc();
    }

    pub fn record_http(&self, method: &str, route: &str, status: u16, elapsed_secs: f64) {
        let status_str = status.to_string();
        self.http_requests_total
            .with_label_values(&[method, route, &status_str])
            .inc();
        self.http_request_duration_seconds
            .with_label_values(&[method, route])
            .observe(elapsed_secs);
    }

    /// Encodes all gathered metrics in Prometheus text exposition format.
    pub fn render_prometheus_text(&self) -> String {
        let encoder = TextEncoder::new();
        let metric_families = self.registry.gather();
        let mut buffer = Vec::new();
        if encoder.encode(&metric_families, &mut buffer).is_ok() {
            String::from_utf8(buffer).unwrap_or_default()
        } else {
            String::new()
        }
    }
}

/// Axum middleware recording request count and latency in [`ServerMetrics`].
pub async fn metrics_middleware(
    State(metrics): State<Arc<ServerMetrics>>,
    req: Request,
    next: Next,
) -> Response {
    let start = Instant::now();
    let method = req.method().as_str().to_string();
    let route = req
        .extensions()
        .get::<MatchedPath>()
        .map(|p| p.as_str().to_string())
        .unwrap_or_else(|| req.uri().path().to_string());

    let response = next.run(req).await;
    let status = response.status().as_u16();
    metrics.record_http(&method, &route, status, start.elapsed().as_secs_f64());
    response
}
