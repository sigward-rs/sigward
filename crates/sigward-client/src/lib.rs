//! Typed async Rust SDK for interacting with a Sigward REST API server.

use std::time::Duration;

use sigward_models::{HealthResponse, SignatureAlgorithm, SigwardError, SigwardResult};

#[derive(Debug, Clone)]
pub struct ClientConfig {
    pub base_url: String,
    pub api_key: String,
    pub api_secret: String,
    pub signature_algorithm: SignatureAlgorithm,
    pub timeout: Duration,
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
}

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

    pub async fn health(&self) -> SigwardResult<HealthResponse> {
        let url = format!("{}/health", self.config.base_url);
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| SigwardError::Rpc(format!("health request failed: {e}")))?;
        resp.json::<HealthResponse>()
            .await
            .map_err(|e| SigwardError::Rpc(format!("invalid health response: {e}")))
    }
}
