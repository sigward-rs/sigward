//! Background deposit monitoring, confirmation tracking, sweeping, and webhook dispatch.

use std::sync::Arc;
use std::time::Duration;

use sigward_core::VaultCore;

#[derive(Debug, Clone)]
pub struct MonitorConfig {
    pub poll_interval: Duration,
    pub sweep_interval: Duration,
    pub webhook_interval: Duration,
}

impl Default for MonitorConfig {
    fn default() -> Self {
        Self {
            poll_interval: Duration::from_secs(15),
            sweep_interval: Duration::from_secs(60),
            webhook_interval: Duration::from_secs(5),
        }
    }
}

/// Runs the background monitor loops (full implementation wired in Wave 3).
pub async fn run_monitor(config: MonitorConfig, _core: Arc<VaultCore>) -> anyhow::Result<()> {
    tracing::info!(
        poll_secs = config.poll_interval.as_secs(),
        sweep_secs = config.sweep_interval.as_secs(),
        "sigward-monitor scaffold ready"
    );
    Ok(())
}
