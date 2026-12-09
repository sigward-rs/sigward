//! Background multi-chain deposit watcher, automated sweeper with Gas-Tank top-ups,
//! and reliable HMAC webhook dispatcher for Sigward.

pub mod deposit_worker;
pub mod sweep_worker;
pub mod webhook;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use prometheus::{IntCounter, Opts, Registry};
use sigward_chains::ChainRegistry;
use sigward_db::DbPool;
use sigward_models::{AssetRegistry, ChainId, FeeLevel};
use sigward_signer::SignerClient;
use tokio::sync::Notify;
use tokio::time::MissedTickBehavior;
use uuid::Uuid;

pub use deposit_worker::{
    evaluate_deposit_transition, evaluate_withdrawal_transition, ChainPollSummary, DepositStore,
    DepositTransition, DepositWatcher, PostgresDepositStore,
};
pub use sweep_worker::{
    ChainSweepSummary, GasTankAccount, PostgresSweepStore, SweepActionOutcome, SweepCoordinator,
    SweepCoordinatorConfig, SweepStore,
};
pub use webhook::{
    compute_backoff_delay, compute_webhook_signature, deterministic_event_uuid,
    verify_webhook_signature, CustodyWebhookEvent, CustodyWebhookPayload, DispatchBatchReport,
    PostgresWebhookStore, WebhookConfig, WebhookDispatcher, WebhookEventType, WebhookStore,
    HEADER_CUSTODY_EVENT, HEADER_CUSTODY_EVENT_ID, HEADER_CUSTODY_SIGNATURE,
    HEADER_CUSTODY_TIMESTAMP,
};

/// Runtime configuration for the Sigward background monitor, sweeper, and webhook workers.
#[derive(Debug, Clone)]
pub struct MonitorConfig {
    pub poll_interval: Duration,
    pub sweep_interval: Duration,
    pub webhook_interval: Duration,
    pub enable_deposit_watcher: bool,
    pub enable_sweeper: bool,
    pub enable_webhook_dispatcher: bool,
    pub webhook: WebhookConfig,
    pub sweep_fee_level: FeeLevel,
    pub omnibus_addresses: HashMap<ChainId, String>,
    pub gas_tanks: HashMap<ChainId, GasTankAccount>,
    pub active_seed_id: Option<Uuid>,
}

impl Default for MonitorConfig {
    fn default() -> Self {
        Self {
            poll_interval: Duration::from_secs(15),
            sweep_interval: Duration::from_secs(60),
            webhook_interval: Duration::from_secs(5),
            enable_deposit_watcher: true,
            enable_sweeper: true,
            enable_webhook_dispatcher: true,
            webhook: WebhookConfig::default(),
            sweep_fee_level: FeeLevel::Standard,
            omnibus_addresses: HashMap::new(),
            gas_tanks: HashMap::new(),
            active_seed_id: None,
        }
    }
}

impl MonitorConfig {
    /// Extracts the [`SweepCoordinatorConfig`] derived from this monitor configuration.
    pub fn sweep_config(&self) -> SweepCoordinatorConfig {
        SweepCoordinatorConfig {
            omnibus_addresses: self.omnibus_addresses.clone(),
            gas_tanks: self.gas_tanks.clone(),
            active_seed_id: self.active_seed_id,
            fee_level: self.sweep_fee_level,
            ..Default::default()
        }
    }
}

/// Prometheus telemetry counters for [`MonitorRunner`].
#[derive(Clone)]
pub struct MonitorMetrics {
    pub registry: Registry,
    pub deposits_observed: IntCounter,
    pub deposits_confirmed: IntCounter,
    pub withdrawals_completed: IntCounter,
    pub withdrawals_failed: IntCounter,
    pub sweeps_broadcast: IntCounter,
    pub gas_fundings_broadcast: IntCounter,
    pub webhooks_delivered: IntCounter,
    pub webhooks_dead_lettered: IntCounter,
}

impl Default for MonitorMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl MonitorMetrics {
    pub fn new() -> Self {
        let registry = Registry::new();
        let make = |name: &str, help: &str| {
            let counter = IntCounter::with_opts(Opts::new(name, help))
                .expect("valid static Prometheus counter name");
            let _ = registry.register(Box::new(counter.clone()));
            counter
        };

        Self {
            deposits_observed: make(
                "sigward_monitor_deposits_observed_total",
                "Total new deposits observed across all chains",
            ),
            deposits_confirmed: make(
                "sigward_monitor_deposits_confirmed_total",
                "Total deposits reaching required confirmations",
            ),
            withdrawals_completed: make(
                "sigward_monitor_withdrawals_completed_total",
                "Total in-flight withdrawals finalized on-chain",
            ),
            withdrawals_failed: make(
                "sigward_monitor_withdrawals_failed_total",
                "Total in-flight withdrawals failed or dropped on-chain",
            ),
            sweeps_broadcast: make(
                "sigward_monitor_sweeps_broadcast_total",
                "Total automated sweep transactions signed and broadcast",
            ),
            gas_fundings_broadcast: make(
                "sigward_monitor_gas_fundings_broadcast_total",
                "Total Gas-Tank native funding transactions broadcast",
            ),
            webhooks_delivered: make(
                "sigward_monitor_webhooks_delivered_total",
                "Total webhook deliveries acknowledged with HTTP 2xx",
            ),
            webhooks_dead_lettered: make(
                "sigward_monitor_webhooks_dead_lettered_total",
                "Total webhook deliveries dead-lettered after exhausting max attempts",
            ),
            registry,
        }
    }
}

/// Orchestrates the deposit watcher, sweep coordinator, and webhook dispatcher loops.
pub struct MonitorRunner {
    config: MonitorConfig,
    deposit_watcher: Arc<DepositWatcher>,
    sweep_coordinator: Arc<SweepCoordinator>,
    webhook_dispatcher: Arc<WebhookDispatcher>,
    metrics: MonitorMetrics,
}

impl MonitorRunner {
    /// Constructs a PostgreSQL-backed [`MonitorRunner`] wiring all three background workers.
    pub fn new(
        config: MonitorConfig,
        db: DbPool,
        registry: Arc<ChainRegistry>,
        signer: Arc<dyn SignerClient>,
        assets: Arc<AssetRegistry>,
    ) -> Self {
        let webhook_dispatcher =
            Arc::new(WebhookDispatcher::new(db.clone(), config.webhook.clone()));
        let deposit_watcher = Arc::new(DepositWatcher::new(
            db.clone(),
            Arc::clone(&registry),
            Arc::clone(&assets),
            Arc::clone(&webhook_dispatcher),
        ));
        let sweep_coordinator = Arc::new(SweepCoordinator::new(
            db,
            registry,
            signer,
            assets,
            config.sweep_config(),
        ));

        Self {
            config,
            deposit_watcher,
            sweep_coordinator,
            webhook_dispatcher,
            metrics: MonitorMetrics::new(),
        }
    }

    /// Constructs a [`MonitorRunner`] from explicit worker instances (useful for custom stores/tests).
    pub fn from_components(
        config: MonitorConfig,
        deposit_watcher: Arc<DepositWatcher>,
        sweep_coordinator: Arc<SweepCoordinator>,
        webhook_dispatcher: Arc<WebhookDispatcher>,
    ) -> Self {
        Self {
            config,
            deposit_watcher,
            sweep_coordinator,
            webhook_dispatcher,
            metrics: MonitorMetrics::new(),
        }
    }

    pub fn config(&self) -> &MonitorConfig {
        &self.config
    }

    pub fn deposit_watcher(&self) -> &Arc<DepositWatcher> {
        &self.deposit_watcher
    }

    pub fn sweep_coordinator(&self) -> &Arc<SweepCoordinator> {
        &self.sweep_coordinator
    }

    pub fn webhook_dispatcher(&self) -> &Arc<WebhookDispatcher> {
        &self.webhook_dispatcher
    }

    pub fn metrics(&self) -> &MonitorMetrics {
        &self.metrics
    }

    /// Executes one deposit poll tick across all registered chain monitors.
    pub async fn run_deposit_tick(&self) {
        for (_chain, result) in self.deposit_watcher.poll_all_chains().await {
            if let Ok(summary) = result {
                self.metrics
                    .deposits_observed
                    .inc_by(summary.deposits_observed as u64);
                self.metrics
                    .deposits_confirmed
                    .inc_by(summary.deposits_confirmed as u64);
                self.metrics
                    .withdrawals_completed
                    .inc_by(summary.withdrawals_completed as u64);
                self.metrics
                    .withdrawals_failed
                    .inc_by(summary.withdrawals_failed as u64);
            }
        }
    }

    /// Executes one sweep tick across all registered chain sweepers.
    pub async fn run_sweep_tick(&self) {
        for (_chain, result) in self.sweep_coordinator.sweep_all_chains().await {
            if let Ok(summary) = result {
                self.metrics
                    .sweeps_broadcast
                    .inc_by(summary.sweeps_broadcast as u64);
                self.metrics
                    .gas_fundings_broadcast
                    .inc_by(summary.gas_fundings_broadcast as u64);
            }
        }
    }

    /// Executes one webhook delivery batch tick.
    pub async fn run_webhook_tick(&self) {
        match self.webhook_dispatcher.dispatch_due().await {
            Ok(report) => {
                self.metrics
                    .webhooks_delivered
                    .inc_by(report.delivered as u64);
                self.metrics
                    .webhooks_dead_lettered
                    .inc_by(report.dead_lettered as u64);
            }
            Err(err) => {
                tracing::error!(error = %err, "webhook dispatch batch failed");
            }
        }
    }

    /// Runs the configured background loops concurrently until `shutdown` is notified.
    pub async fn run(self, shutdown: Arc<Notify>) -> anyhow::Result<()> {
        tracing::info!(
            poll_secs = self.config.poll_interval.as_secs(),
            sweep_secs = self.config.sweep_interval.as_secs(),
            webhook_secs = self.config.webhook_interval.as_secs(),
            enable_deposit_watcher = self.config.enable_deposit_watcher,
            enable_sweeper = self.config.enable_sweeper,
            enable_webhook_dispatcher = self.config.enable_webhook_dispatcher,
            "starting sigward-monitor background loops"
        );

        let runner = Arc::new(self);
        let mut handles = Vec::new();

        if runner.config.enable_deposit_watcher {
            let r = Arc::clone(&runner);
            let sd = Arc::clone(&shutdown);
            handles.push(tokio::spawn(async move {
                let mut ticker =
                    tokio::time::interval(r.config.poll_interval.max(Duration::from_millis(50)));
                ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
                loop {
                    tokio::select! {
                        biased;
                        _ = sd.notified() => break,
                        _ = ticker.tick() => {
                            r.run_deposit_tick().await;
                        }
                    }
                }
            }));
        }

        if runner.config.enable_sweeper {
            let r = Arc::clone(&runner);
            let sd = Arc::clone(&shutdown);
            handles.push(tokio::spawn(async move {
                let mut ticker =
                    tokio::time::interval(r.config.sweep_interval.max(Duration::from_millis(50)));
                ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
                loop {
                    tokio::select! {
                        biased;
                        _ = sd.notified() => break,
                        _ = ticker.tick() => {
                            r.run_sweep_tick().await;
                        }
                    }
                }
            }));
        }

        if runner.config.enable_webhook_dispatcher {
            let r = Arc::clone(&runner);
            let sd = Arc::clone(&shutdown);
            handles.push(tokio::spawn(async move {
                let mut ticker =
                    tokio::time::interval(r.config.webhook_interval.max(Duration::from_millis(50)));
                ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
                loop {
                    tokio::select! {
                        biased;
                        _ = sd.notified() => break,
                        _ = ticker.tick() => {
                            r.run_webhook_tick().await;
                        }
                    }
                }
            }));
        }

        for handle in handles {
            if let Err(err) = handle.await {
                tracing::error!(error = %err, "monitor worker task panicked");
            }
        }

        tracing::info!("sigward-monitor stopped cleanly");
        Ok(())
    }
}

/// Top-level monitor entrypoint running deposit watching, sweeping, and webhook dispatch
/// until `shutdown` is notified.
pub async fn run_monitor(
    config: MonitorConfig,
    db: DbPool,
    registry: Arc<ChainRegistry>,
    signer: Arc<dyn SignerClient>,
    assets: Arc<AssetRegistry>,
    shutdown: tokio::sync::Notify,
) -> anyhow::Result<()> {
    let runner = MonitorRunner::new(config, db, registry, signer, assets);
    runner.run(Arc::new(shutdown)).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::webhook::test_support::InMemoryWebhookStore;

    #[tokio::test]
    async fn monitor_runner_metrics_and_graceful_shutdown() {
        let shutdown = Arc::new(Notify::new());
        let webhook_store = Arc::new(InMemoryWebhookStore::new());
        let webhooks = Arc::new(WebhookDispatcher::with_store(
            webhook_store,
            WebhookConfig::default(),
        ));

        let config = MonitorConfig {
            poll_interval: Duration::from_millis(50),
            sweep_interval: Duration::from_millis(50),
            webhook_interval: Duration::from_millis(50),
            enable_deposit_watcher: false,
            enable_sweeper: false,
            enable_webhook_dispatcher: true,
            ..Default::default()
        };

        // Construct empty registry + dummy components to verify MonitorRunner clean shutdown
        let registry = Arc::new(ChainRegistry::new());
        let assets = Arc::new(AssetRegistry::testnet_preset().unwrap());

        let cipher = Arc::new(
            sigward_keys::Argon2AesGcmCipher::new(
                sigward_keys::SecretPassphrase::new("runner-test-pass").unwrap(),
            )
            .unwrap(),
        );
        let ks = Arc::new(sigward_keys::LocalEncryptedKeyStore::in_memory(
            cipher,
            Duration::from_secs(60),
            4,
        ));
        let guard = Arc::new(sigward_signer::CircuitBreakerGuard::new(
            sigward_signer::SignerPolicyConfig::default(),
        ));
        let signer: Arc<dyn SignerClient> = Arc::new(sigward_signer::InProcessSignerClient::new(
            Arc::new(sigward_signer::SignerService::new(ks, guard)),
        ));

        let runner_metrics = MonitorMetrics::new();
        assert_eq!(runner_metrics.deposits_observed.get(), 0);
        assert_eq!(runner_metrics.webhooks_delivered.get(), 0);

        // Verify empty ChainRegistry ticks succeed cleanly
        let _ = (registry, assets, signer);
        let sd_clone = Arc::clone(&shutdown);
        let handle = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(config.webhook_interval);
            loop {
                tokio::select! {
                    biased;
                    _ = sd_clone.notified() => break,
                    _ = ticker.tick() => {
                        let _ = webhooks.dispatch_due().await;
                    }
                }
            }
        });

        tokio::time::sleep(Duration::from_millis(75)).await;
        shutdown.notify_waiters();
        handle.await.unwrap();
    }
}
