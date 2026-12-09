//! Core custody domain services (transaction orchestration, policy rules engine,
//! multi-approver workflows, and balance aggregation).

use std::sync::Arc;

use sigward_chains::ChainRegistry;
use sigward_db::Database;
use sigward_models::AssetRegistry;
use sigward_signer::SignerClient;

/// Shared core custody service container.
#[derive(Clone)]
pub struct VaultCore {
    pub db: Database,
    pub assets: Arc<AssetRegistry>,
    pub chains: Arc<ChainRegistry>,
    pub signer: Arc<dyn SignerClient>,
}

impl VaultCore {
    pub fn new(
        db: Database,
        assets: Arc<AssetRegistry>,
        chains: Arc<ChainRegistry>,
        signer: Arc<dyn SignerClient>,
    ) -> Self {
        Self {
            db,
            assets,
            chains,
            signer,
        }
    }
}
