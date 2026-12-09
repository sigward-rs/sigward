//! Core custody domain services (transaction orchestration, policy rules engine,
//! multi-approver workflows, and balance aggregation).

pub mod approval;
pub mod policy;
pub mod service;
pub mod store;

use std::sync::Arc;

use sigward_chains::ChainRegistry;
use sigward_db::Database;
use sigward_models::AssetRegistry;
use sigward_signer::SignerClient;

pub use approval::{
    approval_row_to_dto, ApprovalActionResult, ApprovalService, AttestationKeyConfig,
    PendingApprovalItem,
};
pub use policy::{PolicyConfig, PolicyDecision, PolicyEngine, PolicyEvalInput};
pub use service::{
    account_row_to_dto, address_list_row_to_dto, audit_row_to_dto, build_chain_registry_from_env,
    deposit_address_row_to_dto, derivation_path_for_chain, rule_row_to_dto, tx_row_to_dto,
    tx_row_to_withdrawal_response, webhook_row_to_dto, CallerContext, ConfiguredOmnibus,
    CustodyConfig, CustodyService,
};
pub use store::{CoreStore, InMemoryCoreStore, PostgresCoreStore, UpdateApprovalRule};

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
