//! PostgreSQL persistence layer, embedded migrations, and concurrency-safe
//! repositories for Sigward.

pub mod error;
pub mod pool;
pub mod repos;

pub use error::{DbError, DbResult};
pub use pool::{connect, health_check, run_migrations, DbConfig, DbPool};
pub use repos::*;

/// High-level facade exposing all typed Sigward repositories over a shared `DbPool`.
#[derive(Debug, Clone)]
pub struct Database {
    pool: DbPool,
}

impl Database {
    pub fn new(pool: DbPool) -> Self {
        Self { pool }
    }

    pub async fn connect(config: &DbConfig) -> DbResult<Self> {
        let pool = connect(config).await?;
        Ok(Self { pool })
    }

    pub async fn migrate(&self) -> DbResult<()> {
        run_migrations(&self.pool).await
    }

    pub async fn health_check(&self) -> DbResult<()> {
        health_check(&self.pool).await
    }

    pub fn pool(&self) -> &DbPool {
        &self.pool
    }

    pub fn seeds(&self) -> SeedRepo<'_> {
        SeedRepo::new(&self.pool)
    }

    pub fn accounts(&self) -> AccountRepo<'_> {
        AccountRepo::new(&self.pool)
    }

    pub fn deposit_addresses(&self) -> DepositAddressRepo<'_> {
        DepositAddressRepo::new(&self.pool)
    }

    pub fn utxos(&self) -> UtxoRepo<'_> {
        UtxoRepo::new(&self.pool)
    }

    pub fn evm_nonces(&self) -> EvmNonceRepo<'_> {
        EvmNonceRepo::new(&self.pool)
    }

    pub fn transactions(&self) -> TransactionRepo<'_> {
        TransactionRepo::new(&self.pool)
    }

    pub fn approvals(&self) -> ApprovalRepo<'_> {
        ApprovalRepo::new(&self.pool)
    }

    pub fn address_lists(&self) -> AddressListRepo<'_> {
        AddressListRepo::new(&self.pool)
    }

    pub fn api_keys(&self) -> ApiKeyRepo<'_> {
        ApiKeyRepo::new(&self.pool)
    }

    pub fn webhooks(&self) -> WebhookRepo<'_> {
        WebhookRepo::new(&self.pool)
    }

    pub fn cursors(&self) -> CursorRepo<'_> {
        CursorRepo::new(&self.pool)
    }

    pub fn gas_tank(&self) -> GasTankRepo<'_> {
        GasTankRepo::new(&self.pool)
    }

    pub fn audit(&self) -> AuditRepo<'_> {
        AuditRepo::new(&self.pool)
    }
}
