//! PostgreSQL-backed [`SeedStorageBackend`] adapter over `sigward_db::Database`.

use async_trait::async_trait;
use sigward_db::{Database, MasterSeedRow, NewMasterSeed};
use sigward_keys::{
    EncryptedBlob, KdfParams, LocalEncryptedKeyStore, SeedStorageBackend, StoredSeedRecord,
};
use sigward_models::{SigwardError, SigwardResult};
use uuid::Uuid;

/// Type alias for a PostgreSQL-backed [`LocalEncryptedKeyStore`].
pub type PostgresKeyStore = LocalEncryptedKeyStore<PostgresSeedBackend>;

/// Adapts `sigward_db::Database` (`master_seeds` table) to [`SeedStorageBackend`].
#[derive(Debug, Clone)]
pub struct PostgresSeedBackend {
    db: Database,
}

impl PostgresSeedBackend {
    pub fn new(db: Database) -> Self {
        Self { db }
    }

    pub fn database(&self) -> &Database {
        &self.db
    }
}

fn row_to_stored_record(row: MasterSeedRow) -> SigwardResult<StoredSeedRecord> {
    if row.nonce.len() != 12 {
        return Err(SigwardError::Decryption(format!(
            "master_seed {} has invalid nonce length {} (expected 12)",
            row.id,
            row.nonce.len()
        )));
    }
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&row.nonce);

    let kdf_params: KdfParams = serde_json::from_value(row.kdf_params).map_err(|e| {
        SigwardError::Decryption(format!(
            "master_seed {} has invalid kdf_params JSON: {e}",
            row.id
        ))
    })?;

    let version = u32::try_from(row.encryption_version).map_err(|_| {
        SigwardError::Decryption(format!(
            "master_seed {} has invalid encryption_version {}",
            row.id, row.encryption_version
        ))
    })?;

    Ok(StoredSeedRecord {
        id: row.id,
        name: row.name,
        encrypted: EncryptedBlob {
            ciphertext: row.encrypted_seed,
            nonce,
            salt: row.salt,
            kdf_params,
            version,
        },
        fingerprint: row.seed_fingerprint,
    })
}

#[async_trait]
impl SeedStorageBackend for PostgresSeedBackend {
    async fn insert_seed(
        &self,
        name: &str,
        encrypted: &EncryptedBlob,
        fingerprint: &str,
    ) -> SigwardResult<Uuid> {
        let kdf_params = serde_json::to_value(&encrypted.kdf_params)
            .map_err(|e| SigwardError::Internal(format!("failed to serialize kdf_params: {e}")))?;
        let encryption_version = i32::try_from(encrypted.version).map_err(|_| {
            SigwardError::Validation(format!(
                "encryption version out of range: {}",
                encrypted.version
            ))
        })?;

        let input = NewMasterSeed {
            name: name.to_string(),
            encrypted_seed: encrypted.ciphertext.clone(),
            nonce: encrypted.nonce.to_vec(),
            salt: encrypted.salt.clone(),
            seed_fingerprint: fingerprint.to_string(),
            kdf_params,
            encryption_version,
        };

        let row = self
            .db
            .seeds()
            .create(&input)
            .await
            .map_err(|e| SigwardError::Database(e.to_string()))?;
        Ok(row.id)
    }

    async fn get_seed(&self, seed_id: Uuid) -> SigwardResult<StoredSeedRecord> {
        let row = self
            .db
            .seeds()
            .get_by_id(seed_id)
            .await
            .map_err(|e| SigwardError::Database(e.to_string()))?
            .ok_or_else(|| SigwardError::NotFound(format!("master seed {seed_id} not found")))?;
        row_to_stored_record(row)
    }

    async fn list_seed_ids(&self) -> SigwardResult<Vec<Uuid>> {
        let rows = self
            .db
            .seeds()
            .list()
            .await
            .map_err(|e| SigwardError::Database(e.to_string()))?;
        Ok(rows.into_iter().map(|r| r.id).collect())
    }

    async fn get_active_seed_id(&self) -> SigwardResult<Option<Uuid>> {
        let row = self
            .db
            .seeds()
            .get_active()
            .await
            .map_err(|e| SigwardError::Database(e.to_string()))?;
        Ok(row.map(|r| r.id))
    }
}
