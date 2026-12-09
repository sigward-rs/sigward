//! Pluggable encrypted key stores with bounded TTL caching and automatic zeroization.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use sigward_models::{SigwardError, SigwardResult};
use uuid::Uuid;

use crate::encryption::{compute_seed_fingerprint, verify_seed_fingerprint, AsyncEnvelopeCipher};
use crate::{EncryptedBlob, KeyStore, MasterSeedBytes};

/// Persisted record returned by a [`SeedStorageBackend`].
#[derive(Debug, Clone)]
pub struct StoredSeedRecord {
    pub id: Uuid,
    pub name: String,
    pub encrypted: EncryptedBlob,
    pub fingerprint: String,
}

/// Persistence backend abstraction for [`LocalEncryptedKeyStore`].
///
/// Implemented in-memory here for unit/integration tests and over PostgreSQL's
/// `master_seeds` table in `sigward-signer`.
#[async_trait]
pub trait SeedStorageBackend: Send + Sync {
    async fn insert_seed(
        &self,
        name: &str,
        encrypted: &EncryptedBlob,
        fingerprint: &str,
    ) -> SigwardResult<Uuid>;

    async fn get_seed(&self, seed_id: Uuid) -> SigwardResult<StoredSeedRecord>;

    async fn list_seed_ids(&self) -> SigwardResult<Vec<Uuid>>;

    async fn get_active_seed_id(&self) -> SigwardResult<Option<Uuid>>;
}

/// High-level provider used by `sigward-signer` to retrieve decrypted master seeds
/// without coupling to any specific storage or envelope encryption backend.
#[async_trait]
pub trait MasterSeedProvider: Send + Sync {
    async fn load_master_seed(&self, seed_id: Uuid) -> SigwardResult<MasterSeedBytes>;

    async fn seed_fingerprint(&self, seed_id: Uuid) -> SigwardResult<String>;

    async fn list_seed_ids(&self) -> SigwardResult<Vec<Uuid>>;

    async fn active_seed_id(&self) -> SigwardResult<Option<Uuid>>;
}

/// In-memory [`SeedStorageBackend`] useful for tests and ephemeral signer setups.
#[derive(Debug, Default)]
pub struct InMemorySeedBackend {
    records: RwLock<HashMap<Uuid, StoredSeedRecord>>,
    insertion_order: RwLock<Vec<Uuid>>,
}

impl InMemorySeedBackend {
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl SeedStorageBackend for InMemorySeedBackend {
    async fn insert_seed(
        &self,
        name: &str,
        encrypted: &EncryptedBlob,
        fingerprint: &str,
    ) -> SigwardResult<Uuid> {
        let id = Uuid::new_v4();
        let record = StoredSeedRecord {
            id,
            name: name.to_string(),
            encrypted: encrypted.clone(),
            fingerprint: fingerprint.to_string(),
        };
        let mut map = self
            .records
            .write()
            .map_err(|_| SigwardError::Internal("seed store lock poisoned".to_string()))?;
        map.insert(id, record);
        let mut order = self
            .insertion_order
            .write()
            .map_err(|_| SigwardError::Internal("seed order lock poisoned".to_string()))?;
        order.push(id);
        Ok(id)
    }

    async fn get_seed(&self, seed_id: Uuid) -> SigwardResult<StoredSeedRecord> {
        let map = self
            .records
            .read()
            .map_err(|_| SigwardError::Internal("seed store lock poisoned".to_string()))?;
        map.get(&seed_id)
            .cloned()
            .ok_or_else(|| SigwardError::NotFound(format!("master seed {seed_id} not found")))
    }

    async fn list_seed_ids(&self) -> SigwardResult<Vec<Uuid>> {
        let order = self
            .insertion_order
            .read()
            .map_err(|_| SigwardError::Internal("seed order lock poisoned".to_string()))?;
        Ok(order.clone())
    }

    async fn get_active_seed_id(&self) -> SigwardResult<Option<Uuid>> {
        let order = self
            .insertion_order
            .read()
            .map_err(|_| SigwardError::Internal("seed order lock poisoned".to_string()))?;
        Ok(order.last().copied())
    }
}

struct CachedSeedEntry {
    seed: MasterSeedBytes,
    fingerprint: String,
    inserted_at: Instant,
    expires_at: Instant,
}

struct BoundedSeedCache {
    entries: HashMap<Uuid, CachedSeedEntry>,
    ttl: Duration,
    max_entries: usize,
}

impl BoundedSeedCache {
    fn new(ttl: Duration, max_entries: usize) -> Self {
        Self {
            entries: HashMap::new(),
            ttl,
            max_entries,
        }
    }

    fn prune_expired(&mut self, now: Instant) {
        // Removing expired entries drops `MasterSeedBytes`, triggering ZeroizeOnDrop.
        self.entries.retain(|_, entry| entry.expires_at > now);
    }

    fn get(&mut self, seed_id: Uuid) -> Option<MasterSeedBytes> {
        let now = Instant::now();
        self.prune_expired(now);
        self.entries.get(&seed_id).map(|e| e.seed.clone())
    }

    fn insert(&mut self, seed_id: Uuid, seed: MasterSeedBytes, fingerprint: String) {
        if self.max_entries == 0 || self.ttl.is_zero() {
            return;
        }
        let now = Instant::now();
        self.prune_expired(now);

        if !self.entries.contains_key(&seed_id) && self.entries.len() >= self.max_entries {
            // Evict oldest entry (drops MasterSeedBytes -> zeroized).
            if let Some(oldest_id) = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.inserted_at)
                .map(|(id, _)| *id)
            {
                self.entries.remove(&oldest_id);
            }
        }

        self.entries.insert(
            seed_id,
            CachedSeedEntry {
                seed,
                fingerprint,
                inserted_at: now,
                expires_at: now + self.ttl,
            },
        );
    }

    fn evict(&mut self, seed_id: Uuid) {
        self.entries.remove(&seed_id);
    }

    fn clear(&mut self) {
        self.entries.clear();
    }

    fn len(&mut self) -> usize {
        self.prune_expired(Instant::now());
        self.entries.len()
    }
}

/// Encrypted key store combining a pluggable [`SeedStorageBackend`], an
/// [`AsyncEnvelopeCipher`] (Argon2id+AES-GCM, Vault Transit, or KMS), and a
/// bounded TTL in-memory cache whose entries zeroize automatically on eviction.
pub struct LocalEncryptedKeyStore<B: SeedStorageBackend = InMemorySeedBackend> {
    backend: B,
    cipher: Arc<dyn AsyncEnvelopeCipher>,
    cache: Mutex<BoundedSeedCache>,
}

impl LocalEncryptedKeyStore<InMemorySeedBackend> {
    /// Creates an in-memory encrypted key store with the given cipher and cache policy.
    pub fn in_memory(
        cipher: Arc<dyn AsyncEnvelopeCipher>,
        cache_ttl: Duration,
        max_cache_entries: usize,
    ) -> Self {
        Self::new(
            InMemorySeedBackend::new(),
            cipher,
            cache_ttl,
            max_cache_entries,
        )
    }
}

impl<B: SeedStorageBackend> LocalEncryptedKeyStore<B> {
    pub fn new(
        backend: B,
        cipher: Arc<dyn AsyncEnvelopeCipher>,
        cache_ttl: Duration,
        max_cache_entries: usize,
    ) -> Self {
        Self {
            backend,
            cipher,
            cache: Mutex::new(BoundedSeedCache::new(cache_ttl, max_cache_entries)),
        }
    }

    pub fn backend(&self) -> &B {
        &self.backend
    }

    /// Encrypts a plaintext master seed, persists it in the backend, and returns its UUID.
    pub async fn store_plaintext_seed(
        &self,
        name: &str,
        seed: &MasterSeedBytes,
    ) -> SigwardResult<Uuid> {
        if seed.as_bytes().len() < 16 {
            return Err(SigwardError::Validation(
                "master seed must be at least 16 bytes".to_string(),
            ));
        }
        let fingerprint = compute_seed_fingerprint(seed.as_bytes());
        let encrypted = self.cipher.encrypt_async(seed.as_bytes()).await?;
        self.backend
            .insert_seed(name, &encrypted, &fingerprint)
            .await
    }

    /// Loads and decrypts a master seed, verifying its stored SHA-256 fingerprint
    /// in constant time and caching the decrypted bytes up to the bounded TTL.
    pub async fn load_decrypted_seed(&self, seed_id: Uuid) -> SigwardResult<MasterSeedBytes> {
        {
            let mut cache = self
                .cache
                .lock()
                .map_err(|_| SigwardError::Internal("seed cache lock poisoned".to_string()))?;
            if let Some(hit) = cache.get(seed_id) {
                return Ok(hit);
            }
        }

        let record = self.backend.get_seed(seed_id).await?;
        let decrypted = self.cipher.decrypt_async(&record.encrypted).await?;

        if !verify_seed_fingerprint(decrypted.as_slice(), &record.fingerprint) {
            return Err(SigwardError::Decryption(
                "decrypted seed fingerprint mismatch (possible storage tampering)".to_string(),
            ));
        }

        let seed = MasterSeedBytes::new(decrypted.as_slice().to_vec());
        {
            let mut cache = self
                .cache
                .lock()
                .map_err(|_| SigwardError::Internal("seed cache lock poisoned".to_string()))?;
            cache.insert(seed_id, seed.clone(), record.fingerprint);
        }

        Ok(seed)
    }

    /// Immediately evicts and zeroizes a specific seed from the TTL cache.
    pub fn evict_cached(&self, seed_id: Uuid) {
        if let Ok(mut cache) = self.cache.lock() {
            cache.evict(seed_id);
        }
    }

    /// Immediately evicts and zeroizes all seeds from the TTL cache.
    pub fn clear_cache(&self) {
        if let Ok(mut cache) = self.cache.lock() {
            cache.clear();
        }
    }

    /// Returns the number of currently active (non-expired) cached seeds.
    pub fn cached_count(&self) -> usize {
        self.cache.lock().map(|mut c| c.len()).unwrap_or(0)
    }

    /// Returns the cached fingerprint if present without decrypting.
    pub fn cached_fingerprint(&self, seed_id: Uuid) -> Option<String> {
        let mut cache = self.cache.lock().ok()?;
        cache.prune_expired(Instant::now());
        cache.entries.get(&seed_id).map(|e| e.fingerprint.clone())
    }
}

#[async_trait]
impl<B: SeedStorageBackend> KeyStore for LocalEncryptedKeyStore<B> {
    async fn store_seed(
        &self,
        name: &str,
        encrypted: &EncryptedBlob,
        fingerprint: &str,
    ) -> SigwardResult<Uuid> {
        self.backend.insert_seed(name, encrypted, fingerprint).await
    }

    async fn load_seed(&self, seed_id: Uuid) -> SigwardResult<EncryptedBlob> {
        Ok(self.backend.get_seed(seed_id).await?.encrypted)
    }

    async fn seed_fingerprint(&self, seed_id: Uuid) -> SigwardResult<String> {
        Ok(self.backend.get_seed(seed_id).await?.fingerprint)
    }

    async fn list_seed_ids(&self) -> SigwardResult<Vec<Uuid>> {
        self.backend.list_seed_ids().await
    }
}

#[async_trait]
impl<B: SeedStorageBackend> MasterSeedProvider for LocalEncryptedKeyStore<B> {
    async fn load_master_seed(&self, seed_id: Uuid) -> SigwardResult<MasterSeedBytes> {
        self.load_decrypted_seed(seed_id).await
    }

    async fn seed_fingerprint(&self, seed_id: Uuid) -> SigwardResult<String> {
        KeyStore::seed_fingerprint(self, seed_id).await
    }

    async fn list_seed_ids(&self) -> SigwardResult<Vec<Uuid>> {
        KeyStore::list_seed_ids(self).await
    }

    async fn active_seed_id(&self) -> SigwardResult<Option<Uuid>> {
        self.backend.get_active_seed_id().await
    }
}
