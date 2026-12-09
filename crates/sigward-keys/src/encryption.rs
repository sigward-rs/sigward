//! Hardened envelope encryption (Argon2id + AES-256-GCM, HashiCorp Vault Transit,
//! and external AWS/GCP-compatible KMS envelope encryption) with strict zeroization
//! and fail-closed credential handling.

use std::fmt;
use std::sync::Arc;

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use argon2::{Algorithm, Argon2, Params, Version};
use async_trait::async_trait;
use base64::Engine;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sigward_models::{SigwardError, SigwardResult};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{EncryptedBlob, EnvelopeCipher, KdfParams};

pub const ENCRYPTION_VERSION_V1: u32 = 1;
pub const SALT_LEN: usize = 32;
pub const NONCE_LEN: usize = 12;
pub const AES_KEY_LEN: usize = 32;
pub const MIN_PASSPHRASE_LEN: usize = 1;

/// Returns production-grade Argon2id defaults in normal builds and a fast
/// profile under `#[cfg(test)]` so test suites execute rapidly.
pub fn default_kdf_params() -> KdfParams {
    #[cfg(test)]
    {
        KdfParams {
            algorithm: "argon2id".to_string(),
            memory_kib: 1_024,
            iterations: 1,
            parallelism: 1,
        }
    }
    #[cfg(not(test))]
    {
        KdfParams::default()
    }
}

/// Fail-closed, zeroize-on-drop passphrase wrapper with redacted debug output.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretPassphrase(String);

impl SecretPassphrase {
    /// Creates a validated passphrase, failing closed if empty or whitespace-only.
    pub fn new(passphrase: impl Into<String>) -> SigwardResult<Self> {
        let s = passphrase.into();
        if s.trim().len() < MIN_PASSPHRASE_LEN {
            return Err(SigwardError::Configuration(
                "encryption passphrase must not be empty (fail-closed)".to_string(),
            ));
        }
        Ok(Self(s))
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl fmt::Debug for SecretPassphrase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretPassphrase([REDACTED])")
    }
}

/// Computes a deterministic SHA-256 hex fingerprint for a master seed.
pub fn compute_seed_fingerprint(seed: &[u8]) -> String {
    let digest = Sha256::digest(seed);
    hex::encode(digest)
}

/// Verifies a seed fingerprint in constant time.
pub fn verify_seed_fingerprint(seed: &[u8], expected_hex: &str) -> bool {
    let computed = compute_seed_fingerprint(seed);
    let a = computed.as_bytes();
    let b = expected_hex.as_bytes();
    if a.len() != b.len() {
        return false;
    }
    bool::from(a.ct_eq(b))
}

fn aad_for_version(version: u32, algorithm: &str) -> Vec<u8> {
    format!("sigward:envelope:v{version}:{algorithm}").into_bytes()
}

/// Async envelope cipher interface supporting both local CPU KDFs and remote
/// Vault Transit / KMS services.
#[async_trait]
pub trait AsyncEnvelopeCipher: Send + Sync {
    async fn encrypt_async(&self, plaintext: &[u8]) -> SigwardResult<EncryptedBlob>;

    async fn decrypt_async(&self, blob: &EncryptedBlob) -> SigwardResult<Zeroizing<Vec<u8>>>;
}

// ---------------------------------------------------------------------------
// 1. Local Argon2id + AES-256-GCM Cipher
// ---------------------------------------------------------------------------

/// Local envelope cipher using Argon2id key derivation and AES-256-GCM with
/// a fresh 12-byte CSPRNG nonce and 32-byte salt per encryption.
#[derive(Clone)]
pub struct Argon2AesGcmCipher {
    passphrase: SecretPassphrase,
    kdf_params: KdfParams,
}

impl fmt::Debug for Argon2AesGcmCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Argon2AesGcmCipher")
            .field("passphrase", &"[REDACTED]")
            .field("kdf_params", &self.kdf_params)
            .finish()
    }
}

impl Argon2AesGcmCipher {
    /// Creates a cipher with environment-appropriate Argon2id defaults
    /// (strong 64 MiB / 3-iter params in production, fast params under `cfg(test)`).
    pub fn new(passphrase: SecretPassphrase) -> SigwardResult<Self> {
        Self::with_params(passphrase, default_kdf_params())
    }

    /// Creates a cipher with explicit Argon2id parameters, validating bounds.
    pub fn with_params(passphrase: SecretPassphrase, kdf_params: KdfParams) -> SigwardResult<Self> {
        validate_argon2_params(&kdf_params)?;
        Ok(Self {
            passphrase,
            kdf_params,
        })
    }

    pub fn kdf_params(&self) -> &KdfParams {
        &self.kdf_params
    }

    fn derive_aes_key(
        &self,
        salt: &[u8],
        params: &KdfParams,
    ) -> SigwardResult<Zeroizing<[u8; AES_KEY_LEN]>> {
        validate_argon2_params(params)?;
        if salt.len() < 16 {
            return Err(SigwardError::Decryption(
                "KDF salt too short (minimum 16 bytes)".to_string(),
            ));
        }

        let argon_params = Params::new(
            params.memory_kib,
            params.iterations,
            params.parallelism,
            Some(AES_KEY_LEN),
        )
        .map_err(|e| SigwardError::Encryption(format!("invalid Argon2id params: {e}")))?;

        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
        let mut key = Zeroizing::new([0u8; AES_KEY_LEN]);
        argon2
            .hash_password_into(self.passphrase.as_bytes(), salt, &mut *key)
            .map_err(|e| SigwardError::Encryption(format!("Argon2id derivation failed: {e}")))?;
        Ok(key)
    }
}

fn validate_argon2_params(params: &KdfParams) -> SigwardResult<()> {
    if params.algorithm != "argon2id" {
        return Err(SigwardError::Configuration(format!(
            "unsupported KDF algorithm: {}",
            params.algorithm
        )));
    }
    if params.memory_kib < 256 || params.iterations == 0 || params.parallelism == 0 {
        return Err(SigwardError::Configuration(
            "invalid Argon2id parameters (memory_kib >= 256, iterations >= 1, parallelism >= 1)"
                .to_string(),
        ));
    }
    Ok(())
}

impl EnvelopeCipher for Argon2AesGcmCipher {
    fn encrypt(&self, plaintext: &[u8]) -> SigwardResult<EncryptedBlob> {
        let mut salt = vec![0u8; SALT_LEN];
        OsRng.fill_bytes(&mut salt);

        let mut nonce_bytes = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut nonce_bytes);

        let key = self.derive_aes_key(&salt, &self.kdf_params)?;
        let cipher = Aes256Gcm::new_from_slice(&*key)
            .map_err(|e| SigwardError::Encryption(format!("AES-256-GCM init failed: {e}")))?;

        let aad = aad_for_version(ENCRYPTION_VERSION_V1, &self.kdf_params.algorithm);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ciphertext = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|e| SigwardError::Encryption(format!("AES-256-GCM encrypt failed: {e}")))?;

        // `key` is Zeroizing<[u8; 32]> and is scrubbed automatically on drop (success or error).
        Ok(EncryptedBlob {
            ciphertext,
            nonce: nonce_bytes,
            salt,
            kdf_params: self.kdf_params.clone(),
            version: ENCRYPTION_VERSION_V1,
        })
    }

    fn decrypt(&self, blob: &EncryptedBlob) -> SigwardResult<Zeroizing<Vec<u8>>> {
        if blob.version != ENCRYPTION_VERSION_V1 {
            return Err(SigwardError::Decryption(format!(
                "unsupported encryption version: {}",
                blob.version
            )));
        }
        let key = self.derive_aes_key(&blob.salt, &blob.kdf_params)?;
        let cipher = Aes256Gcm::new_from_slice(&*key)
            .map_err(|e| SigwardError::Decryption(format!("AES-256-GCM init failed: {e}")))?;

        let aad = aad_for_version(blob.version, &blob.kdf_params.algorithm);
        let nonce = Nonce::from_slice(&blob.nonce);
        let plaintext = cipher
            .decrypt(
                nonce,
                Payload {
                    msg: blob.ciphertext.as_slice(),
                    aad: &aad,
                },
            )
            .map_err(|_| {
                SigwardError::Decryption(
                    "AES-256-GCM authentication failed (wrong passphrase or tampered ciphertext)"
                        .to_string(),
                )
            })?;

        Ok(Zeroizing::new(plaintext))
    }
}

#[async_trait]
impl AsyncEnvelopeCipher for Argon2AesGcmCipher {
    async fn encrypt_async(&self, plaintext: &[u8]) -> SigwardResult<EncryptedBlob> {
        self.encrypt(plaintext)
    }

    async fn decrypt_async(&self, blob: &EncryptedBlob) -> SigwardResult<Zeroizing<Vec<u8>>> {
        self.decrypt(blob)
    }
}

// ---------------------------------------------------------------------------
// 2. HashiCorp Vault Transit Envelope Cipher
// ---------------------------------------------------------------------------

/// Configuration for [`VaultTransitEnvelopeCipher`].
#[derive(Clone)]
pub struct VaultTransitConfig {
    /// Vault base URL (e.g. `https://vault.internal:8200`).
    pub address: String,
    /// Vault token (`X-Vault-Token`), zeroized on drop.
    pub token: Zeroizing<String>,
    /// Transit secret engine mount path (default `"transit"`).
    pub mount_path: String,
    /// Transit encryption key name.
    pub key_name: String,
    /// Optional Vault Enterprise namespace (`X-Vault-Namespace`).
    pub namespace: Option<String>,
}

impl fmt::Debug for VaultTransitConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultTransitConfig")
            .field("address", &self.address)
            .field("token", &"[REDACTED]")
            .field("mount_path", &self.mount_path)
            .field("key_name", &self.key_name)
            .field("namespace", &self.namespace)
            .finish()
    }
}

/// HashiCorp Vault Transit HTTP adapter (`/v1/{mount}/encrypt/{key}` and
/// `/v1/{mount}/decrypt/{key}`).
#[derive(Clone)]
pub struct VaultTransitEnvelopeCipher {
    client: reqwest::Client,
    config: VaultTransitConfig,
}

impl fmt::Debug for VaultTransitEnvelopeCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultTransitEnvelopeCipher")
            .field("config", &self.config)
            .finish()
    }
}

#[derive(Serialize)]
struct VaultEncryptRequest<'a> {
    plaintext: &'a str,
}

#[derive(Deserialize)]
struct VaultEncryptResponse {
    data: VaultEncryptData,
}

#[derive(Deserialize)]
struct VaultEncryptData {
    ciphertext: String,
}

#[derive(Serialize)]
struct VaultDecryptRequest<'a> {
    ciphertext: &'a str,
}

#[derive(Deserialize)]
struct VaultDecryptResponse {
    data: VaultDecryptData,
}

#[derive(Deserialize)]
struct VaultDecryptData {
    plaintext: String,
}

impl VaultTransitEnvelopeCipher {
    pub fn new(config: VaultTransitConfig) -> SigwardResult<Self> {
        Self::with_client(reqwest::Client::new(), config)
    }

    pub fn with_client(client: reqwest::Client, config: VaultTransitConfig) -> SigwardResult<Self> {
        if config.address.trim().is_empty() {
            return Err(SigwardError::Configuration(
                "Vault Transit address must not be empty".to_string(),
            ));
        }
        if config.token.trim().is_empty() {
            return Err(SigwardError::Configuration(
                "Vault Transit token must not be empty (fail-closed)".to_string(),
            ));
        }
        if config.key_name.trim().is_empty() {
            return Err(SigwardError::Configuration(
                "Vault Transit key_name must not be empty".to_string(),
            ));
        }
        if config.mount_path.trim().is_empty() {
            return Err(SigwardError::Configuration(
                "Vault Transit mount_path must not be empty".to_string(),
            ));
        }
        Ok(Self { client, config })
    }

    fn endpoint(&self, action: &str) -> String {
        let base = self.config.address.trim_end_matches('/');
        let mount = self.config.mount_path.trim_matches('/');
        format!("{base}/v1/{mount}/{action}/{}", self.config.key_name)
    }

    fn apply_headers(&self, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        let mut req = req.header("X-Vault-Token", self.config.token.as_str());
        if let Some(ns) = &self.config.namespace {
            req = req.header("X-Vault-Namespace", ns.as_str());
        }
        req
    }
}

#[async_trait]
impl AsyncEnvelopeCipher for VaultTransitEnvelopeCipher {
    async fn encrypt_async(&self, plaintext: &[u8]) -> SigwardResult<EncryptedBlob> {
        let encoded = Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(plaintext));
        let url = self.endpoint("encrypt");
        let resp = self
            .apply_headers(self.client.post(&url))
            .json(&VaultEncryptRequest {
                plaintext: encoded.as_str(),
            })
            .send()
            .await
            .map_err(|e| {
                SigwardError::Encryption(format!("Vault Transit encrypt request failed: {e}"))
            })?;

        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(SigwardError::Encryption(format!(
                "Vault Transit encrypt returned {status}: {body}"
            )));
        }

        let parsed: VaultEncryptResponse = resp.json().await.map_err(|e| {
            SigwardError::Encryption(format!("Vault Transit response parse failed: {e}"))
        })?;

        Ok(EncryptedBlob {
            ciphertext: parsed.data.ciphertext.into_bytes(),
            nonce: [0u8; NONCE_LEN],
            salt: Vec::new(),
            kdf_params: KdfParams {
                algorithm: format!("vault-transit:{}", self.config.key_name),
                memory_kib: 0,
                iterations: 0,
                parallelism: 0,
            },
            version: ENCRYPTION_VERSION_V1,
        })
    }

    async fn decrypt_async(&self, blob: &EncryptedBlob) -> SigwardResult<Zeroizing<Vec<u8>>> {
        let ciphertext_str = std::str::from_utf8(&blob.ciphertext).map_err(|_| {
            SigwardError::Decryption("Vault Transit ciphertext is not valid UTF-8".to_string())
        })?;
        let url = self.endpoint("decrypt");
        let resp = self
            .apply_headers(self.client.post(&url))
            .json(&VaultDecryptRequest {
                ciphertext: ciphertext_str,
            })
            .send()
            .await
            .map_err(|e| {
                SigwardError::Decryption(format!("Vault Transit decrypt request failed: {e}"))
            })?;

        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(SigwardError::Decryption(format!(
                "Vault Transit decrypt returned {status}: {body}"
            )));
        }

        let parsed: VaultDecryptResponse = resp.json().await.map_err(|e| {
            SigwardError::Decryption(format!("Vault Transit response parse failed: {e}"))
        })?;

        let b64_plain = Zeroizing::new(parsed.data.plaintext);
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(b64_plain.as_bytes())
            .map_err(|e| {
                SigwardError::Decryption(format!("Vault Transit base64 decode failed: {e}"))
            })?;

        Ok(Zeroizing::new(decoded))
    }
}

// ---------------------------------------------------------------------------
// 3. External KMS Envelope Cipher (AWS KMS / GCP Cloud KMS compatible)
// ---------------------------------------------------------------------------

/// Pluggable external KMS data-encryption-key (DEK) provider trait.
///
/// Implementations wrap/unwrap 32-byte AES-256 data keys using AWS KMS,
/// GCP Cloud KMS, Azure Key Vault, or a hardware HSM.
#[async_trait]
pub trait ExternalKmsEnvelopeCipher: Send + Sync {
    /// Identifier of the KMS key (ARN, GCP resource name, or alias).
    fn key_id(&self) -> &str;

    /// Generates a fresh 32-byte plaintext DEK and its KMS-encrypted form.
    async fn generate_data_key(&self) -> SigwardResult<(Zeroizing<[u8; AES_KEY_LEN]>, Vec<u8>)>;

    /// Unwraps a KMS-encrypted DEK back into its 32-byte plaintext form.
    async fn decrypt_data_key(
        &self,
        encrypted_dek: &[u8],
    ) -> SigwardResult<Zeroizing<[u8; AES_KEY_LEN]>>;
}

/// Envelope encryption wrapper pairing any [`ExternalKmsEnvelopeCipher`] with
/// local AES-256-GCM encryption.
///
/// The KMS-encrypted DEK is stored in `EncryptedBlob.salt` and the AES-256-GCM
/// ciphertext + fresh 12-byte nonce are stored in `ciphertext` and `nonce`.
pub struct KmsEnvelopeWrapper<K: ExternalKmsEnvelopeCipher> {
    kms: Arc<K>,
}

impl<K: ExternalKmsEnvelopeCipher> KmsEnvelopeWrapper<K> {
    pub fn new(kms: Arc<K>) -> Self {
        Self { kms }
    }

    pub fn kms(&self) -> &K {
        &self.kms
    }
}

#[async_trait]
impl<K: ExternalKmsEnvelopeCipher> AsyncEnvelopeCipher for KmsEnvelopeWrapper<K> {
    async fn encrypt_async(&self, plaintext: &[u8]) -> SigwardResult<EncryptedBlob> {
        let (dek, encrypted_dek) = self.kms.generate_data_key().await?;
        let mut nonce_bytes = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut nonce_bytes);

        let algorithm = format!("kms-envelope:{}", self.kms.key_id());
        let cipher = Aes256Gcm::new_from_slice(&*dek)
            .map_err(|e| SigwardError::Encryption(format!("KMS AES-256-GCM init failed: {e}")))?;

        let aad = aad_for_version(ENCRYPTION_VERSION_V1, &algorithm);
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|e| {
                SigwardError::Encryption(format!("KMS AES-256-GCM encrypt failed: {e}"))
            })?;

        Ok(EncryptedBlob {
            ciphertext,
            nonce: nonce_bytes,
            salt: encrypted_dek,
            kdf_params: KdfParams {
                algorithm,
                memory_kib: 0,
                iterations: 0,
                parallelism: 0,
            },
            version: ENCRYPTION_VERSION_V1,
        })
    }

    async fn decrypt_async(&self, blob: &EncryptedBlob) -> SigwardResult<Zeroizing<Vec<u8>>> {
        if blob.version != ENCRYPTION_VERSION_V1 {
            return Err(SigwardError::Decryption(format!(
                "unsupported KMS envelope version: {}",
                blob.version
            )));
        }
        if blob.salt.is_empty() {
            return Err(SigwardError::Decryption(
                "missing encrypted DEK in KMS envelope blob".to_string(),
            ));
        }

        let dek = self.kms.decrypt_data_key(&blob.salt).await?;
        let cipher = Aes256Gcm::new_from_slice(&*dek)
            .map_err(|e| SigwardError::Decryption(format!("KMS AES-256-GCM init failed: {e}")))?;

        let aad = aad_for_version(blob.version, &blob.kdf_params.algorithm);
        let plaintext = cipher
            .decrypt(
                Nonce::from_slice(&blob.nonce),
                Payload {
                    msg: blob.ciphertext.as_slice(),
                    aad: &aad,
                },
            )
            .map_err(|_| {
                SigwardError::Decryption(
                    "KMS envelope AES-256-GCM authentication failed".to_string(),
                )
            })?;

        Ok(Zeroizing::new(plaintext))
    }
}

/// Configuration for the HTTP-based AWS/GCP-compatible KMS envelope adapter.
#[derive(Clone)]
pub struct HttpKmsConfig {
    /// Base URL of the KMS proxy or cloud endpoint.
    pub endpoint: String,
    /// Key ARN / GCP CryptoKey resource ID.
    pub key_id: String,
    /// Bearer / API authorization token (zeroized on drop).
    pub auth_token: Zeroizing<String>,
}

impl fmt::Debug for HttpKmsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpKmsConfig")
            .field("endpoint", &self.endpoint)
            .field("key_id", &self.key_id)
            .field("auth_token", &"[REDACTED]")
            .finish()
    }
}

/// HTTP-based external KMS client compatible with AWS/GCP envelope wrap/unwrap
/// JSON endpoints (`/v1/kms/encrypt` and `/v1/kms/decrypt`).
#[derive(Clone)]
pub struct HttpKmsClient {
    client: reqwest::Client,
    config: HttpKmsConfig,
}

#[derive(Serialize)]
struct KmsWrapRequest<'a> {
    key_id: &'a str,
    plaintext_b64: &'a str,
}

#[derive(Deserialize)]
struct KmsWrapResponse {
    ciphertext_b64: String,
}

#[derive(Serialize)]
struct KmsUnwrapRequest<'a> {
    key_id: &'a str,
    ciphertext_b64: &'a str,
}

#[derive(Deserialize)]
struct KmsUnwrapResponse {
    plaintext_b64: String,
}

impl HttpKmsClient {
    pub fn new(config: HttpKmsConfig) -> SigwardResult<Self> {
        Self::with_client(reqwest::Client::new(), config)
    }

    pub fn with_client(client: reqwest::Client, config: HttpKmsConfig) -> SigwardResult<Self> {
        if config.endpoint.trim().is_empty() {
            return Err(SigwardError::Configuration(
                "KMS endpoint must not be empty".to_string(),
            ));
        }
        if config.key_id.trim().is_empty() {
            return Err(SigwardError::Configuration(
                "KMS key_id must not be empty".to_string(),
            ));
        }
        if config.auth_token.trim().is_empty() {
            return Err(SigwardError::Configuration(
                "KMS auth_token must not be empty (fail-closed)".to_string(),
            ));
        }
        Ok(Self { client, config })
    }
}

#[async_trait]
impl ExternalKmsEnvelopeCipher for HttpKmsClient {
    fn key_id(&self) -> &str {
        &self.config.key_id
    }

    async fn generate_data_key(&self) -> SigwardResult<(Zeroizing<[u8; AES_KEY_LEN]>, Vec<u8>)> {
        let mut dek = Zeroizing::new([0u8; AES_KEY_LEN]);
        OsRng.fill_bytes(&mut *dek);

        let dek_b64 = Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(*dek));
        let url = format!(
            "{}/v1/kms/encrypt",
            self.config.endpoint.trim_end_matches('/')
        );
        let resp = self
            .client
            .post(&url)
            .bearer_auth(self.config.auth_token.as_str())
            .json(&KmsWrapRequest {
                key_id: &self.config.key_id,
                plaintext_b64: dek_b64.as_str(),
            })
            .send()
            .await
            .map_err(|e| SigwardError::Encryption(format!("KMS encrypt request failed: {e}")))?;

        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(SigwardError::Encryption(format!(
                "KMS encrypt returned {status}: {body}"
            )));
        }

        let parsed: KmsWrapResponse = resp
            .json()
            .await
            .map_err(|e| SigwardError::Encryption(format!("KMS encrypt parse failed: {e}")))?;

        let encrypted_dek = base64::engine::general_purpose::STANDARD
            .decode(parsed.ciphertext_b64.as_bytes())
            .map_err(|e| {
                SigwardError::Encryption(format!("KMS ciphertext base64 decode failed: {e}"))
            })?;

        Ok((dek, encrypted_dek))
    }

    async fn decrypt_data_key(
        &self,
        encrypted_dek: &[u8],
    ) -> SigwardResult<Zeroizing<[u8; AES_KEY_LEN]>> {
        let ct_b64 = base64::engine::general_purpose::STANDARD.encode(encrypted_dek);
        let url = format!(
            "{}/v1/kms/decrypt",
            self.config.endpoint.trim_end_matches('/')
        );
        let resp = self
            .client
            .post(&url)
            .bearer_auth(self.config.auth_token.as_str())
            .json(&KmsUnwrapRequest {
                key_id: &self.config.key_id,
                ciphertext_b64: &ct_b64,
            })
            .send()
            .await
            .map_err(|e| SigwardError::Decryption(format!("KMS decrypt request failed: {e}")))?;

        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(SigwardError::Decryption(format!(
                "KMS decrypt returned {status}: {body}"
            )));
        }

        let parsed: KmsUnwrapResponse = resp
            .json()
            .await
            .map_err(|e| SigwardError::Decryption(format!("KMS decrypt parse failed: {e}")))?;

        let plain_b64 = Zeroizing::new(parsed.plaintext_b64);
        let decoded = Zeroizing::new(
            base64::engine::general_purpose::STANDARD
                .decode(plain_b64.as_bytes())
                .map_err(|e| {
                    SigwardError::Decryption(format!("KMS plaintext base64 decode failed: {e}"))
                })?,
        );

        if decoded.len() != AES_KEY_LEN {
            return Err(SigwardError::Decryption(format!(
                "KMS unwrapped DEK length mismatch: expected {AES_KEY_LEN}, got {}",
                decoded.len()
            )));
        }

        let mut dek = Zeroizing::new([0u8; AES_KEY_LEN]);
        dek.copy_from_slice(&decoded);
        Ok(dek)
    }
}

/// Testable in-memory KMS backend implementing [`ExternalKmsEnvelopeCipher`]
/// using a zeroized 32-byte Key Encryption Key (KEK) and AES-256-GCM wrapping.
pub struct InMemoryKms {
    key_id: String,
    kek: Zeroizing<[u8; AES_KEY_LEN]>,
}

impl InMemoryKms {
    pub fn new(key_id: impl Into<String>, kek: [u8; AES_KEY_LEN]) -> SigwardResult<Self> {
        let key_id = key_id.into();
        if key_id.trim().is_empty() {
            return Err(SigwardError::Configuration(
                "KMS key_id must not be empty".to_string(),
            ));
        }
        Ok(Self {
            key_id,
            kek: Zeroizing::new(kek),
        })
    }

    pub fn random(key_id: impl Into<String>) -> SigwardResult<Self> {
        let mut kek = [0u8; AES_KEY_LEN];
        OsRng.fill_bytes(&mut kek);
        Self::new(key_id, kek)
    }
}

#[async_trait]
impl ExternalKmsEnvelopeCipher for InMemoryKms {
    fn key_id(&self) -> &str {
        &self.key_id
    }

    async fn generate_data_key(&self) -> SigwardResult<(Zeroizing<[u8; AES_KEY_LEN]>, Vec<u8>)> {
        let mut dek = Zeroizing::new([0u8; AES_KEY_LEN]);
        OsRng.fill_bytes(&mut *dek);

        let mut nonce = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut nonce);

        let cipher = Aes256Gcm::new_from_slice(&*self.kek)
            .map_err(|e| SigwardError::Encryption(format!("KMS KEK init failed: {e}")))?;
        let wrapped = cipher
            .encrypt(Nonce::from_slice(&nonce), dek.as_ref())
            .map_err(|e| SigwardError::Encryption(format!("KMS wrap failed: {e}")))?;

        let mut blob = Vec::with_capacity(NONCE_LEN + wrapped.len());
        blob.extend_from_slice(&nonce);
        blob.extend_from_slice(&wrapped);
        Ok((dek, blob))
    }

    async fn decrypt_data_key(
        &self,
        encrypted_dek: &[u8],
    ) -> SigwardResult<Zeroizing<[u8; AES_KEY_LEN]>> {
        if encrypted_dek.len() <= NONCE_LEN {
            return Err(SigwardError::Decryption(
                "encrypted DEK too short".to_string(),
            ));
        }
        let (nonce, ct) = encrypted_dek.split_at(NONCE_LEN);
        let cipher = Aes256Gcm::new_from_slice(&*self.kek)
            .map_err(|e| SigwardError::Decryption(format!("KMS KEK init failed: {e}")))?;
        let raw = Zeroizing::new(
            cipher
                .decrypt(Nonce::from_slice(nonce), ct)
                .map_err(|_| SigwardError::Decryption("KMS unwrap failed".to_string()))?,
        );
        if raw.len() != AES_KEY_LEN {
            return Err(SigwardError::Decryption(
                "unwrapped DEK has invalid length".to_string(),
            ));
        }
        let mut dek = Zeroizing::new([0u8; AES_KEY_LEN]);
        dek.copy_from_slice(&raw);
        Ok(dek)
    }
}
