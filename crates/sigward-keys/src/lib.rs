//! Key storage, envelope encryption, and HD derivation abstractions for Sigward.
//!
//! Full cryptographic implementations (Argon2id + AES-256-GCM, BIP-39/BIP-32/BIP-84,
//! SLIP-0010 Ed25519 for Solana & TON) are built inside this crate in Wave 2.

use std::fmt;
use std::str::FromStr;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use sigward_models::{ChainId, KeyCurve, NetworkMode, SigwardError, SigwardResult};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Zeroize-on-drop wrapper for raw master seed bytes.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MasterSeedBytes(Vec<u8>);

impl MasterSeedBytes {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Zeroize-on-drop wrapper for a 32-byte derived private key.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct PrivateKeyBytes([u8; 32]);

impl PrivateKeyBytes {
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Key derivation function parameters stored alongside encrypted seed material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    pub algorithm: String,
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self {
            algorithm: "argon2id".to_string(),
            memory_kib: 65_536,
            iterations: 3,
            parallelism: 1,
        }
    }
}

/// Envelope-encrypted binary payload (AES-256-GCM ciphertext + 96-bit nonce + KDF salt).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedBlob {
    pub ciphertext: Vec<u8>,
    pub nonce: [u8; 12],
    pub salt: Vec<u8>,
    pub kdf_params: KdfParams,
    pub version: u32,
}

/// Trait for encrypting/decrypting secrets at rest (Argon2id + AES-256-GCM, KMS, or HSM).
pub trait EnvelopeCipher: Send + Sync {
    fn encrypt(&self, plaintext: &[u8]) -> SigwardResult<EncryptedBlob>;

    fn decrypt(&self, blob: &EncryptedBlob) -> SigwardResult<Zeroizing<Vec<u8>>>;
}

/// Trait for loading and storing encrypted master seeds.
#[async_trait]
pub trait KeyStore: Send + Sync {
    async fn store_seed(
        &self,
        name: &str,
        encrypted: &EncryptedBlob,
        fingerprint: &str,
    ) -> SigwardResult<Uuid>;

    async fn load_seed(&self, seed_id: Uuid) -> SigwardResult<EncryptedBlob>;

    async fn seed_fingerprint(&self, seed_id: Uuid) -> SigwardResult<String>;

    async fn list_seed_ids(&self) -> SigwardResult<Vec<Uuid>>;
}

/// Validated BIP-32 / BIP-44 / BIP-84 / SLIP-0010 derivation path (e.g. `m/84'/0'/0'/0/5`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DerivationPath {
    path: String,
    segments: Vec<PathSegment>,
}

/// Single child index segment within a [`DerivationPath`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PathSegment {
    pub index: u32,
    pub hardened: bool,
}

impl DerivationPath {
    /// Builds the canonical derivation path for a given chain, network, account, and address index.
    pub fn for_chain(
        chain: ChainId,
        network: NetworkMode,
        account_index: u32,
        address_index: u32,
    ) -> Self {
        let coin = chain.coin_type(network);
        let raw = match chain {
            // Native SegWit (P2WPKH) BIP-84
            ChainId::Bitcoin | ChainId::Litecoin => {
                format!("m/84'/{coin}'/{account_index}'/0/{address_index}")
            }
            // Ed25519 SLIP-0010 requires all-hardened segments
            ChainId::Solana => format!("m/44'/{coin}'/{account_index}'/{address_index}'"),
            ChainId::Ton => format!("m/44'/{coin}'/{account_index}'/{address_index}'"),
            // Standard BIP-44 secp256k1
            ChainId::Dogecoin | ChainId::Ethereum | ChainId::Bsc | ChainId::Tron | ChainId::Xrpl => {
                format!("m/44'/{coin}'/{account_index}'/0/{address_index}")
            }
        };
        Self::from_str(&raw).expect("canonical derivation path must be valid")
    }

    pub fn as_str(&self) -> &str {
        &self.path
    }

    pub fn segments(&self) -> &[PathSegment] {
        &self.segments
    }

    pub fn is_all_hardened(&self) -> bool {
        self.segments.iter().all(|s| s.hardened)
    }
}

impl fmt::Display for DerivationPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.path)
    }
}

impl FromStr for DerivationPath {
    type Err = SigwardError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let trimmed = s.trim();
        let rest = trimmed.strip_prefix("m/").ok_or_else(|| {
            SigwardError::KeyDerivation(format!("derivation path must start with 'm/': {trimmed}"))
        })?;
        if rest.is_empty() {
            return Err(SigwardError::KeyDerivation(
                "derivation path has no segments".to_string(),
            ));
        }

        let mut segments = Vec::new();
        for part in rest.split('/') {
            let (digits, hardened) = if let Some(d) = part.strip_suffix('\'') {
                (d, true)
            } else if let Some(d) = part.strip_suffix('h') {
                (d, true)
            } else {
                (part, false)
            };
            let index: u32 = digits.parse().map_err(|_| {
                SigwardError::KeyDerivation(format!("invalid path segment '{part}' in '{trimmed}'"))
            })?;
            if index >= 0x8000_0000 {
                return Err(SigwardError::KeyDerivation(format!(
                    "path segment index out of range in '{trimmed}'"
                )));
            }
            segments.push(PathSegment { index, hardened });
        }

        Ok(Self {
            path: trimmed.to_string(),
            segments,
        })
    }
}

/// Public key and chain-formatted address derived from a master seed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicKeyResult {
    pub chain: ChainId,
    pub curve: KeyCurve,
    pub public_key: Vec<u8>,
    pub address: String,
    pub derivation_path: DerivationPath,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_derivation_paths_respect_curve_and_network() {
        let btc_main = DerivationPath::for_chain(ChainId::Bitcoin, NetworkMode::Mainnet, 0, 7);
        assert_eq!(btc_main.as_str(), "m/84'/0'/0'/0/7");

        let btc_test = DerivationPath::for_chain(ChainId::Bitcoin, NetworkMode::Testnet, 0, 7);
        assert_eq!(btc_test.as_str(), "m/84'/1'/0'/0/7");

        let sol = DerivationPath::for_chain(ChainId::Solana, NetworkMode::Mainnet, 0, 3);
        assert_eq!(sol.as_str(), "m/44'/501'/0'/3'");
        assert!(sol.is_all_hardened());

        let ton = DerivationPath::for_chain(ChainId::Ton, NetworkMode::Mainnet, 0, 0);
        assert_eq!(ton.as_str(), "m/44'/607'/0'/0'");
        assert!(ton.is_all_hardened());
    }
}
