//! Key storage, envelope encryption, and HD derivation abstractions for Sigward.
//!
//! Provides:
//! - Hardened Argon2id + AES-256-GCM local encryption with strict `zeroize` / `ZeroizeOnDrop`
//! - Pluggable `KeyStore`, `LocalEncryptedKeyStore` (with bounded TTL cache),
//!   `VaultTransitEnvelopeCipher`, and `ExternalKmsEnvelopeCipher` envelope wrappers
//! - Deterministic BIP-39 / BIP-32 / BIP-44 / BIP-84 (secp256k1) and SLIP-0010 (Ed25519)
//!   derivation for all 9 supported blockchains.

pub mod derivation;
pub mod encryption;
pub mod keystore;
pub mod slip0010;

use std::fmt;
use std::str::FromStr;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use sigward_models::{ChainId, KeyCurve, NetworkMode, SigwardError, SigwardResult};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub use derivation::{
    derive_secp256k1_key, eip55_checksum_encode, format_bitcoin_p2wpkh, format_dogecoin_p2pkh,
    format_evm_eip55, format_litecoin_p2wpkh, format_solana_address,
    format_ton_wallet_v4r2_address, format_tron_address, format_xrpl_address,
    ton_wallet_v4r2_account_id, HdKeyDeriver, MasterSeed, TON_WALLET_V4R2_CODE_DEPTH,
    TON_WALLET_V4R2_CODE_HASH, TON_WALLET_V4R2_DEFAULT_SUBWALLET_ID,
};
pub use encryption::{
    compute_seed_fingerprint, default_kdf_params, verify_seed_fingerprint, Argon2AesGcmCipher,
    AsyncEnvelopeCipher, ExternalKmsEnvelopeCipher, HttpKmsClient, HttpKmsConfig, InMemoryKms,
    KmsEnvelopeWrapper, SecretPassphrase, VaultTransitConfig, VaultTransitEnvelopeCipher,
    ENCRYPTION_VERSION_V1,
};
pub use keystore::{
    InMemorySeedBackend, LocalEncryptedKeyStore, MasterSeedProvider, SeedStorageBackend,
    StoredSeedRecord,
};
pub use slip0010::derive_ed25519_key;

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

impl fmt::Debug for MasterSeedBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterSeedBytes([REDACTED])")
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

impl fmt::Debug for PrivateKeyBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PrivateKeyBytes([REDACTED])")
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
            ChainId::Dogecoin
            | ChainId::Ethereum
            | ChainId::Bsc
            | ChainId::Tron
            | ChainId::Xrpl => {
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
    use std::sync::Arc;
    use std::time::Duration;

    use base64::Engine;
    use crc::{Crc, CRC_16_XMODEM};

    use super::*;

    const TEST_MNEMONIC: &str =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    fn test_master_seed() -> MasterSeedBytes {
        MasterSeed::from_phrase(TEST_MNEMONIC, "")
            .expect("valid test mnemonic")
            .to_seed_bytes()
    }

    #[test]
    fn canonical_derivation_paths_respect_curve_and_network() {
        let btc_main = DerivationPath::for_chain(ChainId::Bitcoin, NetworkMode::Mainnet, 0, 7);
        assert_eq!(btc_main.as_str(), "m/84'/0'/0'/0/7");

        let btc_test = DerivationPath::for_chain(ChainId::Bitcoin, NetworkMode::Testnet, 0, 7);
        assert_eq!(btc_test.as_str(), "m/84'/1'/0'/0/7");

        let ltc_main = DerivationPath::for_chain(ChainId::Litecoin, NetworkMode::Mainnet, 0, 2);
        assert_eq!(ltc_main.as_str(), "m/84'/2'/0'/0/2");

        let ltc_test = DerivationPath::for_chain(ChainId::Litecoin, NetworkMode::Testnet, 0, 2);
        assert_eq!(ltc_test.as_str(), "m/84'/1'/0'/0/2");

        let doge_main = DerivationPath::for_chain(ChainId::Dogecoin, NetworkMode::Mainnet, 1, 5);
        assert_eq!(doge_main.as_str(), "m/44'/3'/1'/0/5");

        let sol = DerivationPath::for_chain(ChainId::Solana, NetworkMode::Mainnet, 0, 3);
        assert_eq!(sol.as_str(), "m/44'/501'/0'/3'");
        assert!(sol.is_all_hardened());

        let ton = DerivationPath::for_chain(ChainId::Ton, NetworkMode::Mainnet, 0, 0);
        assert_eq!(ton.as_str(), "m/44'/607'/0'/0'");
        assert!(ton.is_all_hardened());
    }

    #[test]
    fn bip32_matches_bitcoin_crate_reference() {
        let seed = test_master_seed();
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let xpriv = bitcoin::bip32::Xpriv::new_master(bitcoin::Network::Bitcoin, seed.as_bytes())
            .expect("valid master xpriv");

        for path_str in [
            "m/84'/0'/0'/0/0",
            "m/84'/0'/0'/0/1",
            "m/84'/2'/0'/0/0",
            "m/44'/3'/0'/0/0",
            "m/44'/60'/0'/0/0",
            "m/44'/195'/0'/0/0",
            "m/44'/144'/0'/0/0",
        ] {
            let our_path = DerivationPath::from_str(path_str).unwrap();
            let our_key = derive_secp256k1_key(seed.as_bytes(), &our_path).unwrap();

            let ref_path: bitcoin::bip32::DerivationPath = path_str.parse().unwrap();
            let ref_key = xpriv.derive_priv(&secp, &ref_path).unwrap();

            assert_eq!(
                our_key.as_bytes(),
                &ref_key.private_key.secret_bytes(),
                "mismatch on BIP-32 path {path_str}"
            );
        }
    }

    #[test]
    fn slip0010_ed25519_official_test_vector_1() {
        // Official SLIP-0010 Test Vector 1 for Ed25519:
        // Seed (hex): 000102030405060708090a0b0c0d0e0f
        let seed = hex::decode("000102030405060708090a0b0c0d0e0f").unwrap();

        let p0 = DerivationPath::from_str("m/0'").unwrap();
        let k0 = derive_ed25519_key(&seed, &p0).unwrap();
        assert_eq!(
            hex::encode(k0.as_bytes()),
            "68e0fe46dfb67e368c75379acec591dad19df3cde26e63b93a8e704f1dade7a3"
        );

        let p1 = DerivationPath::from_str("m/0'/1'").unwrap();
        let k1 = derive_ed25519_key(&seed, &p1).unwrap();
        assert_eq!(
            hex::encode(k1.as_bytes()),
            "b1d0bad404bf35da785a64ca1ac54b2617211d2777696fbffaf208f746ae84f2"
        );
        let pub1 = ed25519_dalek::SigningKey::from_bytes(k1.as_bytes())
            .verifying_key()
            .to_bytes();
        assert_eq!(
            hex::encode(pub1),
            "1932a5270f335bed617d5b935c80aedb1a35bd9fc1e31acafd5372c30f5c1187"
        );

        let p2 = DerivationPath::from_str("m/0'/1'/2'").unwrap();
        let k2 = derive_ed25519_key(&seed, &p2).unwrap();
        assert_eq!(
            hex::encode(k2.as_bytes()),
            "92a5b23c0b8a99e37d07df3fb9966917f5d06e02ddbd909c7e184371463e9fc9"
        );
        let pub2 = ed25519_dalek::SigningKey::from_bytes(k2.as_bytes())
            .verifying_key()
            .to_bytes();
        assert_eq!(
            hex::encode(pub2),
            "ae98736566d30ed0e9d2f4486a64bc95740d89c7db33f52121f8ea8f76ff0fc1"
        );

        // Non-hardened segment must be rejected for SLIP-0010 Ed25519.
        let bad = DerivationPath::from_str("m/44'/501'/0'/0").unwrap();
        assert!(derive_ed25519_key(&seed, &bad).is_err());
    }

    #[test]
    fn deterministic_derivation_all_9_chains_mainnet_and_testnet() {
        let seed = test_master_seed();
        let deriver = HdKeyDeriver::new();

        // 1. Bitcoin (Official BIP-84 test vector at m/84'/0'/0'/0/0)
        let btc_main = deriver
            .derive_for_account(&seed, ChainId::Bitcoin, NetworkMode::Mainnet, 0, 0)
            .unwrap();
        assert_eq!(
            btc_main.address,
            "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"
        );
        assert_eq!(btc_main.curve, KeyCurve::Secp256k1);
        let btc_test = deriver
            .derive_for_account(&seed, ChainId::Bitcoin, NetworkMode::Testnet, 0, 0)
            .unwrap();
        assert!(btc_test.address.starts_with("tb1q"));
        assert_ne!(btc_main.address, btc_test.address);

        // 2. Litecoin (P2WPKH Bech32 ltc1... / tltc1...)
        let ltc_main = deriver
            .derive_for_account(&seed, ChainId::Litecoin, NetworkMode::Mainnet, 0, 0)
            .unwrap();
        assert!(ltc_main.address.starts_with("ltc1q"));
        assert_eq!(ltc_main.derivation_path.as_str(), "m/84'/2'/0'/0/0");
        let ltc_test = deriver
            .derive_for_account(&seed, ChainId::Litecoin, NetworkMode::Testnet, 0, 0)
            .unwrap();
        assert!(ltc_test.address.starts_with("tltc1q"));
        assert_eq!(ltc_test.derivation_path.as_str(), "m/84'/1'/0'/0/0");

        // 3. Dogecoin (P2PKH Base58Check 0x1e D... mainnet, 0x71 testnet)
        let doge_main = deriver
            .derive_for_account(&seed, ChainId::Dogecoin, NetworkMode::Mainnet, 0, 0)
            .unwrap();
        assert!(doge_main.address.starts_with('D'));
        let doge_main_raw = bs58::decode(&doge_main.address)
            .with_check(None)
            .into_vec()
            .unwrap();
        assert_eq!(doge_main_raw[0], 0x1e);
        assert_eq!(doge_main_raw.len(), 21);

        let doge_test = deriver
            .derive_for_account(&seed, ChainId::Dogecoin, NetworkMode::Testnet, 0, 0)
            .unwrap();
        let doge_test_raw = bs58::decode(&doge_test.address)
            .with_check(None)
            .into_vec()
            .unwrap();
        assert_eq!(doge_test_raw[0], 0x71);
        assert_eq!(doge_test_raw.len(), 21);

        // 4 & 5. Ethereum & BSC (Official BIP-44 EIP-55 vector at m/44'/60'/0'/0/0)
        let eth_main = deriver
            .derive_for_account(&seed, ChainId::Ethereum, NetworkMode::Mainnet, 0, 0)
            .unwrap();
        assert_eq!(
            eth_main.address,
            "0x9858EfFD232B4033E47d90003D41EC34EcaEda94"
        );
        let eth_test = deriver
            .derive_for_account(&seed, ChainId::Ethereum, NetworkMode::Testnet, 0, 0)
            .unwrap();
        assert_eq!(eth_test.address, eth_main.address);
        let bsc_main = deriver
            .derive_for_account(&seed, ChainId::Bsc, NetworkMode::Mainnet, 0, 0)
            .unwrap();
        assert_eq!(bsc_main.address, eth_main.address);

        // 6. Tron (Base58Check 0x41 -> T...)
        let trx_main = deriver
            .derive_for_account(&seed, ChainId::Tron, NetworkMode::Mainnet, 0, 0)
            .unwrap();
        assert!(trx_main.address.starts_with('T'));
        let trx_raw = bs58::decode(&trx_main.address)
            .with_check(None)
            .into_vec()
            .unwrap();
        assert_eq!(trx_raw[0], 0x41);
        assert_eq!(trx_raw.len(), 21);
        let trx_test = deriver
            .derive_for_account(&seed, ChainId::Tron, NetworkMode::Testnet, 0, 0)
            .unwrap();
        assert_eq!(trx_main.address, trx_test.address);

        // 7. XRPL (Ripple Base58Check alphabet -> r...)
        let xrp_main = deriver
            .derive_for_account(&seed, ChainId::Xrpl, NetworkMode::Mainnet, 0, 0)
            .unwrap();
        assert!(xrp_main.address.starts_with('r'));
        let xrp_raw = bs58::decode(&xrp_main.address)
            .with_alphabet(bs58::Alphabet::RIPPLE)
            .with_check(None)
            .into_vec()
            .unwrap();
        assert_eq!(xrp_raw[0], 0x00);
        assert_eq!(xrp_raw.len(), 21);
        let xrp_test = deriver
            .derive_for_account(&seed, ChainId::Xrpl, NetworkMode::Testnet, 0, 0)
            .unwrap();
        assert_eq!(xrp_main.address, xrp_test.address);

        // 8. Solana (SLIP-0010 Ed25519 Base58 32-byte pubkey)
        let sol_main = deriver
            .derive_for_account(&seed, ChainId::Solana, NetworkMode::Mainnet, 0, 0)
            .unwrap();
        assert_eq!(sol_main.curve, KeyCurve::Ed25519);
        assert_eq!(sol_main.public_key.len(), 32);
        let sol_decoded = bs58::decode(&sol_main.address).into_vec().unwrap();
        assert_eq!(sol_decoded, sol_main.public_key);
        let sol_test = deriver
            .derive_for_account(&seed, ChainId::Solana, NetworkMode::Testnet, 0, 0)
            .unwrap();
        assert_eq!(sol_main.address, sol_test.address);

        // 9. TON (SLIP-0010 Ed25519 Wallet v4r2 Base64URL + CRC16-CCITT XMODEM)
        let ton_path = DerivationPath::from_str("m/44'/607'/0'").unwrap();
        let ton_main = deriver
            .derive_public_key(&seed, ChainId::Ton, NetworkMode::Mainnet, &ton_path)
            .unwrap();
        assert_eq!(ton_main.curve, KeyCurve::Ed25519);
        assert_eq!(ton_main.address.len(), 48);
        assert!(ton_main.address.starts_with("UQ"));
        let ton_raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(&ton_main.address)
            .unwrap();
        assert_eq!(ton_raw.len(), 36);
        assert_eq!(ton_raw[0], 0x51);
        assert_eq!(ton_raw[1], 0x00);
        let expected_crc = Crc::<u16>::new(&CRC_16_XMODEM).checksum(&ton_raw[..34]);
        assert_eq!(&ton_raw[34..36], &expected_crc.to_be_bytes());

        let ton_test = deriver
            .derive_public_key(&seed, ChainId::Ton, NetworkMode::Testnet, &ton_path)
            .unwrap();
        assert!(ton_test.address.starts_with("0Q"));
        let ton_test_raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(&ton_test.address)
            .unwrap();
        assert_eq!(ton_test_raw[0], 0xd1);
        assert_eq!(&ton_test_raw[2..34], &ton_raw[2..34]);

        // Re-deriving every chain must be 100% deterministic.
        for &chain in ChainId::ALL {
            let a = deriver
                .derive_for_account(&seed, chain, NetworkMode::Mainnet, 0, 0)
                .unwrap();
            let b = deriver
                .derive_for_account(&seed, chain, NetworkMode::Mainnet, 0, 0)
                .unwrap();
            assert_eq!(a, b, "non-deterministic derivation on {chain}");
        }
    }

    #[test]
    fn argon2id_aes_gcm_roundtrip_and_tamper_detection() {
        // Fail-closed: empty / whitespace passphrases must be rejected.
        assert!(SecretPassphrase::new("").is_err());
        assert!(SecretPassphrase::new("   ").is_err());

        let pass = SecretPassphrase::new("correct-horse-battery-staple-99").unwrap();
        assert_eq!(format!("{pass:?}"), "SecretPassphrase([REDACTED])");

        let cipher = Argon2AesGcmCipher::new(pass).unwrap();
        let plaintext = test_master_seed();

        let blob1 = cipher.encrypt(plaintext.as_bytes()).unwrap();
        let blob2 = cipher.encrypt(plaintext.as_bytes()).unwrap();
        // Fresh CSPRNG salt and 12-byte nonce every time.
        assert_ne!(blob1.salt, blob2.salt);
        assert_ne!(blob1.nonce, blob2.nonce);
        assert_ne!(blob1.ciphertext, blob2.ciphertext);

        // Round-trip succeeds.
        let decrypted = cipher.decrypt(&blob1).unwrap();
        assert_eq!(decrypted.as_slice(), plaintext.as_bytes());

        // Wrong passphrase fails.
        let wrong_cipher =
            Argon2AesGcmCipher::new(SecretPassphrase::new("wrong-passphrase").unwrap()).unwrap();
        assert!(wrong_cipher.decrypt(&blob1).is_err());

        // Tampering ciphertext fails.
        let mut tampered_ct = blob1.clone();
        tampered_ct.ciphertext[0] ^= 0xff;
        assert!(cipher.decrypt(&tampered_ct).is_err());

        // Tampering nonce fails.
        let mut tampered_nonce = blob1.clone();
        tampered_nonce.nonce[0] ^= 0x01;
        assert!(cipher.decrypt(&tampered_nonce).is_err());

        // Tampering salt fails.
        let mut tampered_salt = blob1.clone();
        tampered_salt.salt[0] ^= 0x80;
        assert!(cipher.decrypt(&tampered_salt).is_err());

        // Tampering version fails (AAD / version mismatch).
        let mut tampered_ver = blob1.clone();
        tampered_ver.version = 2;
        assert!(cipher.decrypt(&tampered_ver).is_err());
    }

    #[test]
    fn zeroize_scrubs_secret_buffers() {
        let mut seed = MasterSeedBytes::new(vec![0xaa; 64]);
        assert!(seed.as_bytes().iter().all(|&b| b == 0xaa));
        seed.zeroize();
        assert!(seed.as_bytes().iter().all(|&b| b == 0));

        let mut privkey = PrivateKeyBytes::new([0x55; 32]);
        assert!(privkey.as_bytes().iter().all(|&b| b == 0x55));
        privkey.zeroize();
        assert!(privkey.as_bytes().iter().all(|&b| b == 0));

        let mut pass = SecretPassphrase::new("top-secret-vault-key").unwrap();
        pass.zeroize();
        assert!(pass.as_bytes().is_empty());
    }

    fn block_on_ready<F: std::future::Future>(fut: F) -> F::Output {
        use std::pin::pin;
        use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

        fn noop(_: *const ()) {}
        fn clone(ptr: *const ()) -> RawWaker {
            RawWaker::new(ptr, &VTABLE)
        }
        static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);
        // SAFETY: VTABLE functions are all no-ops that never dereference the null pointer.
        let waker = unsafe { Waker::from_raw(RawWaker::new(std::ptr::null(), &VTABLE)) };
        let mut cx = Context::from_waker(&waker);
        let mut fut = pin!(fut);
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(out) => out,
            Poll::Pending => panic!("unexpected Pending future in synchronous test"),
        }
    }

    #[test]
    fn local_encrypted_keystore_ttl_cache_and_kms_envelope() {
        block_on_ready(async {
            let cipher = Arc::new(
                Argon2AesGcmCipher::new(SecretPassphrase::new("keystore-pass").unwrap()).unwrap(),
            );
            let ks = LocalEncryptedKeyStore::in_memory(cipher, Duration::from_millis(80), 2);

            let s1 = MasterSeedBytes::new(vec![0x11; 64]);
            let s2 = MasterSeedBytes::new(vec![0x22; 64]);
            let s3 = MasterSeedBytes::new(vec![0x33; 64]);

            let id1 = ks.store_plaintext_seed("seed-1", &s1).await.unwrap();
            let id2 = ks.store_plaintext_seed("seed-2", &s2).await.unwrap();
            let id3 = ks.store_plaintext_seed("seed-3", &s3).await.unwrap();

            assert_eq!(
                ks.load_decrypted_seed(id1).await.unwrap().as_bytes(),
                s1.as_bytes()
            );
            assert_eq!(
                ks.load_decrypted_seed(id2).await.unwrap().as_bytes(),
                s2.as_bytes()
            );
            assert_eq!(ks.cached_count(), 2);

            // Loading a 3rd seed evicts the oldest entry (bounded cache max = 2).
            assert_eq!(
                ks.load_decrypted_seed(id3).await.unwrap().as_bytes(),
                s3.as_bytes()
            );
            assert_eq!(ks.cached_count(), 2);

            // Wait for TTL expiry.
            std::thread::sleep(Duration::from_millis(100));
            assert_eq!(ks.cached_count(), 0);

            // External KMS envelope wrapper round-trip + tamper check.
            let kms = Arc::new(InMemoryKms::random("arn:aws:kms:us-east-1:123:key/abc").unwrap());
            let wrapper = KmsEnvelopeWrapper::new(kms);
            let blob = wrapper.encrypt_async(s1.as_bytes()).await.unwrap();
            let plain = wrapper.decrypt_async(&blob).await.unwrap();
            assert_eq!(plain.as_slice(), s1.as_bytes());

            let mut bad_dek = blob.clone();
            bad_dek.salt[0] ^= 0xff;
            assert!(wrapper.decrypt_async(&bad_dek).await.is_err());

            // Fail-closed config checks for Vault Transit and HTTP KMS.
            assert!(VaultTransitEnvelopeCipher::new(VaultTransitConfig {
                address: "https://vault.local".to_string(),
                token: Zeroizing::new(String::new()),
                mount_path: "transit".to_string(),
                key_name: "sigward-master".to_string(),
                namespace: None,
            })
            .is_err());

            assert!(HttpKmsClient::new(HttpKmsConfig {
                endpoint: "https://kms.local".to_string(),
                key_id: "key-1".to_string(),
                auth_token: Zeroizing::new(String::new()),
            })
            .is_err());
        });
    }
}
