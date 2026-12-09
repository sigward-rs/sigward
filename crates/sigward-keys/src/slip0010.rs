//! Pure-Rust SLIP-0010 hardened Ed25519 hierarchical key derivation
//! (used by Solana and TON) with automatic zeroization of all intermediate keys.

use hmac::{Hmac, Mac};
use sha2::Sha512;
use sigward_models::{SigwardError, SigwardResult};
use zeroize::Zeroizing;

use crate::{DerivationPath, PrivateKeyBytes};

type HmacSha512 = Hmac<Sha512>;

const ED25519_SLIP0010_SEED_KEY: &[u8] = b"ed25519 seed";
const HARDENED_OFFSET: u32 = 0x8000_0000;

/// Derives a 32-byte Ed25519 private key seed from a BIP-39 master seed along
/// an all-hardened SLIP-0010 derivation path (e.g. `m/44'/501'/0'/0'` or `m/44'/607'/0'`).
pub fn derive_ed25519_key(seed: &[u8], path: &DerivationPath) -> SigwardResult<PrivateKeyBytes> {
    if seed.len() < 16 || seed.len() > 64 {
        return Err(SigwardError::KeyDerivation(format!(
            "SLIP-0010 seed length must be 16..=64 bytes, got {}",
            seed.len()
        )));
    }
    if !path.is_all_hardened() {
        return Err(SigwardError::KeyDerivation(format!(
            "SLIP-0010 Ed25519 requires all-hardened derivation path, got '{path}'"
        )));
    }

    let mut mac = HmacSha512::new_from_slice(ED25519_SLIP0010_SEED_KEY)
        .map_err(|e| SigwardError::KeyDerivation(format!("HMAC init failed: {e}")))?;
    mac.update(seed);
    let mut digest = Zeroizing::new(mac.finalize().into_bytes());

    let mut key = Zeroizing::new([0u8; 32]);
    let mut chain_code = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&digest[..32]);
    chain_code.copy_from_slice(&digest[32..]);

    for segment in path.segments() {
        let child_index = segment
            .index
            .checked_add(HARDENED_OFFSET)
            .ok_or_else(|| SigwardError::KeyDerivation("hardened index overflow".to_string()))?;

        let mut data = Zeroizing::new([0u8; 37]);
        data[0] = 0x00;
        data[1..33].copy_from_slice(&*key);
        data[33..37].copy_from_slice(&child_index.to_be_bytes());

        let mut child_mac = HmacSha512::new_from_slice(&*chain_code)
            .map_err(|e| SigwardError::KeyDerivation(format!("HMAC child init failed: {e}")))?;
        child_mac.update(&*data);
        *digest = child_mac.finalize().into_bytes();

        key.copy_from_slice(&digest[..32]);
        chain_code.copy_from_slice(&digest[32..]);
    }

    Ok(PrivateKeyBytes::new(*key))
}
