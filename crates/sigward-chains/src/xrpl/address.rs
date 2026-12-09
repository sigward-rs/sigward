//! XRPL Base58Check classic address validation, AccountID codec, and DestinationTag parser.
//!
//! XRPL uses its own Base58 alphabet (`rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz`),
//! version byte `0x00`, a 20-byte AccountID (`RIPEMD160(SHA256(pubkey))`), and a 4-byte
//! double-SHA256 checksum.

use ripemd::Ripemd160;
use sha2::{Digest, Sha256};
use sigward_models::{SigwardError, SigwardResult};

/// Canonical XRPL (Ripple) Base58 alphabet.
pub const XRPL_BASE58_ALPHABET: &str = "rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz";

/// Version byte for XRPL classic account addresses (`r...`).
pub const XRPL_CLASSIC_ADDRESS_VERSION: u8 = 0x00;

/// Decodes and strictly validates an XRPL classic address (`r...`), returning its 20-byte AccountID.
pub fn decode_classic_address(address: &str) -> SigwardResult<[u8; 20]> {
    let trimmed = address.trim();
    if trimmed.is_empty() || !trimmed.starts_with('r') {
        return Err(SigwardError::InvalidAddress(format!(
            "XRPL classic address must start with 'r': '{trimmed}'"
        )));
    }
    if !(25..=35).contains(&trimmed.len()) {
        return Err(SigwardError::InvalidAddress(format!(
            "XRPL classic address length out of bounds ({}): '{trimmed}'",
            trimmed.len()
        )));
    }

    let decoded = bs58::decode(trimmed)
        .with_alphabet(bs58::Alphabet::RIPPLE)
        .with_check(Some(XRPL_CLASSIC_ADDRESS_VERSION))
        .into_vec()
        .map_err(|e| {
            SigwardError::InvalidAddress(format!(
                "invalid XRPL Base58Check address '{trimmed}': {e}"
            ))
        })?;

    if decoded.len() != 21 || decoded[0] != XRPL_CLASSIC_ADDRESS_VERSION {
        return Err(SigwardError::InvalidAddress(format!(
            "XRPL address payload must be version 0x00 + 20-byte AccountID: '{trimmed}'"
        )));
    }

    let mut account_id = [0u8; 20];
    account_id.copy_from_slice(&decoded[1..21]);
    Ok(account_id)
}

/// Encodes a 20-byte AccountID into an XRPL Base58Check classic address (`r...`).
pub fn encode_classic_address(account_id: &[u8; 20]) -> String {
    bs58::encode(account_id)
        .with_alphabet(bs58::Alphabet::RIPPLE)
        .with_check_version(XRPL_CLASSIC_ADDRESS_VERSION)
        .into_string()
}

/// Returns `true` if `address` is a valid XRPL classic Base58Check address.
pub fn validate_xrpl_address(address: &str) -> bool {
    decode_classic_address(address).is_ok()
}

/// Derives a 20-byte XRPL AccountID (`RIPEMD160(SHA256(pubkey))`) from a 33-byte compressed
/// secp256k1 (or Ed25519 prefixed `0xED` + 32-byte) public key.
pub fn account_id_from_pubkey(pubkey_33: &[u8]) -> SigwardResult<[u8; 20]> {
    if pubkey_33.len() != 33 {
        return Err(SigwardError::Validation(format!(
            "XRPL public key must be 33 bytes, got {}",
            pubkey_33.len()
        )));
    }
    let sha = Sha256::digest(pubkey_33);
    let ripe = Ripemd160::digest(sha);
    let mut out = [0u8; 20];
    out.copy_from_slice(&ripe);
    Ok(out)
}

/// Parses and validates an XRPL numeric `DestinationTag` (`u32`).
///
/// Rejects empty strings, signs (`+`/`-`), non-digit characters, and values above `u32::MAX`.
pub fn parse_destination_tag(tag: &str) -> SigwardResult<u32> {
    let trimmed = tag.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err(SigwardError::Validation(format!(
            "invalid XRPL DestinationTag '{tag}': must be an unsigned 32-bit integer"
        )));
    }
    trimmed.parse::<u32>().map_err(|_| {
        SigwardError::Validation(format!(
            "XRPL DestinationTag '{tag}' out of u32 range (0..={})",
            u32::MAX
        ))
    })
}

/// Returns `true` if `tag` is a valid XRPL numeric `DestinationTag` (`u32`).
pub fn validate_destination_tag(tag: &str) -> bool {
    parse_destination_tag(tag).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// XRPL Genesis account (`rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh`).
    const GENESIS_ADDR: &str = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh";
    const GENESIS_ACCOUNT_ID_HEX: &str = "b5f762798a53d543a014caf8b297cff8f2f937e8";

    #[test]
    fn ripple_alphabet_matches_spec_constant() {
        let bytes: &[u8; 58] = XRPL_BASE58_ALPHABET
            .as_bytes()
            .try_into()
            .expect("XRPL alphabet must be 58 bytes");
        let custom = bs58::Alphabet::new(bytes)
            .expect("XRPL alphabet constant must be 58 unique ASCII bytes");
        for digit in 0u8..58u8 {
            let with_ripple = bs58::encode([digit])
                .with_alphabet(bs58::Alphabet::RIPPLE)
                .into_string();
            let with_custom = bs58::encode([digit]).with_alphabet(&custom).into_string();
            assert_eq!(with_ripple, with_custom, "mismatch at base58 digit {digit}");
        }
    }

    #[test]
    fn validates_and_decodes_official_xrpl_classic_addresses() {
        let genesis_id = decode_classic_address(GENESIS_ADDR).expect("genesis address valid");
        assert_eq!(hex::encode(genesis_id), GENESIS_ACCOUNT_ID_HEX);
        assert_eq!(encode_classic_address(&genesis_id), GENESIS_ADDR);
        assert!(validate_xrpl_address(GENESIS_ADDR));

        // ACCOUNT_ZERO = 20 zero bytes -> rrrrrrrrrrrrrrrrrrrrrhoLvTp
        let zero_id = [0u8; 20];
        let zero_addr = encode_classic_address(&zero_id);
        assert_eq!(zero_addr, "rrrrrrrrrrrrrrrrrrrrrhoLvTp");
        assert_eq!(decode_classic_address(&zero_addr).unwrap(), zero_id);

        // ACCOUNT_ONE = 19 zero bytes + 0x01 -> rrrrrrrrrrrrrrrrrrrrBZbvji
        let mut one_id = [0u8; 20];
        one_id[19] = 1;
        let one_addr = encode_classic_address(&one_id);
        assert_eq!(one_addr, "rrrrrrrrrrrrrrrrrrrrBZbvji");
        assert_eq!(decode_classic_address(&one_addr).unwrap(), one_id);
    }

    #[test]
    fn rejects_corrupted_checksum_and_non_xrpl_addresses() {
        // Tamper last char of genesis address
        let mut tampered = GENESIS_ADDR.to_string();
        tampered.pop();
        tampered.push('r');
        assert!(!validate_xrpl_address(&tampered));
        assert!(decode_classic_address(&tampered).is_err());

        // Bitcoin address uses Bitcoin alphabet, not XRPL
        assert!(!validate_xrpl_address("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"));
        assert!(!validate_xrpl_address(""));
        assert!(!validate_xrpl_address("rShort"));
    }

    #[test]
    fn validates_and_parses_destination_tags() {
        assert_eq!(parse_destination_tag("0").unwrap(), 0);
        assert_eq!(parse_destination_tag("123456").unwrap(), 123_456);
        assert_eq!(parse_destination_tag("4294967295").unwrap(), u32::MAX);
        assert!(validate_destination_tag("987654"));

        assert!(parse_destination_tag("").is_err());
        assert!(parse_destination_tag("-1").is_err());
        assert!(parse_destination_tag("+10").is_err());
        assert!(parse_destination_tag("4294967296").is_err());
        assert!(parse_destination_tag("123abc").is_err());
        assert!(!validate_destination_tag("memo-tag"));
    }
}
