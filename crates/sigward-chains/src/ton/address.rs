//! TON address parsing, validation (CRC16-CCITT XMODEM), and format conversion.
//!
//! Supports both:
//! - User-friendly Base64 / Base64URL addresses (36 bytes: 1-byte tag + 1-byte workchain +
//!   32-byte account hash + 2-byte big-endian CRC16-CCITT XMODEM checksum)
//! - Raw `workchain:64-hex` addresses (e.g. `0:83dfd5...` or `-1:333333...`)

use std::fmt;

use base64::engine::general_purpose::{STANDARD, URL_SAFE};
use base64::Engine;
use crc::{Crc, CRC_16_XMODEM};
use sigward_models::{NetworkMode, SigwardError, SigwardResult};

const TON_CRC16: Crc<u16> = Crc::<u16>::new(&CRC_16_XMODEM);

/// Tag byte for bounceable mainnet user-friendly addresses (`EQ...` / `Ef...`).
pub const TAG_BOUNCEABLE: u8 = 0x11;
/// Tag byte for non-bounceable mainnet user-friendly addresses (`UQ...` / `Uf...`).
pub const TAG_NON_BOUNCEABLE: u8 = 0x51;
/// Bit flag OR'd into tag byte for testnet-only addresses (`kQ...` / `0Q...`).
pub const TAG_TEST_ONLY: u8 = 0x80;

/// Canonical TON smart contract address (`workchain:account_id`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TonAddress {
    pub workchain: i8,
    pub hash: [u8; 32],
}

/// Parsed TON address together with any user-friendly formatting flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedTonAddress {
    pub address: TonAddress,
    /// `true` if parsed from a user-friendly Base64/Base64URL address, `false` if raw.
    pub is_user_friendly: bool,
    /// Bounceable flag from user-friendly tag (`true` by default for raw addresses).
    pub bounceable: bool,
    /// Testnet-only flag from user-friendly tag (`false` for raw addresses).
    pub test_only: bool,
}

impl TonAddress {
    /// Creates a new TON address from workchain ID and 32-byte account hash.
    pub const fn new(workchain: i8, hash: [u8; 32]) -> Self {
        Self { workchain, hash }
    }

    /// Parses either a raw (`workchain:64-hex`) or user-friendly Base64/Base64URL TON address.
    pub fn parse(input: &str) -> SigwardResult<Self> {
        Ok(Self::parse_detailed(input)?.address)
    }

    /// Parses a TON address and returns both canonical fields and user-friendly tag flags.
    pub fn parse_detailed(input: &str) -> SigwardResult<ParsedTonAddress> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(SigwardError::InvalidAddress(
                "empty TON address".to_string(),
            ));
        }

        if trimmed.contains(':') {
            let addr = Self::parse_raw(trimmed)?;
            return Ok(ParsedTonAddress {
                address: addr,
                is_user_friendly: false,
                bounceable: true,
                test_only: false,
            });
        }

        Self::parse_user_friendly(trimmed)
    }

    /// Parses a raw `<workchain>:<64-hex>` TON address.
    pub fn parse_raw(input: &str) -> SigwardResult<Self> {
        let trimmed = input.trim();
        let (wc_str, hash_hex) = trimmed.split_once(':').ok_or_else(|| {
            SigwardError::InvalidAddress(format!("invalid raw TON address '{trimmed}'"))
        })?;

        if hash_hex.contains(':') || hash_hex.len() != 64 {
            return Err(SigwardError::InvalidAddress(format!(
                "raw TON address hash must be 64 hex chars: '{trimmed}'"
            )));
        }

        let workchain: i8 = wc_str.parse().map_err(|_| {
            SigwardError::InvalidAddress(format!("invalid TON workchain '{wc_str}'"))
        })?;

        let decoded = hex::decode(hash_hex).map_err(|_| {
            SigwardError::InvalidAddress(format!("invalid hex in raw TON address '{trimmed}'"))
        })?;
        let hash: [u8; 32] = decoded.try_into().map_err(|_| {
            SigwardError::InvalidAddress(format!("TON hash must be 32 bytes: '{trimmed}'"))
        })?;

        Ok(Self { workchain, hash })
    }

    /// Parses a 48-character user-friendly Base64 or Base64URL TON address and verifies CRC16-XMODEM.
    pub fn parse_user_friendly(input: &str) -> SigwardResult<ParsedTonAddress> {
        let trimmed = input.trim();
        if trimmed.len() != 48 {
            return Err(SigwardError::InvalidAddress(format!(
                "user-friendly TON address must be 48 chars, got {}",
                trimmed.len()
            )));
        }

        let has_std = trimmed.contains('+') || trimmed.contains('/');
        let has_url = trimmed.contains('-') || trimmed.contains('_');
        if has_std && has_url {
            return Err(SigwardError::InvalidAddress(
                "TON address mixes standard Base64 and Base64URL characters".to_string(),
            ));
        }

        let raw = if has_url {
            URL_SAFE.decode(trimmed)
        } else {
            STANDARD.decode(trimmed)
        }
        .map_err(|e| SigwardError::InvalidAddress(format!("invalid Base64 TON address: {e}")))?;

        if raw.len() != 36 {
            return Err(SigwardError::InvalidAddress(format!(
                "user-friendly TON address must decode to 36 bytes, got {}",
                raw.len()
            )));
        }

        let tag = raw[0];
        let test_only = (tag & TAG_TEST_ONLY) != 0;
        let base_tag = tag & !TAG_TEST_ONLY;
        let bounceable = match base_tag {
            TAG_BOUNCEABLE => true,
            TAG_NON_BOUNCEABLE => false,
            _ => {
                return Err(SigwardError::InvalidAddress(format!(
                    "unsupported TON address tag 0x{tag:02x}"
                )));
            }
        };

        let expected_crc = TON_CRC16.checksum(&raw[..34]);
        let actual_crc = u16::from_be_bytes([raw[34], raw[35]]);
        if expected_crc != actual_crc {
            return Err(SigwardError::InvalidAddress(format!(
                "TON address CRC16 checksum mismatch (expected 0x{expected_crc:04x}, got 0x{actual_crc:04x})"
            )));
        }

        let workchain = raw[1] as i8;
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&raw[2..34]);

        Ok(ParsedTonAddress {
            address: Self { workchain, hash },
            is_user_friendly: true,
            bounceable,
            test_only,
        })
    }

    /// Formats as canonical raw `workchain:64-lowercase-hex`.
    pub fn to_raw(&self) -> String {
        format!("{}:{}", self.workchain, hex::encode(self.hash))
    }

    /// Formats as a 48-char user-friendly Base64 or Base64URL address with CRC16-XMODEM checksum.
    pub fn to_user_friendly(&self, bounceable: bool, test_only: bool, url_safe: bool) -> String {
        let mut buf = [0u8; 36];
        let mut tag = if bounceable {
            TAG_BOUNCEABLE
        } else {
            TAG_NON_BOUNCEABLE
        };
        if test_only {
            tag |= TAG_TEST_ONLY;
        }
        buf[0] = tag;
        buf[1] = self.workchain as u8;
        buf[2..34].copy_from_slice(&self.hash);
        let crc = TON_CRC16.checksum(&buf[..34]);
        buf[34..36].copy_from_slice(&crc.to_be_bytes());

        if url_safe {
            URL_SAFE.encode(buf)
        } else {
            STANDARD.encode(buf)
        }
    }

    /// Formats as mainnet bounceable Base64URL (`EQ...`).
    pub fn to_mainnet_bounceable(&self) -> String {
        self.to_user_friendly(true, false, true)
    }

    /// Formats as mainnet non-bounceable Base64URL (`UQ...`).
    pub fn to_mainnet_non_bounceable(&self) -> String {
        self.to_user_friendly(false, false, true)
    }

    /// Formats as testnet bounceable Base64URL (`kQ...`).
    pub fn to_testnet_bounceable(&self) -> String {
        self.to_user_friendly(true, true, true)
    }

    /// Formats as testnet non-bounceable Base64URL (`0Q...`).
    pub fn to_testnet_non_bounceable(&self) -> String {
        self.to_user_friendly(false, true, true)
    }
}

impl fmt::Display for TonAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_mainnet_bounceable())
    }
}

/// Validates a TON address string (raw or user-friendly Base64/Base64URL).
///
/// When `network` is `Some(NetworkMode::Mainnet)`, rejects testnet-only (`kQ`/`0Q`) addresses.
pub fn validate_ton_address(address: &str, network: Option<NetworkMode>) -> bool {
    let Ok(parsed) = TonAddress::parse_detailed(address) else {
        return false;
    };
    if matches!(network, Some(NetworkMode::Mainnet)) && parsed.test_only {
        return false;
    }
    true
}

/// Converts any valid TON address (raw or user-friendly) to canonical raw format (`wc:hash`).
pub fn to_raw_address(address: &str) -> SigwardResult<String> {
    Ok(TonAddress::parse(address)?.to_raw())
}

/// Converts any valid TON address to user-friendly Base64URL format.
pub fn to_user_friendly_address(
    address: &str,
    bounceable: bool,
    test_only: bool,
) -> SigwardResult<String> {
    Ok(TonAddress::parse(address)?.to_user_friendly(bounceable, test_only, true))
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXAMPLE_RAW: &str = "0:83dfd552e63729b472fcbcc8c45ebcc6691702558b68ec7527e1ba403a0f31a8";
    const EXAMPLE_BOUNCEABLE: &str = "EQCD39VS5jcptHL8vMjEXrzGaRcCVYto7HUn4bpAOg8xqB2N";
    const EXAMPLE_NON_BOUNCEABLE: &str = "UQCD39VS5jcptHL8vMjEXrzGaRcCVYto7HUn4bpAOg8xqEBI";
    const ELECTOR_RAW: &str = "-1:3333333333333333333333333333333333333333333333333333333333333333";
    const ELECTOR_BOUNCEABLE: &str = "Ef8zMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzM0vF";

    #[test]
    fn parses_official_ton_mainnet_vectors_and_roundtrips() {
        let from_raw = TonAddress::parse(EXAMPLE_RAW).expect("raw address should parse");
        assert_eq!(from_raw.workchain, 0);
        assert_eq!(from_raw.to_raw(), EXAMPLE_RAW);
        assert_eq!(from_raw.to_mainnet_bounceable(), EXAMPLE_BOUNCEABLE);
        assert_eq!(from_raw.to_mainnet_non_bounceable(), EXAMPLE_NON_BOUNCEABLE);

        let parsed_b = TonAddress::parse_detailed(EXAMPLE_BOUNCEABLE).unwrap();
        assert_eq!(parsed_b.address, from_raw);
        assert!(parsed_b.is_user_friendly);
        assert!(parsed_b.bounceable);
        assert!(!parsed_b.test_only);

        let parsed_nb = TonAddress::parse_detailed(EXAMPLE_NON_BOUNCEABLE).unwrap();
        assert_eq!(parsed_nb.address, from_raw);
        assert!(!parsed_nb.bounceable);
        assert!(!parsed_nb.test_only);

        let elector = TonAddress::parse(ELECTOR_BOUNCEABLE).unwrap();
        assert_eq!(elector.workchain, -1);
        assert_eq!(elector.to_raw(), ELECTOR_RAW);
        assert_eq!(elector.to_mainnet_bounceable(), ELECTOR_BOUNCEABLE);
    }

    #[test]
    fn supports_standard_base64_and_testnet_flags() {
        let addr = TonAddress::parse(EXAMPLE_RAW).unwrap();
        let test_b = addr.to_testnet_bounceable();
        assert!(test_b.starts_with("kQ"));
        let parsed = TonAddress::parse_detailed(&test_b).unwrap();
        assert_eq!(parsed.address, addr);
        assert!(parsed.test_only);
        assert!(parsed.bounceable);

        // Mainnet strict validation rejects testnet-only address, testnet accepts it.
        assert!(!validate_ton_address(&test_b, Some(NetworkMode::Mainnet)));
        assert!(validate_ton_address(&test_b, Some(NetworkMode::Testnet)));

        // Standard Base64 (with '+' or '/') also parses cleanly.
        let std_b64 = addr.to_user_friendly(true, false, false);
        assert_eq!(TonAddress::parse(&std_b64).unwrap(), addr);
    }

    #[test]
    fn rejects_corrupted_crc16_and_malformed_addresses() {
        // Flip last character (corrupts CRC16 checksum)
        let mut bad = EXAMPLE_BOUNCEABLE.to_string();
        bad.pop();
        bad.push('M');
        assert!(!validate_ton_address(&bad, None));
        assert!(TonAddress::parse(&bad).is_err());

        // Wrong lengths, invalid workchain, non-hex
        assert!(!validate_ton_address("", None));
        assert!(!validate_ton_address("EQshort", None));
        assert!(!validate_ton_address("0:1234", None));
        assert!(!validate_ton_address(
            "999:83dfd552e63729b472fcbcc8c45ebcc6691702558b68ec7527e1ba403a0f31a8",
            None
        ));
        assert!(!validate_ton_address(
            "0:zzzzd552e63729b472fcbcc8c45ebcc6691702558b68ec7527e1ba403a0f31a8",
            None
        ));
    }
}
