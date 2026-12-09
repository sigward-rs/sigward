//! TRON Base58Check (`0x41` prefix) addressing, bidirectional hex conversions,
//! TRC-20 ABI parameter encoding/decoding, and transaction ID digest verification.

use rust_decimal::Decimal;
use sha2::{Digest, Sha256};
use sigward_models::{SigwardError, SigwardResult};

/// Canonical TRON mainnet/testnet address version prefix (`0x41`, Base58Check `T...`).
pub const TRON_ADDRESS_PREFIX: u8 = 0x41;

/// Raw byte length of a TRON address payload (`0x41` prefix + 20-byte EVM-compatible hash).
pub const TRON_ADDRESS_BYTE_LEN: usize = 21;

/// Raw byte length of the 20-byte EVM-compatible address body.
pub const EVM_ADDRESS_BYTE_LEN: usize = 20;

/// Atomic units (`sun`) per 1 `TRX` (6 decimal places).
pub const SUN_PER_TRX: u64 = 1_000_000;

/// Decimal places for native `TRX`.
pub const TRX_DECIMALS: u32 = 6;

/// Keccak-256 topic0 for TRC-20 `Transfer(address,address,uint256)` event logs.
pub const TRC20_TRANSFER_TOPIC: &str =
    "ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";

/// TRC-20 `balanceOf(address)` function signature for `/wallet/triggerconstantcontract`.
pub const TRC20_BALANCE_OF_SELECTOR: &str = "balanceOf(address)";

/// TRC-20 `transfer(address,uint256)` function signature for `/wallet/triggersmartcontract`.
pub const TRC20_TRANSFER_SELECTOR: &str = "transfer(address,uint256)";

/// Strictly validates a Base58Check TRON address (`T...`, `0x41` version byte,
/// 21-byte payload + 4-byte double-SHA256 checksum).
pub fn validate_tron_address(address: &str) -> bool {
    base58_to_bytes21(address).is_ok()
}

/// Decodes and strictly validates a Base58Check TRON address into its 21-byte payload (`0x41 || 20 bytes`).
pub fn base58_to_bytes21(address: &str) -> SigwardResult<[u8; TRON_ADDRESS_BYTE_LEN]> {
    if address.is_empty() || address != address.trim() || !address.starts_with('T') {
        return Err(SigwardError::InvalidAddress(format!(
            "invalid TRON Base58Check address: {address}"
        )));
    }

    let decoded = bs58::decode(address)
        .with_check(Some(TRON_ADDRESS_PREFIX))
        .into_vec()
        .map_err(|_| {
            SigwardError::InvalidAddress(format!(
                "TRON address failed Base58Check validation: {address}"
            ))
        })?;

    if decoded.len() != TRON_ADDRESS_BYTE_LEN || decoded[0] != TRON_ADDRESS_PREFIX {
        return Err(SigwardError::InvalidAddress(format!(
            "TRON address has invalid payload length or prefix: {address}"
        )));
    }

    // Reject non-canonical encodings by confirming exact Base58Check round-trip.
    let reencoded = bs58::encode(&decoded).with_check().into_string();
    if reencoded != address {
        return Err(SigwardError::InvalidAddress(format!(
            "non-canonical TRON Base58Check address: {address}"
        )));
    }

    let mut out = [0u8; TRON_ADDRESS_BYTE_LEN];
    out.copy_from_slice(&decoded);
    Ok(out)
}

/// Encodes a 21-byte `0x41`-prefixed payload into a canonical Base58Check TRON address (`T...`).
pub fn bytes21_to_base58(bytes: &[u8; TRON_ADDRESS_BYTE_LEN]) -> SigwardResult<String> {
    if bytes[0] != TRON_ADDRESS_PREFIX {
        return Err(SigwardError::InvalidAddress(format!(
            "TRON address bytes must start with 0x41, got 0x{:02x}",
            bytes[0]
        )));
    }
    Ok(bs58::encode(bytes).with_check().into_string())
}

/// Converts a Base58Check TRON address (`T...`) to 42-character lowercase `41...` hex.
pub fn base58_to_hex41(address: &str) -> SigwardResult<String> {
    let bytes = base58_to_bytes21(address)?;
    Ok(hex::encode(bytes))
}

/// Converts a 21-byte `41...` hex TRON address (with optional `0x` prefix) to Base58Check (`T...`).
pub fn hex41_to_base58(hex41: &str) -> SigwardResult<String> {
    let cleaned = strip_0x(hex41.trim());
    let decoded = hex::decode(cleaned).map_err(|e| {
        SigwardError::InvalidAddress(format!("invalid TRON 41-hex address '{hex41}': {e}"))
    })?;
    if decoded.len() != TRON_ADDRESS_BYTE_LEN || decoded[0] != TRON_ADDRESS_PREFIX {
        return Err(SigwardError::InvalidAddress(format!(
            "TRON 41-hex address must be 21 bytes starting with 0x41: {hex41}"
        )));
    }
    let mut bytes = [0u8; TRON_ADDRESS_BYTE_LEN];
    bytes.copy_from_slice(&decoded);
    bytes21_to_base58(&bytes)
}

/// Extracts the 20-byte EVM-compatible address body from a Base58Check TRON address.
pub fn base58_to_evm_bytes(address: &str) -> SigwardResult<[u8; EVM_ADDRESS_BYTE_LEN]> {
    let bytes21 = base58_to_bytes21(address)?;
    let mut evm = [0u8; EVM_ADDRESS_BYTE_LEN];
    evm.copy_from_slice(&bytes21[1..]);
    Ok(evm)
}

/// Converts a Base58Check TRON address (`T...`) to a `0x`-prefixed 20-byte lowercase EVM hex string.
pub fn base58_to_evm_hex(address: &str) -> SigwardResult<String> {
    let evm = base58_to_evm_bytes(address)?;
    Ok(format!("0x{}", hex::encode(evm)))
}

/// Converts a 21-byte `41...` hex TRON address to a `0x`-prefixed 20-byte lowercase EVM hex string.
pub fn hex41_to_evm_hex(hex41: &str) -> SigwardResult<String> {
    let cleaned = strip_0x(hex41.trim());
    let decoded = hex::decode(cleaned).map_err(|e| {
        SigwardError::InvalidAddress(format!("invalid TRON 41-hex address '{hex41}': {e}"))
    })?;
    if decoded.len() != TRON_ADDRESS_BYTE_LEN || decoded[0] != TRON_ADDRESS_PREFIX {
        return Err(SigwardError::InvalidAddress(format!(
            "TRON 41-hex address must be 21 bytes starting with 0x41: {hex41}"
        )));
    }
    Ok(format!("0x{}", hex::encode(&decoded[1..])))
}

/// Converts a 20-byte EVM hex address (with or without `0x`) to 42-char lowercase `41...` hex.
pub fn evm_hex_to_hex41(evm_hex: &str) -> SigwardResult<String> {
    let cleaned = strip_0x(evm_hex.trim());
    let decoded = hex::decode(cleaned).map_err(|e| {
        SigwardError::InvalidAddress(format!("invalid 20-byte EVM hex address '{evm_hex}': {e}"))
    })?;
    if decoded.len() != EVM_ADDRESS_BYTE_LEN {
        return Err(SigwardError::InvalidAddress(format!(
            "EVM hex address must be 20 bytes, got {} bytes: {evm_hex}",
            decoded.len()
        )));
    }
    let mut bytes21 = [0u8; TRON_ADDRESS_BYTE_LEN];
    bytes21[0] = TRON_ADDRESS_PREFIX;
    bytes21[1..].copy_from_slice(&decoded);
    Ok(hex::encode(bytes21))
}

/// Converts a 20-byte EVM hex address (with or without `0x`) to a Base58Check TRON address (`T...`).
pub fn evm_hex_to_base58(evm_hex: &str) -> SigwardResult<String> {
    let hex41 = evm_hex_to_hex41(evm_hex)?;
    hex41_to_base58(&hex41)
}

/// Converts a 32-byte ABI-encoded log topic (64 hex chars, optional `0x`) into a Base58Check TRON address.
///
/// Enforces that the leading 12 padding bytes are zero.
pub fn topic_to_base58(topic_hex: &str) -> SigwardResult<String> {
    let cleaned = strip_0x(topic_hex.trim());
    let decoded = hex::decode(cleaned).map_err(|e| {
        SigwardError::InvalidAddress(format!("invalid ABI topic hex '{topic_hex}': {e}"))
    })?;
    if decoded.len() != 32 {
        return Err(SigwardError::InvalidAddress(format!(
            "ABI address topic must be 32 bytes, got {}",
            decoded.len()
        )));
    }
    if decoded[..12].iter().any(|&b| b != 0) {
        return Err(SigwardError::InvalidAddress(format!(
            "ABI address topic has non-zero leading padding bytes: {topic_hex}"
        )));
    }
    let mut bytes21 = [0u8; TRON_ADDRESS_BYTE_LEN];
    bytes21[0] = TRON_ADDRESS_PREFIX;
    bytes21[1..].copy_from_slice(&decoded[12..]);
    bytes21_to_base58(&bytes21)
}

/// Normalizes a TRON address expressed as Base58Check (`T...`), 21-byte `41...` hex,
/// or 20-byte EVM hex (`0x...` or bare 40-hex) into canonical Base58Check (`T...`).
pub fn normalize_to_base58(input: &str) -> SigwardResult<String> {
    let trimmed = input.trim();
    if trimmed.starts_with('T') {
        base58_to_bytes21(trimmed)?;
        return Ok(trimmed.to_string());
    }
    let bare = strip_0x(trimmed);
    match bare.len() {
        42 => hex41_to_base58(bare),
        40 => evm_hex_to_base58(bare),
        _ => Err(SigwardError::InvalidAddress(format!(
            "unrecognized TRON address format: {input}"
        ))),
    }
}

/// Normalizes a TRON address (Base58Check, `41...` hex, or 20-byte EVM hex) into a bare
/// 40-char lowercase EVM hex string (no `0x`, no `41` prefix), matching Tron FullNode event log addresses.
pub fn normalize_to_evm_hex_bare(input: &str) -> SigwardResult<String> {
    let trimmed = input.trim();
    if trimmed.starts_with('T') {
        let evm = base58_to_evm_bytes(trimmed)?;
        return Ok(hex::encode(evm));
    }
    let bare = strip_0x(trimmed);
    match bare.len() {
        42 => {
            let decoded = hex::decode(bare).map_err(|e| {
                SigwardError::InvalidAddress(format!("invalid 41-hex address '{input}': {e}"))
            })?;
            if decoded[0] != TRON_ADDRESS_PREFIX {
                return Err(SigwardError::InvalidAddress(format!(
                    "expected 0x41 prefix in '{input}'"
                )));
            }
            Ok(hex::encode(&decoded[1..]))
        }
        40 => {
            let decoded = hex::decode(bare).map_err(|e| {
                SigwardError::InvalidAddress(format!("invalid 20-byte hex address '{input}': {e}"))
            })?;
            Ok(hex::encode(decoded))
        }
        _ => Err(SigwardError::InvalidAddress(format!(
            "unrecognized TRON address format: {input}"
        ))),
    }
}

/// Encodes ABI parameters for TRC-20 `balanceOf(address)` as a 64-character lowercase hex string
/// (12 zero padding bytes + 20-byte EVM address), suitable for Tron's `parameter` field.
pub fn encode_balance_of_params(owner_base58: &str) -> SigwardResult<String> {
    let evm = base58_to_evm_bytes(owner_base58)?;
    let mut word = [0u8; 32];
    word[12..].copy_from_slice(&evm);
    Ok(hex::encode(word))
}

/// Encodes ABI parameters for TRC-20 `transfer(address,uint256)` as a 128-character lowercase hex
/// string (32-byte padded 20-byte recipient address + 32-byte big-endian `u128` amount),
/// suitable for Tron's `/wallet/triggersmartcontract` `parameter` field.
pub fn encode_transfer_params(to_base58: &str, amount_atomic: u128) -> SigwardResult<String> {
    let evm = base58_to_evm_bytes(to_base58)?;
    let mut buf = [0u8; 64];
    buf[12..32].copy_from_slice(&evm);
    buf[48..64].copy_from_slice(&amount_atomic.to_be_bytes());
    Ok(hex::encode(buf))
}

/// Decodes a big-endian uint256 hex string (optional `0x`, up to 32 bytes) into a `u128`.
///
/// Returns an error if the value overflows `u128` (non-zero upper 128 bits).
pub fn decode_u256_hex_to_u128(hex_str: &str) -> SigwardResult<u128> {
    let cleaned = strip_0x(hex_str.trim());
    if cleaned.is_empty() {
        return Ok(0);
    }
    if cleaned.len() > 64 {
        return Err(SigwardError::Rpc(format!(
            "ABI uint256 hex exceeds 32 bytes: {hex_str}"
        )));
    }
    let padded = if cleaned.len() % 2 == 1 {
        format!("0{cleaned}")
    } else {
        cleaned.to_string()
    };
    let bytes = hex::decode(&padded)
        .map_err(|e| SigwardError::Rpc(format!("invalid ABI uint256 hex '{hex_str}': {e}")))?;

    let mut word = [0u8; 32];
    let offset = 32 - bytes.len();
    word[offset..].copy_from_slice(&bytes);

    if word[..16].iter().any(|&b| b != 0) {
        return Err(SigwardError::Rpc(format!(
            "ABI uint256 value overflows u128: {hex_str}"
        )));
    }

    let mut low = [0u8; 16];
    low.copy_from_slice(&word[16..]);
    Ok(u128::from_be_bytes(low))
}

/// Verifies that `SHA256(hex::decode(raw_data_hex)) == tx_id` (case-insensitive) and returns
/// the normalized 64-char lowercase `txID`.
pub fn verify_tx_id(tx_id: &str, raw_data_hex: &str) -> SigwardResult<String> {
    let expected_hex = strip_0x(tx_id.trim()).to_ascii_lowercase();
    if expected_hex.len() != 64 || hex::decode(&expected_hex).is_err() {
        return Err(SigwardError::Rpc(format!(
            "invalid TRON txID (expected 64 hex chars): {tx_id}"
        )));
    }

    let raw_bytes = hex::decode(strip_0x(raw_data_hex.trim()))
        .map_err(|e| SigwardError::Rpc(format!("invalid TRON raw_data_hex: {e}")))?;
    if raw_bytes.is_empty() {
        return Err(SigwardError::Rpc(
            "TRON raw_data_hex cannot be empty".to_string(),
        ));
    }

    let digest = Sha256::digest(&raw_bytes);
    let computed_hex = hex::encode(digest);
    if computed_hex != expected_hex {
        return Err(SigwardError::Rpc(format!(
            "TRON txID digest mismatch: expected {expected_hex}, SHA256(raw_data_hex) = {computed_hex}"
        )));
    }

    Ok(computed_hex)
}

/// Converts atomic `sun` to human-unit `TRX` (`Decimal`, 6 decimals).
pub fn sun_to_trx(sun: u128) -> Decimal {
    let mut d = Decimal::from(sun);
    d.set_scale(TRX_DECIMALS).ok();
    d.normalize()
}

/// Converts a `TRX` `Decimal` amount to atomic `sun`, rounding up to the nearest `sun`
/// (useful for fee limits and gas-tank top-up calculations).
pub fn trx_to_sun_ceil(trx: Decimal) -> SigwardResult<u64> {
    if trx.is_sign_negative() {
        return Err(SigwardError::Validation(format!(
            "negative TRX amount: {trx}"
        )));
    }
    let scaled = trx
        .checked_mul(Decimal::from(SUN_PER_TRX))
        .ok_or_else(|| SigwardError::Validation("TRX sun overflow".to_string()))?;
    let ceiled = scaled.ceil();
    ceiled
        .to_string()
        .parse::<u64>()
        .map_err(|e| SigwardError::Validation(format!("TRX sun conversion failed: {e}")))
}

/// Decodes hex-encoded error/status messages commonly returned by Tron FullNode endpoints.
/// Falls back to the original string if it is not hex-encoded UTF-8.
pub fn decode_tron_message(msg: &str) -> String {
    let trimmed = msg.trim();
    if !trimmed.is_empty() && trimmed.len().is_multiple_of(2) {
        if let Ok(bytes) = hex::decode(trimmed) {
            if let Ok(text) = String::from_utf8(bytes) {
                if !text.is_empty()
                    && text
                        .chars()
                        .all(|c| !c.is_control() || c == '\n' || c == '\t')
                {
                    return text;
                }
            }
        }
    }
    trimmed.to_string()
}

#[inline]
pub(crate) fn strip_0x(s: &str) -> &str {
    s.strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s)
}
