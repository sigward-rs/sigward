//! EVM address validation (including EIP-55 checksum verification), exact atomic
//! decimal conversion, and ERC-20 / BEP-20 ABI encoding & decoding helpers.

use std::str::FromStr;

use alloy::primitives::{b256, Address, B256, U256};
use alloy::sol;
use alloy::sol_types::SolCall;
use rust_decimal::Decimal;
use sigward_models::{SigwardError, SigwardResult};

/// 4-byte function selector for `balanceOf(address)` (`0x70a08231`).
pub const ERC20_BALANCE_OF_SELECTOR: [u8; 4] = [0x70, 0xa0, 0x82, 0x31];

/// 4-byte function selector for `transfer(address,uint256)` (`0xa9059cbb`).
pub const ERC20_TRANSFER_SELECTOR: [u8; 4] = [0xa9, 0x05, 0x9c, 0xbb];

/// Keccak-256 topic0 for ERC-20 / BEP-20 `Transfer(address,address,uint256)`.
pub const ERC20_TRANSFER_TOPIC: B256 =
    b256!("ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef");

/// Canonical lowercase `0x`-prefixed hex string of [`ERC20_TRANSFER_TOPIC`].
pub const ERC20_TRANSFER_TOPIC_HEX: &str =
    "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";

/// Wei per gwei (`10^9`).
pub const WEI_PER_GWEI: u128 = 1_000_000_000;

/// Native EVM decimals (`ETH` / `BNB` = 18).
pub const NATIVE_EVM_DECIMALS: u8 = 18;

sol! {
    /// Minimal ERC-20 / BEP-20 ABI surface used by Sigward custody operations.
    interface IERC20 {
        function balanceOf(address account) external view returns (uint256);
        function transfer(address to, uint256 value) external returns (bool);
    }
}

/// Strictly validates a `0x`-prefixed 20-byte EVM address.
///
/// - Rejects missing `0x` prefix, wrong length, or non-hex characters.
/// - Accepts canonical all-lowercase (`0x...`) or all-uppercase hex addresses.
/// - For mixed-case addresses, strictly verifies the EIP-55 Keccak-256 checksum.
pub fn validate_evm_address(address: &str) -> bool {
    parse_evm_address(address).is_ok()
}

/// Parses and validates a `0x`-prefixed 20-byte EVM address (enforcing EIP-55 if mixed-case).
pub fn parse_evm_address(address: &str) -> SigwardResult<Address> {
    if !address.starts_with("0x") || address.len() != 42 {
        return Err(SigwardError::InvalidAddress(format!(
            "EVM address must be 0x-prefixed 40 hex chars: {address}"
        )));
    }
    let hex_part = &address[2..];
    if !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(SigwardError::InvalidAddress(format!(
            "EVM address contains non-hex characters: {address}"
        )));
    }

    let parsed = Address::from_str(address).map_err(|e| {
        SigwardError::InvalidAddress(format!("failed to parse EVM address {address}: {e}"))
    })?;

    let has_lower = hex_part.bytes().any(|b| b.is_ascii_lowercase());
    let has_upper = hex_part.bytes().any(|b| b.is_ascii_uppercase());
    if has_lower && has_upper {
        let expected = parsed.to_checksum(None);
        if address != expected {
            return Err(SigwardError::InvalidAddress(format!(
                "invalid EIP-55 checksum for EVM address {address} (expected {expected})"
            )));
        }
    }

    Ok(parsed)
}

/// Formats an [`Address`] in canonical EIP-55 checksummed form (`0x...`).
pub fn to_checksum_address(address: &Address) -> String {
    address.to_checksum(None)
}

/// Parses a `0x`-prefixed 32-byte transaction or block hash.
pub fn validate_tx_hash(hash: &str) -> SigwardResult<B256> {
    if !hash.starts_with("0x") || hash.len() != 66 {
        return Err(SigwardError::Validation(format!(
            "EVM hash must be 0x-prefixed 64 hex chars: {hash}"
        )));
    }
    B256::from_str(hash)
        .map_err(|e| SigwardError::Validation(format!("invalid EVM hash {hash}: {e}")))
}

/// Encodes ERC-20 / BEP-20 `balanceOf(address)` calldata (`0x70a08231...`).
pub fn encode_erc20_balance_of(account: Address) -> Vec<u8> {
    IERC20::balanceOfCall { account }.abi_encode()
}

/// Encodes ERC-20 / BEP-20 `transfer(address,uint256)` calldata (`0xa9059cbb...`).
pub fn encode_erc20_transfer(to: Address, value: U256) -> Vec<u8> {
    IERC20::transferCall { to, value }.abi_encode()
}

/// Encodes a 20-byte EVM address into a 32-byte left-padded `0x`-prefixed log topic.
pub fn encode_address_topic(address: Address) -> String {
    let mut padded = [0u8; 32];
    padded[12..32].copy_from_slice(address.as_slice());
    format!("0x{}", hex::encode(padded))
}

/// Decodes a 32-byte log topic (`0x` + 64 hex chars) into its trailing 20-byte [`Address`].
pub fn decode_topic_address(topic: &str) -> SigwardResult<Address> {
    let hex_str = topic
        .strip_prefix("0x")
        .or_else(|| topic.strip_prefix("0X"))
        .ok_or_else(|| SigwardError::Rpc(format!("topic missing 0x prefix: {topic}")))?;
    if hex_str.len() != 64 {
        return Err(SigwardError::Rpc(format!(
            "expected 32-byte log topic, got {} hex chars: {topic}",
            hex_str.len()
        )));
    }
    let bytes = hex::decode(hex_str)
        .map_err(|e| SigwardError::Rpc(format!("invalid hex in log topic {topic}: {e}")))?;
    Ok(Address::from_slice(&bytes[12..32]))
}

/// Decodes a JSON-RPC hex quantity or 32-byte ABI word into [`U256`].
pub fn decode_u256_hex(hex_str: &str) -> SigwardResult<U256> {
    let stripped = hex_str
        .trim()
        .strip_prefix("0x")
        .or_else(|| hex_str.trim().strip_prefix("0X"))
        .unwrap_or(hex_str.trim());
    if stripped.is_empty() {
        return Ok(U256::ZERO);
    }
    U256::from_str_radix(stripped, 16)
        .map_err(|e| SigwardError::Rpc(format!("invalid hex U256 quantity '{hex_str}': {e}")))
}

/// Decodes a JSON-RPC hex quantity into `u64`.
pub fn decode_u64_hex(hex_str: &str) -> SigwardResult<u64> {
    let stripped = hex_str
        .trim()
        .strip_prefix("0x")
        .or_else(|| hex_str.trim().strip_prefix("0X"))
        .unwrap_or(hex_str.trim());
    if stripped.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(stripped, 16)
        .map_err(|e| SigwardError::Rpc(format!("invalid hex u64 quantity '{hex_str}': {e}")))
}

/// Decodes a JSON-RPC hex quantity into `u128`.
pub fn decode_u128_hex(hex_str: &str) -> SigwardResult<u128> {
    let stripped = hex_str
        .trim()
        .strip_prefix("0x")
        .or_else(|| hex_str.trim().strip_prefix("0X"))
        .unwrap_or(hex_str.trim());
    if stripped.is_empty() {
        return Ok(0);
    }
    u128::from_str_radix(stripped, 16)
        .map_err(|e| SigwardError::Rpc(format!("invalid hex u128 quantity '{hex_str}': {e}")))
}

/// Converts a [`U256`] into `u128`, returning an error if it exceeds `u128::MAX`.
pub fn u256_to_u128(value: U256) -> SigwardResult<u128> {
    u128::try_from(value).map_err(|_| {
        SigwardError::Validation(format!("uint256 value {value} overflows u128 atomic range"))
    })
}

/// Maximum mantissa representable in `rust_decimal::Decimal` (`2^96 - 1`).
const MAX_DECIMAL_MANTISSA: u128 = 79_228_162_514_264_337_593_543_950_335;

/// Converts an atomic integer balance to an exact human-unit [`Decimal`] for `decimals`.
///
/// Uses lossless integer scaling (zero floating-point) and gracefully handles values
/// above 96-bit `Decimal::MAX` mantissa when `decimals > 0`.
pub fn atomic_to_decimal(atomic: u128, decimals: u8) -> SigwardResult<Decimal> {
    if decimals > 28 {
        return Err(SigwardError::Configuration(format!(
            "unsupported decimal precision {decimals} (max 28)"
        )));
    }
    if atomic <= MAX_DECIMAL_MANTISSA {
        let mut d = Decimal::from(atomic);
        d.set_scale(u32::from(decimals)).map_err(|e| {
            SigwardError::Validation(format!(
                "failed to scale atomic {atomic} by {decimals}: {e}"
            ))
        })?;
        return Ok(d.normalize());
    }

    // Fallback for u128 values > 2^96 - 1 (e.g. >79B 18-decimal tokens): split whole & frac.
    let factor = 10_u128.checked_pow(u32::from(decimals)).ok_or_else(|| {
        SigwardError::Configuration(format!("decimal scale overflow for {decimals}"))
    })?;
    let whole = atomic / factor;
    let frac = atomic % factor;
    let formatted = if decimals == 0 || frac == 0 {
        whole.to_string()
    } else {
        format!("{whole}.{frac:0>width$}", width = usize::from(decimals))
    };
    Decimal::from_str(&formatted)
        .map(|d| d.normalize())
        .map_err(|e| {
            SigwardError::Validation(format!(
                "failed to represent atomic {atomic} (decimals={decimals}) as Decimal: {e}"
            ))
        })
}

/// Converts gwei (`u64`) to wei (`u128`).
pub const fn gwei_to_wei(gwei: u64) -> u128 {
    (gwei as u128) * WEI_PER_GWEI
}

/// Converts wei (`u128`) into a human-readable gwei [`Decimal`].
pub fn wei_to_gwei_decimal(wei: u128) -> SigwardResult<Decimal> {
    atomic_to_decimal(wei, 9)
}

/// Converts wei (`u128`) into a native asset [`Decimal`] (18 decimals).
pub fn wei_to_native_decimal(wei: u128) -> SigwardResult<Decimal> {
    atomic_to_decimal(wei, NATIVE_EVM_DECIMALS)
}
