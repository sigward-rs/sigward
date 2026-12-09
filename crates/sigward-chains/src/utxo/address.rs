//! Strict UTXO address validation and `scriptPubKey` encoding for Bitcoin,
//! Litecoin, and Dogecoin (Mainnet & Testnet).

use bech32::{Fe32, Hrp};
use sigward_models::{SigwardError, SigwardResult};

use crate::utxo::params::UtxoChainParams;

/// Decoded UTXO address type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodedUtxoAddress {
    /// Native SegWit v0 Pay-to-Witness-Public-Key-Hash (20-byte witness program).
    P2wpkh([u8; 20]),
    /// Native SegWit v0 Pay-to-Witness-Script-Hash (32-byte witness program).
    P2wsh([u8; 32]),
    /// Native SegWit v1 Taproot Pay-to-Taproot (32-byte x-only pubkey).
    P2tr([u8; 32]),
    /// Legacy Pay-to-Public-Key-Hash (20-byte hash160).
    P2pkh([u8; 20]),
    /// Legacy Pay-to-Script-Hash (20-byte hash160).
    P2sh([u8; 20]),
}

impl DecodedUtxoAddress {
    /// Returns the exact consensus `scriptPubKey` bytes for this address.
    pub fn to_script_pubkey_bytes(&self) -> Vec<u8> {
        match self {
            DecodedUtxoAddress::P2wpkh(hash) => {
                // OP_0 OP_PUSHBYTES_20 <20-byte-hash>
                let mut script = Vec::with_capacity(22);
                script.push(0x00);
                script.push(0x14);
                script.extend_from_slice(hash);
                script
            }
            DecodedUtxoAddress::P2wsh(hash) => {
                // OP_0 OP_PUSHBYTES_32 <32-byte-hash>
                let mut script = Vec::with_capacity(34);
                script.push(0x00);
                script.push(0x20);
                script.extend_from_slice(hash);
                script
            }
            DecodedUtxoAddress::P2tr(xonly) => {
                // OP_1 OP_PUSHBYTES_32 <32-byte-xonly-pubkey>
                let mut script = Vec::with_capacity(34);
                script.push(0x51);
                script.push(0x20);
                script.extend_from_slice(xonly);
                script
            }
            DecodedUtxoAddress::P2pkh(hash) => {
                // OP_DUP OP_HASH160 OP_PUSHBYTES_20 <20-byte-hash> OP_EQUALVERIFY OP_CHECKSIG
                let mut script = Vec::with_capacity(25);
                script.push(0x76);
                script.push(0xa9);
                script.push(0x14);
                script.extend_from_slice(hash);
                script.push(0x88);
                script.push(0xac);
                script
            }
            DecodedUtxoAddress::P2sh(hash) => {
                // OP_HASH160 OP_PUSHBYTES_20 <20-byte-hash> OP_EQUAL
                let mut script = Vec::with_capacity(23);
                script.push(0xa9);
                script.push(0x14);
                script.extend_from_slice(hash);
                script.push(0x87);
                script
            }
        }
    }

    /// Returns the lowercase hex-encoded `scriptPubKey`.
    pub fn to_script_pubkey_hex(&self) -> String {
        hex::encode(self.to_script_pubkey_bytes())
    }

    /// Returns `true` if this address is a native SegWit address.
    pub const fn is_segwit(&self) -> bool {
        matches!(
            self,
            DecodedUtxoAddress::P2wpkh(_)
                | DecodedUtxoAddress::P2wsh(_)
                | DecodedUtxoAddress::P2tr(_)
        )
    }
}

/// Strictly decodes and validates a UTXO address against `params` (chain & network).
///
/// Enforces:
/// - Bech32 / Bech32m checksum & BIP-350 witness version rules for SegWit chains (`BTC`, `LTC`).
/// - Exact HRP match (`bc`/`tb` for BTC, `ltc`/`tltc` for LTC; rejected on DOGE).
/// - Base58Check double-SHA256 checksum & 21-byte payload length.
/// - Exact P2PKH / P2SH version byte match for `(chain, network)`.
pub fn decode_address(
    address: &str,
    params: &UtxoChainParams,
) -> SigwardResult<DecodedUtxoAddress> {
    let trimmed = address.trim();
    if trimmed.is_empty() || trimmed != address {
        return Err(SigwardError::InvalidAddress(format!(
            "address must be non-empty without surrounding whitespace: '{address}'"
        )));
    }

    // Attempt Bech32 / Bech32m decode when the chain supports SegWit and HRP matches.
    if let Some(expected_hrp) = params.bech32_hrp {
        let lower = address.to_ascii_lowercase();
        let hrp_prefix = format!("{expected_hrp}1");
        if lower.starts_with(&hrp_prefix) {
            return decode_bech32_address(address, expected_hrp);
        }
    }

    // Otherwise validate as Base58Check (P2PKH / P2SH).
    decode_base58check_address(address, params)
}

/// Returns `true` if `address` is strictly valid for `params`.
pub fn validate_address(address: &str, params: &UtxoChainParams) -> bool {
    decode_address(address, params).is_ok()
}

/// Converts a validated UTXO address to its lowercase hex `scriptPubKey`.
pub fn address_to_script_pubkey_hex(
    address: &str,
    params: &UtxoChainParams,
) -> SigwardResult<String> {
    Ok(decode_address(address, params)?.to_script_pubkey_hex())
}

/// Encodes a 20-byte hash160 as a Bech32 P2WPKH address for `params`.
pub fn encode_p2wpkh_address(hash20: &[u8; 20], params: &UtxoChainParams) -> SigwardResult<String> {
    let hrp_str = params.bech32_hrp.ok_or_else(|| {
        SigwardError::Validation(format!("{} does not support Bech32 P2WPKH", params.chain))
    })?;
    let hrp = Hrp::parse(hrp_str)
        .map_err(|e| SigwardError::Internal(format!("invalid HRP '{hrp_str}': {e}")))?;
    bech32::segwit::encode(hrp, Fe32::Q, hash20)
        .map_err(|e| SigwardError::Internal(format!("bech32 encode failed: {e}")))
}

/// Encodes a 20-byte hash160 as a Base58Check P2PKH address for `params`.
pub fn encode_p2pkh_address(hash20: &[u8; 20], params: &UtxoChainParams) -> String {
    let mut payload = [0u8; 21];
    payload[0] = params.p2pkh_version;
    payload[1..].copy_from_slice(hash20);
    bs58::encode(payload).with_check().into_string()
}

/// Encodes a 20-byte hash160 as a Base58Check P2SH address for `params`.
pub fn encode_p2sh_address(hash20: &[u8; 20], params: &UtxoChainParams) -> String {
    let mut payload = [0u8; 21];
    payload[0] = params.p2sh_version;
    payload[1..].copy_from_slice(hash20);
    bs58::encode(payload).with_check().into_string()
}

/// Returns `true` when `script_pubkey_hex` represents a native SegWit script
/// (`P2WPKH`: `0014<20B>`, `P2WSH`: `0020<32B>`, or `P2TR`: `5120<32B>`).
pub fn is_segwit_script_pubkey(script_pubkey_hex: &str) -> bool {
    let bytes = match hex::decode(script_pubkey_hex.trim()) {
        Ok(b) => b,
        Err(_) => return false,
    };
    matches!(
        bytes.as_slice(),
        [0x00, 0x14, rest @ ..] if rest.len() == 20
    ) || matches!(
        bytes.as_slice(),
        [0x00, 0x20, rest @ ..] if rest.len() == 32
    ) || matches!(
        bytes.as_slice(),
        [0x51, 0x20, rest @ ..] if rest.len() == 32
    )
}

fn decode_bech32_address(address: &str, expected_hrp: &str) -> SigwardResult<DecodedUtxoAddress> {
    // Reject mixed-case per BIP-173 / BIP-350 (bech32 crate also enforces this).
    let (hrp, version, program) = bech32::segwit::decode(address).map_err(|e| {
        SigwardError::InvalidAddress(format!("invalid bech32 address '{address}': {e}"))
    })?;

    if !hrp.as_str().eq_ignore_ascii_case(expected_hrp) {
        return Err(SigwardError::InvalidAddress(format!(
            "unexpected bech32 HRP '{}' (expected '{expected_hrp}')",
            hrp.as_str()
        )));
    }

    match version.to_u8() {
        0 => match program.len() {
            20 => {
                let mut hash = [0u8; 20];
                hash.copy_from_slice(&program);
                Ok(DecodedUtxoAddress::P2wpkh(hash))
            }
            32 => {
                let mut hash = [0u8; 32];
                hash.copy_from_slice(&program);
                Ok(DecodedUtxoAddress::P2wsh(hash))
            }
            len => Err(SigwardError::InvalidAddress(format!(
                "invalid SegWit v0 program length {len} for '{address}'"
            ))),
        },
        1 => {
            if program.len() != 32 {
                return Err(SigwardError::InvalidAddress(format!(
                    "invalid Taproot v1 program length {} for '{address}'",
                    program.len()
                )));
            }
            let mut xonly = [0u8; 32];
            xonly.copy_from_slice(&program);
            Ok(DecodedUtxoAddress::P2tr(xonly))
        }
        v => Err(SigwardError::InvalidAddress(format!(
            "unsupported witness version {v} in '{address}'"
        ))),
    }
}

fn decode_base58check_address(
    address: &str,
    params: &UtxoChainParams,
) -> SigwardResult<DecodedUtxoAddress> {
    let decoded = bs58::decode(address)
        .with_check(None)
        .into_vec()
        .map_err(|e| {
            SigwardError::InvalidAddress(format!(
                "invalid {} ({}) address '{address}': {e}",
                params.chain, params.network
            ))
        })?;

    if decoded.len() != 21 {
        return Err(SigwardError::InvalidAddress(format!(
            "invalid Base58Check payload length {} (expected 21) for '{address}'",
            decoded.len()
        )));
    }

    let version = decoded[0];
    let mut hash = [0u8; 20];
    hash.copy_from_slice(&decoded[1..]);

    if version == params.p2pkh_version {
        Ok(DecodedUtxoAddress::P2pkh(hash))
    } else if version == params.p2sh_version {
        Ok(DecodedUtxoAddress::P2sh(hash))
    } else {
        Err(SigwardError::InvalidAddress(format!(
            "address '{address}' has version byte 0x{version:02x}, expected 0x{:02x} or 0x{:02x} for {} ({})",
            params.p2pkh_version, params.p2sh_version, params.chain, params.network
        )))
    }
}
