//! Chain parameters, backend selection, exact satoshi arithmetic, and
//! transaction virtual-size estimation for UTXO chains (`BTC`, `LTC`, `DOGE`).

use rust_decimal::prelude::ToPrimitive;
use rust_decimal::Decimal;
use sigward_models::{ChainId, FeeLevel, NetworkMode, SigwardError, SigwardResult};

/// Number of atomic units (satoshis / litoshis / koinu) per whole coin (`10^8`).
pub const SATOSHIS_PER_COIN: u64 = 100_000_000;

/// Supported HTTP indexer/explorer REST backends for UTXO chains.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UtxoBackendKind {
    /// Blockstream Esplora / Mempool.space REST API.
    Esplora,
    /// Trezor Blockbook v2 REST API (`/api/v2/...`).
    Blockbook,
}

/// Safe fee-rate bounds and fallback defaults (in atomic units per vByte).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FeeRateBounds {
    pub min_sat_per_vb: u64,
    pub max_sat_per_vb: u64,
    pub default_economy_sat_per_vb: u64,
    pub default_standard_sat_per_vb: u64,
    pub default_priority_sat_per_vb: u64,
}

impl FeeRateBounds {
    pub const fn clamp(&self, rate: u64) -> u64 {
        if rate < self.min_sat_per_vb {
            self.min_sat_per_vb
        } else if rate > self.max_sat_per_vb {
            self.max_sat_per_vb
        } else {
            rate
        }
    }

    pub const fn default_for_level(&self, level: FeeLevel) -> u64 {
        match level {
            FeeLevel::Economy => self.default_economy_sat_per_vb,
            FeeLevel::Standard => self.default_standard_sat_per_vb,
            FeeLevel::Priority => self.default_priority_sat_per_vb,
        }
    }
}

/// Unified network parameters for Bitcoin, Litecoin, and Dogecoin (Mainnet & Testnet).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UtxoChainParams {
    pub chain: ChainId,
    pub network: NetworkMode,
    /// Bech32 / Bech32m human-readable prefix (`None` for non-SegWit chains like Dogecoin).
    pub bech32_hrp: Option<&'static str>,
    /// Legacy P2PKH Base58Check version byte.
    pub p2pkh_version: u8,
    /// Legacy P2SH Base58Check version byte.
    pub p2sh_version: u8,
    /// Minimum non-dust output value in atomic units (satoshis / litoshis / koinu).
    pub dust_threshold_sats: u64,
    /// Whether this chain supports SegWit witness signing (BIP-143 P2WPKH).
    pub supports_segwit: bool,
    /// Default HTTP REST backend kind for this chain.
    pub default_backend: UtxoBackendKind,
    /// Safe fee-rate floor, ceiling, and fallback defaults (sat/vB).
    pub fee_bounds: FeeRateBounds,
    /// Default confirmation threshold for finality on this chain & network.
    pub default_confirmations: u32,
}

impl UtxoChainParams {
    /// Returns the canonical parameter set for `(chain, network)`.
    pub fn for_chain(chain: ChainId, network: NetworkMode) -> SigwardResult<Self> {
        match (chain, network) {
            (ChainId::Bitcoin, NetworkMode::Mainnet) => Ok(Self {
                chain,
                network,
                bech32_hrp: Some("bc"),
                p2pkh_version: 0x00,
                p2sh_version: 0x05,
                dust_threshold_sats: 546,
                supports_segwit: true,
                default_backend: UtxoBackendKind::Esplora,
                fee_bounds: FeeRateBounds {
                    min_sat_per_vb: 1,
                    max_sat_per_vb: 1_000,
                    default_economy_sat_per_vb: 5,
                    default_standard_sat_per_vb: 15,
                    default_priority_sat_per_vb: 35,
                },
                default_confirmations: chain.default_required_confirmations(),
            }),
            (ChainId::Bitcoin, NetworkMode::Testnet) => Ok(Self {
                chain,
                network,
                bech32_hrp: Some("tb"),
                p2pkh_version: 0x6f,
                p2sh_version: 0xc4,
                dust_threshold_sats: 546,
                supports_segwit: true,
                default_backend: UtxoBackendKind::Esplora,
                fee_bounds: FeeRateBounds {
                    min_sat_per_vb: 1,
                    max_sat_per_vb: 500,
                    default_economy_sat_per_vb: 1,
                    default_standard_sat_per_vb: 2,
                    default_priority_sat_per_vb: 5,
                },
                default_confirmations: 1,
            }),
            (ChainId::Litecoin, NetworkMode::Mainnet) => Ok(Self {
                chain,
                network,
                bech32_hrp: Some("ltc"),
                p2pkh_version: 0x30,
                p2sh_version: 0x32,
                dust_threshold_sats: 5_460,
                supports_segwit: true,
                default_backend: UtxoBackendKind::Blockbook,
                fee_bounds: FeeRateBounds {
                    min_sat_per_vb: 1,
                    max_sat_per_vb: 5_000,
                    default_economy_sat_per_vb: 2,
                    default_standard_sat_per_vb: 10,
                    default_priority_sat_per_vb: 25,
                },
                default_confirmations: chain.default_required_confirmations(),
            }),
            (ChainId::Litecoin, NetworkMode::Testnet) => Ok(Self {
                chain,
                network,
                bech32_hrp: Some("tltc"),
                p2pkh_version: 0x6f,
                p2sh_version: 0x3a,
                dust_threshold_sats: 5_460,
                supports_segwit: true,
                default_backend: UtxoBackendKind::Blockbook,
                fee_bounds: FeeRateBounds {
                    min_sat_per_vb: 1,
                    max_sat_per_vb: 5_000,
                    default_economy_sat_per_vb: 1,
                    default_standard_sat_per_vb: 5,
                    default_priority_sat_per_vb: 15,
                },
                default_confirmations: 1,
            }),
            (ChainId::Dogecoin, NetworkMode::Mainnet) => Ok(Self {
                chain,
                network,
                bech32_hrp: None,
                p2pkh_version: 0x1e,
                p2sh_version: 0x16,
                dust_threshold_sats: 1_000_000,
                supports_segwit: false,
                default_backend: UtxoBackendKind::Blockbook,
                fee_bounds: FeeRateBounds {
                    min_sat_per_vb: 1_000,
                    max_sat_per_vb: 1_000_000,
                    default_economy_sat_per_vb: 1_000,
                    default_standard_sat_per_vb: 2_000,
                    default_priority_sat_per_vb: 5_000,
                },
                default_confirmations: chain.default_required_confirmations(),
            }),
            (ChainId::Dogecoin, NetworkMode::Testnet) => Ok(Self {
                chain,
                network,
                bech32_hrp: None,
                p2pkh_version: 0x71,
                p2sh_version: 0xc4,
                dust_threshold_sats: 1_000_000,
                supports_segwit: false,
                default_backend: UtxoBackendKind::Blockbook,
                fee_bounds: FeeRateBounds {
                    min_sat_per_vb: 1_000,
                    max_sat_per_vb: 1_000_000,
                    default_economy_sat_per_vb: 1_000,
                    default_standard_sat_per_vb: 2_000,
                    default_priority_sat_per_vb: 5_000,
                },
                default_confirmations: 1,
            }),
            _ => Err(SigwardError::ChainNotSupported(format!(
                "{chain} is not a UTXO chain"
            ))),
        }
    }

    pub fn bitcoin(network: NetworkMode) -> Self {
        Self::for_chain(ChainId::Bitcoin, network).expect("bitcoin params must exist")
    }

    pub fn litecoin(network: NetworkMode) -> Self {
        Self::for_chain(ChainId::Litecoin, network).expect("litecoin params must exist")
    }

    pub fn dogecoin(network: NetworkMode) -> Self {
        Self::for_chain(ChainId::Dogecoin, network).expect("dogecoin params must exist")
    }

    /// Canonical native asset identifier (`BTC`, `LTC`, `DOGE`).
    pub const fn native_asset_id(&self) -> &'static str {
        self.chain.native_asset_id()
    }

    /// Estimated virtual bytes for a single input of this chain's default type.
    pub const fn default_input_vbytes(&self) -> u64 {
        if self.supports_segwit {
            68 // P2WPKH input
        } else {
            148 // Legacy P2PKH input
        }
    }

    /// Estimated virtual bytes for a single output of this chain's default type.
    pub const fn default_output_vbytes(&self) -> u64 {
        if self.supports_segwit {
            31 // P2WPKH output
        } else {
            34 // Legacy P2PKH output
        }
    }

    /// Estimated transaction header/overhead virtual bytes.
    pub const fn tx_overhead_vbytes(&self, is_segwit: bool) -> u64 {
        if is_segwit {
            11 // 10.5 vB rounded up (4 version + 0.5 marker/flag + 1 in + 1 out + 4 locktime)
        } else {
            10 // 4 version + 1 in + 1 out + 4 locktime
        }
    }
}

/// Runtime configuration for a UTXO adapter, monitor, or sweeper.
#[derive(Debug, Clone)]
pub struct UtxoConfig {
    pub params: UtxoChainParams,
    pub rpc_url: String,
    pub backend: UtxoBackendKind,
    pub api_key: Option<String>,
    pub required_confirmations: u32,
    pub timeout_secs: u64,
}

impl UtxoConfig {
    pub fn new(
        chain: ChainId,
        network: NetworkMode,
        rpc_url: impl Into<String>,
    ) -> SigwardResult<Self> {
        let params = UtxoChainParams::for_chain(chain, network)?;
        Ok(Self {
            backend: params.default_backend,
            required_confirmations: params.default_confirmations,
            params,
            rpc_url: rpc_url.into(),
            api_key: None,
            timeout_secs: 30,
        })
    }

    pub fn with_backend(mut self, backend: UtxoBackendKind) -> Self {
        self.backend = backend;
        self
    }

    pub fn with_api_key(mut self, api_key: impl Into<String>) -> Self {
        self.api_key = Some(api_key.into());
        self
    }

    pub fn with_required_confirmations(mut self, confirmations: u32) -> Self {
        self.required_confirmations = confirmations;
        self
    }

    pub fn with_timeout_secs(mut self, timeout_secs: u64) -> Self {
        self.timeout_secs = timeout_secs.max(1);
        self
    }
}

/// Converts a human-unit coin `Decimal` (e.g. `0.00150000` BTC) to exact integer satoshis.
///
/// Uses pure decimal/integer arithmetic without string formatting or floating-point rounding.
/// Rejects negative values, overflow beyond `u64::MAX`, and fractional satoshis (> 8 decimals).
pub fn decimal_to_satoshis(amount: Decimal) -> SigwardResult<u64> {
    if amount.is_sign_negative() {
        return Err(SigwardError::Validation(format!(
            "negative UTXO amount is not allowed: {amount}"
        )));
    }
    let scaled = amount
        .checked_mul(Decimal::from(SATOSHIS_PER_COIN))
        .ok_or_else(|| SigwardError::Validation(format!("UTXO amount overflow: {amount}")))?;
    if !scaled.fract().is_zero() {
        return Err(SigwardError::Validation(format!(
            "UTXO amount {amount} exceeds 8 decimal places"
        )));
    }
    scaled
        .trunc()
        .to_u64()
        .ok_or_else(|| SigwardError::Validation(format!("UTXO amount exceeds u64 range: {amount}")))
}

/// Converts unsigned atomic satoshis (`u64`) into a normalized human-unit `Decimal`.
pub fn satoshis_to_decimal(satoshis: u64) -> Decimal {
    Decimal::from_i128_with_scale(i128::from(satoshis), 8).normalize()
}

/// Converts signed atomic satoshis (`i128`, e.g. net mempool delta) into a normalized `Decimal`.
pub fn signed_satoshis_to_decimal(satoshis: i128) -> Decimal {
    Decimal::from_i128_with_scale(satoshis, 8).normalize()
}

/// Converts coins-per-kvB (Blockbook `estimatefee` string, e.g. `"0.0001"` or `"0.01"`)
/// into satoshis-per-vByte (rounded up, `None` if negative or invalid).
pub fn coins_per_kvb_to_sat_per_vb(coins_per_kvb: Decimal) -> Option<u64> {
    if !coins_per_kvb.is_sign_positive() || coins_per_kvb.is_zero() {
        return None;
    }
    // 1 coin / 1000 vB = 100_000_000 / 1_000 = 100_000 sat / vB
    let scaled = coins_per_kvb.checked_mul(Decimal::from(100_000_u64))?;
    scaled.ceil().to_u64()
}

/// Estimates virtual bytes for a single input from its hex `script_pubkey`.
pub fn estimate_input_vbytes(script_pubkey_hex: &str, params: &UtxoChainParams) -> u64 {
    if params.supports_segwit && crate::utxo::address::is_segwit_script_pubkey(script_pubkey_hex) {
        if script_pubkey_hex.len() == 68 && script_pubkey_hex.starts_with("5120") {
            58 // P2TR key-path spend
        } else {
            68 // P2WPKH input
        }
    } else {
        148 // Legacy P2PKH input
    }
}

/// Estimates virtual bytes for a single output from its hex `script_pubkey`.
pub fn estimate_output_vbytes(script_pubkey_hex: &str) -> u64 {
    let script_bytes = (script_pubkey_hex.len() / 2) as u64;
    // 8 bytes amount + 1 byte CompactSize script length (for scripts < 253 bytes) + script bytes
    let varint_len = if script_bytes < 253 { 1 } else { 3 };
    8 + varint_len + script_bytes
}

/// Computes integer fee in satoshis from virtual bytes and sat/vB rate (checked against overflow).
pub fn compute_fee_satoshis(vbytes: u64, fee_rate_sat_per_vb: u64) -> SigwardResult<u64> {
    vbytes
        .checked_mul(fee_rate_sat_per_vb)
        .ok_or_else(|| SigwardError::Validation("transaction fee calculation overflow".to_string()))
}
