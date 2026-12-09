use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::{SigwardError, SigwardResult};

/// Supported blockchains with canonical lowercase serialization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ChainId {
    Bitcoin,
    Litecoin,
    Dogecoin,
    Ethereum,
    Bsc,
    Solana,
    Tron,
    Ton,
    Xrpl,
}

/// High-level chain execution/derivation family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ChainFamily {
    Utxo,
    Evm,
    Solana,
    Tron,
    Ton,
    Xrpl,
}

/// Elliptic curve used for key derivation and transaction signing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KeyCurve {
    Secp256k1,
    Ed25519,
}

/// Operating network mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum NetworkMode {
    Mainnet,
    #[default]
    Testnet,
}

impl NetworkMode {
    pub const fn as_str(&self) -> &'static str {
        match self {
            NetworkMode::Mainnet => "mainnet",
            NetworkMode::Testnet => "testnet",
        }
    }
}

impl fmt::Display for NetworkMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for NetworkMode {
    type Err = SigwardError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "mainnet" | "main" | "prod" | "production" => Ok(NetworkMode::Mainnet),
            "testnet" | "test" | "devnet" | "dev" => Ok(NetworkMode::Testnet),
            other => Err(SigwardError::Configuration(format!(
                "invalid network mode: {other}"
            ))),
        }
    }
}

/// Deposit address assignment strategy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AddressStrategy {
    /// Each user / deposit allocation receives a freshly derived HD address.
    UniqueDerived,
    /// Users share a single omnibus address and are differentiated by memo / destination tag.
    SharedOmnibusWithTag,
}

impl AddressStrategy {
    pub const fn as_str(&self) -> &'static str {
        match self {
            AddressStrategy::UniqueDerived => "unique_derived",
            AddressStrategy::SharedOmnibusWithTag => "shared_omnibus_with_tag",
        }
    }
}

impl fmt::Display for AddressStrategy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AddressStrategy {
    type Err = SigwardError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "unique_derived" => Ok(AddressStrategy::UniqueDerived),
            "shared_omnibus_with_tag" => Ok(AddressStrategy::SharedOmnibusWithTag),
            other => Err(SigwardError::Validation(format!(
                "invalid address strategy: {other}"
            ))),
        }
    }
}

impl ChainId {
    /// All supported chains in canonical order.
    pub const ALL: &'static [ChainId] = &[
        ChainId::Bitcoin,
        ChainId::Litecoin,
        ChainId::Dogecoin,
        ChainId::Ethereum,
        ChainId::Bsc,
        ChainId::Solana,
        ChainId::Tron,
        ChainId::Ton,
        ChainId::Xrpl,
    ];

    /// Canonical lowercase string representation.
    pub const fn as_str(&self) -> &'static str {
        match self {
            ChainId::Bitcoin => "bitcoin",
            ChainId::Litecoin => "litecoin",
            ChainId::Dogecoin => "dogecoin",
            ChainId::Ethereum => "ethereum",
            ChainId::Bsc => "bsc",
            ChainId::Solana => "solana",
            ChainId::Tron => "tron",
            ChainId::Ton => "ton",
            ChainId::Xrpl => "xrpl",
        }
    }

    /// Protocol family for this chain.
    pub const fn family(&self) -> ChainFamily {
        match self {
            ChainId::Bitcoin | ChainId::Litecoin | ChainId::Dogecoin => ChainFamily::Utxo,
            ChainId::Ethereum | ChainId::Bsc => ChainFamily::Evm,
            ChainId::Solana => ChainFamily::Solana,
            ChainId::Tron => ChainFamily::Tron,
            ChainId::Ton => ChainFamily::Ton,
            ChainId::Xrpl => ChainFamily::Xrpl,
        }
    }

    /// Cryptographic curve used for HD derivation and signing.
    pub const fn curve(&self) -> KeyCurve {
        match self {
            ChainId::Solana | ChainId::Ton => KeyCurve::Ed25519,
            ChainId::Bitcoin
            | ChainId::Litecoin
            | ChainId::Dogecoin
            | ChainId::Ethereum
            | ChainId::Bsc
            | ChainId::Tron
            | ChainId::Xrpl => KeyCurve::Secp256k1,
        }
    }

    /// SLIP-0044 coin type for the given network mode.
    pub const fn coin_type(&self, network: NetworkMode) -> u32 {
        match (self, network) {
            (ChainId::Bitcoin, NetworkMode::Mainnet) => 0,
            (ChainId::Litecoin, NetworkMode::Mainnet) => 2,
            (ChainId::Dogecoin, NetworkMode::Mainnet) => 3,
            (ChainId::Bitcoin | ChainId::Litecoin | ChainId::Dogecoin, NetworkMode::Testnet) => 1,
            (ChainId::Ethereum | ChainId::Bsc, _) => 60,
            (ChainId::Solana, _) => 501,
            (ChainId::Tron, _) => 195,
            (ChainId::Ton, _) => 607,
            (ChainId::Xrpl, _) => 144,
        }
    }

    /// Default native asset identifier for this chain.
    pub const fn native_asset_id(&self) -> &'static str {
        match self {
            ChainId::Bitcoin => "BTC",
            ChainId::Litecoin => "LTC",
            ChainId::Dogecoin => "DOGE",
            ChainId::Ethereum => "ETH",
            ChainId::Bsc => "BNB_BSC",
            ChainId::Solana => "SOL",
            ChainId::Tron => "TRX",
            ChainId::Ton => "TON",
            ChainId::Xrpl => "XRP",
        }
    }

    /// Default deposit address strategy.
    pub const fn default_address_strategy(&self) -> AddressStrategy {
        match self {
            ChainId::Ton | ChainId::Xrpl => AddressStrategy::SharedOmnibusWithTag,
            _ => AddressStrategy::UniqueDerived,
        }
    }

    /// Whether this chain natively supports destination tags / comments / memos.
    pub const fn supports_memo_tag(&self) -> bool {
        matches!(self, ChainId::Ton | ChainId::Xrpl)
    }

    /// Default mainnet confirmation threshold.
    pub const fn default_required_confirmations(&self) -> u32 {
        match self {
            ChainId::Bitcoin => 3,
            ChainId::Litecoin => 6,
            ChainId::Dogecoin => 6,
            ChainId::Ethereum => 12,
            ChainId::Bsc => 15,
            ChainId::Solana => 32,
            ChainId::Tron => 19,
            ChainId::Ton => 1,
            ChainId::Xrpl => 1,
        }
    }

    /// Lenient parser accepting common external aliases (e.g. `"btc"`, `"ripple"`, `"eth"`).
    pub fn from_alias(input: &str) -> SigwardResult<Self> {
        let normalized = input.trim().to_ascii_lowercase();
        match normalized.as_str() {
            "bitcoin" | "btc" => Ok(ChainId::Bitcoin),
            "litecoin" | "ltc" => Ok(ChainId::Litecoin),
            "dogecoin" | "doge" => Ok(ChainId::Dogecoin),
            "ethereum" | "eth" | "erc20" | "erc-20" => Ok(ChainId::Ethereum),
            "bsc" | "bnb" | "bep20" | "bep-20" | "binance_smart_chain" => Ok(ChainId::Bsc),
            "solana" | "sol" | "spl" => Ok(ChainId::Solana),
            "tron" | "trx" | "trc20" | "trc-20" => Ok(ChainId::Tron),
            "ton" | "toncoin" => Ok(ChainId::Ton),
            "xrpl" | "xrp" | "ripple" => Ok(ChainId::Xrpl),
            _ => Err(SigwardError::ChainNotSupported(input.to_string())),
        }
    }
}

impl fmt::Display for ChainId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ChainId {
    type Err = SigwardError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "bitcoin" => Ok(ChainId::Bitcoin),
            "litecoin" => Ok(ChainId::Litecoin),
            "dogecoin" => Ok(ChainId::Dogecoin),
            "ethereum" => Ok(ChainId::Ethereum),
            "bsc" => Ok(ChainId::Bsc),
            "solana" => Ok(ChainId::Solana),
            "tron" => Ok(ChainId::Tron),
            "ton" => Ok(ChainId::Ton),
            "xrpl" => Ok(ChainId::Xrpl),
            _ => Err(SigwardError::ChainNotSupported(s.to_string())),
        }
    }
}
