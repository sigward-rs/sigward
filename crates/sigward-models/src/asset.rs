use std::collections::BTreeMap;
use std::path::Path;

use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};

use crate::{AddressStrategy, ChainFamily, ChainId, NetworkMode, SigwardError, SigwardResult};

const MAINNET_PRESET_TOML: &str = include_str!("../../../config/assets.mainnet.toml");
const TESTNET_PRESET_TOML: &str = include_str!("../../../config/assets.testnet.toml");

fn default_true() -> bool {
    true
}

/// Token standard identifier for non-native assets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenStandard {
    Erc20,
    Bep20,
    Spl,
    Trc20,
    Jetton,
    XrplIou,
}

/// Configuration for a single custody-supported native asset or token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetConfig {
    /// Canonical uppercase asset identifier (e.g. `BTC`, `ETH`, `USDT_ETH`, `USDC_SOL`).
    pub asset_id: String,
    /// Display symbol (e.g. `USDT`, `USDC`, `BTC`).
    pub symbol: String,
    /// Human-readable asset name.
    pub name: String,
    /// Underlying blockchain.
    pub chain: ChainId,
    /// Number of decimal places in base atomic units.
    pub decimals: u8,
    /// Contract address (ERC-20/BEP-20/TRC-20/Jetton), mint address (SPL), or issuer (XRPL IOU).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contract_address: Option<String>,
    /// Token standard if `contract_address` is set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_standard: Option<TokenStandard>,
    /// Minimum deposit amount credited to accounts.
    #[serde(with = "rust_decimal::serde::str")]
    pub min_deposit: Decimal,
    /// Minimum balance threshold before sweeping to the omnibus/hot wallet.
    #[serde(with = "rust_decimal::serde::str")]
    pub min_sweep: Decimal,
    /// Confirmations required before treating deposits as finalized.
    pub required_confirmations: u32,
    /// Deposit address assignment mode.
    pub address_strategy: AddressStrategy,
    /// Asset used to pay network fees for transfers of this asset (e.g. `ETH` for `USDT_ETH`).
    pub fee_asset_id: String,
    /// Whether the asset is active for deposits and withdrawals.
    #[serde(default = "default_true")]
    pub enabled: bool,
}

impl AssetConfig {
    /// Returns `true` when this asset is the chain's native currency (no contract/mint).
    pub fn is_native(&self) -> bool {
        self.contract_address.is_none()
    }

    /// Returns `true` when this asset is a token/mint/IOU.
    pub fn is_token(&self) -> bool {
        self.contract_address.is_some()
    }

    /// Converts a human-unit decimal amount to integer atomic units using `self.decimals`.
    pub fn to_atomic(&self, amount: Decimal) -> SigwardResult<u128> {
        if amount.is_sign_negative() {
            return Err(SigwardError::Validation(format!(
                "negative amount {amount} for asset {}",
                self.asset_id
            )));
        }
        let scale = 10_i128
            .checked_pow(u32::from(self.decimals))
            .ok_or_else(|| {
                SigwardError::Configuration(format!(
                    "decimals overflow for asset {}: {}",
                    self.asset_id, self.decimals
                ))
            })?;
        let scaled = amount
            .checked_mul(Decimal::from(scale))
            .ok_or_else(|| SigwardError::Validation("amount overflow".to_string()))?;
        if !scaled.fract().is_zero() {
            return Err(SigwardError::Validation(format!(
                "amount {amount} exceeds {} decimals for {}",
                self.decimals, self.asset_id
            )));
        }
        let truncated = scaled.trunc();
        truncated
            .to_string()
            .parse::<u128>()
            .map_err(|e| SigwardError::Validation(format!("atomic conversion failed: {e}")))
    }

    /// Converts integer atomic units back into a human-unit `Decimal`.
    pub fn from_atomic(&self, atomic: u128) -> Decimal {
        let mut d = Decimal::from(atomic);
        d.set_scale(u32::from(self.decimals)).ok();
        d.normalize()
    }

    /// Normalizes a contract address for matching (case-insensitive for EVM, exact otherwise).
    pub fn matches_contract(&self, candidate: &str) -> bool {
        match &self.contract_address {
            Some(configured) => match self.chain.family() {
                ChainFamily::Evm => configured.eq_ignore_ascii_case(candidate.trim()),
                _ => configured == candidate.trim(),
            },
            None => false,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
struct AssetRegistryFile {
    network: NetworkMode,
    assets: Vec<AssetConfig>,
}

/// Config-driven registry of supported assets loaded from TOML.
#[derive(Debug, Clone)]
pub struct AssetRegistry {
    network: NetworkMode,
    assets: BTreeMap<String, AssetConfig>,
}

impl AssetRegistry {
    /// Parses and validates an asset registry from a TOML string.
    pub fn from_toml_str(toml_content: &str) -> SigwardResult<Self> {
        let parsed: AssetRegistryFile = toml::from_str(toml_content).map_err(|e| {
            SigwardError::Configuration(format!("failed to parse asset registry TOML: {e}"))
        })?;
        Self::from_assets(parsed.network, parsed.assets)
    }

    /// Loads and validates an asset registry from a TOML file on disk.
    pub fn from_toml_file(path: impl AsRef<Path>) -> SigwardResult<Self> {
        let content = std::fs::read_to_string(path.as_ref()).map_err(|e| {
            SigwardError::Configuration(format!(
                "failed to read asset registry {}: {e}",
                path.as_ref().display()
            ))
        })?;
        Self::from_toml_str(&content)
    }

    /// Builds and validates a registry from an explicit asset list.
    pub fn from_assets(network: NetworkMode, items: Vec<AssetConfig>) -> SigwardResult<Self> {
        let mut assets = BTreeMap::new();
        for mut cfg in items {
            cfg.asset_id = normalize_asset_id(&cfg.asset_id);
            cfg.symbol = cfg.symbol.trim().to_ascii_uppercase();
            cfg.fee_asset_id = normalize_asset_id(&cfg.fee_asset_id);

            if cfg.asset_id.is_empty() {
                return Err(SigwardError::Configuration(
                    "asset_id cannot be empty".to_string(),
                ));
            }
            if cfg.decimals > 28 {
                return Err(SigwardError::Configuration(format!(
                    "asset {} has unsupported decimals {}",
                    cfg.asset_id, cfg.decimals
                )));
            }
            if cfg.min_deposit.is_sign_negative() || cfg.min_sweep.is_sign_negative() {
                return Err(SigwardError::Configuration(format!(
                    "asset {} has negative min_deposit or min_sweep",
                    cfg.asset_id
                )));
            }
            if cfg.contract_address.is_some() && cfg.token_standard.is_none() {
                return Err(SigwardError::Configuration(format!(
                    "token asset {} must specify token_standard",
                    cfg.asset_id
                )));
            }
            if assets.contains_key(&cfg.asset_id) {
                return Err(SigwardError::Configuration(format!(
                    "duplicate asset_id in registry: {}",
                    cfg.asset_id
                )));
            }
            assets.insert(cfg.asset_id.clone(), cfg);
        }

        // Validate that every fee_asset_id resolves to a registered asset on the same chain.
        for cfg in assets.values() {
            let fee_asset = assets.get(&cfg.fee_asset_id).ok_or_else(|| {
                SigwardError::Configuration(format!(
                    "asset {} references unknown fee_asset_id {}",
                    cfg.asset_id, cfg.fee_asset_id
                ))
            })?;
            if fee_asset.chain != cfg.chain {
                return Err(SigwardError::Configuration(format!(
                    "asset {} (chain {}) fee_asset_id {} belongs to chain {}",
                    cfg.asset_id, cfg.chain, cfg.fee_asset_id, fee_asset.chain
                )));
            }
        }

        Ok(Self { network, assets })
    }

    /// Loads the embedded mainnet preset (`config/assets.mainnet.toml`).
    pub fn mainnet_preset() -> SigwardResult<Self> {
        Self::from_toml_str(MAINNET_PRESET_TOML)
    }

    /// Loads the embedded testnet preset (`config/assets.testnet.toml`).
    pub fn testnet_preset() -> SigwardResult<Self> {
        Self::from_toml_str(TESTNET_PRESET_TOML)
    }

    /// Loads the embedded preset matching the requested network mode.
    pub fn for_network(network: NetworkMode) -> SigwardResult<Self> {
        match network {
            NetworkMode::Mainnet => Self::mainnet_preset(),
            NetworkMode::Testnet => Self::testnet_preset(),
        }
    }

    pub fn network(&self) -> NetworkMode {
        self.network
    }

    pub fn len(&self) -> usize {
        self.assets.len()
    }

    pub fn is_empty(&self) -> bool {
        self.assets.is_empty()
    }

    pub fn get(&self, asset_id: &str) -> Option<&AssetConfig> {
        self.assets.get(&normalize_asset_id(asset_id))
    }

    pub fn get_required(&self, asset_id: &str) -> SigwardResult<&AssetConfig> {
        self.get(asset_id)
            .ok_or_else(|| SigwardError::AssetNotSupported(asset_id.to_string()))
    }

    pub fn all(&self) -> impl Iterator<Item = &AssetConfig> {
        self.assets.values()
    }

    pub fn enabled(&self) -> impl Iterator<Item = &AssetConfig> {
        self.assets.values().filter(|a| a.enabled)
    }

    pub fn by_chain(&self, chain: ChainId) -> Vec<&AssetConfig> {
        self.assets
            .values()
            .filter(|a| a.chain == chain && a.enabled)
            .collect()
    }

    pub fn native_asset(&self, chain: ChainId) -> Option<&AssetConfig> {
        self.assets
            .values()
            .find(|a| a.chain == chain && a.is_native() && a.enabled)
    }

    pub fn find_by_contract(&self, chain: ChainId, contract: &str) -> Option<&AssetConfig> {
        self.assets
            .values()
            .find(|a| a.chain == chain && a.enabled && a.matches_contract(contract))
    }

    /// Resolves either an exact `asset_id` (e.g. `USDT_ETH`) or a `(symbol, chain_hint)` pair.
    pub fn resolve(
        &self,
        currency_or_asset: &str,
        chain_hint: Option<ChainId>,
    ) -> Option<&AssetConfig> {
        let key = normalize_asset_id(currency_or_asset);
        if let Some(exact) = self.assets.get(&key).filter(|a| a.enabled) {
            if chain_hint.is_none_or(|c| exact.chain == c) {
                return Some(exact);
            }
        }
        if let Some(chain) = chain_hint {
            if let Some(by_symbol) = self
                .assets
                .values()
                .find(|a| a.enabled && a.chain == chain && a.symbol == key)
            {
                return Some(by_symbol);
            }
        }
        None
    }
}

/// Normalizes an asset identifier to trimmed uppercase.
pub fn normalize_asset_id(input: &str) -> String {
    input.trim().to_ascii_uppercase()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[test]
    fn loads_mainnet_preset_with_all_nine_chains() {
        let registry = AssetRegistry::mainnet_preset().expect("mainnet preset should load");
        assert_eq!(registry.network(), NetworkMode::Mainnet);
        assert!(registry.len() >= 16);

        for chain in ChainId::ALL {
            let native = registry
                .native_asset(*chain)
                .unwrap_or_else(|| panic!("missing native asset for {chain}"));
            assert_eq!(native.chain, *chain);
            assert!(native.is_native());
            assert_eq!(native.fee_asset_id, native.asset_id);
        }

        let usdt_eth = registry.get_required("USDT_ETH").unwrap();
        assert_eq!(usdt_eth.chain, ChainId::Ethereum);
        assert_eq!(usdt_eth.decimals, 6);
        assert_eq!(usdt_eth.fee_asset_id, "ETH");
        assert!(usdt_eth.is_token());

        // Case-insensitive EVM contract lookup
        let found = registry
            .find_by_contract(
                ChainId::Ethereum,
                "0xdac17f958d2ee523a2206206994597c13d831ec7",
            )
            .expect("should match EVM contract case-insensitively");
        assert_eq!(found.asset_id, "USDT_ETH");

        // Shared omnibus strategy on TON and XRPL
        assert_eq!(
            registry.get_required("TON").unwrap().address_strategy,
            AddressStrategy::SharedOmnibusWithTag
        );
        assert_eq!(
            registry.get_required("XRP").unwrap().address_strategy,
            AddressStrategy::SharedOmnibusWithTag
        );
    }

    #[test]
    fn loads_testnet_preset_cleanly() {
        let registry = AssetRegistry::testnet_preset().expect("testnet preset should load");
        assert_eq!(registry.network(), NetworkMode::Testnet);
        for chain in ChainId::ALL {
            assert!(
                registry.native_asset(*chain).is_some(),
                "missing testnet native asset for {chain}"
            );
        }
        let usdc_sol = registry.resolve("USDC", Some(ChainId::Solana)).unwrap();
        assert_eq!(usdc_sol.asset_id, "USDC_SOL");
    }

    #[test]
    fn decimal_atomic_roundtrip_and_precision_check() {
        let registry = AssetRegistry::mainnet_preset().unwrap();
        let btc = registry.get_required("BTC").unwrap();
        let amount = Decimal::from_str("0.12345678").unwrap();
        assert_eq!(btc.to_atomic(amount).unwrap(), 12_345_678);
        assert_eq!(btc.from_atomic(12_345_678), amount);

        // Excess decimal precision must be rejected
        let too_precise = Decimal::from_str("0.000000001").unwrap();
        assert!(btc.to_atomic(too_precise).is_err());
    }

    #[test]
    fn rejects_invalid_fee_asset_cross_chain() {
        let bad_toml = r#"
network = "testnet"

[[assets]]
asset_id = "BTC"
symbol = "BTC"
name = "Bitcoin"
chain = "bitcoin"
decimals = 8
min_deposit = "0.0001"
min_sweep = "0.001"
required_confirmations = 1
address_strategy = "unique_derived"
fee_asset_id = "BTC"

[[assets]]
asset_id = "ETH"
symbol = "ETH"
name = "Ethereum"
chain = "ethereum"
decimals = 18
min_deposit = "0.001"
min_sweep = "0.01"
required_confirmations = 1
address_strategy = "unique_derived"
fee_asset_id = "BTC"
"#;
        let err = AssetRegistry::from_toml_str(bad_toml).unwrap_err();
        assert!(err.to_string().contains("belongs to chain"));
    }
}
