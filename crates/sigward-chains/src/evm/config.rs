//! Configuration types and presets for EVM-family chains (`Ethereum` and `Bsc`).

use serde::{Deserialize, Serialize};
use sigward_models::{ChainId, NetworkMode, SigwardError, SigwardResult};

/// Default Ethereum mainnet EIP-155 chain ID.
pub const ETHEREUM_MAINNET_CHAIN_ID: u64 = 1;
/// Default Ethereum Sepolia testnet EIP-155 chain ID.
pub const ETHEREUM_SEPOLIA_CHAIN_ID: u64 = 11_155_111;
/// Default BNB Smart Chain mainnet EIP-155 chain ID.
pub const BSC_MAINNET_CHAIN_ID: u64 = 56;
/// Default BNB Smart Chain testnet EIP-155 chain ID.
pub const BSC_TESTNET_CHAIN_ID: u64 = 97;

/// Standard gas limit for native EVM value transfers.
pub const DEFAULT_NATIVE_GAS_LIMIT: u64 = 21_000;
/// Default fallback gas limit for ERC-20 / BEP-20 `transfer(address,uint256)` calls.
pub const DEFAULT_ERC20_GAS_LIMIT: u64 = 85_000;
/// Default safety headroom applied to `eth_estimateGas` results (20% = 12_000 bps).
pub const DEFAULT_ESTIMATE_GAS_HEADROOM_BPS: u64 = 12_000;
/// Default gas-tank funding safety buffer (20% = 12_000 bps).
pub const DEFAULT_GAS_FUNDING_BUFFER_BPS: u64 = 12_000;
/// Default bounded block range scanned per `poll_deposits` iteration.
pub const DEFAULT_MAX_BLOCK_CHUNK_SIZE: u64 = 100;
/// Default HTTP RPC timeout in seconds.
pub const DEFAULT_REQUEST_TIMEOUT_SECS: u64 = 30;

/// Unified runtime configuration for an EVM chain adapter, monitor, and sweeper.
///
/// Supports both Ethereum (`ETH` + arbitrary ERC-20) and BNB Smart Chain
/// (`BNB_BSC` + arbitrary BEP-20) on mainnet and testnet. Token contract addresses
/// and decimals are never hardcoded here — they are always read from [`sigward_models::AssetConfig`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvmChainConfig {
    /// Logical Sigward chain identifier (`ChainId::Ethereum` or `ChainId::Bsc`).
    pub chain: ChainId,
    /// Network operating mode (`Mainnet` or `Testnet`).
    pub network: NetworkMode,
    /// JSON-RPC HTTP(S) endpoint URL.
    pub rpc_url: String,
    /// Numeric EIP-155 chain ID (`1`, `11155111`, `56`, `97`, etc.).
    pub evm_chain_id: u64,
    /// Whether to construct EIP-1559 (type `0x02`) transactions via `eth_feeHistory`.
    /// When `false`, legacy EIP-155 (`gasPrice`) transactions are built.
    pub supports_eip1559: bool,
    /// Safety ceiling on gas price (in gwei). Exceeding this ceiling rejects
    /// transaction building and defers automated sweeps.
    pub max_gas_price_gwei: u64,
    /// Gas limit for native currency transfers (default `21_000`).
    pub native_gas_limit: u64,
    /// Fallback gas limit for ERC-20 / BEP-20 transfers when `eth_estimateGas` is
    /// disabled or unavailable (default `85_000`, within 65k–100k range).
    pub erc20_gas_limit: u64,
    /// Whether to query `eth_estimateGas` for token transfers and apply 20% headroom.
    pub use_estimate_gas: bool,
    /// Headroom multiplier in basis points applied to `eth_estimateGas` (default `12_000` = +20%).
    pub estimate_gas_headroom_bps: u64,
    /// Safety buffer in basis points required on native gas before sweeping ERC-20/BEP-20
    /// deposits (default `12_000` = +20%).
    pub gas_funding_buffer_bps: u64,
    /// Maximum number of blocks scanned in a single `ChainMonitor::poll_deposits` call.
    pub max_block_chunk_size: u64,
    /// Required confirmations for `OnChainTxState::Confirmed`.
    pub required_confirmations: u32,
    /// HTTP JSON-RPC request timeout in seconds.
    pub request_timeout_secs: u64,
}

impl EvmChainConfig {
    /// Creates an Ethereum mainnet configuration (`chain_id = 1`, EIP-1559 enabled).
    pub fn ethereum_mainnet(rpc_url: impl Into<String>) -> Self {
        Self {
            chain: ChainId::Ethereum,
            network: NetworkMode::Mainnet,
            rpc_url: rpc_url.into(),
            evm_chain_id: ETHEREUM_MAINNET_CHAIN_ID,
            supports_eip1559: true,
            max_gas_price_gwei: 150,
            native_gas_limit: DEFAULT_NATIVE_GAS_LIMIT,
            erc20_gas_limit: DEFAULT_ERC20_GAS_LIMIT,
            use_estimate_gas: true,
            estimate_gas_headroom_bps: DEFAULT_ESTIMATE_GAS_HEADROOM_BPS,
            gas_funding_buffer_bps: DEFAULT_GAS_FUNDING_BUFFER_BPS,
            max_block_chunk_size: DEFAULT_MAX_BLOCK_CHUNK_SIZE,
            required_confirmations: ChainId::Ethereum.default_required_confirmations(),
            request_timeout_secs: DEFAULT_REQUEST_TIMEOUT_SECS,
        }
    }

    /// Creates an Ethereum Sepolia testnet configuration (`chain_id = 11155111`, EIP-1559 enabled).
    pub fn ethereum_sepolia(rpc_url: impl Into<String>) -> Self {
        Self {
            chain: ChainId::Ethereum,
            network: NetworkMode::Testnet,
            rpc_url: rpc_url.into(),
            evm_chain_id: ETHEREUM_SEPOLIA_CHAIN_ID,
            supports_eip1559: true,
            max_gas_price_gwei: 200,
            native_gas_limit: DEFAULT_NATIVE_GAS_LIMIT,
            erc20_gas_limit: DEFAULT_ERC20_GAS_LIMIT,
            use_estimate_gas: true,
            estimate_gas_headroom_bps: DEFAULT_ESTIMATE_GAS_HEADROOM_BPS,
            gas_funding_buffer_bps: DEFAULT_GAS_FUNDING_BUFFER_BPS,
            max_block_chunk_size: DEFAULT_MAX_BLOCK_CHUNK_SIZE,
            required_confirmations: 2,
            request_timeout_secs: DEFAULT_REQUEST_TIMEOUT_SECS,
        }
    }

    /// Creates a BNB Smart Chain mainnet configuration (`chain_id = 56`, legacy gas default, EIP-1559 configurable).
    pub fn bsc_mainnet(rpc_url: impl Into<String>) -> Self {
        Self {
            chain: ChainId::Bsc,
            network: NetworkMode::Mainnet,
            rpc_url: rpc_url.into(),
            evm_chain_id: BSC_MAINNET_CHAIN_ID,
            supports_eip1559: false,
            max_gas_price_gwei: 25,
            native_gas_limit: DEFAULT_NATIVE_GAS_LIMIT,
            erc20_gas_limit: DEFAULT_ERC20_GAS_LIMIT,
            use_estimate_gas: true,
            estimate_gas_headroom_bps: DEFAULT_ESTIMATE_GAS_HEADROOM_BPS,
            gas_funding_buffer_bps: DEFAULT_GAS_FUNDING_BUFFER_BPS,
            max_block_chunk_size: DEFAULT_MAX_BLOCK_CHUNK_SIZE,
            required_confirmations: ChainId::Bsc.default_required_confirmations(),
            request_timeout_secs: DEFAULT_REQUEST_TIMEOUT_SECS,
        }
    }

    /// Creates a BNB Smart Chain testnet configuration (`chain_id = 97`, legacy gas default, EIP-1559 configurable).
    pub fn bsc_testnet(rpc_url: impl Into<String>) -> Self {
        Self {
            chain: ChainId::Bsc,
            network: NetworkMode::Testnet,
            rpc_url: rpc_url.into(),
            evm_chain_id: BSC_TESTNET_CHAIN_ID,
            supports_eip1559: false,
            max_gas_price_gwei: 50,
            native_gas_limit: DEFAULT_NATIVE_GAS_LIMIT,
            erc20_gas_limit: DEFAULT_ERC20_GAS_LIMIT,
            use_estimate_gas: true,
            estimate_gas_headroom_bps: DEFAULT_ESTIMATE_GAS_HEADROOM_BPS,
            gas_funding_buffer_bps: DEFAULT_GAS_FUNDING_BUFFER_BPS,
            max_block_chunk_size: DEFAULT_MAX_BLOCK_CHUNK_SIZE,
            required_confirmations: 3,
            request_timeout_secs: DEFAULT_REQUEST_TIMEOUT_SECS,
        }
    }

    /// Creates a preset configuration for `(chain, network)`.
    pub fn for_chain(
        chain: ChainId,
        network: NetworkMode,
        rpc_url: impl Into<String>,
    ) -> SigwardResult<Self> {
        match (chain, network) {
            (ChainId::Ethereum, NetworkMode::Mainnet) => Ok(Self::ethereum_mainnet(rpc_url)),
            (ChainId::Ethereum, NetworkMode::Testnet) => Ok(Self::ethereum_sepolia(rpc_url)),
            (ChainId::Bsc, NetworkMode::Mainnet) => Ok(Self::bsc_mainnet(rpc_url)),
            (ChainId::Bsc, NetworkMode::Testnet) => Ok(Self::bsc_testnet(rpc_url)),
            _ => Err(SigwardError::ChainNotSupported(format!(
                "{chain} is not an EVM chain"
            ))),
        }
    }

    /// Builder override for EIP-1559 mode.
    pub fn with_eip1559(mut self, enabled: bool) -> Self {
        self.supports_eip1559 = enabled;
        self
    }

    /// Builder override for maximum allowed gas price in gwei.
    pub fn with_max_gas_price_gwei(mut self, max_gwei: u64) -> Self {
        self.max_gas_price_gwei = max_gwei;
        self
    }

    /// Builder override for ERC-20 / BEP-20 fallback gas limit.
    pub fn with_erc20_gas_limit(mut self, gas_limit: u64) -> Self {
        self.erc20_gas_limit = gas_limit;
        self
    }

    /// Builder override for whether `eth_estimateGas` is invoked for token transfers.
    pub fn with_use_estimate_gas(mut self, enabled: bool) -> Self {
        self.use_estimate_gas = enabled;
        self
    }

    /// Builder override for maximum blocks scanned per monitor poll.
    pub fn with_max_block_chunk_size(mut self, chunk_size: u64) -> Self {
        self.max_block_chunk_size = chunk_size;
        self
    }

    /// Builder override for confirmation threshold.
    pub fn with_required_confirmations(mut self, confirmations: u32) -> Self {
        self.required_confirmations = confirmations;
        self
    }

    /// Validates configuration invariants.
    pub fn validate(&self) -> SigwardResult<()> {
        if !matches!(self.chain, ChainId::Ethereum | ChainId::Bsc) {
            return Err(SigwardError::Configuration(format!(
                "EvmChainConfig only supports ethereum and bsc, got {}",
                self.chain
            )));
        }
        if self.rpc_url.trim().is_empty() {
            return Err(SigwardError::Configuration(
                "EVM rpc_url cannot be empty".to_string(),
            ));
        }
        if self.evm_chain_id == 0 {
            return Err(SigwardError::Configuration(
                "EVM evm_chain_id must be non-zero".to_string(),
            ));
        }
        if self.max_gas_price_gwei == 0 {
            return Err(SigwardError::Configuration(
                "EVM max_gas_price_gwei must be greater than zero".to_string(),
            ));
        }
        if self.native_gas_limit < DEFAULT_NATIVE_GAS_LIMIT {
            return Err(SigwardError::Configuration(format!(
                "EVM native_gas_limit ({}) cannot be below {DEFAULT_NATIVE_GAS_LIMIT}",
                self.native_gas_limit
            )));
        }
        if self.erc20_gas_limit < DEFAULT_NATIVE_GAS_LIMIT {
            return Err(SigwardError::Configuration(format!(
                "EVM erc20_gas_limit ({}) cannot be below {DEFAULT_NATIVE_GAS_LIMIT}",
                self.erc20_gas_limit
            )));
        }
        if self.max_block_chunk_size == 0 {
            return Err(SigwardError::Configuration(
                "EVM max_block_chunk_size must be greater than zero".to_string(),
            ));
        }
        if self.gas_funding_buffer_bps < 10_000 {
            return Err(SigwardError::Configuration(format!(
                "EVM gas_funding_buffer_bps ({}) must be >= 10000 (100%)",
                self.gas_funding_buffer_bps
            )));
        }
        if self.estimate_gas_headroom_bps < 10_000 {
            return Err(SigwardError::Configuration(format!(
                "EVM estimate_gas_headroom_bps ({}) must be >= 10000 (100%)",
                self.estimate_gas_headroom_bps
            )));
        }
        Ok(())
    }

    /// Returns the native fee asset ID for this EVM chain (`ETH` or `BNB_BSC`).
    pub const fn native_fee_asset_id(&self) -> &'static str {
        self.chain.native_asset_id()
    }
}
