//! Unified EVM chain engine (`Ethereum` and `Bsc`) implementing `ChainAdapter`,
//! `ChainMonitor`, and `ChainSweeper` for native currencies (`ETH`, `BNB_BSC`)
//! and arbitrary ERC-20 / BEP-20 tokens (`USDT`, `USDC`, etc.).

pub mod abi;
pub mod adapter;
pub mod config;
pub mod monitor;
pub mod rpc;
pub mod sweeper;

#[cfg(test)]
mod tests;

pub use abi::{
    atomic_to_decimal, encode_erc20_balance_of, encode_erc20_transfer, parse_evm_address,
    to_checksum_address, validate_evm_address, ERC20_BALANCE_OF_SELECTOR, ERC20_TRANSFER_SELECTOR,
    ERC20_TRANSFER_TOPIC, ERC20_TRANSFER_TOPIC_HEX,
};
pub use adapter::{EvmAdapter, EvmUnsignedTxPayload};
pub use config::{
    EvmChainConfig, BSC_MAINNET_CHAIN_ID, BSC_TESTNET_CHAIN_ID, DEFAULT_ERC20_GAS_LIMIT,
    DEFAULT_NATIVE_GAS_LIMIT, ETHEREUM_MAINNET_CHAIN_ID, ETHEREUM_SEPOLIA_CHAIN_ID,
};
pub use monitor::EvmMonitor;
pub use sweeper::EvmSweeper;
