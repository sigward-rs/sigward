//! TRON chain engine (`TRX` and TRC-20 tokens such as `USDT_TRX`).
//!
//! Implements [`crate::traits::ChainAdapter`], [`crate::traits::ChainMonitor`], and
//! [`crate::traits::ChainSweeper`] against the Tron FullNode / TronGrid HTTP API.

pub mod adapter;
pub mod address;
pub mod client;
pub mod monitor;
pub mod sweeper;

#[cfg(test)]
mod tests;

pub use adapter::TronAdapter;
pub use address::{
    base58_to_bytes21, base58_to_evm_bytes, base58_to_evm_hex, base58_to_hex41, bytes21_to_base58,
    decode_tron_message, decode_u256_hex_to_u128, encode_balance_of_params, encode_transfer_params,
    evm_hex_to_base58, evm_hex_to_hex41, hex41_to_base58, hex41_to_evm_hex, normalize_to_base58,
    normalize_to_evm_hex_bare, sun_to_trx, topic_to_base58, trx_to_sun_ceil, validate_tron_address,
    verify_tx_id, EVM_ADDRESS_BYTE_LEN, SUN_PER_TRX, TRC20_BALANCE_OF_SELECTOR,
    TRC20_TRANSFER_SELECTOR, TRC20_TRANSFER_TOPIC, TRON_ADDRESS_BYTE_LEN, TRON_ADDRESS_PREFIX,
    TRX_DECIMALS,
};
pub use client::{
    BroadcastTransactionResponse, ChainParameterEntry, ChainParametersResponse, ContractReturn,
    CreateTransactionRequest, TriggerConstantContractRequest, TriggerConstantContractResponse,
    TriggerSmartContractRequest, TriggerSmartContractResponse, TronAccountResponse, TronBlock,
    TronBlockHeader, TronBlockHeaderRawData, TronClient, TronConfig, TronContractParameter,
    TronEventLog, TronReceipt, TronTransaction, TronTransactionInfo, TronTxContract, TronTxRawData,
    TronTxRet, TronUnsignedTxPayload, DEFAULT_MAX_BLOCKS_PER_POLL, DEFAULT_MAX_TRC20_FEE_LIMIT_SUN,
    DEFAULT_MIN_TRC20_FEE_LIMIT_SUN, DEFAULT_REQUEST_TIMEOUT_SECS,
};
pub use monitor::TronMonitor;
pub use sweeper::{TronSweepConfig, TronSweeper};
