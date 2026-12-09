//! Unified UTXO chain engine covering **Bitcoin (`BTC`)**, **Litecoin (`LTC`)**,
//! and **Dogecoin (`DOGE`)** across Mainnet and Testnet.

pub mod adapter;
pub mod address;
pub mod client;
pub mod monitor;
pub mod params;
pub mod sweeper;
pub mod tx_builder;

#[cfg(test)]
mod tests;

pub use adapter::UtxoAdapter;
pub use address::{
    address_to_script_pubkey_hex, decode_address, encode_p2pkh_address, encode_p2sh_address,
    encode_p2wpkh_address, is_segwit_script_pubkey, validate_address, DecodedUtxoAddress,
};
pub use client::{
    RawAddressBalance, RawAddressTx, RawTxOutput, RawTxStatus, RawUtxo, TieredFeeRates, TipInfo,
    UtxoRpcClient,
};
pub use monitor::UtxoMonitor;
pub use params::{
    coins_per_kvb_to_sat_per_vb, compute_fee_satoshis, decimal_to_satoshis, estimate_input_vbytes,
    estimate_output_vbytes, satoshis_to_decimal, signed_satoshis_to_decimal, FeeRateBounds,
    UtxoBackendKind, UtxoChainParams, UtxoConfig, SATOSHIS_PER_COIN,
};
pub use sweeper::UtxoSweeper;
pub use tx_builder::{
    build_consolidation_tx, determine_is_segwit, normalize_utxo_inputs, select_and_build_tx,
    unique_derivation_paths, BuiltUtxoTx, UnsignedUtxoInput, UnsignedUtxoOutput,
    UnsignedUtxoPayload,
};
