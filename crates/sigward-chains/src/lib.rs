//! Multi-chain adapter, deposit monitor, and sweeper abstractions plus
//! chain-family implementations (`utxo`, `evm`, `solana`, `tron`, `ton`, `xrpl`).

pub mod traits;

pub mod evm;
pub mod solana;
pub mod ton;
pub mod tron;
pub mod utxo;
pub mod xrpl;

pub use traits::*;
