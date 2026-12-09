//! Solana chain adapter, deposit monitor, fee-payer sponsored sweeper, and pure-Rust wire codec
//! for native `SOL` and SPL tokens.

pub mod adapter;
pub mod monitor;
pub mod rpc;
pub mod sweeper;
pub mod wire;

#[cfg(test)]
mod tests;

pub use adapter::{
    compute_priority_fee_tiers, compute_total_fee_lamports, lamports_to_sol, PriorityFeeTiers,
    SolanaAdapter, SolanaAdapterConfig, BASE_FEE_PER_SIGNATURE_LAMPORTS,
};
pub use monitor::{SolanaMonitor, SolanaMonitorConfig};
pub use rpc::{SolanaRpcClient, SolanaRpcConfig};
pub use sweeper::{SolanaSweeper, SolanaSweeperConfig};
pub use wire::{
    assemble_signed_transaction, associated_token_program_id, bytes_are_on_ed25519_curve,
    compact_u16_bytes, compute_budget_program_id, compute_budget_set_limit_instruction,
    compute_budget_set_price_instruction, create_associated_token_account_idempotent_instruction,
    create_program_address, decode_compact_u16, decode_signed_transaction, encode_compact_u16,
    find_program_address, get_associated_token_address,
    get_associated_token_address_with_program_id, parse_blockhash, parse_solana_pubkey,
    parse_solana_signature, spl_token_2022_program_id, spl_token_program_id,
    spl_transfer_checked_instruction, spl_transfer_checked_instruction_with_program,
    system_transfer_instruction, validate_solana_address, verify_signed_transaction, AccountMeta,
    CompiledInstruction, DecodedTransaction, Instruction, Message, MessageHeader, Pubkey,
    ASSOCIATED_TOKEN_PROGRAM_ID_STR, COMPUTE_BUDGET_PROGRAM_ID_STR, SPL_TOKEN_2022_PROGRAM_ID_STR,
    SPL_TOKEN_PROGRAM_ID_STR, SYSTEM_PROGRAM_ID, SYSTEM_PROGRAM_ID_STR,
};
