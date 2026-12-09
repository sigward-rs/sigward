//! Pure-Rust Solana wire codec, address validation, PDA/ATA derivation,
//! canonical legacy `Message` serialization, and instruction builders.
//!
//! Uses only lightweight cryptographic primitives (`bs58`, `ed25519-dalek`, `sha2`)
//! without pulling in `solana-sdk`.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::str::FromStr;

use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use sigward_models::{SigwardError, SigwardResult};

/// Maximum number of seeds accepted by Solana's `create_program_address`.
pub const MAX_SEEDS: usize = 16;
/// Maximum byte length of a single PDA seed.
pub const MAX_SEED_LEN: usize = 32;
/// Canonical Solana PDA hash domain separator.
const PDA_MARKER: &[u8] = b"ProgramDerivedAddress";

/// Base58 string for Solana System Program (`[0u8; 32]`).
pub const SYSTEM_PROGRAM_ID_STR: &str = "11111111111111111111111111111111";
/// Base58 string for Solana Compute Budget Program.
pub const COMPUTE_BUDGET_PROGRAM_ID_STR: &str = "ComputeBudget111111111111111111111111111111";
/// Base58 string for the classic SPL Token Program.
pub const SPL_TOKEN_PROGRAM_ID_STR: &str = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
/// Base58 string for the SPL Token-2022 Program.
pub const SPL_TOKEN_2022_PROGRAM_ID_STR: &str = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb";
/// Base58 string for the SPL Associated Token Account Program.
pub const ASSOCIATED_TOKEN_PROGRAM_ID_STR: &str = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL";

/// System Program pubkey (`[0u8; 32]`).
pub const SYSTEM_PROGRAM_ID: Pubkey = Pubkey([0u8; 32]);

/// Compute Budget Program pubkey (`ComputeBudget111111111111111111111111111111`).
pub fn compute_budget_program_id() -> Pubkey {
    Pubkey::from_str(COMPUTE_BUDGET_PROGRAM_ID_STR)
        .expect("static ComputeBudget program id must be valid")
}

/// Classic SPL Token Program pubkey (`TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA`).
pub fn spl_token_program_id() -> Pubkey {
    Pubkey::from_str(SPL_TOKEN_PROGRAM_ID_STR).expect("static SPL Token program id must be valid")
}

/// SPL Token-2022 Program pubkey (`TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb`).
pub fn spl_token_2022_program_id() -> Pubkey {
    Pubkey::from_str(SPL_TOKEN_2022_PROGRAM_ID_STR)
        .expect("static SPL Token-2022 program id must be valid")
}

/// Associated Token Account Program pubkey (`ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL`).
pub fn associated_token_program_id() -> Pubkey {
    Pubkey::from_str(ASSOCIATED_TOKEN_PROGRAM_ID_STR)
        .expect("static Associated Token program id must be valid")
}

/// 32-byte Solana public key / account identifier.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Pubkey(pub [u8; 32]);

impl Pubkey {
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_base58(&self) -> String {
        bs58::encode(&self.0).into_string()
    }

    /// Returns `true` if this 32-byte value decodes to a valid compressed Edwards25519 curve point.
    pub fn is_on_curve(&self) -> bool {
        bytes_are_on_ed25519_curve(&self.0)
    }
}

impl fmt::Display for Pubkey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_base58())
    }
}

impl fmt::Debug for Pubkey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Pubkey({})", self.to_base58())
    }
}

impl FromStr for Pubkey {
    type Err = SigwardError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parse_solana_pubkey(s)
    }
}

/// Strictly validates a Solana Base58 32-byte address.
///
/// Rejects empty strings, surrounding whitespace, invalid Base58 characters,
/// decoded lengths other than 32 bytes, and non-canonical Base58 representations.
pub fn validate_solana_address(address: &str) -> bool {
    parse_solana_pubkey(address).is_ok()
}

/// Parses a strict canonical Base58 32-byte Solana public key.
pub fn parse_solana_pubkey(address: &str) -> SigwardResult<Pubkey> {
    if address.is_empty() || address.trim() != address {
        return Err(SigwardError::InvalidAddress(format!(
            "invalid Solana address: '{address}'"
        )));
    }
    // A canonical 32-byte Base58 string is between 32 and 44 characters.
    if !(32..=44).contains(&address.len()) {
        return Err(SigwardError::InvalidAddress(format!(
            "Solana address length out of range: '{address}'"
        )));
    }
    let decoded = bs58::decode(address)
        .into_vec()
        .map_err(|e| SigwardError::InvalidAddress(format!("invalid Base58 Solana address: {e}")))?;
    if decoded.len() != 32 {
        return Err(SigwardError::InvalidAddress(format!(
            "Solana address decoded to {} bytes, expected 32",
            decoded.len()
        )));
    }
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&decoded);
    // Ensure canonical Base58 roundtrip.
    if bs58::encode(&bytes).into_string() != address {
        return Err(SigwardError::InvalidAddress(format!(
            "non-canonical Base58 Solana address: '{address}'"
        )));
    }
    Ok(Pubkey(bytes))
}

/// Parses a strict canonical Base58 32-byte Solana blockhash.
pub fn parse_blockhash(blockhash: &str) -> SigwardResult<[u8; 32]> {
    parse_solana_pubkey(blockhash)
        .map(|p| p.0)
        .map_err(|_| SigwardError::Validation(format!("invalid Solana blockhash: '{blockhash}'")))
}

/// Strictly validates a Base58-encoded 64-byte Solana transaction signature.
pub fn parse_solana_signature(sig: &str) -> SigwardResult<[u8; 64]> {
    if sig.is_empty() || sig.trim() != sig {
        return Err(SigwardError::Validation(format!(
            "invalid Solana signature: '{sig}'"
        )));
    }
    let decoded = bs58::decode(sig)
        .into_vec()
        .map_err(|e| SigwardError::Validation(format!("invalid Base58 signature: {e}")))?;
    if decoded.len() != 64 {
        return Err(SigwardError::Validation(format!(
            "Solana signature decoded to {} bytes, expected 64",
            decoded.len()
        )));
    }
    let mut bytes = [0u8; 64];
    bytes.copy_from_slice(&decoded);
    if bs58::encode(&bytes).into_string() != sig {
        return Err(SigwardError::Validation(format!(
            "non-canonical Base58 signature: '{sig}'"
        )));
    }
    Ok(bytes)
}

/// Returns `true` if `bytes` decompresses to a point on the Edwards25519 curve.
pub fn bytes_are_on_ed25519_curve(bytes: &[u8; 32]) -> bool {
    VerifyingKey::from_bytes(bytes).is_ok()
}

// ---------------------------------------------------------------------------
// PDA & Associated Token Account Derivation
// ---------------------------------------------------------------------------

/// Derives a Program Derived Address (PDA) from `seeds` and `program_id`.
///
/// Fails if any seed exceeds 32 bytes, there are more than 16 seeds, or the
/// resulting SHA-256 hash falls on the Ed25519 curve.
pub fn create_program_address(seeds: &[&[u8]], program_id: &Pubkey) -> SigwardResult<Pubkey> {
    if seeds.len() > MAX_SEEDS {
        return Err(SigwardError::Validation(format!(
            "too many PDA seeds: {} (max {MAX_SEEDS})",
            seeds.len()
        )));
    }
    for seed in seeds {
        if seed.len() > MAX_SEED_LEN {
            return Err(SigwardError::Validation(format!(
                "PDA seed length {} exceeds max {MAX_SEED_LEN}",
                seed.len()
            )));
        }
    }

    let mut hasher = Sha256::new();
    for seed in seeds {
        hasher.update(seed);
    }
    hasher.update(program_id.as_bytes());
    hasher.update(PDA_MARKER);
    let digest: [u8; 32] = hasher.finalize().into();

    if bytes_are_on_ed25519_curve(&digest) {
        return Err(SigwardError::Validation(
            "derived PDA falls on Ed25519 curve".to_string(),
        ));
    }

    Ok(Pubkey(digest))
}

/// Finds a canonical Program Derived Address and its highest valid bump seed (`255` down to `0`).
pub fn find_program_address(seeds: &[&[u8]], program_id: &Pubkey) -> SigwardResult<(Pubkey, u8)> {
    if seeds.len() >= MAX_SEEDS {
        return Err(SigwardError::Validation(format!(
            "too many PDA seeds for bump search: {} (max {})",
            seeds.len(),
            MAX_SEEDS - 1
        )));
    }

    for bump in (0u8..=255u8).rev() {
        let bump_slice = [bump];
        let mut seeds_with_bump: [&[u8]; MAX_SEEDS] = [&[]; MAX_SEEDS];
        seeds_with_bump[..seeds.len()].copy_from_slice(seeds);
        seeds_with_bump[seeds.len()] = &bump_slice;
        if let Ok(pda) = create_program_address(&seeds_with_bump[..=seeds.len()], program_id) {
            return Ok((pda, bump));
        }
    }

    Err(SigwardError::Internal(
        "unable to find a valid off-curve PDA bump seed".to_string(),
    ))
}

/// Derives the canonical Associated Token Account (ATA) address for `(owner, mint)`
/// under the classic SPL Token Program (`Tokenkeg...`).
pub fn get_associated_token_address(owner: &Pubkey, mint: &Pubkey) -> SigwardResult<Pubkey> {
    get_associated_token_address_with_program_id(owner, mint, &spl_token_program_id())
}

/// Derives the canonical Associated Token Account (ATA) address for `(owner, mint, token_program_id)`.
pub fn get_associated_token_address_with_program_id(
    owner: &Pubkey,
    mint: &Pubkey,
    token_program_id: &Pubkey,
) -> SigwardResult<Pubkey> {
    let (ata, _bump) = find_program_address(
        &[
            owner.as_bytes(),
            token_program_id.as_bytes(),
            mint.as_bytes(),
        ],
        &associated_token_program_id(),
    )?;
    Ok(ata)
}

// ---------------------------------------------------------------------------
// Compact-u16 (shortvec) Codec
// ---------------------------------------------------------------------------

/// Appends a Solana compact-u16 (shortvec) encoded integer to `out`.
pub fn encode_compact_u16(mut value: u16, out: &mut Vec<u8>) {
    loop {
        let mut elem = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(elem);
            break;
        } else {
            elem |= 0x80;
            out.push(elem);
        }
    }
}

/// Encodes a `u16` into a freshly allocated compact-u16 byte vector.
pub fn compact_u16_bytes(value: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(3);
    encode_compact_u16(value, &mut out);
    out
}

/// Decodes a canonical Solana compact-u16 from the start of `input`.
///
/// Returns `(value, bytes_consumed)`. Rejects truncated, non-minimal, or overflowing encodings.
pub fn decode_compact_u16(input: &[u8]) -> SigwardResult<(u16, usize)> {
    let b0 = *input.first().ok_or_else(|| {
        SigwardError::Validation("unexpected EOF decoding compact-u16".to_string())
    })?;
    if b0 & 0x80 == 0 {
        return Ok((u16::from(b0), 1));
    }

    let b1 = *input.get(1).ok_or_else(|| {
        SigwardError::Validation("unexpected EOF decoding 2-byte compact-u16".to_string())
    })?;
    if b1 == 0 {
        return Err(SigwardError::Validation(
            "non-canonical compact-u16 encoding (zero high byte)".to_string(),
        ));
    }
    if b1 & 0x80 == 0 {
        let val = u16::from(b0 & 0x7f) | (u16::from(b1) << 7);
        return Ok((val, 2));
    }

    let b2 = *input.get(2).ok_or_else(|| {
        SigwardError::Validation("unexpected EOF decoding 3-byte compact-u16".to_string())
    })?;
    if b2 == 0 {
        return Err(SigwardError::Validation(
            "non-canonical 3-byte compact-u16 encoding (zero high byte)".to_string(),
        ));
    }
    if b2 > 3 {
        return Err(SigwardError::Validation(format!(
            "compact-u16 overflow: third byte {b2:#04x} exceeds 0x03"
        )));
    }
    let val = u16::from(b0 & 0x7f) | (u16::from(b1 & 0x7f) << 7) | (u16::from(b2) << 14);
    Ok((val, 3))
}

// ---------------------------------------------------------------------------
// Solana Legacy Message & Instructions
// ---------------------------------------------------------------------------

/// Account metadata referenced by an uncompiled Solana instruction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountMeta {
    pub pubkey: Pubkey,
    pub is_signer: bool,
    pub is_writable: bool,
}

impl AccountMeta {
    pub const fn writable_signer(pubkey: Pubkey) -> Self {
        Self {
            pubkey,
            is_signer: true,
            is_writable: true,
        }
    }

    pub const fn readonly_signer(pubkey: Pubkey) -> Self {
        Self {
            pubkey,
            is_signer: true,
            is_writable: false,
        }
    }

    pub const fn writable(pubkey: Pubkey) -> Self {
        Self {
            pubkey,
            is_signer: false,
            is_writable: true,
        }
    }

    pub const fn readonly(pubkey: Pubkey) -> Self {
        Self {
            pubkey,
            is_signer: false,
            is_writable: false,
        }
    }
}

/// Uncompiled Solana instruction prior to message account-table compilation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Instruction {
    pub program_id: Pubkey,
    pub accounts: Vec<AccountMeta>,
    pub data: Vec<u8>,
}

/// Fixed 3-byte Solana legacy `MessageHeader`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MessageHeader {
    pub num_required_signatures: u8,
    pub num_readonly_signed_accounts: u8,
    pub num_readonly_unsigned_accounts: u8,
}

/// Compiled instruction indexing into `Message.account_keys`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledInstruction {
    pub program_id_index: u8,
    pub accounts: Vec<u8>,
    pub data: Vec<u8>,
}

/// Canonical Solana legacy `Message`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub header: MessageHeader,
    pub account_keys: Vec<Pubkey>,
    pub recent_blockhash: [u8; 32],
    pub instructions: Vec<CompiledInstruction>,
}

impl Message {
    /// Compiles a sequence of instructions with a designated `payer` (always signer #0)
    /// and 32-byte `recent_blockhash` into a canonical Solana legacy `Message`.
    ///
    /// Deduplicates accounts, merges privileges (`is_signer`, `is_writable`), and orders keys:
    /// 1. Writable signers (`payer` first, then remaining writable signers sorted canonically)
    /// 2. Read-only signers (sorted canonically)
    /// 3. Writable non-signers (sorted canonically)
    /// 4. Read-only non-signers (sorted canonically)
    pub fn compile(
        instructions: &[Instruction],
        payer: &Pubkey,
        recent_blockhash: [u8; 32],
    ) -> SigwardResult<Self> {
        if instructions.is_empty() {
            return Err(SigwardError::Validation(
                "Solana message must contain at least one instruction".to_string(),
            ));
        }

        // Non-payer account privilege table, deterministically ordered by Pubkey bytes.
        let mut meta_map: BTreeMap<Pubkey, (bool, bool)> = BTreeMap::new();

        for ix in instructions {
            if ix.program_id != *payer {
                meta_map.entry(ix.program_id).or_insert((false, false));
            }
            for acc in &ix.accounts {
                if acc.pubkey == *payer {
                    continue;
                }
                let entry = meta_map.entry(acc.pubkey).or_insert((false, false));
                entry.0 |= acc.is_signer;
                entry.1 |= acc.is_writable;
            }
        }

        let mut writable_signers = vec![*payer];
        let mut readonly_signers = Vec::new();
        let mut writable_non_signers = Vec::new();
        let mut readonly_non_signers = Vec::new();

        for (pubkey, (is_signer, is_writable)) in meta_map {
            match (is_signer, is_writable) {
                (true, true) => writable_signers.push(pubkey),
                (true, false) => readonly_signers.push(pubkey),
                (false, true) => writable_non_signers.push(pubkey),
                (false, false) => readonly_non_signers.push(pubkey),
            }
        }

        let num_required_signatures = writable_signers.len() + readonly_signers.len();
        let total_accounts =
            num_required_signatures + writable_non_signers.len() + readonly_non_signers.len();

        if total_accounts > 256 {
            return Err(SigwardError::Validation(format!(
                "Solana legacy message exceeds 256 account limit ({total_accounts})"
            )));
        }

        let header = MessageHeader {
            num_required_signatures: u8::try_from(num_required_signatures).map_err(|_| {
                SigwardError::Validation("too many required signers for legacy message".to_string())
            })?,
            num_readonly_signed_accounts: u8::try_from(readonly_signers.len()).map_err(|_| {
                SigwardError::Validation("too many readonly signed accounts".to_string())
            })?,
            num_readonly_unsigned_accounts: u8::try_from(readonly_non_signers.len()).map_err(
                |_| SigwardError::Validation("too many readonly unsigned accounts".to_string()),
            )?,
        };

        let mut account_keys = Vec::with_capacity(total_accounts);
        account_keys.extend(writable_signers);
        account_keys.extend(readonly_signers);
        account_keys.extend(writable_non_signers);
        account_keys.extend(readonly_non_signers);

        let index_map: HashMap<Pubkey, u8> = account_keys
            .iter()
            .enumerate()
            .map(|(idx, pk)| (*pk, idx as u8))
            .collect();

        let mut compiled_instructions = Vec::with_capacity(instructions.len());
        for ix in instructions {
            let program_id_index = *index_map.get(&ix.program_id).ok_or_else(|| {
                SigwardError::Internal("compiled program_id missing from account_keys".to_string())
            })?;
            let mut accounts = Vec::with_capacity(ix.accounts.len());
            for acc in &ix.accounts {
                let idx = *index_map.get(&acc.pubkey).ok_or_else(|| {
                    SigwardError::Internal("compiled account missing from account_keys".to_string())
                })?;
                accounts.push(idx);
            }
            compiled_instructions.push(CompiledInstruction {
                program_id_index,
                accounts,
                data: ix.data.clone(),
            });
        }

        Ok(Self {
            header,
            account_keys,
            recent_blockhash,
            instructions: compiled_instructions,
        })
    }

    /// Returns the slice of required signer pubkeys in exact signature-slot order.
    pub fn signer_keys(&self) -> &[Pubkey] {
        let count = usize::from(self.header.num_required_signatures);
        &self.account_keys[..count.min(self.account_keys.len())]
    }

    /// Serializes this legacy `Message` to canonical Solana wire bytes.
    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            3 + 3 + self.account_keys.len() * 32 + 32 + 3 + self.instructions.len() * 16,
        );

        out.push(self.header.num_required_signatures);
        out.push(self.header.num_readonly_signed_accounts);
        out.push(self.header.num_readonly_unsigned_accounts);

        encode_compact_u16(self.account_keys.len() as u16, &mut out);
        for key in &self.account_keys {
            out.extend_from_slice(key.as_bytes());
        }

        out.extend_from_slice(&self.recent_blockhash);

        encode_compact_u16(self.instructions.len() as u16, &mut out);
        for ix in &self.instructions {
            out.push(ix.program_id_index);
            encode_compact_u16(ix.accounts.len() as u16, &mut out);
            out.extend_from_slice(&ix.accounts);
            encode_compact_u16(ix.data.len() as u16, &mut out);
            out.extend_from_slice(&ix.data);
        }

        out
    }

    /// Deserializes canonical Solana legacy `Message` bytes, rejecting trailing data
    /// or malformed header/index invariants.
    pub fn deserialize(bytes: &[u8]) -> SigwardResult<Self> {
        if bytes.len() < 3 {
            return Err(SigwardError::Validation(
                "Solana message shorter than 3-byte header".to_string(),
            ));
        }

        // Legacy messages have bit 7 of byte 0 cleared (bit 7 set indicates versioned v0 message).
        if bytes[0] & 0x80 != 0 {
            return Err(SigwardError::Validation(
                "versioned Solana message prefix not supported by legacy codec".to_string(),
            ));
        }

        let header = MessageHeader {
            num_required_signatures: bytes[0],
            num_readonly_signed_accounts: bytes[1],
            num_readonly_unsigned_accounts: bytes[2],
        };
        let mut cursor = 3usize;

        let (num_keys, consumed) = decode_compact_u16(&bytes[cursor..])?;
        cursor += consumed;
        let num_keys_usize = usize::from(num_keys);

        let keys_byte_len = num_keys_usize
            .checked_mul(32)
            .ok_or_else(|| SigwardError::Validation("account keys length overflow".to_string()))?;
        if cursor + keys_byte_len > bytes.len() {
            return Err(SigwardError::Validation(
                "truncated Solana message account keys".to_string(),
            ));
        }

        let mut account_keys = Vec::with_capacity(num_keys_usize);
        for _ in 0..num_keys_usize {
            let mut key = [0u8; 32];
            key.copy_from_slice(&bytes[cursor..cursor + 32]);
            account_keys.push(Pubkey(key));
            cursor += 32;
        }

        if usize::from(header.num_required_signatures) > account_keys.len() {
            return Err(SigwardError::Validation(
                "num_required_signatures exceeds account_keys length".to_string(),
            ));
        }
        if header.num_readonly_signed_accounts > header.num_required_signatures {
            return Err(SigwardError::Validation(
                "num_readonly_signed_accounts exceeds num_required_signatures".to_string(),
            ));
        }
        let num_unsigned = account_keys.len() - usize::from(header.num_required_signatures);
        if usize::from(header.num_readonly_unsigned_accounts) > num_unsigned {
            return Err(SigwardError::Validation(
                "num_readonly_unsigned_accounts exceeds unsigned account count".to_string(),
            ));
        }

        if cursor + 32 > bytes.len() {
            return Err(SigwardError::Validation(
                "truncated Solana message recent_blockhash".to_string(),
            ));
        }
        let mut recent_blockhash = [0u8; 32];
        recent_blockhash.copy_from_slice(&bytes[cursor..cursor + 32]);
        cursor += 32;

        let (num_ixs, consumed) = decode_compact_u16(&bytes[cursor..])?;
        cursor += consumed;

        let mut instructions = Vec::with_capacity(usize::from(num_ixs));
        for _ in 0..num_ixs {
            if cursor >= bytes.len() {
                return Err(SigwardError::Validation(
                    "truncated Solana compiled instruction program_id_index".to_string(),
                ));
            }
            let program_id_index = bytes[cursor];
            cursor += 1;
            if usize::from(program_id_index) >= account_keys.len() {
                return Err(SigwardError::Validation(format!(
                    "instruction program_id_index {program_id_index} out of bounds"
                )));
            }

            let (acc_len, consumed) = decode_compact_u16(&bytes[cursor..])?;
            cursor += consumed;
            let acc_len_usize = usize::from(acc_len);
            if cursor + acc_len_usize > bytes.len() {
                return Err(SigwardError::Validation(
                    "truncated Solana compiled instruction accounts".to_string(),
                ));
            }
            let accounts = bytes[cursor..cursor + acc_len_usize].to_vec();
            for &idx in &accounts {
                if usize::from(idx) >= account_keys.len() {
                    return Err(SigwardError::Validation(format!(
                        "instruction account index {idx} out of bounds"
                    )));
                }
            }
            cursor += acc_len_usize;

            let (data_len, consumed) = decode_compact_u16(&bytes[cursor..])?;
            cursor += consumed;
            let data_len_usize = usize::from(data_len);
            if cursor + data_len_usize > bytes.len() {
                return Err(SigwardError::Validation(
                    "truncated Solana compiled instruction data".to_string(),
                ));
            }
            let data = bytes[cursor..cursor + data_len_usize].to_vec();
            cursor += data_len_usize;

            instructions.push(CompiledInstruction {
                program_id_index,
                accounts,
                data,
            });
        }

        if cursor != bytes.len() {
            return Err(SigwardError::Validation(format!(
                "trailing {} bytes after Solana message",
                bytes.len() - cursor
            )));
        }

        Ok(Self {
            header,
            account_keys,
            recent_blockhash,
            instructions,
        })
    }
}

// ---------------------------------------------------------------------------
// Standard Solana Instruction Builders
// ---------------------------------------------------------------------------

/// Builds a `SystemProgram::Transfer` instruction (discriminator `2u32 LE` + `lamports u64 LE`).
pub fn system_transfer_instruction(from: &Pubkey, to: &Pubkey, lamports: u64) -> Instruction {
    let mut data = Vec::with_capacity(12);
    data.extend_from_slice(&2u32.to_le_bytes());
    data.extend_from_slice(&lamports.to_le_bytes());

    Instruction {
        program_id: SYSTEM_PROGRAM_ID,
        accounts: vec![
            AccountMeta::writable_signer(*from),
            AccountMeta::writable(*to),
        ],
        data,
    }
}

/// Builds a `ComputeBudgetProgram::SetComputeUnitLimit` instruction
/// (discriminator `2u8` + `units u32 LE`).
pub fn compute_budget_set_limit_instruction(units: u32) -> Instruction {
    let mut data = Vec::with_capacity(5);
    data.push(2u8);
    data.extend_from_slice(&units.to_le_bytes());

    Instruction {
        program_id: compute_budget_program_id(),
        accounts: Vec::new(),
        data,
    }
}

/// Builds a `ComputeBudgetProgram::SetComputeUnitPrice` instruction
/// (discriminator `3u8` + `micro_lamports u64 LE`).
pub fn compute_budget_set_price_instruction(micro_lamports: u64) -> Instruction {
    let mut data = Vec::with_capacity(9);
    data.push(3u8);
    data.extend_from_slice(&micro_lamports.to_le_bytes());

    Instruction {
        program_id: compute_budget_program_id(),
        accounts: Vec::new(),
        data,
    }
}

/// Builds an SPL Token Program `TransferChecked` instruction
/// (discriminator `12u8` + `amount u64 LE` + `decimals u8`).
pub fn spl_transfer_checked_instruction(
    source_ata: &Pubkey,
    mint: &Pubkey,
    destination_ata: &Pubkey,
    authority: &Pubkey,
    amount: u64,
    decimals: u8,
) -> Instruction {
    spl_transfer_checked_instruction_with_program(
        &spl_token_program_id(),
        source_ata,
        mint,
        destination_ata,
        authority,
        amount,
        decimals,
    )
}

/// Builds a `TransferChecked` instruction targeting an explicit token program
/// (SPL Token or Token-2022).
pub fn spl_transfer_checked_instruction_with_program(
    token_program_id: &Pubkey,
    source_ata: &Pubkey,
    mint: &Pubkey,
    destination_ata: &Pubkey,
    authority: &Pubkey,
    amount: u64,
    decimals: u8,
) -> Instruction {
    let mut data = Vec::with_capacity(10);
    data.push(12u8);
    data.extend_from_slice(&amount.to_le_bytes());
    data.push(decimals);

    Instruction {
        program_id: *token_program_id,
        accounts: vec![
            AccountMeta::writable(*source_ata),
            AccountMeta::readonly(*mint),
            AccountMeta::writable(*destination_ata),
            AccountMeta::readonly_signer(*authority),
        ],
        data,
    }
}

/// Builds an Associated Token Account `CreateIdempotent` instruction (discriminator `1u8`),
/// which creates the recipient ATA if missing and succeeds as a no-op if it already exists.
pub fn create_associated_token_account_idempotent_instruction(
    payer: &Pubkey,
    owner: &Pubkey,
    mint: &Pubkey,
) -> SigwardResult<Instruction> {
    let token_program = spl_token_program_id();
    let ata = get_associated_token_address_with_program_id(owner, mint, &token_program)?;

    Ok(Instruction {
        program_id: associated_token_program_id(),
        accounts: vec![
            AccountMeta::writable_signer(*payer),
            AccountMeta::writable(ata),
            AccountMeta::readonly(*owner),
            AccountMeta::readonly(*mint),
            AccountMeta::readonly(SYSTEM_PROGRAM_ID),
            AccountMeta::readonly(token_program),
        ],
        data: vec![1u8],
    })
}

// ---------------------------------------------------------------------------
// Signed Transaction Assembly & Verification
// ---------------------------------------------------------------------------

/// Decoded Solana legacy wire transaction (`compact_u16(num_sigs) || sigs || message`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedTransaction {
    pub signatures: Vec<[u8; 64]>,
    pub message: Message,
    pub message_bytes: Vec<u8>,
}

impl DecodedTransaction {
    /// Returns the Base58 transaction signature (first signature), which serves as Solana's `tx_hash`.
    pub fn tx_hash(&self) -> SigwardResult<String> {
        let first = self
            .signatures
            .first()
            .ok_or_else(|| SigwardError::Validation("transaction has no signatures".to_string()))?;
        Ok(bs58::encode(first).into_string())
    }
}

/// Assembles a canonical Solana wire transaction (`compact_u16(num_sigs) || sig_0..sig_n || message_bytes`),
/// verifying that:
/// - `message_bytes` is a valid canonical Solana legacy `Message`,
/// - `signatures.len() == message.header.num_required_signatures`, and
/// - every signature cryptographically verifies under Ed25519 against its corresponding required signer pubkey.
pub fn assemble_signed_transaction(
    message_bytes: &[u8],
    signatures: &[[u8; 64]],
) -> SigwardResult<Vec<u8>> {
    let message = Message::deserialize(message_bytes)?;
    let expected = usize::from(message.header.num_required_signatures);
    if signatures.len() != expected {
        return Err(SigwardError::SigningFailed(format!(
            "signature count mismatch: got {}, message requires {expected}",
            signatures.len()
        )));
    }
    if expected == 0 {
        return Err(SigwardError::SigningFailed(
            "Solana transaction requires at least 1 signature".to_string(),
        ));
    }

    for (idx, (sig_bytes, signer_pk)) in signatures
        .iter()
        .zip(message.signer_keys().iter())
        .enumerate()
    {
        let vk = VerifyingKey::from_bytes(signer_pk.as_bytes()).map_err(|e| {
            SigwardError::SigningFailed(format!("invalid Ed25519 signer pubkey at slot {idx}: {e}"))
        })?;
        let sig = Signature::from_bytes(sig_bytes);
        vk.verify_strict(message_bytes, &sig).map_err(|e| {
            SigwardError::SigningFailed(format!(
                "Ed25519 signature verification failed for signer slot {idx} ({signer_pk}): {e}"
            ))
        })?;
    }

    let mut out = Vec::with_capacity(3 + signatures.len() * 64 + message_bytes.len());
    encode_compact_u16(signatures.len() as u16, &mut out);
    for sig in signatures {
        out.extend_from_slice(sig);
    }
    out.extend_from_slice(message_bytes);
    Ok(out)
}

/// Parses a serialized Solana legacy wire transaction (`compact_u16(num_sigs) || sigs || message`)
/// and validates its wire framing and header invariants.
pub fn decode_signed_transaction(tx_bytes: &[u8]) -> SigwardResult<DecodedTransaction> {
    let (num_sigs, consumed) = decode_compact_u16(tx_bytes)?;
    let num_sigs_usize = usize::from(num_sigs);
    if num_sigs_usize == 0 {
        return Err(SigwardError::Validation(
            "Solana transaction must contain at least one signature".to_string(),
        ));
    }

    let sigs_end = consumed
        .checked_add(num_sigs_usize.saturating_mul(64))
        .ok_or_else(|| SigwardError::Validation("signature section length overflow".to_string()))?;
    if sigs_end >= tx_bytes.len() {
        return Err(SigwardError::Validation(
            "truncated Solana transaction (missing signatures or message)".to_string(),
        ));
    }

    let mut signatures = Vec::with_capacity(num_sigs_usize);
    let mut offset = consumed;
    for _ in 0..num_sigs_usize {
        let mut sig = [0u8; 64];
        sig.copy_from_slice(&tx_bytes[offset..offset + 64]);
        signatures.push(sig);
        offset += 64;
    }

    let message_bytes = tx_bytes[sigs_end..].to_vec();
    let message = Message::deserialize(&message_bytes)?;

    if usize::from(message.header.num_required_signatures) != signatures.len() {
        return Err(SigwardError::Validation(format!(
            "transaction has {} signatures but message header requires {}",
            signatures.len(),
            message.header.num_required_signatures
        )));
    }

    Ok(DecodedTransaction {
        signatures,
        message,
        message_bytes,
    })
}

/// Parses AND cryptographically verifies all Ed25519 signatures on a serialized Solana transaction.
pub fn verify_signed_transaction(tx_bytes: &[u8]) -> SigwardResult<DecodedTransaction> {
    let decoded = decode_signed_transaction(tx_bytes)?;
    // Re-run verification and exact canonical byte match.
    let reassembled = assemble_signed_transaction(&decoded.message_bytes, &decoded.signatures)?;
    if reassembled != tx_bytes {
        return Err(SigwardError::Validation(
            "non-canonical Solana transaction wire bytes".to_string(),
        ));
    }
    Ok(decoded)
}
