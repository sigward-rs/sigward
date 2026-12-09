//! TON Cell, CellBuilder, Bag-of-Cells (BoC) codec, and Wallet v4r2 message builder.
//!
//! Implements the TON TVM ordinary cell representation hash (SHA-256), standard BoC
//! serialization/deserialization (`0xb5ee9c72` magic + optional CRC32C), and Wallet v4r2
//! internal/external transfer payloads.

use std::collections::HashMap;

use crc::{Crc, CRC_32_ISCSI};
use sha2::{Digest, Sha256};
use sigward_models::{SigwardError, SigwardResult};

use super::address::TonAddress;

const BOC_MAGIC: [u8; 4] = [0xb5, 0xee, 0x9c, 0x72];
const BOC_CRC32C: Crc<u32> = Crc::<u32>::new(&CRC_32_ISCSI);

/// Maximum bit capacity of a single TON TVM cell.
pub const MAX_CELL_BITS: usize = 1023;
/// Maximum child references of a single TON TVM cell.
pub const MAX_CELL_REFS: usize = 4;
/// Standard TON Wallet v4r2 default subwallet ID (`0x29a9a317`).
pub const DEFAULT_SUBWALLET_ID: u32 = 698_983_191;
/// Standard send mode: pay transfer fees separately (1) + ignore action errors (2).
pub const SEND_MODE_PAY_FEES_SEPARATELY_IGNORE_ERRORS: u8 = 3;
/// Carry-all remaining wallet balance send mode (for full-balance sweeps).
pub const SEND_MODE_CARRY_ALL_REMAINING_BALANCE: u8 = 128;

/// Immutable TON TVM ordinary cell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cell {
    /// Bit buffer stored MSB-first; unused trailing bits in the last byte are zeroed.
    data: Vec<u8>,
    /// Exact number of significant bits (`0..=1023`).
    bit_len: usize,
    /// Up to 4 child cell references.
    refs: Vec<Cell>,
}

impl Cell {
    /// Returns the number of bits stored in this cell.
    pub fn bit_len(&self) -> usize {
        self.bit_len
    }

    /// Returns the underlying MSB-first bit buffer.
    pub fn raw_bytes(&self) -> &[u8] {
        &self.data
    }

    /// Returns the child cell references.
    pub fn refs(&self) -> &[Cell] {
        &self.refs
    }

    /// Returns the cell tree depth (`0` for leaf cells, `1 + max(ref.depth)` otherwise).
    pub fn depth(&self) -> u16 {
        self.refs
            .iter()
            .map(|r| r.depth().saturating_add(1))
            .max()
            .unwrap_or(0)
    }

    /// Descriptor byte `d1` for an ordinary cell (`refs_count`).
    fn d1(&self) -> u8 {
        self.refs.len() as u8
    }

    /// Descriptor byte `d2 = floor(bit_len / 8) + ceil(bit_len / 8)`.
    fn d2(&self) -> u8 {
        ((self.bit_len / 8) + self.bit_len.div_ceil(8)) as u8
    }

    /// Returns cell data bytes with the TVM completion tag (`10...0`) appended when `bit_len % 8 != 0`.
    fn augmented_data(&self) -> Vec<u8> {
        let byte_len = self.bit_len.div_ceil(8);
        let mut out = Vec::with_capacity(byte_len);
        out.extend_from_slice(&self.data[..byte_len]);
        let rem = self.bit_len % 8;
        if rem != 0 {
            let last = out.last_mut().expect("non-empty when rem != 0");
            // Mask off any trailing bits beyond `rem`, then set the completion bit at position `rem`.
            let mask = !((1u8 << (8 - rem)) - 1);
            *last = (*last & mask) | (1u8 << (7 - rem));
        }
        out
    }

    /// Computes the exact TON TVM representation hash (`SHA-256`) of this cell.
    ///
    /// For Wallet v4r2 signing bodies, this 32-byte hash is the exact message signed with Ed25519.
    pub fn hash(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update([self.d1(), self.d2()]);
        hasher.update(self.augmented_data());

        for r in &self.refs {
            hasher.update(r.depth().to_be_bytes());
        }
        for r in &self.refs {
            hasher.update(r.hash());
        }

        let digest = hasher.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        out
    }

    /// Serializes this cell tree into standard TON Bag-of-Cells (BoC) bytes (`0xb5ee9c72`).
    pub fn to_boc(&self, has_idx: bool, has_crc32c: bool) -> Vec<u8> {
        // Post-order DFS then reverse produces a valid topological ordering with root at index 0
        // and every child at a strictly greater index than its parent, deduplicated by cell hash.
        let mut post_order: Vec<Cell> = Vec::new();
        let mut visited: HashMap<[u8; 32], ()> = HashMap::new();
        collect_post_order(self, &mut visited, &mut post_order);
        post_order.reverse();

        let mut index_by_hash: HashMap<[u8; 32], usize> = HashMap::with_capacity(post_order.len());
        for (idx, cell) in post_order.iter().enumerate() {
            index_by_hash.insert(cell.hash(), idx);
        }

        let cells_count = post_order.len();
        let size_bytes = min_bytes_for(cells_count);

        let mut serialized_cells: Vec<Vec<u8>> = Vec::with_capacity(cells_count);
        let mut offsets: Vec<usize> = Vec::with_capacity(cells_count);
        let mut total_cells_size: usize = 0;

        for cell in &post_order {
            let aug = cell.augmented_data();
            let mut buf = Vec::with_capacity(2 + aug.len() + cell.refs.len() * size_bytes);
            buf.push(cell.d1());
            buf.push(cell.d2());
            buf.extend_from_slice(&aug);
            for r in &cell.refs {
                let ref_idx = *index_by_hash
                    .get(&r.hash())
                    .expect("referenced cell must be indexed");
                write_be_uint(&mut buf, ref_idx as u64, size_bytes);
            }
            total_cells_size += buf.len();
            offsets.push(total_cells_size);
            serialized_cells.push(buf);
        }

        let off_bytes = min_bytes_for(total_cells_size);
        let flags_byte = ((has_idx as u8) << 7) | ((has_crc32c as u8) << 6) | (size_bytes as u8);

        let mut out = Vec::with_capacity(16 + total_cells_size);
        out.extend_from_slice(&BOC_MAGIC);
        out.push(flags_byte);
        out.push(off_bytes as u8);
        write_be_uint(&mut out, cells_count as u64, size_bytes);
        write_be_uint(&mut out, 1, size_bytes); // roots_count = 1
        write_be_uint(&mut out, 0, size_bytes); // absent = 0
        write_be_uint(&mut out, total_cells_size as u64, off_bytes);
        write_be_uint(&mut out, 0, size_bytes); // root index = 0

        if has_idx {
            for off in offsets {
                write_be_uint(&mut out, off as u64, off_bytes);
            }
        }

        for buf in serialized_cells {
            out.extend_from_slice(&buf);
        }

        if has_crc32c {
            let crc = BOC_CRC32C.checksum(&out);
            out.extend_from_slice(&crc.to_le_bytes());
        }

        out
    }

    /// Deserializes a standard TON Bag-of-Cells (BoC) into its root [`Cell`].
    pub fn from_boc(bytes: &[u8]) -> SigwardResult<Self> {
        if bytes.len() < 10 {
            return Err(SigwardError::Validation(
                "BoC payload too short".to_string(),
            ));
        }
        if bytes[0..4] != BOC_MAGIC {
            return Err(SigwardError::Validation(
                "invalid BoC magic header (expected 0xb5ee9c72)".to_string(),
            ));
        }

        let flags = bytes[4];
        let has_idx = (flags & 0x80) != 0;
        let has_crc32c = (flags & 0x40) != 0;
        let has_cache_bits = (flags & 0x20) != 0;
        if has_cache_bits {
            return Err(SigwardError::Validation(
                "BoC cache bits are not supported".to_string(),
            ));
        }
        let size_bytes = (flags & 0x07) as usize;
        let off_bytes = bytes[5] as usize;
        if !(1..=4).contains(&size_bytes) || !(1..=8).contains(&off_bytes) {
            return Err(SigwardError::Validation(format!(
                "invalid BoC size_bytes={size_bytes} or off_bytes={off_bytes}"
            )));
        }

        let payload = if has_crc32c {
            if bytes.len() < 14 {
                return Err(SigwardError::Validation(
                    "BoC payload too short for CRC32C".to_string(),
                ));
            }
            let body_end = bytes.len() - 4;
            let expected = BOC_CRC32C.checksum(&bytes[..body_end]);
            let actual = u32::from_le_bytes(
                bytes[body_end..]
                    .try_into()
                    .map_err(|_| SigwardError::Validation("invalid CRC32C slice".to_string()))?,
            );
            if expected != actual {
                return Err(SigwardError::Validation(format!(
                    "BoC CRC32C mismatch (expected 0x{expected:08x}, got 0x{actual:08x})"
                )));
            }
            &bytes[..body_end]
        } else {
            bytes
        };

        let mut pos = 6;
        let cells_count = read_be_uint(payload, &mut pos, size_bytes)? as usize;
        let roots_count = read_be_uint(payload, &mut pos, size_bytes)? as usize;
        let absent = read_be_uint(payload, &mut pos, size_bytes)? as usize;
        let tot_cells_size = read_be_uint(payload, &mut pos, off_bytes)? as usize;

        if cells_count == 0 || roots_count == 0 || absent != 0 {
            return Err(SigwardError::Validation(format!(
                "unsupported BoC header: cells={cells_count}, roots={roots_count}, absent={absent}"
            )));
        }

        let mut root_indices = Vec::with_capacity(roots_count);
        for _ in 0..roots_count {
            root_indices.push(read_be_uint(payload, &mut pos, size_bytes)? as usize);
        }

        if has_idx {
            let idx_bytes = cells_count
                .checked_mul(off_bytes)
                .ok_or_else(|| SigwardError::Validation("BoC index size overflow".to_string()))?;
            if pos + idx_bytes > payload.len() {
                return Err(SigwardError::Validation("truncated BoC index".to_string()));
            }
            pos += idx_bytes;
        }

        if pos + tot_cells_size > payload.len() {
            return Err(SigwardError::Validation(
                "truncated BoC cells section".to_string(),
            ));
        }

        let cells_slice = &payload[pos..pos + tot_cells_size];
        let mut cpos = 0;

        struct RawCell {
            data: Vec<u8>,
            bit_len: usize,
            ref_indices: Vec<usize>,
        }

        let mut raw_cells = Vec::with_capacity(cells_count);
        for _ in 0..cells_count {
            if cpos + 2 > cells_slice.len() {
                return Err(SigwardError::Validation(
                    "truncated cell descriptor in BoC".to_string(),
                ));
            }
            let d1 = cells_slice[cpos];
            let d2 = cells_slice[cpos + 1];
            cpos += 2;

            let refs_cnt = (d1 & 0x07) as usize;
            let is_exotic = (d1 & 0x08) != 0;
            let has_hashes = (d1 & 0x10) != 0;
            if is_exotic || has_hashes || refs_cnt > MAX_CELL_REFS {
                return Err(SigwardError::Validation(format!(
                    "unsupported cell descriptor d1=0x{d1:02x}"
                )));
            }

            let data_bytes_len = ((d2 >> 1) + (d2 & 1)) as usize;
            let has_completion_tag = (d2 & 1) != 0;
            if cpos + data_bytes_len > cells_slice.len() {
                return Err(SigwardError::Validation(
                    "truncated cell data in BoC".to_string(),
                ));
            }
            let mut data = cells_slice[cpos..cpos + data_bytes_len].to_vec();
            cpos += data_bytes_len;

            let bit_len = if has_completion_tag {
                let last = *data.last().ok_or_else(|| {
                    SigwardError::Validation("completion tag on empty cell data".to_string())
                })?;
                if last == 0 {
                    return Err(SigwardError::Validation(
                        "invalid cell completion tag byte 0x00".to_string(),
                    ));
                }
                let trailing_zeros = last.trailing_zeros() as usize;
                // Clear the completion tag bit itself so stored buffer stays zero-padded.
                let tag_bit = 1u8 << trailing_zeros;
                if let Some(b) = data.last_mut() {
                    *b &= !tag_bit;
                }
                data_bytes_len * 8 - (trailing_zeros + 1)
            } else {
                data_bytes_len * 8
            };

            let mut ref_indices = Vec::with_capacity(refs_cnt);
            for _ in 0..refs_cnt {
                let ridx = read_be_uint(cells_slice, &mut cpos, size_bytes)? as usize;
                if ridx >= cells_count {
                    return Err(SigwardError::Validation(
                        "BoC cell ref index out of bounds".to_string(),
                    ));
                }
                ref_indices.push(ridx);
            }

            raw_cells.push(RawCell {
                data,
                bit_len,
                ref_indices,
            });
        }

        // Reconstruct bottom-up (reverse topological order).
        let mut built: Vec<Option<Cell>> = vec![None; cells_count];
        for idx in (0..cells_count).rev() {
            let rc = &raw_cells[idx];
            let mut refs = Vec::with_capacity(rc.ref_indices.len());
            for &ridx in &rc.ref_indices {
                if ridx <= idx {
                    return Err(SigwardError::Validation(
                        "cyclic or non-topological BoC cell reference".to_string(),
                    ));
                }
                let child = built[ridx]
                    .as_ref()
                    .ok_or_else(|| SigwardError::Validation("missing BoC child cell".to_string()))?
                    .clone();
                refs.push(child);
            }
            built[idx] = Some(Cell {
                data: rc.data.clone(),
                bit_len: rc.bit_len,
                refs,
            });
        }

        let root_idx = root_indices[0];
        built
            .get(root_idx)
            .and_then(|c| c.clone())
            .ok_or_else(|| SigwardError::Validation("BoC root cell missing".to_string()))
    }
}

/// Bit-level builder for constructing TON TVM cells.
#[derive(Debug, Default, Clone)]
pub struct CellBuilder {
    data: Vec<u8>,
    bit_len: usize,
    refs: Vec<Cell>,
}

impl CellBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn bit_len(&self) -> usize {
        self.bit_len
    }

    pub fn remaining_bits(&self) -> usize {
        MAX_CELL_BITS.saturating_sub(self.bit_len)
    }

    /// Appends a single bit (MSB-first).
    pub fn store_bit(&mut self, bit: bool) -> SigwardResult<&mut Self> {
        if self.bit_len >= MAX_CELL_BITS {
            return Err(SigwardError::Validation(
                "TON cell bit capacity (1023) exceeded".to_string(),
            ));
        }
        let byte_idx = self.bit_len / 8;
        let bit_pos = 7 - (self.bit_len % 8);
        if byte_idx >= self.data.len() {
            self.data.push(0);
        }
        if bit {
            self.data[byte_idx] |= 1u8 << bit_pos;
        }
        self.bit_len += 1;
        Ok(self)
    }

    /// Appends an unsigned integer using `bits` bits (MSB-first, `bits <= 128`).
    pub fn store_uint(&mut self, value: u128, bits: usize) -> SigwardResult<&mut Self> {
        if bits > 128 {
            return Err(SigwardError::Validation(
                "store_uint supports at most 128 bits".to_string(),
            ));
        }
        if self.bit_len + bits > MAX_CELL_BITS {
            return Err(SigwardError::Validation(
                "TON cell bit capacity (1023) exceeded".to_string(),
            ));
        }
        if bits < 128 && (value >> bits) != 0 {
            return Err(SigwardError::Validation(format!(
                "value {value} does not fit in {bits} unsigned bits"
            )));
        }
        for i in (0..bits).rev() {
            self.store_bit(((value >> i) & 1) != 0)?;
        }
        Ok(self)
    }

    /// Appends a slice of raw bytes (`bytes.len() * 8` bits).
    pub fn store_bytes(&mut self, bytes: &[u8]) -> SigwardResult<&mut Self> {
        if self.bit_len + bytes.len() * 8 > MAX_CELL_BITS {
            return Err(SigwardError::Validation(
                "TON cell bit capacity (1023) exceeded".to_string(),
            ));
        }
        if self.bit_len.is_multiple_of(8) {
            self.data.extend_from_slice(bytes);
            self.bit_len += bytes.len() * 8;
        } else {
            for &b in bytes {
                self.store_uint(u128::from(b), 8)?;
            }
        }
        Ok(self)
    }

    /// Appends all bits (and optionally refs) from an existing [`Cell`].
    pub fn store_cell_bits(&mut self, cell: &Cell) -> SigwardResult<&mut Self> {
        if self.bit_len + cell.bit_len > MAX_CELL_BITS {
            return Err(SigwardError::Validation(
                "TON cell bit capacity (1023) exceeded".to_string(),
            ));
        }
        for i in 0..cell.bit_len {
            let byte = cell.data[i / 8];
            let bit = ((byte >> (7 - (i % 8))) & 1) != 0;
            self.store_bit(bit)?;
        }
        Ok(self)
    }

    /// Appends a TL-B `Coins` (`VarUInteger 16`) amount in nanotons.
    pub fn store_coins(&mut self, nanotons: u128) -> SigwardResult<&mut Self> {
        if nanotons == 0 {
            return self.store_uint(0, 4);
        }
        let be = nanotons.to_be_bytes();
        let first_nonzero = be.iter().position(|&b| b != 0).unwrap_or(be.len());
        let significant = &be[first_nonzero..];
        if significant.len() > 15 {
            return Err(SigwardError::Validation(
                "TON Coins value exceeds VarUInteger 16 capacity".to_string(),
            ));
        }
        self.store_uint(significant.len() as u128, 4)?;
        self.store_bytes(significant)?;
        Ok(self)
    }

    /// Appends TL-B `addr_none$00`.
    pub fn store_addr_none(&mut self) -> SigwardResult<&mut Self> {
        self.store_uint(0, 2)
    }

    /// Appends TL-B `addr_std$10 anycast:(Maybe Anycast)=0 workchain_id:int8 address:bits256`.
    pub fn store_address(&mut self, addr: &TonAddress) -> SigwardResult<&mut Self> {
        self.store_uint(0b10, 2)?; // addr_std
        self.store_bit(false)?; // no anycast
        self.store_uint(u128::from(addr.workchain as u8), 8)?;
        self.store_bytes(&addr.hash)?;
        Ok(self)
    }

    /// Appends a child reference cell (max 4 per cell).
    pub fn store_ref(&mut self, cell: Cell) -> SigwardResult<&mut Self> {
        if self.refs.len() >= MAX_CELL_REFS {
            return Err(SigwardError::Validation(
                "TON cell reference limit (4) exceeded".to_string(),
            ));
        }
        self.refs.push(cell);
        Ok(self)
    }

    /// Finalizes the builder into an immutable [`Cell`].
    pub fn finalize(self) -> Cell {
        Cell {
            data: self.data,
            bit_len: self.bit_len,
            refs: self.refs,
        }
    }
}

/// Builds a standard TON text comment cell (`op = 0x00000000` + UTF-8 bytes, snake-chained if long).
pub fn build_text_comment_cell(comment: &str) -> SigwardResult<Cell> {
    let bytes = comment.as_bytes();
    // First cell holds 4-byte opcode + up to 123 bytes (1016 bits <= 1023).
    const FIRST_CHUNK: usize = 123;
    const NEXT_CHUNK: usize = 127;

    fn build_tail(remaining: &[u8]) -> SigwardResult<Cell> {
        let mut b = CellBuilder::new();
        if remaining.len() <= NEXT_CHUNK {
            b.store_bytes(remaining)?;
        } else {
            b.store_bytes(&remaining[..NEXT_CHUNK])?;
            b.store_ref(build_tail(&remaining[NEXT_CHUNK..])?)?;
        }
        Ok(b.finalize())
    }

    let mut root = CellBuilder::new();
    root.store_uint(0, 32)?; // text comment opcode 0x00000000
    if bytes.len() <= FIRST_CHUNK {
        root.store_bytes(bytes)?;
    } else {
        root.store_bytes(&bytes[..FIRST_CHUNK])?;
        root.store_ref(build_tail(&bytes[FIRST_CHUNK..])?)?;
    }
    Ok(root.finalize())
}

/// Builds a TON internal transfer message cell (`int_msg_info$0`) with optional text comment.
pub fn build_internal_transfer_message(
    dest: &TonAddress,
    amount_nanotons: u128,
    bounce: bool,
    memo_tag: Option<&str>,
) -> SigwardResult<Cell> {
    let mut b = CellBuilder::new();
    // CommonMsgInfo::int_msg_info$0
    b.store_bit(false)?; // 0 = int_msg_info
    b.store_bit(true)?; // ihr_disabled = 1
    b.store_bit(bounce)?; // bounce
    b.store_bit(false)?; // bounced = 0
    b.store_addr_none()?; // src = addr_none (filled by validator)
    b.store_address(dest)?; // dest = addr_std
    b.store_coins(amount_nanotons)?; // value: CurrencyCollection.grams
    b.store_bit(false)?; // extra currencies = empty
    b.store_coins(0)?; // ihr_fee = 0
    b.store_coins(0)?; // fwd_fee = 0
    b.store_uint(0, 64)?; // created_lt = 0
    b.store_uint(0, 32)?; // created_at = 0
                          // init:(Maybe (Either StateInit ^StateInit)) = nothing
    b.store_bit(false)?;

    // body:(Either X ^X)
    match memo_tag.map(str::trim).filter(|s| !s.is_empty()) {
        Some(comment) => {
            let comment_cell = build_text_comment_cell(comment)?;
            b.store_bit(true)?; // body stored in ref
            b.store_ref(comment_cell)?;
        }
        None => {
            b.store_bit(false)?; // empty inline body
        }
    }

    Ok(b.finalize())
}

/// Builds the Wallet v4r2 unsigned signing body cell.
///
/// Layout: `subwallet_id:u32 | valid_until:u32 | seqno:u32 | op:u8(0) | send_mode:u8 | ^internal_msg`.
pub fn build_wallet_v4r2_signing_body(
    subwallet_id: u32,
    valid_until: u32,
    seqno: u32,
    send_mode: u8,
    internal_msg: Cell,
) -> SigwardResult<Cell> {
    let mut b = CellBuilder::new();
    b.store_uint(u128::from(subwallet_id), 32)?;
    b.store_uint(u128::from(valid_until), 32)?;
    b.store_uint(u128::from(seqno), 32)?;
    b.store_uint(0, 8)?; // Wallet v4r2 op = 0 (simple send)
    b.store_uint(u128::from(send_mode), 8)?;
    b.store_ref(internal_msg)?;
    Ok(b.finalize())
}

/// Wraps a Wallet v4r2 signing body and 64-byte Ed25519 signature into an external-in message Cell
/// ready for BoC serialization and broadcast via Toncenter `sendBoc`.
pub fn build_signed_external_message(
    wallet_address: &TonAddress,
    signature: &[u8; 64],
    signing_body: &Cell,
) -> SigwardResult<Cell> {
    let mut signed_body = CellBuilder::new();
    signed_body.store_bytes(signature)?;
    signed_body.store_cell_bits(signing_body)?;
    for r in signing_body.refs() {
        signed_body.store_ref(r.clone())?;
    }

    let mut ext = CellBuilder::new();
    ext.store_uint(0b10, 2)?; // ext_in_msg_info$10
    ext.store_addr_none()?; // src = addr_none
    ext.store_address(wallet_address)?; // dest = wallet contract
    ext.store_coins(0)?; // import_fee = 0
    ext.store_bit(false)?; // init = nothing
    ext.store_bit(true)?; // body in ref
    ext.store_ref(signed_body.finalize())?;
    Ok(ext.finalize())
}

fn collect_post_order(cell: &Cell, visited: &mut HashMap<[u8; 32], ()>, out: &mut Vec<Cell>) {
    let h = cell.hash();
    if visited.contains_key(&h) {
        return;
    }
    visited.insert(h, ());
    for r in &cell.refs {
        collect_post_order(r, visited, out);
    }
    out.push(cell.clone());
}

fn min_bytes_for(value: usize) -> usize {
    if value == 0 {
        return 1;
    }
    let bits = (usize::BITS - value.leading_zeros()) as usize;
    bits.div_ceil(8).max(1)
}

fn write_be_uint(out: &mut Vec<u8>, val: u64, byte_len: usize) {
    let be = val.to_be_bytes();
    out.extend_from_slice(&be[8 - byte_len..]);
}

fn read_be_uint(data: &[u8], pos: &mut usize, byte_len: usize) -> SigwardResult<u64> {
    if *pos + byte_len > data.len() {
        return Err(SigwardError::Validation(
            "unexpected EOF while decoding BoC integer".to_string(),
        ));
    }
    let mut val = 0u64;
    for &b in &data[*pos..*pos + byte_len] {
        val = (val << 8) | u64::from(b);
    }
    *pos += byte_len;
    Ok(val)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_cell_matches_known_ton_tvm_hash_and_boc() {
        // Canonical TON TVM empty cell: d1=0x00, d2=0x00, data=[] -> SHA256([0x00, 0x00])
        let empty = CellBuilder::new().finalize();
        let expected_hash = hex::encode(Sha256::digest([0x00, 0x00]));
        assert_eq!(
            hex::encode(empty.hash()),
            expected_hash,
            "empty cell hash must equal SHA256(0x0000)"
        );
        // Known constant in TON: 96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7
        assert_eq!(
            hex::encode(empty.hash()),
            "96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7"
        );

        let boc = empty.to_boc(false, true);
        let decoded = Cell::from_boc(&boc).expect("BoC roundtrip should succeed");
        assert_eq!(decoded, empty);
        assert_eq!(decoded.hash(), empty.hash());
    }

    #[test]
    fn cell_completion_tag_and_nested_refs_hash_and_boc_roundtrip() {
        // Non-byte-aligned cell: 3 bits `101` -> d1=0, d2=1, augmented byte = 0b1011_0000 = 0xb0
        let mut child_b = CellBuilder::new();
        child_b.store_uint(0b101, 3).unwrap();
        let child = child_b.finalize();
        assert_eq!(child.d1(), 0);
        assert_eq!(child.d2(), 1);
        assert_eq!(child.augmented_data(), vec![0xb0]);
        assert_eq!(child.hash(), {
            let d = Sha256::digest([0x00, 0x01, 0xb0]);
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&d);
            arr
        });

        let mut root_b = CellBuilder::new();
        root_b.store_uint(0xdead_beef, 32).unwrap();
        root_b.store_ref(child.clone()).unwrap();
        let root = root_b.finalize();
        assert_eq!(root.depth(), 1);

        let boc = root.to_boc(true, true);
        let decoded = Cell::from_boc(&boc).unwrap();
        assert_eq!(decoded, root);
        assert_eq!(decoded.hash(), root.hash());
    }

    #[test]
    fn wallet_v4r2_signing_body_and_external_message_roundtrip() {
        let dest = TonAddress::parse("EQCD39VS5jcptHL8vMjEXrzGaRcCVYto7HUn4bpAOg8xqB2N").unwrap();
        let wallet = TonAddress::parse("UQCD39VS5jcptHL8vMjEXrzGaRcCVYto7HUn4bpAOg8xqEBI").unwrap();

        let internal =
            build_internal_transfer_message(&dest, 1_500_000_000, false, Some("deposit-42"))
                .unwrap();
        assert_eq!(internal.refs().len(), 1);
        assert_eq!(internal.depth(), 1);

        let body = build_wallet_v4r2_signing_body(
            DEFAULT_SUBWALLET_ID,
            1_700_000_300,
            7,
            SEND_MODE_PAY_FEES_SEPARATELY_IGNORE_ERRORS,
            internal,
        )
        .unwrap();
        // 32 + 32 + 32 + 8 + 8 = 112 bits
        assert_eq!(body.bit_len(), 112);
        assert_eq!(body.refs().len(), 1);

        // Deterministic hash & BoC round-trip
        let boc = body.to_boc(false, true);
        let parsed = Cell::from_boc(&boc).unwrap();
        assert_eq!(parsed.hash(), body.hash());

        // Wrap with dummy 64-byte Ed25519 signature into external-in message
        let sig = [0x42u8; 64];
        let ext = build_signed_external_message(&wallet, &sig, &parsed).unwrap();
        assert_eq!(ext.refs().len(), 1);
        assert_eq!(ext.refs()[0].bit_len(), 512 + 112);

        let ext_boc = ext.to_boc(false, true);
        let ext_parsed = Cell::from_boc(&ext_boc).unwrap();
        assert_eq!(ext_parsed.hash(), ext.hash());
    }

    #[test]
    fn boc_rejects_tampered_crc32c() {
        let empty = CellBuilder::new().finalize();
        let mut boc = empty.to_boc(false, true);
        let last = boc.len() - 1;
        boc[last] ^= 0xff;
        assert!(Cell::from_boc(&boc).is_err());
    }

    #[test]
    fn long_text_comment_chains_into_child_ref_and_roundtrips_boc() {
        let long_comment = "A".repeat(200);
        let comment_cell = build_text_comment_cell(&long_comment).unwrap();
        assert_eq!(comment_cell.refs().len(), 1);
        assert_eq!(comment_cell.depth(), 1);
        let boc = comment_cell.to_boc(false, true);
        let decoded = Cell::from_boc(&boc).unwrap();
        assert_eq!(decoded, comment_cell);
        assert_eq!(decoded.hash(), comment_cell.hash());
    }
}
