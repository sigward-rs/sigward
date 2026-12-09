//! Canonical XRPL binary serializer for `Payment` transactions and signing preimage (`STX\0`).
//!
//! Fields are emitted in strict canonical `(type_code, field_code)` order per the XRPL
//! binary serialization specification:
//! 1. `TransactionType` (`UInt16`, type=1, field=2 -> `0x12`) = `0` (`Payment`)
//! 2. `Flags` (`UInt32`, type=2, field=2 -> `0x22`)
//! 3. `Sequence` (`UInt32`, type=2, field=4 -> `0x24`)
//! 4. `DestinationTag` (`UInt32`, type=2, field=14 -> `0x2E`) *(optional)*
//! 5. `LastLedgerSequence` (`UInt32`, type=2, field=27 -> `0x20 0x1B`) *(optional)*
//! 6. `Amount` (`Amount`, type=6, field=1 -> `0x61`) *(native XRP drops)*
//! 7. `Fee` (`Amount`, type=6, field=8 -> `0x68`) *(native XRP drops)*
//! 8. `SigningPubKey` (`Blob`, type=7, field=3 -> `0x73`)
//! 9. `TxnSignature` (`Blob`, type=7, field=4 -> `0x74`) *(signed blob only; omitted from signing preimage)*
//! 10. `Account` (`AccountID`, type=8, field=1 -> `0x81`)
//! 11. `Destination` (`AccountID`, type=8, field=3 -> `0x83`)

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use sigward_models::{SigwardError, SigwardResult};

use super::address::decode_classic_address;

/// XRPL single-signature signing hash prefix (`STX\0`).
pub const HASH_PREFIX_TX_SIGN: [u8; 4] = [0x53, 0x54, 0x58, 0x00];
/// XRPL signed transaction ID hash prefix (`TXN\0`).
pub const HASH_PREFIX_TRANSACTION_ID: [u8; 4] = [0x54, 0x58, 0x4E, 0x00];
/// Canonical signature flag (`tfFullyCanonicalSig`).
pub const TF_FULLY_CANONICAL_SIG: u32 = 0x8000_0000;
/// Partial payment flag (`tfPartialPayment`).
pub const TF_PARTIAL_PAYMENT: u32 = 0x0002_0000;
/// Maximum representable native XRP amount in drops (`100_000_000_000 * 1_000_000`).
pub const MAX_XRP_DROPS: u64 = 100_000_000_000_000_000;
/// Bit 62 set on positive native XRP drop amounts.
const XRP_POSITIVE_FLAG: u64 = 0x4000_0000_0000_0000;

/// TransactionType code for `Payment`.
const TX_TYPE_PAYMENT: u16 = 0;

// XRPL type & field codes
const TYPE_UINT16: u8 = 1;
const TYPE_UINT32: u8 = 2;
const TYPE_AMOUNT: u8 = 6;
const TYPE_BLOB: u8 = 7;
const TYPE_ACCOUNT_ID: u8 = 8;

const FIELD_TRANSACTION_TYPE: u8 = 2;
const FIELD_FLAGS: u8 = 2;
const FIELD_SEQUENCE: u8 = 4;
const FIELD_DESTINATION_TAG: u8 = 14;
const FIELD_LAST_LEDGER_SEQUENCE: u8 = 27;
const FIELD_AMOUNT: u8 = 1;
const FIELD_FEE: u8 = 8;
const FIELD_SIGNING_PUB_KEY: u8 = 3;
const FIELD_TXN_SIGNATURE: u8 = 4;
const FIELD_ACCOUNT: u8 = 1;
const FIELD_DESTINATION: u8 = 3;

/// Structured XRPL native XRP `Payment` transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XrplPaymentTx {
    pub account: String,
    pub destination: String,
    pub amount_drops: u64,
    pub fee_drops: u64,
    pub sequence: u32,
    pub flags: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination_tag: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_ledger_sequence: Option<u32>,
    #[serde(default)]
    pub signing_pub_key: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub txn_signature: Option<Vec<u8>>,
}

impl XrplPaymentTx {
    /// Serializes canonical XRPL binary fields WITHOUT `TxnSignature` (for signing).
    pub fn encode_unsigned_blob(&self) -> SigwardResult<Vec<u8>> {
        self.encode_internal(false)
    }

    /// Serializes the exact signing preimage: `0x53545800` (`STX\0`) || canonical unsigned binary.
    pub fn encode_signing_preimage(&self) -> SigwardResult<Vec<u8>> {
        let unsigned = self.encode_unsigned_blob()?;
        let mut out = Vec::with_capacity(4 + unsigned.len());
        out.extend_from_slice(&HASH_PREFIX_TX_SIGN);
        out.extend_from_slice(&unsigned);
        Ok(out)
    }

    /// Computes the 32-byte `SHA512Half` signing digest (`SHA512Half(STX\0 || unsigned_blob)`).
    pub fn signing_hash(&self) -> SigwardResult<[u8; 32]> {
        let preimage = self.encode_signing_preimage()?;
        Ok(sha512_half(&preimage))
    }

    /// Serializes canonical XRPL binary fields WITH `TxnSignature` (ready for `submit`).
    pub fn encode_signed_blob(&self) -> SigwardResult<Vec<u8>> {
        if self.signing_pub_key.is_empty() {
            return Err(SigwardError::Validation(
                "signed XRPL Payment requires non-empty SigningPubKey".to_string(),
            ));
        }
        if self.txn_signature.as_ref().is_none_or(|s| s.is_empty()) {
            return Err(SigwardError::Validation(
                "signed XRPL Payment requires non-empty TxnSignature".to_string(),
            ));
        }
        self.encode_internal(true)
    }

    /// Produces the canonical XRPL JSON representation (`tx_json`).
    pub fn to_tx_json(&self) -> serde_json::Value {
        let mut obj = serde_json::Map::new();
        obj.insert("TransactionType".to_string(), serde_json::json!("Payment"));
        obj.insert("Account".to_string(), serde_json::json!(self.account));
        obj.insert(
            "Destination".to_string(),
            serde_json::json!(self.destination),
        );
        obj.insert(
            "Amount".to_string(),
            serde_json::json!(self.amount_drops.to_string()),
        );
        obj.insert(
            "Fee".to_string(),
            serde_json::json!(self.fee_drops.to_string()),
        );
        obj.insert("Sequence".to_string(), serde_json::json!(self.sequence));
        obj.insert("Flags".to_string(), serde_json::json!(self.flags));
        if let Some(tag) = self.destination_tag {
            obj.insert("DestinationTag".to_string(), serde_json::json!(tag));
        }
        if let Some(lls) = self.last_ledger_sequence {
            obj.insert("LastLedgerSequence".to_string(), serde_json::json!(lls));
        }
        obj.insert(
            "SigningPubKey".to_string(),
            serde_json::json!(hex::encode_upper(&self.signing_pub_key)),
        );
        if let Some(sig) = &self.txn_signature {
            obj.insert(
                "TxnSignature".to_string(),
                serde_json::json!(hex::encode_upper(sig)),
            );
        }
        serde_json::Value::Object(obj)
    }

    fn encode_internal(&self, include_signature: bool) -> SigwardResult<Vec<u8>> {
        let account_id = decode_classic_address(&self.account)?;
        let dest_id = decode_classic_address(&self.destination)?;
        validate_xrp_drops(self.amount_drops, "Amount")?;
        validate_xrp_drops(self.fee_drops, "Fee")?;

        let mut out = Vec::with_capacity(160);

        // 1. TransactionType (1, 2) = 0 (Payment)
        encode_field_id(&mut out, TYPE_UINT16, FIELD_TRANSACTION_TYPE);
        out.extend_from_slice(&TX_TYPE_PAYMENT.to_be_bytes());

        // 2. Flags (2, 2)
        encode_field_id(&mut out, TYPE_UINT32, FIELD_FLAGS);
        out.extend_from_slice(&self.flags.to_be_bytes());

        // 3. Sequence (2, 4)
        encode_field_id(&mut out, TYPE_UINT32, FIELD_SEQUENCE);
        out.extend_from_slice(&self.sequence.to_be_bytes());

        // 4. DestinationTag (2, 14) [optional]
        if let Some(tag) = self.destination_tag {
            encode_field_id(&mut out, TYPE_UINT32, FIELD_DESTINATION_TAG);
            out.extend_from_slice(&tag.to_be_bytes());
        }

        // 5. LastLedgerSequence (2, 27) [optional]
        if let Some(lls) = self.last_ledger_sequence {
            encode_field_id(&mut out, TYPE_UINT32, FIELD_LAST_LEDGER_SEQUENCE);
            out.extend_from_slice(&lls.to_be_bytes());
        }

        // 6. Amount (6, 1) — native XRP drops
        encode_field_id(&mut out, TYPE_AMOUNT, FIELD_AMOUNT);
        out.extend_from_slice(&(XRP_POSITIVE_FLAG | self.amount_drops).to_be_bytes());

        // 7. Fee (6, 8) — native XRP drops
        encode_field_id(&mut out, TYPE_AMOUNT, FIELD_FEE);
        out.extend_from_slice(&(XRP_POSITIVE_FLAG | self.fee_drops).to_be_bytes());

        // 8. SigningPubKey (7, 3)
        encode_field_id(&mut out, TYPE_BLOB, FIELD_SIGNING_PUB_KEY);
        encode_vl_bytes(&mut out, &self.signing_pub_key)?;

        // 9. TxnSignature (7, 4) — only in signed tx blob
        if include_signature {
            if let Some(sig) = &self.txn_signature {
                encode_field_id(&mut out, TYPE_BLOB, FIELD_TXN_SIGNATURE);
                encode_vl_bytes(&mut out, sig)?;
            }
        }

        // 10. Account (8, 1)
        encode_field_id(&mut out, TYPE_ACCOUNT_ID, FIELD_ACCOUNT);
        encode_vl_bytes(&mut out, &account_id)?;

        // 11. Destination (8, 3)
        encode_field_id(&mut out, TYPE_ACCOUNT_ID, FIELD_DESTINATION);
        encode_vl_bytes(&mut out, &dest_id)?;

        Ok(out)
    }
}

/// Encodes an XRPL Field ID header according to the binary serialization specification.
pub fn encode_field_id(out: &mut Vec<u8>, type_code: u8, field_code: u8) {
    match (type_code < 16, field_code < 16) {
        (true, true) => out.push((type_code << 4) | field_code),
        (false, true) => {
            out.push(field_code);
            out.push(type_code);
        }
        (true, false) => {
            out.push(type_code << 4);
            out.push(field_code);
        }
        (false, false) => {
            out.push(0);
            out.push(type_code);
            out.push(field_code);
        }
    }
}

/// Encodes variable-length (VL) prefix + payload bytes per XRPL binary codec rules.
pub fn encode_vl_bytes(out: &mut Vec<u8>, data: &[u8]) -> SigwardResult<()> {
    let len = data.len();
    if len <= 192 {
        out.push(len as u8);
    } else if len <= 12_480 {
        let v = len - 193;
        out.push((193 + (v >> 8)) as u8);
        out.push((v & 0xff) as u8);
    } else if len <= 918_744 {
        let v = len - 12_481;
        out.push((241 + (v >> 16)) as u8);
        out.push(((v >> 8) & 0xff) as u8);
        out.push((v & 0xff) as u8);
    } else {
        return Err(SigwardError::Validation(format!(
            "XRPL VL field length {len} exceeds maximum 918744 bytes"
        )));
    }
    out.extend_from_slice(data);
    Ok(())
}

/// Computes XRPL `SHA512Half` (the first 32 bytes of `SHA-512(data)`).
pub fn sha512_half(data: &[u8]) -> [u8; 32] {
    let digest = Sha512::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest[..32]);
    out
}

/// Computes the canonical uppercase hex XRPL transaction hash (`SHA512Half(TXN\0 || signed_blob)`).
pub fn compute_tx_hash(signed_blob: &[u8]) -> String {
    let mut buf = Vec::with_capacity(4 + signed_blob.len());
    buf.extend_from_slice(&HASH_PREFIX_TRANSACTION_ID);
    buf.extend_from_slice(signed_blob);
    hex::encode_upper(sha512_half(&buf))
}

fn validate_xrp_drops(drops: u64, field_name: &str) -> SigwardResult<()> {
    if drops > MAX_XRP_DROPS {
        return Err(SigwardError::Validation(format!(
            "XRPL {field_name} drops {drops} exceeds maximum {MAX_XRP_DROPS}"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const GENESIS: &str = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh";
    const DEST_ZERO: &str = "rrrrrrrrrrrrrrrrrrrrrhoLvTp";

    #[test]
    fn encodes_canonical_xrpl_payment_binary_vector_byte_for_byte() {
        let pubkey =
            hex::decode("0330E7FC9D56BB25D6893BA3F317AE5BCF33B3291BD63DB32654A313222F7FD020")
                .unwrap();

        let tx = XrplPaymentTx {
            account: GENESIS.to_string(),
            destination: DEST_ZERO.to_string(),
            amount_drops: 10_000_000, // 10 XRP
            fee_drops: 12,
            sequence: 1,
            flags: TF_FULLY_CANONICAL_SIG,
            destination_tag: Some(12_345),
            last_ledger_sequence: Some(50_000),
            signing_pub_key: pubkey,
            txn_signature: None,
        };

        let blob = tx.encode_unsigned_blob().unwrap();
        let hex_blob = hex::encode_upper(&blob);

        // Verify exact byte-by-byte canonical layout:
        // 12 0000                       TransactionType = Payment (0)
        // 22 80000000                   Flags = 0x80000000
        // 24 00000001                   Sequence = 1
        // 2E 00003039                   DestinationTag = 12345 (0x3039)
        // 201B 0000C350                 LastLedgerSequence = 50000 (0xC350)
        // 61 4000000000989680           Amount = 10_000_000 drops (0x989680) | 0x4000...
        // 68 400000000000000C           Fee = 12 drops (0x0C) | 0x4000...
        // 73 21 <33-byte pubkey>        SigningPubKey
        // 81 14 B5F762798A53D543A014CAF8B297CFF8F2F937E8  Account (genesis)
        // 83 14 0000000000000000000000000000000000000000  Destination (ACCOUNT_ZERO)
        let expected = concat!(
            "120000",
            "2280000000",
            "2400000001",
            "2E00003039",
            "201B0000C350",
            "614000000000989680",
            "68400000000000000C",
            "73210330E7FC9D56BB25D6893BA3F317AE5BCF33B3291BD63DB32654A313222F7FD020",
            "8114B5F762798A53D543A014CAF8B297CFF8F2F937E8",
            "83140000000000000000000000000000000000000000"
        );
        assert_eq!(hex_blob, expected);

        // Signing preimage starts with STX\0 (53545800) followed by unsigned blob
        let preimage = tx.encode_signing_preimage().unwrap();
        assert_eq!(&preimage[..4], &HASH_PREFIX_TX_SIGN);
        assert_eq!(&preimage[4..], blob.as_slice());

        // Signing hash is SHA512Half(preimage)
        let hash = tx.signing_hash().unwrap();
        assert_eq!(hash, sha512_half(&preimage));
    }

    #[test]
    fn signed_blob_inserts_txn_signature_between_pubkey_and_account() {
        let pubkey = vec![0x02u8; 33];
        let der_sig = vec![0x30u8; 70];
        let tx = XrplPaymentTx {
            account: GENESIS.to_string(),
            destination: DEST_ZERO.to_string(),
            amount_drops: 1_000_000,
            fee_drops: 12,
            sequence: 7,
            flags: TF_FULLY_CANONICAL_SIG,
            destination_tag: None,
            last_ledger_sequence: None,
            signing_pub_key: pubkey,
            txn_signature: Some(der_sig.clone()),
        };

        let signed = tx.encode_signed_blob().unwrap();
        let unsigned = tx.encode_unsigned_blob().unwrap();
        // Signed blob must be strictly longer by 1 (0x74) + 1 (VL len=70) + 70 = 72 bytes
        assert_eq!(signed.len(), unsigned.len() + 72);

        let tx_hash = compute_tx_hash(&signed);
        assert_eq!(tx_hash.len(), 64);
        assert!(tx_hash.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn rejects_excessive_xrp_drops() {
        let tx = XrplPaymentTx {
            account: GENESIS.to_string(),
            destination: DEST_ZERO.to_string(),
            amount_drops: MAX_XRP_DROPS + 1,
            fee_drops: 12,
            sequence: 1,
            flags: TF_FULLY_CANONICAL_SIG,
            destination_tag: None,
            last_ledger_sequence: None,
            signing_pub_key: Vec::new(),
            txn_signature: None,
        };
        assert!(tx.encode_unsigned_blob().is_err());
    }
}
