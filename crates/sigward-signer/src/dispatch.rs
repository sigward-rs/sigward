//! Exact chain-family transaction signing dispatch for all 6 Sigward families
//! (UTXO, EVM, Solana, Tron, TON, XRPL).

use std::str::FromStr;

use alloy::consensus::{SignableTransaction, TxEip1559, TxEnvelope, TxLegacy};
use alloy::eips::eip2718::Encodable2718;
use alloy::primitives::{
    Address as EvmAddress, Bytes as EvmBytes, Signature as EvmSignature, TxKind, U256,
};
use bitcoin::absolute::LockTime;
use bitcoin::consensus::serialize as btc_serialize;
use bitcoin::ecdsa::Signature as BtcEcdsaSignature;
use bitcoin::hashes::Hash;
use bitcoin::script::{Builder as ScriptBuilder, PushBytesBuf};
use bitcoin::secp256k1::{
    Message as SecpMessage, PublicKey as SecpPublicKey, Secp256k1, SecretKey as SecpSecretKey,
};
use bitcoin::sighash::{EcdsaSighashType, SighashCache};
use bitcoin::transaction::Version as TxVersion;
use bitcoin::{
    Amount, CompressedPublicKey, OutPoint, PubkeyHash, ScriptBuf, Sequence, Transaction, TxIn,
    TxOut, Txid, WPubkeyHash, Witness,
};
use ed25519_dalek::{Signer as EdSigner, SigningKey as EdSigningKey};
use k256::ecdsa::signature::hazmat::PrehashSigner;
use k256::ecdsa::{Signature as K256Signature, SigningKey as K256SigningKey};
use serde::Deserialize;
use sha2::{Digest, Sha256, Sha512};
use sigward_keys::{DerivationPath, HdKeyDeriver, MasterSeedBytes};
use sigward_models::{ChainFamily, ChainId, SignTransactionRequest, SigwardError, SigwardResult};
use subtle::ConstantTimeEq;

/// Output returned by chain-family signing dispatch.
#[derive(Debug, Clone)]
pub struct ChainSignOutput {
    pub signed_payload: Vec<u8>,
    pub signatures_hex: Vec<String>,
    pub tx_hash: Option<String>,
    pub metadata: serde_json::Value,
}

/// Dispatches signing for `req` using the provided decrypted master seed.
pub fn sign_chain_transaction(
    deriver: &HdKeyDeriver,
    seed: &MasterSeedBytes,
    req: &SignTransactionRequest,
) -> SigwardResult<ChainSignOutput> {
    let unsigned_payload = decode_hex(&req.unsigned_payload_hex)
        .map_err(|e| SigwardError::Validation(format!("invalid unsigned_payload_hex: {e}")))?;

    match req.chain.family() {
        ChainFamily::Utxo => sign_utxo(deriver, seed, req, &unsigned_payload),
        ChainFamily::Evm => sign_evm(deriver, seed, req, &unsigned_payload),
        ChainFamily::Solana => sign_solana(deriver, seed, req, &unsigned_payload),
        ChainFamily::Tron => sign_tron(deriver, seed, req, &unsigned_payload),
        ChainFamily::Ton => sign_ton(deriver, seed, req, &unsigned_payload),
        ChainFamily::Xrpl => sign_xrpl(deriver, seed, req, &unsigned_payload),
    }
}

// ---------------------------------------------------------------------------
// 1. UTXO (Bitcoin / Litecoin / Dogecoin)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct UtxoUnsignedPayload {
    #[allow(dead_code)]
    network: String,
    is_segwit: bool,
    inputs: Vec<UtxoSignInput>,
    outputs: Vec<UtxoSignOutput>,
    #[serde(default)]
    locktime: u32,
}

#[derive(Debug, Deserialize)]
struct UtxoSignInput {
    tx_hash: String,
    vout: u32,
    amount_satoshis: u64,
    script_pubkey: String,
    derivation_path: String,
}

#[derive(Debug, Deserialize)]
struct UtxoSignOutput {
    script_pubkey: String,
    amount_satoshis: u64,
}

fn sign_utxo(
    deriver: &HdKeyDeriver,
    seed: &MasterSeedBytes,
    req: &SignTransactionRequest,
    unsigned_payload: &[u8],
) -> SigwardResult<ChainSignOutput> {
    let payload: UtxoUnsignedPayload = serde_json::from_slice(unsigned_payload).map_err(|e| {
        SigwardError::Validation(format!("invalid UTXO unsigned payload JSON: {e}"))
    })?;

    if payload.inputs.is_empty() {
        return Err(SigwardError::Validation(
            "UTXO transaction must have at least one input".to_string(),
        ));
    }
    if payload.outputs.is_empty() {
        return Err(SigwardError::Validation(
            "UTXO transaction must have at least one output".to_string(),
        ));
    }

    let mut tx_inputs = Vec::with_capacity(payload.inputs.len());
    for inp in &payload.inputs {
        let txid = Txid::from_str(inp.tx_hash.trim()).map_err(|e| {
            SigwardError::Validation(format!("invalid UTXO input tx_hash '{}': {e}", inp.tx_hash))
        })?;
        tx_inputs.push(TxIn {
            previous_output: OutPoint::new(txid, inp.vout),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::new(),
        });
    }

    let mut tx_outputs = Vec::with_capacity(payload.outputs.len());
    for out in &payload.outputs {
        let spk_bytes = decode_hex(&out.script_pubkey).map_err(|e| {
            SigwardError::Validation(format!("invalid UTXO output script_pubkey hex: {e}"))
        })?;
        tx_outputs.push(TxOut {
            value: Amount::from_sat(out.amount_satoshis),
            script_pubkey: ScriptBuf::from_bytes(spk_bytes),
        });
    }

    let mut tx = Transaction {
        version: TxVersion::TWO,
        lock_time: LockTime::from_consensus(payload.locktime),
        input: tx_inputs,
        output: tx_outputs,
    };

    let secp = Secp256k1::signing_only();
    let mut witnesses: Vec<Option<Witness>> = vec![None; payload.inputs.len()];
    let mut script_sigs: Vec<Option<ScriptBuf>> = vec![None; payload.inputs.len()];
    let mut signatures_hex = Vec::with_capacity(payload.inputs.len());

    {
        let mut cache = SighashCache::new(&tx);

        for (i, inp) in payload.inputs.iter().enumerate() {
            let path_str = if !inp.derivation_path.trim().is_empty() {
                inp.derivation_path.as_str()
            } else {
                req.derivation_paths
                    .get(i)
                    .map(String::as_str)
                    .ok_or_else(|| {
                        SigwardError::Validation(format!(
                            "missing derivation_path for UTXO input index {i}"
                        ))
                    })?
            };

            let path = DerivationPath::from_str(path_str)?;
            let priv_key = deriver.derive_private_key(seed, req.chain, &path)?;
            let mut sk = SecpSecretKey::from_slice(priv_key.as_bytes()).map_err(|e| {
                SigwardError::SigningFailed(format!("secp256k1 secret key error: {e}"))
            })?;
            let pk = SecpPublicKey::from_secret_key(&secp, &sk);
            let compressed_pk = CompressedPublicKey(pk);
            let derived_pkh = PubkeyHash::from(compressed_pk);

            let input_spk_bytes = decode_hex(&inp.script_pubkey).map_err(|e| {
                SigwardError::Validation(format!("invalid UTXO input script_pubkey hex: {e}"))
            })?;
            let input_spk = ScriptBuf::from_bytes(input_spk_bytes);

            let use_segwit = payload.is_segwit
                && !matches!(req.chain, ChainId::Dogecoin)
                && (input_spk.is_p2wpkh() || input_spk.is_empty());

            if use_segwit {
                let p2wpkh_spk = if input_spk.is_p2wpkh() {
                    input_spk
                } else {
                    ScriptBuf::new_p2wpkh(&WPubkeyHash::from(compressed_pk))
                };

                let sighash = cache
                    .p2wpkh_signature_hash(
                        i,
                        &p2wpkh_spk,
                        Amount::from_sat(inp.amount_satoshis),
                        EcdsaSighashType::All,
                    )
                    .map_err(|e| {
                        SigwardError::SigningFailed(format!("BIP-143 sighash failed: {e}"))
                    })?;

                let msg = SecpMessage::from_digest(sighash.to_byte_array());
                let sig = secp.sign_ecdsa(&msg, &sk);
                sk.non_secure_erase();

                let ecdsa_sig = BtcEcdsaSignature::sighash_all(sig);
                signatures_hex.push(hex::encode(ecdsa_sig.serialize()));
                witnesses[i] = Some(Witness::p2wpkh(&ecdsa_sig, &pk));
            } else {
                let script_code = if input_spk.is_empty() {
                    ScriptBuf::new_p2pkh(&derived_pkh)
                } else {
                    input_spk
                };

                let sighash = cache
                    .legacy_signature_hash(i, &script_code, EcdsaSighashType::All.to_u32())
                    .map_err(|e| {
                        SigwardError::SigningFailed(format!("legacy P2PKH sighash failed: {e}"))
                    })?;

                let msg = SecpMessage::from_digest(sighash.to_byte_array());
                let sig = secp.sign_ecdsa(&msg, &sk);
                sk.non_secure_erase();

                let ecdsa_sig = BtcEcdsaSignature::sighash_all(sig);
                let sig_bytes = ecdsa_sig.serialize();
                signatures_hex.push(hex::encode(sig_bytes));

                let sig_push = PushBytesBuf::try_from(sig_bytes.to_vec()).map_err(|e| {
                    SigwardError::SigningFailed(format!("scriptSig signature push error: {e}"))
                })?;
                let pk_push = PushBytesBuf::try_from(pk.serialize().to_vec()).map_err(|e| {
                    SigwardError::SigningFailed(format!("scriptSig pubkey push error: {e}"))
                })?;
                let script_sig = ScriptBuilder::new()
                    .push_slice(&sig_push)
                    .push_slice(&pk_push)
                    .into_script();
                script_sigs[i] = Some(script_sig);
            }
        }
    }

    for (i, tx_in) in tx.input.iter_mut().enumerate() {
        if let Some(w) = witnesses[i].take() {
            tx_in.witness = w;
        }
        if let Some(ss) = script_sigs[i].take() {
            tx_in.script_sig = ss;
        }
    }

    let raw_bytes = btc_serialize(&tx);
    let tx_hash = tx.compute_txid().to_string();

    Ok(ChainSignOutput {
        signed_payload: raw_bytes,
        signatures_hex,
        tx_hash: Some(tx_hash),
        metadata: serde_json::json!({
            "is_segwit": payload.is_segwit,
            "input_count": payload.inputs.len(),
            "output_count": payload.outputs.len(),
        }),
    })
}

// ---------------------------------------------------------------------------
// 2. EVM (Ethereum / BSC)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct EvmUnsignedPayload {
    chain_id: u64,
    nonce: u64,
    to: String,
    value_wei: String,
    #[serde(default)]
    data_hex: String,
    gas_limit: u64,
    #[serde(default)]
    max_fee_per_gas: Option<String>,
    #[serde(default)]
    max_priority_fee_per_gas: Option<String>,
    #[serde(default)]
    gas_price: Option<String>,
}

fn sign_evm(
    deriver: &HdKeyDeriver,
    seed: &MasterSeedBytes,
    req: &SignTransactionRequest,
    unsigned_payload: &[u8],
) -> SigwardResult<ChainSignOutput> {
    let payload: EvmUnsignedPayload = serde_json::from_slice(unsigned_payload)
        .map_err(|e| SigwardError::Validation(format!("invalid EVM unsigned payload JSON: {e}")))?;

    let path_str = req.derivation_paths.first().ok_or_else(|| {
        SigwardError::Validation("EVM signing requires a derivation path".to_string())
    })?;
    let path = DerivationPath::from_str(path_str)?;
    let priv_key = deriver.derive_private_key(seed, req.chain, &path)?;

    let to_addr = EvmAddress::from_str(payload.to.trim())
        .map_err(|e| SigwardError::InvalidAddress(format!("invalid EVM 'to' address: {e}")))?;
    let value = parse_u256(&payload.value_wei)?;
    let data_bytes = if payload.data_hex.trim().is_empty() || payload.data_hex.trim() == "0x" {
        Vec::new()
    } else {
        decode_hex(&payload.data_hex)
            .map_err(|e| SigwardError::Validation(format!("invalid EVM data_hex: {e}")))?
    };

    let signing_key = K256SigningKey::from_slice(priv_key.as_bytes())
        .map_err(|e| SigwardError::SigningFailed(format!("secp256k1 key init failed: {e}")))?;

    let (envelope, sig_bytes) = if let Some(max_fee_str) = &payload.max_fee_per_gas {
        let max_fee = parse_u128(max_fee_str)?;
        let max_priority = match &payload.max_priority_fee_per_gas {
            Some(s) => parse_u128(s)?,
            None => 0,
        };

        let tx = TxEip1559 {
            chain_id: payload.chain_id,
            nonce: payload.nonce,
            gas_limit: payload.gas_limit,
            max_fee_per_gas: max_fee,
            max_priority_fee_per_gas: max_priority,
            to: TxKind::Call(to_addr),
            value,
            input: EvmBytes::from(data_bytes),
            access_list: Default::default(),
        };
        let sighash = tx.signature_hash();
        let (alloy_sig, raw_sig) = sign_evm_prehash(&signing_key, sighash.as_slice())?;
        let signed = tx.into_signed(alloy_sig);
        (TxEnvelope::Eip1559(signed), raw_sig)
    } else if let Some(gas_price_str) = &payload.gas_price {
        let gas_price = parse_u128(gas_price_str)?;
        let tx = TxLegacy {
            chain_id: Some(payload.chain_id),
            nonce: payload.nonce,
            gas_price,
            gas_limit: payload.gas_limit,
            to: TxKind::Call(to_addr),
            value,
            input: EvmBytes::from(data_bytes),
        };
        let sighash = tx.signature_hash();
        let (alloy_sig, raw_sig) = sign_evm_prehash(&signing_key, sighash.as_slice())?;
        let signed = tx.into_signed(alloy_sig);
        (TxEnvelope::Legacy(signed), raw_sig)
    } else {
        return Err(SigwardError::Validation(
            "EVM unsigned payload must specify either max_fee_per_gas (EIP-1559) or gas_price (legacy)"
                .to_string(),
        ));
    };

    let mut encoded = Vec::new();
    envelope.encode_2718(&mut encoded);
    let tx_hash = format!("{:#x}", envelope.tx_hash());

    Ok(ChainSignOutput {
        signed_payload: encoded,
        signatures_hex: vec![hex::encode(sig_bytes)],
        tx_hash: Some(tx_hash),
        metadata: serde_json::json!({
            "chain_id": payload.chain_id,
            "nonce": payload.nonce,
            "tx_type": if payload.max_fee_per_gas.is_some() { "eip1559" } else { "legacy" },
        }),
    })
}

fn sign_evm_prehash(
    signing_key: &K256SigningKey,
    prehash: &[u8],
) -> SigwardResult<(EvmSignature, [u8; 65])> {
    let (sig, recid) = signing_key
        .sign_prehash_recoverable(prehash)
        .map_err(|e| SigwardError::SigningFailed(format!("EVM secp256k1 sign failed: {e}")))?;

    let sig_bytes = sig.to_bytes();
    let r = U256::from_be_slice(&sig_bytes[..32]);
    let s = U256::from_be_slice(&sig_bytes[32..64]);
    let y_parity = recid.is_y_odd();
    let alloy_sig = EvmSignature::new(r, s, y_parity);

    let mut raw = [0u8; 65];
    raw[..64].copy_from_slice(&sig_bytes);
    raw[64] = recid.to_byte();
    Ok((alloy_sig, raw))
}

fn parse_u256(s: &str) -> SigwardResult<U256> {
    let trimmed = s.trim();
    if let Some(hex_str) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        U256::from_str_radix(hex_str, 16)
    } else {
        U256::from_str_radix(trimmed, 10)
    }
    .map_err(|e| SigwardError::Validation(format!("invalid uint256 '{s}': {e}")))
}

fn parse_u128(s: &str) -> SigwardResult<u128> {
    let trimmed = s.trim();
    if let Some(hex_str) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u128::from_str_radix(hex_str, 16)
    } else {
        trimmed.parse::<u128>()
    }
    .map_err(|e| SigwardError::Validation(format!("invalid uint128 '{s}': {e}")))
}

// ---------------------------------------------------------------------------
// 3. Solana
// ---------------------------------------------------------------------------

fn sign_solana(
    deriver: &HdKeyDeriver,
    seed: &MasterSeedBytes,
    req: &SignTransactionRequest,
    message_bytes: &[u8],
) -> SigwardResult<ChainSignOutput> {
    if message_bytes.len() < 3 {
        return Err(SigwardError::Validation(
            "Solana unsigned message too short".to_string(),
        ));
    }
    let num_required_signatures = message_bytes[0] as usize;
    if num_required_signatures == 0 {
        return Err(SigwardError::Validation(
            "Solana message requires at least 1 signature".to_string(),
        ));
    }
    if req.derivation_paths.len() != num_required_signatures {
        return Err(SigwardError::Validation(format!(
            "Solana message requires {} signer(s), but {} derivation_paths were provided",
            num_required_signatures,
            req.derivation_paths.len()
        )));
    }

    let mut signatures: Vec<[u8; 64]> = Vec::with_capacity(num_required_signatures);
    let mut signatures_hex = Vec::with_capacity(num_required_signatures);

    for path_str in &req.derivation_paths {
        let path = DerivationPath::from_str(path_str)?;
        let priv_key = deriver.derive_private_key(seed, ChainId::Solana, &path)?;
        let signing_key = EdSigningKey::from_bytes(priv_key.as_bytes());
        let sig = signing_key.sign(message_bytes);
        let sig_bytes = sig.to_bytes();
        signatures_hex.push(hex::encode(sig_bytes));
        signatures.push(sig_bytes);
    }

    let mut tx_bytes = Vec::with_capacity(3 + signatures.len() * 64 + message_bytes.len());
    encode_solana_compact_u16(signatures.len() as u16, &mut tx_bytes);
    for sig in &signatures {
        tx_bytes.extend_from_slice(sig);
    }
    tx_bytes.extend_from_slice(message_bytes);

    let tx_hash = bs58::encode(&signatures[0]).into_string();

    Ok(ChainSignOutput {
        signed_payload: tx_bytes,
        signatures_hex,
        tx_hash: Some(tx_hash),
        metadata: serde_json::json!({
            "signer_count": num_required_signatures,
        }),
    })
}

fn encode_solana_compact_u16(mut val: u16, out: &mut Vec<u8>) {
    loop {
        let mut elem = (val & 0x7f) as u8;
        val >>= 7;
        if val == 0 {
            out.push(elem);
            break;
        } else {
            elem |= 0x80;
            out.push(elem);
        }
    }
}

// ---------------------------------------------------------------------------
// 4. Tron
// ---------------------------------------------------------------------------

fn sign_tron(
    deriver: &HdKeyDeriver,
    seed: &MasterSeedBytes,
    req: &SignTransactionRequest,
    unsigned_payload: &[u8],
) -> SigwardResult<ChainSignOutput> {
    let mut tx_val: serde_json::Value = serde_json::from_slice(unsigned_payload).map_err(|e| {
        SigwardError::Validation(format!("invalid Tron unsigned transaction JSON: {e}"))
    })?;

    let obj = tx_val.as_object_mut().ok_or_else(|| {
        SigwardError::Validation("Tron unsigned transaction must be a JSON object".to_string())
    })?;

    let tx_id_str = obj
        .get("txID")
        .and_then(|v| v.as_str())
        .ok_or_else(|| SigwardError::Validation("Tron unsigned tx missing 'txID'".to_string()))?
        .to_string();

    let raw_data_hex = obj
        .get("raw_data_hex")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            SigwardError::Validation("Tron unsigned tx missing 'raw_data_hex'".to_string())
        })?;

    let tx_id_bytes = decode_hex(&tx_id_str)
        .map_err(|e| SigwardError::Validation(format!("invalid Tron txID hex: {e}")))?;
    if tx_id_bytes.len() != 32 {
        return Err(SigwardError::Validation(format!(
            "Tron txID must be 32 bytes (64 hex), got {}",
            tx_id_bytes.len()
        )));
    }
    let raw_data_bytes = decode_hex(raw_data_hex)
        .map_err(|e| SigwardError::Validation(format!("invalid Tron raw_data_hex: {e}")))?;

    // Mandatory integrity check: SHA256(raw_data_hex) == txID.
    let computed_hash = Sha256::digest(&raw_data_bytes);
    if !bool::from(computed_hash.as_slice().ct_eq(tx_id_bytes.as_slice())) {
        return Err(SigwardError::SigningFailed(
            "Tron txID mismatch: SHA256(raw_data_hex) != txID".to_string(),
        ));
    }

    let path_str = req.derivation_paths.first().ok_or_else(|| {
        SigwardError::Validation("Tron signing requires a derivation path".to_string())
    })?;
    let path = DerivationPath::from_str(path_str)?;
    let priv_key = deriver.derive_private_key(seed, ChainId::Tron, &path)?;
    let signing_key = K256SigningKey::from_slice(priv_key.as_bytes())
        .map_err(|e| SigwardError::SigningFailed(format!("Tron secp256k1 key init failed: {e}")))?;

    let (sig, recid) = signing_key
        .sign_prehash_recoverable(&tx_id_bytes)
        .map_err(|e| SigwardError::SigningFailed(format!("Tron secp256k1 sign failed: {e}")))?;

    let mut sig65 = [0u8; 65];
    sig65[..64].copy_from_slice(&sig.to_bytes());
    sig65[64] = 27u8 + recid.to_byte();
    let sig_hex = hex::encode(sig65);

    obj.insert(
        "signature".to_string(),
        serde_json::Value::Array(vec![serde_json::Value::String(sig_hex.clone())]),
    );

    let signed_bytes = serde_json::to_vec(&tx_val).map_err(|e| {
        SigwardError::SigningFailed(format!("failed to serialize signed Tron JSON: {e}"))
    })?;

    Ok(ChainSignOutput {
        signed_payload: signed_bytes,
        signatures_hex: vec![sig_hex],
        tx_hash: Some(tx_id_str),
        metadata: serde_json::json!({ "chain": "tron" }),
    })
}

// ---------------------------------------------------------------------------
// 5. TON
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct TonUnsignedPayload {
    signing_hash_hex: String,
    wallet_address: String,
    unsigned_body_boc_b64: String,
    subwallet_id: u32,
    seqno: u32,
    valid_until: u32,
}

fn sign_ton(
    deriver: &HdKeyDeriver,
    seed: &MasterSeedBytes,
    req: &SignTransactionRequest,
    unsigned_payload: &[u8],
) -> SigwardResult<ChainSignOutput> {
    let payload: TonUnsignedPayload = serde_json::from_slice(unsigned_payload)
        .map_err(|e| SigwardError::Validation(format!("invalid TON unsigned payload JSON: {e}")))?;

    let signing_hash = decode_hex(&payload.signing_hash_hex)
        .map_err(|e| SigwardError::Validation(format!("invalid TON signing_hash_hex: {e}")))?;
    if signing_hash.len() != 32 {
        return Err(SigwardError::Validation(format!(
            "TON signing_hash_hex must be 32 bytes (64 hex), got {}",
            signing_hash.len()
        )));
    }

    let path_str = req.derivation_paths.first().ok_or_else(|| {
        SigwardError::Validation("TON signing requires a derivation path".to_string())
    })?;
    let path = DerivationPath::from_str(path_str)?;
    let priv_key = deriver.derive_private_key(seed, ChainId::Ton, &path)?;
    let signing_key = EdSigningKey::from_bytes(priv_key.as_bytes());
    let pubkey_hex = hex::encode(signing_key.verifying_key().to_bytes());

    let sig = signing_key.sign(&signing_hash);
    let sig_hex = hex::encode(sig.to_bytes());

    let metadata = serde_json::json!({
        "signature_hex": sig_hex,
        "pubkey_hex": pubkey_hex,
    });

    let signed_envelope = serde_json::json!({
        "signing_hash_hex": payload.signing_hash_hex,
        "wallet_address": payload.wallet_address,
        "unsigned_body_boc_b64": payload.unsigned_body_boc_b64,
        "subwallet_id": payload.subwallet_id,
        "seqno": payload.seqno,
        "valid_until": payload.valid_until,
        "signature_hex": sig_hex,
        "pubkey_hex": pubkey_hex,
        "metadata": metadata,
    });

    let signed_bytes = serde_json::to_vec(&signed_envelope).map_err(|e| {
        SigwardError::SigningFailed(format!("failed to serialize signed TON payload: {e}"))
    })?;
    let tx_hash = hex::encode(Sha256::digest(&signed_bytes));

    Ok(ChainSignOutput {
        signed_payload: signed_bytes,
        signatures_hex: vec![sig_hex],
        tx_hash: Some(tx_hash),
        metadata,
    })
}

// ---------------------------------------------------------------------------
// 6. XRPL
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct XrplUnsignedPayload {
    signing_blob_hex: String,
    unsigned_blob_hex: String,
    #[serde(default)]
    #[allow(dead_code)]
    tx_json: serde_json::Value,
}

fn sha512_half(data: &[u8]) -> [u8; 32] {
    let full = Sha512::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&full[..32]);
    out
}

fn sign_xrpl(
    deriver: &HdKeyDeriver,
    seed: &MasterSeedBytes,
    req: &SignTransactionRequest,
    unsigned_payload: &[u8],
) -> SigwardResult<ChainSignOutput> {
    let payload: XrplUnsignedPayload = serde_json::from_slice(unsigned_payload).map_err(|e| {
        SigwardError::Validation(format!("invalid XRPL unsigned payload JSON: {e}"))
    })?;

    let signing_blob = decode_hex(&payload.signing_blob_hex)
        .map_err(|e| SigwardError::Validation(format!("invalid XRPL signing_blob_hex: {e}")))?;
    let unsigned_blob = decode_hex(&payload.unsigned_blob_hex)
        .map_err(|e| SigwardError::Validation(format!("invalid XRPL unsigned_blob_hex: {e}")))?;

    if signing_blob.is_empty() || unsigned_blob.is_empty() {
        return Err(SigwardError::Validation(
            "XRPL signing_blob_hex and unsigned_blob_hex must not be empty".to_string(),
        ));
    }

    let path_str = req.derivation_paths.first().ok_or_else(|| {
        SigwardError::Validation("XRPL signing requires a derivation path".to_string())
    })?;
    let path = DerivationPath::from_str(path_str)?;
    let priv_key = deriver.derive_private_key(seed, ChainId::Xrpl, &path)?;
    let signing_key = K256SigningKey::from_slice(priv_key.as_bytes())
        .map_err(|e| SigwardError::SigningFailed(format!("XRPL secp256k1 key init failed: {e}")))?;

    let pubkey_sec1 = signing_key.verifying_key().to_encoded_point(true);
    let pubkey_bytes = pubkey_sec1.as_bytes();
    let pubkey_hex = hex::encode_upper(pubkey_bytes);

    // XRPL signs SHA512Half(signing_blob) with canonical low-S secp256k1 DER signature.
    let digest = sha512_half(&signing_blob);
    let sig: K256Signature = signing_key
        .sign_prehash(&digest)
        .map_err(|e| SigwardError::SigningFailed(format!("XRPL secp256k1 sign failed: {e}")))?;
    let low_s_sig = sig.normalize_s().unwrap_or(sig);
    let sig_der = low_s_sig.to_der();
    let sig_der_bytes = sig_der.as_bytes();
    let sig_der_hex = hex::encode_upper(sig_der_bytes);

    let signed_bytes = attach_xrpl_signature_fields(&unsigned_blob, pubkey_bytes, sig_der_bytes)?;

    // XRPL transaction hash = SHA512Half(0x54584E00 || signed_bytes) ("TXN\0" prefix).
    let mut hash_input = Vec::with_capacity(4 + signed_bytes.len());
    hash_input.extend_from_slice(&[0x54, 0x58, 0x4E, 0x00]);
    hash_input.extend_from_slice(&signed_bytes);
    let tx_hash = hex::encode_upper(sha512_half(&hash_input));

    let metadata = serde_json::json!({
        "signature_hex": sig_der_hex,
        "pubkey_hex": pubkey_hex,
    });

    Ok(ChainSignOutput {
        signed_payload: signed_bytes,
        signatures_hex: vec![sig_der_hex],
        tx_hash: Some(tx_hash),
        metadata,
    })
}

/// Parses an XRPL canonical binary transaction blob into fields, injects or replaces
/// `SigningPubKey` (type 7, field 3) and `TxnSignature` (type 7, field 4) in canonical
/// `(type_code, field_code)` order, and returns the re-encoded signed transaction bytes.
fn attach_xrpl_signature_fields(
    unsigned_blob: &[u8],
    compressed_pubkey: &[u8],
    sig_der: &[u8],
) -> SigwardResult<Vec<u8>> {
    let mut fields = parse_xrpl_fields(unsigned_blob)?;

    // Remove any existing SigningPubKey (7, 3) or TxnSignature (7, 4).
    fields.retain(|(ty, fld, _)| !(*ty == 7 && (*fld == 3 || *fld == 4)));

    // Build SigningPubKey (type 7, field 3 -> 0x73) + VL length + pubkey.
    let mut spk_field = Vec::with_capacity(2 + compressed_pubkey.len());
    spk_field.push(0x73);
    encode_xrpl_vl_len(compressed_pubkey.len(), &mut spk_field)?;
    spk_field.extend_from_slice(compressed_pubkey);
    fields.push((7, 3, spk_field));

    // Build TxnSignature (type 7, field 4 -> 0x74) + VL length + DER signature.
    let mut sig_field = Vec::with_capacity(2 + sig_der.len());
    sig_field.push(0x74);
    encode_xrpl_vl_len(sig_der.len(), &mut sig_field)?;
    sig_field.extend_from_slice(sig_der);
    fields.push((7, 4, sig_field));

    // Canonical XRPL binary ordering: ascending by (type_code, field_code).
    fields.sort_by_key(|(ty, fld, _)| (*ty, *fld));

    let total_len: usize = fields.iter().map(|(_, _, raw)| raw.len()).sum();
    let mut out = Vec::with_capacity(total_len);
    for (_, _, raw) in fields {
        out.extend_from_slice(&raw);
    }
    Ok(out)
}

fn parse_xrpl_fields(blob: &[u8]) -> SigwardResult<Vec<(u8, u8, Vec<u8>)>> {
    let mut pos = 0usize;
    let mut out = Vec::new();

    while pos < blob.len() {
        let start = pos;
        let header = blob[pos];
        pos += 1;

        let mut type_code = header >> 4;
        let mut field_code = header & 0x0f;

        if type_code == 0 {
            if pos >= blob.len() {
                return Err(SigwardError::Validation(
                    "truncated XRPL extended type_code".to_string(),
                ));
            }
            type_code = blob[pos];
            pos += 1;
        }
        if field_code == 0 {
            if pos >= blob.len() {
                return Err(SigwardError::Validation(
                    "truncated XRPL extended field_code".to_string(),
                ));
            }
            field_code = blob[pos];
            pos += 1;
        }

        let value_len = match type_code {
            1 => 2,  // UInt16
            2 => 4,  // UInt32
            3 => 8,  // UInt64
            4 => 16, // Hash128
            5 => 32, // Hash256
            6 => {
                // Amount: XRP drops = 8 bytes (MSB bit 7 == 0), IOU = 48 bytes (MSB bit 7 == 1)
                if pos >= blob.len() {
                    return Err(SigwardError::Validation(
                        "truncated XRPL Amount".to_string(),
                    ));
                }
                if (blob[pos] & 0x80) == 0 {
                    8
                } else {
                    48
                }
            }
            7 | 8 => {
                // Blob (7) & AccountID (8) are VL-encoded.
                let (len, consumed) = decode_xrpl_vl_len(&blob[pos..])?;
                pos += consumed;
                len
            }
            16 => 1,  // UInt8
            17 => 20, // Hash160
            _ => {
                return Err(SigwardError::Validation(format!(
                    "unsupported XRPL binary field type_code={type_code} field_code={field_code}"
                )));
            }
        };

        if pos + value_len > blob.len() {
            return Err(SigwardError::Validation(format!(
                "truncated XRPL field (type={type_code}, field={field_code})"
            )));
        }
        pos += value_len;
        out.push((type_code, field_code, blob[start..pos].to_vec()));
    }

    Ok(out)
}

fn decode_xrpl_vl_len(data: &[u8]) -> SigwardResult<(usize, usize)> {
    if data.is_empty() {
        return Err(SigwardError::Validation(
            "truncated XRPL VL length".to_string(),
        ));
    }
    let b0 = data[0] as usize;
    if b0 <= 192 {
        Ok((b0, 1))
    } else if b0 <= 240 {
        if data.len() < 2 {
            return Err(SigwardError::Validation(
                "truncated XRPL 2-byte VL length".to_string(),
            ));
        }
        let b1 = data[1] as usize;
        Ok((193 + ((b0 - 193) * 256) + b1, 2))
    } else if b0 <= 254 {
        if data.len() < 3 {
            return Err(SigwardError::Validation(
                "truncated XRPL 3-byte VL length".to_string(),
            ));
        }
        let b1 = data[1] as usize;
        let b2 = data[2] as usize;
        Ok((12481 + ((b0 - 241) * 65536) + (b1 * 256) + b2, 3))
    } else {
        Err(SigwardError::Validation(
            "invalid XRPL VL length prefix 0xff".to_string(),
        ))
    }
}

fn encode_xrpl_vl_len(len: usize, out: &mut Vec<u8>) -> SigwardResult<()> {
    if len <= 192 {
        out.push(len as u8);
    } else if len <= 12480 {
        let adj = len - 193;
        out.push((193 + (adj >> 8)) as u8);
        out.push((adj & 0xff) as u8);
    } else if len <= 918_744 {
        let adj = len - 12481;
        out.push((241 + (adj >> 16)) as u8);
        out.push(((adj >> 8) & 0xff) as u8);
        out.push((adj & 0xff) as u8);
    } else {
        return Err(SigwardError::Validation(format!(
            "XRPL VL blob too large: {len}"
        )));
    }
    Ok(())
}

fn decode_hex(input: &str) -> Result<Vec<u8>, hex::FromHexError> {
    let trimmed = input.trim();
    let stripped = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    hex::decode(stripped)
}
