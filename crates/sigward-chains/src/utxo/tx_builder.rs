//! Exact integer UTXO coin selection, change/dust handling, and canonical
//! unsigned transaction payload construction matching `sigward-signer`.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use sigward_models::{NetworkMode, SigwardError, SigwardResult};

use crate::traits::UtxoInput;
use crate::utxo::address::{address_to_script_pubkey_hex, is_segwit_script_pubkey};
use crate::utxo::params::{
    compute_fee_satoshis, estimate_input_vbytes, estimate_output_vbytes, satoshis_to_decimal,
    UtxoChainParams,
};

/// Single UTXO input inside [`UnsignedUtxoPayload`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnsignedUtxoInput {
    pub tx_hash: String,
    pub vout: u32,
    pub amount_satoshis: u64,
    pub script_pubkey: String,
    pub derivation_path: String,
}

/// Single output inside [`UnsignedUtxoPayload`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnsignedUtxoOutput {
    pub script_pubkey: String,
    pub amount_satoshis: u64,
}

/// Canonical JSON signing payload stored in `UnsignedTx.unsigned_payload` for UTXO chains.
///
/// Must stay strictly aligned with `sigward-signer`'s UTXO signing dispatcher.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnsignedUtxoPayload {
    pub network: NetworkMode,
    pub is_segwit: bool,
    pub inputs: Vec<UnsignedUtxoInput>,
    pub outputs: Vec<UnsignedUtxoOutput>,
    pub locktime: u32,
}

/// Result of UTXO coin selection and transaction assembly.
#[derive(Debug, Clone)]
pub struct BuiltUtxoTx {
    pub payload: UnsignedUtxoPayload,
    pub derivation_paths: Vec<String>,
    pub total_input_satoshis: u64,
    pub send_amount_satoshis: u64,
    pub change_amount_satoshis: u64,
    pub fee_satoshis: u64,
    pub estimated_vbytes: u64,
}

/// Validates and normalizes a slice of [`UtxoInput`] items, deduplicating by `(tx_hash, vout)`.
pub fn normalize_utxo_inputs(
    utxos: &[UtxoInput],
    params: &UtxoChainParams,
) -> SigwardResult<Vec<UnsignedUtxoInput>> {
    let mut seen = HashSet::new();
    let mut normalized = Vec::with_capacity(utxos.len());

    for utxo in utxos {
        let tx_hash = utxo.tx_hash.trim().to_ascii_lowercase();
        if tx_hash.len() != 64 || hex::decode(&tx_hash).is_err() {
            return Err(SigwardError::Validation(format!(
                "invalid UTXO tx_hash '{}'",
                utxo.tx_hash
            )));
        }
        if utxo.derivation_path.trim().is_empty() {
            return Err(SigwardError::Validation(format!(
                "missing derivation_path for UTXO {}:{}",
                tx_hash, utxo.vout
            )));
        }
        if utxo.amount_satoshis == 0 {
            continue;
        }
        if !seen.insert((tx_hash.clone(), utxo.vout)) {
            continue;
        }

        let script_pubkey = if utxo.script_pubkey.trim().is_empty() {
            address_to_script_pubkey_hex(&utxo.address, params)?
        } else {
            let trimmed = utxo.script_pubkey.trim().to_ascii_lowercase();
            let decoded = hex::decode(&trimmed).map_err(|e| {
                SigwardError::Validation(format!(
                    "invalid script_pubkey hex for UTXO {}:{}: {e}",
                    tx_hash, utxo.vout
                ))
            })?;
            if decoded.is_empty() {
                return Err(SigwardError::Validation(format!(
                    "empty script_pubkey for UTXO {}:{}",
                    tx_hash, utxo.vout
                )));
            }
            trimmed
        };

        normalized.push(UnsignedUtxoInput {
            tx_hash,
            vout: utxo.vout,
            amount_satoshis: utxo.amount_satoshis,
            script_pubkey,
            derivation_path: utxo.derivation_path.trim().to_string(),
        });
    }

    Ok(normalized)
}

/// Extracts ordered unique derivation paths from selected UTXO inputs.
pub fn unique_derivation_paths(inputs: &[UnsignedUtxoInput]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut ordered = Vec::new();
    for input in inputs {
        if seen.insert(input.derivation_path.clone()) {
            ordered.push(input.derivation_path.clone());
        }
    }
    ordered
}

/// Determines whether the payload uses SegWit witness signing.
pub fn determine_is_segwit(params: &UtxoChainParams, inputs: &[UnsignedUtxoInput]) -> bool {
    if !params.supports_segwit {
        return false;
    }
    inputs
        .iter()
        .any(|input| is_segwit_script_pubkey(&input.script_pubkey))
}

/// Performs greedy largest-first coin selection and constructs a canonical [`BuiltUtxoTx`].
///
/// Guarantees:
/// - Pure integer satoshi arithmetic throughout (no floats, no decimal string parsing).
/// - Rejects dust destination outputs (`send_amount_satoshis < params.dust_threshold_sats`).
/// - Preserves every selected input's exact `derivation_path` and `script_pubkey`.
/// - Emits a change output only when `change >= params.dust_threshold_sats`; otherwise
///   absorbs sub-dust change into the miner fee.
pub fn select_and_build_tx(
    params: &UtxoChainParams,
    candidates: &[UtxoInput],
    to_address: &str,
    change_address: &str,
    send_amount_satoshis: u64,
    fee_rate_sat_per_vb: u64,
) -> SigwardResult<BuiltUtxoTx> {
    if send_amount_satoshis < params.dust_threshold_sats {
        return Err(SigwardError::Validation(format!(
            "withdrawal amount {} sats is below {} dust threshold ({} sats)",
            send_amount_satoshis, params.chain, params.dust_threshold_sats
        )));
    }
    if fee_rate_sat_per_vb == 0 {
        return Err(SigwardError::Validation(
            "fee rate must be greater than zero".to_string(),
        ));
    }

    let to_script = address_to_script_pubkey_hex(to_address, params)?;
    let change_script = address_to_script_pubkey_hex(change_address, params)?;
    let to_out_vbytes = estimate_output_vbytes(&to_script);
    let change_out_vbytes = estimate_output_vbytes(&change_script);

    let mut pool = normalize_utxo_inputs(candidates, params)?;
    if pool.is_empty() {
        return Err(SigwardError::InsufficientBalance {
            required: satoshis_to_decimal(send_amount_satoshis),
            available: satoshis_to_decimal(0),
        });
    }

    // Largest-first greedy ordering with deterministic tie-breaking on (tx_hash, vout).
    pool.sort_by(|a, b| {
        b.amount_satoshis
            .cmp(&a.amount_satoshis)
            .then_with(|| a.tx_hash.cmp(&b.tx_hash))
            .then_with(|| a.vout.cmp(&b.vout))
    });

    let total_available: u64 = pool
        .iter()
        .try_fold(0_u64, |acc, u| acc.checked_add(u.amount_satoshis))
        .ok_or_else(|| SigwardError::Validation("total UTXO value overflow".to_string()))?;

    let mut selected: Vec<UnsignedUtxoInput> = Vec::new();
    let mut selected_sum: u64 = 0;
    let mut selected_in_vbytes: u64 = 0;

    for utxo in pool {
        let in_vb = estimate_input_vbytes(&utxo.script_pubkey, params);
        selected_sum = selected_sum
            .checked_add(utxo.amount_satoshis)
            .ok_or_else(|| SigwardError::Validation("selected UTXO sum overflow".to_string()))?;
        selected_in_vbytes = selected_in_vbytes.saturating_add(in_vb);
        selected.push(utxo);

        let is_segwit = determine_is_segwit(params, &selected);
        let overhead = params.tx_overhead_vbytes(is_segwit);

        let vbytes_no_change = overhead
            .saturating_add(selected_in_vbytes)
            .saturating_add(to_out_vbytes);
        let fee_no_change = compute_fee_satoshis(vbytes_no_change, fee_rate_sat_per_vb)?;

        let vbytes_with_change = vbytes_no_change.saturating_add(change_out_vbytes);
        let fee_with_change = compute_fee_satoshis(vbytes_with_change, fee_rate_sat_per_vb)?;

        let required_with_change = send_amount_satoshis
            .checked_add(fee_with_change)
            .ok_or_else(|| SigwardError::Validation("required amount overflow".to_string()))?;
        let required_no_change = send_amount_satoshis
            .checked_add(fee_no_change)
            .ok_or_else(|| SigwardError::Validation("required amount overflow".to_string()))?;

        // Case 1: We can afford send + fee_with_change + a non-dust change output.
        if selected_sum >= required_with_change {
            let change = selected_sum - required_with_change;
            if change >= params.dust_threshold_sats {
                let outputs = vec![
                    UnsignedUtxoOutput {
                        script_pubkey: to_script,
                        amount_satoshis: send_amount_satoshis,
                    },
                    UnsignedUtxoOutput {
                        script_pubkey: change_script,
                        amount_satoshis: change,
                    },
                ];
                let derivation_paths = unique_derivation_paths(&selected);
                return Ok(BuiltUtxoTx {
                    payload: UnsignedUtxoPayload {
                        network: params.network,
                        is_segwit,
                        inputs: selected,
                        outputs,
                        locktime: 0,
                    },
                    derivation_paths,
                    total_input_satoshis: selected_sum,
                    send_amount_satoshis,
                    change_amount_satoshis: change,
                    fee_satoshis: fee_with_change,
                    estimated_vbytes: vbytes_with_change,
                });
            }
            // Otherwise, change would be dust: drop change output and donate remainder to fee.
            let actual_fee = selected_sum - send_amount_satoshis;
            let outputs = vec![UnsignedUtxoOutput {
                script_pubkey: to_script,
                amount_satoshis: send_amount_satoshis,
            }];
            let derivation_paths = unique_derivation_paths(&selected);
            return Ok(BuiltUtxoTx {
                payload: UnsignedUtxoPayload {
                    network: params.network,
                    is_segwit,
                    inputs: selected,
                    outputs,
                    locktime: 0,
                },
                derivation_paths,
                total_input_satoshis: selected_sum,
                send_amount_satoshis,
                change_amount_satoshis: 0,
                fee_satoshis: actual_fee,
                estimated_vbytes: vbytes_no_change,
            });
        }

        // Case 2: Exact-enough inputs to cover send + fee_no_change (no change output needed).
        if selected_sum >= required_no_change {
            let actual_fee = selected_sum - send_amount_satoshis;
            let outputs = vec![UnsignedUtxoOutput {
                script_pubkey: to_script,
                amount_satoshis: send_amount_satoshis,
            }];
            let derivation_paths = unique_derivation_paths(&selected);
            return Ok(BuiltUtxoTx {
                payload: UnsignedUtxoPayload {
                    network: params.network,
                    is_segwit,
                    inputs: selected,
                    outputs,
                    locktime: 0,
                },
                derivation_paths,
                total_input_satoshis: selected_sum,
                send_amount_satoshis,
                change_amount_satoshis: 0,
                fee_satoshis: actual_fee,
                estimated_vbytes: vbytes_no_change,
            });
        }
    }

    // All candidate UTXOs exhausted without reaching send + fee.
    let is_segwit = determine_is_segwit(params, &selected);
    let min_vbytes = params
        .tx_overhead_vbytes(is_segwit)
        .saturating_add(selected_in_vbytes)
        .saturating_add(to_out_vbytes);
    let min_fee = compute_fee_satoshis(min_vbytes, fee_rate_sat_per_vb)?;
    let min_required = send_amount_satoshis.saturating_add(min_fee);

    Err(SigwardError::InsufficientBalance {
        required: satoshis_to_decimal(min_required),
        available: satoshis_to_decimal(total_available),
    })
}

/// Builds a consolidation/sweep transaction spending ALL supplied qualifying UTXOs
/// into a single destination (`omnibus_address`) with zero change output.
pub fn build_consolidation_tx(
    params: &UtxoChainParams,
    qualifying_inputs: Vec<UnsignedUtxoInput>,
    omnibus_address: &str,
    fee_rate_sat_per_vb: u64,
) -> SigwardResult<Option<BuiltUtxoTx>> {
    if qualifying_inputs.is_empty() {
        return Ok(None);
    }

    let dest_script = address_to_script_pubkey_hex(omnibus_address, params)?;
    let dest_out_vbytes = estimate_output_vbytes(&dest_script);

    let is_segwit = determine_is_segwit(params, &qualifying_inputs);
    let inputs_vbytes: u64 = qualifying_inputs
        .iter()
        .map(|i| estimate_input_vbytes(&i.script_pubkey, params))
        .sum();
    let total_vbytes = params
        .tx_overhead_vbytes(is_segwit)
        .saturating_add(inputs_vbytes)
        .saturating_add(dest_out_vbytes);

    let total_in_sats: u64 = qualifying_inputs
        .iter()
        .try_fold(0_u64, |acc, i| acc.checked_add(i.amount_satoshis))
        .ok_or_else(|| SigwardError::Validation("consolidation input sum overflow".to_string()))?;

    let fee_sats = compute_fee_satoshis(total_vbytes, fee_rate_sat_per_vb)?;
    if total_in_sats <= fee_sats {
        return Ok(None);
    }

    let output_sats = total_in_sats - fee_sats;
    if output_sats < params.dust_threshold_sats {
        return Ok(None);
    }

    let derivation_paths = unique_derivation_paths(&qualifying_inputs);
    let payload = UnsignedUtxoPayload {
        network: params.network,
        is_segwit,
        inputs: qualifying_inputs,
        outputs: vec![UnsignedUtxoOutput {
            script_pubkey: dest_script,
            amount_satoshis: output_sats,
        }],
        locktime: 0,
    };

    Ok(Some(BuiltUtxoTx {
        payload,
        derivation_paths,
        total_input_satoshis: total_in_sats,
        send_amount_satoshis: output_sats,
        change_amount_satoshis: 0,
        fee_satoshis: fee_sats,
        estimated_vbytes: total_vbytes,
    }))
}
