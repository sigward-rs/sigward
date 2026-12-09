use std::str::FromStr;
use std::sync::Arc;

use rust_decimal::Decimal;
use serde_json::json;
use sigward_models::{AddressStrategy, AssetConfig, ChainId, FeeLevel, NetworkMode, SigwardError};
use wiremock::matchers::{body_string, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

use crate::traits::{
    BuildTxRequest, ChainAdapter, ChainMonitor, ChainSweeper, FeeEstimateRequest, OnChainTxState,
    SignedTx, SweepRequest, SweepSource, SyncCursor, UtxoInput, WatchedAddress,
};
use crate::utxo::{
    address_to_script_pubkey_hex, coins_per_kvb_to_sat_per_vb, decimal_to_satoshis,
    encode_p2pkh_address, encode_p2sh_address, encode_p2wpkh_address, satoshis_to_decimal,
    select_and_build_tx, validate_address, UnsignedUtxoPayload, UtxoAdapter, UtxoBackendKind,
    UtxoChainParams, UtxoConfig, UtxoMonitor, UtxoSweeper,
};

fn sample_asset(chain: ChainId, asset_id: &str, min_sweep: &str) -> AssetConfig {
    AssetConfig {
        asset_id: asset_id.to_string(),
        symbol: asset_id.to_string(),
        name: asset_id.to_string(),
        chain,
        decimals: 8,
        contract_address: None,
        token_standard: None,
        min_deposit: Decimal::from_str("0.0001").unwrap(),
        min_sweep: Decimal::from_str(min_sweep).unwrap(),
        required_confirmations: chain.default_required_confirmations(),
        address_strategy: AddressStrategy::UniqueDerived,
        fee_asset_id: asset_id.to_string(),
        enabled: true,
    }
}

fn txid(byte: u8) -> String {
    hex::encode([byte; 32])
}

// ===========================================================================
// 1. Address Validation & ScriptPubKey Encoding (BTC / LTC / DOGE, Main + Test)
// ===========================================================================

#[test]
fn validates_btc_ltc_doge_addresses_across_mainnet_and_testnet() {
    let hash_a = [0x11_u8; 20];
    let hash_b = [0x22_u8; 20];

    let btc_main = UtxoChainParams::bitcoin(NetworkMode::Mainnet);
    let btc_test = UtxoChainParams::bitcoin(NetworkMode::Testnet);
    let ltc_main = UtxoChainParams::litecoin(NetworkMode::Mainnet);
    let ltc_test = UtxoChainParams::litecoin(NetworkMode::Testnet);
    let doge_main = UtxoChainParams::dogecoin(NetworkMode::Mainnet);
    let doge_test = UtxoChainParams::dogecoin(NetworkMode::Testnet);

    // Bitcoin Mainnet: Bech32 P2WPKH (bc1q), P2PKH (0x00), P2SH (0x05), Taproot (bc1p)
    let btc_main_wpkh = encode_p2wpkh_address(&hash_a, &btc_main).unwrap();
    let btc_main_pkh = encode_p2pkh_address(&hash_a, &btc_main);
    let btc_main_sh = encode_p2sh_address(&hash_b, &btc_main);
    let btc_main_tr = "bc1p5d7rjq7g6rdk2yhzks9smlaqtedr4dekq08ge8ztwac72sfr9rusxg3297";

    assert!(btc_main_wpkh.starts_with("bc1q"));
    assert!(btc_main_pkh.starts_with('1'));
    assert!(btc_main_sh.starts_with('3'));
    assert!(validate_address(&btc_main_wpkh, &btc_main));
    assert!(validate_address(&btc_main_pkh, &btc_main));
    assert!(validate_address(&btc_main_sh, &btc_main));
    assert!(validate_address(btc_main_tr, &btc_main));
    assert!(!validate_address(&btc_main_wpkh, &btc_test));
    assert!(!validate_address(&btc_main_wpkh, &ltc_main));
    assert!(!validate_address(&btc_main_wpkh, &doge_main));

    // Verify exact scriptPubKey encoding
    assert_eq!(
        address_to_script_pubkey_hex(&btc_main_wpkh, &btc_main).unwrap(),
        format!("0014{}", hex::encode(hash_a))
    );
    assert_eq!(
        address_to_script_pubkey_hex(&btc_main_pkh, &btc_main).unwrap(),
        format!("76a914{}88ac", hex::encode(hash_a))
    );
    assert_eq!(
        address_to_script_pubkey_hex(&btc_main_sh, &btc_main).unwrap(),
        format!("a914{}87", hex::encode(hash_b))
    );

    // Bitcoin Testnet: Bech32 (tb1q), P2PKH (0x6f), P2SH (0xc4)
    let btc_test_wpkh = encode_p2wpkh_address(&hash_a, &btc_test).unwrap();
    let btc_test_pkh = encode_p2pkh_address(&hash_a, &btc_test);
    let btc_test_sh = encode_p2sh_address(&hash_b, &btc_test);
    assert!(btc_test_wpkh.starts_with("tb1q"));
    assert!(validate_address(&btc_test_wpkh, &btc_test));
    assert!(validate_address(&btc_test_pkh, &btc_test));
    assert!(validate_address(&btc_test_sh, &btc_test));
    assert!(!validate_address(&btc_test_wpkh, &btc_main));

    // Litecoin Mainnet: Bech32 (ltc1q), P2PKH (0x30 -> L...), P2SH (0x32 -> M...)
    let ltc_main_wpkh = encode_p2wpkh_address(&hash_a, &ltc_main).unwrap();
    let ltc_main_pkh = encode_p2pkh_address(&hash_a, &ltc_main);
    let ltc_main_sh = encode_p2sh_address(&hash_b, &ltc_main);
    assert!(ltc_main_wpkh.starts_with("ltc1q"));
    assert!(ltc_main_pkh.starts_with('L'));
    assert!(ltc_main_sh.starts_with('M'));
    assert!(validate_address(&ltc_main_wpkh, &ltc_main));
    assert!(validate_address(&ltc_main_pkh, &ltc_main));
    assert!(validate_address(&ltc_main_sh, &ltc_main));
    assert!(!validate_address(&ltc_main_wpkh, &ltc_test));
    assert!(!validate_address(&ltc_main_pkh, &btc_main));
    assert!(!validate_address(&ltc_main_sh, &btc_main));

    // Litecoin Testnet: Bech32 (tltc1q), P2PKH (0x6f), P2SH (0x3a -> Q...)
    let ltc_test_wpkh = encode_p2wpkh_address(&hash_a, &ltc_test).unwrap();
    let ltc_test_pkh = encode_p2pkh_address(&hash_a, &ltc_test);
    let ltc_test_sh = encode_p2sh_address(&hash_b, &ltc_test);
    assert!(ltc_test_wpkh.starts_with("tltc1q"));
    assert!(ltc_test_sh.starts_with('Q'));
    assert!(validate_address(&ltc_test_wpkh, &ltc_test));
    assert!(validate_address(&ltc_test_pkh, &ltc_test));
    assert!(validate_address(&ltc_test_sh, &ltc_test));
    assert!(!validate_address(&ltc_test_sh, &btc_test));

    // Dogecoin Mainnet: P2PKH (0x1e -> D...), P2SH (0x16 -> 9/A...), no Bech32
    let doge_main_pkh = encode_p2pkh_address(&hash_a, &doge_main);
    let doge_main_sh = encode_p2sh_address(&hash_b, &doge_main);
    assert!(doge_main_pkh.starts_with('D'));
    assert!(validate_address(&doge_main_pkh, &doge_main));
    assert!(validate_address(&doge_main_sh, &doge_main));
    assert!(!validate_address(&doge_main_pkh, &doge_test));
    assert!(!validate_address(&doge_main_pkh, &btc_main));
    assert!(encode_p2wpkh_address(&hash_a, &doge_main).is_err());

    // Dogecoin Testnet: P2PKH (0x71 -> n...), P2SH (0xc4 -> 2...)
    let doge_test_pkh = encode_p2pkh_address(&hash_a, &doge_test);
    let doge_test_sh = encode_p2sh_address(&hash_b, &doge_test);
    assert!(validate_address(&doge_test_pkh, &doge_test));
    assert!(validate_address(&doge_test_sh, &doge_test));
    assert!(!validate_address(&doge_test_pkh, &doge_main));
    assert!(!validate_address(&doge_test_pkh, &btc_test));
}

#[test]
fn rejects_corrupted_checksums_mixed_case_and_whitespace() {
    let btc_main = UtxoChainParams::bitcoin(NetworkMode::Mainnet);
    let doge_main = UtxoChainParams::dogecoin(NetworkMode::Mainnet);

    let valid_btc = encode_p2wpkh_address(&[0xab; 20], &btc_main).unwrap();
    let valid_doge = encode_p2pkh_address(&[0xcd; 20], &doge_main);

    // Flip last character to corrupt checksum
    let mut bad_btc = valid_btc.clone();
    let last = bad_btc.pop().unwrap();
    bad_btc.push(if last == 'q' { 'p' } else { 'q' });
    assert!(!validate_address(&bad_btc, &btc_main));

    let mut bad_doge = valid_doge.clone();
    let dlast = bad_doge.pop().unwrap();
    bad_doge.push(if dlast == '1' { '2' } else { '1' });
    assert!(!validate_address(&bad_doge, &doge_main));

    // Mixed-case Bech32 must be rejected
    let mixed = format!("BC1q{}", &valid_btc[4..]);
    assert!(!validate_address(&mixed, &btc_main));

    // Leading/trailing whitespace and empty string must be rejected
    assert!(!validate_address("", &btc_main));
    assert!(!validate_address(&format!(" {valid_btc}"), &btc_main));
    assert!(!validate_address(&format!("{valid_doge} "), &doge_main));
}

// ===========================================================================
// 2. Exact Integer Satoshi Conversion Edge Cases
// ===========================================================================

#[test]
fn satoshi_conversion_handles_fractional_scales_and_edge_cases() {
    // Fractional decimals with varying scales (including trailing zeros where .to_string().parse::<u64>() fails!)
    assert_eq!(
        decimal_to_satoshis(Decimal::from_str("0").unwrap()).unwrap(),
        0
    );
    assert_eq!(
        decimal_to_satoshis(Decimal::from_str("0.00000000").unwrap()).unwrap(),
        0
    );
    assert_eq!(
        decimal_to_satoshis(Decimal::from_str("0.00000001").unwrap()).unwrap(),
        1
    );
    assert_eq!(
        decimal_to_satoshis(Decimal::from_str("0.1").unwrap()).unwrap(),
        10_000_000
    );
    assert_eq!(
        decimal_to_satoshis(Decimal::from_str("0.10000000").unwrap()).unwrap(),
        10_000_000
    );
    assert_eq!(
        decimal_to_satoshis(Decimal::from_str("1.50000000").unwrap()).unwrap(),
        150_000_000
    );
    assert_eq!(
        decimal_to_satoshis(Decimal::from_str("0.12345678").unwrap()).unwrap(),
        12_345_678
    );
    assert_eq!(
        decimal_to_satoshis(Decimal::from_str("21000000").unwrap()).unwrap(),
        2_100_000_000_000_000
    );
    // Large Dogecoin supply (~150B DOGE) fits cleanly in u64 koinu
    assert_eq!(
        decimal_to_satoshis(Decimal::from_str("150000000000").unwrap()).unwrap(),
        15_000_000_000_000_000_000
    );

    // Round-trip back to Decimal
    assert_eq!(
        satoshis_to_decimal(12_345_678),
        Decimal::from_str("0.12345678").unwrap()
    );
    assert_eq!(satoshis_to_decimal(0), Decimal::ZERO);

    // Reject negative, >8 decimals, and u64 overflow
    assert!(decimal_to_satoshis(Decimal::from_str("-0.00000001").unwrap()).is_err());
    assert!(decimal_to_satoshis(Decimal::from_str("0.000000001").unwrap()).is_err());
    assert!(decimal_to_satoshis(Decimal::from_str("1.000000005").unwrap()).is_err());
    assert!(decimal_to_satoshis(Decimal::from_str("200000000000").unwrap()).is_err());

    // Blockbook coins/kvB -> sat/vB conversions
    assert_eq!(
        coins_per_kvb_to_sat_per_vb(Decimal::from_str("0.01").unwrap()),
        Some(1_000)
    );
    assert_eq!(
        coins_per_kvb_to_sat_per_vb(Decimal::from_str("0.0001").unwrap()),
        Some(10)
    );
    assert_eq!(
        coins_per_kvb_to_sat_per_vb(Decimal::from_str("0.000015").unwrap()),
        Some(2) // rounded up
    );
    assert_eq!(
        coins_per_kvb_to_sat_per_vb(Decimal::from_str("-1").unwrap()),
        None
    );
    assert_eq!(coins_per_kvb_to_sat_per_vb(Decimal::ZERO), None);
}

// ===========================================================================
// 3. Coin Selection, Change/Dust Logic & Signing Payload Contract
// ===========================================================================

#[test]
fn coin_selection_largest_first_change_and_derivation_paths() {
    let params = UtxoChainParams::bitcoin(NetworkMode::Mainnet);
    let addr_1 = encode_p2wpkh_address(&[0x01; 20], &params).unwrap();
    let addr_2 = encode_p2wpkh_address(&[0x02; 20], &params).unwrap();
    let to_addr = encode_p2wpkh_address(&[0x09; 20], &params).unwrap();
    let change_addr = encode_p2wpkh_address(&[0x0a; 20], &params).unwrap();

    let spk_1 = address_to_script_pubkey_hex(&addr_1, &params).unwrap();
    let spk_2 = address_to_script_pubkey_hex(&addr_2, &params).unwrap();

    let utxos = vec![
        UtxoInput {
            tx_hash: txid(0xaa),
            vout: 0,
            address: addr_1.clone(),
            derivation_path: "m/84'/0'/0'/0/1".to_string(),
            script_pubkey: spk_1.clone(),
            amount_satoshis: 30_000,
        },
        UtxoInput {
            tx_hash: txid(0xbb),
            vout: 1,
            address: addr_2.clone(),
            derivation_path: "m/84'/0'/0'/0/2".to_string(),
            script_pubkey: spk_2.clone(),
            amount_satoshis: 100_000,
        },
        UtxoInput {
            tx_hash: txid(0xcc),
            vout: 0,
            address: addr_2.clone(),
            derivation_path: "m/84'/0'/0'/0/2".to_string(),
            script_pubkey: spk_2.clone(),
            amount_satoshis: 80_000,
        },
    ];

    // Request 150_000 sats at 10 sat/vB -> should pick 100k + 80k = 180k (largest first), skipping 30k!
    let built = select_and_build_tx(&params, &utxos, &to_addr, &change_addr, 150_000, 10).unwrap();
    assert!(built.payload.is_segwit);
    assert_eq!(built.payload.network, NetworkMode::Mainnet);
    assert_eq!(built.payload.locktime, 0);
    assert_eq!(built.payload.inputs.len(), 2);
    assert_eq!(built.payload.inputs[0].tx_hash, txid(0xbb));
    assert_eq!(built.payload.inputs[0].derivation_path, "m/84'/0'/0'/0/2");
    assert_eq!(built.payload.inputs[0].script_pubkey, spk_2);
    assert_eq!(built.payload.inputs[1].tx_hash, txid(0xcc));
    // Both inputs share derivation_path m/84'/0'/0'/0/2 -> deduplicated in derivation_paths
    assert_eq!(built.derivation_paths, vec!["m/84'/0'/0'/0/2".to_string()]);
    assert_eq!(built.payload.outputs.len(), 2);
    assert_eq!(built.payload.outputs[0].amount_satoshis, 150_000);
    assert_eq!(
        built.payload.outputs[1].script_pubkey,
        address_to_script_pubkey_hex(&change_addr, &params).unwrap()
    );
    assert_eq!(
        built.payload.outputs[0].amount_satoshis
            + built.payload.outputs[1].amount_satoshis
            + built.fee_satoshis,
        180_000
    );

    // Request 190_000 sats -> needs all 3 UTXOs (100k + 80k + 30k = 210k), preserves both unique paths in order!
    let built_all =
        select_and_build_tx(&params, &utxos, &to_addr, &change_addr, 190_000, 10).unwrap();
    assert_eq!(built_all.payload.inputs.len(), 3);
    assert_eq!(
        built_all.derivation_paths,
        vec!["m/84'/0'/0'/0/2".to_string(), "m/84'/0'/0'/0/1".to_string()]
    );
}

#[test]
fn sub_dust_change_is_absorbed_into_fee_and_dust_withdrawal_rejected() {
    let params = UtxoChainParams::bitcoin(NetworkMode::Mainnet);
    let from_addr = encode_p2wpkh_address(&[0x01; 20], &params).unwrap();
    let to_addr = encode_p2wpkh_address(&[0x02; 20], &params).unwrap();
    let spk = address_to_script_pubkey_hex(&from_addr, &params).unwrap();

    // 1 P2WPKH input (68) + overhead (11) + 2 P2WPKH outputs (31 + 31) = 141 vB -> fee_with_change @ 10 sat/vB = 1410 sats.
    // With input = 10_000 and send = 8_200: change would be 10_000 - 8_200 - 1_410 = 390 < 546 (dust!).
    // So change output MUST be omitted and remainder (1_800 sats) becomes the fee.
    let utxos = vec![UtxoInput {
        tx_hash: txid(0x11),
        vout: 0,
        address: from_addr.clone(),
        derivation_path: "m/84'/0'/0'/0/0".to_string(),
        script_pubkey: spk,
        amount_satoshis: 10_000,
    }];

    let built = select_and_build_tx(&params, &utxos, &to_addr, &from_addr, 8_200, 10).unwrap();
    assert_eq!(built.payload.outputs.len(), 1);
    assert_eq!(built.change_amount_satoshis, 0);
    assert_eq!(built.payload.outputs[0].amount_satoshis, 8_200);
    assert_eq!(built.fee_satoshis, 1_800);

    // Dust withdrawal (< 546 sats on BTC) must be rejected
    let dust_err = select_and_build_tx(&params, &utxos, &to_addr, &from_addr, 500, 10).unwrap_err();
    assert!(matches!(dust_err, SigwardError::Validation(_)));

    // Insufficient balance must return InsufficientBalance
    let insuff_err =
        select_and_build_tx(&params, &utxos, &to_addr, &from_addr, 9_500, 10).unwrap_err();
    assert!(matches!(
        insuff_err,
        SigwardError::InsufficientBalance { .. }
    ));
}

#[test]
fn dogecoin_unsigned_payload_is_non_segwit_with_one_million_dust_floor() {
    let params = UtxoChainParams::dogecoin(NetworkMode::Mainnet);
    let from_addr = encode_p2pkh_address(&[0x31; 20], &params);
    let to_addr = encode_p2pkh_address(&[0x32; 20], &params);
    let spk = address_to_script_pubkey_hex(&from_addr, &params).unwrap();

    let utxos = vec![UtxoInput {
        tx_hash: txid(0x55),
        vout: 2,
        address: from_addr.clone(),
        derivation_path: "m/44'/3'/0'/0/0".to_string(),
        script_pubkey: spk,
        amount_satoshis: 500_000_000, // 5 DOGE
    }];

    // 0.005 DOGE (500_000 koinu) < 1_000_000 koinu dust threshold -> rejected
    assert!(select_and_build_tx(&params, &utxos, &to_addr, &from_addr, 500_000, 1_000).is_err());

    // 2 DOGE at 1_000 koinu/vB -> valid legacy non-SegWit tx
    let built =
        select_and_build_tx(&params, &utxos, &to_addr, &from_addr, 200_000_000, 1_000).unwrap();
    assert!(!built.payload.is_segwit);
    assert_eq!(built.payload.network, NetworkMode::Mainnet);
    assert_eq!(built.payload.outputs.len(), 2);
    // 10 overhead + 148 in + 34 out + 34 change = 226 bytes * 1_000 = 226_000 koinu (0.00226 DOGE)
    assert_eq!(built.fee_satoshis, 226_000);
    assert_eq!(
        built.change_amount_satoshis,
        500_000_000 - 200_000_000 - 226_000
    );
}

// ===========================================================================
// 4. Wiremock Integration Tests: Esplora (Bitcoin)
// ===========================================================================

#[tokio::test]
async fn wiremock_esplora_adapter_balance_fee_build_broadcast_status_and_height() {
    let server = MockServer::start().await;
    let params = UtxoChainParams::bitcoin(NetworkMode::Mainnet);
    let from_addr = encode_p2wpkh_address(&[0x10; 20], &params).unwrap();
    let to_addr = encode_p2wpkh_address(&[0x20; 20], &params).unwrap();
    let btc = sample_asset(ChainId::Bitcoin, "BTC", "0.0005");
    let broadcast_txid = txid(0xde);

    // Tip height + hash
    Mock::given(method("GET"))
        .and(path("/blocks/tip/height"))
        .respond_with(ResponseTemplate::new(200).set_body_string("860100"))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/blocks/tip/hash"))
        .respond_with(ResponseTemplate::new(200).set_body_string(txid(0x01)))
        .mount(&server)
        .await;

    // Balance (confirmed = 250_000 - 50_000 = 200_000 sats; unconfirmed = 10_000 - 25_000 = -15_000 sats)
    Mock::given(method("GET"))
        .and(path(format!("/address/{from_addr}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "address": from_addr,
            "chain_stats": { "funded_txo_sum": 250000, "spent_txo_sum": 50000 },
            "mempool_stats": { "funded_txo_sum": 10000, "spent_txo_sum": 25000 }
        })))
        .mount(&server)
        .await;

    // Fee estimates
    Mock::given(method("GET"))
        .and(path("/fee-estimates"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "1": 32.4,
            "3": 18.0,
            "6": 14.2,
            "12": 7.1,
            "25": 4.0
        })))
        .mount(&server)
        .await;

    // Broadcast POST /tx
    let raw_signed_bytes = vec![0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0xab, 0xcd];
    Mock::given(method("POST"))
        .and(path("/tx"))
        .and(body_string(hex::encode(&raw_signed_bytes)))
        .respond_with(ResponseTemplate::new(200).set_body_string(&broadcast_txid))
        .mount(&server)
        .await;

    // Confirmed tx status (block 860095 -> 860100 - 860095 + 1 = 6 confirmations >= 3)
    Mock::given(method("GET"))
        .and(path(format!("/tx/{broadcast_txid}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "txid": broadcast_txid,
            "fee": 2538,
            "status": {
                "confirmed": true,
                "block_height": 860095,
                "block_hash": txid(0x77)
            }
        })))
        .mount(&server)
        .await;

    // Unknown tx status (404)
    let unknown_txid = txid(0x99);
    Mock::given(method("GET"))
        .and(path(format!("/tx/{unknown_txid}")))
        .respond_with(ResponseTemplate::new(404).set_body_string("Transaction not found"))
        .mount(&server)
        .await;

    let adapter = UtxoAdapter::bitcoin(NetworkMode::Mainnet, server.uri()).unwrap();

    // Latest height
    assert_eq!(adapter.get_latest_block_height().await.unwrap(), 860_100);

    // Balance
    let bal = adapter.get_balance(&from_addr, &btc).await.unwrap();
    assert_eq!(bal.chain, ChainId::Bitcoin);
    assert_eq!(bal.atomic_confirmed, 200_000);
    assert_eq!(bal.confirmed, Decimal::from_str("0.002").unwrap());
    assert_eq!(bal.unconfirmed, Decimal::from_str("-0.00015").unwrap());

    // Tiered fee estimate
    let fee = adapter
        .estimate_fee(&FeeEstimateRequest {
            asset: btc.clone(),
            from_address: Some(from_addr.clone()),
            to_address: to_addr.clone(),
            amount: Decimal::from_str("0.001").unwrap(),
            fee_level: FeeLevel::Standard,
        })
        .await
        .unwrap();
    assert_eq!(fee.chain, ChainId::Bitcoin);
    assert_eq!(fee.fee_asset_id, "BTC");
    assert!(fee.economy < fee.standard);
    assert!(fee.standard < fee.priority);
    assert_eq!(fee.gas_limit, Some(141));
    assert_eq!(fee.unit_price.as_deref(), Some("18 sat/vB"));

    // Build unsigned tx & verify signer JSON payload schema
    let spk = address_to_script_pubkey_hex(&from_addr, &params).unwrap();
    let unsigned = adapter
        .build_unsigned_tx(&BuildTxRequest {
            asset: btc.clone(),
            from_address: from_addr.clone(),
            from_derivation_path: "m/84'/0'/0'/0/0".to_string(),
            to_address: to_addr.clone(),
            memo_tag: None,
            amount: Decimal::from_str("0.00100000").unwrap(),
            fee_level: FeeLevel::Standard,
            nonce: None,
            utxos: vec![UtxoInput {
                tx_hash: txid(0x42),
                vout: 1,
                address: from_addr.clone(),
                derivation_path: "m/84'/0'/0'/0/7".to_string(),
                script_pubkey: spk.clone(),
                amount_satoshis: 200_000,
            }],
            change_address: None,
            metadata: serde_json::Value::Null,
        })
        .await
        .unwrap();

    let payload: UnsignedUtxoPayload = serde_json::from_slice(&unsigned.unsigned_payload).unwrap();
    assert_eq!(payload.network, NetworkMode::Mainnet);
    assert!(payload.is_segwit);
    assert_eq!(payload.locktime, 0);
    assert_eq!(payload.inputs.len(), 1);
    assert_eq!(payload.inputs[0].derivation_path, "m/84'/0'/0'/0/7");
    assert_eq!(payload.inputs[0].script_pubkey, spk);
    assert_eq!(
        unsigned.derivation_paths,
        vec!["m/84'/0'/0'/0/7".to_string()]
    );
    assert_eq!(payload.outputs.len(), 2);
    assert_eq!(payload.outputs[0].amount_satoshis, 100_000);
    // 141 vB * 18 sat/vB = 2538 sats
    assert_eq!(
        unsigned.estimated_fee,
        Decimal::from_str("0.00002538").unwrap()
    );
    assert_eq!(
        payload.outputs[1].amount_satoshis,
        200_000 - 100_000 - 2_538
    );

    // Broadcast
    let broadcast = adapter
        .broadcast_tx(&SignedTx {
            chain: ChainId::Bitcoin,
            signed_payload: raw_signed_bytes,
            tx_hash: Some(broadcast_txid.clone()),
            metadata: serde_json::Value::Null,
        })
        .await
        .unwrap();
    assert_eq!(broadcast.tx_hash, broadcast_txid);

    // Status confirmed
    let status = adapter.get_tx_status(&broadcast_txid).await.unwrap();
    assert_eq!(status.state, OnChainTxState::Confirmed);
    assert_eq!(status.confirmations, 6);
    assert_eq!(status.block_height, Some(860_095));
    assert_eq!(
        status.fee_paid,
        Some(Decimal::from_str("0.00002538").unwrap())
    );

    // Status unknown (404)
    let unknown = adapter.get_tx_status(&unknown_txid).await.unwrap();
    assert_eq!(unknown.state, OnChainTxState::Unknown);
    assert_eq!(unknown.confirmations, 0);
}

#[tokio::test]
async fn wiremock_esplora_monitor_does_not_skip_confirmations_when_multiple_blocks_pass() {
    let server = MockServer::start().await;
    let params = UtxoChainParams::bitcoin(NetworkMode::Mainnet);
    let watched_addr = encode_p2wpkh_address(&[0x44; 20], &params).unwrap();
    let watched_spk = address_to_script_pubkey_hex(&watched_addr, &params).unwrap();
    let sender_addr = encode_p2wpkh_address(&[0x55; 20], &params).unwrap();

    // Tip jumped from cursor 850_000 -> 850_005 (5 blocks elapsed!)
    Mock::given(method("GET"))
        .and(path("/blocks/tip/height"))
        .respond_with(ResponseTemplate::new(200).set_body_string("850005"))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/blocks/tip/hash"))
        .respond_with(ResponseTemplate::new(200).set_body_string(txid(0xfe)))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path(format!("/address/{watched_addr}/txs")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            // 1. Ancient deposit at block 849_990 (11 confs at cursor 850_000 >= 3) -> MUST be skipped
            {
                "txid": txid(0x01),
                "status": { "confirmed": true, "block_height": 849990, "block_hash": txid(0xa1) },
                "vin": [{ "prevout": { "scriptpubkey_address": sender_addr } }],
                "vout": [{ "scriptpubkey": watched_spk, "scriptpubkey_address": watched_addr, "value": 50000 }]
            },
            // 2. Deposit at block 849_999 (had 2 confs < 3 at cursor 850_000) -> MUST emit with 7 confs now!
            {
                "txid": txid(0x02),
                "status": { "confirmed": true, "block_height": 849999, "block_hash": txid(0xa2) },
                "vin": [{ "prevout": { "scriptpubkey_address": sender_addr } }],
                "vout": [
                    { "scriptpubkey": "00140000000000000000000000000000000000000000", "scriptpubkey_address": sender_addr, "value": 10000 },
                    { "scriptpubkey": watched_spk, "scriptpubkey_address": watched_addr, "value": 120000 }
                ]
            },
            // 3. Intermediate block 850_001 -> MUST emit with 5 confs
            {
                "txid": txid(0x03),
                "status": { "confirmed": true, "block_height": 850001, "block_hash": txid(0xa3) },
                "vin": [{ "prevout": { "scriptpubkey_address": sender_addr } }],
                "vout": [{ "scriptpubkey": watched_spk, "scriptpubkey_address": watched_addr, "value": 75000 }]
            },
            // 4. Intermediate block 850_004 -> MUST emit with 2 confs
            {
                "txid": txid(0x04),
                "status": { "confirmed": true, "block_height": 850004, "block_hash": txid(0xa4) },
                "vin": [{ "prevout": { "scriptpubkey_address": sender_addr } }],
                "vout": [{ "scriptpubkey": watched_spk, "scriptpubkey_address": watched_addr, "value": 90000 }]
            },
            // 5. Mempool unconfirmed deposit -> MUST emit with 0 confs
            {
                "txid": txid(0x05),
                "status": { "confirmed": false },
                "vin": [{ "prevout": { "scriptpubkey_address": sender_addr } }],
                "vout": [{ "scriptpubkey": watched_spk, "scriptpubkey_address": watched_addr, "value": 60000 }]
            }
        ])))
        .mount(&server)
        .await;

    let config = UtxoConfig::new(ChainId::Bitcoin, NetworkMode::Mainnet, server.uri())
        .unwrap()
        .with_required_confirmations(3);
    let monitor = UtxoMonitor::new(config).unwrap();

    let prev_cursor = SyncCursor {
        last_block_height: 850_000,
        last_block_hash: Some(txid(0xaa)),
    };
    let res = monitor
        .poll_deposits(
            &[WatchedAddress {
                address: watched_addr.clone(),
                memo_tag: None,
                asset_id: "BTC".to_string(),
                derivation_path: "m/84'/0'/0'/0/5".to_string(),
            }],
            Some(&prev_cursor),
        )
        .await
        .unwrap();

    assert_eq!(res.new_cursor.last_block_height, 850_005);
    assert_eq!(res.new_cursor.last_block_hash, Some(txid(0xfe)));
    assert_eq!(res.deposits.len(), 4);

    // Block 849_999 (vout 1)
    assert_eq!(res.deposits[0].tx_hash, txid(0x02));
    assert_eq!(res.deposits[0].output_index, Some(1));
    assert_eq!(res.deposits[0].amount_atomic, Some(120_000));
    assert_eq!(
        res.deposits[0].script_pubkey.as_deref(),
        Some(watched_spk.as_str())
    );
    assert_eq!(res.deposits[0].confirmations, 7);
    assert_eq!(res.deposits[0].block_height, Some(849_999));

    // Block 850_001 (vout 0)
    assert_eq!(res.deposits[1].tx_hash, txid(0x03));
    assert_eq!(res.deposits[1].output_index, Some(0));
    assert_eq!(res.deposits[1].confirmations, 5);
    assert_eq!(res.deposits[1].block_height, Some(850_001));

    // Block 850_004 (vout 0)
    assert_eq!(res.deposits[2].tx_hash, txid(0x04));
    assert_eq!(res.deposits[2].confirmations, 2);
    assert_eq!(res.deposits[2].block_height, Some(850_004));

    // Mempool (0 confs)
    assert_eq!(res.deposits[3].tx_hash, txid(0x05));
    assert_eq!(res.deposits[3].confirmations, 0);
    assert_eq!(res.deposits[3].block_height, None);
    assert_eq!(res.deposits[3].amount_atomic, Some(60_000));
}

// ===========================================================================
// 5. Wiremock Integration Tests: Blockbook v2 (Dogecoin & Litecoin)
// ===========================================================================

#[tokio::test]
async fn wiremock_blockbook_dogecoin_live_fees_balance_broadcast_fallback_and_monitor() {
    let server = MockServer::start().await;
    let params = UtxoChainParams::dogecoin(NetworkMode::Mainnet);
    let addr = encode_p2pkh_address(&[0x77; 20], &params);
    let dest_addr = encode_p2pkh_address(&[0x88; 20], &params);
    let spk = address_to_script_pubkey_hex(&addr, &params).unwrap();
    let doge = sample_asset(ChainId::Dogecoin, "DOGE", "50");
    let sent_txid = txid(0xc0);
    let raw_bytes = vec![0x01, 0x00, 0x00, 0x00, 0xaa, 0xbb];
    let raw_hex = hex::encode(&raw_bytes);

    // Blockbook /api/v2 status
    Mock::given(method("GET"))
        .and(path("/api/v2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "blockbook": { "bestHeight": 5400100 },
            "backend": { "blocks": 5400100, "bestBlockHash": txid(0xb0) }
        })))
        .mount(&server)
        .await;

    // Balance (without details=txs)
    Mock::given(method("GET"))
        .and(path(format!("/api/v2/address/{addr}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "address": addr,
            "balance": "12550000000",
            "unconfirmedBalance": "500000000"
        })))
        .with_priority(10)
        .mount(&server)
        .await;

    // Monitor address txs (?details=txs)
    Mock::given(method("GET"))
        .and(path(format!("/api/v2/address/{addr}")))
        .and(query_param("details", "txs"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "address": addr,
            "balance": "12550000000",
            "unconfirmedBalance": "0",
            "transactions": [
                {
                    "txid": txid(0xd1),
                    "blockHeight": 5400098,
                    "blockHash": txid(0xb1),
                    "confirmations": 3,
                    "vin": [{ "addresses": [dest_addr] }],
                    "vout": [
                        { "n": 2, "value": "5000000000", "hex": spk, "addresses": [addr] }
                    ]
                }
            ]
        })))
        .with_priority(1)
        .mount(&server)
        .await;

    // Live Blockbook estimatefee (0.015 / 0.025 / 0.05 DOGE per kvB -> 1500 / 2500 / 5000 koinu/vB)
    Mock::given(method("GET"))
        .and(path("/api/v2/estimatefee/12"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "result": "0.015" })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v2/estimatefee/6"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "result": "0.025" })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v2/estimatefee/2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "result": "0.05" })))
        .mount(&server)
        .await;

    // Broadcast: POST /api/v2/sendtx/ returns 405 -> falls back cleanly to GET /api/v2/sendtx/{hex}
    Mock::given(method("POST"))
        .and(path("/api/v2/sendtx/"))
        .respond_with(ResponseTemplate::new(405))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v2/sendtx/{raw_hex}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "result": sent_txid })))
        .mount(&server)
        .await;

    // Tx status
    Mock::given(method("GET"))
        .and(path(format!("/api/v2/tx/{sent_txid}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "txid": sent_txid,
            "blockHeight": 5400099,
            "blockHash": txid(0xb2),
            "confirmations": 2,
            "fees": "565000"
        })))
        .mount(&server)
        .await;

    let adapter = Arc::new(UtxoAdapter::dogecoin(NetworkMode::Mainnet, server.uri()).unwrap());

    assert_eq!(adapter.get_latest_block_height().await.unwrap(), 5_400_100);

    let bal = adapter.get_balance(&addr, &doge).await.unwrap();
    assert_eq!(bal.atomic_confirmed, 12_550_000_000);
    assert_eq!(bal.confirmed, Decimal::from_str("125.5").unwrap());
    assert_eq!(bal.unconfirmed, Decimal::from_str("5").unwrap());

    // Live Dogecoin fee estimation (226 bytes * 1500/2500/5000 koinu/vB — NOT hardcoded 1_000_000!)
    let fee = adapter
        .estimate_fee(&FeeEstimateRequest {
            asset: doge.clone(),
            from_address: Some(addr.clone()),
            to_address: dest_addr.clone(),
            amount: Decimal::from_str("100").unwrap(),
            fee_level: FeeLevel::Standard,
        })
        .await
        .unwrap();
    assert_eq!(fee.gas_limit, Some(226));
    assert_eq!(fee.economy, Decimal::from_str("0.00339").unwrap()); // 226 * 1500 = 339_000 koinu
    assert_eq!(fee.standard, Decimal::from_str("0.00565").unwrap()); // 226 * 2500 = 565_000 koinu
    assert_eq!(fee.priority, Decimal::from_str("0.0113").unwrap()); // 226 * 5000 = 1_130_000 koinu

    // Broadcast fallback GET
    let bc = adapter
        .broadcast_tx(&SignedTx {
            chain: ChainId::Dogecoin,
            signed_payload: raw_bytes,
            tx_hash: None,
            metadata: serde_json::Value::Null,
        })
        .await
        .unwrap();
    assert_eq!(bc.tx_hash, sent_txid);

    // Status confirming (2 < 6 required confirmations)
    let st = adapter.get_tx_status(&sent_txid).await.unwrap();
    assert_eq!(st.state, OnChainTxState::Confirming);
    assert_eq!(st.confirmations, 2);
    assert_eq!(st.fee_paid, Some(Decimal::from_str("0.00565").unwrap()));

    // Monitor via Blockbook
    let monitor = UtxoMonitor::from_adapter(adapter);
    let poll = monitor
        .poll_deposits(
            &[WatchedAddress {
                address: addr.clone(),
                memo_tag: None,
                asset_id: "DOGE".to_string(),
                derivation_path: "m/44'/3'/0'/0/0".to_string(),
            }],
            Some(&SyncCursor {
                last_block_height: 5_400_095,
                last_block_hash: None,
            }),
        )
        .await
        .unwrap();
    assert_eq!(poll.new_cursor.last_block_height, 5_400_100);
    assert_eq!(poll.deposits.len(), 1);
    assert_eq!(poll.deposits[0].tx_hash, txid(0xd1));
    assert_eq!(poll.deposits[0].output_index, Some(2));
    assert_eq!(poll.deposits[0].amount, Decimal::from_str("50").unwrap());
    assert_eq!(poll.deposits[0].amount_atomic, Some(5_000_000_000));
    assert_eq!(poll.deposits[0].confirmations, 3);
    assert_eq!(
        poll.deposits[0].script_pubkey.as_deref(),
        Some(spk.as_str())
    );
}

#[tokio::test]
async fn wiremock_blockbook_litecoin_handles_negative_one_fee_fallback_safely() {
    let server = MockServer::start().await;
    let params = UtxoChainParams::litecoin(NetworkMode::Testnet);
    let dest = encode_p2wpkh_address(&[0x42; 20], &params).unwrap();
    let ltc = sample_asset(ChainId::Litecoin, "LTC", "0.01");

    for blocks in [12, 6, 2] {
        Mock::given(method("GET"))
            .and(path(format!("/api/v2/estimatefee/{blocks}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "result": "-1" })))
            .mount(&server)
            .await;
    }

    let config = UtxoConfig::new(ChainId::Litecoin, NetworkMode::Testnet, server.uri())
        .unwrap()
        .with_backend(UtxoBackendKind::Blockbook);
    let adapter = UtxoAdapter::new(config).unwrap();

    let fee = adapter
        .estimate_fee(&FeeEstimateRequest {
            asset: ltc,
            from_address: None,
            to_address: dest,
            amount: Decimal::from_str("1").unwrap(),
            fee_level: FeeLevel::Priority,
        })
        .await
        .unwrap();

    assert!(fee.economy > Decimal::ZERO);
    assert!(fee.economy <= fee.standard);
    assert!(fee.standard <= fee.priority);
    assert_eq!(fee.unit_price.as_deref(), Some("15 sat/vB"));
}

// ===========================================================================
// 6. Batched Consolidation Sweeper Tests (BTC Esplora & DOGE Blockbook)
// ===========================================================================

#[tokio::test]
async fn wiremock_btc_sweeper_consolidates_qualifying_utxos_and_skips_dust_and_uneconomic() {
    let server = MockServer::start().await;
    let params = UtxoChainParams::bitcoin(NetworkMode::Mainnet);
    let addr_1 = encode_p2wpkh_address(&[0x11; 20], &params).unwrap();
    let addr_2 = encode_p2wpkh_address(&[0x22; 20], &params).unwrap();
    let addr_3 = encode_p2wpkh_address(&[0x33; 20], &params).unwrap();
    let omnibus = encode_p2wpkh_address(&[0x99; 20], &params).unwrap();

    let spk_1 = address_to_script_pubkey_hex(&addr_1, &params).unwrap();
    let spk_2 = address_to_script_pubkey_hex(&addr_2, &params).unwrap();
    let spk_3 = address_to_script_pubkey_hex(&addr_3, &params).unwrap();
    let omnibus_spk = address_to_script_pubkey_hex(&omnibus, &params).unwrap();
    let btc = sample_asset(ChainId::Bitcoin, "BTC", "0.0005"); // 50_000 sats

    // Live fee rate: standard = 20 sat/vB -> marginal P2WPKH input fee = 68 * 20 = 1_360 sats
    Mock::given(method("GET"))
        .and(path("/fee-estimates"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "1": 35.0,
            "6": 20.0,
            "25": 10.0
        })))
        .mount(&server)
        .await;

    // addr_3 has empty source.utxos -> sweeper fetches live UTXOs via Esplora /address/{addr}/utxo!
    Mock::given(method("GET"))
        .and(path(format!("/address/{addr_3}/utxo")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            {
                "txid": txid(0x33),
                "vout": 0,
                "value": 60000,
                "status": { "confirmed": true, "block_height": 860000 }
            },
            {
                "txid": txid(0x34),
                "vout": 1,
                "value": 25000,
                "status": { "confirmed": false } // unconfirmed -> skipped in live discovery
            }
        ])))
        .mount(&server)
        .await;

    let adapter = Arc::new(UtxoAdapter::bitcoin(NetworkMode::Mainnet, server.uri()).unwrap());
    let sweeper = UtxoSweeper::from_adapter(adapter);

    let plan = sweeper
        .plan_sweep(&SweepRequest {
            asset: btc.clone(),
            fee_asset: btc.clone(),
            sources: vec![
                SweepSource {
                    address: addr_1.clone(),
                    derivation_path: "m/84'/0'/0'/0/1".to_string(),
                    balance: Decimal::from_str("0.000815").unwrap(),
                    utxos: vec![
                        // Qualifying UTXO: 80_000 sats
                        UtxoInput {
                            tx_hash: txid(0x11),
                            vout: 0,
                            address: addr_1.clone(),
                            derivation_path: "m/84'/0'/0'/0/1".to_string(),
                            script_pubkey: spk_1.clone(),
                            amount_satoshis: 80_000,
                        },
                        // Dust UTXO: 400 sats (< 546) -> SKIP
                        UtxoInput {
                            tx_hash: txid(0x12),
                            vout: 0,
                            address: addr_1.clone(),
                            derivation_path: "m/84'/0'/0'/0/1".to_string(),
                            script_pubkey: spk_1.clone(),
                            amount_satoshis: 400,
                        },
                        // Uneconomic UTXO: 1_100 sats (>= 546 dust, but <= 1_360 marginal fee) -> SKIP
                        UtxoInput {
                            tx_hash: txid(0x13),
                            vout: 1,
                            address: addr_1.clone(),
                            derivation_path: "m/84'/0'/0'/0/1".to_string(),
                            script_pubkey: spk_1.clone(),
                            amount_satoshis: 1_100,
                        },
                    ],
                },
                SweepSource {
                    address: addr_2.clone(),
                    derivation_path: "m/84'/0'/0'/0/2".to_string(),
                    balance: Decimal::from_str("0.0004").unwrap(),
                    utxos: vec![
                        // Qualifying UTXO: 40_000 sats
                        UtxoInput {
                            tx_hash: txid(0x21),
                            vout: 2,
                            address: addr_2.clone(),
                            derivation_path: "m/84'/0'/0'/0/2".to_string(),
                            script_pubkey: spk_2.clone(),
                            amount_satoshis: 40_000,
                        },
                    ],
                },
                // Live-fetched source
                SweepSource {
                    address: addr_3.clone(),
                    derivation_path: "m/84'/0'/0'/0/3".to_string(),
                    balance: Decimal::from_str("0.0006").unwrap(),
                    utxos: vec![],
                },
            ],
            omnibus_address: omnibus.clone(),
            fee_level: FeeLevel::Standard,
        })
        .await
        .unwrap()
        .expect("sweep plan should be generated");

    assert_eq!(plan.chain, ChainId::Bitcoin);
    assert_eq!(plan.dest_address, omnibus);
    assert!(plan.needs_gas_funding.is_none());

    let unsigned = plan.unsigned_tx.expect("unsigned sweep tx must exist");
    let payload: UnsignedUtxoPayload = serde_json::from_slice(&unsigned.unsigned_payload).unwrap();

    // Qualifying inputs: 80_000 (addr_1), 60_000 (addr_3), 40_000 (addr_2) -> total 180_000 sats
    assert_eq!(payload.inputs.len(), 3);
    assert!(payload.is_segwit);
    assert_eq!(payload.outputs.len(), 1);
    assert_eq!(payload.outputs[0].script_pubkey, omnibus_spk);

    // Verify exact per-input derivation_path & script_pubkey preserved in descending order
    assert_eq!(payload.inputs[0].amount_satoshis, 80_000);
    assert_eq!(payload.inputs[0].derivation_path, "m/84'/0'/0'/0/1");
    assert_eq!(payload.inputs[0].script_pubkey, spk_1);

    assert_eq!(payload.inputs[1].amount_satoshis, 60_000);
    assert_eq!(payload.inputs[1].derivation_path, "m/84'/0'/0'/0/3");
    assert_eq!(payload.inputs[1].script_pubkey, spk_3);

    assert_eq!(payload.inputs[2].amount_satoshis, 40_000);
    assert_eq!(payload.inputs[2].derivation_path, "m/84'/0'/0'/0/2");
    assert_eq!(payload.inputs[2].script_pubkey, spk_2);

    assert_eq!(
        unsigned.derivation_paths,
        vec![
            "m/84'/0'/0'/0/1".to_string(),
            "m/84'/0'/0'/0/3".to_string(),
            "m/84'/0'/0'/0/2".to_string(),
        ]
    );

    // vBytes = 11 overhead + 3 * 68 inputs + 31 output = 246 vB; fee @ 20 sat/vB = 4_920 sats
    assert_eq!(plan.estimated_fee, Decimal::from_str("0.0000492").unwrap());
    assert_eq!(plan.total_amount, Decimal::from_str("0.0017508").unwrap());
    assert_eq!(payload.outputs[0].amount_satoshis, 180_000 - 4_920);
    assert_eq!(plan.source_addresses.len(), 3);
    assert_eq!(unsigned.metadata["skipped_dust_or_uneconomic_inputs"], 2);
}

#[tokio::test]
async fn wiremock_sweeper_returns_none_when_below_min_sweep_or_all_dust() {
    let server = MockServer::start().await;
    let params = UtxoChainParams::dogecoin(NetworkMode::Mainnet);
    let src_addr = encode_p2pkh_address(&[0x61; 20], &params);
    let omnibus = encode_p2pkh_address(&[0x62; 20], &params);
    let spk = address_to_script_pubkey_hex(&src_addr, &params).unwrap();
    let doge = sample_asset(ChainId::Dogecoin, "DOGE", "50"); // min_sweep = 50 DOGE

    for blocks in [12, 6, 2] {
        Mock::given(method("GET"))
            .and(path(format!("/api/v2/estimatefee/{blocks}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "result": "0.01" })))
            .mount(&server)
            .await;
    }

    let adapter = Arc::new(UtxoAdapter::dogecoin(NetworkMode::Mainnet, server.uri()).unwrap());
    let sweeper = UtxoSweeper::from_adapter(adapter);

    // 20 DOGE < 50 DOGE min_sweep -> None
    let plan = sweeper
        .plan_sweep(&SweepRequest {
            asset: doge.clone(),
            fee_asset: doge,
            sources: vec![SweepSource {
                address: src_addr.clone(),
                derivation_path: "m/44'/3'/0'/0/0".to_string(),
                balance: Decimal::from_str("20").unwrap(),
                utxos: vec![UtxoInput {
                    tx_hash: txid(0x70),
                    vout: 0,
                    address: src_addr,
                    derivation_path: "m/44'/3'/0'/0/0".to_string(),
                    script_pubkey: spk,
                    amount_satoshis: 2_000_000_000, // 20 DOGE
                }],
            }],
            omnibus_address: omnibus,
            fee_level: FeeLevel::Standard,
        })
        .await
        .unwrap();

    assert!(plan.is_none());
}

#[tokio::test]
async fn wiremock_esplora_fee_clamping_and_mempool_space_format_and_json_contract() {
    let server = MockServer::start().await;
    let params = UtxoChainParams::bitcoin(NetworkMode::Mainnet);
    let from_addr = encode_p2wpkh_address(&[0x15; 20], &params).unwrap();
    let to_addr = encode_p2wpkh_address(&[0x25; 20], &params).unwrap();
    let spk = address_to_script_pubkey_hex(&from_addr, &params).unwrap();
    let btc = sample_asset(ChainId::Bitcoin, "BTC", "0.0005");

    // Mempool.space JSON with extreme out-of-range values to verify floor (1) & ceiling (1000) clamping
    Mock::given(method("GET"))
        .and(path("/fee-estimates"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "fastestFee": 50000,
            "halfHourFee": 25,
            "economyFee": 0
        })))
        .mount(&server)
        .await;

    let adapter = UtxoAdapter::bitcoin(NetworkMode::Mainnet, server.uri()).unwrap();
    let fee = adapter
        .estimate_fee(&FeeEstimateRequest {
            asset: btc.clone(),
            from_address: Some(from_addr.clone()),
            to_address: to_addr.clone(),
            amount: Decimal::from_str("0.01").unwrap(),
            fee_level: FeeLevel::Priority,
        })
        .await
        .unwrap();

    // Clamped to floor=1, standard=25, ceiling=1000 sat/vB for 141 vB
    assert_eq!(fee.economy, Decimal::from_str("0.00000141").unwrap());
    assert_eq!(fee.standard, Decimal::from_str("0.00003525").unwrap());
    assert_eq!(fee.priority, Decimal::from_str("0.00141").unwrap());
    assert_eq!(fee.unit_price.as_deref(), Some("1000 sat/vB"));

    // Verify exact raw JSON schema keys expected by sigward-signer
    let unsigned = adapter
        .build_unsigned_tx(&BuildTxRequest {
            asset: btc,
            from_address: from_addr.clone(),
            from_derivation_path: "m/84'/0'/0'/0/0".to_string(),
            to_address: to_addr,
            memo_tag: None,
            amount: Decimal::from_str("0.005").unwrap(),
            fee_level: FeeLevel::Standard,
            nonce: None,
            utxos: vec![UtxoInput {
                tx_hash: txid(0xef),
                vout: 0,
                address: from_addr,
                derivation_path: "m/84'/0'/0'/0/3".to_string(),
                script_pubkey: spk.clone(),
                amount_satoshis: 1_000_000,
            }],
            change_address: None,
            metadata: serde_json::Value::Null,
        })
        .await
        .unwrap();

    let raw_json: serde_json::Value = serde_json::from_slice(&unsigned.unsigned_payload).unwrap();
    assert_eq!(raw_json["network"], "mainnet");
    assert_eq!(raw_json["is_segwit"], true);
    assert_eq!(raw_json["locktime"], 0);
    assert_eq!(raw_json["inputs"][0]["tx_hash"], txid(0xef));
    assert_eq!(raw_json["inputs"][0]["vout"], 0);
    assert_eq!(raw_json["inputs"][0]["amount_satoshis"], 1_000_000);
    assert_eq!(raw_json["inputs"][0]["script_pubkey"], spk);
    assert_eq!(raw_json["inputs"][0]["derivation_path"], "m/84'/0'/0'/0/3");
    assert!(raw_json["outputs"][0]["script_pubkey"].is_string());
    assert_eq!(raw_json["outputs"][0]["amount_satoshis"], 500_000);
}

#[tokio::test]
async fn wiremock_blockbook_post_broadcast_and_dogecoin_batched_consolidation_sweep() {
    let server = MockServer::start().await;
    let params = UtxoChainParams::dogecoin(NetworkMode::Mainnet);
    let src_1 = encode_p2pkh_address(&[0x51; 20], &params);
    let src_2 = encode_p2pkh_address(&[0x52; 20], &params);
    let omnibus = encode_p2pkh_address(&[0x59; 20], &params);
    let spk_1 = address_to_script_pubkey_hex(&src_1, &params).unwrap();
    let spk_2 = address_to_script_pubkey_hex(&src_2, &params).unwrap();
    let omnibus_spk = address_to_script_pubkey_hex(&omnibus, &params).unwrap();
    let doge = sample_asset(ChainId::Dogecoin, "DOGE", "50");

    // Blockbook POST /api/v2/sendtx/ direct success
    let raw_bytes = vec![0x01, 0x00, 0x00, 0x00, 0x01, 0xde, 0xad];
    let expected_txid = txid(0xab);
    Mock::given(method("POST"))
        .and(path("/api/v2/sendtx/"))
        .and(body_string(hex::encode(&raw_bytes)))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "result": expected_txid })))
        .mount(&server)
        .await;

    // Live Blockbook fee rates: 0.01 DOGE/kvB = 1_000 koinu/vB
    for blocks in [12, 6, 2] {
        Mock::given(method("GET"))
            .and(path(format!("/api/v2/estimatefee/{blocks}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "result": "0.01" })))
            .mount(&server)
            .await;
    }

    let adapter = Arc::new(UtxoAdapter::dogecoin(NetworkMode::Mainnet, server.uri()).unwrap());
    let broadcast = adapter
        .broadcast_tx(&SignedTx {
            chain: ChainId::Dogecoin,
            signed_payload: raw_bytes,
            tx_hash: None,
            metadata: serde_json::Value::Null,
        })
        .await
        .unwrap();
    assert_eq!(broadcast.tx_hash, expected_txid);

    // Batched Dogecoin sweep across 2 deposit addresses + 1 dust UTXO (< 1_000_000 koinu)
    let sweeper = UtxoSweeper::from_adapter(adapter);
    let plan = sweeper
        .plan_sweep(&SweepRequest {
            asset: doge.clone(),
            fee_asset: doge,
            sources: vec![
                SweepSource {
                    address: src_1.clone(),
                    derivation_path: "m/44'/3'/0'/0/1".to_string(),
                    balance: Decimal::from_str("40.005").unwrap(),
                    utxos: vec![
                        UtxoInput {
                            tx_hash: txid(0x81),
                            vout: 0,
                            address: src_1.clone(),
                            derivation_path: "m/44'/3'/0'/0/1".to_string(),
                            script_pubkey: spk_1.clone(),
                            amount_satoshis: 4_000_000_000, // 40 DOGE
                        },
                        UtxoInput {
                            tx_hash: txid(0x82),
                            vout: 1,
                            address: src_1,
                            derivation_path: "m/44'/3'/0'/0/1".to_string(),
                            script_pubkey: spk_1,
                            amount_satoshis: 500_000, // 0.005 DOGE (< 0.01 DOGE dust) -> SKIP
                        },
                    ],
                },
                SweepSource {
                    address: src_2.clone(),
                    derivation_path: "m/44'/3'/0'/0/2".to_string(),
                    balance: Decimal::from_str("30").unwrap(),
                    utxos: vec![UtxoInput {
                        tx_hash: txid(0x83),
                        vout: 0,
                        address: src_2,
                        derivation_path: "m/44'/3'/0'/0/2".to_string(),
                        script_pubkey: spk_2,
                        amount_satoshis: 3_000_000_000, // 30 DOGE
                    }],
                },
            ],
            omnibus_address: omnibus.clone(),
            fee_level: FeeLevel::Standard,
        })
        .await
        .unwrap()
        .expect("dogecoin sweep plan should be built");

    let unsigned = plan.unsigned_tx.unwrap();
    let payload: UnsignedUtxoPayload = serde_json::from_slice(&unsigned.unsigned_payload).unwrap();
    assert!(!payload.is_segwit);
    assert_eq!(payload.inputs.len(), 2);
    assert_eq!(payload.outputs.len(), 1);
    assert_eq!(payload.outputs[0].script_pubkey, omnibus_spk);
    assert_eq!(
        unsigned.derivation_paths,
        vec!["m/44'/3'/0'/0/1".to_string(), "m/44'/3'/0'/0/2".to_string(),]
    );
    // 10 overhead + 2 * 148 legacy inputs + 34 output = 340 bytes * 1_000 koinu/byte = 340_000 koinu (0.0034 DOGE)
    assert_eq!(plan.estimated_fee, Decimal::from_str("0.0034").unwrap());
    assert_eq!(payload.outputs[0].amount_satoshis, 7_000_000_000 - 340_000);
}

#[tokio::test]
async fn wiremock_litecoin_esplora_backend_support() {
    let server = MockServer::start().await;
    let params = UtxoChainParams::litecoin(NetworkMode::Mainnet);
    let addr = encode_p2wpkh_address(&[0x66; 20], &params).unwrap();
    let ltc = sample_asset(ChainId::Litecoin, "LTC", "0.05");

    Mock::given(method("GET"))
        .and(path(format!("/address/{addr}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "address": addr,
            "chain_stats": { "funded_txo_sum": 500000000, "spent_txo_sum": 0 },
            "mempool_stats": { "funded_txo_sum": 0, "spent_txo_sum": 0 }
        })))
        .mount(&server)
        .await;

    let config = UtxoConfig::new(ChainId::Litecoin, NetworkMode::Mainnet, server.uri())
        .unwrap()
        .with_backend(UtxoBackendKind::Esplora);
    let adapter = UtxoAdapter::new(config).unwrap();

    let bal = adapter.get_balance(&addr, &ltc).await.unwrap();
    assert_eq!(bal.chain, ChainId::Litecoin);
    assert_eq!(bal.confirmed, Decimal::from_str("5").unwrap());
    assert_eq!(bal.atomic_confirmed, 500_000_000);
}
