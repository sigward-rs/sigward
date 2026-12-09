//! Unit and `wiremock` FullNode HTTP API tests for the TRON chain engine.

use std::str::FromStr;
use std::sync::Arc;

use rust_decimal::Decimal;
use serde_json::json;
use sha2::{Digest, Sha256};
use sigward_models::{
    AddressStrategy, AssetConfig, ChainId, FeeLevel, NetworkMode, SigwardError, TokenStandard,
};
use wiremock::matchers::{body_partial_json, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use crate::traits::{
    BuildTxRequest, ChainAdapter, ChainMonitor, ChainSweeper, FeeEstimateRequest, OnChainTxState,
    SignedTx, SweepRequest, SweepSource, SyncCursor, WatchedAddress,
};

use super::adapter::TronAdapter;
use super::address::{
    base58_to_evm_hex, base58_to_hex41, decode_tron_message, decode_u256_hex_to_u128,
    encode_balance_of_params, encode_transfer_params, evm_hex_to_base58, evm_hex_to_hex41,
    hex41_to_base58, hex41_to_evm_hex, topic_to_base58, validate_tron_address, verify_tx_id,
    TRC20_TRANSFER_TOPIC,
};
use super::client::{TronConfig, TronUnsignedTxPayload};
use super::monitor::TronMonitor;
use super::sweeper::{TronSweepConfig, TronSweeper};

// Canonical mainnet USDT TRC-20 contract address & known hex forms.
const USDT_CONTRACT_B58: &str = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t";
const USDT_CONTRACT_HEX41: &str = "41a614f803b6fd780986a42c78ec9c7f77e6ded13c";
const USDT_CONTRACT_EVM_HEX: &str = "0xa614f803b6fd780986a42c78ec9c7f77e6ded13c";
const USDT_CONTRACT_EVM_BARE: &str = "a614f803b6fd780986a42c78ec9c7f77e6ded13c";

fn deterministic_tron_addr(seed_byte: u8) -> (String, String, String) {
    let evm = [seed_byte; 20];
    let evm_bare = hex::encode(evm);
    let hex41 = format!("41{evm_bare}");
    let b58 = hex41_to_base58(&hex41).expect("valid deterministic tron addr");
    (b58, hex41, evm_bare)
}

fn trx_asset() -> AssetConfig {
    AssetConfig {
        asset_id: "TRX".to_string(),
        symbol: "TRX".to_string(),
        name: "TRON".to_string(),
        chain: ChainId::Tron,
        decimals: 6,
        contract_address: None,
        token_standard: None,
        min_deposit: Decimal::from(10),
        min_sweep: Decimal::from(50),
        required_confirmations: 19,
        address_strategy: AddressStrategy::UniqueDerived,
        fee_asset_id: "TRX".to_string(),
        enabled: true,
    }
}

fn usdt_trc20_asset() -> AssetConfig {
    AssetConfig {
        asset_id: "USDT_TRX".to_string(),
        symbol: "USDT".to_string(),
        name: "Tether USD (TRC-20)".to_string(),
        chain: ChainId::Tron,
        decimals: 6,
        contract_address: Some(USDT_CONTRACT_B58.to_string()),
        token_standard: Some(TokenStandard::Trc20),
        min_deposit: Decimal::from(5),
        min_sweep: Decimal::from(20),
        required_confirmations: 19,
        address_strategy: AddressStrategy::UniqueDerived,
        fee_asset_id: "TRX".to_string(),
        enabled: true,
    }
}

fn make_raw_tx_json(raw_data_bytes: &[u8]) -> (String, String, serde_json::Value) {
    let raw_data_hex = hex::encode(raw_data_bytes);
    let tx_id = hex::encode(Sha256::digest(raw_data_bytes));
    let tx = json!({
        "visible": false,
        "txID": tx_id,
        "raw_data": {
            "contract": [],
            "ref_block_bytes": "abcd",
            "ref_block_hash": "0102030405060708",
            "expiration": 1735689600000_i64,
            "timestamp": 1735689540000_i64
        },
        "raw_data_hex": raw_data_hex
    });
    (tx_id, raw_data_hex, tx)
}

async fn mount_chain_parameters(server: &MockServer, energy_sun: i64, bandwidth_sun: i64) {
    Mock::given(method("POST"))
        .and(path("/wallet/getchainparameters"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "chainParameter": [
                { "key": "getEnergyFee", "value": energy_sun },
                { "key": "getTransactionFee", "value": bandwidth_sun },
                { "key": "getCreateAccountFee", "value": 100000 }
            ]
        })))
        .mount(server)
        .await;
}

// ---------------------------------------------------------------------------
// 1. Address Validation, Bidirectional Conversions & TRC-20 ABI Tests
// ---------------------------------------------------------------------------

#[test]
fn base58check_address_validation_and_bidirectional_conversion() {
    assert!(validate_tron_address(USDT_CONTRACT_B58));
    assert_eq!(
        base58_to_hex41(USDT_CONTRACT_B58).unwrap(),
        USDT_CONTRACT_HEX41
    );
    assert_eq!(
        hex41_to_base58(USDT_CONTRACT_HEX41).unwrap(),
        USDT_CONTRACT_B58
    );
    assert_eq!(
        base58_to_evm_hex(USDT_CONTRACT_B58).unwrap(),
        USDT_CONTRACT_EVM_HEX
    );
    assert_eq!(
        hex41_to_evm_hex(USDT_CONTRACT_HEX41).unwrap(),
        USDT_CONTRACT_EVM_HEX
    );
    assert_eq!(
        evm_hex_to_hex41(USDT_CONTRACT_EVM_HEX).unwrap(),
        USDT_CONTRACT_HEX41
    );
    assert_eq!(
        evm_hex_to_hex41(USDT_CONTRACT_EVM_BARE).unwrap(),
        USDT_CONTRACT_HEX41
    );
    assert_eq!(
        evm_hex_to_base58(USDT_CONTRACT_EVM_HEX).unwrap(),
        USDT_CONTRACT_B58
    );
    assert_eq!(
        evm_hex_to_base58(USDT_CONTRACT_EVM_BARE).unwrap(),
        USDT_CONTRACT_B58
    );

    // Reject corrupted checksum, wrong prefix, wrong length, whitespace, EVM format.
    let mut bad_checksum = USDT_CONTRACT_B58.to_string();
    bad_checksum.pop();
    bad_checksum.push('u');
    assert!(!validate_tron_address(&bad_checksum));
    assert!(!validate_tron_address(""));
    assert!(!validate_tron_address(
        " TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t "
    ));
    assert!(!validate_tron_address(USDT_CONTRACT_EVM_HEX));
    assert!(!validate_tron_address("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa")); // BTC 0x00 prefix
    assert!(!validate_tron_address("TShort"));

    // Wrong prefix byte (0x42 instead of 0x41) with valid Base58Check checksum must fail.
    let mut wrong_prefix = [0u8; 21];
    wrong_prefix[0] = 0x42;
    let wrong_b58 = bs58::encode(&wrong_prefix).with_check().into_string();
    assert!(!validate_tron_address(&wrong_b58));
    assert!(hex41_to_base58("42a614f803b6fd780986a42c78ec9c7f77e6ded13c").is_err());

    // 32-byte ABI log topic decoding.
    let topic = format!("000000000000000000000000{USDT_CONTRACT_EVM_BARE}");
    assert_eq!(topic_to_base58(&topic).unwrap(), USDT_CONTRACT_B58);
    let dirty_topic = format!("000000000000000000000001{USDT_CONTRACT_EVM_BARE}");
    assert!(topic_to_base58(&dirty_topic).is_err());
}

#[test]
fn trc20_abi_parameter_encoding_and_uint256_decoding() {
    let bal_param = encode_balance_of_params(USDT_CONTRACT_B58).unwrap();
    assert_eq!(bal_param.len(), 64);
    assert_eq!(
        bal_param,
        format!("000000000000000000000000{USDT_CONTRACT_EVM_BARE}")
    );

    // 100.5 USDT (6 decimals) = 100_500_000 = 0x05fd8220
    let transfer_param = encode_transfer_params(USDT_CONTRACT_B58, 100_500_000).unwrap();
    assert_eq!(transfer_param.len(), 128);
    assert_eq!(
        &transfer_param[..64],
        format!("000000000000000000000000{USDT_CONTRACT_EVM_BARE}")
    );
    assert_eq!(
        &transfer_param[64..],
        "0000000000000000000000000000000000000000000000000000000005fd8220"
    );

    // Large > u64::MAX u128 encoding
    let big: u128 = (1u128 << 80) + 42;
    let big_param = encode_transfer_params(USDT_CONTRACT_B58, big).unwrap();
    assert_eq!(decode_u256_hex_to_u128(&big_param[64..]).unwrap(), big);

    // Decode edge cases
    assert_eq!(decode_u256_hex_to_u128("").unwrap(), 0);
    assert_eq!(decode_u256_hex_to_u128("0x0").unwrap(), 0);
    assert_eq!(
        decode_u256_hex_to_u128("0000000000000000000000000000000000000000000000000000000005f5e100")
            .unwrap(),
        100_000_000
    );
    assert_eq!(
        decode_u256_hex_to_u128("00000000000000000000000000000000ffffffffffffffffffffffffffffffff")
            .unwrap(),
        u128::MAX
    );
    // Overflow (upper 128 bits non-zero)
    assert!(decode_u256_hex_to_u128(
        "0000000000000000000000000000000100000000000000000000000000000000"
    )
    .is_err());
}

#[test]
fn tx_id_sha256_verification_and_message_decoding() {
    let raw = b"tron-raw-data-protobuf-bytes";
    let (tx_id, raw_hex, _) = make_raw_tx_json(raw);
    assert_eq!(verify_tx_id(&tx_id, &raw_hex).unwrap(), tx_id);
    assert!(verify_tx_id(&tx_id, "deadbeef").is_err());
    assert!(verify_tx_id("not-a-valid-txid", &raw_hex).is_err());

    let hex_err = hex::encode("Contract validate error : balance is not sufficient");
    assert_eq!(
        decode_tron_message(&hex_err),
        "Contract validate error : balance is not sufficient"
    );
    assert_eq!(decode_tron_message("plain text error"), "plain text error");
}

// ---------------------------------------------------------------------------
// 2. wiremock FullNode TronAdapter Tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn adapter_get_balance_native_and_trc20_with_api_key_header() {
    let server = MockServer::start().await;
    let (addr_b58, addr_hex41, addr_evm_bare) = deterministic_tron_addr(0x11);
    let (empty_b58, empty_hex41, _) = deterministic_tron_addr(0x22);

    Mock::given(method("POST"))
        .and(path("/wallet/getaccount"))
        .and(header("TRON-PRO-API-KEY", "secret-grid-key"))
        .and(body_partial_json(json!({
            "address": addr_hex41,
            "visible": false
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "address": addr_hex41,
            "balance": 123_456_789_u64
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/wallet/getaccount"))
        .and(body_partial_json(json!({
            "address": empty_hex41,
            "visible": false
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(&server)
        .await;

    let expected_bal_param = format!("000000000000000000000000{addr_evm_bare}");
    Mock::given(method("POST"))
        .and(path("/wallet/triggerconstantcontract"))
        .and(header("TRON-PRO-API-KEY", "secret-grid-key"))
        .and(body_partial_json(json!({
            "owner_address": addr_hex41,
            "contract_address": USDT_CONTRACT_HEX41,
            "function_selector": "balanceOf(address)",
            "parameter": expected_bal_param,
            "visible": false
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "result": { "result": true },
            "constant_result": ["000000000000000000000000000000000000000000000000000000000ee6b280"]
        })))
        .mount(&server)
        .await;

    let config =
        TronConfig::new(server.uri(), NetworkMode::Mainnet).with_api_key("secret-grid-key");
    let adapter = TronAdapter::new(config).unwrap();

    // Native TRX balance: 123.456789 TRX
    let trx_bal = adapter.get_balance(&addr_b58, &trx_asset()).await.unwrap();
    assert_eq!(trx_bal.chain, ChainId::Tron);
    assert_eq!(trx_bal.asset_id, "TRX");
    assert_eq!(trx_bal.atomic_confirmed, 123_456_789);
    assert_eq!(trx_bal.confirmed, Decimal::from_str("123.456789").unwrap());

    // Unactivated account returns 0 TRX
    let zero_bal = adapter.get_balance(&empty_b58, &trx_asset()).await.unwrap();
    assert_eq!(zero_bal.atomic_confirmed, 0);
    assert_eq!(zero_bal.confirmed, Decimal::ZERO);

    // TRC-20 USDT balance: 0x0ee6b280 = 250_000_000 = 250 USDT
    let usdt_bal = adapter
        .get_balance(&addr_b58, &usdt_trc20_asset())
        .await
        .unwrap();
    assert_eq!(usdt_bal.asset_id, "USDT_TRX");
    assert_eq!(usdt_bal.atomic_confirmed, 250_000_000);
    assert_eq!(usdt_bal.confirmed, Decimal::from(250));
}

#[tokio::test]
async fn adapter_estimate_fee_native_and_trc20() {
    let server = MockServer::start().await;
    let (from_b58, from_hex41, _) = deterministic_tron_addr(0x11);
    let (to_b58, _, _) = deterministic_tron_addr(0x22);

    mount_chain_parameters(&server, 420, 1_000).await;

    Mock::given(method("POST"))
        .and(path("/wallet/triggerconstantcontract"))
        .and(body_partial_json(json!({
            "owner_address": from_hex41,
            "contract_address": USDT_CONTRACT_HEX41,
            "function_selector": "transfer(address,uint256)",
            "visible": false
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "result": { "result": true },
            "energy_used": 65_000_u64
        })))
        .mount(&server)
        .await;

    let adapter = TronAdapter::new(TronConfig::new(server.uri(), NetworkMode::Mainnet)).unwrap();

    // Native TRX: 270 bytes * 1000 sun = 0.27 TRX economy
    let native_fee = adapter
        .estimate_fee(&FeeEstimateRequest {
            asset: trx_asset(),
            from_address: Some(from_b58.clone()),
            to_address: to_b58.clone(),
            amount: Decimal::from(100),
            fee_level: FeeLevel::Standard,
        })
        .await
        .unwrap();
    assert_eq!(native_fee.fee_asset_id, "TRX");
    assert_eq!(native_fee.economy, Decimal::from_str("0.27").unwrap());
    assert!(native_fee.economy < native_fee.standard);
    assert!(native_fee.standard < native_fee.priority);

    // TRC-20: 65,000 * 420 + 350 * 1000 = 27,300,000 + 350,000 = 27.65 TRX economy
    let trc20_fee = adapter
        .estimate_fee(&FeeEstimateRequest {
            asset: usdt_trc20_asset(),
            from_address: Some(from_b58),
            to_address: to_b58,
            amount: Decimal::from(50),
            fee_level: FeeLevel::Standard,
        })
        .await
        .unwrap();
    assert_eq!(trc20_fee.fee_asset_id, "TRX");
    assert_eq!(trc20_fee.economy, Decimal::from_str("27.65").unwrap());
    assert_eq!(trc20_fee.gas_limit, Some(65_000));
    assert!(trc20_fee.economy < trc20_fee.standard);
    assert!(trc20_fee.standard < trc20_fee.priority);
}

#[tokio::test]
async fn adapter_build_unsigned_tx_native_and_trc20_verifies_txid_digest() {
    let server = MockServer::start().await;
    let (from_b58, from_hex41, _) = deterministic_tron_addr(0x31);
    let (to_b58, to_hex41, _) = deterministic_tron_addr(0x32);

    mount_chain_parameters(&server, 420, 1_000).await;

    let (native_tx_id, native_raw_hex, native_tx_json) =
        make_raw_tx_json(b"native-trx-transfer-raw-bytes");
    Mock::given(method("POST"))
        .and(path("/wallet/createtransaction"))
        .and(body_partial_json(json!({
            "owner_address": from_hex41,
            "to_address": to_hex41,
            "amount": 15_500_000_u64,
            "visible": false
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(native_tx_json))
        .mount(&server)
        .await;

    let expected_transfer_param = encode_transfer_params(&to_b58, 42_000_000).unwrap();
    Mock::given(method("POST"))
        .and(path("/wallet/triggerconstantcontract"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "result": { "result": true },
            "energy_used": 64_285_u64
        })))
        .mount(&server)
        .await;

    let (trc20_tx_id, trc20_raw_hex, trc20_tx_json) =
        make_raw_tx_json(b"trc20-usdt-transfer-raw-bytes");
    Mock::given(method("POST"))
        .and(path("/wallet/triggersmartcontract"))
        .and(body_partial_json(json!({
            "owner_address": from_hex41,
            "contract_address": USDT_CONTRACT_HEX41,
            "function_selector": "transfer(address,uint256)",
            "parameter": expected_transfer_param,
            "visible": false
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "result": { "result": true },
            "transaction": trc20_tx_json
        })))
        .mount(&server)
        .await;

    let adapter = TronAdapter::new(TronConfig::new(server.uri(), NetworkMode::Mainnet)).unwrap();

    // 1. Native TRX unsigned tx
    let native_unsigned = adapter
        .build_unsigned_tx(&BuildTxRequest {
            asset: trx_asset(),
            from_address: from_b58.clone(),
            from_derivation_path: "m/44'/195'/0'/0/0".to_string(),
            to_address: to_b58.clone(),
            memo_tag: None,
            amount: Decimal::from_str("15.5").unwrap(),
            fee_level: FeeLevel::Standard,
            nonce: None,
            utxos: Vec::new(),
            change_address: None,
            metadata: serde_json::Value::Null,
        })
        .await
        .unwrap();

    assert_eq!(native_unsigned.chain, ChainId::Tron);
    assert_eq!(native_unsigned.asset_id, "TRX");
    assert_eq!(native_unsigned.derivation_paths, vec!["m/44'/195'/0'/0/0"]);
    let decoded_native: TronUnsignedTxPayload =
        serde_json::from_slice(&native_unsigned.unsigned_payload).unwrap();
    assert_eq!(decoded_native.tx_id, native_tx_id);
    assert_eq!(decoded_native.raw_data_hex, native_raw_hex);
    assert!(verify_tx_id(&decoded_native.tx_id, &decoded_native.raw_data_hex).is_ok());

    // 2. TRC-20 unsigned tx
    let trc20_unsigned = adapter
        .build_unsigned_tx(&BuildTxRequest {
            asset: usdt_trc20_asset(),
            from_address: from_b58,
            from_derivation_path: "m/44'/195'/0'/0/5".to_string(),
            to_address: to_b58,
            memo_tag: None,
            amount: Decimal::from(42),
            fee_level: FeeLevel::Priority,
            nonce: None,
            utxos: Vec::new(),
            change_address: None,
            metadata: serde_json::Value::Null,
        })
        .await
        .unwrap();

    assert_eq!(trc20_unsigned.asset_id, "USDT_TRX");
    assert_eq!(trc20_unsigned.fee_asset_id, "TRX");
    assert_eq!(trc20_unsigned.derivation_paths, vec!["m/44'/195'/0'/0/5"]);
    let decoded_trc20: TronUnsignedTxPayload =
        serde_json::from_slice(&trc20_unsigned.unsigned_payload).unwrap();
    assert_eq!(decoded_trc20.tx_id, trc20_tx_id);
    assert_eq!(decoded_trc20.raw_data_hex, trc20_raw_hex);
    assert!(trc20_unsigned.metadata.get("fee_limit_sun").is_some());
}

#[tokio::test]
async fn adapter_build_unsigned_tx_rejects_mismatched_txid() {
    let server = MockServer::start().await;
    let (from_b58, _, _) = deterministic_tron_addr(0x41);
    let (to_b58, _, _) = deterministic_tron_addr(0x42);

    mount_chain_parameters(&server, 420, 1_000).await;

    Mock::given(method("POST"))
        .and(path("/wallet/createtransaction"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "txID": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "raw_data": {},
            "raw_data_hex": "deadbeef"
        })))
        .mount(&server)
        .await;

    let adapter = TronAdapter::new(TronConfig::new(server.uri(), NetworkMode::Testnet)).unwrap();
    let err = adapter
        .build_unsigned_tx(&BuildTxRequest {
            asset: trx_asset(),
            from_address: from_b58,
            from_derivation_path: "m/44'/195'/0'/0/0".to_string(),
            to_address: to_b58,
            memo_tag: None,
            amount: Decimal::from(5),
            fee_level: FeeLevel::Economy,
            nonce: None,
            utxos: Vec::new(),
            change_address: None,
            metadata: serde_json::Value::Null,
        })
        .await
        .unwrap_err();

    assert!(matches!(err, SigwardError::Rpc(_)));
    assert!(err.to_string().contains("digest mismatch"));
}

#[tokio::test]
async fn adapter_broadcast_tx_success_and_rejection() {
    let server = MockServer::start().await;
    let (tx_id, raw_hex, _) = make_raw_tx_json(b"signed-tx-body");
    let signed_payload = serde_json::to_vec(&json!({
        "txID": tx_id,
        "raw_data": {},
        "raw_data_hex": raw_hex,
        "signature": ["11".repeat(65)]
    }))
    .unwrap();

    Mock::given(method("POST"))
        .and(path("/wallet/broadcasttransaction"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "result": true,
            "txid": tx_id
        })))
        .up_to_n_times(1)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/wallet/broadcasttransaction"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "result": false,
            "code": "TAPOS_ERROR",
            "message": hex::encode("Tapos check error")
        })))
        .mount(&server)
        .await;

    let adapter = TronAdapter::new(TronConfig::new(server.uri(), NetworkMode::Mainnet)).unwrap();

    let res = adapter
        .broadcast_tx(&SignedTx {
            chain: ChainId::Tron,
            signed_payload: signed_payload.clone(),
            tx_hash: Some(tx_id.clone()),
            metadata: serde_json::Value::Null,
        })
        .await
        .unwrap();
    assert_eq!(res.chain, ChainId::Tron);
    assert_eq!(res.tx_hash, tx_id);

    let err = adapter
        .broadcast_tx(&SignedTx {
            chain: ChainId::Tron,
            signed_payload,
            tx_hash: Some(tx_id),
            metadata: serde_json::Value::Null,
        })
        .await
        .unwrap_err();
    assert!(matches!(err, SigwardError::BroadcastFailed(_)));
    assert!(err.to_string().contains("Tapos check error"));
}

#[tokio::test]
async fn adapter_get_tx_status_confirmed_confirming_pending_failed_unknown_and_height() {
    let server = MockServer::start().await;

    // Head block height = 60_000_020
    Mock::given(method("POST"))
        .and(path("/wallet/getnowblock"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "blockID": "0000000003938714abcdef",
            "block_header": { "raw_data": { "number": 60_000_020_u64 } }
        })))
        .mount(&server)
        .await;

    // 1. Confirmed (block 60_000_000 -> 21 confirmations >= 19)
    Mock::given(method("POST"))
        .and(path("/wallet/gettransactionbyid"))
        .and(body_partial_json(json!({ "value": "tx_confirmed" })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "txID": "tx_confirmed",
            "ret": [{ "contractRet": "SUCCESS" }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/wallet/gettransactioninfobyid"))
        .and(body_partial_json(json!({ "value": "tx_confirmed" })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "tx_confirmed",
            "fee": 27_650_000_u64,
            "blockNumber": 60_000_000_u64,
            "receipt": { "result": "SUCCESS" }
        })))
        .mount(&server)
        .await;

    // 2. Confirming (block 60_000_015 -> 6 confirmations < 19)
    Mock::given(method("POST"))
        .and(path("/wallet/gettransactionbyid"))
        .and(body_partial_json(json!({ "value": "tx_confirming" })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "txID": "tx_confirming",
            "ret": [{ "contractRet": "SUCCESS" }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/wallet/gettransactioninfobyid"))
        .and(body_partial_json(json!({ "value": "tx_confirming" })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "tx_confirming",
            "fee": 270_000_u64,
            "blockNumber": 60_000_015_u64
        })))
        .mount(&server)
        .await;

    // 3. Pending (in gettransactionbyid, empty {} in gettransactioninfobyid)
    Mock::given(method("POST"))
        .and(path("/wallet/gettransactionbyid"))
        .and(body_partial_json(json!({ "value": "tx_pending" })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "txID": "tx_pending",
            "ret": [{ "contractRet": "SUCCESS" }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/wallet/gettransactioninfobyid"))
        .and(body_partial_json(json!({ "value": "tx_pending" })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(&server)
        .await;

    // 4. Failed (OUT_OF_ENERGY)
    Mock::given(method("POST"))
        .and(path("/wallet/gettransactionbyid"))
        .and(body_partial_json(json!({ "value": "tx_failed" })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "txID": "tx_failed",
            "ret": [{ "contractRet": "OUT_OF_ENERGY" }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/wallet/gettransactioninfobyid"))
        .and(body_partial_json(json!({ "value": "tx_failed" })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "tx_failed",
            "fee": 15_000_000_u64,
            "blockNumber": 60_000_010_u64,
            "result": "FAILED",
            "resMessage": hex::encode("Not enough energy"),
            "receipt": { "result": "OUT_OF_ENERGY" }
        })))
        .mount(&server)
        .await;

    // 5. Unknown (empty {} in both)
    Mock::given(method("POST"))
        .and(path("/wallet/gettransactionbyid"))
        .and(body_partial_json(json!({ "value": "tx_unknown" })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/wallet/gettransactioninfobyid"))
        .and(body_partial_json(json!({ "value": "tx_unknown" })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(&server)
        .await;

    let adapter = TronAdapter::new(TronConfig::new(server.uri(), NetworkMode::Mainnet)).unwrap();

    assert_eq!(adapter.get_latest_block_height().await.unwrap(), 60_000_020);

    let confirmed = adapter.get_tx_status("tx_confirmed").await.unwrap();
    assert_eq!(confirmed.state, OnChainTxState::Confirmed);
    assert_eq!(confirmed.confirmations, 21);
    assert_eq!(confirmed.block_height, Some(60_000_000));
    assert_eq!(
        confirmed.fee_paid,
        Some(Decimal::from_str("27.65").unwrap())
    );

    let confirming = adapter.get_tx_status("tx_confirming").await.unwrap();
    assert_eq!(confirming.state, OnChainTxState::Confirming);
    assert_eq!(confirming.confirmations, 6);

    let pending = adapter.get_tx_status("tx_pending").await.unwrap();
    assert_eq!(pending.state, OnChainTxState::Pending);
    assert_eq!(pending.confirmations, 0);

    let failed = adapter.get_tx_status("tx_failed").await.unwrap();
    assert_eq!(failed.state, OnChainTxState::Failed);
    assert!(failed
        .failure_reason
        .as_deref()
        .unwrap()
        .contains("OUT_OF_ENERGY"));

    let unknown = adapter.get_tx_status("tx_unknown").await.unwrap();
    assert_eq!(unknown.state, OnChainTxState::Unknown);
}

// ---------------------------------------------------------------------------
// 3. wiremock TronMonitor Block-Scan Tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn monitor_scans_bounded_chunk_detecting_native_trx_and_trc20_deposits() {
    let server = MockServer::start().await;
    let (sender_b58, sender_hex41, sender_evm_bare) = deterministic_tron_addr(0x01);
    let (watched_b58, watched_hex41, watched_evm_bare) = deterministic_tron_addr(0x02);
    let (_, unwatched_hex41, unwatched_evm_bare) = deterministic_tron_addr(0x03);
    let (_, _, unknown_contract_bare) = deterministic_tron_addr(0x99);

    // Head height is 110; cursor starts at 100; max_blocks_per_poll = 2 -> scans ONLY 101 and 102!
    Mock::given(method("POST"))
        .and(path("/wallet/getnowblock"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "blockID": "block_110",
            "block_header": { "raw_data": { "number": 110_u64 } }
        })))
        .mount(&server)
        .await;

    // Block 101: 1 successful native TRX deposit to watched, 1 FAILED native TRX to watched, 1 to unwatched
    Mock::given(method("POST"))
        .and(path("/wallet/getblockbynum"))
        .and(body_partial_json(json!({ "num": 101_u64 })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "blockID": "block_101_hash",
            "block_header": { "raw_data": { "number": 101_u64 } },
            "transactions": [
                {
                    "txID": "native_ok_tx",
                    "ret": [{ "contractRet": "SUCCESS" }],
                    "raw_data": {
                        "contract": [{
                            "type": "TransferContract",
                            "parameter": {
                                "value": {
                                    "owner_address": sender_hex41,
                                    "to_address": watched_hex41,
                                    "amount": 25_500_000_u64
                                }
                            }
                        }]
                    }
                },
                {
                    "txID": "native_failed_tx",
                    "ret": [{ "contractRet": "REVERT" }],
                    "raw_data": {
                        "contract": [{
                            "type": "TransferContract",
                            "parameter": {
                                "value": {
                                    "owner_address": sender_hex41,
                                    "to_address": watched_hex41,
                                    "amount": 99_000_000_u64
                                }
                            }
                        }]
                    }
                },
                {
                    "txID": "native_unwatched_tx",
                    "ret": [{ "contractRet": "SUCCESS" }],
                    "raw_data": {
                        "contract": [{
                            "type": "TransferContract",
                            "parameter": {
                                "value": {
                                    "owner_address": sender_hex41,
                                    "to_address": unwatched_hex41,
                                    "amount": 50_000_000_u64
                                }
                            }
                        }]
                    }
                }
            ]
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/wallet/gettransactioninfobyblocknum"))
        .and(body_partial_json(json!({ "num": 101_u64 })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .mount(&server)
        .await;

    // Block 102: TRC-20 USDT Transfer log to watched, plus unknown contract log, plus failed tx log
    Mock::given(method("POST"))
        .and(path("/wallet/getblockbynum"))
        .and(body_partial_json(json!({ "num": 102_u64 })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "blockID": "block_102_hash",
            "block_header": { "raw_data": { "number": 102_u64 } },
            "transactions": []
        })))
        .mount(&server)
        .await;

    let from_topic = format!("000000000000000000000000{sender_evm_bare}");
    let watched_topic = format!("000000000000000000000000{watched_evm_bare}");
    let unwatched_topic = format!("000000000000000000000000{unwatched_evm_bare}");
    // 75.25 USDT = 75_250_000 = 0x047c3950
    let amount_data = "00000000000000000000000000000000000000000000000000000000047c3950";

    Mock::given(method("POST"))
        .and(path("/wallet/gettransactioninfobyblocknum"))
        .and(body_partial_json(json!({ "num": 102_u64 })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            {
                "id": "trc20_ok_tx",
                "blockNumber": 102_u64,
                "receipt": { "result": "SUCCESS" },
                "log": [
                    {
                        "address": unknown_contract_bare,
                        "topics": [TRC20_TRANSFER_TOPIC, from_topic, watched_topic],
                        "data": amount_data
                    },
                    {
                        "address": USDT_CONTRACT_EVM_BARE,
                        "topics": [TRC20_TRANSFER_TOPIC, from_topic, watched_topic],
                        "data": amount_data
                    },
                    {
                        "address": USDT_CONTRACT_EVM_BARE,
                        "topics": [TRC20_TRANSFER_TOPIC, from_topic, unwatched_topic],
                        "data": amount_data
                    }
                ]
            },
            {
                "id": "trc20_failed_tx",
                "blockNumber": 102_u64,
                "result": "FAILED",
                "receipt": { "result": "REVERT" },
                "log": [
                    {
                        "address": USDT_CONTRACT_EVM_BARE,
                        "topics": [TRC20_TRANSFER_TOPIC, from_topic, watched_topic],
                        "data": amount_data
                    }
                ]
            }
        ])))
        .mount(&server)
        .await;

    let config = TronConfig::new(server.uri(), NetworkMode::Mainnet).with_max_blocks_per_poll(2);
    let adapter = Arc::new(TronAdapter::new(config).unwrap());
    let monitor = TronMonitor::new(adapter, vec![trx_asset(), usdt_trc20_asset()]).unwrap();
    assert_eq!(monitor.tracked_trc20_count(), 1);

    let watched = vec![
        WatchedAddress {
            address: watched_b58.clone(),
            memo_tag: None,
            asset_id: "TRX".to_string(),
            derivation_path: "m/44'/195'/0'/0/1".to_string(),
        },
        WatchedAddress {
            address: watched_b58.clone(),
            memo_tag: None,
            asset_id: "USDT_TRX".to_string(),
            derivation_path: "m/44'/195'/0'/0/1".to_string(),
        },
    ];

    let cursor = SyncCursor {
        last_block_height: 100,
        last_block_hash: Some("block_100".to_string()),
    };

    let result = monitor
        .poll_deposits(&watched, Some(&cursor))
        .await
        .unwrap();

    // Bounded chunk scanned 101..=102 only.
    assert_eq!(result.new_cursor.last_block_height, 102);
    assert_eq!(
        result.new_cursor.last_block_hash.as_deref(),
        Some("block_102_hash")
    );
    assert_eq!(result.deposits.len(), 2);

    let trx_dep = &result.deposits[0];
    assert_eq!(trx_dep.asset_id, "TRX");
    assert_eq!(trx_dep.tx_hash, "native_ok_tx");
    assert_eq!(trx_dep.from_address.as_deref(), Some(sender_b58.as_str()));
    assert_eq!(trx_dep.to_address, watched_b58);
    assert_eq!(trx_dep.amount, Decimal::from_str("25.5").unwrap());
    assert_eq!(trx_dep.amount_atomic, Some(25_500_000));
    assert_eq!(trx_dep.confirmations, 10); // 110 - 101 + 1
    assert_eq!(trx_dep.block_height, Some(101));

    let usdt_dep = &result.deposits[1];
    assert_eq!(usdt_dep.asset_id, "USDT_TRX");
    assert_eq!(usdt_dep.tx_hash, "trc20_ok_tx");
    assert_eq!(usdt_dep.output_index, Some(1));
    assert_eq!(usdt_dep.from_address.as_deref(), Some(sender_b58.as_str()));
    assert_eq!(usdt_dep.to_address, watched_b58);
    assert_eq!(usdt_dep.amount, Decimal::from_str("75.25").unwrap());
    assert_eq!(usdt_dep.amount_atomic, Some(75_250_000));
    assert_eq!(usdt_dep.confirmations, 9); // 110 - 102 + 1
    assert_eq!(usdt_dep.block_height, Some(102));
}

// ---------------------------------------------------------------------------
// 4. wiremock TronSweeper Tests (min_sweep, Native TRX, TRC-20 Gas Funding vs Ready)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn sweeper_respects_min_sweep_and_sweeps_native_trx_minus_fee() {
    let server = MockServer::start().await;
    let (deposit_b58, deposit_hex41, _) = deterministic_tron_addr(0x51);
    let (omnibus_b58, omnibus_hex41, _) = deterministic_tron_addr(0x52);

    mount_chain_parameters(&server, 420, 1_000).await;

    // Economy fee = 0.27 TRX; sweeping 100 TRX -> amount = 99.73 TRX = 99_730_000 sun
    let (tx_id, _, raw_tx) = make_raw_tx_json(b"sweep-native-trx-tx");
    Mock::given(method("POST"))
        .and(path("/wallet/createtransaction"))
        .and(body_partial_json(json!({
            "owner_address": deposit_hex41,
            "to_address": omnibus_hex41,
            "amount": 99_730_000_u64,
            "visible": false
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(raw_tx))
        .mount(&server)
        .await;

    let adapter =
        Arc::new(TronAdapter::new(TronConfig::new(server.uri(), NetworkMode::Mainnet)).unwrap());
    let sweeper = TronSweeper::new(adapter);

    // Below min_sweep (50 TRX) -> None
    let below = sweeper
        .plan_sweep(&SweepRequest {
            asset: trx_asset(),
            fee_asset: trx_asset(),
            sources: vec![SweepSource {
                address: deposit_b58.clone(),
                derivation_path: "m/44'/195'/0'/0/10".to_string(),
                balance: Decimal::from(49),
                utxos: Vec::new(),
            }],
            omnibus_address: omnibus_b58.clone(),
            fee_level: FeeLevel::Economy,
        })
        .await
        .unwrap();
    assert!(below.is_none());

    // Above min_sweep (100 TRX) -> sweeps 99.73 TRX
    let plan = sweeper
        .plan_sweep(&SweepRequest {
            asset: trx_asset(),
            fee_asset: trx_asset(),
            sources: vec![SweepSource {
                address: deposit_b58.clone(),
                derivation_path: "m/44'/195'/0'/0/10".to_string(),
                balance: Decimal::from(100),
                utxos: Vec::new(),
            }],
            omnibus_address: omnibus_b58.clone(),
            fee_level: FeeLevel::Economy,
        })
        .await
        .unwrap()
        .expect("expected sweep plan");

    assert_eq!(plan.asset_id, "TRX");
    assert_eq!(plan.dest_address, omnibus_b58);
    assert_eq!(plan.total_amount, Decimal::from_str("99.73").unwrap());
    assert_eq!(plan.estimated_fee, Decimal::from_str("0.27").unwrap());
    assert!(plan.needs_gas_funding.is_none());
    let unsigned = plan.unsigned_tx.expect("expected unsigned native sweep tx");
    let decoded: TronUnsignedTxPayload =
        serde_json::from_slice(&unsigned.unsigned_payload).unwrap();
    assert_eq!(decoded.tx_id, tx_id);
}

#[tokio::test]
async fn sweeper_trc20_requests_gas_funding_when_unfunded_and_builds_tx_when_funded() {
    let server = MockServer::start().await;
    let (unfunded_b58, unfunded_hex41, _) = deterministic_tron_addr(0x61);
    let (funded_b58, funded_hex41, _) = deterministic_tron_addr(0x62);
    let (omnibus_b58, _, _) = deterministic_tron_addr(0x63);

    mount_chain_parameters(&server, 420, 1_000).await;

    // TRC-20 constant energy simulation: 65,000 energy -> economy 27.65 TRX, standard 33.18 TRX.
    Mock::given(method("POST"))
        .and(path("/wallet/triggerconstantcontract"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "result": { "result": true },
            "energy_used": 65_000_u64
        })))
        .mount(&server)
        .await;

    // Unfunded deposit address has only 5 TRX (< 33.18 * 1.20 = 39.816 TRX buffer)
    Mock::given(method("POST"))
        .and(path("/wallet/getaccount"))
        .and(body_partial_json(json!({ "address": unfunded_hex41 })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "address": unfunded_hex41,
            "balance": 5_000_000_u64
        })))
        .mount(&server)
        .await;

    // Funded deposit address has 50 TRX (>= 39.816 TRX buffer)
    Mock::given(method("POST"))
        .and(path("/wallet/getaccount"))
        .and(body_partial_json(json!({ "address": funded_hex41 })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "address": funded_hex41,
            "balance": 50_000_000_u64
        })))
        .mount(&server)
        .await;

    let expected_param = encode_transfer_params(&omnibus_b58, 120_000_000).unwrap();
    let (sweep_tx_id, _, sweep_tx_json) = make_raw_tx_json(b"trc20-usdt-sweep-raw-bytes");
    Mock::given(method("POST"))
        .and(path("/wallet/triggersmartcontract"))
        .and(body_partial_json(json!({
            "owner_address": funded_hex41,
            "contract_address": USDT_CONTRACT_HEX41,
            "function_selector": "transfer(address,uint256)",
            "parameter": expected_param,
            "visible": false
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "result": { "result": true },
            "transaction": sweep_tx_json
        })))
        .mount(&server)
        .await;

    let adapter =
        Arc::new(TronAdapter::new(TronConfig::new(server.uri(), NetworkMode::Mainnet)).unwrap());
    let sweeper = TronSweeper::with_config(
        adapter,
        TronSweepConfig::default().with_gas_buffer_multiplier(Decimal::new(120, 2)),
    );

    // 1. Unfunded captive address -> GasFundingRequirement returned, unsigned_tx is None
    let needs_gas_plan = sweeper
        .plan_sweep(&SweepRequest {
            asset: usdt_trc20_asset(),
            fee_asset: trx_asset(),
            sources: vec![SweepSource {
                address: unfunded_b58.clone(),
                derivation_path: "m/44'/195'/0'/0/20".to_string(),
                balance: Decimal::from(120),
                utxos: Vec::new(),
            }],
            omnibus_address: omnibus_b58.clone(),
            fee_level: FeeLevel::Standard,
        })
        .await
        .unwrap()
        .expect("expected gas funding plan");

    assert_eq!(needs_gas_plan.asset_id, "USDT_TRX");
    assert_eq!(needs_gas_plan.total_amount, Decimal::from(120));
    assert!(needs_gas_plan.unsigned_tx.is_none());
    let gas_req = needs_gas_plan
        .needs_gas_funding
        .expect("expected needs_gas_funding");
    assert_eq!(gas_req.target_address, unfunded_b58);
    assert_eq!(gas_req.fee_asset_id, "TRX");
    // Standard fee = 27.65 * 1.20 = 33.18; buffer = 33.18 * 1.20 = 39.816; deficit = 39.816 - 5 = 34.816 TRX
    assert_eq!(
        gas_req.required_amount,
        Decimal::from_str("34.816").unwrap()
    );

    // 2. Funded captive address -> ready-to-sign TRC-20 sweep tx returned
    let ready_plan = sweeper
        .plan_sweep(&SweepRequest {
            asset: usdt_trc20_asset(),
            fee_asset: trx_asset(),
            sources: vec![SweepSource {
                address: funded_b58.clone(),
                derivation_path: "m/44'/195'/0'/0/21".to_string(),
                balance: Decimal::from(120),
                utxos: Vec::new(),
            }],
            omnibus_address: omnibus_b58.clone(),
            fee_level: FeeLevel::Standard,
        })
        .await
        .unwrap()
        .expect("expected ready sweep plan");

    assert_eq!(ready_plan.asset_id, "USDT_TRX");
    assert_eq!(ready_plan.total_amount, Decimal::from(120));
    assert!(ready_plan.needs_gas_funding.is_none());
    let unsigned = ready_plan
        .unsigned_tx
        .expect("expected unsigned TRC-20 sweep tx");
    assert_eq!(unsigned.derivation_paths, vec!["m/44'/195'/0'/0/21"]);
    let decoded: TronUnsignedTxPayload =
        serde_json::from_slice(&unsigned.unsigned_payload).unwrap();
    assert_eq!(decoded.tx_id, sweep_tx_id);
}

#[tokio::test]
async fn adapter_maps_http_429_to_rate_limited_and_validates_addresses() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/wallet/getnowblock"))
        .respond_with(ResponseTemplate::new(429).set_body_string("rate limit exceeded"))
        .mount(&server)
        .await;

    let adapter = TronAdapter::new(TronConfig::new(server.uri(), NetworkMode::Mainnet)).unwrap();
    assert!(adapter.validate_address(USDT_CONTRACT_B58));
    assert!(!adapter.validate_address("0x0000000000000000000000000000000000000000"));

    let err = adapter.get_latest_block_height().await.unwrap_err();
    assert!(matches!(err, SigwardError::RateLimited(_)));
}

#[tokio::test]
async fn monitor_handles_initial_cursor_and_caught_up_cursor() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/wallet/getnowblock"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "blockID": "head_500",
            "block_header": { "raw_data": { "number": 500_u64 } }
        })))
        .mount(&server)
        .await;

    let adapter =
        Arc::new(TronAdapter::new(TronConfig::new(server.uri(), NetworkMode::Testnet)).unwrap());
    let monitor = TronMonitor::new(adapter, vec![trx_asset()]).unwrap();

    // No cursor & no watched addresses initializes cursor at head height cleanly.
    let init = monitor.poll_deposits(&[], None).await.unwrap();
    assert!(init.deposits.is_empty());
    assert_eq!(init.new_cursor.last_block_height, 500);
    assert_eq!(init.new_cursor.last_block_hash.as_deref(), Some("head_500"));

    // Cursor already at head is a clean no-op.
    let noop = monitor
        .poll_deposits(&[], Some(&init.new_cursor))
        .await
        .unwrap();
    assert!(noop.deposits.is_empty());
    assert_eq!(noop.new_cursor.last_block_height, 500);
}
