//! Comprehensive unit and `wiremock` JSON-RPC tests for the Unified EVM Chain Engine.

use std::str::FromStr;
use std::sync::Arc;

use alloy::primitives::{keccak256, Address, U256};
use rust_decimal::Decimal;
use serde_json::{json, Value};
use sigward_models::{AssetConfig, AssetRegistry, ChainId, FeeLevel, NetworkMode, SigwardError};
use wiremock::matchers::{body_partial_json, method};
use wiremock::{Mock, MockServer, ResponseTemplate};

use crate::traits::{
    BuildTxRequest, ChainAdapter, ChainMonitor, ChainSweeper, FeeEstimateRequest, OnChainTxState,
    SignedTx, SweepRequest, SweepSource, SyncCursor, WatchedAddress,
};

use super::abi::{
    atomic_to_decimal, decode_topic_address, encode_address_topic, encode_erc20_balance_of,
    encode_erc20_transfer, parse_evm_address, to_checksum_address, validate_evm_address,
    ERC20_BALANCE_OF_SELECTOR, ERC20_TRANSFER_SELECTOR, ERC20_TRANSFER_TOPIC,
    ERC20_TRANSFER_TOPIC_HEX,
};
use super::{
    EvmAdapter, EvmChainConfig, EvmMonitor, EvmSweeper, EvmUnsignedTxPayload, BSC_MAINNET_CHAIN_ID,
    BSC_TESTNET_CHAIN_ID, ETHEREUM_MAINNET_CHAIN_ID, ETHEREUM_SEPOLIA_CHAIN_ID,
};

const ALICE: &str = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
const BOB: &str = "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359";
const OMNIBUS: &str = "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB";
const USDT_ETH_CONTRACT: &str = "0xdAC17F958D2ee523a2206206994597C13D831ec7";
const USDT_BSC_CONTRACT: &str = "0x55d398326f99059fF775485246999027B3197955";
const TX_HASH_1: &str = "0x1111111111111111111111111111111111111111111111111111111111111111";
const TX_HASH_2: &str = "0x2222222222222222222222222222222222222222222222222222222222222222";
const TX_HASH_3: &str = "0x3333333333333333333333333333333333333333333333333333333333333333";
const BLOCK_HASH_101: &str = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const BLOCK_HASH_102: &str = "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn mainnet_asset(asset_id: &str) -> AssetConfig {
    AssetRegistry::mainnet_preset()
        .expect("mainnet preset should load")
        .get_required(asset_id)
        .expect("asset should exist")
        .clone()
}

async fn mount_rpc_result(server: &MockServer, rpc_method: &str, result: Value) {
    Mock::given(method("POST"))
        .and(body_partial_json(json!({ "method": rpc_method })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": result,
        })))
        .mount(server)
        .await;
}

async fn mount_rpc_error(server: &MockServer, rpc_method: &str, code: i64, message: &str) {
    Mock::given(method("POST"))
        .and(body_partial_json(json!({ "method": rpc_method })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "error": { "code": code, "message": message },
        })))
        .mount(server)
        .await;
}

// ---------------------------------------------------------------------------
// 1. Address Validation (EIP-55), Config Presets, ABI & Decimal Unit Tests
// ---------------------------------------------------------------------------

#[test]
fn validates_eip55_checksum_and_rejects_malformed_addresses() {
    // Valid EIP-55 mixed-case vectors
    assert!(validate_evm_address(ALICE));
    assert!(validate_evm_address(BOB));
    assert!(validate_evm_address(OMNIBUS));
    assert!(validate_evm_address(USDT_ETH_CONTRACT));
    assert!(validate_evm_address(USDT_BSC_CONTRACT));

    // Valid all-lowercase and all-uppercase hex addresses
    assert!(validate_evm_address(&ALICE.to_ascii_lowercase()));
    assert!(validate_evm_address(&format!(
        "0x{}",
        &ALICE[2..].to_ascii_uppercase()
    )));

    // Invalid EIP-55 checksum (single letter flipped in mixed-case address)
    let bad_checksum = "0x5aaeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
    assert!(!validate_evm_address(bad_checksum));
    assert!(matches!(
        parse_evm_address(bad_checksum),
        Err(SigwardError::InvalidAddress(_))
    ));

    // Structural rejections
    assert!(!validate_evm_address(
        "5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"
    )); // missing 0x
    assert!(!validate_evm_address(
        "0X5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"
    )); // uppercase 0X
    assert!(!validate_evm_address(
        "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAe"
    )); // 39 hex chars
    assert!(!validate_evm_address(
        "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed0"
    )); // 41 hex chars
    assert!(!validate_evm_address(
        "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAeG"
    )); // non-hex
    assert!(!validate_evm_address(""));
}

#[test]
fn encodes_erc20_balance_of_and_transfer_abi_and_transfer_topic() {
    let owner = parse_evm_address(ALICE).unwrap();
    let balance_call = encode_erc20_balance_of(owner);
    assert_eq!(balance_call.len(), 36);
    assert_eq!(&balance_call[0..4], &ERC20_BALANCE_OF_SELECTOR);
    assert_eq!(&balance_call[4..16], &[0u8; 12]);
    assert_eq!(&balance_call[16..36], owner.as_slice());

    let recipient = parse_evm_address(BOB).unwrap();
    let amount_usdt = U256::from(25_500_000_u64); // 25.5 USDT (6 decimals)
    let transfer_call = encode_erc20_transfer(recipient, amount_usdt);
    assert_eq!(transfer_call.len(), 68);
    assert_eq!(&transfer_call[0..4], &ERC20_TRANSFER_SELECTOR);
    assert_eq!(&transfer_call[4..16], &[0u8; 12]);
    assert_eq!(&transfer_call[16..36], recipient.as_slice());
    assert_eq!(U256::from_be_slice(&transfer_call[36..68]), amount_usdt);

    // Verify Transfer(address,address,uint256) Keccak-256 topic0
    let computed_topic = keccak256("Transfer(address,address,uint256)");
    assert_eq!(computed_topic, ERC20_TRANSFER_TOPIC);
    assert_eq!(format!("{computed_topic:#x}"), ERC20_TRANSFER_TOPIC_HEX);

    // Topic address round-trip
    let encoded_topic = encode_address_topic(recipient);
    assert_eq!(encoded_topic.len(), 66);
    assert_eq!(decode_topic_address(&encoded_topic).unwrap(), recipient);
}

#[test]
fn exact_6_decimal_and_18_decimal_conversions_including_large_values() {
    let usdt_eth = mainnet_asset("USDT_ETH");
    assert_eq!(usdt_eth.decimals, 6);
    assert_eq!(
        atomic_to_decimal(1_234_567, usdt_eth.decimals).unwrap(),
        Decimal::from_str("1.234567").unwrap()
    );
    assert_eq!(
        atomic_to_decimal(1, usdt_eth.decimals).unwrap(),
        Decimal::from_str("0.000001").unwrap()
    );
    assert_eq!(
        usdt_eth
            .to_atomic(Decimal::from_str("1234.567890").unwrap())
            .unwrap(),
        1_234_567_890
    );

    let eth = mainnet_asset("ETH");
    assert_eq!(eth.decimals, 18);
    assert_eq!(
        atomic_to_decimal(1_500_000_000_000_000_000, eth.decimals).unwrap(),
        Decimal::from_str("1.5").unwrap()
    );
    assert_eq!(
        atomic_to_decimal(1, eth.decimals).unwrap(),
        Decimal::from_str("0.000000000000000001").unwrap()
    );

    // Value exceeding 96-bit Decimal mantissa (> 7.92 * 10^28): 100 billion 18-decimal tokens
    let huge_atomic: u128 = 100_000_000_000_u128 * 1_000_000_000_000_000_000_u128;
    assert_eq!(
        atomic_to_decimal(huge_atomic, 18).unwrap(),
        Decimal::from_str("100000000000").unwrap()
    );
}

#[test]
fn evm_chain_config_presets_and_validation() {
    let eth_main = EvmChainConfig::for_chain(
        ChainId::Ethereum,
        NetworkMode::Mainnet,
        "http://localhost:8545",
    )
    .unwrap();
    assert_eq!(eth_main.evm_chain_id, ETHEREUM_MAINNET_CHAIN_ID);
    assert!(eth_main.supports_eip1559);
    assert!(eth_main.validate().is_ok());

    let eth_test = EvmChainConfig::for_chain(
        ChainId::Ethereum,
        NetworkMode::Testnet,
        "http://localhost:8545",
    )
    .unwrap();
    assert_eq!(eth_test.evm_chain_id, ETHEREUM_SEPOLIA_CHAIN_ID);
    assert!(eth_test.supports_eip1559);

    let bsc_main =
        EvmChainConfig::for_chain(ChainId::Bsc, NetworkMode::Mainnet, "http://localhost:8545")
            .unwrap()
            .with_eip1559(true);
    assert_eq!(bsc_main.evm_chain_id, BSC_MAINNET_CHAIN_ID);
    assert!(bsc_main.supports_eip1559);

    let bsc_test =
        EvmChainConfig::for_chain(ChainId::Bsc, NetworkMode::Testnet, "http://localhost:8545")
            .unwrap();
    assert_eq!(bsc_test.evm_chain_id, BSC_TESTNET_CHAIN_ID);
    assert!(!bsc_test.supports_eip1559);

    assert!(EvmChainConfig::for_chain(
        ChainId::Bitcoin,
        NetworkMode::Mainnet,
        "http://localhost:8545"
    )
    .is_err());
    assert!(EvmChainConfig::ethereum_mainnet("").validate().is_err());
    assert!(EvmChainConfig::ethereum_mainnet("http://localhost:8545")
        .with_max_gas_price_gwei(0)
        .validate()
        .is_err());
}

// ---------------------------------------------------------------------------
// 2. Wiremock JSON-RPC EvmAdapter Tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn get_balance_native_eth_and_erc20_and_bep20() {
    let server = MockServer::start().await;

    // 1.5 ETH = 1_500_000_000_000_000_000 wei
    mount_rpc_result(
        &server,
        "eth_getBalance",
        json!(format!("0x{:x}", 1_500_000_000_000_000_000_u128)),
    )
    .await;
    // 250.123456 USDT (6 decimals) = 250_123_456
    mount_rpc_result(
        &server,
        "eth_call",
        json!(format!("0x{:064x}", 250_123_456_u128)),
    )
    .await;

    let adapter = EvmAdapter::new(EvmChainConfig::ethereum_mainnet(server.uri())).unwrap();

    let eth_bal = adapter
        .get_balance(&ALICE.to_ascii_lowercase(), &mainnet_asset("ETH"))
        .await
        .unwrap();
    assert_eq!(eth_bal.chain, ChainId::Ethereum);
    assert_eq!(eth_bal.asset_id, "ETH");
    assert_eq!(eth_bal.address, ALICE);
    assert_eq!(eth_bal.confirmed, Decimal::from_str("1.5").unwrap());
    assert_eq!(eth_bal.atomic_confirmed, 1_500_000_000_000_000_000);

    let usdt_bal = adapter
        .get_balance(ALICE, &mainnet_asset("USDT_ETH"))
        .await
        .unwrap();
    assert_eq!(usdt_bal.asset_id, "USDT_ETH");
    assert_eq!(usdt_bal.confirmed, Decimal::from_str("250.123456").unwrap());
    assert_eq!(usdt_bal.atomic_confirmed, 250_123_456);

    // BSC BEP-20 (18 decimals)
    let bsc_server = MockServer::start().await;
    // 42.5 USDT_BSC (18 decimals) = 42_500_000_000_000_000_000
    mount_rpc_result(
        &bsc_server,
        "eth_call",
        json!(format!("0x{:064x}", 42_500_000_000_000_000_000_u128)),
    )
    .await;
    let bsc_adapter = EvmAdapter::new(EvmChainConfig::bsc_mainnet(bsc_server.uri())).unwrap();
    let bsc_usdt = bsc_adapter
        .get_balance(ALICE, &mainnet_asset("USDT_BSC"))
        .await
        .unwrap();
    assert_eq!(bsc_usdt.chain, ChainId::Bsc);
    assert_eq!(bsc_usdt.confirmed, Decimal::from_str("42.5").unwrap());
}

#[tokio::test]
async fn estimate_fee_eip1559_fee_history_and_gas_price_fallback() {
    let server = MockServer::start().await;

    // Next base fee = 20 gwei (0x4a817c800)
    // Priority fees (25th/50th/75th): 1 gwei (0x3b9aca00), 2 gwei (0x77359400), 3 gwei (0xb2d05e00)
    mount_rpc_result(
        &server,
        "eth_feeHistory",
        json!({
            "oldestBlock": "0x100",
            "baseFeePerGas": ["0x4a817c800", "0x4a817c800"],
            "reward": [
                ["0x3b9aca00", "0x77359400", "0xb2d05e00"],
                ["0x3b9aca00", "0x77359400", "0xb2d05e00"]
            ]
        }),
    )
    .await;

    let adapter = EvmAdapter::new(EvmChainConfig::ethereum_mainnet(server.uri())).unwrap();
    let est = adapter
        .estimate_fee(&FeeEstimateRequest {
            asset: mainnet_asset("ETH"),
            from_address: Some(ALICE.to_string()),
            to_address: BOB.to_string(),
            amount: Decimal::from_str("1.0").unwrap(),
            fee_level: FeeLevel::Standard,
        })
        .await
        .unwrap();

    assert_eq!(est.chain, ChainId::Ethereum);
    assert_eq!(est.fee_asset_id, "ETH");
    assert_eq!(est.gas_limit, Some(21_000));
    // Economy: (20 + 1) = 21 gwei * 21_000 = 0.000441 ETH
    assert_eq!(est.economy, Decimal::from_str("0.000441").unwrap());
    // Standard: (20 * 1.25 + 2) = 27 gwei * 21_000 = 0.000567 ETH
    assert_eq!(est.standard, Decimal::from_str("0.000567").unwrap());
    // Priority: (20 * 1.50 + 3) = 33 gwei * 21_000 = 0.000693 ETH
    assert_eq!(est.priority, Decimal::from_str("0.000693").unwrap());
    assert_eq!(est.unit_price.as_deref(), Some("27 gwei"));

    // Fallback test: eth_feeHistory fails -> falls back to eth_gasPrice + eth_estimateGas headroom
    let fb_server = MockServer::start().await;
    mount_rpc_error(&fb_server, "eth_feeHistory", -32601, "method not found").await;
    // 10 gwei = 0x2540be400
    mount_rpc_result(&fb_server, "eth_gasPrice", json!("0x2540be400")).await;
    // eth_estimateGas = 50_000 (0xc350) -> +20% headroom = 60_000
    mount_rpc_result(&fb_server, "eth_estimateGas", json!("0xc350")).await;

    let fb_adapter = EvmAdapter::new(EvmChainConfig::ethereum_mainnet(fb_server.uri())).unwrap();
    let token_est = fb_adapter
        .estimate_fee(&FeeEstimateRequest {
            asset: mainnet_asset("USDT_ETH"),
            from_address: Some(ALICE.to_string()),
            to_address: BOB.to_string(),
            amount: Decimal::from_str("100").unwrap(),
            fee_level: FeeLevel::Standard,
        })
        .await
        .unwrap();

    assert_eq!(token_est.fee_asset_id, "ETH");
    assert_eq!(token_est.gas_limit, Some(60_000));
    // Standard: 10 gwei * 60_000 = 0.0006 ETH
    assert_eq!(token_est.standard, Decimal::from_str("0.0006").unwrap());
    assert!(token_est.economy < token_est.standard);
    assert!(token_est.standard < token_est.priority);
}

#[tokio::test]
async fn build_unsigned_tx_native_eip1559_and_erc20_and_ceiling_enforcement() {
    let server = MockServer::start().await;

    // 20 gwei base fee, 1/2/3 gwei tips
    mount_rpc_result(
        &server,
        "eth_feeHistory",
        json!({
            "oldestBlock": "0x100",
            "baseFeePerGas": ["0x4a817c800", "0x4a817c800"],
            "reward": [["0x3b9aca00", "0x77359400", "0xb2d05e00"]]
        }),
    )
    .await;
    mount_rpc_result(&server, "eth_getTransactionCount", json!("0x7")).await;
    mount_rpc_result(&server, "eth_estimateGas", json!("0xd6d8")).await; // 55_000 -> +20% = 66_000

    let adapter = EvmAdapter::new(EvmChainConfig::ethereum_mainnet(server.uri())).unwrap();

    // 1. Native ETH with caller-supplied reserved nonce = 42
    let native_tx = adapter
        .build_unsigned_tx(&BuildTxRequest {
            asset: mainnet_asset("ETH"),
            from_address: ALICE.to_string(),
            from_derivation_path: "m/44'/60'/0'/0/0".to_string(),
            to_address: BOB.to_string(),
            memo_tag: None,
            amount: Decimal::from_str("0.25").unwrap(),
            fee_level: FeeLevel::Standard,
            nonce: Some(42),
            utxos: vec![],
            change_address: None,
            metadata: Value::Null,
        })
        .await
        .unwrap();

    assert_eq!(native_tx.chain, ChainId::Ethereum);
    assert_eq!(native_tx.asset_id, "ETH");
    assert_eq!(native_tx.fee_asset_id, "ETH");
    assert_eq!(native_tx.derivation_paths, vec!["m/44'/60'/0'/0/0"]);

    let decoded_native: EvmUnsignedTxPayload =
        serde_json::from_slice(&native_tx.unsigned_payload).unwrap();
    assert_eq!(decoded_native.chain_id, 1);
    assert_eq!(decoded_native.nonce, 42);
    assert_eq!(decoded_native.to, BOB);
    assert_eq!(decoded_native.value_wei, "250000000000000000");
    assert_eq!(decoded_native.data_hex, "0x");
    assert_eq!(decoded_native.gas_limit, 21_000);
    assert_eq!(
        decoded_native.max_fee_per_gas.as_deref(),
        Some("27000000000")
    );
    assert_eq!(
        decoded_native.max_priority_fee_per_gas.as_deref(),
        Some("2000000000")
    );
    assert!(decoded_native.gas_price.is_none());

    // 2. ERC-20 USDT_ETH falling back to pending nonce (7) from RPC
    let erc20_tx = adapter
        .build_unsigned_tx(&BuildTxRequest {
            asset: mainnet_asset("USDT_ETH"),
            from_address: ALICE.to_string(),
            from_derivation_path: "m/44'/60'/0'/0/1".to_string(),
            to_address: BOB.to_string(),
            memo_tag: None,
            amount: Decimal::from_str("100.5").unwrap(),
            fee_level: FeeLevel::Priority,
            nonce: None,
            utxos: vec![],
            change_address: None,
            metadata: Value::Null,
        })
        .await
        .unwrap();

    let decoded_erc20: EvmUnsignedTxPayload =
        serde_json::from_slice(&erc20_tx.unsigned_payload).unwrap();
    assert_eq!(decoded_erc20.nonce, 7);
    assert_eq!(decoded_erc20.to, USDT_ETH_CONTRACT);
    assert_eq!(decoded_erc20.value_wei, "0");
    assert_eq!(decoded_erc20.gas_limit, 66_000);
    let expected_calldata = format!(
        "0x{}",
        hex::encode(encode_erc20_transfer(
            parse_evm_address(BOB).unwrap(),
            U256::from(100_500_000_u64)
        ))
    );
    assert_eq!(decoded_erc20.data_hex, expected_calldata);

    // 3. Enforce max_gas_price_gwei ceiling (27 gwei > 20 gwei ceiling -> rejected)
    let strict_adapter =
        EvmAdapter::new(EvmChainConfig::ethereum_mainnet(server.uri()).with_max_gas_price_gwei(20))
            .unwrap();
    let err = strict_adapter
        .build_unsigned_tx(&BuildTxRequest {
            asset: mainnet_asset("ETH"),
            from_address: ALICE.to_string(),
            from_derivation_path: "m/44'/60'/0'/0/0".to_string(),
            to_address: BOB.to_string(),
            memo_tag: None,
            amount: Decimal::from_str("0.1").unwrap(),
            fee_level: FeeLevel::Standard,
            nonce: Some(1),
            utxos: vec![],
            change_address: None,
            metadata: Value::Null,
        })
        .await
        .unwrap_err();
    assert!(matches!(err, SigwardError::Validation(_)));
    assert!(err.to_string().contains("safety ceiling"));
}

#[tokio::test]
async fn broadcast_tx_and_tx_status_confirmed_confirming_reverted_pending_unknown() {
    let server = MockServer::start().await;

    mount_rpc_result(&server, "eth_sendRawTransaction", json!(TX_HASH_1)).await;
    mount_rpc_result(&server, "eth_blockNumber", json!("0x70")).await; // block 112

    // Confirmed receipt: mined at block 100 (0x64) -> 13 confirmations (>= 12)
    Mock::given(method("POST"))
        .and(body_partial_json(json!({
            "method": "eth_getTransactionReceipt",
            "params": [TX_HASH_1]
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "transactionHash": TX_HASH_1,
                "blockNumber": "0x64",
                "blockHash": BLOCK_HASH_101,
                "status": "0x1",
                "gasUsed": "0x5208",
                "effectiveGasPrice": "0x4a817c800"
            }
        })))
        .mount(&server)
        .await;

    // Reverted receipt: status 0x0
    Mock::given(method("POST"))
        .and(body_partial_json(json!({
            "method": "eth_getTransactionReceipt",
            "params": [TX_HASH_2]
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "transactionHash": TX_HASH_2,
                "blockNumber": "0x6f",
                "blockHash": BLOCK_HASH_102,
                "status": "0x0",
                "gasUsed": "0x5208",
                "effectiveGasPrice": "0x4a817c800"
            }
        })))
        .mount(&server)
        .await;

    // Pending mempool tx: receipt null, tx found with null blockNumber
    Mock::given(method("POST"))
        .and(body_partial_json(json!({
            "method": "eth_getTransactionReceipt",
            "params": [TX_HASH_3]
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": null
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(body_partial_json(json!({
            "method": "eth_getTransactionByHash",
            "params": [TX_HASH_3]
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "hash": TX_HASH_3,
                "from": ALICE,
                "to": BOB,
                "value": "0x1",
                "blockNumber": null,
                "blockHash": null
            }
        })))
        .mount(&server)
        .await;

    let adapter = EvmAdapter::new(EvmChainConfig::ethereum_mainnet(server.uri())).unwrap();

    // Broadcast
    let bcast = adapter
        .broadcast_tx(&SignedTx {
            chain: ChainId::Ethereum,
            signed_payload: vec![0x02, 0xf8, 0x01, 0x02],
            tx_hash: None,
            metadata: Value::Null,
        })
        .await
        .unwrap();
    assert_eq!(bcast.tx_hash, TX_HASH_1);

    // Latest block height
    assert_eq!(adapter.get_latest_block_height().await.unwrap(), 112);

    // Confirmed (13 confs >= 12)
    let st1 = adapter.get_tx_status(TX_HASH_1).await.unwrap();
    assert_eq!(st1.state, OnChainTxState::Confirmed);
    assert_eq!(st1.confirmations, 13);
    assert_eq!(st1.block_height, Some(100));
    // 21_000 * 20 gwei = 0.00042 ETH
    assert_eq!(st1.fee_paid, Some(Decimal::from_str("0.00042").unwrap()));
    assert!(st1.failure_reason.is_none());

    // Reverted (status 0x0 -> Failed)
    let st2 = adapter.get_tx_status(TX_HASH_2).await.unwrap();
    assert_eq!(st2.state, OnChainTxState::Failed);
    assert_eq!(st2.confirmations, 2);
    assert!(st2.failure_reason.is_some());

    // Pending
    let st3 = adapter.get_tx_status(TX_HASH_3).await.unwrap();
    assert_eq!(st3.state, OnChainTxState::Pending);
    assert_eq!(st3.confirmations, 0);
}

// ---------------------------------------------------------------------------
// 3. Wiremock JSON-RPC EvmMonitor Tests (Persistent Cursor + Native + Logs)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn monitor_scans_native_and_erc20_deposits_with_bounded_persistent_cursor() {
    let server = MockServer::start().await;

    // Chain head = block 105 (0x69), cursor at 100, chunk size = 2 -> scans [101..=102]
    mount_rpc_result(&server, "eth_blockNumber", json!("0x69")).await;

    // Block 101 (0x65): contains one succeeded native deposit (0.5 ETH) and one reverted native tx
    Mock::given(method("POST"))
        .and(body_partial_json(json!({
            "method": "eth_getBlockByNumber",
            "params": ["0x65", true]
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "number": "0x65",
                "hash": BLOCK_HASH_101,
                "transactions": [
                    {
                        "hash": TX_HASH_1,
                        "from": ALICE,
                        "to": BOB,
                        "value": "0x6f05b59d3b20000",
                        "blockNumber": "0x65",
                        "blockHash": BLOCK_HASH_101,
                        "transactionIndex": "0x0"
                    },
                    {
                        "hash": TX_HASH_2,
                        "from": ALICE,
                        "to": BOB,
                        "value": "0xde0b6b3a7640000",
                        "blockNumber": "0x65",
                        "blockHash": BLOCK_HASH_101,
                        "transactionIndex": "0x1"
                    }
                ]
            }
        })))
        .mount(&server)
        .await;

    // Block 102 (0x66): no native txs
    Mock::given(method("POST"))
        .and(body_partial_json(json!({
            "method": "eth_getBlockByNumber",
            "params": ["0x66", true]
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "number": "0x66",
                "hash": BLOCK_HASH_102,
                "transactions": []
            }
        })))
        .mount(&server)
        .await;

    // Receipt for TX_HASH_1: succeeded (0x1)
    Mock::given(method("POST"))
        .and(body_partial_json(json!({
            "method": "eth_getTransactionReceipt",
            "params": [TX_HASH_1]
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "transactionHash": TX_HASH_1,
                "blockNumber": "0x65",
                "blockHash": BLOCK_HASH_101,
                "status": "0x1"
            }
        })))
        .mount(&server)
        .await;

    // Receipt for TX_HASH_2: reverted (0x0) -> must NOT be emitted
    Mock::given(method("POST"))
        .and(body_partial_json(json!({
            "method": "eth_getTransactionReceipt",
            "params": [TX_HASH_2]
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "transactionHash": TX_HASH_2,
                "blockNumber": "0x65",
                "blockHash": BLOCK_HASH_101,
                "status": "0x0"
            }
        })))
        .mount(&server)
        .await;

    // ERC-20 Transfer logs in [101..=102]: one valid 150.25 USDT_ETH (logIndex=0x5), one removed
    let from_topic = encode_address_topic(parse_evm_address(ALICE).unwrap());
    let to_topic = encode_address_topic(parse_evm_address(BOB).unwrap());
    // 150.25 USDT (6 decimals) = 150_250_000
    mount_rpc_result(
        &server,
        "eth_getLogs",
        json!([
            {
                "address": USDT_ETH_CONTRACT,
                "topics": [ERC20_TRANSFER_TOPIC_HEX, from_topic, to_topic],
                "data": format!("0x{:064x}", 150_250_000_u128),
                "blockNumber": "0x66",
                "blockHash": BLOCK_HASH_102,
                "transactionHash": TX_HASH_3,
                "logIndex": "0x5",
                "removed": false
            },
            {
                "address": USDT_ETH_CONTRACT,
                "topics": [ERC20_TRANSFER_TOPIC_HEX, from_topic, to_topic],
                "data": format!("0x{:064x}", 1_000_000_u128),
                "blockNumber": "0x66",
                "blockHash": BLOCK_HASH_102,
                "transactionHash": TX_HASH_2,
                "logIndex": "0x6",
                "removed": true
            }
        ]),
    )
    .await;

    let adapter = Arc::new(
        EvmAdapter::new(
            EvmChainConfig::ethereum_mainnet(server.uri()).with_max_block_chunk_size(2),
        )
        .unwrap(),
    );
    let registry = AssetRegistry::mainnet_preset().unwrap();
    let monitor = EvmMonitor::from_registry(adapter, &registry).unwrap();

    let watched = vec![
        WatchedAddress {
            address: BOB.to_string(),
            memo_tag: None,
            asset_id: "ETH".to_string(),
            derivation_path: "m/44'/60'/0'/0/0".to_string(),
        },
        WatchedAddress {
            address: BOB.to_string(),
            memo_tag: None,
            asset_id: "USDT_ETH".to_string(),
            derivation_path: "m/44'/60'/0'/0/0".to_string(),
        },
    ];

    let cursor = SyncCursor {
        last_block_height: 100,
        last_block_hash: None,
    };

    let result = monitor
        .poll_deposits(&watched, Some(&cursor))
        .await
        .unwrap();

    // Bounded chunk cursor moved from 100 -> 102 (not 105)
    assert_eq!(result.new_cursor.last_block_height, 102);
    assert_eq!(
        result.new_cursor.last_block_hash.as_deref(),
        Some(BLOCK_HASH_102)
    );
    assert_eq!(result.deposits.len(), 2);

    // Deposit 1: native ETH (0.5 ETH at block 101 -> 105 - 101 + 1 = 5 confirmations)
    let eth_dep = result
        .deposits
        .iter()
        .find(|d| d.asset_id == "ETH")
        .expect("ETH deposit should be observed");
    assert_eq!(eth_dep.tx_hash, TX_HASH_1);
    assert_eq!(eth_dep.output_index, None);
    assert_eq!(eth_dep.amount, Decimal::from_str("0.5").unwrap());
    assert_eq!(eth_dep.amount_atomic, Some(500_000_000_000_000_000));
    assert_eq!(eth_dep.confirmations, 5);
    assert_eq!(eth_dep.block_height, Some(101));
    assert_eq!(eth_dep.block_hash.as_deref(), Some(BLOCK_HASH_101));
    assert_eq!(eth_dep.to_address, BOB);
    assert_eq!(eth_dep.from_address.as_deref(), Some(ALICE));

    // Deposit 2: ERC-20 USDT_ETH (150.25 USDT at block 102 -> 105 - 102 + 1 = 4 confirmations)
    let usdt_dep = result
        .deposits
        .iter()
        .find(|d| d.asset_id == "USDT_ETH")
        .expect("USDT_ETH deposit should be observed");
    assert_eq!(usdt_dep.tx_hash, TX_HASH_3);
    assert_eq!(usdt_dep.output_index, Some(5));
    assert_eq!(usdt_dep.amount, Decimal::from_str("150.25").unwrap());
    assert_eq!(usdt_dep.amount_atomic, Some(150_250_000));
    assert_eq!(usdt_dep.confirmations, 4);
    assert_eq!(usdt_dep.block_height, Some(102));
    assert_eq!(usdt_dep.block_hash.as_deref(), Some(BLOCK_HASH_102));
    assert_eq!(usdt_dep.to_address, BOB);
    assert_eq!(usdt_dep.from_address.as_deref(), Some(ALICE));
}

// ---------------------------------------------------------------------------
// 4. Wiremock JSON-RPC EvmSweeper Tests (Native + ERC-20 Gas-Tank + Ceiling)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn sweeper_native_eth_subtracts_exact_gas_and_respects_ceiling_and_min_sweep() {
    let server = MockServer::start().await;

    // 20 gwei base, 1/2/3 gwei tips -> standard max_fee = 27 gwei
    // Native gas cost = 21_000 * 27 gwei = 567_000_000_000_000 wei = 0.000567 ETH
    mount_rpc_result(
        &server,
        "eth_feeHistory",
        json!({
            "oldestBlock": "0x100",
            "baseFeePerGas": ["0x4a817c800", "0x4a817c800"],
            "reward": [["0x3b9aca00", "0x77359400", "0xb2d05e00"]]
        }),
    )
    .await;
    mount_rpc_result(&server, "eth_getTransactionCount", json!("0x3")).await;

    let adapter =
        Arc::new(EvmAdapter::new(EvmChainConfig::ethereum_mainnet(server.uri())).unwrap());
    let sweeper = EvmSweeper::new(adapter);
    let eth = mainnet_asset("ETH");

    // 1. Below min_sweep (0.005 < 0.01) -> Ok(None)
    let below = sweeper
        .plan_sweep(&SweepRequest {
            asset: eth.clone(),
            fee_asset: eth.clone(),
            sources: vec![SweepSource {
                address: ALICE.to_string(),
                derivation_path: "m/44'/60'/0'/0/0".to_string(),
                balance: Decimal::from_str("0.005").unwrap(),
                utxos: vec![],
            }],
            omnibus_address: OMNIBUS.to_string(),
            fee_level: FeeLevel::Standard,
        })
        .await
        .unwrap();
    assert!(below.is_none());

    // 2. Above min_sweep (1.0 ETH) -> sweeps exact 1.0 - 0.000567 = 0.999433 ETH
    let plan = sweeper
        .plan_sweep(&SweepRequest {
            asset: eth.clone(),
            fee_asset: eth.clone(),
            sources: vec![SweepSource {
                address: ALICE.to_string(),
                derivation_path: "m/44'/60'/0'/0/0".to_string(),
                balance: Decimal::from_str("1.0").unwrap(),
                utxos: vec![],
            }],
            omnibus_address: OMNIBUS.to_string(),
            fee_level: FeeLevel::Standard,
        })
        .await
        .unwrap()
        .expect("native sweep plan should be produced");

    assert!(plan.needs_gas_funding.is_none());
    assert_eq!(plan.total_amount, Decimal::from_str("0.999433").unwrap());
    assert_eq!(plan.estimated_fee, Decimal::from_str("0.000567").unwrap());
    assert_eq!(plan.dest_address, OMNIBUS);

    let unsigned = plan
        .unsigned_tx
        .expect("unsigned sweep tx should be present");
    let payload: EvmUnsignedTxPayload = serde_json::from_slice(&unsigned.unsigned_payload).unwrap();
    assert_eq!(payload.value_wei, "999433000000000000");
    assert_eq!(payload.to, OMNIBUS);
    assert_eq!(payload.nonce, 3);
    assert_eq!(payload.gas_limit, 21_000);

    // 3. Gas price exceeds ceiling (27 gwei > 20 gwei) -> defers sweep with Ok(None)
    let strict_adapter = Arc::new(
        EvmAdapter::new(EvmChainConfig::ethereum_mainnet(server.uri()).with_max_gas_price_gwei(20))
            .unwrap(),
    );
    let strict_sweeper = EvmSweeper::new(strict_adapter);
    let deferred = strict_sweeper
        .plan_sweep(&SweepRequest {
            asset: eth.clone(),
            fee_asset: eth,
            sources: vec![SweepSource {
                address: ALICE.to_string(),
                derivation_path: "m/44'/60'/0'/0/0".to_string(),
                balance: Decimal::from_str("1.0").unwrap(),
                utxos: vec![],
            }],
            omnibus_address: OMNIBUS.to_string(),
            fee_level: FeeLevel::Standard,
        })
        .await
        .unwrap();
    assert!(deferred.is_none());
}

#[tokio::test]
async fn sweeper_erc20_triggers_gas_tank_funding_then_builds_sweep_when_funded() {
    let usdt = mainnet_asset("USDT_ETH");
    let eth = mainnet_asset("ETH");

    // --- Phase A: Captive deposit address has 0 ETH -> needs_gas_funding ---
    let server_unfunded = MockServer::start().await;
    // 20 gwei base + 2 gwei tip -> standard max_fee = 27 gwei
    // eth_estimateGas = 50_000 -> +20% headroom = 60_000 gas
    // exact gas cost = 60_000 * 27 gwei = 0.00162 ETH
    // required with 20% gas funding buffer = 0.00162 * 1.2 = 0.001944 ETH
    mount_rpc_result(
        &server_unfunded,
        "eth_feeHistory",
        json!({
            "oldestBlock": "0x100",
            "baseFeePerGas": ["0x4a817c800", "0x4a817c800"],
            "reward": [["0x3b9aca00", "0x77359400", "0xb2d05e00"]]
        }),
    )
    .await;
    mount_rpc_result(&server_unfunded, "eth_estimateGas", json!("0xc350")).await;
    mount_rpc_result(&server_unfunded, "eth_getBalance", json!("0x0")).await;

    let adapter_a =
        Arc::new(EvmAdapter::new(EvmChainConfig::ethereum_mainnet(server_unfunded.uri())).unwrap());
    let sweeper_a = EvmSweeper::new(adapter_a);

    let plan_a = sweeper_a
        .plan_sweep(&SweepRequest {
            asset: usdt.clone(),
            fee_asset: eth.clone(),
            sources: vec![SweepSource {
                address: ALICE.to_string(),
                derivation_path: "m/44'/60'/0'/0/5".to_string(),
                balance: Decimal::from_str("500").unwrap(),
                utxos: vec![],
            }],
            omnibus_address: OMNIBUS.to_string(),
            fee_level: FeeLevel::Standard,
        })
        .await
        .unwrap()
        .expect("should return gas funding plan");

    assert!(plan_a.unsigned_tx.is_none());
    let funding = plan_a
        .needs_gas_funding
        .expect("should request Gas-Tank funding");
    assert_eq!(funding.target_address, ALICE);
    assert_eq!(funding.fee_asset_id, "ETH");
    assert_eq!(
        funding.required_amount,
        Decimal::from_str("0.001944").unwrap()
    );
    assert_eq!(plan_a.estimated_fee, Decimal::from_str("0.00162").unwrap());
    assert_eq!(plan_a.total_amount, Decimal::from_str("500").unwrap());

    // --- Phase B: Captive deposit address funded with 0.002 ETH -> ready-to-sign ERC-20 sweep ---
    let server_funded = MockServer::start().await;
    mount_rpc_result(
        &server_funded,
        "eth_feeHistory",
        json!({
            "oldestBlock": "0x100",
            "baseFeePerGas": ["0x4a817c800", "0x4a817c800"],
            "reward": [["0x3b9aca00", "0x77359400", "0xb2d05e00"]]
        }),
    )
    .await;
    mount_rpc_result(&server_funded, "eth_estimateGas", json!("0xc350")).await;
    // 0.002 ETH = 2_000_000_000_000_000 wei = 0x71afd498d0000 (>= 0.001944 ETH)
    mount_rpc_result(&server_funded, "eth_getBalance", json!("0x71afd498d0000")).await;
    mount_rpc_result(&server_funded, "eth_getTransactionCount", json!("0x0")).await;

    let adapter_b =
        Arc::new(EvmAdapter::new(EvmChainConfig::ethereum_mainnet(server_funded.uri())).unwrap());
    let sweeper_b = EvmSweeper::new(adapter_b);

    let plan_b = sweeper_b
        .plan_sweep(&SweepRequest {
            asset: usdt,
            fee_asset: eth,
            sources: vec![SweepSource {
                address: ALICE.to_string(),
                derivation_path: "m/44'/60'/0'/0/5".to_string(),
                balance: Decimal::from_str("500").unwrap(),
                utxos: vec![],
            }],
            omnibus_address: OMNIBUS.to_string(),
            fee_level: FeeLevel::Standard,
        })
        .await
        .unwrap()
        .expect("should return ready-to-sign ERC-20 sweep plan");

    assert!(plan_b.needs_gas_funding.is_none());
    let unsigned = plan_b
        .unsigned_tx
        .expect("ready-to-sign ERC-20 tx must be present");
    assert_eq!(unsigned.asset_id, "USDT_ETH");
    assert_eq!(unsigned.fee_asset_id, "ETH");
    assert_eq!(unsigned.derivation_paths, vec!["m/44'/60'/0'/0/5"]);

    let payload: EvmUnsignedTxPayload = serde_json::from_slice(&unsigned.unsigned_payload).unwrap();
    assert_eq!(payload.to, USDT_ETH_CONTRACT);
    assert_eq!(payload.value_wei, "0");
    assert_eq!(payload.gas_limit, 60_000);
    let expected_data = format!(
        "0x{}",
        hex::encode(encode_erc20_transfer(
            parse_evm_address(OMNIBUS).unwrap(),
            U256::from(500_000_000_u64)
        ))
    );
    assert_eq!(payload.data_hex, expected_data);
    assert_eq!(
        to_checksum_address(&Address::from_str(OMNIBUS).unwrap()),
        OMNIBUS
    );
}

#[tokio::test]
async fn bsc_legacy_build_tx_and_bep20_monitor_and_partial_gas_shortfall() {
    let server = MockServer::start().await;

    // 3 gwei legacy BSC gas price = 3_000_000_000 = 0xb2d05e00
    mount_rpc_result(&server, "eth_gasPrice", json!("0xb2d05e00")).await;
    mount_rpc_result(&server, "eth_estimateGas", json!("0xc350")).await; // 50_000 -> +20% = 60_000
    mount_rpc_result(&server, "eth_getTransactionCount", json!("0x2")).await;
    mount_rpc_result(&server, "eth_blockNumber", json!("0x200")).await; // block 512

    // Captive address has partial BNB balance: 0.0001 BNB (100_000_000_000_000 wei = 0x5af3107a4000)
    // Required gas cost = 60_000 * 3 gwei = 180_000_000_000_000 wei (0.00018 BNB)
    // With 20% safety buffer = 216_000_000_000_000 wei (0.000216 BNB)
    // Shortfall = 0.000216 - 0.0001 = 0.000116 BNB
    mount_rpc_result(&server, "eth_getBalance", json!("0x5af3107a4000")).await;

    let from_topic = encode_address_topic(parse_evm_address(ALICE).unwrap());
    let to_topic = encode_address_topic(parse_evm_address(BOB).unwrap());
    // 10.5 USDT_BSC (18 decimals) = 10_500_000_000_000_000_000
    mount_rpc_result(
        &server,
        "eth_getLogs",
        json!([
            {
                "address": USDT_BSC_CONTRACT,
                "topics": [ERC20_TRANSFER_TOPIC_HEX, from_topic, to_topic],
                "data": format!("0x{:064x}", 10_500_000_000_000_000_000_u128),
                "blockNumber": "0x200",
                "blockHash": BLOCK_HASH_102,
                "transactionHash": TX_HASH_1,
                "logIndex": "0x9",
                "removed": false
            }
        ]),
    )
    .await;

    let adapter = Arc::new(EvmAdapter::new(EvmChainConfig::bsc_mainnet(server.uri())).unwrap());
    let registry = AssetRegistry::mainnet_preset().unwrap();
    let usdt_bsc = mainnet_asset("USDT_BSC");
    let bnb = mainnet_asset("BNB_BSC");

    // 1. Legacy BSC build_unsigned_tx sets gas_price and omits EIP-1559 fields
    let tx = adapter
        .build_unsigned_tx(&BuildTxRequest {
            asset: usdt_bsc.clone(),
            from_address: ALICE.to_string(),
            from_derivation_path: "m/44'/60'/0'/0/0".to_string(),
            to_address: BOB.to_string(),
            memo_tag: None,
            amount: Decimal::from_str("25").unwrap(),
            fee_level: FeeLevel::Standard,
            nonce: Some(9),
            utxos: vec![],
            change_address: None,
            metadata: Value::Null,
        })
        .await
        .unwrap();

    assert_eq!(tx.chain, ChainId::Bsc);
    assert_eq!(tx.fee_asset_id, "BNB_BSC");
    let payload: EvmUnsignedTxPayload = serde_json::from_slice(&tx.unsigned_payload).unwrap();
    assert_eq!(payload.chain_id, BSC_MAINNET_CHAIN_ID);
    assert_eq!(payload.nonce, 9);
    assert_eq!(payload.to, USDT_BSC_CONTRACT);
    assert_eq!(payload.value_wei, "0");
    assert_eq!(payload.gas_price.as_deref(), Some("3000000000"));
    assert!(payload.max_fee_per_gas.is_none());
    assert!(payload.max_priority_fee_per_gas.is_none());

    // 2. BSC BEP-20 monitor scans 18-decimal USDT_BSC log accurately
    let monitor = EvmMonitor::from_registry(Arc::clone(&adapter), &registry).unwrap();
    let poll = monitor
        .poll_deposits(
            &[WatchedAddress {
                address: BOB.to_string(),
                memo_tag: None,
                asset_id: "USDT_BSC".to_string(),
                derivation_path: "m/44'/60'/0'/0/1".to_string(),
            }],
            None,
        )
        .await
        .unwrap();
    assert_eq!(poll.new_cursor.last_block_height, 512);
    assert_eq!(poll.deposits.len(), 1);
    assert_eq!(poll.deposits[0].chain, ChainId::Bsc);
    assert_eq!(poll.deposits[0].asset_id, "USDT_BSC");
    assert_eq!(poll.deposits[0].output_index, Some(9));
    assert_eq!(poll.deposits[0].amount, Decimal::from_str("10.5").unwrap());
    assert_eq!(poll.deposits[0].confirmations, 1);

    // 3. Sweeper computes exact partial gas shortfall in BNB_BSC
    let sweeper = EvmSweeper::new(adapter);
    let plan = sweeper
        .plan_sweep(&SweepRequest {
            asset: usdt_bsc,
            fee_asset: bnb,
            sources: vec![SweepSource {
                address: ALICE.to_string(),
                derivation_path: "m/44'/60'/0'/0/0".to_string(),
                balance: Decimal::from_str("50").unwrap(),
                utxos: vec![],
            }],
            omnibus_address: OMNIBUS.to_string(),
            fee_level: FeeLevel::Standard,
        })
        .await
        .unwrap()
        .expect("should request partial BNB_BSC gas top-up");
    assert!(plan.unsigned_tx.is_none());
    let req = plan.needs_gas_funding.expect("needs_gas_funding expected");
    assert_eq!(req.fee_asset_id, "BNB_BSC");
    assert_eq!(req.required_amount, Decimal::from_str("0.000116").unwrap());
}
