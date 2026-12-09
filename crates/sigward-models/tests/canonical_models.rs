use std::str::FromStr;

use chrono::Utc;
use rust_decimal::Decimal;
use sigward_models::compat::fireblocks::{
    CreateTransactionRequest, FireblocksTxStatus, OneTimeAddress, TransferPeerPath,
};
use sigward_models::{
    ApiErrorResponse, ApprovalAttestation, ApprovalDecision, AssetRegistry, ChainFamily, ChainId,
    CircuitBreakerPolicy, ErrorCode, KeyCurve, NetworkMode, SignTransactionRequest, SignerRequest,
    SignerResponse, SigwardError, TransactionStatus,
};
use uuid::Uuid;

#[test]
fn all_nine_chains_serialize_canonical_lowercase_and_map_families() {
    let expected = [
        (
            ChainId::Bitcoin,
            "bitcoin",
            ChainFamily::Utxo,
            KeyCurve::Secp256k1,
        ),
        (
            ChainId::Litecoin,
            "litecoin",
            ChainFamily::Utxo,
            KeyCurve::Secp256k1,
        ),
        (
            ChainId::Dogecoin,
            "dogecoin",
            ChainFamily::Utxo,
            KeyCurve::Secp256k1,
        ),
        (
            ChainId::Ethereum,
            "ethereum",
            ChainFamily::Evm,
            KeyCurve::Secp256k1,
        ),
        (ChainId::Bsc, "bsc", ChainFamily::Evm, KeyCurve::Secp256k1),
        (
            ChainId::Solana,
            "solana",
            ChainFamily::Solana,
            KeyCurve::Ed25519,
        ),
        (
            ChainId::Tron,
            "tron",
            ChainFamily::Tron,
            KeyCurve::Secp256k1,
        ),
        (ChainId::Ton, "ton", ChainFamily::Ton, KeyCurve::Ed25519),
        (
            ChainId::Xrpl,
            "xrpl",
            ChainFamily::Xrpl,
            KeyCurve::Secp256k1,
        ),
    ];

    assert_eq!(ChainId::ALL.len(), expected.len());
    for (chain, wire, family, curve) in expected {
        let json = serde_json::to_string(&chain).unwrap();
        assert_eq!(json, format!("\"{wire}\""));
        assert_eq!(serde_json::from_str::<ChainId>(&json).unwrap(), chain);
        assert_eq!(ChainId::from_str(wire).unwrap(), chain);
        assert_eq!(chain.family(), family);
        assert_eq!(chain.curve(), curve);
    }
}

#[test]
fn signer_rpc_protocol_roundtrips_with_exact_decimal_strings() {
    let tx_id = Uuid::new_v4();
    let req = SignerRequest::SignTransaction(SignTransactionRequest {
        request_id: Uuid::new_v4(),
        transaction_id: tx_id,
        seed_id: Uuid::new_v4(),
        chain: ChainId::Bitcoin,
        network: NetworkMode::Mainnet,
        asset_id: "BTC".to_string(),
        derivation_paths: vec!["m/84'/0'/0'/0/0".to_string(), "m/84'/0'/0'/0/4".to_string()],
        to_address: "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4".to_string(),
        memo_tag: None,
        amount: Decimal::from_str("0.50000001").unwrap(),
        fee: Some(Decimal::from_str("0.00002500").unwrap()),
        unsigned_payload_hex: "70736274ff".to_string(),
        signing_metadata: serde_json::json!({"utxo_count": 2}),
        approvals: vec![ApprovalAttestation {
            transaction_id: tx_id,
            approver_key_id: "approver-1".to_string(),
            decision: ApprovalDecision::Approved,
            approved_at: Utc::now(),
            attestation_signature: "deadbeef".to_string(),
        }],
    });

    let encoded = serde_json::to_value(&req).unwrap();
    assert_eq!(encoded["op"], "sign_transaction");
    assert_eq!(encoded["chain"], "bitcoin");
    assert_eq!(encoded["amount"], "0.50000001");
    assert_eq!(encoded["fee"], "0.00002500");

    let decoded: SignerRequest = serde_json::from_value(encoded).unwrap();
    match decoded {
        SignerRequest::SignTransaction(inner) => {
            assert_eq!(inner.derivation_paths.len(), 2);
            assert_eq!(inner.amount, Decimal::from_str("0.50000001").unwrap());
        }
        other => panic!("unexpected variant: {other:?}"),
    }

    let err_resp = SignerResponse::Error {
        code: ErrorCode::CircuitBreakerTripped,
        message: "hourly cap exceeded".to_string(),
    };
    let err_json = serde_json::to_value(&err_resp).unwrap();
    assert_eq!(err_json["status"], "error");
    assert_eq!(err_json["code"], "CIRCUIT_BREAKER_TRIPPED");

    let policy = CircuitBreakerPolicy::default();
    assert!(policy.enabled);
}

#[test]
fn error_envelope_and_fireblocks_compat_dtos() {
    let err = SigwardError::InsufficientBalance {
        required: Decimal::from_str("10.5").unwrap(),
        available: Decimal::from_str("2.0").unwrap(),
    };
    let envelope: ApiErrorResponse = err.to_api_response(Some("req-1".to_string()));
    assert_eq!(envelope.code, ErrorCode::InsufficientBalance);
    assert_eq!(envelope.code.http_status(), 422);

    let fb_req = CreateTransactionRequest {
        asset_id: "XRP".to_string(),
        source: TransferPeerPath {
            peer_type: "VAULT_ACCOUNT".to_string(),
            id: Some("0".to_string()),
            one_time_address: None,
        },
        destination: TransferPeerPath {
            peer_type: "ONE_TIME_ADDRESS".to_string(),
            id: None,
            one_time_address: Some(OneTimeAddress {
                address: "rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe".to_string(),
                tag: Some("100042".to_string()),
            }),
        },
        amount: Decimal::from_str("25.123456").unwrap(),
        fee_level: Some("MEDIUM".to_string()),
        note: None,
        external_tx_id: Some("fb-ext-1".to_string()),
    };
    let fb_val = serde_json::to_value(&fb_req).unwrap();
    assert_eq!(fb_val["assetId"], "XRP");
    assert_eq!(fb_val["amount"], "25.123456");
    assert_eq!(fb_val["externalTxId"], "fb-ext-1");
    assert_eq!(
        FireblocksTxStatus::from(TransactionStatus::Confirming),
        FireblocksTxStatus::Confirming
    );
}

#[test]
fn toml_presets_have_valid_mainnet_and_testnet_files_on_disk() {
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    let mainnet_path = format!("{manifest_dir}/../../config/assets.mainnet.toml");
    let testnet_path = format!("{manifest_dir}/../../config/assets.testnet.toml");

    let mainnet = AssetRegistry::from_toml_file(&mainnet_path).unwrap();
    let testnet = AssetRegistry::from_toml_file(&testnet_path).unwrap();

    assert_eq!(mainnet.network(), NetworkMode::Mainnet);
    assert_eq!(testnet.network(), NetworkMode::Testnet);
    assert!(mainnet.get("USDT_TRX").is_some());
    assert!(testnet.get("USDC_ETH").is_some());
}
