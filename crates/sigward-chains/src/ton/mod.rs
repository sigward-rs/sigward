//! TON chain adapter, deposit monitor, sweeper, address codec, and Cell/BoC builder.

pub mod adapter;
pub mod address;
pub mod boc;
pub mod monitor;
pub mod rpc;
pub mod sweeper;

pub use adapter::{TonAdapter, TonUnsignedPayload, TON_DECIMALS};
pub use address::{
    to_raw_address, to_user_friendly_address, validate_ton_address, ParsedTonAddress, TonAddress,
};
pub use boc::{
    build_internal_transfer_message, build_signed_external_message, build_text_comment_cell,
    build_wallet_v4r2_signing_body, Cell, CellBuilder, DEFAULT_SUBWALLET_ID,
    SEND_MODE_CARRY_ALL_REMAINING_BALANCE, SEND_MODE_PAY_FEES_SEPARATELY_IGNORE_ERRORS,
};
pub use monitor::TonMonitor;
pub use rpc::ToncenterClient;
pub use sweeper::TonSweeper;

#[cfg(test)]
mod tests {
    use std::str::FromStr;
    use std::sync::Arc;

    use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
    use base64::Engine;
    use ed25519_dalek::{Signer, SigningKey};
    use rust_decimal::Decimal;
    use sigward_models::{AddressStrategy, AssetConfig, ChainId, FeeLevel, NetworkMode};
    use wiremock::matchers::{header, method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use crate::traits::{
        BuildTxRequest, ChainAdapter, ChainMonitor, ChainSweeper, FeeEstimateRequest,
        OnChainTxState, SignedTx, SweepRequest, SweepSource, SyncCursor, WatchedAddress,
    };

    use super::*;

    const WALLET_A: &str = "EQCD39VS5jcptHL8vMjEXrzGaRcCVYto7HUn4bpAOg8xqB2N";
    const WALLET_B: &str = "UQCD39VS5jcptHL8vMjEXrzGaRcCVYto7HUn4bpAOg8xqEBI";
    const OMNIBUS_RAW: &str = "0:1111111111111111111111111111111111111111111111111111111111111111";

    fn ton_asset() -> AssetConfig {
        AssetConfig {
            asset_id: "TON".to_string(),
            symbol: "TON".to_string(),
            name: "Toncoin".to_string(),
            chain: ChainId::Ton,
            decimals: 9,
            contract_address: None,
            token_standard: None,
            min_deposit: Decimal::from_str("0.5").unwrap(),
            min_sweep: Decimal::from_str("1").unwrap(),
            required_confirmations: 1,
            address_strategy: AddressStrategy::SharedOmnibusWithTag,
            fee_asset_id: "TON".to_string(),
            enabled: true,
        }
    }

    #[tokio::test]
    async fn ton_adapter_balance_fee_build_sign_broadcast_and_status() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/getAddressBalance"))
            .and(query_param("address", WALLET_A))
            .and(header("X-API-Key", "secret-ton-key"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "ok": true,
                "result": "4500000000"
            })))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/getWalletInformation"))
            .and(query_param("address", WALLET_A))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "ok": true,
                "result": {
                    "wallet": true,
                    "balance": "4500000000",
                    "account_state": "active",
                    "wallet_type": "wallet v4 r2",
                    "seqno": 12
                }
            })))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/estimateFee"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "ok": true,
                "result": {
                    "source_fees": {
                        "in_fwd_fee": 2000000,
                        "storage_fee": 500000,
                        "gas_fee": 3500000,
                        "fwd_fee": 4000000
                    }
                }
            })))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/sendBoc"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "ok": true,
                "result": { "@type": "ok" }
            })))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/getMasterchainInfo"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "ok": true,
                "result": {
                    "last": { "seqno": 41000050 }
                }
            })))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/getTransactions"))
            .and(query_param("hash", "ton-tx-hash-01"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "ok": true,
                "result": [{
                    "utime": 1700000500,
                    "transaction_id": { "lt": "49000000000005", "hash": "ton-tx-hash-01" },
                    "fee": "10000000",
                    "mc_seqno": 41000048,
                    "aborted": false
                }]
            })))
            .mount(&server)
            .await;

        let adapter = TonAdapter::new(
            server.uri(),
            Some("secret-ton-key".to_string()),
            NetworkMode::Mainnet,
        );
        let asset = ton_asset();

        // 1. Balance
        let bal = adapter.get_balance(WALLET_A, &asset).await.unwrap();
        assert_eq!(bal.confirmed, Decimal::from_str("4.5").unwrap());
        assert_eq!(bal.atomic_confirmed, 4_500_000_000);

        // 2. Fee estimate (base = 10_000_000 nanotons = 0.01 TON)
        let fee = adapter
            .estimate_fee(&FeeEstimateRequest {
                asset: asset.clone(),
                from_address: Some(WALLET_A.to_string()),
                to_address: WALLET_B.to_string(),
                amount: Decimal::from_str("1.25").unwrap(),
                fee_level: FeeLevel::Standard,
            })
            .await
            .unwrap();
        assert_eq!(fee.economy, Decimal::from_str("0.01").unwrap());
        assert_eq!(fee.standard, Decimal::from_str("0.0125").unwrap());
        assert_eq!(fee.priority, Decimal::from_str("0.015").unwrap());

        // 3. Build unsigned tx & verify signer-builder JSON contract + Cell hash
        let unsigned = adapter
            .build_unsigned_tx(&BuildTxRequest {
                asset: asset.clone(),
                from_address: WALLET_A.to_string(),
                from_derivation_path: "m/44'/607'/0'/0'".to_string(),
                to_address: WALLET_B.to_string(),
                memo_tag: Some("order-99".to_string()),
                amount: Decimal::from_str("1.25").unwrap(),
                fee_level: FeeLevel::Standard,
                nonce: None,
                utxos: Vec::new(),
                change_address: None,
                metadata: serde_json::json!({ "valid_until": 1700000900 }),
            })
            .await
            .unwrap();

        assert_eq!(unsigned.derivation_paths, vec!["m/44'/607'/0'/0'"]);
        let payload: TonUnsignedPayload =
            serde_json::from_slice(&unsigned.unsigned_payload).unwrap();
        assert_eq!(payload.seqno, 12);
        assert_eq!(payload.subwallet_id, DEFAULT_SUBWALLET_ID);
        assert_eq!(payload.valid_until, 1_700_000_900);
        assert_eq!(payload.wallet_address, WALLET_A);
        assert_eq!(payload.signing_hash_hex.len(), 64);

        // Reconstruct Cell from unsigned_body_boc_b64 and confirm hash == signing_hash_hex
        let body_boc = BASE64_STANDARD
            .decode(&payload.unsigned_body_boc_b64)
            .unwrap();
        let body_cell = Cell::from_boc(&body_boc).unwrap();
        assert_eq!(hex::encode(body_cell.hash()), payload.signing_hash_hex);

        // 4. Sign with Ed25519 like sigward-signer and broadcast
        let signing_key = SigningKey::from_bytes(&[7u8; 32]);
        let sig = signing_key.sign(&body_cell.hash());
        let signed_json = serde_json::json!({
            "signature_hex": hex::encode(sig.to_bytes()),
            "wallet_address": payload.wallet_address,
            "unsigned_body_boc_b64": payload.unsigned_body_boc_b64,
        });
        let broadcast = adapter
            .broadcast_tx(&SignedTx {
                chain: ChainId::Ton,
                signed_payload: serde_json::to_vec(&signed_json).unwrap(),
                tx_hash: None,
                metadata: serde_json::json!({}),
            })
            .await
            .unwrap();
        assert_eq!(broadcast.chain, ChainId::Ton);
        assert_eq!(broadcast.tx_hash.len(), 64);

        // 5. Status & latest block height
        let status = adapter.get_tx_status("ton-tx-hash-01").await.unwrap();
        assert_eq!(status.state, OnChainTxState::Confirmed);
        assert_eq!(status.confirmations, 3);
        assert_eq!(status.fee_paid, Some(Decimal::from_str("0.01").unwrap()));
        assert_eq!(adapter.get_latest_block_height().await.unwrap(), 41_000_050);
    }

    #[tokio::test]
    async fn ton_monitor_polls_deposits_extracts_comment_and_advances_cursor() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/getMasterchainInfo"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "ok": true,
                "result": { "last": { "seqno": 41000100 } }
            })))
            .mount(&server)
            .await;

        let b64_comment = BASE64_STANDARD.encode("player-777");
        Mock::given(method("GET"))
            .and(path("/getTransactions"))
            .and(query_param("address", WALLET_B))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "ok": true,
                "result": [
                    {
                        "utime": 1700001000,
                        "transaction_id": { "lt": "50000000000002", "hash": "tx-new-deposit" },
                        "fee": "5000000",
                        "mc_seqno": 41000099,
                        "in_msg": {
                            "source": WALLET_A,
                            "destination": WALLET_B,
                            "value": "3250000000",
                            "message": "",
                            "msg_data": { "@type": "msg.dataText", "text": b64_comment }
                        }
                    },
                    {
                        "utime": 1700000900,
                        "transaction_id": { "lt": "50000000000001", "hash": "tx-already-seen" },
                        "fee": "5000000",
                        "in_msg": {
                            "source": WALLET_A,
                            "destination": WALLET_B,
                            "value": "1000000000",
                            "message": "old-memo"
                        }
                    },
                    {
                        "utime": 1700001010,
                        "transaction_id": { "lt": "50000000000003", "hash": "tx-outbound-ext" },
                        "fee": "5000000",
                        "in_msg": {
                            "source": "",
                            "destination": WALLET_B,
                            "value": "0"
                        }
                    }
                ]
            })))
            .mount(&server)
            .await;

        let adapter = Arc::new(TonAdapter::new(server.uri(), None, NetworkMode::Mainnet));
        let monitor = TonMonitor::new(adapter);

        let watched = vec![WatchedAddress {
            address: WALLET_B.to_string(),
            memo_tag: None,
            asset_id: "TON".to_string(),
            derivation_path: "m/44'/607'/0'/0'".to_string(),
        }];
        let cursor = SyncCursor {
            last_block_height: 50_000_000_000_001,
            last_block_hash: Some("tx-already-seen".to_string()),
        };

        let result = monitor
            .poll_deposits(&watched, Some(&cursor))
            .await
            .unwrap();
        assert_eq!(result.deposits.len(), 1);
        let dep = &result.deposits[0];
        assert_eq!(dep.tx_hash, "tx-new-deposit");
        assert_eq!(dep.amount, Decimal::from_str("3.25").unwrap());
        assert_eq!(dep.amount_atomic, Some(3_250_000_000));
        assert_eq!(dep.memo_tag.as_deref(), Some("player-777"));
        assert_eq!(dep.from_address.as_deref(), Some(WALLET_A));
        assert_eq!(dep.confirmations, 2);
        assert_eq!(result.new_cursor.last_block_height, 50_000_000_000_003);
    }

    #[tokio::test]
    async fn ton_sweeper_supports_fee_subtraction_and_carry_all_mode() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/getWalletInformation"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "ok": true,
                "result": { "wallet": true, "seqno": 3 }
            })))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/estimateFee"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "ok": true,
                "result": {
                    "source_fees": {
                        "in_fwd_fee": 2000000,
                        "storage_fee": 0,
                        "gas_fee": 4000000,
                        "fwd_fee": 2000000
                    }
                }
            })))
            .mount(&server)
            .await;

        let adapter = Arc::new(TonAdapter::new(server.uri(), None, NetworkMode::Mainnet));
        let asset = ton_asset();

        // Below min_sweep -> None
        let sweeper = TonSweeper::new(Arc::clone(&adapter));
        let none_plan = sweeper
            .plan_sweep(&SweepRequest {
                asset: asset.clone(),
                fee_asset: asset.clone(),
                sources: vec![SweepSource {
                    address: WALLET_A.to_string(),
                    derivation_path: "m/44'/607'/0'/5'".to_string(),
                    balance: Decimal::from_str("0.5").unwrap(),
                    utxos: Vec::new(),
                }],
                omnibus_address: OMNIBUS_RAW.to_string(),
                fee_level: FeeLevel::Standard,
            })
            .await
            .unwrap();
        assert!(none_plan.is_none());

        // Above min_sweep (fee = 0.008 * 1.25 = 0.01 TON -> net = 4.99 TON, send_mode = 3)
        let plan = sweeper
            .plan_sweep(&SweepRequest {
                asset: asset.clone(),
                fee_asset: asset.clone(),
                sources: vec![SweepSource {
                    address: WALLET_A.to_string(),
                    derivation_path: "m/44'/607'/0'/5'".to_string(),
                    balance: Decimal::from_str("5").unwrap(),
                    utxos: Vec::new(),
                }],
                omnibus_address: OMNIBUS_RAW.to_string(),
                fee_level: FeeLevel::Standard,
            })
            .await
            .unwrap()
            .expect("sweep plan should be generated");
        assert_eq!(plan.total_amount, Decimal::from_str("4.99").unwrap());
        assert_eq!(plan.estimated_fee, Decimal::from_str("0.01").unwrap());
        let utx = plan.unsigned_tx.unwrap();
        assert_eq!(utx.metadata["send_mode"], 3);

        // Carry-all mode (send_mode = 128)
        let carry_sweeper = TonSweeper::new(adapter).with_carry_all_mode(true);
        let carry_plan = carry_sweeper
            .plan_sweep(&SweepRequest {
                asset: asset.clone(),
                fee_asset: asset,
                sources: vec![SweepSource {
                    address: WALLET_A.to_string(),
                    derivation_path: "m/44'/607'/0'/5'".to_string(),
                    balance: Decimal::from_str("5").unwrap(),
                    utxos: Vec::new(),
                }],
                omnibus_address: OMNIBUS_RAW.to_string(),
                fee_level: FeeLevel::Standard,
            })
            .await
            .unwrap()
            .expect("carry-all sweep plan should be generated");
        assert_eq!(carry_plan.unsigned_tx.unwrap().metadata["send_mode"], 128);
    }
}
