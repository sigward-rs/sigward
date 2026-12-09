//! XRP Ledger chain adapter, deposit monitor, sweeper, Base58Check address codec,
//! and canonical `Payment` binary serializer.

pub mod adapter;
pub mod address;
pub mod codec;
pub mod monitor;
pub mod rpc;
pub mod sweeper;

pub use adapter::{XrplAdapter, XrplUnsignedPayload, XRP_DECIMALS};
pub use address::{
    account_id_from_pubkey, decode_classic_address, encode_classic_address, parse_destination_tag,
    validate_destination_tag, validate_xrpl_address, XRPL_BASE58_ALPHABET,
    XRPL_CLASSIC_ADDRESS_VERSION,
};
pub use codec::{
    compute_tx_hash, encode_field_id, encode_vl_bytes, sha512_half, XrplPaymentTx,
    HASH_PREFIX_TRANSACTION_ID, HASH_PREFIX_TX_SIGN, MAX_XRP_DROPS, TF_FULLY_CANONICAL_SIG,
    TF_PARTIAL_PAYMENT,
};
pub use monitor::XrplMonitor;
pub use rpc::XrplRpcClient;
pub use sweeper::XrplSweeper;

#[cfg(test)]
mod tests {
    use std::str::FromStr;
    use std::sync::Arc;

    use rust_decimal::Decimal;
    use sigward_models::{AddressStrategy, AssetConfig, ChainId, FeeLevel, NetworkMode};
    use wiremock::matchers::{body_partial_json, method};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use crate::traits::{
        BuildTxRequest, ChainAdapter, ChainMonitor, ChainSweeper, FeeEstimateRequest,
        OnChainTxState, SignedTx, SweepRequest, SweepSource, SyncCursor, WatchedAddress,
    };

    use super::*;

    const GENESIS_ADDR: &str = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh";
    const OMNIBUS_ADDR: &str = "rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe";

    fn sender_addr() -> String {
        encode_classic_address(&[0x42u8; 20])
    }

    fn xrp_asset() -> AssetConfig {
        AssetConfig {
            asset_id: "XRP".to_string(),
            symbol: "XRP".to_string(),
            name: "XRP".to_string(),
            chain: ChainId::Xrpl,
            decimals: 6,
            contract_address: None,
            token_standard: None,
            min_deposit: Decimal::from_str("5").unwrap(),
            min_sweep: Decimal::from_str("2").unwrap(),
            required_confirmations: 1,
            address_strategy: AddressStrategy::SharedOmnibusWithTag,
            fee_asset_id: "XRP".to_string(),
            enabled: true,
        }
    }

    #[tokio::test]
    async fn xrpl_adapter_balance_fee_build_broadcast_and_status() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(body_partial_json(
                serde_json::json!({ "method": "account_info" }),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "result": {
                    "status": "success",
                    "account_data": {
                        "Account": GENESIS_ADDR,
                        "Balance": "25500000",
                        "Sequence": 42,
                        "OwnerCount": 0,
                        "Flags": 0
                    }
                }
            })))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(body_partial_json(serde_json::json!({ "method": "fee" })))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "result": {
                    "status": "success",
                    "drops": {
                        "minimum_fee": "10",
                        "open_ledger_fee": "12",
                        "median_fee": "5000"
                    }
                }
            })))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(body_partial_json(
                serde_json::json!({ "method": "ledger_current" }),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "result": {
                    "status": "success",
                    "ledger_current_index": 88_000_100
                }
            })))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(body_partial_json(serde_json::json!({ "method": "submit" })))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "result": {
                    "status": "success",
                    "engine_result": "tesSUCCESS",
                    "engine_result_code": 0,
                    "engine_result_message": "The transaction was applied.",
                    "tx_json": {
                        "hash": "AABBCCDD00112233AABBCCDD00112233AABBCCDD00112233AABBCCDD00112233"
                    }
                }
            })))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(body_partial_json(serde_json::json!({ "method": "tx" })))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "result": {
                    "status": "success",
                    "hash": "AABBCCDD00112233AABBCCDD00112233AABBCCDD00112233AABBCCDD00112233",
                    "validated": true,
                    "ledger_index": 88_000_098,
                    "Fee": "12",
                    "meta": {
                        "TransactionResult": "tesSUCCESS"
                    }
                }
            })))
            .mount(&server)
            .await;

        let adapter = XrplAdapter::new(server.uri(), NetworkMode::Mainnet);
        let asset = xrp_asset();

        // 1. Balance (25.5 XRP)
        let bal = adapter.get_balance(GENESIS_ADDR, &asset).await.unwrap();
        assert_eq!(bal.confirmed, Decimal::from_str("25.5").unwrap());
        assert_eq!(bal.atomic_confirmed, 25_500_000);

        // 2. Fee estimate
        let fee = adapter
            .estimate_fee(&FeeEstimateRequest {
                asset: asset.clone(),
                from_address: Some(GENESIS_ADDR.to_string()),
                to_address: OMNIBUS_ADDR.to_string(),
                amount: Decimal::from_str("10").unwrap(),
                fee_level: FeeLevel::Standard,
            })
            .await
            .unwrap();
        assert_eq!(fee.economy, Decimal::from_str("0.00001").unwrap());
        assert_eq!(fee.standard, Decimal::from_str("0.000012").unwrap());
        assert_eq!(fee.priority, Decimal::from_str("0.005").unwrap());

        // 3. Build unsigned Payment tx with DestinationTag and verify signer-builder JSON format
        let unsigned = adapter
            .build_unsigned_tx(&BuildTxRequest {
                asset: asset.clone(),
                from_address: GENESIS_ADDR.to_string(),
                from_derivation_path: "m/44'/144'/0'/0/0".to_string(),
                to_address: OMNIBUS_ADDR.to_string(),
                memo_tag: Some("778899".to_string()),
                amount: Decimal::from_str("10.25").unwrap(),
                fee_level: FeeLevel::Standard,
                nonce: None,
                utxos: Vec::new(),
                change_address: None,
                metadata: serde_json::json!({}),
            })
            .await
            .unwrap();
        assert_eq!(unsigned.derivation_paths, vec!["m/44'/144'/0'/0/0"]);

        let payload: XrplUnsignedPayload =
            serde_json::from_slice(&unsigned.unsigned_payload).unwrap();
        assert!(payload.signing_blob_hex.starts_with("53545800"));
        assert_eq!(
            &payload.signing_blob_hex[8..],
            payload.unsigned_blob_hex.as_str()
        );
        assert_eq!(payload.tx_json["TransactionType"], "Payment");
        assert_eq!(payload.tx_json["Sequence"], 42);
        assert_eq!(payload.tx_json["LastLedgerSequence"], 88_000_120);
        assert_eq!(payload.tx_json["DestinationTag"], 778_899);
        assert_eq!(payload.tx_json["Amount"], "10250000");
        assert_eq!(payload.tx_json["Fee"], "12");

        // Reject invalid non-numeric DestinationTag
        let bad_tag = adapter
            .build_unsigned_tx(&BuildTxRequest {
                asset,
                from_address: GENESIS_ADDR.to_string(),
                from_derivation_path: "m/44'/144'/0'/0/0".to_string(),
                to_address: OMNIBUS_ADDR.to_string(),
                memo_tag: Some("not-a-u32".to_string()),
                amount: Decimal::from_str("1").unwrap(),
                fee_level: FeeLevel::Standard,
                nonce: Some(42),
                utxos: Vec::new(),
                change_address: None,
                metadata: serde_json::json!({}),
            })
            .await;
        assert!(bad_tag.is_err());

        // 4. Broadcast signed blob
        let bcast = adapter
            .broadcast_tx(&SignedTx {
                chain: ChainId::Xrpl,
                signed_payload: vec![0x12, 0x00, 0x00],
                tx_hash: None,
                metadata: serde_json::json!({}),
            })
            .await
            .unwrap();
        assert_eq!(
            bcast.tx_hash,
            "AABBCCDD00112233AABBCCDD00112233AABBCCDD00112233AABBCCDD00112233"
        );

        // 5. Transaction status & latest ledger
        let status = adapter
            .get_tx_status("AABBCCDD00112233AABBCCDD00112233AABBCCDD00112233AABBCCDD00112233")
            .await
            .unwrap();
        assert_eq!(status.state, OnChainTxState::Confirmed);
        assert_eq!(status.confirmations, 3);
        assert_eq!(
            status.fee_paid,
            Some(Decimal::from_str("0.000012").unwrap())
        );
        assert_eq!(adapter.get_latest_block_height().await.unwrap(), 88_000_100);
    }

    #[tokio::test]
    async fn xrpl_monitor_attributes_destination_tags_uses_delivered_amount_and_filters_failures() {
        let server = MockServer::start().await;
        let sender = sender_addr();

        Mock::given(method("POST"))
            .and(body_partial_json(
                serde_json::json!({ "method": "ledger_current" }),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "result": {
                    "status": "success",
                    "ledger_current_index": 90_000_050
                }
            })))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(body_partial_json(serde_json::json!({ "method": "account_tx" })))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "result": {
                    "status": "success",
                    "ledger_index_min": 90_000_001,
                    "ledger_index_max": 90_000_050,
                    "transactions": [
                        {
                            // Valid partial payment: Amount says 1000 XRP, delivered_amount is 12.5 XRP!
                            "validated": true,
                            "tx": {
                                "TransactionType": "Payment",
                                "Account": sender,
                                "Destination": OMNIBUS_ADDR,
                                "DestinationTag": 10042,
                                "Amount": "1000000000",
                                "Flags": 131072,
                                "hash": "TX_VALID_TAG_10042",
                                "ledger_index": 90_000_010,
                                "date": 750_000_000
                            },
                            "meta": {
                                "TransactionResult": "tesSUCCESS",
                                "delivered_amount": "12500000"
                            }
                        },
                        {
                            // Partial payment missing delivered_amount MUST be ignored (no Amount fallback!)
                            "validated": true,
                            "tx": {
                                "TransactionType": "Payment",
                                "Account": sender,
                                "Destination": OMNIBUS_ADDR,
                                "DestinationTag": 10042,
                                "Amount": "999999999",
                                "Flags": 131072,
                                "hash": "TX_PARTIAL_NO_DELIVERED",
                                "ledger_index": 90_000_010
                            },
                            "meta": {
                                "TransactionResult": "tesSUCCESS"
                            }
                        },
                        {
                            // Failed transaction (tecUNFUNDED_PAYMENT) must be ignored
                            "validated": true,
                            "tx": {
                                "TransactionType": "Payment",
                                "Account": sender,
                                "Destination": OMNIBUS_ADDR,
                                "DestinationTag": 10042,
                                "Amount": "50000000",
                                "hash": "TX_FAILED_TEC",
                                "ledger_index": 90_000_011
                            },
                            "meta": {
                                "TransactionResult": "tecUNFUNDED_PAYMENT",
                                "delivered_amount": "0"
                            }
                        },
                        {
                            // IOU token payment must be ignored by native XRP monitor
                            "validated": true,
                            "tx": {
                                "TransactionType": "Payment",
                                "Account": sender,
                                "Destination": OMNIBUS_ADDR,
                                "DestinationTag": 10042,
                                "hash": "TX_IOU_IGNORED",
                                "ledger_index": 90_000_012
                            },
                            "meta": {
                                "TransactionResult": "tesSUCCESS",
                                "delivered_amount": { "currency": "USD", "issuer": GENESIS_ADDR, "value": "50" }
                            }
                        },
                        {
                            // Second valid deposit with a different DestinationTag
                            "validated": true,
                            "tx": {
                                "TransactionType": "Payment",
                                "Account": GENESIS_ADDR,
                                "Destination": OMNIBUS_ADDR,
                                "DestinationTag": 99999,
                                "Amount": "7000000",
                                "hash": "TX_VALID_TAG_99999",
                                "ledger_index": 90_000_020
                            },
                            "meta": {
                                "TransactionResult": "tesSUCCESS",
                                "delivered_amount": "7000000"
                            }
                        }
                    ]
                }
            })))
            .mount(&server)
            .await;

        let adapter = Arc::new(XrplAdapter::new(server.uri(), NetworkMode::Mainnet));
        let monitor = XrplMonitor::new(adapter);

        // Shared omnibus watch (wildcard memo_tag: None catches all tags and preserves each tag)
        let watched = vec![WatchedAddress {
            address: OMNIBUS_ADDR.to_string(),
            memo_tag: None,
            asset_id: "XRP".to_string(),
            derivation_path: "m/44'/144'/0'/0/0".to_string(),
        }];
        let cursor = SyncCursor {
            last_block_height: 90_000_000,
            last_block_hash: None,
        };

        let res = monitor
            .poll_deposits(&watched, Some(&cursor))
            .await
            .unwrap();
        assert_eq!(res.deposits.len(), 2);

        // First deposit MUST credit delivered_amount (12.5 XRP), NEVER tx.Amount (1000 XRP)!
        let d0 = &res.deposits[0];
        assert_eq!(d0.tx_hash, "TX_VALID_TAG_10042");
        assert_eq!(d0.amount, Decimal::from_str("12.5").unwrap());
        assert_eq!(d0.amount_atomic, Some(12_500_000));
        assert_eq!(d0.memo_tag.as_deref(), Some("10042"));
        assert_eq!(d0.from_address.as_deref(), Some(sender.as_str()));
        assert_eq!(d0.confirmations, 41);

        let d1 = &res.deposits[1];
        assert_eq!(d1.tx_hash, "TX_VALID_TAG_99999");
        assert_eq!(d1.amount, Decimal::from_str("7").unwrap());
        assert_eq!(d1.memo_tag.as_deref(), Some("99999"));
        assert_eq!(res.new_cursor.last_block_height, 90_000_050);
    }

    #[tokio::test]
    async fn xrpl_adapter_handles_unfunded_account_and_submit_rejection() {
        let server = MockServer::start().await;
        let unfunded = sender_addr();

        Mock::given(method("POST"))
            .and(body_partial_json(
                serde_json::json!({ "method": "account_info" }),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "result": {
                    "error": "actNotFound",
                    "error_message": "Account not found."
                }
            })))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(body_partial_json(serde_json::json!({ "method": "submit" })))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "result": {
                    "status": "success",
                    "engine_result": "tecUNFUNDED_PAYMENT",
                    "engine_result_code": 104,
                    "engine_result_message": "Insufficient XRP balance to send."
                }
            })))
            .mount(&server)
            .await;

        let adapter = XrplAdapter::new(server.uri(), NetworkMode::Testnet);
        let asset = xrp_asset();
        let bal = adapter.get_balance(&unfunded, &asset).await.unwrap();
        assert_eq!(bal.confirmed, Decimal::ZERO);
        assert_eq!(bal.atomic_confirmed, 0);

        let err = adapter
            .broadcast_tx(&SignedTx {
                chain: ChainId::Xrpl,
                signed_payload: vec![0x12, 0x00, 0x00],
                tx_hash: None,
                metadata: serde_json::json!({}),
            })
            .await
            .unwrap_err();
        assert!(err.to_string().contains("tecUNFUNDED_PAYMENT"));
    }

    #[tokio::test]
    async fn xrpl_sweeper_preserves_base_reserve_unless_closing() {
        let server = MockServer::start().await;
        let sender = sender_addr();

        Mock::given(method("POST"))
            .and(body_partial_json(
                serde_json::json!({ "method": "account_info" }),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "result": {
                    "status": "success",
                    "account_data": {
                        "Account": sender,
                        "Balance": "10000000",
                        "Sequence": 5
                    }
                }
            })))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(body_partial_json(serde_json::json!({ "method": "fee" })))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "result": {
                    "status": "success",
                    "drops": {
                        "minimum_fee": "10",
                        "open_ledger_fee": "12",
                        "median_fee": "5000"
                    }
                }
            })))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(body_partial_json(
                serde_json::json!({ "method": "ledger_current" }),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "result": {
                    "status": "success",
                    "ledger_current_index": 91_000_000
                }
            })))
            .mount(&server)
            .await;

        let adapter = Arc::new(XrplAdapter::new(server.uri(), NetworkMode::Mainnet));
        let asset = xrp_asset(); // min_sweep = 2 XRP

        // Default base reserve = 1 XRP:
        // Balance = 2.5 XRP -> spendable = 2.5 - 1.0 - 0.000012 = 1.499988 XRP < min_sweep (2 XRP) -> None!
        let sweeper = XrplSweeper::new(Arc::clone(&adapter));
        let skipped = sweeper
            .plan_sweep(&SweepRequest {
                asset: asset.clone(),
                fee_asset: asset.clone(),
                sources: vec![SweepSource {
                    address: sender.clone(),
                    derivation_path: "m/44'/144'/0'/0/7".to_string(),
                    balance: Decimal::from_str("2.5").unwrap(),
                    utxos: Vec::new(),
                }],
                omnibus_address: OMNIBUS_ADDR.to_string(),
                fee_level: FeeLevel::Standard,
            })
            .await
            .unwrap();
        assert!(skipped.is_none(), "must preserve 1 XRP base reserve");

        // Balance = 10 XRP -> spendable = 10 - 1 - 0.000012 = 8.999988 XRP
        let plan = sweeper
            .plan_sweep(&SweepRequest {
                asset: asset.clone(),
                fee_asset: asset.clone(),
                sources: vec![SweepSource {
                    address: sender.clone(),
                    derivation_path: "m/44'/144'/0'/0/7".to_string(),
                    balance: Decimal::from_str("10").unwrap(),
                    utxos: Vec::new(),
                }],
                omnibus_address: OMNIBUS_ADDR.to_string(),
                fee_level: FeeLevel::Standard,
            })
            .await
            .unwrap()
            .expect("sweep above reserve + min_sweep should plan");
        assert_eq!(plan.total_amount, Decimal::from_str("8.999988").unwrap());
        assert_eq!(plan.estimated_fee, Decimal::from_str("0.000012").unwrap());
        assert!(plan.unsigned_tx.is_some());

        // Custom 5 XRP base reserve leaves 5 XRP behind on 10 XRP balance -> 4.999988 XRP
        let high_reserve_sweeper = XrplSweeper::new(Arc::clone(&adapter))
            .with_base_reserve(Decimal::from_str("5").unwrap());
        let hr_plan = high_reserve_sweeper
            .plan_sweep(&SweepRequest {
                asset: asset.clone(),
                fee_asset: asset.clone(),
                sources: vec![SweepSource {
                    address: sender.clone(),
                    derivation_path: "m/44'/144'/0'/0/7".to_string(),
                    balance: Decimal::from_str("10").unwrap(),
                    utxos: Vec::new(),
                }],
                omnibus_address: OMNIBUS_ADDR.to_string(),
                fee_level: FeeLevel::Standard,
            })
            .await
            .unwrap()
            .expect("high-reserve sweep should plan");
        assert_eq!(hr_plan.total_amount, Decimal::from_str("4.999988").unwrap());

        // With sweep_to_close = true on 2.5 XRP -> spendable = 2.5 - 0.000012 = 2.499988 XRP >= 2 XRP
        let close_sweeper = XrplSweeper::new(adapter).with_sweep_to_close(true);
        let close_plan = close_sweeper
            .plan_sweep(&SweepRequest {
                asset: asset.clone(),
                fee_asset: asset,
                sources: vec![SweepSource {
                    address: sender,
                    derivation_path: "m/44'/144'/0'/0/7".to_string(),
                    balance: Decimal::from_str("2.5").unwrap(),
                    utxos: Vec::new(),
                }],
                omnibus_address: OMNIBUS_ADDR.to_string(),
                fee_level: FeeLevel::Standard,
            })
            .await
            .unwrap()
            .expect("sweep_to_close should ignore base reserve");
        assert_eq!(
            close_plan.total_amount,
            Decimal::from_str("2.499988").unwrap()
        );
    }
}
