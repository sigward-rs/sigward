//! Isolated signing process library and [`SignerClient`] transport abstractions.
//!
//! Control-plane services (`sigward-core`, `sigward-server`, `sigward-monitor`)
//! hold NO private keys and communicate with `sigward-signer` exclusively through
//! [`SignerClient`] over Unix domain sockets or mTLS.

pub mod dispatch;
pub mod policy;
pub mod postgres_store;
pub mod service;
pub mod transport;

use std::path::PathBuf;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use sigward_models::{
    DerivePublicKeyRequest, DerivePublicKeyResponse, SignTransactionRequest,
    SignTransactionResponse, SignerStatusResponse, SigwardResult,
};

pub use dispatch::{sign_chain_transaction, ChainSignOutput};
pub use policy::{
    canonical_attestation_message, canonical_tx_digest, sign_attestation_ed25519,
    sign_attestation_hmac, ApproverKeyConfig, CircuitBreakerGuard, SignerPolicyConfig,
};
pub use postgres_store::{PostgresKeyStore, PostgresSeedBackend};
pub use service::{InProcessSignerClient, SignerService, SIGNER_VERSION};
pub use transport::{
    MtlsServerConfig, MtlsSignerClient, MtlsSignerServer, UnixSocketSignerClient,
    UnixSocketSignerServer, MAX_FRAME_BYTES,
};

/// Client interface used by `sigward-core` to call the isolated `sigward-signer` daemon.
#[async_trait]
pub trait SignerClient: Send + Sync {
    async fn ping(&self) -> SigwardResult<(String, String)>;

    async fn status(&self) -> SigwardResult<SignerStatusResponse>;

    async fn derive_public_key(
        &self,
        req: DerivePublicKeyRequest,
    ) -> SigwardResult<DerivePublicKeyResponse>;

    async fn sign_transaction(
        &self,
        req: SignTransactionRequest,
    ) -> SigwardResult<SignTransactionResponse>;
}

/// Transport configuration connecting control-plane services to `sigward-signer`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "transport", rename_all = "snake_case")]
pub enum SignerTransportConfig {
    UnixSocket {
        socket_path: PathBuf,
    },
    MtlsTcp {
        endpoint: String,
        client_cert_path: PathBuf,
        client_key_path: PathBuf,
        ca_cert_path: PathBuf,
    },
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::str::FromStr;
    use std::sync::Arc;
    use std::time::Duration;

    use alloy::consensus::{SignableTransaction, Transaction as AlloyTransaction, TxEnvelope};
    use alloy::eips::eip2718::Decodable2718;
    use bitcoin::consensus::deserialize as btc_deserialize;
    use bitcoin::hashes::Hash;
    use bitcoin::secp256k1::{Message as SecpMessage, PublicKey as SecpPublicKey, Secp256k1};
    use bitcoin::sighash::{EcdsaSighashType, SighashCache};
    use bitcoin::{
        Amount, CompressedPublicKey, PubkeyHash, ScriptBuf, Transaction as BtcTx, WPubkeyHash,
    };
    use chrono::Utc;
    use ed25519_dalek::{
        Signature as EdSignature, SigningKey as EdSigningKey, VerifyingKey as EdVerifyingKey,
    };
    use k256::ecdsa::signature::hazmat::PrehashVerifier;
    use k256::ecdsa::{RecoveryId, Signature as K256Signature, VerifyingKey as K256VerifyingKey};
    use rust_decimal::Decimal;
    use sha2::{Digest, Sha256, Sha512};
    use sigward_keys::{
        format_evm_eip55, format_tron_address, Argon2AesGcmCipher, DerivationPath, HdKeyDeriver,
        LocalEncryptedKeyStore, MasterSeed, SecretPassphrase,
    };
    use sigward_models::{ApprovalDecision, ChainId, CircuitBreakerPolicy, ErrorCode, NetworkMode};
    use tokio::sync::watch;
    use uuid::Uuid;

    use super::*;

    const TEST_MNEMONIC: &str =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    async fn setup_test_service(
        policy: SignerPolicyConfig,
    ) -> (Arc<SignerService>, Uuid, sigward_keys::MasterSeedBytes) {
        let cipher = Arc::new(
            Argon2AesGcmCipher::new(SecretPassphrase::new("test-signer-passphrase").unwrap())
                .unwrap(),
        );
        let keystore = Arc::new(LocalEncryptedKeyStore::in_memory(
            cipher,
            Duration::from_secs(60),
            8,
        ));
        let seed = MasterSeed::from_phrase(TEST_MNEMONIC, "")
            .unwrap()
            .to_seed_bytes();
        let seed_id = keystore
            .store_plaintext_seed("primary", &seed)
            .await
            .unwrap();
        let guard = Arc::new(CircuitBreakerGuard::new(policy));
        let service = Arc::new(SignerService::new(keystore, guard));
        (service, seed_id, seed)
    }

    #[allow(clippy::too_many_arguments)]
    fn base_sign_request(
        seed_id: Uuid,
        chain: ChainId,
        network: NetworkMode,
        asset_id: &str,
        derivation_paths: Vec<String>,
        to_address: &str,
        amount: &str,
        unsigned_payload: &[u8],
    ) -> SignTransactionRequest {
        SignTransactionRequest {
            request_id: Uuid::new_v4(),
            transaction_id: Uuid::new_v4(),
            seed_id,
            chain,
            network,
            asset_id: asset_id.to_string(),
            derivation_paths,
            to_address: to_address.to_string(),
            memo_tag: None,
            amount: Decimal::from_str(amount).unwrap(),
            fee: Some(Decimal::from_str("0.0001").unwrap()),
            unsigned_payload_hex: hex::encode(unsigned_payload),
            signing_metadata: serde_json::Value::Null,
            approvals: Vec::new(),
        }
    }

    #[tokio::test]
    async fn unix_socket_roundtrip_ping_status_derive_and_sign() {
        let (service, seed_id, _seed) = setup_test_service(SignerPolicyConfig::default()).await;

        let short_id = &Uuid::new_v4().simple().to_string()[..12];
        let sock_path = PathBuf::from(format!("/tmp/sw-s-{short_id}.sock"));
        let server = UnixSocketSignerServer::bind(&sock_path, Arc::clone(&service)).unwrap();
        let (tx, rx) = watch::channel(false);
        let handle = tokio::spawn(async move { server.serve(rx).await });

        let client = UnixSocketSignerClient::new(&sock_path);

        // Ping & Status
        let (version, fp) = client.ping().await.unwrap();
        assert_eq!(version, SIGNER_VERSION);
        assert_eq!(fp.len(), 64);

        let status = client.status().await.unwrap();
        assert_eq!(status.loaded_seed_count, 1);
        assert!(!status.circuit_breaker_tripped);

        // Derive public key (Bitcoin BIP-84 mainnet vector)
        let derived = client
            .derive_public_key(DerivePublicKeyRequest {
                seed_id,
                chain: ChainId::Bitcoin,
                network: NetworkMode::Mainnet,
                derivation_path: "m/84'/0'/0'/0/0".to_string(),
            })
            .await
            .unwrap();
        assert_eq!(
            derived.address,
            "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"
        );

        // Sign an EVM EIP-1559 tx over the Unix domain socket.
        let evm_payload = serde_json::json!({
            "chain_id": 1,
            "nonce": 0,
            "to": "0x000000000000000000000000000000000000dEaD",
            "value_wei": "100000000000000000",
            "data_hex": "0x",
            "gas_limit": 21000,
            "max_fee_per_gas": "30000000000",
            "max_priority_fee_per_gas": "1500000000"
        });
        let req = base_sign_request(
            seed_id,
            ChainId::Ethereum,
            NetworkMode::Mainnet,
            "ETH",
            vec!["m/44'/60'/0'/0/0".to_string()],
            "0x000000000000000000000000000000000000dEaD",
            "0.1",
            &serde_json::to_vec(&evm_payload).unwrap(),
        );
        let resp = client.sign_transaction(req).await.unwrap();
        assert!(resp.tx_hash.as_deref().unwrap().starts_with("0x"));
        assert!(resp.signed_payload_hex.starts_with("02"));

        let _ = tx.send(true);
        handle.await.unwrap().unwrap();
        assert!(!sock_path.exists());
    }

    #[tokio::test]
    async fn circuit_breaker_caps_velocity_lists_and_m_of_n_attestations() {
        let alice_sk = EdSigningKey::from_bytes(&[0x11; 32]);
        let bob_sk = EdSigningKey::from_bytes(&[0x22; 32]);
        let carol_hmac = [0x33u8; 32];
        let attacker_sk = EdSigningKey::from_bytes(&[0x99; 32]);

        let mut approver_keys = BTreeMap::new();
        approver_keys.insert(
            "alice".to_string(),
            ApproverKeyConfig::Ed25519 {
                public_key_hex: hex::encode(alice_sk.verifying_key().to_bytes()),
            },
        );
        approver_keys.insert(
            "bob".to_string(),
            ApproverKeyConfig::Ed25519 {
                public_key_hex: hex::encode(bob_sk.verifying_key().to_bytes()),
            },
        );
        approver_keys.insert(
            "carol".to_string(),
            ApproverKeyConfig::HmacSha256 {
                secret_hex: hex::encode(carol_hmac),
            },
        );

        let mut cb = CircuitBreakerPolicy::default();
        cb.max_single_tx_per_asset
            .insert("ETH".to_string(), "10.0".to_string());
        cb.max_daily_outflow_per_asset
            .insert("ETH".to_string(), "12.0".to_string());
        cb.min_attestations_above_threshold = 2;

        let mut auto_approve_max = BTreeMap::new();
        auto_approve_max.insert("ETH".to_string(), "1.0".to_string());

        let mut blacklist = BTreeMap::new();
        blacklist.insert(
            "ethereum".to_string(),
            vec!["0x000000000000000000000000000000000000bAd0".to_string()],
        );

        let policy = SignerPolicyConfig {
            circuit_breaker: cb,
            auto_approve_max,
            whitelist: BTreeMap::new(),
            blacklist,
            approver_keys,
            required_approvals: Some(2),
        };

        let (service, seed_id, _seed) = setup_test_service(policy).await;
        let client = InProcessSignerClient::new(service);

        let evm_json = serde_json::to_vec(&serde_json::json!({
            "chain_id": 1,
            "nonce": 1,
            "to": "0x000000000000000000000000000000000000dEaD",
            "value_wei": "5000000000000000000",
            "data_hex": "0x",
            "gas_limit": 21000,
            "max_fee_per_gas": "20000000000",
            "max_priority_fee_per_gas": "1000000000"
        }))
        .unwrap();

        // 1. Blacklisted destination (case-insensitive for EVM) -> TransactionBlocked
        let bl_req = base_sign_request(
            seed_id,
            ChainId::Ethereum,
            NetworkMode::Mainnet,
            "ETH",
            vec!["m/44'/60'/0'/0/0".to_string()],
            "0x000000000000000000000000000000000000bad0",
            "0.5",
            &evm_json,
        );
        let err = client.sign_transaction(bl_req).await.unwrap_err();
        assert_eq!(err.code(), ErrorCode::TransactionBlocked);

        // 2. Over single-tx cap (15 > 10) -> CircuitBreakerTripped (even with valid approvals)
        let mut over_cap = base_sign_request(
            seed_id,
            ChainId::Ethereum,
            NetworkMode::Mainnet,
            "ETH",
            vec!["m/44'/60'/0'/0/0".to_string()],
            "0x000000000000000000000000000000000000dEaD",
            "15.0",
            &evm_json,
        );
        let now = Utc::now();
        over_cap.approvals = vec![
            sign_attestation_ed25519(
                &over_cap,
                "alice",
                ApprovalDecision::Approved,
                now,
                &alice_sk,
            ),
            sign_attestation_ed25519(&over_cap, "bob", ApprovalDecision::Approved, now, &bob_sk),
        ];
        let err = client.sign_transaction(over_cap).await.unwrap_err();
        assert_eq!(err.code(), ErrorCode::CircuitBreakerTripped);

        // 3. Missing approval above auto_approve_max (7 > 1) -> ApprovalRequired
        let high_val = base_sign_request(
            seed_id,
            ChainId::Ethereum,
            NetworkMode::Mainnet,
            "ETH",
            vec!["m/44'/60'/0'/0/0".to_string()],
            "0x000000000000000000000000000000000000dEaD",
            "7.0",
            &evm_json,
        );
        let err = client.sign_transaction(high_val.clone()).await.unwrap_err();
        assert_eq!(err.code(), ErrorCode::ApprovalRequired);

        // 4. Duplicate approver (alice twice) -> ApprovalRequired
        let mut dup_req = high_val.clone();
        let a1 = sign_attestation_ed25519(
            &dup_req,
            "alice",
            ApprovalDecision::Approved,
            now,
            &alice_sk,
        );
        dup_req.approvals = vec![a1.clone(), a1.clone()];
        let err = client.sign_transaction(dup_req).await.unwrap_err();
        assert_eq!(err.code(), ErrorCode::ApprovalRequired);

        // 5. Forged signature (attacker signing as alice) -> ApprovalRequired
        let mut forged_req = high_val.clone();
        forged_req.approvals = vec![
            sign_attestation_ed25519(
                &forged_req,
                "alice",
                ApprovalDecision::Approved,
                now,
                &attacker_sk,
            ),
            sign_attestation_ed25519(&forged_req, "bob", ApprovalDecision::Approved, now, &bob_sk),
        ];
        let err = client.sign_transaction(forged_req).await.unwrap_err();
        assert_eq!(err.code(), ErrorCode::ApprovalRequired);

        // 6. Tampered digest (approvals signed for 7.0 ETH, then amount mutated to 7.5 ETH) -> ApprovalRequired
        let mut tampered_req = high_val.clone();
        tampered_req.approvals = vec![
            sign_attestation_ed25519(
                &high_val,
                "alice",
                ApprovalDecision::Approved,
                now,
                &alice_sk,
            ),
            sign_attestation_hmac(
                &high_val,
                "carol",
                ApprovalDecision::Approved,
                now,
                &carol_hmac,
            )
            .unwrap(),
        ];
        tampered_req.amount = Decimal::from_str("7.5").unwrap();
        let err = client.sign_transaction(tampered_req).await.unwrap_err();
        assert_eq!(err.code(), ErrorCode::ApprovalRequired);

        // 7. Valid 2-of-3 (Ed25519 alice + HMAC carol) -> succeeds!
        let mut valid_req = high_val.clone();
        valid_req.approvals = vec![
            sign_attestation_ed25519(
                &valid_req,
                "alice",
                ApprovalDecision::Approved,
                now,
                &alice_sk,
            ),
            sign_attestation_hmac(
                &valid_req,
                "carol",
                ApprovalDecision::Approved,
                now,
                &carol_hmac,
            )
            .unwrap(),
        ];
        assert!(client.sign_transaction(valid_req).await.is_ok());

        // 8. Rolling 24h velocity cap exceeded (7.0 + 6.0 = 13.0 > 12.0) -> CircuitBreakerTripped!
        let mut second_tx = base_sign_request(
            seed_id,
            ChainId::Ethereum,
            NetworkMode::Mainnet,
            "ETH",
            vec!["m/44'/60'/0'/0/0".to_string()],
            "0x000000000000000000000000000000000000dEaD",
            "6.0",
            &evm_json,
        );
        second_tx.approvals = vec![
            sign_attestation_ed25519(
                &second_tx,
                "alice",
                ApprovalDecision::Approved,
                now,
                &alice_sk,
            ),
            sign_attestation_ed25519(&second_tx, "bob", ApprovalDecision::Approved, now, &bob_sk),
        ];
        let err = client.sign_transaction(second_tx).await.unwrap_err();
        assert_eq!(err.code(), ErrorCode::CircuitBreakerTripped);
    }

    #[tokio::test]
    async fn sign_utxo_segwit_multi_input_and_dogecoin_legacy() {
        let (service, seed_id, seed) = setup_test_service(SignerPolicyConfig::default()).await;
        let client = InProcessSignerClient::new(service);
        let deriver = HdKeyDeriver::new();
        let secp = Secp256k1::verification_only();

        // --- Part A: Bitcoin SegWit P2WPKH with 2 inputs from distinct derivation paths ---
        let p0 = "m/84'/0'/0'/0/0";
        let p1 = "m/84'/0'/0'/0/1";
        let pk0 = deriver
            .derive_public_key(
                &seed,
                ChainId::Bitcoin,
                NetworkMode::Mainnet,
                &DerivationPath::from_str(p0).unwrap(),
            )
            .unwrap();
        let pk1 = deriver
            .derive_public_key(
                &seed,
                ChainId::Bitcoin,
                NetworkMode::Mainnet,
                &DerivationPath::from_str(p1).unwrap(),
            )
            .unwrap();

        let spk0 = ScriptBuf::new_p2wpkh(&WPubkeyHash::from(CompressedPublicKey(
            SecpPublicKey::from_slice(&pk0.public_key).unwrap(),
        )));
        let spk1 = ScriptBuf::new_p2wpkh(&WPubkeyHash::from(CompressedPublicKey(
            SecpPublicKey::from_slice(&pk1.public_key).unwrap(),
        )));

        let utxo_json = serde_json::json!({
            "network": "mainnet",
            "is_segwit": true,
            "inputs": [
                {
                    "tx_hash": "1111111111111111111111111111111111111111111111111111111111111111",
                    "vout": 0,
                    "amount_satoshis": 100_000,
                    "script_pubkey": hex::encode(spk0.as_bytes()),
                    "derivation_path": p0
                },
                {
                    "tx_hash": "2222222222222222222222222222222222222222222222222222222222222222",
                    "vout": 1,
                    "amount_satoshis": 200_000,
                    "script_pubkey": hex::encode(spk1.as_bytes()),
                    "derivation_path": p1
                }
            ],
            "outputs": [
                {
                    "script_pubkey": hex::encode(spk0.as_bytes()),
                    "amount_satoshis": 295_000
                }
            ],
            "locktime": 0
        });

        let req = base_sign_request(
            seed_id,
            ChainId::Bitcoin,
            NetworkMode::Mainnet,
            "BTC",
            vec![p0.to_string(), p1.to_string()],
            &pk0.address,
            "0.00295",
            &serde_json::to_vec(&utxo_json).unwrap(),
        );
        let resp = client.sign_transaction(req).await.unwrap();
        let raw_tx = hex::decode(&resp.signed_payload_hex).unwrap();
        let btc_tx: BtcTx = btc_deserialize(&raw_tx).unwrap();
        assert_eq!(
            resp.tx_hash.as_deref(),
            Some(btc_tx.compute_txid().to_string().as_str())
        );
        assert_eq!(btc_tx.input.len(), 2);

        // Cryptographically verify both BIP-143 P2WPKH witnesses!
        let mut cache = SighashCache::new(&btc_tx);
        for (i, (spk, amt, expected_pk)) in [
            (&spk0, 100_000u64, &pk0.public_key),
            (&spk1, 200_000u64, &pk1.public_key),
        ]
        .into_iter()
        .enumerate()
        {
            assert_eq!(btc_tx.input[i].witness.len(), 2);
            let sig_with_flag = &btc_tx.input[i].witness[0];
            let witness_pk = &btc_tx.input[i].witness[1];
            assert_eq!(witness_pk, expected_pk.as_slice());

            let ecdsa_sig = bitcoin::ecdsa::Signature::from_slice(sig_with_flag).unwrap();
            let sighash = cache
                .p2wpkh_signature_hash(i, spk, Amount::from_sat(amt), EcdsaSighashType::All)
                .unwrap();
            let msg = SecpMessage::from_digest(sighash.to_byte_array());
            let secp_pk = SecpPublicKey::from_slice(witness_pk).unwrap();
            secp.verify_ecdsa(&msg, &ecdsa_sig.signature, &secp_pk)
                .expect("BIP-143 witness signature must verify");
        }

        // --- Part B: Dogecoin Legacy P2PKH ---
        let doge_path = "m/44'/3'/0'/0/0";
        let doge_pk = deriver
            .derive_public_key(
                &seed,
                ChainId::Dogecoin,
                NetworkMode::Mainnet,
                &DerivationPath::from_str(doge_path).unwrap(),
            )
            .unwrap();
        let doge_spk = ScriptBuf::new_p2pkh(&PubkeyHash::from(CompressedPublicKey(
            SecpPublicKey::from_slice(&doge_pk.public_key).unwrap(),
        )));

        let doge_json = serde_json::json!({
            "network": "mainnet",
            "is_segwit": false,
            "inputs": [{
                "tx_hash": "3333333333333333333333333333333333333333333333333333333333333333",
                "vout": 0,
                "amount_satoshis": 500_000_000,
                "script_pubkey": hex::encode(doge_spk.as_bytes()),
                "derivation_path": doge_path
            }],
            "outputs": [{
                "script_pubkey": hex::encode(doge_spk.as_bytes()),
                "amount_satoshis": 490_000_000
            }],
            "locktime": 0
        });
        let doge_req = base_sign_request(
            seed_id,
            ChainId::Dogecoin,
            NetworkMode::Mainnet,
            "DOGE",
            vec![doge_path.to_string()],
            &doge_pk.address,
            "4.9",
            &serde_json::to_vec(&doge_json).unwrap(),
        );
        let doge_resp = client.sign_transaction(doge_req).await.unwrap();
        let doge_tx: BtcTx =
            btc_deserialize(&hex::decode(&doge_resp.signed_payload_hex).unwrap()).unwrap();
        assert!(doge_tx.input[0].witness.is_empty());
        assert!(!doge_tx.input[0].script_sig.is_empty());
        assert_eq!(
            doge_resp.tx_hash.as_deref(),
            Some(doge_tx.compute_txid().to_string().as_str())
        );
    }

    fn recover_evm_envelope_address(env: &TxEnvelope) -> String {
        let (sighash, sig) = match env {
            TxEnvelope::Eip1559(s) => (s.tx().signature_hash(), s.signature()),
            TxEnvelope::Legacy(s) => (s.tx().signature_hash(), s.signature()),
            other => panic!("unexpected envelope variant: {other:?}"),
        };
        let mut rs = [0u8; 64];
        rs[..32].copy_from_slice(&sig.r().to_be_bytes::<32>());
        rs[32..64].copy_from_slice(&sig.s().to_be_bytes::<32>());
        let k_sig = K256Signature::from_slice(&rs).unwrap();
        let recid = RecoveryId::from_byte(u8::from(sig.v())).unwrap();
        let vk = K256VerifyingKey::recover_from_prehash(sighash.as_slice(), &k_sig, recid).unwrap();
        let uncompressed = vk.to_encoded_point(false);
        let xy: [u8; 64] = uncompressed.as_bytes()[1..65].try_into().unwrap();
        format_evm_eip55(&xy)
    }

    #[tokio::test]
    async fn sign_evm_eip1559_and_legacy_recover_exact_signer() {
        let (service, seed_id, seed) = setup_test_service(SignerPolicyConfig::default()).await;
        let client = InProcessSignerClient::new(service);
        let deriver = HdKeyDeriver::new();
        let derived = deriver
            .derive_for_account(&seed, ChainId::Ethereum, NetworkMode::Mainnet, 0, 0)
            .unwrap();

        // EIP-1559 (Ethereum)
        let eip1559_payload = serde_json::json!({
            "chain_id": 1,
            "nonce": 42,
            "to": "0x000000000000000000000000000000000000dEaD",
            "value_wei": "250000000000000000",
            "data_hex": "0x",
            "gas_limit": 21000,
            "max_fee_per_gas": "40000000000",
            "max_priority_fee_per_gas": "2000000000"
        });
        let req = base_sign_request(
            seed_id,
            ChainId::Ethereum,
            NetworkMode::Mainnet,
            "ETH",
            vec!["m/44'/60'/0'/0/0".to_string()],
            "0x000000000000000000000000000000000000dEaD",
            "0.25",
            &serde_json::to_vec(&eip1559_payload).unwrap(),
        );
        let resp = client.sign_transaction(req).await.unwrap();
        let raw = hex::decode(&resp.signed_payload_hex).unwrap();
        assert_eq!(raw[0], 0x02);
        let envelope = TxEnvelope::decode_2718(&mut raw.as_slice()).unwrap();
        assert_eq!(format!("{:#x}", envelope.tx_hash()), resp.tx_hash.unwrap());
        assert_eq!(recover_evm_envelope_address(&envelope), derived.address);
        assert_eq!(envelope.nonce(), 42);

        // EIP-155 Legacy (BSC)
        let legacy_payload = serde_json::json!({
            "chain_id": 56,
            "nonce": 7,
            "to": "0x000000000000000000000000000000000000dEaD",
            "value_wei": "1000000000000000000",
            "data_hex": "0x",
            "gas_limit": 21000,
            "gas_price": "3000000000"
        });
        let bsc_req = base_sign_request(
            seed_id,
            ChainId::Bsc,
            NetworkMode::Mainnet,
            "BNB_BSC",
            vec!["m/44'/60'/0'/0/0".to_string()],
            "0x000000000000000000000000000000000000dEaD",
            "1.0",
            &serde_json::to_vec(&legacy_payload).unwrap(),
        );
        let bsc_resp = client.sign_transaction(bsc_req).await.unwrap();
        let bsc_raw = hex::decode(&bsc_resp.signed_payload_hex).unwrap();
        let bsc_env = TxEnvelope::decode_2718(&mut bsc_raw.as_slice()).unwrap();
        assert_eq!(
            format!("{:#x}", bsc_env.tx_hash()),
            bsc_resp.tx_hash.unwrap()
        );
        assert_eq!(recover_evm_envelope_address(&bsc_env), derived.address);
    }

    #[tokio::test]
    async fn sign_solana_multi_signer_message() {
        let (service, seed_id, seed) = setup_test_service(SignerPolicyConfig::default()).await;
        let client = InProcessSignerClient::new(service);
        let deriver = HdKeyDeriver::new();

        let p0 = "m/44'/501'/0'/0'";
        let p1 = "m/44'/501'/1'/0'";
        let pk0 = deriver
            .derive_public_key(
                &seed,
                ChainId::Solana,
                NetworkMode::Mainnet,
                &DerivationPath::from_str(p0).unwrap(),
            )
            .unwrap();
        let pk1 = deriver
            .derive_public_key(
                &seed,
                ChainId::Solana,
                NetworkMode::Mainnet,
                &DerivationPath::from_str(p1).unwrap(),
            )
            .unwrap();

        // Synthetic Solana Legacy Message header: num_required_signatures=2, num_readonly_signed=0, num_readonly_unsigned=1
        let mut message = vec![2u8, 0u8, 1u8, 2u8];
        message.extend_from_slice(&pk0.public_key);
        message.extend_from_slice(&pk1.public_key);
        message.extend_from_slice(&[0xab; 32]); // recent blockhash
        message.push(0); // 0 instructions

        let req = base_sign_request(
            seed_id,
            ChainId::Solana,
            NetworkMode::Mainnet,
            "SOL",
            vec![p0.to_string(), p1.to_string()],
            &pk0.address,
            "1.5",
            &message,
        );
        let resp = client.sign_transaction(req).await.unwrap();
        let raw_tx = hex::decode(&resp.signed_payload_hex).unwrap();

        // compact_u16(2) = [0x02] || sig0 (64) || sig1 (64) || message
        assert_eq!(raw_tx[0], 2);
        let sig0_bytes: [u8; 64] = raw_tx[1..65].try_into().unwrap();
        let sig1_bytes: [u8; 64] = raw_tx[65..129].try_into().unwrap();
        assert_eq!(&raw_tx[129..], message.as_slice());
        assert_eq!(
            resp.tx_hash.as_deref(),
            Some(bs58::encode(&sig0_bytes).into_string().as_str())
        );

        let vk0 = EdVerifyingKey::from_bytes(&pk0.public_key.try_into().unwrap()).unwrap();
        let vk1 = EdVerifyingKey::from_bytes(&pk1.public_key.try_into().unwrap()).unwrap();
        vk0.verify_strict(&message, &EdSignature::from_bytes(&sig0_bytes))
            .unwrap();
        vk1.verify_strict(&message, &EdSignature::from_bytes(&sig1_bytes))
            .unwrap();
    }

    #[tokio::test]
    async fn sign_tron_verifies_txid_and_recovers_address() {
        let (service, seed_id, seed) = setup_test_service(SignerPolicyConfig::default()).await;
        let client = InProcessSignerClient::new(service);
        let deriver = HdKeyDeriver::new();
        let path = "m/44'/195'/0'/0/0";
        let derived = deriver
            .derive_public_key(
                &seed,
                ChainId::Tron,
                NetworkMode::Mainnet,
                &DerivationPath::from_str(path).unwrap(),
            )
            .unwrap();

        let raw_data_bytes = b"tron-raw-protobuf-transfer-contract-payload";
        let tx_id_bytes = Sha256::digest(raw_data_bytes);
        let tx_id_hex = hex::encode(tx_id_bytes);

        let tron_payload = serde_json::json!({
            "txID": tx_id_hex,
            "raw_data": { "contract": [] },
            "raw_data_hex": hex::encode(raw_data_bytes)
        });
        let req = base_sign_request(
            seed_id,
            ChainId::Tron,
            NetworkMode::Mainnet,
            "TRX",
            vec![path.to_string()],
            &derived.address,
            "10.0",
            &serde_json::to_vec(&tron_payload).unwrap(),
        );

        let resp = client.sign_transaction(req).await.unwrap();
        assert_eq!(resp.tx_hash.as_deref(), Some(tx_id_hex.as_str()));

        let signed_json: serde_json::Value =
            serde_json::from_slice(&hex::decode(&resp.signed_payload_hex).unwrap()).unwrap();
        let sig_hex = signed_json["signature"][0].as_str().unwrap();
        assert_eq!(sig_hex.len(), 130);
        let sig_raw = hex::decode(sig_hex).unwrap();
        let sig = K256Signature::from_slice(&sig_raw[..64]).unwrap();
        let recid = RecoveryId::from_byte(sig_raw[64] - 27).unwrap();
        let recovered_vk =
            K256VerifyingKey::recover_from_prehash(&tx_id_bytes, &sig, recid).unwrap();
        let uncompressed = recovered_vk.to_encoded_point(false);
        let xy: [u8; 64] = uncompressed.as_bytes()[1..65].try_into().unwrap();
        assert_eq!(format_tron_address(&xy), derived.address);

        // Tampered txID != SHA256(raw_data_hex) MUST be rejected!
        let bad_payload = serde_json::json!({
            "txID": "0000000000000000000000000000000000000000000000000000000000000000",
            "raw_data": {},
            "raw_data_hex": hex::encode(raw_data_bytes)
        });
        let bad_req = base_sign_request(
            seed_id,
            ChainId::Tron,
            NetworkMode::Mainnet,
            "TRX",
            vec![path.to_string()],
            &derived.address,
            "10.0",
            &serde_json::to_vec(&bad_payload).unwrap(),
        );
        assert!(client.sign_transaction(bad_req).await.is_err());
    }

    #[tokio::test]
    async fn sign_ton_wallet_v4r2_and_xrpl_canonical_binary() {
        let (service, seed_id, seed) = setup_test_service(SignerPolicyConfig::default()).await;
        let client = InProcessSignerClient::new(service);
        let deriver = HdKeyDeriver::new();

        // --- Part A: TON ---
        let ton_path = "m/44'/607'/0'";
        let ton_derived = deriver
            .derive_public_key(
                &seed,
                ChainId::Ton,
                NetworkMode::Mainnet,
                &DerivationPath::from_str(ton_path).unwrap(),
            )
            .unwrap();
        let signing_hash = Sha256::digest(b"ton-v4r2-body-cell");
        let ton_payload = serde_json::json!({
            "signing_hash_hex": hex::encode(signing_hash),
            "wallet_address": ton_derived.address,
            "unsigned_body_boc_b64": "te6ccgEBAQEAAgAAAA==",
            "subwallet_id": 698983191u32,
            "seqno": 5u32,
            "valid_until": 1900000000u32
        });
        let ton_req = base_sign_request(
            seed_id,
            ChainId::Ton,
            NetworkMode::Mainnet,
            "TON",
            vec![ton_path.to_string()],
            &ton_derived.address,
            "2.5",
            &serde_json::to_vec(&ton_payload).unwrap(),
        );
        let ton_resp = client.sign_transaction(ton_req).await.unwrap();
        let ton_signed_bytes = hex::decode(&ton_resp.signed_payload_hex).unwrap();
        let ton_signed_json: serde_json::Value = serde_json::from_slice(&ton_signed_bytes).unwrap();
        let ton_sig_hex = ton_signed_json["metadata"]["signature_hex"]
            .as_str()
            .unwrap();
        let ton_pk_hex = ton_signed_json["metadata"]["pubkey_hex"].as_str().unwrap();
        assert_eq!(ton_pk_hex, hex::encode(&ton_derived.public_key));
        let ton_vk =
            EdVerifyingKey::from_bytes(&ton_derived.public_key.try_into().unwrap()).unwrap();
        let ton_sig =
            EdSignature::from_bytes(&hex::decode(ton_sig_hex).unwrap().try_into().unwrap());
        ton_vk.verify_strict(&signing_hash, &ton_sig).unwrap();
        assert_eq!(
            ton_resp.tx_hash.as_deref(),
            Some(hex::encode(Sha256::digest(&ton_signed_bytes)).as_str())
        );

        // --- Part B: XRPL ---
        let xrp_path = "m/44'/144'/0'/0/0";
        let xrp_derived = deriver
            .derive_public_key(
                &seed,
                ChainId::Xrpl,
                NetworkMode::Mainnet,
                &DerivationPath::from_str(xrp_path).unwrap(),
            )
            .unwrap();

        // Build a minimal canonical XRPL Payment unsigned binary blob:
        // TransactionType (1,2) = 0x0000 (Payment)
        // Flags (2,2) = 0x80000000
        // Sequence (2,4) = 1
        // Amount (6,1) = 1_000_000 drops (0x40000000_000f4240)
        // Fee (6,8) = 12 drops (0x40000000_0000000c)
        // Account (8,1) = 20-byte AccountID
        // Destination (8,3) = 20-byte AccountID
        let mut unsigned_blob = Vec::new();
        unsigned_blob.extend_from_slice(&[0x12, 0x00, 0x00]); // TransactionType = 0
        unsigned_blob.extend_from_slice(&[0x22, 0x80, 0x00, 0x00, 0x00]); // Flags
        unsigned_blob.extend_from_slice(&[0x24, 0x00, 0x00, 0x00, 0x01]); // Sequence = 1
        unsigned_blob.push(0x61);
        unsigned_blob.extend_from_slice(&(0x4000_0000_0000_0000u64 | 1_000_000u64).to_be_bytes());
        unsigned_blob.push(0x68);
        unsigned_blob.extend_from_slice(&(0x4000_0000_0000_0000u64 | 12u64).to_be_bytes());
        unsigned_blob.extend_from_slice(&[0x81, 20]);
        unsigned_blob.extend_from_slice(&[0x11; 20]);
        unsigned_blob.extend_from_slice(&[0x83, 20]);
        unsigned_blob.extend_from_slice(&[0x22; 20]);

        let mut signing_blob = vec![0x53, 0x54, 0x58, 0x00]; // STX\0
        signing_blob.extend_from_slice(&unsigned_blob);

        let xrpl_payload = serde_json::json!({
            "signing_blob_hex": hex::encode_upper(&signing_blob),
            "unsigned_blob_hex": hex::encode_upper(&unsigned_blob),
            "tx_json": { "TransactionType": "Payment", "Sequence": 1 }
        });
        let xrp_req = base_sign_request(
            seed_id,
            ChainId::Xrpl,
            NetworkMode::Mainnet,
            "XRP",
            vec![xrp_path.to_string()],
            &xrp_derived.address,
            "1.0",
            &serde_json::to_vec(&xrpl_payload).unwrap(),
        );
        let xrp_resp = client.sign_transaction(xrp_req).await.unwrap();
        let signed_blob = hex::decode(&xrp_resp.signed_payload_hex).unwrap();

        // Verify SigningPubKey (0x73, 0x21, <33 bytes>) appears before Account (0x81)
        let spk_needle: Vec<u8> = std::iter::once(0x73)
            .chain(std::iter::once(0x21))
            .chain(xrp_derived.public_key.iter().copied())
            .collect();
        let spk_pos = signed_blob
            .windows(spk_needle.len())
            .position(|w| w == spk_needle.as_slice())
            .expect("SigningPubKey must be present in signed XRPL blob");
        let acct_pos = signed_blob
            .windows(22)
            .position(|w| w[0] == 0x81 && w[1] == 20)
            .expect("Account field must remain present");
        assert!(
            spk_pos < acct_pos,
            "SigningPubKey must precede Account in canonical XRPL order"
        );

        // Verify canonical low-S DER signature against SHA512Half(signing_blob)
        let sig_der = hex::decode(&xrp_resp.signatures_hex[0]).unwrap();
        let k256_sig = K256Signature::from_der(&sig_der).unwrap();
        assert!(
            k256_sig.normalize_s().is_none(),
            "XRPL signature must be canonical low-S"
        );
        let digest = &Sha512::digest(&signing_blob)[..32];
        let k256_vk = K256VerifyingKey::from_sec1_bytes(&xrp_derived.public_key).unwrap();
        k256_vk.verify_prehash(digest, &k256_sig).unwrap();

        // Verify tx_hash == SHA512Half(0x54584E00 || signed_blob)
        let mut txn_prefix = vec![0x54, 0x58, 0x4E, 0x00];
        txn_prefix.extend_from_slice(&signed_blob);
        let expected_hash = hex::encode_upper(&Sha512::digest(&txn_prefix)[..32]);
        assert_eq!(xrp_resp.tx_hash.as_deref(), Some(expected_hash.as_str()));
    }

    #[tokio::test]
    async fn whitelist_and_manual_trip_and_rejection_decision_enforced() {
        let alice_sk = EdSigningKey::from_bytes(&[0x44; 32]);
        let mut approver_keys = BTreeMap::new();
        approver_keys.insert(
            "alice".to_string(),
            ApproverKeyConfig::Ed25519 {
                public_key_hex: hex::encode(alice_sk.verifying_key().to_bytes()),
            },
        );

        let mut whitelist = BTreeMap::new();
        whitelist.insert(
            "ethereum".to_string(),
            vec!["0x000000000000000000000000000000000000aAaA".to_string()],
        );
        let mut auto_approve_max = BTreeMap::new();
        auto_approve_max.insert("ETH".to_string(), "1.0".to_string());

        let policy = SignerPolicyConfig {
            circuit_breaker: CircuitBreakerPolicy::default(),
            auto_approve_max,
            whitelist,
            blacklist: BTreeMap::new(),
            approver_keys,
            required_approvals: Some(1),
        };

        let (service, seed_id, _seed) = setup_test_service(policy).await;
        let client = InProcessSignerClient::new(Arc::clone(&service));

        let evm_json = serde_json::to_vec(&serde_json::json!({
            "chain_id": 1,
            "nonce": 0,
            "to": "0x000000000000000000000000000000000000aaaa",
            "value_wei": "100000000000000000",
            "data_hex": "0x",
            "gas_limit": 21000,
            "max_fee_per_gas": "20000000000",
            "max_priority_fee_per_gas": "1000000000"
        }))
        .unwrap();

        // Non-whitelisted destination rejected
        let non_wl = base_sign_request(
            seed_id,
            ChainId::Ethereum,
            NetworkMode::Mainnet,
            "ETH",
            vec!["m/44'/60'/0'/0/0".to_string()],
            "0x000000000000000000000000000000000000dEaD",
            "0.1",
            &evm_json,
        );
        assert_eq!(
            client.sign_transaction(non_wl).await.unwrap_err().code(),
            ErrorCode::TransactionBlocked
        );

        // Explicit Rejected decision blocks tx
        let mut rejected_req = base_sign_request(
            seed_id,
            ChainId::Ethereum,
            NetworkMode::Mainnet,
            "ETH",
            vec!["m/44'/60'/0'/0/0".to_string()],
            "0x000000000000000000000000000000000000aaaa",
            "2.0",
            &evm_json,
        );
        rejected_req.approvals = vec![sign_attestation_ed25519(
            &rejected_req,
            "alice",
            ApprovalDecision::Rejected,
            Utc::now(),
            &alice_sk,
        )];
        assert_eq!(
            client
                .sign_transaction(rejected_req)
                .await
                .unwrap_err()
                .code(),
            ErrorCode::TransactionBlocked
        );

        // Manual circuit breaker trip halts signing until reset
        service.guard().trip("emergency operator halt");
        assert!(client.status().await.unwrap().circuit_breaker_tripped);
        let ok_wl = base_sign_request(
            seed_id,
            ChainId::Ethereum,
            NetworkMode::Mainnet,
            "ETH",
            vec!["m/44'/60'/0'/0/0".to_string()],
            "0x000000000000000000000000000000000000aaaa",
            "0.1",
            &evm_json,
        );
        assert_eq!(
            client
                .sign_transaction(ok_wl.clone())
                .await
                .unwrap_err()
                .code(),
            ErrorCode::CircuitBreakerTripped
        );
        service.guard().reset();
        assert!(!client.status().await.unwrap().circuit_breaker_tripped);
        assert!(client.sign_transaction(ok_wl).await.is_ok());
    }

    #[tokio::test]
    async fn mtls_server_and_client_fail_closed_on_missing_certs() {
        let (service, _seed_id, _seed) = setup_test_service(SignerPolicyConfig::default()).await;
        let bad_cfg = MtlsServerConfig {
            bind_addr: "127.0.0.1:0".to_string(),
            server_cert_path: PathBuf::from("/nonexistent/server.crt"),
            server_key_path: PathBuf::from("/nonexistent/server.key"),
            client_ca_cert_path: PathBuf::from("/nonexistent/ca.crt"),
        };
        assert!(MtlsSignerServer::bind(&bad_cfg, service).await.is_err());

        let client = MtlsSignerClient::new(
            "127.0.0.1:9443",
            "/nonexistent/client.crt",
            "/nonexistent/client.key",
            "/nonexistent/ca.crt",
        );
        assert!(client.ping().await.is_err());
    }
}
