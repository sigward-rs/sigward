use std::collections::BTreeMap;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use chrono::Utc;
use rust_decimal::Decimal;
use sigward_chains::{
    BuildTxRequest, ChainAdapter, ChainBalance, ChainRegistry, FeeEstimate, FeeEstimateRequest,
    OnChainTxState, SignedTx, TxBroadcastResult, TxStatusResult, UnsignedTx,
};
use sigward_core::{
    build_chain_registry_from_env, ApprovalService, AttestationKeyConfig, CallerContext, CoreStore,
    CustodyConfig, CustodyService, InMemoryCoreStore, PolicyConfig, PolicyDecision, PolicyEngine,
    PolicyEvalInput,
};
use sigward_db::{NewAddressListEntry, NewApprovalRule, NewTransaction, UpsertUtxo};
use sigward_keys::{Argon2AesGcmCipher, LocalEncryptedKeyStore, MasterSeed, SecretPassphrase};
use sigward_models::{
    AddressListKind, AddressStrategy, ApiKeyRole, ApproveTransactionRequest, AssetConfig,
    AssetRegistry, ChainId, CircuitBreakerPolicy, CreateDepositAddressRequest,
    CreateWithdrawalRequest, ErrorCode, FeeLevel, NetworkMode, RejectTransactionRequest,
    RuleAction, RuleConditions, SigwardResult, TransactionDirection, TransactionStatus,
};
use sigward_signer::{
    ApproverKeyConfig, CircuitBreakerGuard, InProcessSignerClient, SignerClient,
    SignerPolicyConfig, SignerService,
};
use uuid::Uuid;

const TEST_MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

struct MockChainAdapter {
    chain: ChainId,
    network: NetworkMode,
    balance: Decimal,
    broadcast_counter: AtomicU64,
    last_build: Mutex<Option<BuildTxRequest>>,
}

impl MockChainAdapter {
    fn new(chain: ChainId, balance: Decimal) -> Self {
        Self {
            chain,
            network: NetworkMode::Mainnet,
            balance,
            broadcast_counter: AtomicU64::new(1),
            last_build: Mutex::new(None),
        }
    }

    fn last_nonce(&self) -> Option<u64> {
        self.last_build
            .lock()
            .unwrap()
            .as_ref()
            .and_then(|r| r.nonce)
    }

    fn last_utxo_count(&self) -> usize {
        self.last_build
            .lock()
            .unwrap()
            .as_ref()
            .map(|r| r.utxos.len())
            .unwrap_or(0)
    }
}

#[async_trait]
impl ChainAdapter for MockChainAdapter {
    fn chain_id(&self) -> ChainId {
        self.chain
    }

    fn network(&self) -> NetworkMode {
        self.network
    }

    fn validate_address(&self, address: &str) -> bool {
        match self.chain {
            ChainId::Ethereum | ChainId::Bsc => address.starts_with("0x") && address.len() == 42,
            ChainId::Bitcoin => address.starts_with("bc1") || address.starts_with('1'),
            ChainId::Xrpl => address.starts_with('r') && address.len() >= 25,
            ChainId::Ton => address.len() >= 32,
            _ => !address.trim().is_empty(),
        }
    }

    async fn get_balance(&self, address: &str, asset: &AssetConfig) -> SigwardResult<ChainBalance> {
        Ok(ChainBalance {
            chain: self.chain,
            asset_id: asset.asset_id.clone(),
            address: address.to_string(),
            confirmed: self.balance,
            unconfirmed: Decimal::ZERO,
            atomic_confirmed: asset.to_atomic(self.balance).unwrap_or(0),
        })
    }

    async fn estimate_fee(&self, req: &FeeEstimateRequest) -> SigwardResult<FeeEstimate> {
        Ok(FeeEstimate {
            chain: self.chain,
            fee_asset_id: req.asset.fee_asset_id.clone(),
            economy: Decimal::from_str("0.0001").unwrap(),
            standard: Decimal::from_str("0.0002").unwrap(),
            priority: Decimal::from_str("0.0005").unwrap(),
            unit_price: Some("10".to_string()),
            gas_limit: Some(21_000),
        })
    }

    async fn build_unsigned_tx(&self, req: &BuildTxRequest) -> SigwardResult<UnsignedTx> {
        *self.last_build.lock().unwrap() = Some(req.clone());

        let (payload, paths) = match self.chain {
            ChainId::Ethereum | ChainId::Bsc => {
                let evm_json = serde_json::json!({
                    "chain_id": 1,
                    "nonce": req.nonce.unwrap_or(0),
                    "to": req.to_address,
                    "value_wei": "100000000000000000",
                    "data_hex": "0x",
                    "gas_limit": 21000,
                    "max_fee_per_gas": "30000000000",
                    "max_priority_fee_per_gas": "1500000000"
                });
                (
                    serde_json::to_vec(&evm_json).unwrap(),
                    vec![req.from_derivation_path.clone()],
                )
            }
            ChainId::Bitcoin => {
                let inputs: Vec<serde_json::Value> = req
                    .utxos
                    .iter()
                    .map(|u| {
                        serde_json::json!({
                            "tx_hash": u.tx_hash,
                            "vout": u.vout,
                            "amount_satoshis": u.amount_satoshis,
                            "script_pubkey": u.script_pubkey,
                            "derivation_path": u.derivation_path,
                        })
                    })
                    .collect();
                let paths: Vec<String> = req
                    .utxos
                    .iter()
                    .map(|u| u.derivation_path.clone())
                    .collect();
                let total_in: u64 = req.utxos.iter().map(|u| u.amount_satoshis).sum();
                let send_sats = total_in.saturating_sub(20_000).max(1_000);
                let out_spk = req
                    .utxos
                    .first()
                    .map(|u| u.script_pubkey.clone())
                    .unwrap_or_default();
                let btc_json = serde_json::json!({
                    "network": "mainnet",
                    "is_segwit": true,
                    "inputs": inputs,
                    "outputs": [{
                        "script_pubkey": out_spk,
                        "amount_satoshis": send_sats
                    }],
                    "locktime": 0
                });
                (serde_json::to_vec(&btc_json).unwrap(), paths)
            }
            _ => (b"{}".to_vec(), vec![req.from_derivation_path.clone()]),
        };

        Ok(UnsignedTx {
            chain: self.chain,
            asset_id: req.asset.asset_id.clone(),
            unsigned_payload: payload,
            derivation_paths: paths,
            estimated_fee: Decimal::from_str("0.0002").unwrap(),
            fee_asset_id: req.asset.fee_asset_id.clone(),
            metadata: serde_json::json!({}),
        })
    }

    async fn broadcast_tx(&self, signed: &SignedTx) -> SigwardResult<TxBroadcastResult> {
        let seq = self.broadcast_counter.fetch_add(1, Ordering::SeqCst);
        let tx_hash = signed
            .tx_hash
            .clone()
            .unwrap_or_else(|| format!("0xmocktx{seq:060x}"));
        Ok(TxBroadcastResult {
            chain: self.chain,
            tx_hash,
            accepted_at: Utc::now(),
            raw_response: None,
        })
    }

    async fn get_tx_status(&self, tx_hash: &str) -> SigwardResult<TxStatusResult> {
        Ok(TxStatusResult {
            chain: self.chain,
            tx_hash: tx_hash.to_string(),
            state: OnChainTxState::Confirmed,
            confirmations: 15,
            block_height: Some(20_000_000),
            block_hash: Some("0xblockhash".to_string()),
            fee_paid: Some(Decimal::from_str("0.0002").unwrap()),
            failure_reason: None,
        })
    }

    async fn get_latest_block_height(&self) -> SigwardResult<u64> {
        Ok(20_000_015)
    }
}

async fn setup_real_signer(policy: SignerPolicyConfig) -> (Arc<dyn SignerClient>, Uuid) {
    let cipher = Arc::new(
        Argon2AesGcmCipher::new(SecretPassphrase::new("test-core-passphrase").unwrap()).unwrap(),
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
    let svc = Arc::new(SignerService::new(keystore, guard));
    let client: Arc<dyn SignerClient> = Arc::new(InProcessSignerClient::new(svc));
    (client, seed_id)
}

#[tokio::test]
async fn policy_engine_enforces_block_priority_whitelist_blacklist_and_velocity() {
    let store = Arc::new(InMemoryCoreStore::new(Uuid::new_v4()));

    // Blacklist an EVM address (mixed case to verify case-insensitive matching).
    store
        .add_address_list_entry(&NewAddressListEntry {
            list_kind: AddressListKind::Blacklist,
            chain: ChainId::Ethereum,
            address: "0x000000000000000000000000000000000000BaD0".to_string(),
            label: Some("sanctioned".to_string()),
            reason: Some("OFAC".to_string()),
            source: Some("manual".to_string()),
            created_by: Some("op-1".to_string()),
        })
        .await
        .unwrap();

    // Whitelist a trusted treasury address.
    store
        .add_address_list_entry(&NewAddressListEntry {
            list_kind: AddressListKind::Whitelist,
            chain: ChainId::Ethereum,
            address: "0x000000000000000000000000000000000000cAfe".to_string(),
            label: Some("treasury".to_string()),
            reason: None,
            source: None,
            created_by: Some("op-1".to_string()),
        })
        .await
        .unwrap();

    // Rule 1 (priority 10): AutoApprove ETH <= 5.0
    store
        .create_rule(&NewApprovalRule {
            name: "auto-small-eth".to_string(),
            description: None,
            priority: 10,
            is_active: true,
            conditions: serde_json::to_value(RuleConditions {
                chains: vec![ChainId::Ethereum],
                asset_ids: vec!["ETH".to_string()],
                max_amount: Some(Decimal::from_str("5.0").unwrap()),
                ..Default::default()
            })
            .unwrap(),
            action: RuleAction::AutoApprove,
            required_approvals: 0,
            approver_key_ids: None,
            approver_role: None,
            auto_approve_delay_seconds: None,
            created_by: "op-1".to_string(),
        })
        .await
        .unwrap();

    // Rule 2 (priority 50 — LOWER priority number is higher, so 50 is evaluated AFTER 10!):
    // Block non-whitelisted ETH >= 3.0. Must NEVER be ignored even though Rule 1 (priority 10) matched!
    store
        .create_rule(&NewApprovalRule {
            name: "block-unwhitelisted-medium-eth".to_string(),
            description: Some("non-whitelisted ETH >= 3 blocked".to_string()),
            priority: 50,
            is_active: true,
            conditions: serde_json::to_value(RuleConditions {
                chains: vec![ChainId::Ethereum],
                asset_ids: vec!["ETH".to_string()],
                min_amount: Some(Decimal::from_str("3.0").unwrap()),
                dest_in_whitelist: Some(false),
                ..Default::default()
            })
            .unwrap(),
            action: RuleAction::Block,
            required_approvals: 0,
            approver_key_ids: None,
            approver_role: None,
            auto_approve_delay_seconds: None,
            created_by: "op-1".to_string(),
        })
        .await
        .unwrap();

    // Rule 3 (priority 20): RequireApproval 2-of-N for ETH > 5.0
    store
        .create_rule(&NewApprovalRule {
            name: "large-eth-2ofn".to_string(),
            description: None,
            priority: 20,
            is_active: true,
            conditions: serde_json::to_value(RuleConditions {
                chains: vec![ChainId::Ethereum],
                asset_ids: vec!["ETH".to_string()],
                min_amount: Some(Decimal::from_str("5.000001").unwrap()),
                ..Default::default()
            })
            .unwrap(),
            action: RuleAction::RequireApproval,
            required_approvals: 2,
            approver_key_ids: Some(vec!["approver-1".into(), "approver-2".into()]),
            approver_role: None,
            auto_approve_delay_seconds: None,
            created_by: "op-1".to_string(),
        })
        .await
        .unwrap();

    let mut velocity_caps = BTreeMap::new();
    velocity_caps.insert("ETH".to_string(), Decimal::from_str("20.0").unwrap());

    let engine = PolicyEngine::new(
        store.clone(),
        PolicyConfig {
            max_24h_outflow_per_asset: velocity_caps,
            velocity_exceeded_action: RuleAction::Block,
            enforce_whitelist_when_non_empty: false,
            default_required_approvals: 1,
        },
    );

    // 1. Blacklisted address (lowercase variant) -> ALWAYS blocked
    let d = engine
        .evaluate(&PolicyEvalInput {
            chain: ChainId::Ethereum,
            asset_id: "ETH".to_string(),
            direction: TransactionDirection::Withdrawal,
            source_account_id: None,
            dest_address: "0x000000000000000000000000000000000000bad0".to_string(),
            amount: Decimal::from_str("0.5").unwrap(),
        })
        .await
        .unwrap();
    assert_eq!(d.action(), RuleAction::Block);

    // 2. 4.0 ETH to NON-whitelisted address -> matches Rule 1 (AutoApprove, prio 10) AND
    //    Rule 2 (Block, prio 50). Block MUST NEVER be ignored!
    let d = engine
        .evaluate(&PolicyEvalInput {
            chain: ChainId::Ethereum,
            asset_id: "ETH".to_string(),
            direction: TransactionDirection::Withdrawal,
            source_account_id: None,
            dest_address: "0x000000000000000000000000000000000000dEaD".to_string(),
            amount: Decimal::from_str("4.0").unwrap(),
        })
        .await
        .unwrap();
    assert_eq!(d.action(), RuleAction::Block);

    // 3. 4.0 ETH to WHITELISTED address -> Rule 2 does not match -> Rule 1 AutoApprove!
    let d = engine
        .evaluate(&PolicyEvalInput {
            chain: ChainId::Ethereum,
            asset_id: "ETH".to_string(),
            direction: TransactionDirection::Withdrawal,
            source_account_id: None,
            dest_address: "0x000000000000000000000000000000000000cafe".to_string(),
            amount: Decimal::from_str("4.0").unwrap(),
        })
        .await
        .unwrap();
    assert_eq!(d.action(), RuleAction::AutoApprove);

    // 4. 10.0 ETH to WHITELISTED address -> Rule 3 RequireApproval(2)
    let d = engine
        .evaluate(&PolicyEvalInput {
            chain: ChainId::Ethereum,
            asset_id: "ETH".to_string(),
            direction: TransactionDirection::Withdrawal,
            source_account_id: None,
            dest_address: "0x000000000000000000000000000000000000cafe".to_string(),
            amount: Decimal::from_str("10.0").unwrap(),
        })
        .await
        .unwrap();
    assert!(matches!(
        d,
        PolicyDecision::RequireApproval {
            required_approvals: 2,
            ..
        }
    ));

    // 5. Rolling 24h velocity cap: seed 15 ETH prior withdrawal in last 24h, then request 6 ETH -> Block (15 + 6 > 20)
    store
        .create_tx_idempotent(&NewTransaction {
            external_id: Some("prev-wdr".to_string()),
            idempotency_key: None,
            direction: TransactionDirection::Withdrawal,
            chain: ChainId::Ethereum,
            asset_id: "ETH".to_string(),
            source_account_id: None,
            source_address: None,
            dest_account_id: None,
            dest_address: "0x000000000000000000000000000000000000cafe".to_string(),
            memo_tag: None,
            amount: Decimal::from_str("15.0").unwrap(),
            fee: None,
            fee_asset_id: Some("ETH".to_string()),
            tx_hash: Some("0xprev".to_string()),
            confirmations: 12,
            required_confirmations: 12,
            block_number: None,
            block_hash: None,
            status: TransactionStatus::Completed,
            requires_approval: false,
            matched_rule_id: None,
            auto_approve_after: None,
            callback_url: None,
            note: None,
            metadata: serde_json::json!({}),
        })
        .await
        .unwrap();

    let d = engine
        .evaluate(&PolicyEvalInput {
            chain: ChainId::Ethereum,
            asset_id: "ETH".to_string(),
            direction: TransactionDirection::Withdrawal,
            source_account_id: None,
            dest_address: "0x000000000000000000000000000000000000cafe".to_string(),
            amount: Decimal::from_str("6.0").unwrap(),
        })
        .await
        .unwrap();
    assert_eq!(d.action(), RuleAction::Block);

    // 6. Global whitelist enforcement mode blocks non-whitelisted address even for tiny amounts.
    let strict_engine = PolicyEngine::new(
        store,
        PolicyConfig {
            enforce_whitelist_when_non_empty: true,
            ..Default::default()
        },
    );
    let d = strict_engine
        .evaluate(&PolicyEvalInput {
            chain: ChainId::Ethereum,
            asset_id: "ETH".to_string(),
            direction: TransactionDirection::Withdrawal,
            source_account_id: None,
            dest_address: "0x000000000000000000000000000000000000dEaD".to_string(),
            amount: Decimal::from_str("0.01").unwrap(),
        })
        .await
        .unwrap();
    assert_eq!(d.action(), RuleAction::Block);
}

#[tokio::test]
async fn custody_addresses_auto_approve_nonce_utxo_and_2of2_approval_broadcast() {
    let approver_1_secret = [0x11u8; 32];
    let approver_2_secret = [0x22u8; 32];

    // Configure signer-side defense-in-depth policy requiring 2 HMAC attestations above 1.0 ETH!
    let mut approver_keys = BTreeMap::new();
    approver_keys.insert(
        "approver-alice".to_string(),
        ApproverKeyConfig::HmacSha256 {
            secret_hex: hex::encode(approver_1_secret),
        },
    );
    approver_keys.insert(
        "approver-bob".to_string(),
        ApproverKeyConfig::HmacSha256 {
            secret_hex: hex::encode(approver_2_secret),
        },
    );
    let mut auto_approve_max = BTreeMap::new();
    auto_approve_max.insert("ETH".to_string(), "1.0".to_string());

    let signer_policy = SignerPolicyConfig {
        circuit_breaker: CircuitBreakerPolicy {
            min_attestations_above_threshold: 2,
            ..Default::default()
        },
        auto_approve_max,
        whitelist: BTreeMap::new(),
        blacklist: BTreeMap::new(),
        approver_keys,
        required_approvals: Some(2),
    };

    let (signer, seed_id) = setup_real_signer(signer_policy).await;
    let store = Arc::new(InMemoryCoreStore::new(seed_id));
    let assets = Arc::new(AssetRegistry::mainnet_preset().unwrap());

    let eth_adapter = Arc::new(MockChainAdapter::new(
        ChainId::Ethereum,
        Decimal::from_str("100.0").unwrap(),
    ));
    let btc_adapter = Arc::new(MockChainAdapter::new(
        ChainId::Bitcoin,
        Decimal::from_str("5.0").unwrap(),
    ));
    let xrp_adapter = Arc::new(MockChainAdapter::new(
        ChainId::Xrpl,
        Decimal::from_str("5000.0").unwrap(),
    ));
    let ton_adapter = Arc::new(MockChainAdapter::new(
        ChainId::Ton,
        Decimal::from_str("200.0").unwrap(),
    ));

    let mut chains = ChainRegistry::new();
    chains
        .register_adapter(eth_adapter.clone())
        .register_adapter(btc_adapter.clone())
        .register_adapter(xrp_adapter)
        .register_adapter(ton_adapter);
    let chains = Arc::new(chains);

    let custody = Arc::new(CustodyService::new(
        store.clone(),
        assets,
        chains,
        signer.clone(),
        CustodyConfig {
            network: NetworkMode::Mainnet,
            ..Default::default()
        },
    ));

    let att_keys = AttestationKeyConfig::from_service_secret(b"fallback-service-secret")
        .unwrap()
        .with_approver_secret("approver-alice", approver_1_secret)
        .with_approver_secret("approver-bob", approver_2_secret);
    let approvals = ApprovalService::new(store.clone(), custody.clone(), att_keys);

    let gw = CallerContext::api_key("gw-1", ApiKeyRole::Gateway);
    let alice = CallerContext::api_key("approver-alice", ApiKeyRole::Approver);
    let bob = CallerContext::api_key("approver-bob", ApiKeyRole::Approver);

    // 1. UniqueDerived address allocation (BTC derives sequential indices 0 and 1).
    let btc0 = custody
        .allocate_deposit_address(
            CreateDepositAddressRequest {
                asset_id: "BTC".to_string(),
                chain: Some(ChainId::Bitcoin),
                account_id: None,
                external_user_id: Some("u1".to_string()),
                callback_url: None,
                label: None,
            },
            &gw,
        )
        .await
        .unwrap();
    let btc1 = custody
        .allocate_deposit_address(
            CreateDepositAddressRequest {
                asset_id: "BTC".to_string(),
                chain: Some(ChainId::Bitcoin),
                account_id: None,
                external_user_id: Some("u2".to_string()),
                callback_url: None,
                label: None,
            },
            &gw,
        )
        .await
        .unwrap();
    assert_eq!(btc0.address_strategy, AddressStrategy::UniqueDerived);
    assert_eq!(btc0.derivation_index, 0);
    assert_eq!(btc1.derivation_index, 1);
    assert_ne!(btc0.address, btc1.address);
    assert!(btc0.memo_tag.is_none());

    // 2. SharedOmnibusWithTag allocation (XRP & TON return same omnibus address + monotonic tags).
    let xrp0 = custody
        .allocate_deposit_address(
            CreateDepositAddressRequest {
                asset_id: "XRP".to_string(),
                chain: Some(ChainId::Xrpl),
                account_id: None,
                external_user_id: Some("u1".to_string()),
                callback_url: None,
                label: None,
            },
            &gw,
        )
        .await
        .unwrap();
    let xrp1 = custody
        .allocate_deposit_address(
            CreateDepositAddressRequest {
                asset_id: "XRP".to_string(),
                chain: Some(ChainId::Xrpl),
                account_id: None,
                external_user_id: Some("u2".to_string()),
                callback_url: None,
                label: None,
            },
            &gw,
        )
        .await
        .unwrap();
    assert_eq!(xrp0.address_strategy, AddressStrategy::SharedOmnibusWithTag);
    assert_eq!(xrp0.address, xrp1.address);
    assert_eq!(xrp0.memo_tag.as_deref(), Some("100000"));
    assert_eq!(xrp1.memo_tag.as_deref(), Some("100001"));

    let ton0 = custody
        .allocate_deposit_address(
            CreateDepositAddressRequest {
                asset_id: "TON".to_string(),
                chain: Some(ChainId::Ton),
                account_id: None,
                external_user_id: Some("u1".to_string()),
                callback_url: None,
                label: None,
            },
            &gw,
        )
        .await
        .unwrap();
    assert_eq!(ton0.address_strategy, AddressStrategy::SharedOmnibusWithTag);
    assert_eq!(ton0.memo_tag.as_deref(), Some("100000"));

    // 3. Configure policy rules: AutoApprove <= 1.0, RequireApproval(2) > 1.0
    store
        .create_rule(&NewApprovalRule {
            name: "auto-small".to_string(),
            description: None,
            priority: 10,
            is_active: true,
            conditions: serde_json::to_value(RuleConditions {
                max_amount: Some(Decimal::from_str("1.0").unwrap()),
                ..Default::default()
            })
            .unwrap(),
            action: RuleAction::AutoApprove,
            required_approvals: 0,
            approver_key_ids: None,
            approver_role: None,
            auto_approve_delay_seconds: None,
            created_by: "op".to_string(),
        })
        .await
        .unwrap();
    store
        .create_rule(&NewApprovalRule {
            name: "require-2-of-2".to_string(),
            description: None,
            priority: 20,
            is_active: true,
            conditions: serde_json::to_value(RuleConditions {
                min_amount: Some(Decimal::from_str("1.000001").unwrap()),
                ..Default::default()
            })
            .unwrap(),
            action: RuleAction::RequireApproval,
            required_approvals: 2,
            approver_key_ids: Some(vec!["approver-alice".into(), "approver-bob".into()]),
            approver_role: None,
            auto_approve_delay_seconds: None,
            created_by: "op".to_string(),
        })
        .await
        .unwrap();

    // 4. AutoApprove ETH withdrawal -> reserves monotonic nonce 0, signs via real SignerService, broadcasts -> Confirming!
    let wdr_eth = custody
        .create_withdrawal(
            CreateWithdrawalRequest {
                external_id: Some("eth-ext-1".to_string()),
                idempotency_key: Some("idem-eth-1".to_string()),
                source_account_id: None,
                asset_id: "ETH".to_string(),
                chain: Some(ChainId::Ethereum),
                to_address: "0x000000000000000000000000000000000000dEaD".to_string(),
                memo_tag: None,
                amount: Decimal::from_str("0.1").unwrap(),
                fee_level: FeeLevel::Standard,
                callback_url: None,
                note: None,
                metadata: None,
            },
            &gw,
        )
        .await
        .unwrap();
    assert_eq!(wdr_eth.status, TransactionStatus::Confirming);
    assert!(!wdr_eth.requires_approval);
    assert!(wdr_eth.tx_hash.is_some());
    assert_eq!(eth_adapter.last_nonce(), Some(0));

    // Replay same idempotency_key -> returns exact same tx without re-broadcasting.
    let replay = custody
        .create_withdrawal(
            CreateWithdrawalRequest {
                external_id: Some("eth-ext-1".to_string()),
                idempotency_key: Some("idem-eth-1".to_string()),
                source_account_id: None,
                asset_id: "ETH".to_string(),
                chain: Some(ChainId::Ethereum),
                to_address: "0x000000000000000000000000000000000000dEaD".to_string(),
                memo_tag: None,
                amount: Decimal::from_str("0.1").unwrap(),
                fee_level: FeeLevel::Standard,
                callback_url: None,
                note: None,
                metadata: None,
            },
            &gw,
        )
        .await
        .unwrap();
    assert_eq!(replay.id, wdr_eth.id);
    assert_eq!(replay.tx_hash, wdr_eth.tx_hash);

    // Conflicting idempotency_key (different amount) -> IdempotencyConflict
    let conflict = custody
        .create_withdrawal(
            CreateWithdrawalRequest {
                external_id: None,
                idempotency_key: Some("idem-eth-1".to_string()),
                source_account_id: None,
                asset_id: "ETH".to_string(),
                chain: Some(ChainId::Ethereum),
                to_address: "0x000000000000000000000000000000000000dEaD".to_string(),
                memo_tag: None,
                amount: Decimal::from_str("0.2").unwrap(),
                fee_level: FeeLevel::Standard,
                callback_url: None,
                note: None,
                metadata: None,
            },
            &gw,
        )
        .await
        .unwrap_err();
    assert_eq!(conflict.code(), ErrorCode::IdempotencyConflict);

    // 5. High-value ETH withdrawal (5.0 ETH) -> PendingApproval, then 2-of-2 approval triggers
    //    real HMAC-SHA256 ApprovalAttestations verified by sigward-signer CircuitBreakerGuard -> Confirming!
    let wdr_large = custody
        .create_withdrawal(
            CreateWithdrawalRequest {
                external_id: Some("eth-large-1".to_string()),
                idempotency_key: Some("idem-large-1".to_string()),
                source_account_id: None,
                asset_id: "ETH".to_string(),
                chain: Some(ChainId::Ethereum),
                to_address: "0x000000000000000000000000000000000000dEaD".to_string(),
                memo_tag: None,
                amount: Decimal::from_str("5.0").unwrap(),
                fee_level: FeeLevel::Priority,
                callback_url: None,
                note: Some("treasury transfer".to_string()),
                metadata: None,
            },
            &gw,
        )
        .await
        .unwrap();
    assert_eq!(wdr_large.status, TransactionStatus::PendingApproval);
    assert!(wdr_large.requires_approval);
    assert!(wdr_large.tx_hash.is_none());

    // Gateway key must be forbidden from approving.
    let gw_approve_err = approvals
        .approve_transaction(
            wdr_large.id,
            &gw,
            &ApproveTransactionRequest {
                reason: None,
                attestation_signature: None,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(gw_approve_err.code(), ErrorCode::Forbidden);

    // First approval (Alice) -> 1 of 2, still pending_approval.
    let res1 = approvals
        .approve_transaction(
            wdr_large.id,
            &alice,
            &ApproveTransactionRequest {
                reason: Some("LGTM".to_string()),
                attestation_signature: None,
            },
        )
        .await
        .unwrap();
    assert!(!res1.quorum_reached);
    assert_eq!(res1.approvals_received, 1);
    assert_eq!(res1.approval.approver_key_id, "approver-alice");
    assert_eq!(res1.transaction.status, TransactionStatus::PendingApproval);

    // Duplicate vote by Alice -> Conflict.
    let dup_err = approvals
        .approve_transaction(
            wdr_large.id,
            &alice,
            &ApproveTransactionRequest {
                reason: None,
                attestation_signature: None,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(dup_err.code(), ErrorCode::Conflict);

    // Second approval (Bob) -> 2 of 2 quorum reached -> auto-signs with verified HMAC attestations & broadcasts!
    let res2 = approvals
        .approve_transaction(
            wdr_large.id,
            &bob,
            &ApproveTransactionRequest {
                reason: Some("Approved".to_string()),
                attestation_signature: None,
            },
        )
        .await
        .unwrap();
    assert!(res2.quorum_reached);
    assert_eq!(res2.approvals_received, 2);
    assert_eq!(res2.transaction.status, TransactionStatus::Confirming);
    assert!(res2.transaction.tx_hash.is_some());
    assert_eq!(eth_adapter.last_nonce(), Some(1)); // Monotonically incremented from 0 -> 1!

    // 6. Transaction lookup by UUID, external_id, and tx_hash + on-chain refresh -> Completed!
    let by_ext = custody.get_transaction("eth-large-1", false).await.unwrap();
    assert_eq!(by_ext.id, wdr_large.id);
    let tx_hash = res2.transaction.tx_hash.as_deref().unwrap();
    let refreshed = custody.get_transaction(tx_hash, true).await.unwrap();
    assert_eq!(refreshed.status, TransactionStatus::Completed);
    assert_eq!(refreshed.confirmations, 15);

    // 7. Rejection path works cleanly.
    let wdr_rej = custody
        .create_withdrawal(
            CreateWithdrawalRequest {
                external_id: Some("eth-rej-1".to_string()),
                idempotency_key: None,
                source_account_id: None,
                asset_id: "ETH".to_string(),
                chain: Some(ChainId::Ethereum),
                to_address: "0x000000000000000000000000000000000000dEaD".to_string(),
                memo_tag: None,
                amount: Decimal::from_str("3.0").unwrap(),
                fee_level: FeeLevel::Standard,
                callback_url: None,
                note: None,
                metadata: None,
            },
            &gw,
        )
        .await
        .unwrap();
    let rej_res = approvals
        .reject_transaction(
            wdr_rej.id,
            &alice,
            &RejectTransactionRequest {
                reason: "suspicious destination".to_string(),
            },
        )
        .await
        .unwrap();
    assert_eq!(rej_res.transaction.status, TransactionStatus::Rejected);

    // 8. UTXO coin selection & spend marking on BTC AutoApprove withdrawal.
    let btc_spk = sigward_chains::utxo::address_to_script_pubkey_hex(
        &btc0.address,
        &sigward_chains::utxo::UtxoChainParams::bitcoin(NetworkMode::Mainnet),
    )
    .unwrap();
    store.insert_utxo(&UpsertUtxo {
        chain: ChainId::Bitcoin,
        asset_id: "BTC".to_string(),
        account_id: Some(btc0.account_id),
        deposit_address_id: Some(btc0.id),
        tx_hash: "1111111111111111111111111111111111111111111111111111111111111111".to_string(),
        vout: 0,
        address: btc0.address.clone(),
        derivation_path: btc0.derivation_path.clone(),
        script_pubkey: btc_spk,
        amount: Decimal::from_str("0.5").unwrap(),
        amount_satoshis: 50_000_000,
        confirmations: 6,
        block_height: Some(850_000),
    });

    let btc_wdr = custody
        .create_withdrawal(
            CreateWithdrawalRequest {
                external_id: Some("btc-wdr-1".to_string()),
                idempotency_key: None,
                source_account_id: None,
                asset_id: "BTC".to_string(),
                chain: Some(ChainId::Bitcoin),
                to_address: btc1.address.clone(),
                memo_tag: None,
                amount: Decimal::from_str("0.1").unwrap(),
                fee_level: FeeLevel::Standard,
                callback_url: None,
                note: None,
                metadata: None,
            },
            &gw,
        )
        .await
        .unwrap();
    assert_eq!(btc_wdr.status, TransactionStatus::Confirming);
    assert_eq!(btc_adapter.last_utxo_count(), 1);
    let utxos = store.utxos_snapshot();
    assert!(utxos[0].is_spent);
    assert_eq!(utxos[0].spent_by_tx_id, Some(btc_wdr.id));
}

#[test]
fn build_chain_registry_from_env_wires_all_9_chains_for_mainnet_and_testnet() {
    for (net, assets) in [
        (
            NetworkMode::Mainnet,
            AssetRegistry::mainnet_preset().unwrap(),
        ),
        (
            NetworkMode::Testnet,
            AssetRegistry::testnet_preset().unwrap(),
        ),
    ] {
        let reg = build_chain_registry_from_env(net, &assets);
        assert_eq!(reg.supported_chains().len(), 9);
        for chain in ChainId::ALL {
            let adapter = reg
                .adapter(*chain)
                .unwrap_or_else(|e| panic!("missing {chain} adapter on {net}: {e}"));
            assert_eq!(adapter.chain_id(), *chain);
            assert_eq!(adapter.network(), net);
            assert!(
                reg.monitor(*chain).is_ok(),
                "missing {chain} monitor on {net}"
            );
        }
    }
}
