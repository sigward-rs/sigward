use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use chrono::Utc;
use rust_decimal::Decimal;
use sigward_chains::{
    BuildTxRequest, ChainAdapter, ChainBalance, ChainRegistry, FeeEstimate, FeeEstimateRequest,
    OnChainTxState, SignedTx, TxBroadcastResult, TxStatusResult, UnsignedTx,
};
use sigward_client::{ClientConfig, SigwardClient};
use sigward_core::{
    ApprovalActionResult, ApprovalService, AttestationKeyConfig, CustodyConfig, CustodyService,
    InMemoryCoreStore, PendingApprovalItem,
};
use sigward_keys::{Argon2AesGcmCipher, LocalEncryptedKeyStore, MasterSeed, SecretPassphrase};
use sigward_models::compat::fireblocks::{
    CreateAddressResponse, CreateTransactionRequest as FbCreateTxRequest,
    CreateTransactionResponse as FbCreateTxResponse, CreateVaultAccountRequest,
    EstimatedFeeResponse as FbEstimatedFeeResponse, FireblocksTxStatus, OneTimeAddress,
    TransactionResponse as FbTxResponse, TransferPeerPath, VaultAccountResponse,
    VaultAssetResponse,
};
use sigward_models::{
    AddressListEntryDto, AddressListKind, AddressStrategy, ApiKeyRole, ApprovalRuleDto,
    ApproveTransactionRequest, AssetConfig, AssetRegistry, AuditLogDto, ChainId,
    CircuitBreakerPolicy, CreateAddressListEntryRequest, CreateApprovalRuleRequest,
    CreateDepositAddressRequest, CreateWebhookEndpointRequest, CreateWithdrawalRequest, ErrorCode,
    EstimateFeeRequest, FeeLevel, NetworkMode, RejectTransactionRequest, RuleAction,
    RuleConditions, SignatureAlgorithm, SigwardResult, TransactionStatus, WebhookEndpointDto,
};
use sigward_server::{
    build_router, compute_canonical_signature, AppState, InMemoryApiKeyStore, ServerConfig,
    HEADER_API_KEY, HEADER_SIGNATURE, HEADER_TIMESTAMP,
};
use sigward_signer::{
    ApproverKeyConfig, CircuitBreakerGuard, InProcessSignerClient, SignerClient,
    SignerPolicyConfig, SignerService,
};
use tower::ServiceExt;

const TEST_MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

struct StubAdapter {
    chain: ChainId,
    balance: Decimal,
    tx_seq: AtomicU64,
}

impl StubAdapter {
    fn new(chain: ChainId, balance: Decimal) -> Self {
        Self {
            chain,
            balance,
            tx_seq: AtomicU64::new(1),
        }
    }
}

#[async_trait]
impl ChainAdapter for StubAdapter {
    fn chain_id(&self) -> ChainId {
        self.chain
    }

    fn network(&self) -> NetworkMode {
        NetworkMode::Mainnet
    }

    fn validate_address(&self, address: &str) -> bool {
        match self.chain {
            ChainId::Ethereum | ChainId::Bsc => address.starts_with("0x") && address.len() == 42,
            ChainId::Xrpl => address.starts_with('r') && address.len() >= 25,
            ChainId::Bitcoin => address.starts_with("bc1"),
            _ => !address.is_empty(),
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
            priority: Decimal::from_str("0.0004").unwrap(),
            unit_price: Some("15".to_string()),
            gas_limit: Some(21_000),
        })
    }

    async fn build_unsigned_tx(&self, req: &BuildTxRequest) -> SigwardResult<UnsignedTx> {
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
        Ok(UnsignedTx {
            chain: self.chain,
            asset_id: req.asset.asset_id.clone(),
            unsigned_payload: serde_json::to_vec(&evm_json).unwrap(),
            derivation_paths: vec![req.from_derivation_path.clone()],
            estimated_fee: Decimal::from_str("0.0002").unwrap(),
            fee_asset_id: req.asset.fee_asset_id.clone(),
            metadata: serde_json::json!({}),
        })
    }

    async fn broadcast_tx(&self, signed: &SignedTx) -> SigwardResult<TxBroadcastResult> {
        let n = self.tx_seq.fetch_add(1, Ordering::SeqCst);
        Ok(TxBroadcastResult {
            chain: self.chain,
            tx_hash: signed
                .tx_hash
                .clone()
                .unwrap_or_else(|| format!("0xstub{n:060x}")),
            accepted_at: Utc::now(),
            raw_response: None,
        })
    }

    async fn get_tx_status(&self, tx_hash: &str) -> SigwardResult<TxStatusResult> {
        Ok(TxStatusResult {
            chain: self.chain,
            tx_hash: tx_hash.to_string(),
            state: OnChainTxState::Confirmed,
            confirmations: 20,
            block_height: Some(21_000_000),
            block_hash: Some("0xblk".to_string()),
            fee_paid: Some(Decimal::from_str("0.0002").unwrap()),
            failure_reason: None,
        })
    }

    async fn get_latest_block_height(&self) -> SigwardResult<u64> {
        Ok(21_000_020)
    }
}

async fn build_test_app_state(server_config: ServerConfig) -> Arc<AppState> {
    let approver_secret = [0x44u8; 32];
    let mut approver_keys = BTreeMap::new();
    approver_keys.insert(
        "approver-1".to_string(),
        ApproverKeyConfig::HmacSha256 {
            secret_hex: hex::encode(approver_secret),
        },
    );
    let mut auto_max = BTreeMap::new();
    auto_max.insert("ETH".to_string(), "1.0".to_string());

    let signer_policy = SignerPolicyConfig {
        circuit_breaker: CircuitBreakerPolicy {
            min_attestations_above_threshold: 1,
            ..Default::default()
        },
        auto_approve_max: auto_max,
        whitelist: BTreeMap::new(),
        blacklist: BTreeMap::new(),
        approver_keys,
        required_approvals: Some(1),
    };

    let cipher = Arc::new(
        Argon2AesGcmCipher::new(SecretPassphrase::new("server-test-pass").unwrap()).unwrap(),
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
    let guard = Arc::new(CircuitBreakerGuard::new(signer_policy));
    let signer: Arc<dyn SignerClient> = Arc::new(InProcessSignerClient::new(Arc::new(
        SignerService::new(keystore, guard),
    )));

    let store = Arc::new(InMemoryCoreStore::new(seed_id));
    let assets = Arc::new(AssetRegistry::mainnet_preset().unwrap());

    let mut chains = ChainRegistry::new();
    chains
        .register_adapter(Arc::new(StubAdapter::new(
            ChainId::Ethereum,
            Decimal::from_str("50.0").unwrap(),
        )))
        .register_adapter(Arc::new(StubAdapter::new(
            ChainId::Xrpl,
            Decimal::from_str("1000.0").unwrap(),
        )))
        .register_adapter(Arc::new(StubAdapter::new(
            ChainId::Bitcoin,
            Decimal::from_str("2.0").unwrap(),
        )));

    let custody = Arc::new(CustodyService::new(
        store.clone(),
        assets,
        Arc::new(chains),
        signer,
        CustodyConfig {
            network: NetworkMode::Mainnet,
            ..Default::default()
        },
    ));

    let att_keys = AttestationKeyConfig::from_service_secret(b"service-attestation-secret")
        .unwrap()
        .with_approver_secret("approver-1", approver_secret);
    let approvals = Arc::new(ApprovalService::new(store, custody.clone(), att_keys));

    let auth_store = Arc::new(InMemoryApiKeyStore::new());
    auth_store
        .insert_key("gw-key", b"gw-secret", ApiKeyRole::Gateway)
        .insert_key("op-key", b"op-secret", ApiKeyRole::Operator)
        .insert_key("approver-1", b"approver-secret", ApiKeyRole::Approver);

    Arc::new(AppState::new(custody, approvals, auth_store, server_config))
}

fn signed_request(
    method: Method,
    uri: &str,
    body: Vec<u8>,
    key_id: &str,
    secret: &[u8],
    timestamp: i64,
) -> Request<Body> {
    let sig = compute_canonical_signature(secret, method.as_str(), uri, timestamp, &body).unwrap();
    Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json")
        .header(HEADER_API_KEY, key_id)
        .header(HEADER_TIMESTAMP, timestamp.to_string())
        .header(HEADER_SIGNATURE, sig)
        .body(Body::from(body))
        .unwrap()
}

#[tokio::test]
async fn auth_middleware_hmac_tampering_replay_rbac_and_cors() {
    let state = build_test_app_state(ServerConfig::default()).await;
    let app = build_router(state);
    let now = Utc::now().timestamp();

    // 1. Missing headers -> 401
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/balances/ETH")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // 2. Valid HMAC on gateway route -> 200
    let req = signed_request(
        Method::GET,
        "/v1/balances/ETH?chain=ethereum",
        Vec::new(),
        "gw-key",
        b"gw-secret",
        now,
    );
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 3. Tampered method (signed as GET, sent as POST) -> 401
    let sig_get =
        compute_canonical_signature(b"gw-secret", "GET", "/v1/addresses", now, b"{}").unwrap();
    let req = Request::builder()
        .method(Method::POST)
        .uri("/v1/addresses")
        .header("content-type", "application/json")
        .header(HEADER_API_KEY, "gw-key")
        .header(HEADER_TIMESTAMP, now.to_string())
        .header(HEADER_SIGNATURE, sig_get)
        .body(Body::from("{}"))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // 4. Tampered path/query (signed without query, sent with query) -> 401
    let sig_no_q =
        compute_canonical_signature(b"gw-secret", "GET", "/v1/balances/ETH", now, b"").unwrap();
    let req = Request::builder()
        .method(Method::GET)
        .uri("/v1/balances/ETH?chain=ethereum")
        .header(HEADER_API_KEY, "gw-key")
        .header(HEADER_TIMESTAMP, now.to_string())
        .header(HEADER_SIGNATURE, sig_no_q)
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // 5. Tampered body -> 401
    let sig_body = compute_canonical_signature(
        b"gw-secret",
        "POST",
        "/v1/addresses",
        now,
        br#"{"asset_id":"ETH"}"#,
    )
    .unwrap();
    let req = Request::builder()
        .method(Method::POST)
        .uri("/v1/addresses")
        .header("content-type", "application/json")
        .header(HEADER_API_KEY, "gw-key")
        .header(HEADER_TIMESTAMP, now.to_string())
        .header(HEADER_SIGNATURE, sig_body)
        .body(Body::from(r#"{"asset_id":"BTC"}"#))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // 6. Replay window > 300s old -> 401
    let old_req = signed_request(
        Method::GET,
        "/v1/balances/ETH",
        Vec::new(),
        "gw-key",
        b"gw-secret",
        now - 305,
    );
    let resp = app.clone().oneshot(old_req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // 7. Replay window > 300s in future -> 401
    let future_req = signed_request(
        Method::GET,
        "/v1/balances/ETH",
        Vec::new(),
        "gw-key",
        b"gw-secret",
        now + 305,
    );
    let resp = app.clone().oneshot(future_req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // 8. Role RBAC: `gateway` key MUST be rejected with 403 on `/v1/admin/*`
    for admin_uri in [
        "/v1/admin/rules",
        "/v1/admin/approvals/pending",
        "/v1/admin/address-lists",
        "/v1/admin/webhooks",
        "/v1/admin/audit-log",
    ] {
        let req = signed_request(
            Method::GET,
            admin_uri,
            Vec::new(),
            "gw-key",
            b"gw-secret",
            now,
        );
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "gateway key must be forbidden on {admin_uri}"
        );
    }

    // 9. Role RBAC: `operator` key rejected on `/v1/*`, `approver` key rejected on mutating `/v1/admin/rules`
    let op_on_v1 = signed_request(
        Method::GET,
        "/v1/balances/ETH",
        Vec::new(),
        "op-key",
        b"op-secret",
        now,
    );
    assert_eq!(
        app.clone().oneshot(op_on_v1).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

    let rule_body = serde_json::to_vec(&CreateApprovalRuleRequest {
        name: "approver-cannot-create".to_string(),
        description: None,
        priority: 10,
        is_active: true,
        conditions: RuleConditions::default(),
        action: RuleAction::AutoApprove,
        required_approvals: 0,
        approver_key_ids: None,
        approver_role: None,
        auto_approve_delay_seconds: None,
    })
    .unwrap();
    let approver_create_rule = signed_request(
        Method::POST,
        "/v1/admin/rules",
        rule_body,
        "approver-1",
        b"approver-secret",
        now,
    );
    assert_eq!(
        app.clone()
            .oneshot(approver_create_rule)
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // 10. Hardened CORS: default empty origins emits NO Access-Control-Allow-Origin header!
    let cors_req = Request::builder()
        .method(Method::GET)
        .uri("/health")
        .header("origin", "https://evil.example")
        .body(Body::empty())
        .unwrap();
    let cors_resp = app.oneshot(cors_req).await.unwrap();
    assert!(cors_resp
        .headers()
        .get("access-control-allow-origin")
        .is_none());

    // Configured CORS origin permits ONLY the exact configured origin.
    let cfg = ServerConfig {
        cors_allowed_origins: vec!["https://console.sigward.local".to_string()],
        ..Default::default()
    };
    let app_cors = build_router(build_test_app_state(cfg).await);

    let allowed_req = Request::builder()
        .method(Method::GET)
        .uri("/health")
        .header("origin", "https://console.sigward.local")
        .body(Body::empty())
        .unwrap();
    let allowed_resp = app_cors.clone().oneshot(allowed_req).await.unwrap();
    assert_eq!(
        allowed_resp
            .headers()
            .get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok()),
        Some("https://console.sigward.local")
    );

    let denied_req = Request::builder()
        .method(Method::GET)
        .uri("/health")
        .header("origin", "https://evil.example")
        .body(Body::empty())
        .unwrap();
    let denied_resp = app_cors.oneshot(denied_req).await.unwrap();
    assert!(denied_resp
        .headers()
        .get("access-control-allow-origin")
        .is_none());
}

#[tokio::test]
async fn end_to_end_server_client_admin_approvals_and_fireblocks_compat() {
    let state = build_test_app_state(ServerConfig::default()).await;
    let app = build_router(state);

    let listener = tokio::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let server_handle = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let http = reqwest::Client::new();

    // Helper for raw signed HTTP requests (used for admin & Fireblocks endpoints).
    let send_signed = |method: reqwest::Method,
                       path_and_query: &str,
                       body: Vec<u8>,
                       key_id: &str,
                       secret: &[u8]| {
        let http = http.clone();
        let url = format!("{base_url}{path_and_query}");
        let ts = Utc::now().timestamp();
        let sig = compute_canonical_signature(secret, method.as_str(), path_and_query, ts, &body)
            .unwrap();
        let key_id = key_id.to_string();
        async move {
            let mut b = http
                .request(method, &url)
                .header("X-API-Key", key_id)
                .header("X-Timestamp", ts.to_string())
                .header("X-Signature", sig);
            if !body.is_empty() {
                b = b.header("Content-Type", "application/json").body(body);
            }
            b.send().await.unwrap()
        }
    };

    // 1. Public ops endpoints: /health, /openapi.json, /metrics
    let client = SigwardClient::new(ClientConfig::new(&base_url, "gw-key", "gw-secret")).unwrap();
    let health = client.health().await.unwrap();
    assert_eq!(health.status, "ok");
    assert!(health.database.healthy);
    assert!(health.signer.healthy);

    let openapi: serde_json::Value = http
        .get(format!("{base_url}/openapi.json"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(openapi["openapi"], "3.1.0");
    assert!(openapi["paths"]["/v1/withdrawals"].is_object());
    assert!(openapi["paths"]["/v1/admin/rules"].is_object());

    // 2. Admin CRUD: create policy rules (AutoApprove <= 1.0 ETH, RequireApproval(1) > 1.0 ETH)
    let auto_rule: ApprovalRuleDto = send_signed(
        reqwest::Method::POST,
        "/v1/admin/rules",
        serde_json::to_vec(&CreateApprovalRuleRequest {
            name: "auto-eth-small".to_string(),
            description: Some("Auto approve small ETH".to_string()),
            priority: 10,
            is_active: true,
            conditions: RuleConditions {
                chains: vec![ChainId::Ethereum],
                max_amount: Some(Decimal::from_str("1.0").unwrap()),
                ..Default::default()
            },
            action: RuleAction::AutoApprove,
            required_approvals: 0,
            approver_key_ids: None,
            approver_role: None,
            auto_approve_delay_seconds: None,
        })
        .unwrap(),
        "op-key",
        b"op-secret",
    )
    .await
    .json()
    .await
    .unwrap();
    assert_eq!(auto_rule.name, "auto-eth-small");

    let approval_rule: ApprovalRuleDto = send_signed(
        reqwest::Method::POST,
        "/v1/admin/rules",
        serde_json::to_vec(&CreateApprovalRuleRequest {
            name: "manual-eth-large".to_string(),
            description: None,
            priority: 20,
            is_active: true,
            conditions: RuleConditions {
                chains: vec![ChainId::Ethereum],
                min_amount: Some(Decimal::from_str("1.000001").unwrap()),
                ..Default::default()
            },
            action: RuleAction::RequireApproval,
            required_approvals: 1,
            approver_key_ids: Some(vec!["approver-1".to_string()]),
            approver_role: None,
            auto_approve_delay_seconds: None,
        })
        .unwrap(),
        "op-key",
        b"op-secret",
    )
    .await
    .json()
    .await
    .unwrap();

    // Update rule via PUT /v1/admin/rules/{id}
    let updated_rule: ApprovalRuleDto = send_signed(
        reqwest::Method::PUT,
        &format!("/v1/admin/rules/{}", approval_rule.id),
        serde_json::to_vec(&CreateApprovalRuleRequest {
            name: "manual-eth-large".to_string(),
            description: Some("Updated description".to_string()),
            priority: 25,
            is_active: true,
            conditions: RuleConditions {
                chains: vec![ChainId::Ethereum],
                min_amount: Some(Decimal::from_str("1.000001").unwrap()),
                ..Default::default()
            },
            action: RuleAction::RequireApproval,
            required_approvals: 1,
            approver_key_ids: Some(vec!["approver-1".to_string()]),
            approver_role: None,
            auto_approve_delay_seconds: None,
        })
        .unwrap(),
        "op-key",
        b"op-secret",
    )
    .await
    .json()
    .await
    .unwrap();
    assert_eq!(updated_rule.priority, 25);

    // Address list CRUD: blacklist an address and verify withdrawal gets blocked with 403!
    let bl_entry: AddressListEntryDto = send_signed(
        reqwest::Method::POST,
        "/v1/admin/address-lists",
        serde_json::to_vec(&CreateAddressListEntryRequest {
            list_kind: AddressListKind::Blacklist,
            chain: ChainId::Ethereum,
            address: "0x000000000000000000000000000000000000bAd0".to_string(),
            label: Some("sanctioned".to_string()),
            reason: Some("OFAC".to_string()),
            source: Some("compliance".to_string()),
        })
        .unwrap(),
        "op-key",
        b"op-secret",
    )
    .await
    .json()
    .await
    .unwrap();
    assert_eq!(bl_entry.list_kind, AddressListKind::Blacklist);

    // Webhook CRUD
    let hook: WebhookEndpointDto = send_signed(
        reqwest::Method::POST,
        "/v1/admin/webhooks",
        serde_json::to_vec(&CreateWebhookEndpointRequest {
            name: "gateway-hook".to_string(),
            url: "https://gateway.internal/webhooks/sigward".to_string(),
            secret: "whsec_12345".to_string(),
            sig_alg: SignatureAlgorithm::HmacSha256,
            events: vec![
                "deposit.confirmed".to_string(),
                "withdrawal.completed".to_string(),
            ],
        })
        .unwrap(),
        "op-key",
        b"op-secret",
    )
    .await
    .json()
    .await
    .unwrap();
    let del_hook = send_signed(
        reqwest::Method::DELETE,
        &format!("/v1/admin/webhooks/{}", hook.id),
        Vec::new(),
        "op-key",
        b"op-secret",
    )
    .await;
    assert_eq!(del_hook.status(), reqwest::StatusCode::NO_CONTENT);

    // 3. SigwardClient canonical `/v1/*` round-trip!
    let eth_addr = client
        .allocate_address(&CreateDepositAddressRequest {
            asset_id: "ETH".to_string(),
            chain: Some(ChainId::Ethereum),
            account_id: None,
            external_user_id: Some("player-1".to_string()),
            callback_url: None,
            label: None,
        })
        .await
        .unwrap();
    assert_eq!(eth_addr.address_strategy, AddressStrategy::UniqueDerived);
    assert!(eth_addr.address.starts_with("0x"));

    let xrp_addr = client
        .allocate_address(&CreateDepositAddressRequest {
            asset_id: "XRP".to_string(),
            chain: Some(ChainId::Xrpl),
            account_id: None,
            external_user_id: Some("player-1".to_string()),
            callback_url: None,
            label: None,
        })
        .await
        .unwrap();
    assert_eq!(
        xrp_addr.address_strategy,
        AddressStrategy::SharedOmnibusWithTag
    );
    assert_eq!(xrp_addr.memo_tag.as_deref(), Some("100000"));

    let fee = client
        .estimate_fee(&EstimateFeeRequest {
            asset_id: "ETH".to_string(),
            chain: Some(ChainId::Ethereum),
            to_address: "0x000000000000000000000000000000000000dEaD".to_string(),
            amount: Decimal::from_str("0.2").unwrap(),
            fee_level: FeeLevel::Standard,
        })
        .await
        .unwrap();
    assert_eq!(fee.estimated_fee, Decimal::from_str("0.0002").unwrap());

    let bal = client
        .get_balance("ETH", Some(ChainId::Ethereum))
        .await
        .unwrap();
    assert_eq!(bal.total_confirmed, Decimal::from_str("50.0").unwrap());
    assert_eq!(bal.available, Decimal::from_str("50.0").unwrap());

    // Blocked withdrawal -> TransactionBlocked (HTTP 403)
    let blocked_err = client
        .create_withdrawal(
            &CreateWithdrawalRequest {
                external_id: None,
                idempotency_key: None,
                source_account_id: None,
                asset_id: "ETH".to_string(),
                chain: Some(ChainId::Ethereum),
                to_address: "0x000000000000000000000000000000000000bad0".to_string(),
                memo_tag: None,
                amount: Decimal::from_str("0.1").unwrap(),
                fee_level: FeeLevel::Standard,
                callback_url: None,
                note: None,
                metadata: None,
            },
            Some("idem-blocked"),
        )
        .await
        .unwrap_err();
    assert_eq!(blocked_err.code(), ErrorCode::TransactionBlocked);

    // Auto-approved withdrawal with Idempotency-Key header -> Confirming
    let auto_wdr = client
        .create_withdrawal(
            &CreateWithdrawalRequest {
                external_id: Some("gw-wdr-1".to_string()),
                idempotency_key: None,
                source_account_id: None,
                asset_id: "ETH".to_string(),
                chain: Some(ChainId::Ethereum),
                to_address: "0x000000000000000000000000000000000000dEaD".to_string(),
                memo_tag: None,
                amount: Decimal::from_str("0.25").unwrap(),
                fee_level: FeeLevel::Standard,
                callback_url: None,
                note: None,
                metadata: None,
            },
            Some("idem-auto-1"),
        )
        .await
        .unwrap();
    assert_eq!(auto_wdr.status, TransactionStatus::Confirming);
    assert!(auto_wdr.tx_hash.is_some());

    // Idempotent replay returns exact same ID
    let auto_wdr_replay = client
        .create_withdrawal(
            &CreateWithdrawalRequest {
                external_id: Some("gw-wdr-1".to_string()),
                idempotency_key: None,
                source_account_id: None,
                asset_id: "ETH".to_string(),
                chain: Some(ChainId::Ethereum),
                to_address: "0x000000000000000000000000000000000000dEaD".to_string(),
                memo_tag: None,
                amount: Decimal::from_str("0.25").unwrap(),
                fee_level: FeeLevel::Standard,
                callback_url: None,
                note: None,
                metadata: None,
            },
            Some("idem-auto-1"),
        )
        .await
        .unwrap();
    assert_eq!(auto_wdr_replay.id, auto_wdr.id);

    // Get transaction via client
    let fetched_tx = client
        .get_transaction(&auto_wdr.id.to_string())
        .await
        .unwrap();
    assert_eq!(fetched_tx.id, auto_wdr.id);
    assert_eq!(fetched_tx.tx_hash, auto_wdr.tx_hash);

    // 4. Pending approval withdrawal -> approved by `approver-1` (identity strictly from auth) -> auto-broadcast!
    let large_wdr = client
        .create_withdrawal(
            &CreateWithdrawalRequest {
                external_id: Some("gw-wdr-large".to_string()),
                idempotency_key: None,
                source_account_id: None,
                asset_id: "ETH".to_string(),
                chain: Some(ChainId::Ethereum),
                to_address: "0x000000000000000000000000000000000000dEaD".to_string(),
                memo_tag: None,
                amount: Decimal::from_str("4.5").unwrap(),
                fee_level: FeeLevel::Priority,
                callback_url: None,
                note: None,
                metadata: None,
            },
            Some("idem-large-e2e"),
        )
        .await
        .unwrap();
    assert_eq!(large_wdr.status, TransactionStatus::PendingApproval);
    assert!(large_wdr.requires_approval);

    let pending: Vec<PendingApprovalItem> = send_signed(
        reqwest::Method::GET,
        "/v1/admin/approvals/pending",
        Vec::new(),
        "approver-1",
        b"approver-secret",
    )
    .await
    .json()
    .await
    .unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].transaction.id, large_wdr.id);

    let approve_res: ApprovalActionResult = send_signed(
        reqwest::Method::POST,
        &format!("/v1/admin/approvals/{}/approve", large_wdr.id),
        serde_json::to_vec(&ApproveTransactionRequest {
            reason: Some("verified".to_string()),
            attestation_signature: None,
        })
        .unwrap(),
        "approver-1",
        b"approver-secret",
    )
    .await
    .json()
    .await
    .unwrap();
    assert!(approve_res.quorum_reached);
    assert_eq!(approve_res.approval.approver_key_id, "approver-1");
    assert_eq!(
        approve_res.transaction.status,
        TransactionStatus::Confirming
    );
    assert!(approve_res.transaction.tx_hash.is_some());

    // Reject path via /v1/admin/approvals/{tx_id}/reject
    let rej_wdr = client
        .create_withdrawal(
            &CreateWithdrawalRequest {
                external_id: None,
                idempotency_key: None,
                source_account_id: None,
                asset_id: "ETH".to_string(),
                chain: Some(ChainId::Ethereum),
                to_address: "0x000000000000000000000000000000000000dEaD".to_string(),
                memo_tag: None,
                amount: Decimal::from_str("3.5").unwrap(),
                fee_level: FeeLevel::Standard,
                callback_url: None,
                note: None,
                metadata: None,
            },
            Some("idem-rej-e2e"),
        )
        .await
        .unwrap();
    let rej_res: ApprovalActionResult = send_signed(
        reqwest::Method::POST,
        &format!("/v1/admin/approvals/{}/reject", rej_wdr.id),
        serde_json::to_vec(&RejectTransactionRequest {
            reason: "denied".to_string(),
        })
        .unwrap(),
        "approver-1",
        b"approver-secret",
    )
    .await
    .json()
    .await
    .unwrap();
    assert_eq!(rej_res.transaction.status, TransactionStatus::Rejected);

    // Audit log contains entries
    let audit_logs: Vec<AuditLogDto> = send_signed(
        reqwest::Method::GET,
        "/v1/admin/audit-log?limit=50",
        Vec::new(),
        "op-key",
        b"op-secret",
    )
    .await
    .json()
    .await
    .unwrap();
    assert!(audit_logs.len() >= 5);

    // 5. Thin Fireblocks Compatibility Facade (`/compat/fireblocks/v1/*`)
    let fb_acc: VaultAccountResponse = send_signed(
        reqwest::Method::POST,
        "/compat/fireblocks/v1/vault/accounts",
        serde_json::to_vec(&CreateVaultAccountRequest {
            name: "Player Vault 1".to_string(),
            hidden_on_ui: false,
            customer_ref_id: Some("cust-42".to_string()),
            auto_fuel: true,
        })
        .unwrap(),
        "gw-key",
        b"gw-secret",
    )
    .await
    .json()
    .await
    .unwrap();
    assert_eq!(fb_acc.name, "Player Vault 1");

    let fb_accounts: Vec<VaultAccountResponse> = send_signed(
        reqwest::Method::GET,
        "/compat/fireblocks/v1/vault/accounts",
        Vec::new(),
        "gw-key",
        b"gw-secret",
    )
    .await
    .json()
    .await
    .unwrap();
    assert!(fb_accounts.iter().any(|a| a.id == fb_acc.id));

    let fb_asset: VaultAssetResponse = send_signed(
        reqwest::Method::POST,
        &format!("/compat/fireblocks/v1/vault/accounts/{}/ETH", fb_acc.id),
        Vec::new(),
        "gw-key",
        b"gw-secret",
    )
    .await
    .json()
    .await
    .unwrap();
    assert_eq!(fb_asset.id, "ETH");

    let fb_addr: CreateAddressResponse = send_signed(
        reqwest::Method::POST,
        &format!(
            "/compat/fireblocks/v1/vault/accounts/{}/XRP/addresses",
            fb_acc.id
        ),
        b"{}".to_vec(),
        "gw-key",
        b"gw-secret",
    )
    .await
    .json()
    .await
    .unwrap();
    assert!(fb_addr.address.starts_with('r'));
    assert!(fb_addr.tag.is_some());

    let fb_fee: FbEstimatedFeeResponse = send_signed(
        reqwest::Method::POST,
        "/compat/fireblocks/v1/transactions/estimate_fee",
        serde_json::to_vec(&FbCreateTxRequest {
            asset_id: "ETH".to_string(),
            source: TransferPeerPath {
                peer_type: "VAULT_ACCOUNT".to_string(),
                id: Some(fb_acc.id.clone()),
                one_time_address: None,
            },
            destination: TransferPeerPath {
                peer_type: "ONE_TIME_ADDRESS".to_string(),
                id: None,
                one_time_address: Some(OneTimeAddress {
                    address: "0x000000000000000000000000000000000000dEaD".to_string(),
                    tag: None,
                }),
            },
            amount: Decimal::from_str("0.1").unwrap(),
            fee_level: Some("MEDIUM".to_string()),
            note: None,
            external_tx_id: None,
        })
        .unwrap(),
        "gw-key",
        b"gw-secret",
    )
    .await
    .json()
    .await
    .unwrap();
    assert_eq!(
        fb_fee.medium.network_fee,
        Decimal::from_str("0.0002").unwrap()
    );

    let fb_tx: FbCreateTxResponse = send_signed(
        reqwest::Method::POST,
        "/compat/fireblocks/v1/transactions",
        serde_json::to_vec(&FbCreateTxRequest {
            asset_id: "ETH".to_string(),
            source: TransferPeerPath {
                peer_type: "VAULT_ACCOUNT".to_string(),
                id: Some(fb_acc.id.clone()),
                one_time_address: None,
            },
            destination: TransferPeerPath {
                peer_type: "ONE_TIME_ADDRESS".to_string(),
                id: None,
                one_time_address: Some(OneTimeAddress {
                    address: "0x000000000000000000000000000000000000dEaD".to_string(),
                    tag: None,
                }),
            },
            amount: Decimal::from_str("0.1").unwrap(),
            fee_level: Some("HIGH".to_string()),
            note: Some("fb compat payout".to_string()),
            external_tx_id: Some("fb-ext-99".to_string()),
        })
        .unwrap(),
        "gw-key",
        b"gw-secret",
    )
    .await
    .json()
    .await
    .unwrap();
    assert_eq!(fb_tx.status, FireblocksTxStatus::Confirming);

    let fb_fetched: FbTxResponse = send_signed(
        reqwest::Method::GET,
        &format!("/compat/fireblocks/v1/transactions/{}", fb_tx.id),
        Vec::new(),
        "gw-key",
        b"gw-secret",
    )
    .await
    .json()
    .await
    .unwrap();
    assert_eq!(fb_fetched.id, fb_tx.id);
    assert_eq!(fb_fetched.external_tx_id.as_deref(), Some("fb-ext-99"));

    // 6. Prometheus `/metrics` contains recorded counters
    let metrics_text = http
        .get(format!("{base_url}/metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(metrics_text.contains("sigward_http_requests_total"));
    assert!(metrics_text.contains("sigward_withdrawals_total"));

    server_handle.abort();

    // 7. Verify `enable_fireblocks_compat: false` disables `/compat/fireblocks/*` routes (404)
    let no_fb_cfg = ServerConfig {
        enable_fireblocks_compat: false,
        ..Default::default()
    };
    let app_no_fb = build_router(build_test_app_state(no_fb_cfg).await);
    let now = Utc::now().timestamp();
    let fb_disabled_req = signed_request(
        Method::GET,
        "/compat/fireblocks/v1/vault/accounts",
        Vec::new(),
        "gw-key",
        b"gw-secret",
        now,
    );
    let resp = app_no_fb.oneshot(fb_disabled_req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}
