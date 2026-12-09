//! Lightweight typed Solana JSON-RPC 2.0 client built on `reqwest`.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use reqwest::Client;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sigward_models::{SigwardError, SigwardResult};

/// Configuration for [`SolanaRpcClient`].
#[derive(Debug, Clone)]
pub struct SolanaRpcConfig {
    pub rpc_url: String,
    pub timeout: Duration,
    pub api_key_header: Option<(String, String)>,
}

impl SolanaRpcConfig {
    pub fn new(rpc_url: impl Into<String>) -> Self {
        Self {
            rpc_url: rpc_url.into(),
            timeout: Duration::from_secs(30),
            api_key_header: None,
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.api_key_header = Some((name.into(), value.into()));
        self
    }
}

/// Typed Solana JSON-RPC 2.0 HTTP client.
#[derive(Debug)]
pub struct SolanaRpcClient {
    http: Client,
    config: SolanaRpcConfig,
    next_id: AtomicU64,
}

impl SolanaRpcClient {
    pub fn new(config: SolanaRpcConfig) -> SigwardResult<Self> {
        let http = Client::builder()
            .timeout(config.timeout)
            .build()
            .map_err(|e| {
                SigwardError::Configuration(format!("failed to build HTTP client: {e}"))
            })?;

        Ok(Self {
            http,
            config,
            next_id: AtomicU64::new(1),
        })
    }

    pub fn rpc_url(&self) -> &str {
        &self.config.rpc_url
    }

    /// Executes a raw JSON-RPC 2.0 request and deserializes its `result` field.
    pub async fn call<T: DeserializeOwned>(&self, method: &str, params: Value) -> SigwardResult<T> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let payload = JsonRpcRequest {
            jsonrpc: "2.0",
            id,
            method,
            params,
        };

        let mut req = self.http.post(&self.config.rpc_url).json(&payload);
        if let Some((header_name, header_val)) = &self.config.api_key_header {
            req = req.header(header_name, header_val);
        }

        let resp = req.send().await.map_err(|e| {
            SigwardError::Rpc(format!("Solana RPC '{method}' transport error: {e}"))
        })?;

        let status = resp.status();
        if status.as_u16() == 429 {
            return Err(SigwardError::RateLimited(format!(
                "Solana RPC '{method}' rate limited (HTTP 429)"
            )));
        }
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(SigwardError::Rpc(format!(
                "Solana RPC '{method}' HTTP {status}: {body}"
            )));
        }

        let envelope: JsonRpcResponse<T> = resp.json().await.map_err(|e| {
            SigwardError::Rpc(format!("Solana RPC '{method}' invalid JSON response: {e}"))
        })?;

        if let Some(err) = envelope.error {
            return Err(SigwardError::Rpc(format!(
                "Solana RPC '{method}' error {}: {}",
                err.code, err.message
            )));
        }

        envelope.result.ok_or_else(|| {
            SigwardError::Rpc(format!(
                "Solana RPC '{method}' returned neither result nor error"
            ))
        })
    }

    /// Calls `getBalance` and returns lamports.
    pub async fn get_balance(&self, pubkey: &str, commitment: &str) -> SigwardResult<u64> {
        let res: RpcContextValue<u64> = self
            .call("getBalance", json!([pubkey, { "commitment": commitment }]))
            .await?;
        Ok(res.value)
    }

    /// Calls `getTokenAccountsByOwner` filtered by `mint` using `jsonParsed` encoding.
    pub async fn get_token_accounts_by_owner(
        &self,
        owner: &str,
        mint: &str,
        commitment: &str,
    ) -> SigwardResult<Vec<TokenAccountEntry>> {
        let res: RpcContextValue<Vec<TokenAccountEntry>> = self
            .call(
                "getTokenAccountsByOwner",
                json!([
                    owner,
                    { "mint": mint },
                    { "encoding": "jsonParsed", "commitment": commitment }
                ]),
            )
            .await?;
        Ok(res.value)
    }

    /// Calls `getRecentPrioritizationFees` for the supplied writable account addresses.
    pub async fn get_recent_prioritization_fees(
        &self,
        addresses: &[String],
    ) -> SigwardResult<Vec<PrioritizationFeeEntry>> {
        let params = if addresses.is_empty() {
            json!([])
        } else {
            json!([addresses])
        };
        self.call("getRecentPrioritizationFees", params).await
    }

    /// Calls `getLatestBlockhash` and returns the blockhash and last valid block height.
    pub async fn get_latest_blockhash(&self, commitment: &str) -> SigwardResult<LatestBlockhash> {
        let res: RpcContextValue<LatestBlockhash> = self
            .call("getLatestBlockhash", json!([{ "commitment": commitment }]))
            .await?;
        Ok(res.value)
    }

    /// Calls `sendTransaction` with base64 encoding.
    pub async fn send_transaction(
        &self,
        signed_tx_base64: &str,
        skip_preflight: bool,
        preflight_commitment: &str,
    ) -> SigwardResult<String> {
        self.call(
            "sendTransaction",
            json!([
                signed_tx_base64,
                {
                    "encoding": "base64",
                    "skipPreflight": skip_preflight,
                    "preflightCommitment": preflight_commitment
                }
            ]),
        )
        .await
        .map_err(|e| match e {
            SigwardError::Rpc(msg) => SigwardError::BroadcastFailed(msg),
            other => other,
        })
    }

    /// Calls `getSignatureStatuses` with `searchTransactionHistory`.
    pub async fn get_signature_statuses(
        &self,
        signatures: &[String],
        search_transaction_history: bool,
    ) -> SigwardResult<Vec<Option<SignatureStatusEntry>>> {
        let res: RpcContextValue<Vec<Option<SignatureStatusEntry>>> = self
            .call(
                "getSignatureStatuses",
                json!([
                    signatures,
                    { "searchTransactionHistory": search_transaction_history }
                ]),
            )
            .await?;
        Ok(res.value)
    }

    /// Calls `getSlot` for the requested commitment.
    pub async fn get_slot(&self, commitment: &str) -> SigwardResult<u64> {
        self.call("getSlot", json!([{ "commitment": commitment }]))
            .await
    }

    /// Calls `getSignaturesForAddress` for deposit scanning.
    pub async fn get_signatures_for_address(
        &self,
        address: &str,
        limit: usize,
        before: Option<&str>,
        until: Option<&str>,
        commitment: &str,
    ) -> SigwardResult<Vec<SignatureForAddressEntry>> {
        let mut cfg = serde_json::Map::new();
        cfg.insert("limit".to_string(), json!(limit));
        cfg.insert("commitment".to_string(), json!(commitment));
        if let Some(b) = before {
            cfg.insert("before".to_string(), json!(b));
        }
        if let Some(u) = until {
            cfg.insert("until".to_string(), json!(u));
        }

        self.call(
            "getSignaturesForAddress",
            json!([address, Value::Object(cfg)]),
        )
        .await
    }

    /// Calls `getTransaction` with `jsonParsed` encoding (compatible with legacy & v0 transactions).
    pub async fn get_transaction(
        &self,
        signature: &str,
        commitment: &str,
    ) -> SigwardResult<Option<SolanaTransactionResponse>> {
        self.call(
            "getTransaction",
            json!([
                signature,
                {
                    "encoding": "jsonParsed",
                    "commitment": commitment,
                    "maxSupportedTransactionVersion": 0
                }
            ]),
        )
        .await
    }
}

// ---------------------------------------------------------------------------
// JSON-RPC DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
struct JsonRpcRequest<'a> {
    jsonrpc: &'static str,
    id: u64,
    method: &'a str,
    params: Value,
}

#[derive(Debug, Deserialize)]
struct JsonRpcResponse<T> {
    result: Option<T>,
    error: Option<JsonRpcError>,
}

#[derive(Debug, Deserialize)]
struct JsonRpcError {
    code: i64,
    message: String,
}

#[derive(Debug, Deserialize)]
struct RpcContextValue<T> {
    value: T,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LatestBlockhash {
    pub blockhash: String,
    pub last_valid_block_height: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrioritizationFeeEntry {
    pub slot: u64,
    pub prioritization_fee: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignatureStatusEntry {
    pub slot: u64,
    pub confirmations: Option<u64>,
    pub err: Option<Value>,
    pub confirmation_status: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignatureForAddressEntry {
    pub signature: String,
    pub slot: u64,
    pub err: Option<Value>,
    pub memo: Option<String>,
    pub block_time: Option<i64>,
    pub confirmation_status: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TokenAccountEntry {
    pub pubkey: String,
    pub account: TokenAccountDataWrapper,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TokenAccountDataWrapper {
    pub data: ParsedAccountData,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ParsedAccountData {
    pub parsed: ParsedTokenAccount,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ParsedTokenAccount {
    pub info: ParsedTokenAccountInfo,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ParsedTokenAccountInfo {
    pub mint: String,
    pub owner: String,
    pub token_amount: UiTokenAmount,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UiTokenAmount {
    pub amount: String,
    pub decimals: u8,
    #[serde(default)]
    pub ui_amount_string: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SolanaTransactionResponse {
    pub slot: u64,
    #[serde(default)]
    pub block_time: Option<i64>,
    pub transaction: EncodedTransaction,
    #[serde(default)]
    pub meta: Option<TransactionMeta>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct EncodedTransaction {
    #[serde(default)]
    pub signatures: Vec<String>,
    pub message: EncodedTransactionMessage,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EncodedTransactionMessage {
    #[serde(default)]
    pub account_keys: Vec<AccountKeyEntry>,
    #[serde(default)]
    pub recent_blockhash: Option<String>,
}

/// Supports both `jsonParsed` account key objects (`{"pubkey": "..."}`) and `json` plain strings.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum AccountKeyEntry {
    Plain(String),
    Parsed {
        pubkey: String,
        #[serde(default)]
        signer: bool,
        #[serde(default)]
        writable: bool,
    },
}

impl AccountKeyEntry {
    pub fn pubkey(&self) -> &str {
        match self {
            AccountKeyEntry::Plain(s) => s,
            AccountKeyEntry::Parsed { pubkey, .. } => pubkey,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TransactionMeta {
    #[serde(default)]
    pub err: Option<Value>,
    #[serde(default)]
    pub fee: u64,
    #[serde(default)]
    pub pre_balances: Vec<u64>,
    #[serde(default)]
    pub post_balances: Vec<u64>,
    #[serde(default)]
    pub pre_token_balances: Vec<TokenBalanceEntry>,
    #[serde(default)]
    pub post_token_balances: Vec<TokenBalanceEntry>,
    #[serde(default)]
    pub loaded_addresses: Option<LoadedAddresses>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct LoadedAddresses {
    #[serde(default)]
    pub writable: Vec<String>,
    #[serde(default)]
    pub readonly: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TokenBalanceEntry {
    pub account_index: u32,
    pub mint: String,
    #[serde(default)]
    pub owner: Option<String>,
    pub ui_token_amount: UiTokenAmount,
}
