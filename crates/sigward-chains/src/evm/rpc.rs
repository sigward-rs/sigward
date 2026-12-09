//! Lightweight, typed Ethereum / BSC JSON-RPC 2.0 client built on `reqwest`.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use alloy::primitives::U256;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};
use sigward_models::{SigwardError, SigwardResult};

use super::abi::{decode_u128_hex, decode_u256_hex, decode_u64_hex};

/// JSON-RPC 2.0 request envelope.
#[derive(Debug, Serialize)]
struct JsonRpcRequest<'a> {
    jsonrpc: &'static str,
    id: u64,
    method: &'a str,
    params: Value,
}

/// JSON-RPC 2.0 error object.
#[derive(Debug, Deserialize)]
struct JsonRpcError {
    code: i64,
    message: String,
    #[serde(default)]
    data: Option<Value>,
}

/// JSON-RPC 2.0 response envelope.
#[derive(Debug, Deserialize)]
struct JsonRpcResponse<T> {
    #[serde(default)]
    result: Option<T>,
    #[serde(default)]
    error: Option<JsonRpcError>,
}

/// Response payload from `eth_feeHistory`.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RpcFeeHistory {
    pub oldest_block: String,
    #[serde(default)]
    pub base_fee_per_gas: Vec<String>,
    #[serde(default)]
    pub reward: Option<Vec<Vec<String>>>,
}

/// Transaction object inside `eth_getBlockByNumber(..., true)` or `eth_getTransactionByHash`.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RpcTransaction {
    pub hash: String,
    #[serde(default)]
    pub from: Option<String>,
    #[serde(default)]
    pub to: Option<String>,
    #[serde(default)]
    pub value: Option<String>,
    #[serde(default)]
    pub block_number: Option<String>,
    #[serde(default)]
    pub block_hash: Option<String>,
    #[serde(default)]
    pub transaction_index: Option<String>,
}

/// Block object returned by `eth_getBlockByNumber(..., true)`.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RpcBlock {
    pub number: Option<String>,
    pub hash: Option<String>,
    #[serde(default)]
    pub transactions: Vec<RpcTransaction>,
}

/// Transaction receipt returned by `eth_getTransactionReceipt`.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RpcTransactionReceipt {
    pub transaction_hash: String,
    pub block_number: String,
    pub block_hash: String,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub gas_used: Option<String>,
    #[serde(default)]
    pub effective_gas_price: Option<String>,
}

/// Event log returned by `eth_getLogs`.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RpcLog {
    pub address: String,
    #[serde(default)]
    pub topics: Vec<String>,
    pub data: String,
    #[serde(default)]
    pub block_number: Option<String>,
    #[serde(default)]
    pub block_hash: Option<String>,
    #[serde(default)]
    pub transaction_hash: Option<String>,
    #[serde(default)]
    pub log_index: Option<String>,
    #[serde(default)]
    pub removed: Option<bool>,
}

/// Filter parameter for `eth_getLogs`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RpcLogFilter {
    pub from_block: String,
    pub to_block: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub address: Vec<String>,
    pub topics: Vec<Value>,
}

/// Asynchronous EVM JSON-RPC 2.0 client.
#[derive(Debug)]
pub struct EvmRpcClient {
    rpc_url: String,
    http: reqwest::Client,
    next_id: AtomicU64,
}

impl EvmRpcClient {
    /// Creates a new JSON-RPC client targeting `rpc_url`.
    pub fn new(rpc_url: impl Into<String>, timeout_secs: u64) -> SigwardResult<Self> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(timeout_secs.max(1)))
            .build()
            .map_err(|e| {
                SigwardError::Configuration(format!("failed to build EVM HTTP client: {e}"))
            })?;
        Ok(Self {
            rpc_url: rpc_url.into(),
            http,
            next_id: AtomicU64::new(1),
        })
    }

    pub fn rpc_url(&self) -> &str {
        &self.rpc_url
    }

    /// Executes a raw JSON-RPC call and deserializes the `result` field.
    pub async fn call<T: DeserializeOwned>(&self, method: &str, params: Value) -> SigwardResult<T> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let payload = JsonRpcRequest {
            jsonrpc: "2.0",
            id,
            method,
            params,
        };

        let response = self
            .http
            .post(&self.rpc_url)
            .json(&payload)
            .send()
            .await
            .map_err(|e| SigwardError::Rpc(format!("EVM RPC {method} transport error: {e}")))?;

        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            return Err(SigwardError::Rpc(format!(
                "EVM RPC {method} returned HTTP {status}: {body}"
            )));
        }

        let rpc_resp: JsonRpcResponse<Value> = response
            .json()
            .await
            .map_err(|e| SigwardError::Rpc(format!("EVM RPC {method} invalid JSON: {e}")))?;

        if let Some(err) = rpc_resp.error {
            let extra = err
                .data
                .map(|d| format!(" (data: {d})"))
                .unwrap_or_default();
            return Err(SigwardError::Rpc(format!(
                "EVM RPC {method} error {}: {}{extra}",
                err.code, err.message
            )));
        }

        let result_val = rpc_resp.result.unwrap_or(Value::Null);
        serde_json::from_value(result_val)
            .map_err(|e| SigwardError::Rpc(format!("EVM RPC {method} result decode error: {e}")))
    }

    /// `eth_blockNumber` -> latest block height.
    pub async fn eth_block_number(&self) -> SigwardResult<u64> {
        let hex: String = self.call("eth_blockNumber", json!([])).await?;
        decode_u64_hex(&hex)
    }

    /// `eth_chainId` -> EIP-155 chain ID.
    pub async fn eth_chain_id(&self) -> SigwardResult<u64> {
        let hex: String = self.call("eth_chainId", json!([])).await?;
        decode_u64_hex(&hex)
    }

    /// `eth_getBalance` -> native balance in wei.
    pub async fn eth_get_balance(&self, address: &str, block_tag: &str) -> SigwardResult<U256> {
        let hex: String = self
            .call("eth_getBalance", json!([address, block_tag]))
            .await?;
        decode_u256_hex(&hex)
    }

    /// `eth_call` -> hex-encoded ABI return bytes.
    pub async fn eth_call(
        &self,
        to: &str,
        data_hex: &str,
        block_tag: &str,
    ) -> SigwardResult<String> {
        self.call(
            "eth_call",
            json!([
                {
                    "to": to,
                    "data": data_hex,
                },
                block_tag
            ]),
        )
        .await
    }

    /// `eth_gasPrice` -> legacy gas price in wei.
    pub async fn eth_gas_price(&self) -> SigwardResult<u128> {
        let hex: String = self.call("eth_gasPrice", json!([])).await?;
        decode_u128_hex(&hex)
    }

    /// `eth_feeHistory` -> EIP-1559 base fee & priority fee reward percentiles.
    pub async fn eth_fee_history(
        &self,
        block_count: u64,
        newest_block: &str,
        reward_percentiles: &[f64],
    ) -> SigwardResult<RpcFeeHistory> {
        let count_hex = format!("0x{block_count:x}");
        self.call(
            "eth_feeHistory",
            json!([count_hex, newest_block, reward_percentiles]),
        )
        .await
    }

    /// `eth_estimateGas` -> estimated gas limit.
    pub async fn eth_estimate_gas(
        &self,
        from: Option<&str>,
        to: &str,
        value_wei: Option<u128>,
        data_hex: Option<&str>,
    ) -> SigwardResult<u64> {
        let mut tx_obj = serde_json::Map::new();
        if let Some(f) = from {
            tx_obj.insert("from".to_string(), Value::String(f.to_string()));
        }
        tx_obj.insert("to".to_string(), Value::String(to.to_string()));
        if let Some(val) = value_wei {
            tx_obj.insert("value".to_string(), Value::String(format!("0x{val:x}")));
        }
        if let Some(data) = data_hex {
            tx_obj.insert("data".to_string(), Value::String(data.to_string()));
        }
        let hex: String = self
            .call("eth_estimateGas", json!([Value::Object(tx_obj)]))
            .await?;
        decode_u64_hex(&hex)
    }

    /// `eth_getTransactionCount` -> account nonce.
    pub async fn eth_get_transaction_count(
        &self,
        address: &str,
        block_tag: &str,
    ) -> SigwardResult<u64> {
        let hex: String = self
            .call("eth_getTransactionCount", json!([address, block_tag]))
            .await?;
        decode_u64_hex(&hex)
    }

    /// `eth_sendRawTransaction` -> broadcast signed tx hex and return tx hash.
    pub async fn eth_send_raw_transaction(&self, raw_tx_hex: &str) -> SigwardResult<String> {
        self.call("eth_sendRawTransaction", json!([raw_tx_hex]))
            .await
            .map_err(|e| SigwardError::BroadcastFailed(e.to_string()))
    }

    /// `eth_getTransactionReceipt` -> optional receipt if mined.
    pub async fn eth_get_transaction_receipt(
        &self,
        tx_hash: &str,
    ) -> SigwardResult<Option<RpcTransactionReceipt>> {
        self.call("eth_getTransactionReceipt", json!([tx_hash]))
            .await
    }

    /// `eth_getTransactionByHash` -> optional transaction (mempool or mined).
    pub async fn eth_get_transaction_by_hash(
        &self,
        tx_hash: &str,
    ) -> SigwardResult<Option<RpcTransaction>> {
        self.call("eth_getTransactionByHash", json!([tx_hash]))
            .await
    }

    /// `eth_getBlockByNumber` -> optional block with full transaction objects.
    pub async fn eth_get_block_by_number(
        &self,
        block_number: u64,
        full_transactions: bool,
    ) -> SigwardResult<Option<RpcBlock>> {
        let block_hex = format!("0x{block_number:x}");
        self.call(
            "eth_getBlockByNumber",
            json!([block_hex, full_transactions]),
        )
        .await
    }

    /// `eth_getLogs` -> matching event logs.
    pub async fn eth_get_logs(&self, filter: &RpcLogFilter) -> SigwardResult<Vec<RpcLog>> {
        self.call("eth_getLogs", json!([filter])).await
    }
}
