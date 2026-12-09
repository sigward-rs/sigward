//! XRPL JSON-RPC HTTP client (`account_info`, `fee`, `ledger_current`, `submit`, `tx`, `account_tx`).

use reqwest::Client;
use serde::{Deserialize, Serialize};
use sigward_models::{SigwardError, SigwardResult};

/// JSON-RPC client for rippled / Clio XRPL HTTP endpoints.
#[derive(Debug, Clone)]
pub struct XrplRpcClient {
    http: Client,
    rpc_url: String,
}

#[derive(Debug, Serialize)]
struct XrplRpcRequest<'a> {
    method: &'a str,
    params: [serde_json::Value; 1],
}

#[derive(Debug, Deserialize)]
struct XrplRpcEnvelope {
    result: serde_json::Value,
}

/// Account state returned by `account_info`.
#[derive(Debug, Clone, Deserialize)]
pub struct XrplAccountData {
    #[serde(rename = "Account")]
    pub account: String,
    #[serde(rename = "Balance")]
    pub balance_drops: String,
    #[serde(rename = "Sequence")]
    pub sequence: u32,
    #[serde(rename = "OwnerCount", default)]
    pub owner_count: u32,
    #[serde(rename = "Flags", default)]
    pub flags: u32,
}

#[derive(Debug, Clone, Deserialize)]
pub struct XrplFeeDrops {
    pub minimum_fee: String,
    pub median_fee: String,
    pub open_ledger_fee: String,
    #[serde(default)]
    pub base_fee: Option<String>,
}

/// Fee quote returned by `fee`.
#[derive(Debug, Clone, Deserialize)]
pub struct XrplFeeResult {
    pub drops: XrplFeeDrops,
    #[serde(default)]
    pub current_ledger_size: Option<String>,
    #[serde(default)]
    pub expected_ledger_size: Option<String>,
}

/// Result returned by `submit`.
#[derive(Debug, Clone, Deserialize)]
pub struct XrplSubmitResult {
    pub engine_result: String,
    #[serde(default)]
    pub engine_result_code: Option<i64>,
    #[serde(default)]
    pub engine_result_message: Option<String>,
    #[serde(default)]
    pub tx_json: Option<serde_json::Value>,
    #[serde(default)]
    pub accepted: Option<bool>,
}

/// Transaction metadata from `tx` or `account_tx`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct XrplTxMeta {
    #[serde(rename = "TransactionResult", default)]
    pub transaction_result: Option<String>,
    /// Authoritative delivered amount populated by rippled/Clio (prevents partial-payment spoof).
    #[serde(default)]
    pub delivered_amount: Option<serde_json::Value>,
    #[serde(rename = "DeliveredAmount", default)]
    pub delivered_amount_pascal: Option<serde_json::Value>,
}

impl XrplTxMeta {
    /// Returns the authoritative delivered amount value if present.
    pub fn effective_delivered_amount(&self) -> Option<&serde_json::Value> {
        self.delivered_amount
            .as_ref()
            .or(self.delivered_amount_pascal.as_ref())
    }
}

/// Result returned by `tx`.
#[derive(Debug, Clone, Deserialize)]
pub struct XrplTxResult {
    pub hash: String,
    #[serde(default)]
    pub validated: bool,
    #[serde(default)]
    pub ledger_index: Option<u64>,
    #[serde(rename = "Fee", default)]
    pub fee: Option<String>,
    #[serde(default)]
    pub meta: Option<XrplTxMeta>,
}

/// Individual transaction object inside `account_tx.transactions`.
#[derive(Debug, Clone, Deserialize)]
pub struct XrplAccountTxBody {
    #[serde(rename = "TransactionType", default)]
    pub transaction_type: String,
    #[serde(rename = "Account", default)]
    pub account: String,
    #[serde(rename = "Destination", default)]
    pub destination: Option<String>,
    #[serde(rename = "DestinationTag", default)]
    pub destination_tag: Option<u32>,
    #[serde(rename = "Amount", default)]
    pub amount: Option<serde_json::Value>,
    #[serde(rename = "Fee", default)]
    pub fee: Option<String>,
    #[serde(rename = "Flags", default)]
    pub flags: Option<u32>,
    #[serde(default)]
    pub hash: Option<String>,
    #[serde(default)]
    pub ledger_index: Option<u64>,
    #[serde(default)]
    pub date: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct XrplAccountTxEntry {
    #[serde(default)]
    pub validated: bool,
    #[serde(default)]
    pub hash: Option<String>,
    #[serde(default)]
    pub ledger_index: Option<u64>,
    #[serde(alias = "tx_json")]
    pub tx: XrplAccountTxBody,
    #[serde(default)]
    pub meta: Option<XrplTxMeta>,
}

/// Paginated response returned by `account_tx`.
#[derive(Debug, Clone, Deserialize)]
pub struct XrplAccountTxResult {
    #[serde(default)]
    pub ledger_index_min: Option<u64>,
    #[serde(default)]
    pub ledger_index_max: Option<u64>,
    #[serde(default)]
    pub transactions: Vec<XrplAccountTxEntry>,
    #[serde(default)]
    pub marker: Option<serde_json::Value>,
}

impl XrplRpcClient {
    /// Creates a new XRPL JSON-RPC client pointing at `rpc_url`.
    pub fn new(rpc_url: impl Into<String>) -> Self {
        Self::with_http_client(Client::new(), rpc_url)
    }

    /// Creates a new XRPL JSON-RPC client with a custom `reqwest::Client`.
    pub fn with_http_client(http: Client, rpc_url: impl Into<String>) -> Self {
        Self {
            http,
            rpc_url: rpc_url.into(),
        }
    }

    pub fn rpc_url(&self) -> &str {
        &self.rpc_url
    }

    async fn call_raw(
        &self,
        method: &str,
        params: serde_json::Value,
    ) -> SigwardResult<serde_json::Value> {
        let req_body = XrplRpcRequest {
            method,
            params: [params],
        };
        let resp = self
            .http
            .post(&self.rpc_url)
            .json(&req_body)
            .send()
            .await
            .map_err(|e| SigwardError::Rpc(format!("xrpl {method} HTTP error: {e}")))?;

        let status = resp.status();
        let body = resp
            .text()
            .await
            .map_err(|e| SigwardError::Rpc(format!("xrpl {method} read body failed: {e}")))?;
        if !status.is_success() {
            return Err(SigwardError::Rpc(format!(
                "xrpl {method} HTTP {status}: {body}"
            )));
        }

        let env: XrplRpcEnvelope = serde_json::from_str(&body).map_err(|e| {
            SigwardError::Rpc(format!("xrpl {method} JSON parse failed: {e}: {body}"))
        })?;
        Ok(env.result)
    }

    fn check_result_status(result: &serde_json::Value, method: &str) -> SigwardResult<()> {
        if let Some(err) = result.get("error").and_then(|v| v.as_str()) {
            let msg = result
                .get("error_message")
                .and_then(|v| v.as_str())
                .unwrap_or(err);
            return Err(SigwardError::Rpc(format!(
                "xrpl {method} error ({err}): {msg}"
            )));
        }
        if let Some(status) = result.get("status").and_then(|v| v.as_str()) {
            if status != "success" {
                return Err(SigwardError::Rpc(format!(
                    "xrpl {method} returned non-success status '{status}'"
                )));
            }
        }
        Ok(())
    }

    /// Calls `account_info` on the validated ledger. Returns `Ok(None)` if account is unfunded (`actNotFound`).
    pub async fn account_info(&self, account: &str) -> SigwardResult<Option<XrplAccountData>> {
        let res = self
            .call_raw(
                "account_info",
                serde_json::json!({
                    "account": account,
                    "ledger_index": "validated",
                    "strict": true
                }),
            )
            .await?;

        if res.get("error").and_then(|v| v.as_str()) == Some("actNotFound") {
            return Ok(None);
        }
        Self::check_result_status(&res, "account_info")?;

        let data_val = res.get("account_data").cloned().ok_or_else(|| {
            SigwardError::Rpc("xrpl account_info missing account_data".to_string())
        })?;
        let data: XrplAccountData = serde_json::from_value(data_val)
            .map_err(|e| SigwardError::Rpc(format!("xrpl account_info parse failed: {e}")))?;
        Ok(Some(data))
    }

    /// Calls `fee` to retrieve current network drop fee statistics.
    pub async fn fee(&self) -> SigwardResult<XrplFeeResult> {
        let res = self.call_raw("fee", serde_json::json!({})).await?;
        Self::check_result_status(&res, "fee")?;
        serde_json::from_value(res)
            .map_err(|e| SigwardError::Rpc(format!("xrpl fee parse failed: {e}")))
    }

    /// Calls `ledger_current` and returns the current in-progress ledger index.
    pub async fn ledger_current(&self) -> SigwardResult<u64> {
        let res = self
            .call_raw("ledger_current", serde_json::json!({}))
            .await?;
        Self::check_result_status(&res, "ledger_current")?;
        res.get("ledger_current_index")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| {
                SigwardError::Rpc("xrpl ledger_current missing ledger_current_index".to_string())
            })
    }

    /// Calls `submit` with a hex-encoded signed transaction blob.
    pub async fn submit(&self, tx_blob_hex: &str) -> SigwardResult<XrplSubmitResult> {
        let res = self
            .call_raw("submit", serde_json::json!({ "tx_blob": tx_blob_hex }))
            .await
            .map_err(|e| SigwardError::BroadcastFailed(e.to_string()))?;
        Self::check_result_status(&res, "submit")
            .map_err(|e| SigwardError::BroadcastFailed(e.to_string()))?;
        serde_json::from_value(res)
            .map_err(|e| SigwardError::BroadcastFailed(format!("xrpl submit parse failed: {e}")))
    }

    /// Calls `tx` to fetch transaction status. Returns `Ok(None)` when `txnNotFound`.
    pub async fn tx(&self, tx_hash: &str) -> SigwardResult<Option<XrplTxResult>> {
        let res = self
            .call_raw(
                "tx",
                serde_json::json!({
                    "transaction": tx_hash,
                    "binary": false
                }),
            )
            .await?;
        if res.get("error").and_then(|v| v.as_str()) == Some("txnNotFound") {
            return Ok(None);
        }
        Self::check_result_status(&res, "tx")?;
        let parsed: XrplTxResult = serde_json::from_value(res)
            .map_err(|e| SigwardError::Rpc(format!("xrpl tx parse failed: {e}")))?;
        Ok(Some(parsed))
    }

    /// Calls `account_tx` for an account starting at `ledger_index_min` (use `-1` for open bounds).
    pub async fn account_tx(
        &self,
        account: &str,
        ledger_index_min: i64,
        ledger_index_max: i64,
        limit: u32,
        marker: Option<serde_json::Value>,
    ) -> SigwardResult<XrplAccountTxResult> {
        let mut params = serde_json::json!({
            "account": account,
            "ledger_index_min": ledger_index_min,
            "ledger_index_max": ledger_index_max,
            "limit": limit,
            "forward": true,
            "binary": false
        });
        if let Some(m) = marker {
            params["marker"] = m;
        }

        let res = self.call_raw("account_tx", params).await?;
        if res.get("error").and_then(|v| v.as_str()) == Some("actNotFound") {
            return Ok(XrplAccountTxResult {
                ledger_index_min: None,
                ledger_index_max: None,
                transactions: Vec::new(),
                marker: None,
            });
        }
        Self::check_result_status(&res, "account_tx")?;
        serde_json::from_value(res)
            .map_err(|e| SigwardError::Rpc(format!("xrpl account_tx parse failed: {e}")))
    }
}
