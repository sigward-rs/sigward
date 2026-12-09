//! TRON FullNode / TronGrid HTTP API client and typed RPC models.

use std::time::Duration;

use reqwest::header::{HeaderMap, HeaderValue, CONTENT_TYPE};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sigward_models::{ChainId, NetworkMode, SigwardError, SigwardResult};

use super::address::decode_tron_message;

/// Default TRC-20 `fee_limit` floor in sun (15 TRX).
pub const DEFAULT_MIN_TRC20_FEE_LIMIT_SUN: u64 = 15_000_000;

/// Default TRC-20 `fee_limit` ceiling in sun (150 TRX).
pub const DEFAULT_MAX_TRC20_FEE_LIMIT_SUN: u64 = 150_000_000;

/// Default bounded block chunk size per `ChainMonitor::poll_deposits` invocation.
pub const DEFAULT_MAX_BLOCKS_PER_POLL: u64 = 50;

/// Default HTTP request timeout in seconds.
pub const DEFAULT_REQUEST_TIMEOUT_SECS: u64 = 30;

/// Configuration for [`super::TronAdapter`], [`super::TronMonitor`], and [`TronClient`].
#[derive(Debug, Clone)]
pub struct TronConfig {
    /// Base URL for Tron FullNode or TronGrid (e.g. `https://api.trongrid.io`).
    pub rpc_url: String,
    /// Optional TronGrid API key sent via `TRON-PRO-API-KEY` header.
    pub api_key: Option<String>,
    /// Operating network mode (`mainnet` or `testnet`).
    pub network: NetworkMode,
    /// HTTP timeout for RPC calls.
    pub request_timeout_secs: u64,
    /// Confirmations required before reporting `OnChainTxState::Confirmed`.
    pub required_confirmations: u32,
    /// Minimum `fee_limit` (in sun) attached to TRC-20 `triggersmartcontract` calls.
    pub min_trc20_fee_limit_sun: u64,
    /// Maximum `fee_limit` (in sun) cap for TRC-20 `triggersmartcontract` calls.
    pub max_trc20_fee_limit_sun: u64,
    /// Maximum number of blocks scanned in a single monitor poll iteration.
    pub max_blocks_per_poll: u64,
}

impl TronConfig {
    /// Creates a new [`TronConfig`] with sensible mainnet/testnet defaults.
    pub fn new(rpc_url: impl Into<String>, network: NetworkMode) -> Self {
        let required_confirmations = match network {
            NetworkMode::Mainnet => ChainId::Tron.default_required_confirmations(),
            NetworkMode::Testnet => 1,
        };
        Self {
            rpc_url: rpc_url.into(),
            api_key: None,
            network,
            request_timeout_secs: DEFAULT_REQUEST_TIMEOUT_SECS,
            required_confirmations,
            min_trc20_fee_limit_sun: DEFAULT_MIN_TRC20_FEE_LIMIT_SUN,
            max_trc20_fee_limit_sun: DEFAULT_MAX_TRC20_FEE_LIMIT_SUN,
            max_blocks_per_poll: DEFAULT_MAX_BLOCKS_PER_POLL,
        }
    }

    pub fn with_api_key(mut self, api_key: impl Into<String>) -> Self {
        let key = api_key.into();
        self.api_key = if key.trim().is_empty() {
            None
        } else {
            Some(key)
        };
        self
    }

    pub fn with_required_confirmations(mut self, confirmations: u32) -> Self {
        self.required_confirmations = confirmations;
        self
    }

    pub fn with_max_blocks_per_poll(mut self, max_blocks: u64) -> Self {
        self.max_blocks_per_poll = max_blocks.max(1);
        self
    }

    pub fn with_fee_limit_bounds(mut self, min_sun: u64, max_sun: u64) -> Self {
        self.min_trc20_fee_limit_sun = min_sun;
        self.max_trc20_fee_limit_sun = max_sun.max(min_sun);
        self
    }
}

/// Canonical unsigned TRON transaction JSON payload shared with `sigward-signer`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TronUnsignedTxPayload {
    #[serde(rename = "txID")]
    pub tx_id: String,
    pub raw_data: serde_json::Value,
    pub raw_data_hex: String,
}

/// Low-level HTTP client for Tron FullNode / TronGrid `/wallet/*` endpoints.
#[derive(Debug, Clone)]
pub struct TronClient {
    http: reqwest::Client,
    base_url: String,
}

impl TronClient {
    /// Builds a [`TronClient`] from [`TronConfig`].
    pub fn new(config: &TronConfig) -> SigwardResult<Self> {
        let base_url = config.rpc_url.trim_end_matches('/').to_string();
        if base_url.is_empty() {
            return Err(SigwardError::Configuration(
                "TRON rpc_url cannot be empty".to_string(),
            ));
        }

        let mut default_headers = HeaderMap::new();
        default_headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));

        if let Some(ref api_key) = config.api_key {
            let value = HeaderValue::from_str(api_key.trim()).map_err(|e| {
                SigwardError::Configuration(format!("invalid TRON-PRO-API-KEY header value: {e}"))
            })?;
            default_headers.insert("TRON-PRO-API-KEY", value);
        }

        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(config.request_timeout_secs.max(1)))
            .default_headers(default_headers)
            .build()
            .map_err(|e| {
                SigwardError::Configuration(format!("failed to build TRON HTTP client: {e}"))
            })?;

        Ok(Self { http, base_url })
    }

    /// Returns the normalized base RPC URL.
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    async fn post_json<Req: Serialize, Resp: DeserializeOwned>(
        &self,
        path: &str,
        body: &Req,
    ) -> SigwardResult<Resp> {
        let url = format!("{}{}", self.base_url, path);
        let resp = self
            .http
            .post(&url)
            .json(body)
            .send()
            .await
            .map_err(|e| SigwardError::Rpc(format!("TRON POST {path} failed: {e}")))?;

        self.parse_response(path, resp).await
    }

    async fn post_empty<Resp: DeserializeOwned>(&self, path: &str) -> SigwardResult<Resp> {
        let url = format!("{}{}", self.base_url, path);
        let resp = self
            .http
            .post(&url)
            .json(&serde_json::json!({}))
            .send()
            .await
            .map_err(|e| SigwardError::Rpc(format!("TRON POST {path} failed: {e}")))?;

        self.parse_response(path, resp).await
    }

    async fn parse_response<Resp: DeserializeOwned>(
        &self,
        path: &str,
        resp: reqwest::Response,
    ) -> SigwardResult<Resp> {
        let status = resp.status();
        let text = resp
            .text()
            .await
            .map_err(|e| SigwardError::Rpc(format!("TRON {path} body read failed: {e}")))?;

        if status.as_u16() == 429 {
            return Err(SigwardError::RateLimited(format!(
                "TRON FullNode rate limited on {path}: {text}"
            )));
        }
        if !status.is_success() {
            return Err(SigwardError::Rpc(format!(
                "TRON {path} returned HTTP {}: {text}",
                status.as_u16()
            )));
        }

        serde_json::from_str(&text).map_err(|e| {
            SigwardError::Rpc(format!("TRON {path} JSON decode failed: {e}; body: {text}"))
        })
    }

    /// `POST /wallet/getaccount` — queries native TRX balance (sun) for a `41...` hex address.
    pub async fn get_account(&self, address_hex41: &str) -> SigwardResult<TronAccountResponse> {
        #[derive(Serialize)]
        struct Req<'a> {
            address: &'a str,
            visible: bool,
        }
        self.post_json(
            "/wallet/getaccount",
            &Req {
                address: address_hex41,
                visible: false,
            },
        )
        .await
    }

    /// `POST /wallet/triggerconstantcontract` — constant call (e.g. TRC-20 `balanceOf` or energy estimate).
    pub async fn trigger_constant_contract(
        &self,
        req: &TriggerConstantContractRequest,
    ) -> SigwardResult<TriggerConstantContractResponse> {
        self.post_json("/wallet/triggerconstantcontract", req).await
    }

    /// `POST /wallet/getchainparameters` — queries network energy and bandwidth prices in sun.
    pub async fn get_chain_parameters(&self) -> SigwardResult<ChainParametersResponse> {
        self.post_empty("/wallet/getchainparameters").await
    }

    /// `POST /wallet/createtransaction` — constructs an unsigned native TRX `TransferContract` tx.
    pub async fn create_transaction(
        &self,
        req: &CreateTransactionRequest,
    ) -> SigwardResult<serde_json::Value> {
        self.post_json("/wallet/createtransaction", req).await
    }

    /// `POST /wallet/triggersmartcontract` — constructs an unsigned TRC-20 `TriggerSmartContract` tx.
    pub async fn trigger_smart_contract(
        &self,
        req: &TriggerSmartContractRequest,
    ) -> SigwardResult<TriggerSmartContractResponse> {
        self.post_json("/wallet/triggersmartcontract", req).await
    }

    /// `POST /wallet/broadcasttransaction` — broadcasts a signed TRON transaction JSON payload.
    pub async fn broadcast_transaction(
        &self,
        signed_tx: &serde_json::Value,
    ) -> SigwardResult<BroadcastTransactionResponse> {
        self.post_json("/wallet/broadcasttransaction", signed_tx)
            .await
    }

    /// `POST /wallet/gettransactionbyid` — fetches a transaction by 64-char hex ID.
    /// Returns `Ok(None)` when the FullNode returns `{}`.
    pub async fn get_transaction_by_id(
        &self,
        tx_id: &str,
    ) -> SigwardResult<Option<TronTransaction>> {
        #[derive(Serialize)]
        struct Req<'a> {
            value: &'a str,
        }
        let raw: serde_json::Value = self
            .post_json("/wallet/gettransactionbyid", &Req { value: tx_id })
            .await?;
        if is_empty_json_object(&raw) {
            return Ok(None);
        }
        let tx: TronTransaction = serde_json::from_value(raw).map_err(|e| {
            SigwardError::Rpc(format!("failed to decode gettransactionbyid response: {e}"))
        })?;
        if tx.tx_id.is_none() && tx.ret.is_empty() && tx.raw_data.is_none() {
            return Ok(None);
        }
        Ok(Some(tx))
    }

    /// `POST /wallet/gettransactioninfobyid` — fetches mined transaction receipt & logs by txID.
    /// Returns `Ok(None)` when not yet indexed or unknown (`{}`).
    pub async fn get_transaction_info_by_id(
        &self,
        tx_id: &str,
    ) -> SigwardResult<Option<TronTransactionInfo>> {
        #[derive(Serialize)]
        struct Req<'a> {
            value: &'a str,
        }
        let raw: serde_json::Value = self
            .post_json("/wallet/gettransactioninfobyid", &Req { value: tx_id })
            .await?;
        if is_empty_json_object(&raw) {
            return Ok(None);
        }
        let info: TronTransactionInfo = serde_json::from_value(raw).map_err(|e| {
            SigwardError::Rpc(format!(
                "failed to decode gettransactioninfobyid response: {e}"
            ))
        })?;
        if info.id.is_none() && info.block_number.is_none() {
            return Ok(None);
        }
        Ok(Some(info))
    }

    /// `POST /wallet/getnowblock` — fetches the latest head block.
    pub async fn get_now_block(&self) -> SigwardResult<TronBlock> {
        self.post_empty("/wallet/getnowblock").await
    }

    /// `POST /wallet/getblockbynum` — fetches a block and its transactions by block height.
    pub async fn get_block_by_num(&self, num: u64) -> SigwardResult<Option<TronBlock>> {
        #[derive(Serialize)]
        struct Req {
            num: u64,
        }
        let raw: serde_json::Value = self
            .post_json("/wallet/getblockbynum", &Req { num })
            .await?;
        if is_empty_json_object(&raw) {
            return Ok(None);
        }
        let block: TronBlock = serde_json::from_value(raw).map_err(|e| {
            SigwardError::Rpc(format!(
                "failed to decode getblockbynum({num}) response: {e}"
            ))
        })?;
        if block.block_header.is_none() && block.block_id.is_none() {
            return Ok(None);
        }
        Ok(Some(block))
    }

    /// `POST /wallet/gettransactioninfobyblocknum` — fetches all transaction receipts and smart-contract
    /// event logs for a given block height.
    pub async fn get_transaction_info_by_block_num(
        &self,
        num: u64,
    ) -> SigwardResult<Vec<TronTransactionInfo>> {
        #[derive(Serialize)]
        struct Req {
            num: u64,
        }
        let raw: serde_json::Value = self
            .post_json("/wallet/gettransactioninfobyblocknum", &Req { num })
            .await?;
        if raw.is_null() || is_empty_json_object(&raw) {
            return Ok(Vec::new());
        }
        serde_json::from_value(raw).map_err(|e| {
            SigwardError::Rpc(format!(
                "failed to decode gettransactioninfobyblocknum({num}) response: {e}"
            ))
        })
    }
}

#[inline]
fn is_empty_json_object(v: &serde_json::Value) -> bool {
    matches!(v, serde_json::Value::Object(map) if map.is_empty())
}

// ---------------------------------------------------------------------------
// Tron FullNode HTTP API DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Deserialize)]
pub struct TronAccountResponse {
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub balance: Option<u64>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ChainParametersResponse {
    #[serde(rename = "chainParameter", default)]
    pub chain_parameter: Vec<ChainParameterEntry>,
}

impl ChainParametersResponse {
    /// Looks up an integer chain parameter by key name (e.g. `"getEnergyFee"`).
    pub fn get_param(&self, key: &str) -> Option<u64> {
        self.chain_parameter
            .iter()
            .find(|p| p.key == key)
            .and_then(|p| p.value)
            .and_then(|v| u64::try_from(v).ok())
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct ChainParameterEntry {
    pub key: String,
    #[serde(default)]
    pub value: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TriggerConstantContractRequest {
    pub owner_address: String,
    pub contract_address: String,
    pub function_selector: String,
    pub parameter: String,
    pub visible: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ContractReturn {
    #[serde(default)]
    pub result: Option<bool>,
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub message: Option<String>,
}

impl ContractReturn {
    pub fn is_ok(&self) -> bool {
        self.result.unwrap_or(false)
    }

    pub fn format_error(&self) -> String {
        let code = self.code.as_deref().unwrap_or("UNKNOWN");
        match self.message.as_deref() {
            Some(msg) if !msg.trim().is_empty() => {
                format!("{code}: {}", decode_tron_message(msg))
            }
            _ => code.to_string(),
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct TriggerConstantContractResponse {
    #[serde(default)]
    pub result: Option<ContractReturn>,
    #[serde(default)]
    pub energy_used: Option<u64>,
    #[serde(default)]
    pub energy_penalty: Option<u64>,
    #[serde(default)]
    pub constant_result: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CreateTransactionRequest {
    pub owner_address: String,
    pub to_address: String,
    pub amount: u64,
    pub visible: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct TriggerSmartContractRequest {
    pub owner_address: String,
    pub contract_address: String,
    pub function_selector: String,
    pub parameter: String,
    pub fee_limit: u64,
    pub call_value: u64,
    pub visible: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct TriggerSmartContractResponse {
    #[serde(default)]
    pub result: Option<ContractReturn>,
    #[serde(default)]
    pub transaction: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct BroadcastTransactionResponse {
    #[serde(default)]
    pub result: Option<bool>,
    #[serde(default)]
    pub txid: Option<String>,
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub message: Option<String>,
}

impl BroadcastTransactionResponse {
    pub fn format_error(&self) -> String {
        let code = self.code.as_deref().unwrap_or("BROADCAST_REJECTED");
        match self.message.as_deref() {
            Some(msg) if !msg.trim().is_empty() => {
                format!("{code}: {}", decode_tron_message(msg))
            }
            _ => code.to_string(),
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct TronBlock {
    #[serde(rename = "blockID", default)]
    pub block_id: Option<String>,
    #[serde(default)]
    pub block_header: Option<TronBlockHeader>,
    #[serde(default)]
    pub transactions: Vec<TronTransaction>,
}

impl TronBlock {
    pub fn height(&self) -> Option<u64> {
        self.block_header.as_ref().map(|h| h.raw_data.number)
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct TronBlockHeader {
    pub raw_data: TronBlockHeaderRawData,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct TronBlockHeaderRawData {
    #[serde(default)]
    pub number: u64,
    #[serde(default)]
    pub timestamp: Option<i64>,
    #[serde(rename = "parentHash", default)]
    pub parent_hash: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct TronTransaction {
    #[serde(rename = "txID", default)]
    pub tx_id: Option<String>,
    #[serde(default)]
    pub ret: Vec<TronTxRet>,
    #[serde(default)]
    pub raw_data: Option<TronTxRawData>,
    #[serde(default)]
    pub raw_data_hex: Option<String>,
}

impl TronTransaction {
    /// Returns the first `contractRet` status string if present (e.g. `"SUCCESS"`).
    pub fn contract_ret(&self) -> Option<&str> {
        self.ret.first().and_then(|r| r.contract_ret.as_deref())
    }

    /// Returns `true` strictly when `ret` reports `contractRet == "SUCCESS"`.
    pub fn is_success(&self) -> bool {
        self.contract_ret() == Some("SUCCESS")
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct TronTxRet {
    #[serde(rename = "contractRet", default)]
    pub contract_ret: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct TronTxRawData {
    #[serde(default)]
    pub contract: Vec<TronTxContract>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct TronTxContract {
    #[serde(default)]
    pub parameter: Option<TronContractParameter>,
    #[serde(rename = "type", default)]
    pub contract_type: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct TronContractParameter {
    #[serde(default)]
    pub value: serde_json::Value,
    #[serde(default)]
    pub type_url: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct TronTransactionInfo {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub fee: Option<u64>,
    #[serde(rename = "blockNumber", default)]
    pub block_number: Option<u64>,
    #[serde(rename = "blockTimeStamp", default)]
    pub block_timestamp: Option<i64>,
    #[serde(default)]
    pub result: Option<String>,
    #[serde(rename = "resMessage", default)]
    pub res_message: Option<String>,
    #[serde(default)]
    pub receipt: Option<TronReceipt>,
    #[serde(default)]
    pub log: Vec<TronEventLog>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct TronReceipt {
    #[serde(default)]
    pub result: Option<String>,
    #[serde(default)]
    pub energy_usage: Option<u64>,
    #[serde(default)]
    pub energy_fee: Option<u64>,
    #[serde(default)]
    pub energy_usage_total: Option<u64>,
    #[serde(default)]
    pub net_usage: Option<u64>,
    #[serde(default)]
    pub net_fee: Option<u64>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct TronEventLog {
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub topics: Vec<String>,
    #[serde(default)]
    pub data: String,
}
