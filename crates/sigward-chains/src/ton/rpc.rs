//! Toncenter v2 HTTP API client.

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use reqwest::Client;
use serde::{Deserialize, Deserializer, Serialize};
use sigward_models::{SigwardError, SigwardResult};

/// HTTP client for the Toncenter v2 REST API (supports optional `X-API-Key`).
#[derive(Debug, Clone)]
pub struct ToncenterClient {
    http: Client,
    base_url: String,
    api_key: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ToncenterEnvelope<T> {
    ok: bool,
    result: Option<T>,
    error: Option<String>,
    code: Option<i64>,
}

/// Wallet metadata returned by Toncenter `getWalletInformation`.
#[derive(Debug, Clone, Deserialize)]
pub struct TonWalletInfo {
    #[serde(default)]
    pub wallet: bool,
    #[serde(default, deserialize_with = "de_opt_u128_flex")]
    pub balance: Option<u128>,
    #[serde(default)]
    pub account_state: Option<String>,
    #[serde(default)]
    pub wallet_type: Option<String>,
    #[serde(default)]
    pub seqno: Option<u32>,
    #[serde(default)]
    pub wallet_id: Option<u32>,
}

/// Fee breakdown returned by Toncenter `estimateFee`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct TonSourceFees {
    #[serde(default, deserialize_with = "de_u128_flex")]
    pub in_fwd_fee: u128,
    #[serde(default, deserialize_with = "de_u128_flex")]
    pub storage_fee: u128,
    #[serde(default, deserialize_with = "de_u128_flex")]
    pub gas_fee: u128,
    #[serde(default, deserialize_with = "de_u128_flex")]
    pub fwd_fee: u128,
}

impl TonSourceFees {
    pub fn total_nanotons(&self) -> u128 {
        self.in_fwd_fee
            .saturating_add(self.storage_fee)
            .saturating_add(self.gas_fee)
            .saturating_add(self.fwd_fee)
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct TonEstimateFeeResult {
    #[serde(default)]
    pub source_fees: TonSourceFees,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TonTransactionId {
    #[serde(deserialize_with = "de_u64_flex")]
    pub lt: u64,
    pub hash: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TonMsgData {
    #[serde(rename = "@type", default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub text: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TonMessage {
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub destination: Option<String>,
    #[serde(default, deserialize_with = "de_u128_flex")]
    pub value: u128,
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default)]
    pub msg_data: Option<TonMsgData>,
}

impl TonMessage {
    /// Extracts a decoded UTF-8 text comment (`memo_tag`), if present.
    pub fn extract_comment(&self) -> Option<String> {
        if let Some(msg) = &self.message {
            let trimmed = msg.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
        if let Some(data) = &self.msg_data {
            if data.kind.as_deref() == Some("msg.dataText") {
                if let Some(b64) = &data.text {
                    if let Ok(raw) = BASE64_STANDARD.decode(b64.trim()) {
                        if let Ok(text) = String::from_utf8(raw) {
                            let trimmed = text.trim();
                            if !trimmed.is_empty() {
                                return Some(trimmed.to_string());
                            }
                        }
                    }
                }
            }
        }
        None
    }
}

/// Transaction item returned by Toncenter `getTransactions`.
#[derive(Debug, Clone, Deserialize)]
pub struct TonTransaction {
    #[serde(default)]
    pub utime: u64,
    pub transaction_id: TonTransactionId,
    #[serde(default, deserialize_with = "de_u128_flex")]
    pub fee: u128,
    #[serde(default)]
    pub in_msg: Option<TonMessage>,
    #[serde(default)]
    pub out_msgs: Vec<TonMessage>,
    #[serde(default)]
    pub mc_seqno: Option<u64>,
    #[serde(default)]
    pub aborted: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TonBlockIdExt {
    pub seqno: u64,
    #[serde(default)]
    pub root_hash: Option<String>,
    #[serde(default)]
    pub file_hash: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TonMasterchainInfo {
    pub last: TonBlockIdExt,
}

#[derive(Debug, Serialize)]
struct EstimateFeePayload<'a> {
    address: &'a str,
    body: &'a str,
    init_code: &'a str,
    init_data: &'a str,
    ignore_chksig: bool,
}

#[derive(Debug, Serialize)]
struct SendBocPayload<'a> {
    boc: &'a str,
}

impl ToncenterClient {
    /// Creates a new Toncenter v2 HTTP client.
    pub fn new(base_url: impl Into<String>, api_key: Option<String>) -> Self {
        Self::with_http_client(Client::new(), base_url, api_key)
    }

    /// Creates a Toncenter client with a preconfigured `reqwest::Client`.
    pub fn with_http_client(
        http: Client,
        base_url: impl Into<String>,
        api_key: Option<String>,
    ) -> Self {
        Self {
            http,
            base_url: base_url.into().trim_end_matches('/').to_string(),
            api_key: api_key.filter(|k| !k.trim().is_empty()),
        }
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    fn apply_auth(&self, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        match &self.api_key {
            Some(key) => req.header("X-API-Key", key),
            None => req,
        }
    }

    async fn decode_envelope<T: for<'de> Deserialize<'de>>(
        &self,
        resp: reqwest::Response,
        endpoint: &str,
    ) -> SigwardResult<T> {
        let status = resp.status();
        let body = resp.text().await.map_err(|e| {
            SigwardError::Rpc(format!("toncenter {endpoint} read body failed: {e}"))
        })?;
        if !status.is_success() {
            return Err(SigwardError::Rpc(format!(
                "toncenter {endpoint} HTTP {status}: {body}"
            )));
        }
        let env: ToncenterEnvelope<T> = serde_json::from_str(&body).map_err(|e| {
            SigwardError::Rpc(format!(
                "toncenter {endpoint} JSON parse error: {e}: {body}"
            ))
        })?;
        if !env.ok {
            let msg = env.error.unwrap_or_else(|| "unknown error".to_string());
            let code = env.code.map(|c| format!(" (code {c})")).unwrap_or_default();
            return Err(SigwardError::Rpc(format!(
                "toncenter {endpoint} error{code}: {msg}"
            )));
        }
        env.result.ok_or_else(|| {
            SigwardError::Rpc(format!("toncenter {endpoint} ok=true but missing result"))
        })
    }

    /// Calls `GET /getAddressBalance?address=...` and returns nanotons.
    pub async fn get_address_balance(&self, address: &str) -> SigwardResult<u128> {
        let url = format!("{}/getAddressBalance", self.base_url);
        let req = self.apply_auth(self.http.get(&url).query(&[("address", address)]));
        let resp = req
            .send()
            .await
            .map_err(|e| SigwardError::Rpc(format!("toncenter getAddressBalance failed: {e}")))?;

        let raw: serde_json::Value = self.decode_envelope(resp, "getAddressBalance").await?;
        parse_u128_value(&raw)
            .ok_or_else(|| SigwardError::Rpc(format!("invalid TON balance value: {raw}")))
    }

    /// Calls `GET /getWalletInformation?address=...`.
    pub async fn get_wallet_information(&self, address: &str) -> SigwardResult<TonWalletInfo> {
        let url = format!("{}/getWalletInformation", self.base_url);
        let req = self.apply_auth(self.http.get(&url).query(&[("address", address)]));
        let resp = req.send().await.map_err(|e| {
            SigwardError::Rpc(format!("toncenter getWalletInformation failed: {e}"))
        })?;
        self.decode_envelope(resp, "getWalletInformation").await
    }

    /// Calls `POST /estimateFee` with a base64-encoded BoC body.
    pub async fn estimate_fee(
        &self,
        address: &str,
        body_b64: &str,
    ) -> SigwardResult<TonEstimateFeeResult> {
        let url = format!("{}/estimateFee", self.base_url);
        let payload = EstimateFeePayload {
            address,
            body: body_b64,
            init_code: "",
            init_data: "",
            ignore_chksig: true,
        };
        let req = self.apply_auth(self.http.post(&url).json(&payload));
        let resp = req
            .send()
            .await
            .map_err(|e| SigwardError::Rpc(format!("toncenter estimateFee failed: {e}")))?;
        self.decode_envelope(resp, "estimateFee").await
    }

    /// Calls `POST /sendBoc` with a base64-encoded signed external message BoC.
    pub async fn send_boc(&self, boc_b64: &str) -> SigwardResult<serde_json::Value> {
        let url = format!("{}/sendBoc", self.base_url);
        let payload = SendBocPayload { boc: boc_b64 };
        let req = self.apply_auth(self.http.post(&url).json(&payload));
        let resp = req
            .send()
            .await
            .map_err(|e| SigwardError::BroadcastFailed(format!("toncenter sendBoc failed: {e}")))?;
        self.decode_envelope(resp, "sendBoc")
            .await
            .map_err(|e| SigwardError::BroadcastFailed(e.to_string()))
    }

    /// Calls `GET /getTransactions` for an address with optional pagination cursor.
    pub async fn get_transactions(
        &self,
        address: &str,
        limit: u32,
        lt: Option<u64>,
        hash: Option<&str>,
    ) -> SigwardResult<Vec<TonTransaction>> {
        let url = format!("{}/getTransactions", self.base_url);
        let mut params: Vec<(&str, String)> = vec![
            ("address", address.to_string()),
            ("limit", limit.to_string()),
        ];
        if let Some(lt_val) = lt {
            params.push(("lt", lt_val.to_string()));
        }
        if let Some(h) = hash {
            params.push(("hash", h.to_string()));
        }
        let req = self.apply_auth(self.http.get(&url).query(&params));
        let resp = req
            .send()
            .await
            .map_err(|e| SigwardError::Rpc(format!("toncenter getTransactions failed: {e}")))?;
        self.decode_envelope(resp, "getTransactions").await
    }

    /// Calls `GET /getTransactions?hash=...` for transaction status lookup by hash.
    pub async fn get_transactions_by_hash(&self, hash: &str) -> SigwardResult<Vec<TonTransaction>> {
        let url = format!("{}/getTransactions", self.base_url);
        let req = self.apply_auth(self.http.get(&url).query(&[("hash", hash), ("limit", "1")]));
        let resp = req.send().await.map_err(|e| {
            SigwardError::Rpc(format!("toncenter getTransactions(hash) failed: {e}"))
        })?;
        self.decode_envelope(resp, "getTransactions").await
    }

    /// Calls `GET /getMasterchainInfo`.
    pub async fn get_masterchain_info(&self) -> SigwardResult<TonMasterchainInfo> {
        let url = format!("{}/getMasterchainInfo", self.base_url);
        let req = self.apply_auth(self.http.get(&url));
        let resp = req
            .send()
            .await
            .map_err(|e| SigwardError::Rpc(format!("toncenter getMasterchainInfo failed: {e}")))?;
        self.decode_envelope(resp, "getMasterchainInfo").await
    }
}

fn parse_u128_value(val: &serde_json::Value) -> Option<u128> {
    match val {
        serde_json::Value::Number(n) => n.as_u64().map(u128::from),
        serde_json::Value::String(s) => s.trim().parse::<u128>().ok(),
        _ => None,
    }
}

fn de_u128_flex<'de, D>(deserializer: D) -> Result<u128, D::Error>
where
    D: Deserializer<'de>,
{
    let val = serde_json::Value::deserialize(deserializer)?;
    if val.is_null() {
        return Ok(0);
    }
    parse_u128_value(&val)
        .ok_or_else(|| serde::de::Error::custom("expected integer or numeric string"))
}

fn de_opt_u128_flex<'de, D>(deserializer: D) -> Result<Option<u128>, D::Error>
where
    D: Deserializer<'de>,
{
    let val = Option::<serde_json::Value>::deserialize(deserializer)?;
    match val {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(v) => parse_u128_value(&v)
            .map(Some)
            .ok_or_else(|| serde::de::Error::custom("expected optional integer or numeric string")),
    }
}

fn de_u64_flex<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: Deserializer<'de>,
{
    let val = serde_json::Value::deserialize(deserializer)?;
    match val {
        serde_json::Value::Number(n) => n
            .as_u64()
            .ok_or_else(|| serde::de::Error::custom("invalid u64 number")),
        serde_json::Value::String(s) => s
            .trim()
            .parse::<u64>()
            .map_err(|e| serde::de::Error::custom(format!("invalid u64 string: {e}"))),
        _ => Err(serde::de::Error::custom("expected u64 or numeric string")),
    }
}
