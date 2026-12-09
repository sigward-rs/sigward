//! Unified HTTP REST client supporting Blockstream Esplora / Mempool.space
//! and Trezor Blockbook v2 backends for Bitcoin, Litecoin, and Dogecoin.

use std::str::FromStr;
use std::time::Duration;

use reqwest::header::{HeaderMap, HeaderValue, CONTENT_TYPE};
use reqwest::StatusCode;
use rust_decimal::Decimal;
use serde::Deserialize;
use sigward_models::{FeeLevel, SigwardError, SigwardResult};

use crate::utxo::params::{coins_per_kvb_to_sat_per_vb, UtxoBackendKind, UtxoConfig};

/// Raw address balance returned by a UTXO backend (in atomic satoshis/litoshis/koinu).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawAddressBalance {
    pub confirmed_sats: u64,
    pub unconfirmed_sats: i128,
}

/// Live tiered fee rates in atomic units per virtual byte (`sat/vB`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TieredFeeRates {
    pub economy: u64,
    pub standard: u64,
    pub priority: u64,
}

impl TieredFeeRates {
    pub const fn for_level(&self, level: FeeLevel) -> u64 {
        match level {
            FeeLevel::Economy => self.economy,
            FeeLevel::Standard => self.standard,
            FeeLevel::Priority => self.priority,
        }
    }
}

/// Unspent output discovered via an explorer/indexer backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawUtxo {
    pub tx_hash: String,
    pub vout: u32,
    pub amount_satoshis: u64,
    pub confirmed: bool,
    pub block_height: Option<u64>,
}

/// Normalized transaction status returned by the backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawTxStatus {
    pub tx_hash: String,
    pub confirmed: bool,
    pub confirmations: u32,
    pub block_height: Option<u64>,
    pub block_hash: Option<String>,
    pub fee_satoshis: Option<u64>,
}

/// Normalized transaction output for deposit monitoring.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawTxOutput {
    pub vout: u32,
    pub address: Option<String>,
    pub script_pubkey: Option<String>,
    pub amount_satoshis: u64,
}

/// Normalized transaction record returned by address history queries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawAddressTx {
    pub tx_hash: String,
    pub confirmed: bool,
    pub block_height: Option<u64>,
    pub block_hash: Option<String>,
    pub from_address: Option<String>,
    pub outputs: Vec<RawTxOutput>,
}

/// Chain tip snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TipInfo {
    pub height: u64,
    pub hash: Option<String>,
}

/// Unified Esplora / Blockbook v2 HTTP client.
#[derive(Debug, Clone)]
pub struct UtxoRpcClient {
    http: reqwest::Client,
    base_url: String,
    backend: UtxoBackendKind,
    config: UtxoConfig,
}

impl UtxoRpcClient {
    pub fn new(config: UtxoConfig) -> SigwardResult<Self> {
        let mut headers = HeaderMap::new();
        if let Some(ref key) = config.api_key {
            let trimmed = key.trim();
            if !trimmed.is_empty() {
                let value = HeaderValue::from_str(trimmed).map_err(|e| {
                    SigwardError::Configuration(format!("invalid UTXO RPC api_key header: {e}"))
                })?;
                headers.insert("api-key", value);
            }
        }

        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(config.timeout_secs))
            .default_headers(headers)
            .build()
            .map_err(|e| {
                SigwardError::Configuration(format!("failed to build HTTP client: {e}"))
            })?;

        let raw_base = config.rpc_url.trim().trim_end_matches('/');
        let base_url = match config.backend {
            UtxoBackendKind::Blockbook => raw_base
                .strip_suffix("/api/v2")
                .unwrap_or(raw_base)
                .to_string(),
            UtxoBackendKind::Esplora => raw_base.to_string(),
        };

        Ok(Self {
            http,
            base_url,
            backend: config.backend,
            config,
        })
    }

    pub fn config(&self) -> &UtxoConfig {
        &self.config
    }

    pub fn backend(&self) -> UtxoBackendKind {
        self.backend
    }

    /// Fetches the current chain tip height (and best block hash when available).
    pub async fn get_tip(&self) -> SigwardResult<TipInfo> {
        match self.backend {
            UtxoBackendKind::Esplora => self.esplora_get_tip().await,
            UtxoBackendKind::Blockbook => self.blockbook_get_tip().await,
        }
    }

    /// Fetches confirmed & unconfirmed atomic balance for `address`.
    pub async fn get_address_balance(&self, address: &str) -> SigwardResult<RawAddressBalance> {
        match self.backend {
            UtxoBackendKind::Esplora => self.esplora_get_balance(address).await,
            UtxoBackendKind::Blockbook => self.blockbook_get_balance(address).await,
        }
    }

    /// Fetches live tiered fee rates (`economy <= standard <= priority`), clamped to safe bounds.
    pub async fn get_fee_rates(&self) -> SigwardResult<TieredFeeRates> {
        match self.backend {
            UtxoBackendKind::Esplora => self.esplora_get_fee_rates().await,
            UtxoBackendKind::Blockbook => self.blockbook_get_fee_rates().await,
        }
    }

    /// Lists unspent outputs for `address`.
    pub async fn list_utxos(&self, address: &str) -> SigwardResult<Vec<RawUtxo>> {
        match self.backend {
            UtxoBackendKind::Esplora => self.esplora_list_utxos(address).await,
            UtxoBackendKind::Blockbook => self.blockbook_list_utxos(address).await,
        }
    }

    /// Lists recent transactions touching `address` for deposit monitoring.
    pub async fn get_address_txs(&self, address: &str) -> SigwardResult<Vec<RawAddressTx>> {
        match self.backend {
            UtxoBackendKind::Esplora => self.esplora_get_address_txs(address).await,
            UtxoBackendKind::Blockbook => self.blockbook_get_address_txs(address).await,
        }
    }

    /// Broadcasts a hex-encoded raw transaction and returns `(tx_hash, optional_raw_json)`.
    pub async fn broadcast_raw_hex(
        &self,
        raw_tx_hex: &str,
    ) -> SigwardResult<(String, Option<serde_json::Value>)> {
        match self.backend {
            UtxoBackendKind::Esplora => self.esplora_broadcast(raw_tx_hex).await,
            UtxoBackendKind::Blockbook => self.blockbook_broadcast(raw_tx_hex).await,
        }
    }

    /// Queries transaction confirmation status (`Ok(None)` when unknown / 404).
    pub async fn get_tx_status(&self, tx_hash: &str) -> SigwardResult<Option<RawTxStatus>> {
        match self.backend {
            UtxoBackendKind::Esplora => self.esplora_get_tx_status(tx_hash).await,
            UtxoBackendKind::Blockbook => self.blockbook_get_tx_status(tx_hash).await,
        }
    }

    // -----------------------------------------------------------------------
    // Esplora / Mempool.space REST Implementation
    // -----------------------------------------------------------------------

    async fn esplora_get_tip(&self) -> SigwardResult<TipInfo> {
        let height_url = format!("{}/blocks/tip/height", self.base_url);
        let resp =
            self.http.get(&height_url).send().await.map_err(|e| {
                SigwardError::Rpc(format!("esplora tip height request failed: {e}"))
            })?;

        let status = resp.status();
        let body = resp
            .text()
            .await
            .map_err(|e| SigwardError::Rpc(format!("esplora tip height body error: {e}")))?;

        if !status.is_success() {
            return Err(SigwardError::Rpc(format!(
                "esplora tip height returned HTTP {status}: {}",
                body.trim()
            )));
        }

        let height = body.trim().parse::<u64>().map_err(|e| {
            SigwardError::Rpc(format!("invalid esplora tip height '{}': {e}", body.trim()))
        })?;

        // Best-effort tip hash lookup; do not fail if an endpoint doesn't expose it.
        let hash_url = format!("{}/blocks/tip/hash", self.base_url);
        let hash = match self.http.get(&hash_url).send().await {
            Ok(r) if r.status().is_success() => r
                .text()
                .await
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| s.len() == 64 && hex::decode(s).is_ok()),
            _ => None,
        };

        Ok(TipInfo { height, hash })
    }

    async fn esplora_get_balance(&self, address: &str) -> SigwardResult<RawAddressBalance> {
        let url = format!("{}/address/{address}", self.base_url);
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| SigwardError::Rpc(format!("esplora address request failed: {e}")))?;

        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(SigwardError::Rpc(format!(
                "esplora address balance returned HTTP {status}: {}",
                text.trim()
            )));
        }

        let parsed: EsploraAddressResponse = resp
            .json()
            .await
            .map_err(|e| SigwardError::Rpc(format!("esplora address decode failed: {e}")))?;

        let confirmed_sats = parsed
            .chain_stats
            .funded_txo_sum
            .saturating_sub(parsed.chain_stats.spent_txo_sum);
        let unconfirmed_sats = i128::from(parsed.mempool_stats.funded_txo_sum)
            - i128::from(parsed.mempool_stats.spent_txo_sum);

        Ok(RawAddressBalance {
            confirmed_sats,
            unconfirmed_sats,
        })
    }

    async fn esplora_get_fee_rates(&self) -> SigwardResult<TieredFeeRates> {
        let url = format!("{}/fee-estimates", self.base_url);
        let resp =
            self.http.get(&url).send().await.map_err(|e| {
                SigwardError::Rpc(format!("esplora fee-estimates request failed: {e}"))
            })?;

        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(SigwardError::Rpc(format!(
                "esplora fee-estimates returned HTTP {status}: {}",
                text.trim()
            )));
        }

        let value: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| SigwardError::Rpc(format!("esplora fee-estimates decode failed: {e}")))?;

        Ok(parse_esplora_fee_rates(&value, &self.config))
    }

    async fn esplora_list_utxos(&self, address: &str) -> SigwardResult<Vec<RawUtxo>> {
        let url = format!("{}/address/{address}/utxo", self.base_url);
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| SigwardError::Rpc(format!("esplora utxo request failed: {e}")))?;

        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(SigwardError::Rpc(format!(
                "esplora utxo list returned HTTP {status}: {}",
                text.trim()
            )));
        }

        let items: Vec<EsploraUtxo> = resp
            .json()
            .await
            .map_err(|e| SigwardError::Rpc(format!("esplora utxo decode failed: {e}")))?;

        Ok(items
            .into_iter()
            .map(|u| RawUtxo {
                tx_hash: u.txid,
                vout: u.vout,
                amount_satoshis: u.value,
                confirmed: u.status.confirmed,
                block_height: u.status.block_height,
            })
            .collect())
    }

    async fn esplora_get_address_txs(&self, address: &str) -> SigwardResult<Vec<RawAddressTx>> {
        let url = format!("{}/address/{address}/txs", self.base_url);
        let resp =
            self.http.get(&url).send().await.map_err(|e| {
                SigwardError::Rpc(format!("esplora address txs request failed: {e}"))
            })?;

        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(SigwardError::Rpc(format!(
                "esplora address txs returned HTTP {status}: {}",
                text.trim()
            )));
        }

        let txs: Vec<EsploraTx> = resp
            .json()
            .await
            .map_err(|e| SigwardError::Rpc(format!("esplora address txs decode failed: {e}")))?;

        Ok(txs
            .into_iter()
            .map(|tx| {
                let from_address = tx.vin.iter().find_map(|v| {
                    v.prevout
                        .as_ref()
                        .and_then(|p| p.scriptpubkey_address.clone())
                });
                let outputs = tx
                    .vout
                    .into_iter()
                    .enumerate()
                    .map(|(idx, o)| RawTxOutput {
                        vout: idx as u32,
                        address: o.scriptpubkey_address,
                        script_pubkey: o.scriptpubkey,
                        amount_satoshis: o.value,
                    })
                    .collect();

                RawAddressTx {
                    tx_hash: tx.txid,
                    confirmed: tx.status.confirmed,
                    block_height: tx.status.block_height,
                    block_hash: tx.status.block_hash,
                    from_address,
                    outputs,
                }
            })
            .collect())
    }

    async fn esplora_broadcast(
        &self,
        raw_tx_hex: &str,
    ) -> SigwardResult<(String, Option<serde_json::Value>)> {
        let url = format!("{}/tx", self.base_url);
        let resp = self
            .http
            .post(&url)
            .header(CONTENT_TYPE, "text/plain")
            .body(raw_tx_hex.to_string())
            .send()
            .await
            .map_err(|e| SigwardError::BroadcastFailed(format!("esplora broadcast failed: {e}")))?;

        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(SigwardError::BroadcastFailed(format!(
                "esplora broadcast rejected (HTTP {status}): {}",
                body.trim()
            )));
        }

        let tx_hash = body.trim().to_string();
        if tx_hash.len() != 64 || hex::decode(&tx_hash).is_err() {
            return Err(SigwardError::BroadcastFailed(format!(
                "esplora returned unexpected txid '{tx_hash}'"
            )));
        }

        Ok((
            tx_hash.clone(),
            Some(serde_json::json!({ "txid": tx_hash })),
        ))
    }

    async fn esplora_get_tx_status(&self, tx_hash: &str) -> SigwardResult<Option<RawTxStatus>> {
        let url = format!("{}/tx/{tx_hash}", self.base_url);
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| SigwardError::Rpc(format!("esplora tx status request failed: {e}")))?;

        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }

        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(SigwardError::Rpc(format!(
                "esplora tx status returned HTTP {status}: {}",
                text.trim()
            )));
        }

        let tx: EsploraTx = resp
            .json()
            .await
            .map_err(|e| SigwardError::Rpc(format!("esplora tx status decode failed: {e}")))?;

        let confirmations = if tx.status.confirmed {
            if let Some(block_height) = tx.status.block_height {
                let tip = self.esplora_get_tip().await?;
                tip.height
                    .saturating_sub(block_height)
                    .saturating_add(1)
                    .min(u64::from(u32::MAX)) as u32
            } else {
                1
            }
        } else {
            0
        };

        Ok(Some(RawTxStatus {
            tx_hash: tx.txid,
            confirmed: tx.status.confirmed,
            confirmations,
            block_height: tx.status.block_height,
            block_hash: tx.status.block_hash,
            fee_satoshis: tx.fee,
        }))
    }

    // -----------------------------------------------------------------------
    // Blockbook v2 REST Implementation
    // -----------------------------------------------------------------------

    async fn blockbook_get_tip(&self) -> SigwardResult<TipInfo> {
        let url = format!("{}/api/v2", self.base_url);
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| SigwardError::Rpc(format!("blockbook status request failed: {e}")))?;

        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(SigwardError::Rpc(format!(
                "blockbook status returned HTTP {status}: {}",
                text.trim()
            )));
        }

        let info: BlockbookInfoResponse = resp
            .json()
            .await
            .map_err(|e| SigwardError::Rpc(format!("blockbook status decode failed: {e}")))?;

        let height = info
            .blockbook
            .as_ref()
            .and_then(|b| b.best_height)
            .or_else(|| info.backend.as_ref().and_then(|b| b.blocks))
            .ok_or_else(|| {
                SigwardError::Rpc("blockbook status response missing bestHeight/blocks".to_string())
            })?;

        let hash = info
            .backend
            .and_then(|b| b.best_block_hash)
            .filter(|h| !h.is_empty());

        Ok(TipInfo { height, hash })
    }

    async fn blockbook_get_balance(&self, address: &str) -> SigwardResult<RawAddressBalance> {
        let url = format!("{}/api/v2/address/{address}", self.base_url);
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| SigwardError::Rpc(format!("blockbook address request failed: {e}")))?;

        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(SigwardError::Rpc(format!(
                "blockbook address balance returned HTTP {status}: {}",
                text.trim()
            )));
        }

        let parsed: BlockbookAddressResponse = resp
            .json()
            .await
            .map_err(|e| SigwardError::Rpc(format!("blockbook address decode failed: {e}")))?;

        if let Some(err) = parsed.error {
            return Err(SigwardError::Rpc(format!("blockbook address error: {err}")));
        }

        let confirmed_sats = parsed
            .balance
            .as_deref()
            .unwrap_or("0")
            .trim()
            .parse::<u64>()
            .map_err(|e| SigwardError::Rpc(format!("invalid blockbook balance: {e}")))?;

        let unconfirmed_sats = parsed
            .unconfirmed_balance
            .as_deref()
            .unwrap_or("0")
            .trim()
            .parse::<i128>()
            .map_err(|e| SigwardError::Rpc(format!("invalid blockbook unconfirmedBalance: {e}")))?;

        Ok(RawAddressBalance {
            confirmed_sats,
            unconfirmed_sats,
        })
    }

    async fn blockbook_get_fee_rates(&self) -> SigwardResult<TieredFeeRates> {
        let bounds = self.config.params.fee_bounds;

        let economy_raw = self.blockbook_estimate_fee_target(12).await?;
        let standard_raw = self.blockbook_estimate_fee_target(6).await?;
        let priority_raw = self.blockbook_estimate_fee_target(2).await?;

        let economy = bounds.clamp(economy_raw.unwrap_or(bounds.default_economy_sat_per_vb));
        let standard = bounds
            .clamp(standard_raw.unwrap_or(bounds.default_standard_sat_per_vb))
            .max(economy);
        let priority = bounds
            .clamp(priority_raw.unwrap_or(bounds.default_priority_sat_per_vb))
            .max(standard);

        Ok(TieredFeeRates {
            economy,
            standard,
            priority,
        })
    }

    async fn blockbook_estimate_fee_target(&self, blocks: u32) -> SigwardResult<Option<u64>> {
        let url = format!("{}/api/v2/estimatefee/{blocks}", self.base_url);
        let resp =
            self.http.get(&url).send().await.map_err(|e| {
                SigwardError::Rpc(format!("blockbook estimatefee request failed: {e}"))
            })?;

        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(SigwardError::Rpc(format!(
                "blockbook estimatefee/{blocks} returned HTTP {status}: {}",
                text.trim()
            )));
        }

        let parsed: BlockbookEstimateFeeResponse = resp
            .json()
            .await
            .map_err(|e| SigwardError::Rpc(format!("blockbook estimatefee decode failed: {e}")))?;

        let raw = match parsed.result {
            Some(r) => r,
            None => return Ok(None),
        };

        let coins_per_kvb = match Decimal::from_str(raw.trim()) {
            Ok(d) => d,
            Err(_) => return Ok(None),
        };

        Ok(coins_per_kvb_to_sat_per_vb(coins_per_kvb))
    }

    async fn blockbook_list_utxos(&self, address: &str) -> SigwardResult<Vec<RawUtxo>> {
        let url = format!("{}/api/v2/utxo/{address}", self.base_url);
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| SigwardError::Rpc(format!("blockbook utxo request failed: {e}")))?;

        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(SigwardError::Rpc(format!(
                "blockbook utxo list returned HTTP {status}: {}",
                text.trim()
            )));
        }

        let items: Vec<BlockbookUtxo> = resp
            .json()
            .await
            .map_err(|e| SigwardError::Rpc(format!("blockbook utxo decode failed: {e}")))?;

        let mut utxos = Vec::with_capacity(items.len());
        for u in items {
            let amount_satoshis = u.value.trim().parse::<u64>().map_err(|e| {
                SigwardError::Rpc(format!("invalid blockbook UTXO value '{}': {e}", u.value))
            })?;
            let confirmed = u.confirmations.unwrap_or(0) > 0;
            let block_height = u
                .height
                .and_then(|h| if h > 0 { Some(h as u64) } else { None });
            utxos.push(RawUtxo {
                tx_hash: u.txid,
                vout: u.vout,
                amount_satoshis,
                confirmed,
                block_height,
            });
        }
        Ok(utxos)
    }

    async fn blockbook_get_address_txs(&self, address: &str) -> SigwardResult<Vec<RawAddressTx>> {
        let url = format!("{}/api/v2/address/{address}?details=txs", self.base_url);
        let resp =
            self.http.get(&url).send().await.map_err(|e| {
                SigwardError::Rpc(format!("blockbook address txs request failed: {e}"))
            })?;

        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(SigwardError::Rpc(format!(
                "blockbook address txs returned HTTP {status}: {}",
                text.trim()
            )));
        }

        let parsed: BlockbookAddressResponse = resp
            .json()
            .await
            .map_err(|e| SigwardError::Rpc(format!("blockbook address txs decode failed: {e}")))?;

        if let Some(err) = parsed.error {
            return Err(SigwardError::Rpc(format!(
                "blockbook address txs error: {err}"
            )));
        }

        let mut result = Vec::new();
        for tx in parsed.transactions.unwrap_or_default() {
            let block_height = tx
                .block_height
                .and_then(|h| if h > 0 { Some(h as u64) } else { None });
            let confirmed = block_height.is_some() || tx.confirmations.unwrap_or(0) > 0;
            let from_address = tx
                .vin
                .iter()
                .find_map(|v| v.addresses.as_ref().and_then(|a| a.first().cloned()));

            let mut outputs = Vec::with_capacity(tx.vout.len());
            for (idx, o) in tx.vout.into_iter().enumerate() {
                let amount_satoshis = o
                    .value
                    .as_deref()
                    .unwrap_or("0")
                    .trim()
                    .parse::<u64>()
                    .unwrap_or(0);
                let out_addr = o.addresses.and_then(|a| a.into_iter().next());
                outputs.push(RawTxOutput {
                    vout: o.n.unwrap_or(idx as u32),
                    address: out_addr,
                    script_pubkey: o.hex.filter(|s| !s.is_empty()),
                    amount_satoshis,
                });
            }

            result.push(RawAddressTx {
                tx_hash: tx.txid,
                confirmed,
                block_height,
                block_hash: tx.block_hash.filter(|h| !h.is_empty()),
                from_address,
                outputs,
            });
        }

        Ok(result)
    }

    async fn blockbook_broadcast(
        &self,
        raw_tx_hex: &str,
    ) -> SigwardResult<(String, Option<serde_json::Value>)> {
        let post_url = format!("{}/api/v2/sendtx/", self.base_url);
        let resp = self
            .http
            .post(&post_url)
            .header(CONTENT_TYPE, "text/plain")
            .body(raw_tx_hex.to_string())
            .send()
            .await
            .map_err(|e| {
                SigwardError::BroadcastFailed(format!("blockbook broadcast failed: {e}"))
            })?;

        let resp = if resp.status() == StatusCode::METHOD_NOT_ALLOWED {
            let get_url = format!("{}/api/v2/sendtx/{raw_tx_hex}", self.base_url);
            self.http.get(&get_url).send().await.map_err(|e| {
                SigwardError::BroadcastFailed(format!("blockbook GET broadcast failed: {e}"))
            })?
        } else {
            resp
        };

        let status = resp.status();
        let raw_text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(SigwardError::BroadcastFailed(format!(
                "blockbook broadcast rejected (HTTP {status}): {}",
                raw_text.trim()
            )));
        }

        let raw_json: serde_json::Value = serde_json::from_str(&raw_text).map_err(|e| {
            SigwardError::BroadcastFailed(format!(
                "invalid blockbook broadcast JSON '{}': {e}",
                raw_text.trim()
            ))
        })?;

        if let Some(err) = raw_json.get("error").and_then(|v| v.as_str()) {
            return Err(SigwardError::BroadcastFailed(format!(
                "blockbook broadcast error: {err}"
            )));
        }

        let tx_hash = raw_json
            .get("result")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .ok_or_else(|| {
                SigwardError::BroadcastFailed(format!(
                    "blockbook broadcast response missing 'result': {raw_json}"
                ))
            })?;

        if tx_hash.len() != 64 || hex::decode(&tx_hash).is_err() {
            return Err(SigwardError::BroadcastFailed(format!(
                "blockbook returned unexpected txid '{tx_hash}'"
            )));
        }

        Ok((tx_hash, Some(raw_json)))
    }

    async fn blockbook_get_tx_status(&self, tx_hash: &str) -> SigwardResult<Option<RawTxStatus>> {
        let url = format!("{}/api/v2/tx/{tx_hash}", self.base_url);
        let resp =
            self.http.get(&url).send().await.map_err(|e| {
                SigwardError::Rpc(format!("blockbook tx status request failed: {e}"))
            })?;

        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }

        let status = resp.status();
        let raw_text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            if raw_text.to_ascii_lowercase().contains("not found") {
                return Ok(None);
            }
            return Err(SigwardError::Rpc(format!(
                "blockbook tx status returned HTTP {status}: {}",
                raw_text.trim()
            )));
        }

        let parsed: BlockbookTxResponse = serde_json::from_str(&raw_text)
            .map_err(|e| SigwardError::Rpc(format!("blockbook tx status decode failed: {e}")))?;

        if let Some(err) = parsed.error {
            if err.to_ascii_lowercase().contains("not found") {
                return Ok(None);
            }
            return Err(SigwardError::Rpc(format!(
                "blockbook tx status error: {err}"
            )));
        }

        let txid = parsed.txid.unwrap_or_else(|| tx_hash.to_string());
        let confirmations = parsed.confirmations.unwrap_or(0);
        let block_height = parsed
            .block_height
            .and_then(|h| if h > 0 { Some(h as u64) } else { None });
        let confirmed = confirmations > 0 || block_height.is_some();
        let fee_satoshis = parsed
            .fees
            .as_deref()
            .and_then(|s| s.trim().parse::<u64>().ok());

        Ok(Some(RawTxStatus {
            tx_hash: txid,
            confirmed,
            confirmations,
            block_height,
            block_hash: parsed.block_hash.filter(|h| !h.is_empty()),
            fee_satoshis,
        }))
    }
}

/// Parses either an Esplora block-target fee map (`{"1": 25.0, "6": 12.0, "25": 4.0}`)
/// or a Mempool.space recommended fee object (`{"fastestFee": 25, "halfHourFee": 12, "economyFee": 4}`)
/// into clamped monotonic [`TieredFeeRates`].
fn parse_esplora_fee_rates(value: &serde_json::Value, config: &UtxoConfig) -> TieredFeeRates {
    let bounds = config.params.fee_bounds;

    if let Some(obj) = value.as_object() {
        // Mempool.space recommended-fees shape
        if obj.contains_key("fastestFee") || obj.contains_key("halfHourFee") {
            let economy_raw = obj
                .get("economyFee")
                .or_else(|| obj.get("hourFee"))
                .or_else(|| obj.get("minimumFee"))
                .and_then(json_number_to_ceil_u64)
                .unwrap_or(bounds.default_economy_sat_per_vb);
            let standard_raw = obj
                .get("halfHourFee")
                .or_else(|| obj.get("hourFee"))
                .and_then(json_number_to_ceil_u64)
                .unwrap_or(bounds.default_standard_sat_per_vb);
            let priority_raw = obj
                .get("fastestFee")
                .and_then(json_number_to_ceil_u64)
                .unwrap_or(bounds.default_priority_sat_per_vb);

            let economy = bounds.clamp(economy_raw);
            let standard = bounds.clamp(standard_raw).max(economy);
            let priority = bounds.clamp(priority_raw).max(standard);
            return TieredFeeRates {
                economy,
                standard,
                priority,
            };
        }

        // Standard Esplora map: { "<target_blocks>": <sat_per_vbyte_float> }
        let mut points: Vec<(u32, u64)> = obj
            .iter()
            .filter_map(|(k, v)| {
                let target = k.parse::<u32>().ok()?;
                let rate = json_number_to_ceil_u64(v)?;
                Some((target, rate))
            })
            .collect();

        if !points.is_empty() {
            points.sort_by_key(|(target, _)| *target);

            let priority_raw = pick_nearest_target(&points, 1, 2)
                .or_else(|| points.first().map(|(_, r)| *r))
                .unwrap_or(bounds.default_priority_sat_per_vb);
            let standard_raw = pick_nearest_target(&points, 3, 6)
                .or_else(|| pick_closest_to(&points, 6))
                .unwrap_or(bounds.default_standard_sat_per_vb);
            let economy_raw = pick_nearest_target(&points, 12, 144)
                .or_else(|| points.last().map(|(_, r)| *r))
                .unwrap_or(bounds.default_economy_sat_per_vb);

            let economy = bounds.clamp(economy_raw);
            let standard = bounds.clamp(standard_raw).max(economy);
            let priority = bounds.clamp(priority_raw).max(standard);
            return TieredFeeRates {
                economy,
                standard,
                priority,
            };
        }
    }

    TieredFeeRates {
        economy: bounds.default_economy_sat_per_vb,
        standard: bounds.default_standard_sat_per_vb,
        priority: bounds.default_priority_sat_per_vb,
    }
}

fn json_number_to_ceil_u64(v: &serde_json::Value) -> Option<u64> {
    if let Some(u) = v.as_u64() {
        return Some(u);
    }
    if let Some(f) = v.as_f64() {
        if f.is_finite() && f > 0.0 {
            return Some(f.ceil() as u64);
        }
    }
    None
}

fn pick_nearest_target(points: &[(u32, u64)], min_blocks: u32, max_blocks: u32) -> Option<u64> {
    points
        .iter()
        .find(|(t, _)| *t >= min_blocks && *t <= max_blocks)
        .map(|(_, r)| *r)
}

fn pick_closest_to(points: &[(u32, u64)], desired: u32) -> Option<u64> {
    points
        .iter()
        .min_by_key(|(t, _)| t.abs_diff(desired))
        .map(|(_, r)| *r)
}

// ---------------------------------------------------------------------------
// Wire-format Serde DTOs (Esplora & Blockbook v2)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct EsploraAddressResponse {
    chain_stats: EsploraStats,
    mempool_stats: EsploraStats,
}

#[derive(Debug, Deserialize)]
struct EsploraStats {
    #[serde(default)]
    funded_txo_sum: u64,
    #[serde(default)]
    spent_txo_sum: u64,
}

#[derive(Debug, Deserialize)]
struct EsploraTxStatus {
    #[serde(default)]
    confirmed: bool,
    block_height: Option<u64>,
    block_hash: Option<String>,
}

#[derive(Debug, Deserialize)]
struct EsploraUtxo {
    txid: String,
    vout: u32,
    value: u64,
    status: EsploraTxStatus,
}

#[derive(Debug, Deserialize)]
struct EsploraTx {
    txid: String,
    fee: Option<u64>,
    status: EsploraTxStatus,
    #[serde(default)]
    vin: Vec<EsploraVin>,
    #[serde(default)]
    vout: Vec<EsploraVout>,
}

#[derive(Debug, Deserialize)]
struct EsploraVin {
    prevout: Option<EsploraPrevout>,
}

#[derive(Debug, Deserialize)]
struct EsploraPrevout {
    scriptpubkey_address: Option<String>,
}

#[derive(Debug, Deserialize)]
struct EsploraVout {
    scriptpubkey: Option<String>,
    scriptpubkey_address: Option<String>,
    #[serde(default)]
    value: u64,
}

#[derive(Debug, Deserialize)]
struct BlockbookInfoResponse {
    blockbook: Option<BlockbookSubInfo>,
    backend: Option<BlockbookBackendInfo>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BlockbookSubInfo {
    best_height: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BlockbookBackendInfo {
    blocks: Option<u64>,
    best_block_hash: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BlockbookAddressResponse {
    balance: Option<String>,
    unconfirmed_balance: Option<String>,
    transactions: Option<Vec<BlockbookTx>>,
    error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct BlockbookEstimateFeeResponse {
    result: Option<String>,
}

#[derive(Debug, Deserialize)]
struct BlockbookUtxo {
    txid: String,
    vout: u32,
    value: String,
    height: Option<i64>,
    confirmations: Option<u32>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BlockbookTx {
    txid: String,
    block_height: Option<i64>,
    block_hash: Option<String>,
    confirmations: Option<u32>,
    #[serde(default)]
    vin: Vec<BlockbookVin>,
    #[serde(default)]
    vout: Vec<BlockbookVout>,
}

#[derive(Debug, Deserialize)]
struct BlockbookVin {
    addresses: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
struct BlockbookVout {
    n: Option<u32>,
    value: Option<String>,
    hex: Option<String>,
    addresses: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BlockbookTxResponse {
    txid: Option<String>,
    block_height: Option<i64>,
    block_hash: Option<String>,
    confirmations: Option<u32>,
    fees: Option<String>,
    error: Option<String>,
}
