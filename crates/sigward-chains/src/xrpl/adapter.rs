//! XRPL [`ChainAdapter`] implementation backed by rippled / Clio JSON-RPC.

use async_trait::async_trait;
use chrono::Utc;
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use sigward_models::{AssetConfig, ChainId, NetworkMode, SigwardError, SigwardResult};

use crate::traits::{
    BuildTxRequest, ChainAdapter, ChainBalance, FeeEstimate, FeeEstimateRequest, OnChainTxState,
    SignedTx, TxBroadcastResult, TxStatusResult, UnsignedTx,
};

use super::address::{parse_destination_tag, validate_xrpl_address};
use super::codec::{compute_tx_hash, XrplPaymentTx, TF_FULLY_CANONICAL_SIG};
use super::rpc::XrplRpcClient;

/// Number of decimal places for native XRP (drops).
pub const XRP_DECIMALS: u8 = 6;
/// Default number of ledgers added to `ledger_current` for `LastLedgerSequence`.
const DEFAULT_LAST_LEDGER_OFFSET: u32 = 20;
/// Minimum safe drop fee floor.
const MIN_FEE_DROPS: u64 = 10;

/// Exact unsigned payload JSON contract shared with `sigward-signer`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct XrplUnsignedPayload {
    pub signing_blob_hex: String,
    pub unsigned_blob_hex: String,
    pub tx_json: serde_json::Value,
}

#[derive(Debug, Deserialize)]
struct XrplSignedPayloadJson {
    #[serde(default)]
    tx_blob: Option<String>,
    #[serde(default)]
    tx_blob_hex: Option<String>,
}

/// XRPL blockchain adapter implementing [`ChainAdapter`].
#[derive(Debug, Clone)]
pub struct XrplAdapter {
    client: XrplRpcClient,
    network: NetworkMode,
    last_ledger_offset: u32,
}

impl XrplAdapter {
    /// Creates a new `XrplAdapter` pointing at an XRPL JSON-RPC endpoint.
    pub fn new(rpc_url: impl Into<String>, network: NetworkMode) -> Self {
        Self {
            client: XrplRpcClient::new(rpc_url),
            network,
            last_ledger_offset: DEFAULT_LAST_LEDGER_OFFSET,
        }
    }

    /// Creates an `XrplAdapter` from an existing [`XrplRpcClient`].
    pub fn from_client(client: XrplRpcClient, network: NetworkMode) -> Self {
        Self {
            client,
            network,
            last_ledger_offset: DEFAULT_LAST_LEDGER_OFFSET,
        }
    }

    /// Overrides the `LastLedgerSequence` offset added to `ledger_current`.
    pub fn with_last_ledger_offset(mut self, offset: u32) -> Self {
        self.last_ledger_offset = offset.max(1);
        self
    }

    /// Returns a reference to the underlying JSON-RPC client.
    pub fn client(&self) -> &XrplRpcClient {
        &self.client
    }

    fn ensure_xrp_asset(asset: &AssetConfig) -> SigwardResult<()> {
        if asset.chain != ChainId::Xrpl {
            return Err(SigwardError::AssetNotSupported(format!(
                "asset {} belongs to chain {}, expected xrpl",
                asset.asset_id, asset.chain
            )));
        }
        if asset.is_token() {
            return Err(SigwardError::AssetNotSupported(format!(
                "XRPL IOU asset {} is not supported by native XRP adapter",
                asset.asset_id
            )));
        }
        Ok(())
    }

    /// Converts integer XRP drops into a normalized `Decimal` (6 decimals).
    pub fn drops_to_decimal(drops: u128) -> Decimal {
        let mut d = Decimal::from(drops);
        d.set_scale(u32::from(XRP_DECIMALS)).ok();
        d.normalize()
    }

    fn extract_signed_blob_hex(signed: &SignedTx) -> SigwardResult<(String, Vec<u8>)> {
        if signed.signed_payload.is_empty() {
            return Err(SigwardError::BroadcastFailed(
                "signed XRPL payload is empty".to_string(),
            ));
        }

        // Case 1: UTF-8 JSON containing `tx_blob` or `tx_blob_hex`, OR raw hex string
        if let Ok(text) = std::str::from_utf8(&signed.signed_payload) {
            let trimmed = text.trim();
            if trimmed.starts_with('{') {
                if let Ok(parsed) = serde_json::from_str::<XrplSignedPayloadJson>(trimmed) {
                    if let Some(blob_hex) = parsed.tx_blob.or(parsed.tx_blob_hex) {
                        let clean = blob_hex
                            .trim()
                            .trim_start_matches("0x")
                            .to_ascii_uppercase();
                        let raw = hex::decode(&clean).map_err(|e| {
                            SigwardError::BroadcastFailed(format!("invalid XRPL tx_blob hex: {e}"))
                        })?;
                        return Ok((clean, raw));
                    }
                }
            } else if trimmed.len() % 2 == 0 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
                let clean = trimmed.to_ascii_uppercase();
                let raw = hex::decode(&clean).map_err(|e| {
                    SigwardError::BroadcastFailed(format!("invalid XRPL hex payload: {e}"))
                })?;
                return Ok((clean, raw));
            }
        }

        // Case 2: Raw canonical binary signed transaction bytes (standard sigward-signer output)
        let hex_blob = hex::encode_upper(&signed.signed_payload);
        Ok((hex_blob, signed.signed_payload.clone()))
    }
}

#[async_trait]
impl ChainAdapter for XrplAdapter {
    fn chain_id(&self) -> ChainId {
        ChainId::Xrpl
    }

    fn network(&self) -> NetworkMode {
        self.network
    }

    fn validate_address(&self, address: &str) -> bool {
        validate_xrpl_address(address)
    }

    async fn get_balance(&self, address: &str, asset: &AssetConfig) -> SigwardResult<ChainBalance> {
        Self::ensure_xrp_asset(asset)?;
        if !self.validate_address(address) {
            return Err(SigwardError::InvalidAddress(format!(
                "invalid XRPL address: {address}"
            )));
        }

        let drops: u128 = match self.client.account_info(address).await? {
            Some(info) => info.balance_drops.trim().parse::<u128>().map_err(|e| {
                SigwardError::Rpc(format!(
                    "invalid XRPL Balance drops '{}': {e}",
                    info.balance_drops
                ))
            })?,
            None => 0,
        };

        Ok(ChainBalance {
            chain: ChainId::Xrpl,
            asset_id: asset.asset_id.clone(),
            address: address.to_string(),
            confirmed: asset.from_atomic(drops),
            unconfirmed: Decimal::ZERO,
            atomic_confirmed: drops,
        })
    }

    async fn estimate_fee(&self, req: &FeeEstimateRequest) -> SigwardResult<FeeEstimate> {
        Self::ensure_xrp_asset(&req.asset)?;
        let fee_res = self.client.fee().await?;

        let min_drops = fee_res
            .drops
            .minimum_fee
            .trim()
            .parse::<u64>()
            .unwrap_or(MIN_FEE_DROPS)
            .max(MIN_FEE_DROPS);
        let open_drops = fee_res
            .drops
            .open_ledger_fee
            .trim()
            .parse::<u64>()
            .unwrap_or(min_drops)
            .max(min_drops);
        let median_drops = fee_res
            .drops
            .median_fee
            .trim()
            .parse::<u64>()
            .unwrap_or(open_drops)
            .max(open_drops);

        // Standard adds a slight safety buffer over open_ledger_fee (at least 12 drops) so txs
        // survive minor ledger load spikes without overpaying the median fee unnecessarily.
        let standard_drops = open_drops.max(12);
        let priority_drops = median_drops.max(standard_drops.saturating_mul(2));

        Ok(FeeEstimate {
            chain: ChainId::Xrpl,
            fee_asset_id: req.asset.fee_asset_id.clone(),
            economy: Self::drops_to_decimal(u128::from(min_drops)),
            standard: Self::drops_to_decimal(u128::from(standard_drops)),
            priority: Self::drops_to_decimal(u128::from(priority_drops)),
            unit_price: Some(format!("{open_drops} drops")),
            gas_limit: None,
        })
    }

    async fn build_unsigned_tx(&self, req: &BuildTxRequest) -> SigwardResult<UnsignedTx> {
        Self::ensure_xrp_asset(&req.asset)?;
        if !self.validate_address(&req.from_address) {
            return Err(SigwardError::InvalidAddress(format!(
                "invalid XRPL source address: {}",
                req.from_address
            )));
        }
        if !self.validate_address(&req.to_address) {
            return Err(SigwardError::InvalidAddress(format!(
                "invalid XRPL destination address: {}",
                req.to_address
            )));
        }

        let amount_atomic = req.asset.to_atomic(req.amount)?;
        if amount_atomic == 0 {
            return Err(SigwardError::Validation(
                "XRPL Payment amount must be greater than zero".to_string(),
            ));
        }
        let amount_drops = u64::try_from(amount_atomic).map_err(|_| {
            SigwardError::Validation(format!("XRPL amount drops overflow: {amount_atomic}"))
        })?;

        let destination_tag = match req
            .memo_tag
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(tag_str) => Some(parse_destination_tag(tag_str)?),
            None => None,
        };

        let sequence: u32 = match req.nonce {
            Some(n) => u32::try_from(n)
                .map_err(|_| SigwardError::Validation(format!("XRPL Sequence overflow: {n}")))?,
            None => {
                let info = self
                    .client
                    .account_info(&req.from_address)
                    .await?
                    .ok_or_else(|| {
                        SigwardError::Rpc(format!(
                            "XRPL source account {} not found on ledger",
                            req.from_address
                        ))
                    })?;
                info.sequence
            }
        };

        let current_ledger = self.client.ledger_current().await?;
        let offset = req
            .metadata
            .get("last_ledger_offset")
            .and_then(|v| v.as_u64())
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(self.last_ledger_offset);
        let last_ledger_sequence = u32::try_from(current_ledger.saturating_add(u64::from(offset)))
            .map_err(|_| {
                SigwardError::Validation(format!(
                    "XRPL LastLedgerSequence overflow from ledger {current_ledger}"
                ))
            })?;

        let fee_est = self
            .estimate_fee(&FeeEstimateRequest {
                asset: req.asset.clone(),
                from_address: Some(req.from_address.clone()),
                to_address: req.to_address.clone(),
                amount: req.amount,
                fee_level: req.fee_level,
            })
            .await?;
        let estimated_fee = fee_est.for_level(req.fee_level);
        let fee_drops = u64::try_from(req.asset.to_atomic(estimated_fee)?).map_err(|_| {
            SigwardError::Validation(format!("XRPL fee drops overflow: {estimated_fee}"))
        })?;

        let signing_pub_key = match req
            .metadata
            .get("signing_pub_key")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
        {
            Some(pk_hex) => {
                let raw = hex::decode(pk_hex.trim().trim_start_matches("0x")).map_err(|e| {
                    SigwardError::Validation(format!("invalid XRPL signing_pub_key hex: {e}"))
                })?;
                if raw.len() != 33 {
                    return Err(SigwardError::Validation(format!(
                        "XRPL signing_pub_key must be 33 bytes, got {}",
                        raw.len()
                    )));
                }
                raw
            }
            None => Vec::new(),
        };

        let payment = XrplPaymentTx {
            account: req.from_address.clone(),
            destination: req.to_address.clone(),
            amount_drops,
            fee_drops,
            sequence,
            flags: TF_FULLY_CANONICAL_SIG,
            destination_tag,
            last_ledger_sequence: Some(last_ledger_sequence),
            signing_pub_key,
            txn_signature: None,
        };

        let unsigned_blob = payment.encode_unsigned_blob()?;
        let signing_blob = payment.encode_signing_preimage()?;
        let tx_json = payment.to_tx_json();

        let payload = XrplUnsignedPayload {
            signing_blob_hex: hex::encode_upper(&signing_blob),
            unsigned_blob_hex: hex::encode_upper(&unsigned_blob),
            tx_json: tx_json.clone(),
        };
        let unsigned_payload = serde_json::to_vec(&payload).map_err(|e| {
            SigwardError::Internal(format!("failed to serialize XRPL unsigned payload: {e}"))
        })?;

        Ok(UnsignedTx {
            chain: ChainId::Xrpl,
            asset_id: req.asset.asset_id.clone(),
            unsigned_payload,
            derivation_paths: vec![req.from_derivation_path.clone()],
            estimated_fee,
            fee_asset_id: req.asset.fee_asset_id.clone(),
            metadata: serde_json::json!({
                "sequence": sequence,
                "last_ledger_sequence": last_ledger_sequence,
                "destination_tag": destination_tag,
                "fee_drops": fee_drops,
                "amount_drops": amount_drops,
                "tx_json": tx_json,
            }),
        })
    }

    async fn broadcast_tx(&self, signed: &SignedTx) -> SigwardResult<TxBroadcastResult> {
        if signed.chain != ChainId::Xrpl {
            return Err(SigwardError::ChainNotSupported(format!(
                "XrplAdapter cannot broadcast {} transaction",
                signed.chain
            )));
        }

        let (tx_blob_hex, raw_bytes) = Self::extract_signed_blob_hex(signed)?;
        let submit_res = self.client.submit(&tx_blob_hex).await?;

        let accepted =
            submit_res.engine_result == "tesSUCCESS" || submit_res.engine_result == "terQUEUED";
        if !accepted {
            let msg = submit_res
                .engine_result_message
                .as_deref()
                .unwrap_or("transaction rejected");
            return Err(SigwardError::BroadcastFailed(format!(
                "XRPL submit rejected ({}): {msg}",
                submit_res.engine_result
            )));
        }

        let tx_hash = submit_res
            .tx_json
            .as_ref()
            .and_then(|j| j.get("hash"))
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .or_else(|| signed.tx_hash.clone())
            .unwrap_or_else(|| compute_tx_hash(&raw_bytes));

        Ok(TxBroadcastResult {
            chain: ChainId::Xrpl,
            tx_hash,
            accepted_at: Utc::now(),
            raw_response: Some(serde_json::json!({
                "engine_result": submit_res.engine_result,
                "engine_result_code": submit_res.engine_result_code,
                "engine_result_message": submit_res.engine_result_message,
            })),
        })
    }

    async fn get_tx_status(&self, tx_hash: &str) -> SigwardResult<TxStatusResult> {
        let Some(tx) = self.client.tx(tx_hash).await? else {
            return Ok(TxStatusResult {
                chain: ChainId::Xrpl,
                tx_hash: tx_hash.to_string(),
                state: OnChainTxState::Unknown,
                confirmations: 0,
                block_height: None,
                block_hash: None,
                fee_paid: None,
                failure_reason: None,
            });
        };

        let fee_paid = tx
            .fee
            .as_deref()
            .and_then(|s| s.trim().parse::<u128>().ok())
            .map(Self::drops_to_decimal);

        if !tx.validated {
            return Ok(TxStatusResult {
                chain: ChainId::Xrpl,
                tx_hash: tx.hash,
                state: OnChainTxState::Pending,
                confirmations: 0,
                block_height: tx.ledger_index,
                block_hash: None,
                fee_paid,
                failure_reason: None,
            });
        }

        let tx_result = tx
            .meta
            .as_ref()
            .and_then(|m| m.transaction_result.as_deref())
            .unwrap_or("");

        let (state, failure_reason) = if tx_result == "tesSUCCESS" {
            (OnChainTxState::Confirmed, None)
        } else {
            (
                OnChainTxState::Failed,
                Some(format!("XRPL transaction failed: {tx_result}")),
            )
        };

        let head_ledger = self.client.ledger_current().await.ok();
        let confirmations = match (head_ledger, tx.ledger_index) {
            (Some(head), Some(tx_l)) if head >= tx_l => {
                (head - tx_l + 1).min(u64::from(u32::MAX)) as u32
            }
            _ => 1,
        };

        Ok(TxStatusResult {
            chain: ChainId::Xrpl,
            tx_hash: tx.hash,
            state,
            confirmations,
            block_height: tx.ledger_index,
            block_hash: None,
            fee_paid,
            failure_reason,
        })
    }

    async fn get_latest_block_height(&self) -> SigwardResult<u64> {
        self.client.ledger_current().await
    }
}
