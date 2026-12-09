//! [`ChainAdapter`] implementation for TRON (`TRX` and TRC-20 tokens).

use async_trait::async_trait;
use chrono::Utc;
use rust_decimal::Decimal;
use sigward_models::{
    AssetConfig, ChainId, NetworkMode, SigwardError, SigwardResult, TokenStandard,
};

use crate::traits::{
    BuildTxRequest, ChainAdapter, ChainBalance, FeeEstimate, FeeEstimateRequest, OnChainTxState,
    SignedTx, TxBroadcastResult, TxStatusResult, UnsignedTx,
};

use super::address::{
    base58_to_hex41, decode_tron_message, decode_u256_hex_to_u128, encode_balance_of_params,
    encode_transfer_params, sun_to_trx, trx_to_sun_ceil, validate_tron_address, verify_tx_id,
    TRC20_BALANCE_OF_SELECTOR, TRC20_TRANSFER_SELECTOR,
};
use super::client::{
    CreateTransactionRequest, TriggerConstantContractRequest, TriggerSmartContractRequest,
    TronClient, TronConfig, TronUnsignedTxPayload,
};

/// Fallback energy price in sun per energy unit if `getEnergyFee` is missing from chain parameters.
const DEFAULT_ENERGY_PRICE_SUN: u64 = 420;

/// Fallback bandwidth price in sun per byte if `getTransactionFee` is missing from chain parameters.
const DEFAULT_BANDWIDTH_PRICE_SUN: u64 = 1_000;

/// Typical serialized byte size for a native `TransferContract` transaction.
const NATIVE_TX_BANDWIDTH_BYTES: u64 = 270;

/// Typical serialized byte size for a TRC-20 `TriggerSmartContract` transaction.
const TRC20_TX_BANDWIDTH_BYTES: u64 = 350;

/// Fallback TRC-20 transfer energy estimate when constant simulation returns zero.
const FALLBACK_TRC20_ENERGY: u64 = 65_000;

/// TRON [`ChainAdapter`] supporting native `TRX` and TRC-20 tokens via Tron FullNode / TronGrid HTTP API.
#[derive(Debug, Clone)]
pub struct TronAdapter {
    client: TronClient,
    config: TronConfig,
}

impl TronAdapter {
    /// Creates a new [`TronAdapter`] from [`TronConfig`].
    pub fn new(config: TronConfig) -> SigwardResult<Self> {
        let client = TronClient::new(&config)?;
        Ok(Self { client, config })
    }

    /// Returns a reference to the underlying [`TronClient`].
    pub fn client(&self) -> &TronClient {
        &self.client
    }

    /// Returns the adapter's [`TronConfig`].
    pub fn config(&self) -> &TronConfig {
        &self.config
    }

    fn ensure_tron_asset(&self, asset: &AssetConfig) -> SigwardResult<()> {
        if asset.chain != ChainId::Tron {
            return Err(SigwardError::ChainNotSupported(format!(
                "TronAdapter cannot handle asset {} on chain {}",
                asset.asset_id, asset.chain
            )));
        }
        if asset.is_token() && asset.token_standard != Some(TokenStandard::Trc20) {
            return Err(SigwardError::AssetNotSupported(format!(
                "TronAdapter only supports TRC-20 tokens, got {:?} for {}",
                asset.token_standard, asset.asset_id
            )));
        }
        Ok(())
    }

    fn extract_unsigned_payload(
        &self,
        tx_obj: &serde_json::Value,
    ) -> SigwardResult<TronUnsignedTxPayload> {
        if let Some(err) = tx_obj.get("Error").and_then(|v| v.as_str()) {
            return Err(SigwardError::Rpc(format!(
                "TRON node rejected transaction build: {}",
                decode_tron_message(err)
            )));
        }

        let tx_id = tx_obj.get("txID").and_then(|v| v.as_str()).ok_or_else(|| {
            SigwardError::Rpc("TRON unsigned transaction missing 'txID'".to_string())
        })?;
        let raw_data_hex = tx_obj
            .get("raw_data_hex")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                SigwardError::Rpc("TRON unsigned transaction missing 'raw_data_hex'".to_string())
            })?;
        let raw_data = tx_obj.get("raw_data").cloned().ok_or_else(|| {
            SigwardError::Rpc("TRON unsigned transaction missing 'raw_data'".to_string())
        })?;

        let verified_tx_id = verify_tx_id(tx_id, raw_data_hex)?;

        Ok(TronUnsignedTxPayload {
            tx_id: verified_tx_id,
            raw_data,
            raw_data_hex: raw_data_hex.to_string(),
        })
    }

    async fn estimate_trc20_energy(
        &self,
        contract_hex41: &str,
        owner_hex41: &str,
        to_base58: &str,
        amount_atomic: u128,
    ) -> SigwardResult<u64> {
        let parameter = encode_transfer_params(to_base58, amount_atomic)?;
        let resp = self
            .client
            .trigger_constant_contract(&TriggerConstantContractRequest {
                owner_address: owner_hex41.to_string(),
                contract_address: contract_hex41.to_string(),
                function_selector: TRC20_TRANSFER_SELECTOR.to_string(),
                parameter,
                visible: false,
            })
            .await?;

        let energy_used = resp.energy_used.unwrap_or(0);
        let energy_penalty = resp.energy_penalty.unwrap_or(0);
        let total = energy_used.saturating_add(energy_penalty);

        if total > 0 {
            Ok(total)
        } else {
            Ok(FALLBACK_TRC20_ENERGY)
        }
    }
}

#[async_trait]
impl ChainAdapter for TronAdapter {
    fn chain_id(&self) -> ChainId {
        ChainId::Tron
    }

    fn network(&self) -> NetworkMode {
        self.config.network
    }

    fn validate_address(&self, address: &str) -> bool {
        validate_tron_address(address)
    }

    async fn get_balance(&self, address: &str, asset: &AssetConfig) -> SigwardResult<ChainBalance> {
        self.ensure_tron_asset(asset)?;
        let addr_hex41 = base58_to_hex41(address)?;

        let atomic_confirmed: u128 = if asset.is_native() {
            let account = self.client.get_account(&addr_hex41).await?;
            u128::from(account.balance.unwrap_or(0))
        } else {
            let contract_addr = asset.contract_address.as_deref().ok_or_else(|| {
                SigwardError::Configuration(format!(
                    "TRC-20 asset {} is missing contract_address",
                    asset.asset_id
                ))
            })?;
            let contract_hex41 = base58_to_hex41(contract_addr)?;
            let parameter = encode_balance_of_params(address)?;

            let resp = self
                .client
                .trigger_constant_contract(&TriggerConstantContractRequest {
                    owner_address: addr_hex41,
                    contract_address: contract_hex41,
                    function_selector: TRC20_BALANCE_OF_SELECTOR.to_string(),
                    parameter,
                    visible: false,
                })
                .await?;

            if let Some(ref ret) = resp.result {
                if !ret.is_ok() {
                    return Err(SigwardError::Rpc(format!(
                        "TRC-20 balanceOf failed for {}: {}",
                        asset.asset_id,
                        ret.format_error()
                    )));
                }
            }

            match resp.constant_result.first() {
                Some(hex_val) => decode_u256_hex_to_u128(hex_val)?,
                None => 0,
            }
        };

        Ok(ChainBalance {
            chain: ChainId::Tron,
            asset_id: asset.asset_id.clone(),
            address: address.to_string(),
            confirmed: asset.from_atomic(atomic_confirmed),
            unconfirmed: Decimal::ZERO,
            atomic_confirmed,
        })
    }

    async fn estimate_fee(&self, req: &FeeEstimateRequest) -> SigwardResult<FeeEstimate> {
        self.ensure_tron_asset(&req.asset)?;
        if !validate_tron_address(&req.to_address) {
            return Err(SigwardError::InvalidAddress(format!(
                "invalid TRON destination address: {}",
                req.to_address
            )));
        }
        if let Some(ref from) = req.from_address {
            if !validate_tron_address(from) {
                return Err(SigwardError::InvalidAddress(format!(
                    "invalid TRON source address: {from}"
                )));
            }
        }

        let params = self.client.get_chain_parameters().await?;
        let energy_price_sun = params
            .get_param("getEnergyFee")
            .unwrap_or(DEFAULT_ENERGY_PRICE_SUN);
        let bandwidth_price_sun = params
            .get_param("getTransactionFee")
            .unwrap_or(DEFAULT_BANDWIDTH_PRICE_SUN);

        if req.asset.is_native() {
            let base_sun = u128::from(NATIVE_TX_BANDWIDTH_BYTES)
                .saturating_mul(u128::from(bandwidth_price_sun));
            let standard_sun = base_sun.saturating_mul(115) / 100;
            let priority_sun = base_sun.saturating_mul(150) / 100;

            return Ok(FeeEstimate {
                chain: ChainId::Tron,
                fee_asset_id: req.asset.fee_asset_id.clone(),
                economy: sun_to_trx(base_sun),
                standard: sun_to_trx(standard_sun),
                priority: sun_to_trx(priority_sun),
                unit_price: Some(format!("{bandwidth_price_sun} sun/bandwidth")),
                gas_limit: Some(NATIVE_TX_BANDWIDTH_BYTES),
            });
        }

        let contract_addr = req.asset.contract_address.as_deref().ok_or_else(|| {
            SigwardError::Configuration(format!(
                "TRC-20 asset {} is missing contract_address",
                req.asset.asset_id
            ))
        })?;
        let contract_hex41 = base58_to_hex41(contract_addr)?;
        let owner_hex41 = match req.from_address.as_deref() {
            Some(from) => base58_to_hex41(from)?,
            None => base58_to_hex41(&req.to_address)?,
        };
        let amount_atomic = req.asset.to_atomic(req.amount)?;

        let energy_estimate = self
            .estimate_trc20_energy(
                &contract_hex41,
                &owner_hex41,
                &req.to_address,
                amount_atomic,
            )
            .await?;

        let energy_cost_sun =
            u128::from(energy_estimate).saturating_mul(u128::from(energy_price_sun));
        let bandwidth_cost_sun =
            u128::from(TRC20_TX_BANDWIDTH_BYTES).saturating_mul(u128::from(bandwidth_price_sun));
        let base_sun = energy_cost_sun.saturating_add(bandwidth_cost_sun);
        let standard_sun = base_sun.saturating_mul(120) / 100;
        let priority_sun = base_sun.saturating_mul(150) / 100;

        Ok(FeeEstimate {
            chain: ChainId::Tron,
            fee_asset_id: req.asset.fee_asset_id.clone(),
            economy: sun_to_trx(base_sun),
            standard: sun_to_trx(standard_sun),
            priority: sun_to_trx(priority_sun),
            unit_price: Some(format!(
                "{energy_price_sun} sun/energy, {bandwidth_price_sun} sun/bandwidth"
            )),
            gas_limit: Some(energy_estimate),
        })
    }

    async fn build_unsigned_tx(&self, req: &BuildTxRequest) -> SigwardResult<UnsignedTx> {
        self.ensure_tron_asset(&req.asset)?;

        if req.from_derivation_path.trim().is_empty() {
            return Err(SigwardError::Validation(
                "from_derivation_path cannot be empty".to_string(),
            ));
        }
        if req.amount <= Decimal::ZERO {
            return Err(SigwardError::Validation(format!(
                "transfer amount must be positive, got {}",
                req.amount
            )));
        }

        let owner_hex41 = base58_to_hex41(&req.from_address)?;
        let to_hex41 = base58_to_hex41(&req.to_address)?;
        let amount_atomic = req.asset.to_atomic(req.amount)?;

        let fee_quote = self
            .estimate_fee(&FeeEstimateRequest {
                asset: req.asset.clone(),
                from_address: Some(req.from_address.clone()),
                to_address: req.to_address.clone(),
                amount: req.amount,
                fee_level: req.fee_level,
            })
            .await?;
        let estimated_fee = fee_quote.for_level(req.fee_level);

        let (payload, fee_limit_sun_opt) = if req.asset.is_native() {
            let amount_sun = u64::try_from(amount_atomic).map_err(|_| {
                SigwardError::Validation(format!(
                    "TRX amount overflows u64 sun range: {amount_atomic}"
                ))
            })?;
            if amount_sun > i64::MAX as u64 {
                return Err(SigwardError::Validation(format!(
                    "TRX amount exceeds signed 64-bit sun limit: {amount_sun}"
                )));
            }

            let raw_tx = self
                .client
                .create_transaction(&CreateTransactionRequest {
                    owner_address: owner_hex41,
                    to_address: to_hex41,
                    amount: amount_sun,
                    visible: false,
                })
                .await?;
            let payload = self.extract_unsigned_payload(&raw_tx)?;
            (payload, None)
        } else {
            let contract_addr = req.asset.contract_address.as_deref().ok_or_else(|| {
                SigwardError::Configuration(format!(
                    "TRC-20 asset {} is missing contract_address",
                    req.asset.asset_id
                ))
            })?;
            let contract_hex41 = base58_to_hex41(contract_addr)?;
            let parameter = encode_transfer_params(&req.to_address, amount_atomic)?;

            let fee_limit_sun = req
                .metadata
                .get("fee_limit_sun")
                .and_then(|v| v.as_u64())
                .unwrap_or_else(|| {
                    let est_sun = trx_to_sun_ceil(estimated_fee)
                        .unwrap_or(self.config.min_trc20_fee_limit_sun);
                    let with_headroom = est_sun.saturating_mul(120) / 100;
                    let ceiling = self.config.max_trc20_fee_limit_sun.max(with_headroom);
                    with_headroom
                        .max(self.config.min_trc20_fee_limit_sun)
                        .min(ceiling)
                });

            let resp = self
                .client
                .trigger_smart_contract(&TriggerSmartContractRequest {
                    owner_address: owner_hex41,
                    contract_address: contract_hex41,
                    function_selector: TRC20_TRANSFER_SELECTOR.to_string(),
                    parameter,
                    fee_limit: fee_limit_sun,
                    call_value: 0,
                    visible: false,
                })
                .await?;

            if let Some(ref ret) = resp.result {
                if !ret.is_ok() {
                    return Err(SigwardError::Rpc(format!(
                        "TRON triggersmartcontract failed for {}: {}",
                        req.asset.asset_id,
                        ret.format_error()
                    )));
                }
            }

            let tx_obj = resp.transaction.ok_or_else(|| {
                SigwardError::Rpc(
                    "TRON triggersmartcontract response missing 'transaction'".to_string(),
                )
            })?;
            let payload = self.extract_unsigned_payload(&tx_obj)?;
            (payload, Some(fee_limit_sun))
        };

        let tx_id = payload.tx_id.clone();
        let unsigned_payload = serde_json::to_vec(&payload).map_err(|e| {
            SigwardError::Internal(format!("failed to serialize TRON unsigned payload: {e}"))
        })?;

        let mut metadata = serde_json::json!({
            "tx_id": tx_id,
        });
        if let Some(limit) = fee_limit_sun_opt {
            metadata["fee_limit_sun"] = serde_json::json!(limit);
        }

        Ok(UnsignedTx {
            chain: ChainId::Tron,
            asset_id: req.asset.asset_id.clone(),
            unsigned_payload,
            derivation_paths: vec![req.from_derivation_path.clone()],
            estimated_fee,
            fee_asset_id: req.asset.fee_asset_id.clone(),
            metadata,
        })
    }

    async fn broadcast_tx(&self, signed: &SignedTx) -> SigwardResult<TxBroadcastResult> {
        if signed.chain != ChainId::Tron {
            return Err(SigwardError::ChainNotSupported(format!(
                "TronAdapter cannot broadcast tx for chain {}",
                signed.chain
            )));
        }

        let signed_json: serde_json::Value = serde_json::from_slice(&signed.signed_payload)
            .map_err(|e| {
                SigwardError::Validation(format!(
                    "signed TRON payload must be valid UTF-8 JSON: {e}"
                ))
            })?;

        let has_signature = signed_json
            .get("signature")
            .and_then(|v| v.as_array())
            .is_some_and(|sigs| !sigs.is_empty());
        if !has_signature {
            return Err(SigwardError::Validation(
                "signed TRON payload is missing non-empty 'signature' array".to_string(),
            ));
        }

        let resp = self.client.broadcast_transaction(&signed_json).await?;
        let raw_response = serde_json::to_value(&resp).ok();

        if resp.result != Some(true) {
            return Err(SigwardError::BroadcastFailed(format!(
                "TRON broadcast rejected: {}",
                resp.format_error()
            )));
        }

        let tx_hash = resp
            .txid
            .filter(|s| !s.trim().is_empty())
            .or_else(|| signed.tx_hash.clone())
            .or_else(|| {
                signed_json
                    .get("txID")
                    .and_then(|v| v.as_str())
                    .map(ToString::to_string)
            })
            .ok_or_else(|| {
                SigwardError::BroadcastFailed(
                    "TRON broadcast succeeded without returning a txID".to_string(),
                )
            })?;

        Ok(TxBroadcastResult {
            chain: ChainId::Tron,
            tx_hash,
            accepted_at: Utc::now(),
            raw_response,
        })
    }

    async fn get_tx_status(&self, tx_hash: &str) -> SigwardResult<TxStatusResult> {
        let tx_id = tx_hash.trim();
        if tx_id.is_empty() {
            return Err(SigwardError::Validation(
                "tx_hash cannot be empty".to_string(),
            ));
        }

        let tx_opt = self.client.get_transaction_by_id(tx_id).await?;
        let info_opt = self.client.get_transaction_info_by_id(tx_id).await?;

        if tx_opt.is_none() && info_opt.is_none() {
            return Ok(TxStatusResult {
                chain: ChainId::Tron,
                tx_hash: tx_id.to_string(),
                state: OnChainTxState::Unknown,
                confirmations: 0,
                block_height: None,
                block_hash: None,
                fee_paid: None,
                failure_reason: None,
            });
        }

        let contract_ret = tx_opt
            .as_ref()
            .and_then(|t| t.contract_ret())
            .map(ToString::to_string);

        let Some(info) = info_opt else {
            // Transaction exists on FullNode but receipt/block info is not yet indexed.
            let (state, failure_reason) = match contract_ret.as_deref() {
                Some("SUCCESS") | None => (OnChainTxState::Pending, None),
                Some(other) => (OnChainTxState::Failed, Some(format!("contractRet={other}"))),
            };
            return Ok(TxStatusResult {
                chain: ChainId::Tron,
                tx_hash: tx_id.to_string(),
                state,
                confirmations: 0,
                block_height: None,
                block_hash: None,
                fee_paid: None,
                failure_reason,
            });
        };

        let fee_paid = info.fee.map(|sun| sun_to_trx(u128::from(sun)));
        let block_height = info.block_number;

        let now_block = self.client.get_now_block().await?;
        let latest_height = now_block.height().ok_or_else(|| {
            SigwardError::Rpc("TRON getnowblock missing block_header.raw_data.number".to_string())
        })?;

        let confirmations = match block_height {
            Some(bh) if latest_height >= bh => {
                (latest_height - bh + 1).min(u64::from(u32::MAX)) as u32
            }
            _ => 0,
        };

        // Determine failure strictly from info.result, receipt.result, and tx.ret[0].contractRet.
        let mut failure_reason: Option<String> = None;
        if info.result.as_deref() == Some("FAILED") {
            let detail = info
                .res_message
                .as_deref()
                .map(decode_tron_message)
                .filter(|s| !s.is_empty());
            let receipt_res = info
                .receipt
                .as_ref()
                .and_then(|r| r.result.as_deref())
                .map(ToString::to_string);
            failure_reason = Some(match (receipt_res, detail) {
                (Some(r), Some(d)) => format!("{r}: {d}"),
                (Some(r), None) => r,
                (None, Some(d)) => d,
                (None, None) => "FAILED".to_string(),
            });
        } else if let Some(r) = info.receipt.as_ref().and_then(|r| r.result.as_deref()) {
            if r != "SUCCESS" {
                failure_reason = Some(r.to_string());
            }
        }

        if failure_reason.is_none() {
            if let Some(ref cr) = contract_ret {
                if cr != "SUCCESS" {
                    failure_reason = Some(format!("contractRet={cr}"));
                }
            }
        }

        let state = if failure_reason.is_some() {
            OnChainTxState::Failed
        } else if confirmations >= self.config.required_confirmations {
            OnChainTxState::Confirmed
        } else if confirmations > 0 {
            OnChainTxState::Confirming
        } else {
            OnChainTxState::Pending
        };

        Ok(TxStatusResult {
            chain: ChainId::Tron,
            tx_hash: tx_id.to_string(),
            state,
            confirmations,
            block_height,
            block_hash: None,
            fee_paid,
            failure_reason,
        })
    }

    async fn get_latest_block_height(&self) -> SigwardResult<u64> {
        let block = self.client.get_now_block().await?;
        block.height().ok_or_else(|| {
            SigwardError::Rpc("TRON getnowblock missing block_header.raw_data.number".to_string())
        })
    }
}
