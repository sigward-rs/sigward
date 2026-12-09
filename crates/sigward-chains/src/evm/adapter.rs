//! Unified EVM [`ChainAdapter`] implementation supporting Ethereum (`ETH` + ERC-20)
//! and BNB Smart Chain (`BNB_BSC` + BEP-20).

use alloy::primitives::U256;
use async_trait::async_trait;
use chrono::Utc;
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sigward_models::{AssetConfig, ChainId, FeeLevel, NetworkMode, SigwardError, SigwardResult};
use tracing::debug;

use crate::traits::{
    BuildTxRequest, ChainAdapter, ChainBalance, FeeEstimate, FeeEstimateRequest, OnChainTxState,
    SignedTx, TxBroadcastResult, TxStatusResult, UnsignedTx,
};

use super::abi::{
    atomic_to_decimal, decode_u128_hex, decode_u256_hex, decode_u64_hex, encode_erc20_balance_of,
    encode_erc20_transfer, gwei_to_wei, parse_evm_address, to_checksum_address, u256_to_u128,
    validate_evm_address, validate_tx_hash, wei_to_gwei_decimal, wei_to_native_decimal,
};
use super::config::{EvmChainConfig, DEFAULT_NATIVE_GAS_LIMIT};
use super::rpc::EvmRpcClient;

/// Fallback EIP-1559 priority fees (in wei) when `eth_feeHistory` returns empty rewards.
const FALLBACK_ECON_TIP_WEI: u128 = 1_000_000_000; // 1.0 gwei
const FALLBACK_STD_TIP_WEI: u128 = 1_500_000_000; // 1.5 gwei
const FALLBACK_PRIO_TIP_WEI: u128 = 2_000_000_000; // 2.0 gwei

/// Canonical unsigned EVM transaction payload serialized into `UnsignedTx.unsigned_payload`
/// and consumed by `sigward-signer`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvmUnsignedTxPayload {
    pub chain_id: u64,
    pub nonce: u64,
    pub to: String,
    pub value_wei: String,
    pub data_hex: String,
    pub gas_limit: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_fee_per_gas: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_priority_fee_per_gas: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gas_price: Option<String>,
}

/// Internal gas pricing model for a single tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GasPricing {
    Eip1559 {
        max_fee_per_gas: u128,
        max_priority_fee_per_gas: u128,
    },
    Legacy {
        gas_price: u128,
    },
}

impl GasPricing {
    /// Maximum gas price per unit of gas in wei (used for fee calculation and safety ceiling).
    pub(crate) const fn max_price_wei(&self) -> u128 {
        match *self {
            GasPricing::Eip1559 {
                max_fee_per_gas, ..
            } => max_fee_per_gas,
            GasPricing::Legacy { gas_price } => gas_price,
        }
    }
}

/// Complete tiered gas quote computed from live RPC data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct GasQuote {
    pub gas_limit: u64,
    pub economy: GasPricing,
    pub standard: GasPricing,
    pub priority: GasPricing,
}

impl GasQuote {
    pub(crate) const fn for_level(&self, level: FeeLevel) -> GasPricing {
        match level {
            FeeLevel::Economy => self.economy,
            FeeLevel::Standard => self.standard,
            FeeLevel::Priority => self.priority,
        }
    }
}

/// Unified [`ChainAdapter`] for Ethereum and BNB Smart Chain (native + ERC-20 / BEP-20).
#[derive(Debug)]
pub struct EvmAdapter {
    config: EvmChainConfig,
    rpc: EvmRpcClient,
}

impl EvmAdapter {
    /// Creates a validated [`EvmAdapter`] from an [`EvmChainConfig`].
    pub fn new(config: EvmChainConfig) -> SigwardResult<Self> {
        config.validate()?;
        let rpc = EvmRpcClient::new(config.rpc_url.clone(), config.request_timeout_secs)?;
        Ok(Self { config, rpc })
    }

    /// Returns the immutable EVM chain configuration.
    pub fn config(&self) -> &EvmChainConfig {
        &self.config
    }

    /// Returns the underlying JSON-RPC client (used by [`super::EvmMonitor`] and [`super::EvmSweeper`]).
    pub(crate) fn rpc(&self) -> &EvmRpcClient {
        &self.rpc
    }

    fn ensure_asset_matches_chain(&self, asset: &AssetConfig) -> SigwardResult<()> {
        if asset.chain != self.config.chain {
            return Err(SigwardError::AssetNotSupported(format!(
                "asset {} belongs to chain {}, expected {}",
                asset.asset_id, asset.chain, self.config.chain
            )));
        }
        Ok(())
    }

    fn resolve_contract_address(&self, asset: &AssetConfig) -> SigwardResult<String> {
        let raw = asset.contract_address.as_deref().ok_or_else(|| {
            SigwardError::Configuration(format!(
                "token asset {} is missing contract_address",
                asset.asset_id
            ))
        })?;
        let parsed = parse_evm_address(raw)?;
        Ok(to_checksum_address(&parsed))
    }

    /// Computes live tiered gas pricing (`eth_feeHistory` with `eth_gasPrice` fallback)
    /// and gas limit (21,000 native, `eth_estimateGas` + headroom or configured fallback for tokens).
    pub(crate) async fn quote_gas(
        &self,
        asset: &AssetConfig,
        from: Option<&str>,
        to: &str,
        amount: Decimal,
    ) -> SigwardResult<GasQuote> {
        self.ensure_asset_matches_chain(asset)?;
        let to_addr = parse_evm_address(to)?;
        let from_checksummed = match from {
            Some(f) => Some(to_checksum_address(&parse_evm_address(f)?)),
            None => None,
        };

        let gas_limit = if asset.is_native() {
            self.config.native_gas_limit
        } else {
            let contract = self.resolve_contract_address(asset)?;
            if self.config.use_estimate_gas {
                let amount_atomic = if amount.is_sign_positive() && !amount.is_zero() {
                    asset.to_atomic(amount)?
                } else {
                    1
                };
                let calldata = encode_erc20_transfer(to_addr, U256::from(amount_atomic));
                let data_hex = format!("0x{}", hex::encode(calldata));
                match self
                    .rpc
                    .eth_estimate_gas(
                        from_checksummed.as_deref(),
                        &contract,
                        Some(0),
                        Some(&data_hex),
                    )
                    .await
                {
                    Ok(estimated) if estimated >= DEFAULT_NATIVE_GAS_LIMIT => {
                        let with_headroom = estimated
                            .saturating_mul(self.config.estimate_gas_headroom_bps)
                            .div_ceil(10_000);
                        with_headroom.max(DEFAULT_NATIVE_GAS_LIMIT)
                    }
                    Ok(_) | Err(_) => {
                        debug!(
                            asset = %asset.asset_id,
                            fallback = self.config.erc20_gas_limit,
                            "eth_estimateGas unavailable for token transfer, using configured fallback gas limit"
                        );
                        self.config.erc20_gas_limit
                    }
                }
            } else {
                self.config.erc20_gas_limit
            }
        };

        let (economy, standard, priority) = self.fetch_tiered_gas_prices().await?;

        Ok(GasQuote {
            gas_limit,
            economy,
            standard,
            priority,
        })
    }

    async fn fetch_tiered_gas_prices(&self) -> SigwardResult<(GasPricing, GasPricing, GasPricing)> {
        if self.config.supports_eip1559 {
            match self
                .rpc
                .eth_fee_history(5, "latest", &[25.0, 50.0, 75.0])
                .await
            {
                Ok(history) if !history.base_fee_per_gas.is_empty() => {
                    let next_base_hex = history.base_fee_per_gas.last().expect("checked non-empty");
                    let next_base_fee = decode_u128_hex(next_base_hex)?;

                    let (econ_tip, std_tip, prio_tip) =
                        extract_percentile_tips(history.reward.as_deref())?;

                    let econ_max = next_base_fee.saturating_add(econ_tip).max(1);
                    let std_max = (next_base_fee.saturating_mul(125) / 100)
                        .saturating_add(std_tip)
                        .max(econ_max);
                    let prio_max = (next_base_fee.saturating_mul(150) / 100)
                        .saturating_add(prio_tip)
                        .max(std_max);

                    return Ok((
                        GasPricing::Eip1559 {
                            max_fee_per_gas: econ_max,
                            max_priority_fee_per_gas: econ_tip.min(econ_max),
                        },
                        GasPricing::Eip1559 {
                            max_fee_per_gas: std_max,
                            max_priority_fee_per_gas: std_tip.min(std_max),
                        },
                        GasPricing::Eip1559 {
                            max_fee_per_gas: prio_max,
                            max_priority_fee_per_gas: prio_tip.min(prio_max),
                        },
                    ));
                }
                Ok(_) | Err(_) => {
                    debug!(
                        chain = %self.config.chain,
                        "eth_feeHistory unavailable, falling back to eth_gasPrice"
                    );
                }
            }
        }

        let gas_price = self.rpc.eth_gas_price().await?.max(1);
        let economy = (gas_price.saturating_mul(90) / 100).max(1);
        let standard = gas_price;
        let priority = (gas_price.saturating_mul(125) / 100).max(standard);

        Ok((
            GasPricing::Legacy { gas_price: economy },
            GasPricing::Legacy {
                gas_price: standard,
            },
            GasPricing::Legacy {
                gas_price: priority,
            },
        ))
    }

    /// Builds an unsigned transaction using a pre-fetched [`GasQuote`] (used by both
    /// [`ChainAdapter::build_unsigned_tx`] and [`super::EvmSweeper`] to keep fee math atomic).
    pub(crate) async fn build_unsigned_tx_with_quote(
        &self,
        req: &BuildTxRequest,
        quote: GasQuote,
    ) -> SigwardResult<UnsignedTx> {
        self.ensure_asset_matches_chain(&req.asset)?;

        if req.amount <= Decimal::ZERO {
            return Err(SigwardError::Validation(format!(
                "transfer amount must be positive, got {}",
                req.amount
            )));
        }
        if req.from_derivation_path.trim().is_empty() {
            return Err(SigwardError::Validation(
                "from_derivation_path cannot be empty".to_string(),
            ));
        }

        let from_addr = parse_evm_address(&req.from_address)?;
        let from_checksummed = to_checksum_address(&from_addr);
        let to_addr = parse_evm_address(&req.to_address)?;
        let to_checksummed = to_checksum_address(&to_addr);

        let selected = quote.for_level(req.fee_level);
        let max_allowed_wei = gwei_to_wei(self.config.max_gas_price_gwei);
        if selected.max_price_wei() > max_allowed_wei {
            let current_gwei = wei_to_gwei_decimal(selected.max_price_wei())?;
            return Err(SigwardError::Validation(format!(
                "live gas price ({current_gwei} gwei) exceeds configured safety ceiling ({} gwei) on {}",
                self.config.max_gas_price_gwei, self.config.chain
            )));
        }

        let amount_atomic = req.asset.to_atomic(req.amount)?;

        // Use caller-supplied reserved nonce when present; fall back to pending RPC count only if None.
        let nonce = match req.nonce {
            Some(reserved) => reserved,
            None => {
                self.rpc
                    .eth_get_transaction_count(&from_checksummed, "pending")
                    .await?
            }
        };

        let (tx_to, value_wei, data_hex, token_contract) = if req.asset.is_native() {
            (
                to_checksummed.clone(),
                amount_atomic.to_string(),
                "0x".to_string(),
                None,
            )
        } else {
            let contract = self.resolve_contract_address(&req.asset)?;
            let calldata = encode_erc20_transfer(to_addr, U256::from(amount_atomic));
            (
                contract.clone(),
                "0".to_string(),
                format!("0x{}", hex::encode(calldata)),
                Some(contract),
            )
        };

        let (max_fee_per_gas, max_priority_fee_per_gas, gas_price, tx_type) = match selected {
            GasPricing::Eip1559 {
                max_fee_per_gas,
                max_priority_fee_per_gas,
            } => (
                Some(max_fee_per_gas.to_string()),
                Some(max_priority_fee_per_gas.to_string()),
                None,
                "eip1559",
            ),
            GasPricing::Legacy { gas_price } => (None, None, Some(gas_price.to_string()), "legacy"),
        };

        let payload = EvmUnsignedTxPayload {
            chain_id: self.config.evm_chain_id,
            nonce,
            to: tx_to.clone(),
            value_wei,
            data_hex,
            gas_limit: quote.gas_limit,
            max_fee_per_gas,
            max_priority_fee_per_gas,
            gas_price,
        };

        let unsigned_payload = serde_json::to_vec(&payload).map_err(|e| {
            SigwardError::Internal(format!("failed to serialize EVM unsigned payload: {e}"))
        })?;

        let fee_wei = u128::from(quote.gas_limit)
            .checked_mul(selected.max_price_wei())
            .ok_or_else(|| SigwardError::Validation("gas fee calculation overflow".to_string()))?;
        let estimated_fee = wei_to_native_decimal(fee_wei)?;

        let metadata = json!({
            "evm_chain_id": self.config.evm_chain_id,
            "tx_type": tx_type,
            "nonce": nonce,
            "gas_limit": quote.gas_limit,
            "from": from_checksummed,
            "to": tx_to,
            "recipient": to_checksummed,
            "token_contract": token_contract,
        });

        Ok(UnsignedTx {
            chain: self.config.chain,
            asset_id: req.asset.asset_id.clone(),
            unsigned_payload,
            derivation_paths: vec![req.from_derivation_path.clone()],
            estimated_fee,
            fee_asset_id: req.asset.fee_asset_id.clone(),
            metadata,
        })
    }
}

#[async_trait]
impl ChainAdapter for EvmAdapter {
    fn chain_id(&self) -> ChainId {
        self.config.chain
    }

    fn network(&self) -> NetworkMode {
        self.config.network
    }

    fn validate_address(&self, address: &str) -> bool {
        validate_evm_address(address)
    }

    async fn get_balance(&self, address: &str, asset: &AssetConfig) -> SigwardResult<ChainBalance> {
        self.ensure_asset_matches_chain(asset)?;
        let parsed_addr = parse_evm_address(address)?;
        let checksummed = to_checksum_address(&parsed_addr);

        let balance_u256 = if asset.is_native() {
            self.rpc.eth_get_balance(&checksummed, "latest").await?
        } else {
            let contract = self.resolve_contract_address(asset)?;
            let calldata = encode_erc20_balance_of(parsed_addr);
            let data_hex = format!("0x{}", hex::encode(calldata));
            let raw_result = self.rpc.eth_call(&contract, &data_hex, "latest").await?;
            decode_u256_hex(&raw_result)?
        };

        let atomic_confirmed = u256_to_u128(balance_u256)?;
        let confirmed = atomic_to_decimal(atomic_confirmed, asset.decimals)?;

        Ok(ChainBalance {
            chain: self.config.chain,
            asset_id: asset.asset_id.clone(),
            address: checksummed,
            confirmed,
            unconfirmed: Decimal::ZERO,
            atomic_confirmed,
        })
    }

    async fn estimate_fee(&self, req: &FeeEstimateRequest) -> SigwardResult<FeeEstimate> {
        self.ensure_asset_matches_chain(&req.asset)?;
        if req.amount.is_sign_negative() {
            return Err(SigwardError::Validation(format!(
                "fee estimation amount cannot be negative: {}",
                req.amount
            )));
        }

        let quote = self
            .quote_gas(
                &req.asset,
                req.from_address.as_deref(),
                &req.to_address,
                req.amount,
            )
            .await?;

        let gas = u128::from(quote.gas_limit);
        let economy_wei = gas
            .checked_mul(quote.economy.max_price_wei())
            .ok_or_else(|| SigwardError::Validation("economy fee overflow".to_string()))?;
        let standard_wei = gas
            .checked_mul(quote.standard.max_price_wei())
            .ok_or_else(|| SigwardError::Validation("standard fee overflow".to_string()))?;
        let priority_wei = gas
            .checked_mul(quote.priority.max_price_wei())
            .ok_or_else(|| SigwardError::Validation("priority fee overflow".to_string()))?;

        let selected_price = quote.for_level(req.fee_level).max_price_wei();
        let unit_price_gwei = wei_to_gwei_decimal(selected_price)?;

        Ok(FeeEstimate {
            chain: self.config.chain,
            fee_asset_id: req.asset.fee_asset_id.clone(),
            economy: wei_to_native_decimal(economy_wei)?,
            standard: wei_to_native_decimal(standard_wei)?,
            priority: wei_to_native_decimal(priority_wei)?,
            unit_price: Some(format!("{unit_price_gwei} gwei")),
            gas_limit: Some(quote.gas_limit),
        })
    }

    async fn build_unsigned_tx(&self, req: &BuildTxRequest) -> SigwardResult<UnsignedTx> {
        let quote = self
            .quote_gas(
                &req.asset,
                Some(req.from_address.as_str()),
                &req.to_address,
                req.amount,
            )
            .await?;
        self.build_unsigned_tx_with_quote(req, quote).await
    }

    async fn broadcast_tx(&self, signed: &SignedTx) -> SigwardResult<TxBroadcastResult> {
        if signed.chain != self.config.chain {
            return Err(SigwardError::ChainNotSupported(format!(
                "signed tx chain {} does not match adapter chain {}",
                signed.chain, self.config.chain
            )));
        }
        if signed.signed_payload.is_empty() {
            return Err(SigwardError::BroadcastFailed(
                "signed EVM transaction payload is empty".to_string(),
            ));
        }

        let raw_tx_hex = format!("0x{}", hex::encode(&signed.signed_payload));
        let tx_hash = self.rpc.eth_send_raw_transaction(&raw_tx_hex).await?;
        validate_tx_hash(&tx_hash).map_err(|e| {
            SigwardError::BroadcastFailed(format!("RPC returned invalid EVM tx hash: {e}"))
        })?;

        Ok(TxBroadcastResult {
            chain: self.config.chain,
            tx_hash: tx_hash.clone(),
            accepted_at: Utc::now(),
            raw_response: Some(json!({ "tx_hash": tx_hash })),
        })
    }

    async fn get_tx_status(&self, tx_hash: &str) -> SigwardResult<TxStatusResult> {
        validate_tx_hash(tx_hash)?;

        if let Some(receipt) = self.rpc.eth_get_transaction_receipt(tx_hash).await? {
            let block_height = decode_u64_hex(&receipt.block_number)?;
            let latest_block = self.rpc.eth_block_number().await?;
            let confirmations = if latest_block >= block_height {
                u32::try_from(latest_block - block_height + 1).unwrap_or(u32::MAX)
            } else {
                0
            };

            let fee_paid = match (&receipt.gas_used, &receipt.effective_gas_price) {
                (Some(gas_hex), Some(price_hex)) => {
                    let gas_used = decode_u128_hex(gas_hex)?;
                    let eff_price = decode_u128_hex(price_hex)?;
                    gas_used
                        .checked_mul(eff_price)
                        .map(wei_to_native_decimal)
                        .transpose()?
                }
                _ => None,
            };

            let status_code = match receipt.status.as_deref() {
                Some(s) => decode_u64_hex(s)?,
                None => 1,
            };

            let (state, failure_reason) = if status_code == 0 {
                (
                    OnChainTxState::Failed,
                    Some("EVM transaction reverted on-chain (status 0x0)".to_string()),
                )
            } else if confirmations >= self.config.required_confirmations {
                (OnChainTxState::Confirmed, None)
            } else {
                (OnChainTxState::Confirming, None)
            };

            return Ok(TxStatusResult {
                chain: self.config.chain,
                tx_hash: receipt.transaction_hash,
                state,
                confirmations,
                block_height: Some(block_height),
                block_hash: Some(receipt.block_hash),
                fee_paid,
                failure_reason,
            });
        }

        if let Some(tx) = self.rpc.eth_get_transaction_by_hash(tx_hash).await? {
            let (state, block_height, confirmations) = match tx.block_number.as_deref() {
                Some(bn) => (OnChainTxState::Confirming, Some(decode_u64_hex(bn)?), 1),
                None => (OnChainTxState::Pending, None, 0),
            };
            return Ok(TxStatusResult {
                chain: self.config.chain,
                tx_hash: tx.hash,
                state,
                confirmations,
                block_height,
                block_hash: tx.block_hash,
                fee_paid: None,
                failure_reason: None,
            });
        }

        Ok(TxStatusResult {
            chain: self.config.chain,
            tx_hash: tx_hash.to_string(),
            state: OnChainTxState::Unknown,
            confirmations: 0,
            block_height: None,
            block_hash: None,
            fee_paid: None,
            failure_reason: None,
        })
    }

    async fn get_latest_block_height(&self) -> SigwardResult<u64> {
        self.rpc.eth_block_number().await
    }
}

/// Extracts median 25th, 50th, and 75th percentile priority fees from `eth_feeHistory.reward`.
fn extract_percentile_tips(reward: Option<&[Vec<String>]>) -> SigwardResult<(u128, u128, u128)> {
    let Some(blocks) = reward else {
        return Ok((
            FALLBACK_ECON_TIP_WEI,
            FALLBACK_STD_TIP_WEI,
            FALLBACK_PRIO_TIP_WEI,
        ));
    };

    let mut p25 = Vec::new();
    let mut p50 = Vec::new();
    let mut p75 = Vec::new();

    for row in blocks {
        if let Some(v) = row.first() {
            p25.push(decode_u128_hex(v)?);
        }
        if let Some(v) = row.get(1) {
            p50.push(decode_u128_hex(v)?);
        }
        if let Some(v) = row.get(2) {
            p75.push(decode_u128_hex(v)?);
        }
    }

    let econ = median_u128(&mut p25).unwrap_or(FALLBACK_ECON_TIP_WEI);
    let std = median_u128(&mut p50)
        .unwrap_or(FALLBACK_STD_TIP_WEI)
        .max(econ);
    let prio = median_u128(&mut p75)
        .unwrap_or(FALLBACK_PRIO_TIP_WEI)
        .max(std);

    Ok((econ, std, prio))
}

fn median_u128(values: &mut [u128]) -> Option<u128> {
    if values.is_empty() {
        return None;
    }
    values.sort_unstable();
    let mid = values.len() / 2;
    if values.len() % 2 == 1 {
        Some(values[mid])
    } else {
        Some(values[mid - 1].saturating_add(values[mid]) / 2)
    }
}
