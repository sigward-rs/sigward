//! [`ChainAdapter`] implementation for UTXO chains (`Bitcoin`, `Litecoin`, `Dogecoin`).

use async_trait::async_trait;
use chrono::Utc;
use sigward_models::{AssetConfig, ChainId, NetworkMode, SigwardError, SigwardResult};

use crate::traits::{
    BuildTxRequest, ChainAdapter, ChainBalance, FeeEstimate, FeeEstimateRequest, OnChainTxState,
    SignedTx, TxBroadcastResult, TxStatusResult, UnsignedTx,
};
use crate::utxo::address::{address_to_script_pubkey_hex, validate_address};
use crate::utxo::client::{RawUtxo, TieredFeeRates, UtxoRpcClient};
use crate::utxo::params::{
    compute_fee_satoshis, decimal_to_satoshis, estimate_output_vbytes, satoshis_to_decimal,
    signed_satoshis_to_decimal, UtxoChainParams, UtxoConfig,
};
use crate::utxo::tx_builder::select_and_build_tx;

/// Unified UTXO [`ChainAdapter`] supporting Bitcoin, Litecoin, and Dogecoin
/// across both Mainnet and Testnet over Esplora/Mempool.space or Blockbook v2.
#[derive(Debug, Clone)]
pub struct UtxoAdapter {
    client: UtxoRpcClient,
    params: UtxoChainParams,
    required_confirmations: u32,
}

impl UtxoAdapter {
    pub fn new(config: UtxoConfig) -> SigwardResult<Self> {
        let params = config.params;
        let required_confirmations = config.required_confirmations;
        let client = UtxoRpcClient::new(config)?;
        Ok(Self {
            client,
            params,
            required_confirmations,
        })
    }

    pub fn bitcoin(network: NetworkMode, rpc_url: impl Into<String>) -> SigwardResult<Self> {
        Self::new(UtxoConfig::new(ChainId::Bitcoin, network, rpc_url)?)
    }

    pub fn litecoin(network: NetworkMode, rpc_url: impl Into<String>) -> SigwardResult<Self> {
        Self::new(UtxoConfig::new(ChainId::Litecoin, network, rpc_url)?)
    }

    pub fn dogecoin(network: NetworkMode, rpc_url: impl Into<String>) -> SigwardResult<Self> {
        Self::new(UtxoConfig::new(ChainId::Dogecoin, network, rpc_url)?)
    }

    pub fn params(&self) -> &UtxoChainParams {
        &self.params
    }

    pub fn config(&self) -> &UtxoConfig {
        self.client.config()
    }

    pub fn client(&self) -> &UtxoRpcClient {
        &self.client
    }

    pub fn required_confirmations(&self) -> u32 {
        self.required_confirmations
    }

    /// Fetches clamped monotonic live fee rates (`sat/vB`) from the configured backend.
    pub async fn estimate_fee_rates(&self) -> SigwardResult<TieredFeeRates> {
        self.client.get_fee_rates().await
    }

    /// Lists live unspent outputs for a validated address.
    pub async fn list_utxos(&self, address: &str) -> SigwardResult<Vec<RawUtxo>> {
        if !validate_address(address, &self.params) {
            return Err(SigwardError::InvalidAddress(format!(
                "invalid {} ({}) address: {address}",
                self.params.chain, self.params.network
            )));
        }
        self.client.list_utxos(address).await
    }

    fn ensure_native_asset(&self, asset: &AssetConfig) -> SigwardResult<()> {
        if asset.chain != self.params.chain {
            return Err(SigwardError::AssetNotSupported(format!(
                "asset {} belongs to chain {}, expected {}",
                asset.asset_id, asset.chain, self.params.chain
            )));
        }
        if !asset.is_native() {
            return Err(SigwardError::AssetNotSupported(format!(
                "UTXO chain {} only supports native currency, got token {}",
                self.params.chain, asset.asset_id
            )));
        }
        Ok(())
    }

    pub(crate) async fn query_tx_status(&self, tx_hash: &str) -> SigwardResult<TxStatusResult> {
        let trimmed = tx_hash.trim();
        if trimmed.len() != 64 || hex::decode(trimmed).is_err() {
            return Err(SigwardError::Validation(format!(
                "invalid UTXO transaction hash: '{tx_hash}'"
            )));
        }

        let Some(raw) = self.client.get_tx_status(trimmed).await? else {
            return Ok(TxStatusResult {
                chain: self.params.chain,
                tx_hash: trimmed.to_string(),
                state: OnChainTxState::Unknown,
                confirmations: 0,
                block_height: None,
                block_hash: None,
                fee_paid: None,
                failure_reason: None,
            });
        };

        let state = if !raw.confirmed && raw.confirmations == 0 {
            OnChainTxState::Pending
        } else if raw.confirmations >= self.required_confirmations {
            OnChainTxState::Confirmed
        } else {
            OnChainTxState::Confirming
        };

        Ok(TxStatusResult {
            chain: self.params.chain,
            tx_hash: raw.tx_hash,
            state,
            confirmations: raw.confirmations,
            block_height: raw.block_height,
            block_hash: raw.block_hash,
            fee_paid: raw.fee_satoshis.map(satoshis_to_decimal),
            failure_reason: None,
        })
    }
}

#[async_trait]
impl ChainAdapter for UtxoAdapter {
    fn chain_id(&self) -> ChainId {
        self.params.chain
    }

    fn network(&self) -> NetworkMode {
        self.params.network
    }

    fn validate_address(&self, address: &str) -> bool {
        validate_address(address, &self.params)
    }

    async fn get_balance(&self, address: &str, asset: &AssetConfig) -> SigwardResult<ChainBalance> {
        self.ensure_native_asset(asset)?;
        if !validate_address(address, &self.params) {
            return Err(SigwardError::InvalidAddress(format!(
                "invalid {} ({}) address: {address}",
                self.params.chain, self.params.network
            )));
        }

        let raw = self.client.get_address_balance(address).await?;
        Ok(ChainBalance {
            chain: self.params.chain,
            asset_id: asset.asset_id.clone(),
            address: address.to_string(),
            confirmed: satoshis_to_decimal(raw.confirmed_sats),
            unconfirmed: signed_satoshis_to_decimal(raw.unconfirmed_sats),
            atomic_confirmed: u128::from(raw.confirmed_sats),
        })
    }

    async fn estimate_fee(&self, req: &FeeEstimateRequest) -> SigwardResult<FeeEstimate> {
        self.ensure_native_asset(&req.asset)?;

        let dest_out_vbytes = if req.to_address.trim().is_empty() {
            self.params.default_output_vbytes()
        } else {
            let script = address_to_script_pubkey_hex(&req.to_address, &self.params)?;
            estimate_output_vbytes(&script)
        };

        // Typical 1-input, 2-output (recipient + change) transfer virtual size.
        let estimated_vbytes = self
            .params
            .tx_overhead_vbytes(self.params.supports_segwit)
            .saturating_add(self.params.default_input_vbytes())
            .saturating_add(dest_out_vbytes)
            .saturating_add(self.params.default_output_vbytes());

        let rates = self.client.get_fee_rates().await?;
        let economy_sats = compute_fee_satoshis(estimated_vbytes, rates.economy)?;
        let standard_sats = compute_fee_satoshis(estimated_vbytes, rates.standard)?;
        let priority_sats = compute_fee_satoshis(estimated_vbytes, rates.priority)?;

        Ok(FeeEstimate {
            chain: self.params.chain,
            fee_asset_id: req.asset.fee_asset_id.clone(),
            economy: satoshis_to_decimal(economy_sats),
            standard: satoshis_to_decimal(standard_sats),
            priority: satoshis_to_decimal(priority_sats),
            unit_price: Some(format!("{} sat/vB", rates.for_level(req.fee_level))),
            gas_limit: Some(estimated_vbytes),
        })
    }

    async fn build_unsigned_tx(&self, req: &BuildTxRequest) -> SigwardResult<UnsignedTx> {
        self.ensure_native_asset(&req.asset)?;

        if !validate_address(&req.to_address, &self.params) {
            return Err(SigwardError::InvalidAddress(format!(
                "invalid {} ({}) destination address: {}",
                self.params.chain, self.params.network, req.to_address
            )));
        }

        let change_address = req
            .change_address
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&req.from_address);
        if !validate_address(change_address, &self.params) {
            return Err(SigwardError::InvalidAddress(format!(
                "invalid {} ({}) change address: {change_address}",
                self.params.chain, self.params.network
            )));
        }

        let send_amount_sats = decimal_to_satoshis(req.amount)?;
        let fee_rate = if let Some(override_rate) = req
            .metadata
            .get("fee_rate_sat_per_vb")
            .and_then(|v| v.as_u64())
        {
            self.params.fee_bounds.clamp(override_rate)
        } else {
            let rates = self.client.get_fee_rates().await?;
            rates.for_level(req.fee_level)
        };

        let built = select_and_build_tx(
            &self.params,
            &req.utxos,
            &req.to_address,
            change_address,
            send_amount_sats,
            fee_rate,
        )?;

        let unsigned_payload = serde_json::to_vec(&built.payload).map_err(|e| {
            SigwardError::Internal(format!("failed to serialize unsigned UTXO payload: {e}"))
        })?;

        Ok(UnsignedTx {
            chain: self.params.chain,
            asset_id: req.asset.asset_id.clone(),
            unsigned_payload,
            derivation_paths: built.derivation_paths,
            estimated_fee: satoshis_to_decimal(built.fee_satoshis),
            fee_asset_id: req.asset.fee_asset_id.clone(),
            metadata: serde_json::json!({
                "network": self.params.network.as_str(),
                "is_segwit": built.payload.is_segwit,
                "fee_rate_sat_per_vb": fee_rate,
                "estimated_vbytes": built.estimated_vbytes,
                "total_input_satoshis": built.total_input_satoshis,
                "send_amount_satoshis": built.send_amount_satoshis,
                "change_amount_satoshis": built.change_amount_satoshis,
                "fee_satoshis": built.fee_satoshis,
                "input_count": built.payload.inputs.len(),
                "output_count": built.payload.outputs.len(),
            }),
        })
    }

    async fn broadcast_tx(&self, signed: &SignedTx) -> SigwardResult<TxBroadcastResult> {
        if signed.chain != self.params.chain {
            return Err(SigwardError::Validation(format!(
                "signed tx chain {} does not match adapter chain {}",
                signed.chain, self.params.chain
            )));
        }
        if signed.signed_payload.is_empty() {
            return Err(SigwardError::Validation(
                "signed_payload cannot be empty".to_string(),
            ));
        }

        let raw_hex = hex::encode(&signed.signed_payload);
        let (tx_hash, raw_response) = self.client.broadcast_raw_hex(&raw_hex).await?;

        Ok(TxBroadcastResult {
            chain: self.params.chain,
            tx_hash,
            accepted_at: Utc::now(),
            raw_response,
        })
    }

    async fn get_tx_status(&self, tx_hash: &str) -> SigwardResult<TxStatusResult> {
        self.query_tx_status(tx_hash).await
    }

    async fn get_latest_block_height(&self) -> SigwardResult<u64> {
        Ok(self.client.get_tip().await?.height)
    }
}
