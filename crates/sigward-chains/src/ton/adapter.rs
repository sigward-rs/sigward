//! TON [`ChainAdapter`] implementation backed by Toncenter v2.

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use chrono::Utc;
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use sigward_models::{AssetConfig, ChainId, NetworkMode, SigwardError, SigwardResult};

use crate::traits::{
    BuildTxRequest, ChainAdapter, ChainBalance, FeeEstimate, FeeEstimateRequest, OnChainTxState,
    SignedTx, TxBroadcastResult, TxStatusResult, UnsignedTx,
};

use super::address::{validate_ton_address, TonAddress};
use super::boc::{
    build_internal_transfer_message, build_signed_external_message, build_wallet_v4r2_signing_body,
    Cell, DEFAULT_SUBWALLET_ID, SEND_MODE_PAY_FEES_SEPARATELY_IGNORE_ERRORS,
};
use super::rpc::ToncenterClient;

/// Number of decimal places for native TON (nanotons).
pub const TON_DECIMALS: u8 = 9;
/// Default minimum fee floor in nanotons (`0.005 TON`) when Toncenter returns 0 for uninitialized wallets.
const DEFAULT_FEE_FLOOR_NANOTONS: u128 = 5_000_000;
/// Default signing payload expiration window in seconds (5 minutes).
const DEFAULT_VALID_UNTIL_TTL_SECS: u32 = 300;

/// Exact unsigned payload JSON contract shared with `sigward-signer`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TonUnsignedPayload {
    pub signing_hash_hex: String,
    pub wallet_address: String,
    pub unsigned_body_boc_b64: String,
    pub subwallet_id: u32,
    pub seqno: u32,
    pub valid_until: u32,
}

#[derive(Debug, Deserialize)]
struct TonSignedPayloadJson {
    #[serde(default)]
    boc: Option<String>,
    #[serde(default)]
    boc_b64: Option<String>,
    #[serde(default)]
    signature_hex: Option<String>,
    #[serde(default)]
    wallet_address: Option<String>,
    #[serde(default)]
    unsigned_body_boc_b64: Option<String>,
}

/// TON blockchain adapter implementing [`ChainAdapter`].
#[derive(Debug, Clone)]
pub struct TonAdapter {
    client: ToncenterClient,
    network: NetworkMode,
    default_subwallet_id: u32,
}

impl TonAdapter {
    /// Creates a new `TonAdapter` using a Toncenter v2 endpoint and optional API key.
    pub fn new(rpc_url: impl Into<String>, api_key: Option<String>, network: NetworkMode) -> Self {
        Self {
            client: ToncenterClient::new(rpc_url, api_key),
            network,
            default_subwallet_id: DEFAULT_SUBWALLET_ID,
        }
    }

    /// Creates a `TonAdapter` from an existing [`ToncenterClient`].
    pub fn from_client(client: ToncenterClient, network: NetworkMode) -> Self {
        Self {
            client,
            network,
            default_subwallet_id: DEFAULT_SUBWALLET_ID,
        }
    }

    /// Overrides the default Wallet v4r2 subwallet ID.
    pub fn with_subwallet_id(mut self, subwallet_id: u32) -> Self {
        self.default_subwallet_id = subwallet_id;
        self
    }

    /// Returns a reference to the underlying Toncenter client.
    pub fn client(&self) -> &ToncenterClient {
        &self.client
    }

    fn ensure_ton_asset(asset: &AssetConfig) -> SigwardResult<()> {
        if asset.chain != ChainId::Ton {
            return Err(SigwardError::AssetNotSupported(format!(
                "asset {} belongs to chain {}, expected ton",
                asset.asset_id, asset.chain
            )));
        }
        if asset.is_token() {
            return Err(SigwardError::AssetNotSupported(format!(
                "TON Jetton asset {} is not yet supported by native TonAdapter",
                asset.asset_id
            )));
        }
        Ok(())
    }

    /// Converts nanotons to a normalized `Decimal` (9 decimals).
    pub fn nanotons_to_decimal(nanotons: u128) -> Decimal {
        let mut d = Decimal::from(nanotons);
        d.set_scale(u32::from(TON_DECIMALS)).ok();
        d.normalize()
    }

    fn extract_signed_boc(&self, signed: &SignedTx) -> SigwardResult<(String, Option<String>)> {
        // Case 1: Raw BoC bytes directly (magic 0xb5ee9c72)
        if signed.signed_payload.starts_with(&[0xb5, 0xee, 0x9c, 0x72]) {
            let cell = Cell::from_boc(&signed.signed_payload)?;
            let hash_hex = hex::encode(cell.hash());
            return Ok((
                BASE64_STANDARD.encode(&signed.signed_payload),
                Some(hash_hex),
            ));
        }

        // Case 2: UTF-8 JSON payload (either pre-assembled BoC or signature + unsigned body)
        if let Ok(text) = std::str::from_utf8(&signed.signed_payload) {
            if let Ok(parsed) = serde_json::from_str::<TonSignedPayloadJson>(text) {
                if let Some(boc) = parsed.boc.or(parsed.boc_b64) {
                    let raw = BASE64_STANDARD.decode(boc.trim()).map_err(|e| {
                        SigwardError::BroadcastFailed(format!("invalid signed TON BoC base64: {e}"))
                    })?;
                    let cell = Cell::from_boc(&raw)?;
                    return Ok((boc.trim().to_string(), Some(hex::encode(cell.hash()))));
                }

                let sig_hex = parsed
                    .signature_hex
                    .or_else(|| {
                        signed
                            .metadata
                            .get("signature_hex")
                            .and_then(|v| v.as_str())
                            .map(ToString::to_string)
                    })
                    .ok_or_else(|| {
                        SigwardError::BroadcastFailed(
                            "signed TON payload missing both boc and signature_hex".to_string(),
                        )
                    })?;
                let wallet_addr_str = parsed
                    .wallet_address
                    .or_else(|| {
                        signed
                            .metadata
                            .get("wallet_address")
                            .and_then(|v| v.as_str())
                            .map(ToString::to_string)
                    })
                    .ok_or_else(|| {
                        SigwardError::BroadcastFailed(
                            "signed TON payload missing wallet_address".to_string(),
                        )
                    })?;
                let unsigned_body_b64 = parsed
                    .unsigned_body_boc_b64
                    .or_else(|| {
                        signed
                            .metadata
                            .get("unsigned_body_boc_b64")
                            .and_then(|v| v.as_str())
                            .map(ToString::to_string)
                    })
                    .ok_or_else(|| {
                        SigwardError::BroadcastFailed(
                            "signed TON payload missing unsigned_body_boc_b64".to_string(),
                        )
                    })?;

                return assemble_external_boc(&wallet_addr_str, &sig_hex, &unsigned_body_b64);
            }
        }

        // Case 3: Raw 64-byte Ed25519 signature + metadata carrying wallet_address & unsigned_body_boc_b64
        if signed.signed_payload.len() == 64 {
            let wallet_addr_str = signed
                .metadata
                .get("wallet_address")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    SigwardError::BroadcastFailed(
                        "signed TON metadata missing wallet_address".to_string(),
                    )
                })?;
            let unsigned_body_b64 = signed
                .metadata
                .get("unsigned_body_boc_b64")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    SigwardError::BroadcastFailed(
                        "signed TON metadata missing unsigned_body_boc_b64".to_string(),
                    )
                })?;
            return assemble_external_boc(
                wallet_addr_str,
                &hex::encode(&signed.signed_payload),
                unsigned_body_b64,
            );
        }

        Err(SigwardError::BroadcastFailed(
            "unrecognized signed TON payload format".to_string(),
        ))
    }
}

fn assemble_external_boc(
    wallet_addr_str: &str,
    signature_hex: &str,
    unsigned_body_boc_b64: &str,
) -> SigwardResult<(String, Option<String>)> {
    let wallet_addr = TonAddress::parse(wallet_addr_str)?;
    let sig_bytes = hex::decode(signature_hex.trim().trim_start_matches("0x"))
        .map_err(|e| SigwardError::BroadcastFailed(format!("invalid TON signature hex: {e}")))?;
    let sig: [u8; 64] = sig_bytes.try_into().map_err(|_| {
        SigwardError::BroadcastFailed("TON Ed25519 signature must be 64 bytes".to_string())
    })?;
    let body_raw = BASE64_STANDARD
        .decode(unsigned_body_boc_b64.trim())
        .map_err(|e| {
            SigwardError::BroadcastFailed(format!("invalid unsigned_body_boc_b64: {e}"))
        })?;
    let body_cell = Cell::from_boc(&body_raw)?;
    let ext_cell = build_signed_external_message(&wallet_addr, &sig, &body_cell)?;
    let ext_boc = ext_cell.to_boc(false, true);
    let ext_hash = hex::encode(ext_cell.hash());
    Ok((BASE64_STANDARD.encode(ext_boc), Some(ext_hash)))
}

#[async_trait]
impl ChainAdapter for TonAdapter {
    fn chain_id(&self) -> ChainId {
        ChainId::Ton
    }

    fn network(&self) -> NetworkMode {
        self.network
    }

    fn validate_address(&self, address: &str) -> bool {
        validate_ton_address(address, Some(self.network))
    }

    async fn get_balance(&self, address: &str, asset: &AssetConfig) -> SigwardResult<ChainBalance> {
        Self::ensure_ton_asset(asset)?;
        if !self.validate_address(address) {
            return Err(SigwardError::InvalidAddress(format!(
                "invalid TON address: {address}"
            )));
        }

        let nanotons = self.client.get_address_balance(address).await?;
        let confirmed = asset.from_atomic(nanotons);
        Ok(ChainBalance {
            chain: ChainId::Ton,
            asset_id: asset.asset_id.clone(),
            address: address.to_string(),
            confirmed,
            unconfirmed: Decimal::ZERO,
            atomic_confirmed: nanotons,
        })
    }

    async fn estimate_fee(&self, req: &FeeEstimateRequest) -> SigwardResult<FeeEstimate> {
        Self::ensure_ton_asset(&req.asset)?;
        let dest = TonAddress::parse(&req.to_address)?;
        let amount_nanotons = req.asset.to_atomic(req.amount)?;
        let sample_internal = build_internal_transfer_message(&dest, amount_nanotons, false, None)?;
        let sample_body = build_wallet_v4r2_signing_body(
            self.default_subwallet_id,
            Utc::now().timestamp().max(0) as u32 + DEFAULT_VALID_UNTIL_TTL_SECS,
            0,
            SEND_MODE_PAY_FEES_SEPARATELY_IGNORE_ERRORS,
            sample_internal,
        )?;
        let body_b64 = BASE64_STANDARD.encode(sample_body.to_boc(false, true));
        let query_addr = req.from_address.as_deref().unwrap_or(&req.to_address);

        let base_nanotons = match self.client.estimate_fee(query_addr, &body_b64).await {
            Ok(est) => est
                .source_fees
                .total_nanotons()
                .max(DEFAULT_FEE_FLOOR_NANOTONS),
            Err(e) => return Err(e),
        };

        let economy = Self::nanotons_to_decimal(base_nanotons);
        let standard = Self::nanotons_to_decimal(base_nanotons.saturating_mul(125) / 100);
        let priority = Self::nanotons_to_decimal(base_nanotons.saturating_mul(150) / 100);

        Ok(FeeEstimate {
            chain: ChainId::Ton,
            fee_asset_id: req.asset.fee_asset_id.clone(),
            economy,
            standard,
            priority,
            unit_price: Some(format!("{base_nanotons} nanotons")),
            gas_limit: None,
        })
    }

    async fn build_unsigned_tx(&self, req: &BuildTxRequest) -> SigwardResult<UnsignedTx> {
        Self::ensure_ton_asset(&req.asset)?;
        if !self.validate_address(&req.from_address) {
            return Err(SigwardError::InvalidAddress(format!(
                "invalid TON source address: {}",
                req.from_address
            )));
        }
        if !self.validate_address(&req.to_address) {
            return Err(SigwardError::InvalidAddress(format!(
                "invalid TON destination address: {}",
                req.to_address
            )));
        }

        let parsed_dest = TonAddress::parse_detailed(&req.to_address)?;
        let amount_nanotons = req.asset.to_atomic(req.amount)?;
        let send_mode = req
            .metadata
            .get("send_mode")
            .and_then(|v| v.as_u64())
            .map(|m| m as u8)
            .unwrap_or(SEND_MODE_PAY_FEES_SEPARATELY_IGNORE_ERRORS);

        if amount_nanotons == 0 && send_mode != super::boc::SEND_MODE_CARRY_ALL_REMAINING_BALANCE {
            return Err(SigwardError::Validation(
                "TON transfer amount must be greater than zero unless using carry-all mode (128)"
                    .to_string(),
            ));
        }

        let seqno: u32 = match req.nonce {
            Some(n) => u32::try_from(n)
                .map_err(|_| SigwardError::Validation(format!("TON seqno overflow: {n}")))?,
            None => {
                let info = self
                    .client
                    .get_wallet_information(&req.from_address)
                    .await?;
                info.seqno.unwrap_or(0)
            }
        };

        let subwallet_id: u32 = req
            .metadata
            .get("subwallet_id")
            .and_then(|v| v.as_u64())
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(self.default_subwallet_id);

        let valid_until: u32 = req
            .metadata
            .get("valid_until")
            .and_then(|v| v.as_u64())
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or_else(|| {
                (Utc::now().timestamp().max(0) as u32).saturating_add(DEFAULT_VALID_UNTIL_TTL_SECS)
            });

        // Respect bounce flag from user-friendly destination (default false for raw addresses so
        // transfers to uninitialized deposit/user wallets do not bounce back).
        let bounce = req
            .metadata
            .get("bounce")
            .and_then(|v| v.as_bool())
            .unwrap_or(if parsed_dest.is_user_friendly {
                parsed_dest.bounceable
            } else {
                false
            });

        let internal_msg = build_internal_transfer_message(
            &parsed_dest.address,
            amount_nanotons,
            bounce,
            req.memo_tag.as_deref(),
        )?;
        let signing_body = build_wallet_v4r2_signing_body(
            subwallet_id,
            valid_until,
            seqno,
            send_mode,
            internal_msg,
        )?;

        let signing_hash_hex = hex::encode(signing_body.hash());
        let unsigned_body_boc_b64 = BASE64_STANDARD.encode(signing_body.to_boc(false, true));

        let fee_estimate = self
            .estimate_fee(&FeeEstimateRequest {
                asset: req.asset.clone(),
                from_address: Some(req.from_address.clone()),
                to_address: req.to_address.clone(),
                amount: req.amount,
                fee_level: req.fee_level,
            })
            .await?;
        let estimated_fee = fee_estimate.for_level(req.fee_level);

        let payload = TonUnsignedPayload {
            signing_hash_hex: signing_hash_hex.clone(),
            wallet_address: req.from_address.clone(),
            unsigned_body_boc_b64: unsigned_body_boc_b64.clone(),
            subwallet_id,
            seqno,
            valid_until,
        };
        let unsigned_payload = serde_json::to_vec(&payload).map_err(|e| {
            SigwardError::Internal(format!("failed to serialize TON unsigned payload: {e}"))
        })?;

        Ok(UnsignedTx {
            chain: ChainId::Ton,
            asset_id: req.asset.asset_id.clone(),
            unsigned_payload,
            derivation_paths: vec![req.from_derivation_path.clone()],
            estimated_fee,
            fee_asset_id: req.asset.fee_asset_id.clone(),
            metadata: serde_json::json!({
                "signing_hash_hex": signing_hash_hex,
                "wallet_address": req.from_address,
                "unsigned_body_boc_b64": unsigned_body_boc_b64,
                "subwallet_id": subwallet_id,
                "seqno": seqno,
                "valid_until": valid_until,
                "send_mode": send_mode,
                "bounce": bounce,
            }),
        })
    }

    async fn broadcast_tx(&self, signed: &SignedTx) -> SigwardResult<TxBroadcastResult> {
        if signed.chain != ChainId::Ton {
            return Err(SigwardError::ChainNotSupported(format!(
                "TonAdapter cannot broadcast {} transaction",
                signed.chain
            )));
        }

        let (boc_b64, computed_hash) = self.extract_signed_boc(signed)?;
        let raw_resp = self.client.send_boc(&boc_b64).await?;

        let tx_hash = raw_resp
            .get("hash")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .or_else(|| signed.tx_hash.clone())
            .or(computed_hash)
            .ok_or_else(|| {
                SigwardError::BroadcastFailed(
                    "TON broadcast succeeded but no tx hash was available".to_string(),
                )
            })?;

        Ok(TxBroadcastResult {
            chain: ChainId::Ton,
            tx_hash,
            accepted_at: Utc::now(),
            raw_response: Some(raw_resp),
        })
    }

    async fn get_tx_status(&self, tx_hash: &str) -> SigwardResult<TxStatusResult> {
        let txs = self.client.get_transactions_by_hash(tx_hash).await?;
        let Some(tx) = txs.into_iter().find(|t| t.transaction_id.hash == tx_hash) else {
            return Ok(TxStatusResult {
                chain: ChainId::Ton,
                tx_hash: tx_hash.to_string(),
                state: OnChainTxState::Pending,
                confirmations: 0,
                block_height: None,
                block_hash: None,
                fee_paid: None,
                failure_reason: None,
            });
        };

        let mc_seqno = self
            .client
            .get_masterchain_info()
            .await
            .map(|m| m.last.seqno)
            .ok();

        let (state, failure_reason) = if tx.aborted.unwrap_or(false) {
            (
                OnChainTxState::Failed,
                Some("TON transaction aborted during execution".to_string()),
            )
        } else {
            (OnChainTxState::Confirmed, None)
        };

        let confirmations = match (mc_seqno, tx.mc_seqno) {
            (Some(head), Some(tx_mc)) if head >= tx_mc => {
                (head - tx_mc + 1).min(u64::from(u32::MAX)) as u32
            }
            _ => 1,
        };

        Ok(TxStatusResult {
            chain: ChainId::Ton,
            tx_hash: tx.transaction_id.hash,
            state,
            confirmations,
            block_height: tx.mc_seqno.or(Some(tx.transaction_id.lt)),
            block_hash: None,
            fee_paid: Some(Self::nanotons_to_decimal(tx.fee)),
            failure_reason,
        })
    }

    async fn get_latest_block_height(&self) -> SigwardResult<u64> {
        let info = self.client.get_masterchain_info().await?;
        Ok(info.last.seqno)
    }
}
