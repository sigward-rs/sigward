//! Thin Fireblocks-compatible REST facade (`/compat/fireblocks/v1/*`) mapping
//! camelCase Fireblocks payloads cleanly onto Sigward's canonical `CustodyService`.

use std::sync::Arc;

use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use sigward_models::compat::fireblocks::{
    CreateAddressResponse, CreateTransactionRequest, CreateTransactionResponse,
    CreateVaultAccountRequest, EstimatedFeeResponse, FeeLevelEstimate, FireblocksTxStatus,
    TransactionResponse, VaultAccountResponse, VaultAssetResponse,
};
use sigward_models::{
    AccountType, CreateAccountRequest, CreateDepositAddressRequest, CreateWithdrawalRequest,
    EstimateFeeRequest, FeeLevel, SigwardError,
};
use uuid::Uuid;

use crate::auth::AuthenticatedCaller;
use crate::error::ApiResult;
use crate::AppState;

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/compat/fireblocks/v1/vault/accounts",
            get(list_vault_accounts).post(create_vault_account),
        )
        .route(
            "/compat/fireblocks/v1/vault/accounts/{account_id}",
            get(get_vault_account),
        )
        .route(
            "/compat/fireblocks/v1/vault/accounts/{account_id}/{asset_id}",
            get(get_vault_asset).post(activate_vault_asset),
        )
        .route(
            "/compat/fireblocks/v1/vault/accounts/{account_id}/{asset_id}/addresses",
            get(list_vault_asset_addresses).post(create_vault_asset_address),
        )
        .route(
            "/compat/fireblocks/v1/transactions/estimate_fee",
            post(estimate_fee),
        )
        .route(
            "/compat/fireblocks/v1/transactions",
            post(create_transaction),
        )
        .route(
            "/compat/fireblocks/v1/transactions/{tx_id}",
            get(get_transaction),
        )
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateAddressBody {
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    customer_ref_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FireblocksAddressEntry {
    asset_id: String,
    address: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    tag: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    customer_ref_id: Option<String>,
    bip44_address_index: i32,
}

async fn list_vault_accounts(
    State(state): State<Arc<AppState>>,
) -> ApiResult<Json<Vec<VaultAccountResponse>>> {
    let accounts = state.custody.list_accounts(100, 0).await?;
    let resp = accounts
        .into_iter()
        .map(|a| VaultAccountResponse {
            id: a.id.to_string(),
            name: a.name,
            hidden_on_ui: false,
            customer_ref_id: a.external_id,
            assets: Vec::new(),
        })
        .collect();
    Ok(Json(resp))
}

async fn create_vault_account(
    State(state): State<Arc<AppState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    Json(req): Json<CreateVaultAccountRequest>,
) -> ApiResult<(StatusCode, Json<VaultAccountResponse>)> {
    let created = state
        .custody
        .create_account(
            CreateAccountRequest {
                name: req.name,
                account_type: AccountType::Captive,
                external_id: req.customer_ref_id,
                metadata: Some(serde_json::json!({
                    "hiddenOnUi": req.hidden_on_ui,
                    "autoFuel": req.auto_fuel,
                })),
            },
            &caller.to_caller_context(),
        )
        .await?;

    Ok((
        StatusCode::CREATED,
        Json(VaultAccountResponse {
            id: created.id.to_string(),
            name: created.name,
            hidden_on_ui: req.hidden_on_ui,
            customer_ref_id: created.external_id,
            assets: Vec::new(),
        }),
    ))
}

async fn get_vault_account(
    State(state): State<Arc<AppState>>,
    Path(account_id): Path<String>,
) -> ApiResult<Json<VaultAccountResponse>> {
    let acc = state
        .custody
        .get_account_by_id_or_external(&account_id)
        .await?;
    let hidden = acc
        .metadata
        .get("hiddenOnUi")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    Ok(Json(VaultAccountResponse {
        id: acc.id.to_string(),
        name: acc.name,
        hidden_on_ui: hidden,
        customer_ref_id: acc.external_id,
        assets: Vec::new(),
    }))
}

async fn get_vault_asset(
    State(state): State<Arc<AppState>>,
    Path((account_id, asset_id)): Path<(String, String)>,
) -> ApiResult<Json<VaultAssetResponse>> {
    let _acc = state
        .custody
        .get_account_by_id_or_external(&account_id)
        .await?;
    let bal = state.custody.get_balance(&asset_id, None).await?;
    Ok(Json(VaultAssetResponse {
        id: bal.asset_id,
        total: bal.total_confirmed,
        available: bal.available,
        pending: bal.total_unconfirmed,
        locked_amount: bal.total_locked,
    }))
}

async fn activate_vault_asset(
    State(state): State<Arc<AppState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    Path((account_id, asset_id)): Path<(String, String)>,
) -> ApiResult<(StatusCode, Json<VaultAssetResponse>)> {
    let acc = state
        .custody
        .get_account_by_id_or_external(&account_id)
        .await?;

    let existing = state
        .custody
        .list_account_addresses(acc.id, Some(&asset_id))
        .await?;
    if existing.is_empty() {
        let _ = state
            .custody
            .allocate_deposit_address(
                CreateDepositAddressRequest {
                    asset_id: asset_id.clone(),
                    chain: None,
                    account_id: Some(acc.id),
                    external_user_id: acc.external_id.clone(),
                    callback_url: None,
                    label: Some("fireblocks-asset-activation".to_string()),
                },
                &caller.to_caller_context(),
            )
            .await?;
    }

    let bal = state.custody.get_balance(&asset_id, None).await.ok();

    let resp = match bal {
        Some(b) => VaultAssetResponse {
            id: b.asset_id,
            total: b.total_confirmed,
            available: b.available,
            pending: b.total_unconfirmed,
            locked_amount: b.total_locked,
        },
        None => VaultAssetResponse {
            id: asset_id.trim().to_ascii_uppercase(),
            total: Decimal::ZERO,
            available: Decimal::ZERO,
            pending: Decimal::ZERO,
            locked_amount: Decimal::ZERO,
        },
    };
    Ok((StatusCode::CREATED, Json(resp)))
}

async fn list_vault_asset_addresses(
    State(state): State<Arc<AppState>>,
    Path((account_id, asset_id)): Path<(String, String)>,
) -> ApiResult<Json<Vec<FireblocksAddressEntry>>> {
    let acc = state
        .custody
        .get_account_by_id_or_external(&account_id)
        .await?;
    let norm_asset = sigward_models::normalize_asset_id(&asset_id);
    let rows = state
        .custody
        .list_account_addresses(acc.id, Some(&norm_asset))
        .await?;
    let resp = rows
        .into_iter()
        .map(|r| FireblocksAddressEntry {
            asset_id: r.asset_id,
            address: r.address,
            tag: r.memo_tag,
            description: None,
            customer_ref_id: r.external_user_id,
            bip44_address_index: r.derivation_index,
        })
        .collect();
    Ok(Json(resp))
}

async fn create_vault_asset_address(
    State(state): State<Arc<AppState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    Path((account_id, asset_id)): Path<(String, String)>,
    body: Option<Json<CreateAddressBody>>,
) -> ApiResult<(StatusCode, Json<CreateAddressResponse>)> {
    let acc = state
        .custody
        .get_account_by_id_or_external(&account_id)
        .await?;
    let opts = body.map(|Json(b)| b).unwrap_or_default();
    let created = state
        .custody
        .allocate_deposit_address(
            CreateDepositAddressRequest {
                asset_id,
                chain: None,
                account_id: Some(acc.id),
                external_user_id: opts.customer_ref_id,
                callback_url: None,
                label: opts.description,
            },
            &caller.to_caller_context(),
        )
        .await?;

    Ok((
        StatusCode::CREATED,
        Json(CreateAddressResponse {
            address: created.address,
            legacy_address: None,
            tag: created.memo_tag,
            bip44_address_index: Some(created.derivation_index),
        }),
    ))
}

async fn estimate_fee(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateTransactionRequest>,
) -> ApiResult<Json<EstimatedFeeResponse>> {
    let to_address = extract_destination_address(&req)?;
    let fee_level = parse_fireblocks_fee_level(req.fee_level.as_deref());
    let quote = state
        .custody
        .estimate_fee(EstimateFeeRequest {
            asset_id: req.asset_id,
            chain: None,
            to_address,
            amount: req.amount,
            fee_level,
        })
        .await?;

    Ok(Json(EstimatedFeeResponse {
        low: FeeLevelEstimate {
            network_fee: quote.tiers.economy,
        },
        medium: FeeLevelEstimate {
            network_fee: quote.tiers.standard,
        },
        high: FeeLevelEstimate {
            network_fee: quote.tiers.priority,
        },
    }))
}

async fn create_transaction(
    State(state): State<Arc<AppState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    Json(req): Json<CreateTransactionRequest>,
) -> ApiResult<(StatusCode, Json<CreateTransactionResponse>)> {
    let to_address = extract_destination_address(&req)?;
    let memo_tag = req
        .destination
        .one_time_address
        .as_ref()
        .and_then(|o| o.tag.clone());
    let source_account_id = req
        .source
        .id
        .as_deref()
        .and_then(|id| Uuid::parse_str(id).ok());
    let fee_level = parse_fireblocks_fee_level(req.fee_level.as_deref());

    let wdr = state
        .custody
        .create_withdrawal(
            CreateWithdrawalRequest {
                external_id: req.external_tx_id.clone(),
                idempotency_key: req.external_tx_id,
                source_account_id,
                asset_id: req.asset_id,
                chain: None,
                to_address,
                memo_tag,
                amount: req.amount,
                fee_level,
                callback_url: None,
                note: req.note,
                metadata: Some(serde_json::json!({ "compat": "fireblocks" })),
            },
            &caller.to_caller_context(),
        )
        .await?;

    state
        .metrics
        .record_withdrawal(wdr.chain.as_str(), wdr.status.as_str());

    Ok((
        StatusCode::CREATED,
        Json(CreateTransactionResponse {
            id: wdr.id.to_string(),
            status: FireblocksTxStatus::from(wdr.status),
        }),
    ))
}

async fn get_transaction(
    State(state): State<Arc<AppState>>,
    Path(tx_id): Path<String>,
) -> ApiResult<Json<TransactionResponse>> {
    let tx = state.custody.get_transaction(&tx_id, false).await?;
    Ok(Json(TransactionResponse {
        id: tx.id.to_string(),
        external_tx_id: tx.external_id,
        asset_id: tx.asset_id,
        amount: tx.amount,
        network_fee: tx.fee,
        fee_currency: tx.fee_asset_id,
        status: FireblocksTxStatus::from(tx.status),
        tx_hash: tx.tx_hash,
        destination_address: tx.dest_address,
        destination_tag: tx.memo_tag,
        num_of_confirmations: tx.confirmations,
        created_at: tx.created_at.timestamp_millis(),
        last_updated: tx.updated_at.timestamp_millis(),
    }))
}

fn extract_destination_address(req: &CreateTransactionRequest) -> ApiResult<String> {
    if let Some(ref ota) = req.destination.one_time_address {
        if !ota.address.trim().is_empty() {
            return Ok(ota.address.trim().to_string());
        }
    }
    if let Some(ref id) = req.destination.id {
        if !id.trim().is_empty() {
            return Ok(id.trim().to_string());
        }
    }
    Err(SigwardError::Validation(
        "Fireblocks destination must specify oneTimeAddress.address or destination.id".to_string(),
    )
    .into())
}

fn parse_fireblocks_fee_level(raw: Option<&str>) -> FeeLevel {
    match raw.map(|s| s.trim().to_ascii_uppercase()).as_deref() {
        Some("LOW") | Some("ECONOMY") => FeeLevel::Economy,
        Some("HIGH") | Some("PRIORITY") => FeeLevel::Priority,
        _ => FeeLevel::Standard,
    }
}
