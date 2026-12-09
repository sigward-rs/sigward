//! Canonical Gateway REST endpoints (`/v1/*`).

use std::sync::Arc;

use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use sigward_models::{
    BalanceResponse, ChainId, CreateDepositAddressRequest, CreateWithdrawalRequest,
    DepositAddressResponse, EstimateFeeRequest, EstimateFeeResponse, SigwardError, TransactionDto,
    WithdrawalResponse,
};

use crate::auth::AuthenticatedCaller;
use crate::error::ApiResult;
use crate::AppState;

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/v1/addresses", post(allocate_address))
        .route("/v1/fees/estimate", post(estimate_fee))
        .route("/v1/balances/{asset_id}", get(get_balance))
        .route("/v1/withdrawals", post(create_withdrawal))
        .route("/v1/transactions/{id_or_hash}", get(get_transaction))
}

async fn allocate_address(
    State(state): State<Arc<AppState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    Json(req): Json<CreateDepositAddressRequest>,
) -> ApiResult<(StatusCode, Json<DepositAddressResponse>)> {
    let resp = state
        .custody
        .allocate_deposit_address(req, &caller.to_caller_context())
        .await?;
    Ok((StatusCode::CREATED, Json(resp)))
}

async fn estimate_fee(
    State(state): State<Arc<AppState>>,
    Json(req): Json<EstimateFeeRequest>,
) -> ApiResult<Json<EstimateFeeResponse>> {
    let resp = state.custody.estimate_fee(req).await?;
    Ok(Json(resp))
}

#[derive(Debug, Default, Deserialize)]
struct BalanceQuery {
    chain: Option<String>,
}

async fn get_balance(
    State(state): State<Arc<AppState>>,
    Path(asset_id): Path<String>,
    Query(query): Query<BalanceQuery>,
) -> ApiResult<Json<BalanceResponse>> {
    let chain = match query.chain.as_deref() {
        Some(c) if !c.trim().is_empty() => Some(ChainId::from_alias(c)?),
        _ => None,
    };
    let resp = state.custody.get_balance(&asset_id, chain).await?;
    Ok(Json(resp))
}

async fn create_withdrawal(
    State(state): State<Arc<AppState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    headers: HeaderMap,
    Json(mut req): Json<CreateWithdrawalRequest>,
) -> ApiResult<(StatusCode, Json<WithdrawalResponse>)> {
    // Honor `Idempotency-Key` HTTP header cleanly.
    if let Some(hdr_val) = headers.get("idempotency-key") {
        let key = hdr_val
            .to_str()
            .map_err(|_| SigwardError::Validation("Idempotency-Key header must be UTF-8".into()))?
            .trim()
            .to_string();
        if !key.is_empty() {
            if let Some(ref body_key) = req.idempotency_key {
                if body_key != &key {
                    return Err(SigwardError::IdempotencyConflict(
                        "Idempotency-Key header conflicts with body idempotency_key".into(),
                    )
                    .into());
                }
            }
            req.idempotency_key = Some(key);
        }
    }

    let resp = state
        .custody
        .create_withdrawal(req, &caller.to_caller_context())
        .await?;
    state
        .metrics
        .record_withdrawal(resp.chain.as_str(), resp.status.as_str());
    Ok((StatusCode::CREATED, Json(resp)))
}

#[derive(Debug, Default, Deserialize)]
struct GetTransactionQuery {
    #[serde(default)]
    refresh: bool,
}

async fn get_transaction(
    State(state): State<Arc<AppState>>,
    Path(id_or_hash): Path<String>,
    Query(query): Query<GetTransactionQuery>,
) -> ApiResult<Json<TransactionDto>> {
    let dto = state
        .custody
        .get_transaction(&id_or_hash, query.refresh)
        .await?;
    Ok(Json(dto))
}
