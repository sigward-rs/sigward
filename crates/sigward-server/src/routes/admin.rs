//! Canonical Operator & Approver REST endpoints (`/v1/admin/*`).

use std::str::FromStr;
use std::sync::Arc;

use axum::extract::{Extension, Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use serde::Deserialize;
use sigward_core::{ApprovalActionResult, PendingApprovalItem};
use sigward_models::{
    AddressListEntryDto, AddressListKind, ApiKeyRole, ApprovalRuleDto, ApproveTransactionRequest,
    AuditLogDto, ChainId, CreateAddressListEntryRequest, CreateApprovalRuleRequest,
    CreateWebhookEndpointRequest, ListAuditLogsQuery, RejectTransactionRequest, SigwardError,
    WebhookEndpointDto,
};
use uuid::Uuid;

use crate::auth::AuthenticatedCaller;
use crate::error::ApiResult;
use crate::AppState;

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/v1/admin/rules", get(list_rules).post(create_rule))
        .route("/v1/admin/rules/{id}", put(update_rule).delete(delete_rule))
        .route("/v1/admin/approvals/pending", get(list_pending_approvals))
        .route("/v1/admin/approvals/{tx_id}/approve", post(approve_tx))
        .route("/v1/admin/approvals/{tx_id}/reject", post(reject_tx))
        .route(
            "/v1/admin/address-lists",
            get(list_address_lists).post(add_address_list),
        )
        .route("/v1/admin/address-lists/{id}", delete(delete_address_list))
        .route(
            "/v1/admin/webhooks",
            get(list_webhooks).post(create_webhook),
        )
        .route("/v1/admin/webhooks/{id}", delete(delete_webhook))
        .route("/v1/admin/audit-log", get(list_audit_log))
}

fn require_operator(caller: &AuthenticatedCaller) -> ApiResult<()> {
    if caller.role != ApiKeyRole::Operator {
        return Err(SigwardError::Forbidden(format!(
            "operator role required for this mutation (got '{}')",
            caller.role
        ))
        .into());
    }
    Ok(())
}

async fn list_rules(State(state): State<Arc<AppState>>) -> ApiResult<Json<Vec<ApprovalRuleDto>>> {
    let rules = state.custody.list_rules().await?;
    Ok(Json(rules))
}

async fn create_rule(
    State(state): State<Arc<AppState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    Json(req): Json<CreateApprovalRuleRequest>,
) -> ApiResult<(StatusCode, Json<ApprovalRuleDto>)> {
    require_operator(&caller)?;
    let rule = state
        .custody
        .create_rule(req, &caller.to_caller_context())
        .await?;
    Ok((StatusCode::CREATED, Json(rule)))
}

async fn update_rule(
    State(state): State<Arc<AppState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    Path(id): Path<Uuid>,
    Json(req): Json<CreateApprovalRuleRequest>,
) -> ApiResult<Json<ApprovalRuleDto>> {
    require_operator(&caller)?;
    let rule = state
        .custody
        .update_rule(id, req, &caller.to_caller_context())
        .await?;
    Ok(Json(rule))
}

async fn delete_rule(
    State(state): State<Arc<AppState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    require_operator(&caller)?;
    state
        .custody
        .delete_rule(id, &caller.to_caller_context())
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_pending_approvals(
    State(state): State<Arc<AppState>>,
) -> ApiResult<Json<Vec<PendingApprovalItem>>> {
    let items = state.approvals.list_pending().await?;
    Ok(Json(items))
}

async fn approve_tx(
    State(state): State<Arc<AppState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    Path(tx_id): Path<Uuid>,
    Json(req): Json<ApproveTransactionRequest>,
) -> ApiResult<Json<ApprovalActionResult>> {
    // Approver identity is derived STRICTLY from `caller` (`AuthenticatedCaller`).
    let result = state
        .approvals
        .approve_transaction(tx_id, &caller.to_caller_context(), &req)
        .await?;
    Ok(Json(result))
}

async fn reject_tx(
    State(state): State<Arc<AppState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    Path(tx_id): Path<Uuid>,
    Json(req): Json<RejectTransactionRequest>,
) -> ApiResult<Json<ApprovalActionResult>> {
    // Approver identity is derived STRICTLY from `caller` (`AuthenticatedCaller`).
    let result = state
        .approvals
        .reject_transaction(tx_id, &caller.to_caller_context(), &req)
        .await?;
    Ok(Json(result))
}

#[derive(Debug, Default, Deserialize)]
struct ListAddressListsQuery {
    list_kind: Option<String>,
    chain: Option<String>,
}

async fn list_address_lists(
    State(state): State<Arc<AppState>>,
    Query(query): Query<ListAddressListsQuery>,
) -> ApiResult<Json<Vec<AddressListEntryDto>>> {
    let kind = match query.list_kind.as_deref() {
        Some(k) if !k.trim().is_empty() => Some(AddressListKind::from_str(k)?),
        _ => None,
    };
    let chain = match query.chain.as_deref() {
        Some(c) if !c.trim().is_empty() => Some(ChainId::from_alias(c)?),
        _ => None,
    };
    let entries = state.custody.list_address_lists(kind, chain).await?;
    Ok(Json(entries))
}

async fn add_address_list(
    State(state): State<Arc<AppState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    Json(req): Json<CreateAddressListEntryRequest>,
) -> ApiResult<(StatusCode, Json<AddressListEntryDto>)> {
    require_operator(&caller)?;
    let entry = state
        .custody
        .add_address_list_entry(req, &caller.to_caller_context())
        .await?;
    Ok((StatusCode::CREATED, Json(entry)))
}

async fn delete_address_list(
    State(state): State<Arc<AppState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    require_operator(&caller)?;
    state
        .custody
        .remove_address_list_entry(id, &caller.to_caller_context())
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_webhooks(
    State(state): State<Arc<AppState>>,
) -> ApiResult<Json<Vec<WebhookEndpointDto>>> {
    let hooks = state.custody.list_webhooks().await?;
    Ok(Json(hooks))
}

async fn create_webhook(
    State(state): State<Arc<AppState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    Json(req): Json<CreateWebhookEndpointRequest>,
) -> ApiResult<(StatusCode, Json<WebhookEndpointDto>)> {
    require_operator(&caller)?;
    let hook = state
        .custody
        .create_webhook(req, &caller.to_caller_context())
        .await?;
    Ok((StatusCode::CREATED, Json(hook)))
}

async fn delete_webhook(
    State(state): State<Arc<AppState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    require_operator(&caller)?;
    state
        .custody
        .delete_webhook(id, &caller.to_caller_context())
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_audit_log(
    State(state): State<Arc<AppState>>,
    Query(query): Query<ListAuditLogsQuery>,
) -> ApiResult<Json<Vec<AuditLogDto>>> {
    let logs = state.custody.list_audit_logs(query).await?;
    Ok(Json(logs))
}
