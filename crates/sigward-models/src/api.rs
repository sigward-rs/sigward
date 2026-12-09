use chrono::{DateTime, Utc};
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    AccountStatus, AccountType, AddressListKind, AddressStatus, AddressStrategy, ApprovalDecision,
    ChainId, FeeLevel, RuleAction, SignatureAlgorithm, TransactionDirection, TransactionStatus,
    WebhookDeliveryStatus,
};

// ---------------------------------------------------------------------------
// Accounts
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateAccountRequest {
    pub name: String,
    pub account_type: AccountType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountDto {
    pub id: Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_id: Option<String>,
    pub name: String,
    pub account_type: AccountType,
    pub account_index: i32,
    pub status: AccountStatus,
    pub metadata: serde_json::Value,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

// ---------------------------------------------------------------------------
// Deposit Addresses
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateDepositAddressRequest {
    pub asset_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain: Option<ChainId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_user_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub callback_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DepositAddressResponse {
    pub id: Uuid,
    pub account_id: Uuid,
    pub chain: ChainId,
    pub asset_id: String,
    pub address: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memo_tag: Option<String>,
    pub address_strategy: AddressStrategy,
    pub derivation_path: String,
    pub derivation_index: i32,
    pub status: AddressStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_user_id: Option<String>,
    pub created_at: DateTime<Utc>,
}

// ---------------------------------------------------------------------------
// Fee Estimates
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EstimateFeeRequest {
    pub asset_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain: Option<ChainId>,
    pub to_address: String,
    #[serde(with = "rust_decimal::serde::str")]
    pub amount: Decimal,
    #[serde(default)]
    pub fee_level: FeeLevel,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeeTierDto {
    #[serde(with = "rust_decimal::serde::str")]
    pub economy: Decimal,
    #[serde(with = "rust_decimal::serde::str")]
    pub standard: Decimal,
    #[serde(with = "rust_decimal::serde::str")]
    pub priority: Decimal,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EstimateFeeResponse {
    pub chain: ChainId,
    pub asset_id: String,
    pub fee_asset_id: String,
    pub selected_level: FeeLevel,
    #[serde(with = "rust_decimal::serde::str")]
    pub estimated_fee: Decimal,
    pub tiers: FeeTierDto,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gas_limit: Option<u64>,
    pub quoted_at: DateTime<Utc>,
}

// ---------------------------------------------------------------------------
// Balances
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssetBalanceDto {
    pub chain: ChainId,
    pub asset_id: String,
    pub address: String,
    #[serde(with = "rust_decimal::serde::str")]
    pub confirmed: Decimal,
    #[serde(with = "rust_decimal::serde::str")]
    pub unconfirmed: Decimal,
    #[serde(with = "rust_decimal::serde::str")]
    pub locked: Decimal,
    #[serde(with = "rust_decimal::serde::str")]
    pub available: Decimal,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BalanceResponse {
    pub asset_id: String,
    pub chain: ChainId,
    #[serde(with = "rust_decimal::serde::str")]
    pub total_confirmed: Decimal,
    #[serde(with = "rust_decimal::serde::str")]
    pub total_unconfirmed: Decimal,
    #[serde(with = "rust_decimal::serde::str")]
    pub total_locked: Decimal,
    #[serde(with = "rust_decimal::serde::str")]
    pub available: Decimal,
    pub wallets: Vec<AssetBalanceDto>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HotWalletBalancesResponse {
    pub balances: Vec<BalanceResponse>,
    pub queried_at: DateTime<Utc>,
}

// ---------------------------------------------------------------------------
// Withdrawals & Transactions
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateWithdrawalRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_account_id: Option<Uuid>,
    pub asset_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain: Option<ChainId>,
    pub to_address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memo_tag: Option<String>,
    #[serde(with = "rust_decimal::serde::str")]
    pub amount: Decimal,
    #[serde(default)]
    pub fee_level: FeeLevel,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub callback_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WithdrawalResponse {
    pub id: Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_id: Option<String>,
    pub chain: ChainId,
    pub asset_id: String,
    pub to_address: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memo_tag: Option<String>,
    #[serde(with = "rust_decimal::serde::str")]
    pub amount: Decimal,
    #[serde(with = "rust_decimal::serde::str_option")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fee: Option<Decimal>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fee_asset_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tx_hash: Option<String>,
    pub status: TransactionStatus,
    pub requires_approval: bool,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransactionDto {
    pub id: Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
    pub direction: TransactionDirection,
    pub chain: ChainId,
    pub asset_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_account_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dest_account_id: Option<Uuid>,
    pub dest_address: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memo_tag: Option<String>,
    #[serde(with = "rust_decimal::serde::str")]
    pub amount: Decimal,
    #[serde(with = "rust_decimal::serde::str_option")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fee: Option<Decimal>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fee_asset_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tx_hash: Option<String>,
    pub confirmations: i32,
    pub required_confirmations: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_number: Option<i64>,
    pub status: TransactionStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure_reason: Option<String>,
    pub requires_approval: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matched_rule_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    pub metadata: serde_json::Value,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signed_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub broadcast_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confirmed_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub completed_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ListTransactionsQuery {
    pub chain: Option<ChainId>,
    pub asset_id: Option<String>,
    pub direction: Option<TransactionDirection>,
    pub status: Option<TransactionStatus>,
    pub account_id: Option<Uuid>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PaginatedResponse<T> {
    pub items: Vec<T>,
    pub limit: i64,
    pub offset: i64,
    pub total: Option<i64>,
}

// ---------------------------------------------------------------------------
// Policy Rules & Approvals
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RuleConditions {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub chains: Vec<ChainId>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub asset_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude_asset_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub directions: Vec<TransactionDirection>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_account_ids: Vec<Uuid>,
    #[serde(with = "rust_decimal::serde::str_option")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_amount: Option<Decimal>,
    #[serde(with = "rust_decimal::serde::str_option")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_amount: Option<Decimal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dest_in_blacklist: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dest_in_whitelist: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateApprovalRuleRequest {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub priority: i32,
    #[serde(default = "default_active")]
    pub is_active: bool,
    pub conditions: RuleConditions,
    pub action: RuleAction,
    #[serde(default = "default_required_approvals")]
    pub required_approvals: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approver_key_ids: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approver_role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_approve_delay_seconds: Option<i32>,
}

fn default_active() -> bool {
    true
}

fn default_required_approvals() -> i32 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalRuleDto {
    pub id: Uuid,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub priority: i32,
    pub is_active: bool,
    pub conditions: RuleConditions,
    pub action: RuleAction,
    pub required_approvals: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approver_key_ids: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approver_role: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto_approve_delay_seconds: Option<i32>,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApproveTransactionRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation_signature: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RejectTransactionRequest {
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransactionApprovalDto {
    pub id: Uuid,
    pub transaction_id: Uuid,
    pub approver_key_id: String,
    pub decision: ApprovalDecision,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attestation_signature: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip_address: Option<String>,
    pub created_at: DateTime<Utc>,
}

// ---------------------------------------------------------------------------
// Address Lists
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateAddressListEntryRequest {
    pub list_kind: AddressListKind,
    pub chain: ChainId,
    pub address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddressListEntryDto {
    pub id: Uuid,
    pub list_kind: AddressListKind,
    pub chain: ChainId,
    pub address: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_by: Option<String>,
    pub created_at: DateTime<Utc>,
}

// ---------------------------------------------------------------------------
// Webhooks
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateWebhookEndpointRequest {
    pub name: String,
    pub url: String,
    pub secret: String,
    #[serde(default)]
    pub sig_alg: SignatureAlgorithm,
    pub events: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebhookEndpointDto {
    pub id: Uuid,
    pub name: String,
    pub url: String,
    pub sig_alg: SignatureAlgorithm,
    pub events: Vec<String>,
    pub active: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebhookEventPayload {
    pub event_id: String,
    pub event_type: String,
    pub timestamp: DateTime<Utc>,
    pub data: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebhookDeliveryDto {
    pub id: Uuid,
    pub event_id: String,
    pub endpoint_id: Uuid,
    pub event_type: String,
    pub status: WebhookDeliveryStatus,
    pub attempts: i32,
    pub max_attempts: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_status: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    pub created_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delivered_at: Option<DateTime<Utc>>,
}

// ---------------------------------------------------------------------------
// Audit Logs & Health
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditLogDto {
    pub id: i64,
    pub event_type: String,
    pub actor_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource_id: Option<String>,
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old_values: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_values: Option<serde_json::Value>,
    pub metadata: serde_json::Value,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ListAuditLogsQuery {
    pub event_type: Option<String>,
    pub actor_id: Option<String>,
    pub resource_type: Option<String>,
    pub resource_id: Option<String>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComponentHealth {
    pub healthy: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthResponse {
    pub status: String,
    pub version: String,
    pub database: ComponentHealth,
    pub signer: ComponentHealth,
    pub checked_at: DateTime<Utc>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[test]
    fn canonical_serde_serializes_decimals_as_strings_and_chains_lowercase() {
        let req = CreateWithdrawalRequest {
            external_id: Some("wdr-123".to_string()),
            idempotency_key: Some("idem-123".to_string()),
            source_account_id: None,
            asset_id: "USDT_ETH".to_string(),
            chain: Some(ChainId::Ethereum),
            to_address: "0x000000000000000000000000000000000000dEaD".to_string(),
            memo_tag: None,
            amount: Decimal::from_str("1250.500000").unwrap(),
            fee_level: FeeLevel::Priority,
            callback_url: None,
            note: Some("payout".to_string()),
            metadata: None,
        };

        let val = serde_json::to_value(&req).unwrap();
        assert_eq!(val["chain"], "ethereum");
        assert_eq!(val["amount"], "1250.500000");
        assert!(val["amount"].is_string());
        assert_eq!(val["fee_level"], "priority");

        let roundtrip: CreateWithdrawalRequest = serde_json::from_value(val).unwrap();
        assert_eq!(roundtrip.amount, Decimal::from_str("1250.500000").unwrap());
        assert_eq!(roundtrip.chain, Some(ChainId::Ethereum));
    }

    #[test]
    fn signature_algorithm_canonical_names() {
        assert_eq!(
            serde_json::to_string(&SignatureAlgorithm::HmacSha256).unwrap(),
            "\"hmac-sha256\""
        );
        assert_eq!(
            serde_json::to_string(&SignatureAlgorithm::HmacSha512).unwrap(),
            "\"hmac-sha512\""
        );
    }
}
