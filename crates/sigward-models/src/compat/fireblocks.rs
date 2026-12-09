//! Fireblocks-compatible camelCase DTOs mapped cleanly onto Sigward's canonical models.

use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};

use crate::TransactionStatus;

/// Fireblocks-style transaction status strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FireblocksTxStatus {
    Submitted,
    PendingAuthorization,
    Queued,
    PendingSignature,
    Pending3rdPartyManualApproval,
    Pending3rdParty,
    Broadcasting,
    Confirming,
    Completed,
    Cancelled,
    Rejected,
    Blocked,
    Failed,
}

impl From<TransactionStatus> for FireblocksTxStatus {
    fn from(status: TransactionStatus) -> Self {
        match status {
            TransactionStatus::PendingAuthorization => FireblocksTxStatus::PendingAuthorization,
            TransactionStatus::PendingApproval => FireblocksTxStatus::PendingAuthorization,
            TransactionStatus::Approved => FireblocksTxStatus::Queued,
            TransactionStatus::Rejected => FireblocksTxStatus::Rejected,
            TransactionStatus::PendingSignature => FireblocksTxStatus::PendingSignature,
            TransactionStatus::Signed => FireblocksTxStatus::PendingSignature,
            TransactionStatus::Broadcasting => FireblocksTxStatus::Broadcasting,
            TransactionStatus::PendingConfirmation | TransactionStatus::Confirming => {
                FireblocksTxStatus::Confirming
            }
            TransactionStatus::Completed => FireblocksTxStatus::Completed,
            TransactionStatus::Failed => FireblocksTxStatus::Failed,
            TransactionStatus::Cancelled => FireblocksTxStatus::Cancelled,
            TransactionStatus::Blocked => FireblocksTxStatus::Blocked,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateVaultAccountRequest {
    pub name: String,
    #[serde(default)]
    pub hidden_on_ui: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub customer_ref_id: Option<String>,
    #[serde(default)]
    pub auto_fuel: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultAssetResponse {
    pub id: String,
    #[serde(with = "rust_decimal::serde::str")]
    pub total: Decimal,
    #[serde(with = "rust_decimal::serde::str")]
    pub available: Decimal,
    #[serde(with = "rust_decimal::serde::str")]
    pub pending: Decimal,
    #[serde(with = "rust_decimal::serde::str")]
    pub locked_amount: Decimal,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultAccountResponse {
    pub id: String,
    pub name: String,
    pub hidden_on_ui: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub customer_ref_id: Option<String>,
    pub assets: Vec<VaultAssetResponse>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateAddressResponse {
    pub address: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub legacy_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bip44_address_index: Option<i32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TransferPeerPath {
    #[serde(rename = "type")]
    pub peer_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub one_time_address: Option<OneTimeAddress>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OneTimeAddress {
    pub address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateTransactionRequest {
    pub asset_id: String,
    pub source: TransferPeerPath,
    pub destination: TransferPeerPath,
    #[serde(with = "rust_decimal::serde::str")]
    pub amount: Decimal,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fee_level: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_tx_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateTransactionResponse {
    pub id: String,
    pub status: FireblocksTxStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TransactionResponse {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_tx_id: Option<String>,
    pub asset_id: String,
    #[serde(with = "rust_decimal::serde::str")]
    pub amount: Decimal,
    #[serde(with = "rust_decimal::serde::str_option")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_fee: Option<Decimal>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fee_currency: Option<String>,
    pub status: FireblocksTxStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tx_hash: Option<String>,
    pub destination_address: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub destination_tag: Option<String>,
    pub num_of_confirmations: i32,
    pub created_at: i64,
    pub last_updated: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FeeLevelEstimate {
    #[serde(with = "rust_decimal::serde::str")]
    pub network_fee: Decimal,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EstimatedFeeResponse {
    pub low: FeeLevelEstimate,
    pub medium: FeeLevelEstimate,
    pub high: FeeLevelEstimate,
}
