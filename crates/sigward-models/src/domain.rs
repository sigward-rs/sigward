use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::SigwardError;

macro_rules! impl_str_enum {
    ($name:ident, $err_label:expr, { $($variant:ident => $str_val:expr),+ $(,)? }) => {
        impl $name {
            pub const fn as_str(&self) -> &'static str {
                match self {
                    $(Self::$variant => $str_val),+
                }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl FromStr for $name {
            type Err = SigwardError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                match s.trim().to_ascii_lowercase().as_str() {
                    $($str_val => Ok(Self::$variant),)+
                    other => Err(SigwardError::Validation(format!(
                        "invalid {}: {other}",
                        $err_label
                    ))),
                }
            }
        }
    };
}

/// Lifecycle state of an encrypted master seed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MasterSeedStatus {
    Active,
    Rotating,
    Archived,
    Compromised,
}

impl_str_enum!(MasterSeedStatus, "master seed status", {
    Active => "active",
    Rotating => "rotating",
    Archived => "archived",
    Compromised => "compromised",
});

/// Vault account role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountType {
    Captive,
    Omnibus,
    Withdrawal,
    FeeReserve,
}

impl_str_enum!(AccountType, "account type", {
    Captive => "captive",
    Omnibus => "omnibus",
    Withdrawal => "withdrawal",
    FeeReserve => "fee_reserve",
});

/// Account status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountStatus {
    Active,
    Frozen,
    Archived,
}

impl_str_enum!(AccountStatus, "account status", {
    Active => "active",
    Frozen => "frozen",
    Archived => "archived",
});

/// Deposit address status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AddressStatus {
    Active,
    Archived,
}

impl_str_enum!(AddressStatus, "address status", {
    Active => "active",
    Archived => "archived",
});

/// Transaction direction / operation classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransactionDirection {
    Deposit,
    Withdrawal,
    Sweep,
    Consolidation,
    GasFunding,
    Internal,
}

impl_str_enum!(TransactionDirection, "transaction direction", {
    Deposit => "deposit",
    Withdrawal => "withdrawal",
    Sweep => "sweep",
    Consolidation => "consolidation",
    GasFunding => "gas_funding",
    Internal => "internal",
});

/// Canonical transaction lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransactionStatus {
    PendingAuthorization,
    PendingApproval,
    Approved,
    Rejected,
    PendingSignature,
    Signed,
    Broadcasting,
    PendingConfirmation,
    Confirming,
    Completed,
    Failed,
    Cancelled,
    Blocked,
}

impl_str_enum!(TransactionStatus, "transaction status", {
    PendingAuthorization => "pending_authorization",
    PendingApproval => "pending_approval",
    Approved => "approved",
    Rejected => "rejected",
    PendingSignature => "pending_signature",
    Signed => "signed",
    Broadcasting => "broadcasting",
    PendingConfirmation => "pending_confirmation",
    Confirming => "confirming",
    Completed => "completed",
    Failed => "failed",
    Cancelled => "cancelled",
    Blocked => "blocked",
});

impl TransactionStatus {
    pub const fn is_terminal(&self) -> bool {
        matches!(
            self,
            TransactionStatus::Completed
                | TransactionStatus::Failed
                | TransactionStatus::Cancelled
                | TransactionStatus::Blocked
                | TransactionStatus::Rejected
        )
    }

    pub const fn is_in_flight(&self) -> bool {
        matches!(
            self,
            TransactionStatus::Broadcasting
                | TransactionStatus::PendingConfirmation
                | TransactionStatus::Confirming
        )
    }

    pub const fn is_pending_approval(&self) -> bool {
        matches!(self, TransactionStatus::PendingApproval)
    }
}

/// Requested fee priority tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum FeeLevel {
    Economy,
    #[default]
    Standard,
    Priority,
}

impl_str_enum!(FeeLevel, "fee level", {
    Economy => "economy",
    Standard => "standard",
    Priority => "priority",
});

/// Policy rule outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleAction {
    AutoApprove,
    RequireApproval,
    Block,
}

impl_str_enum!(RuleAction, "rule action", {
    AutoApprove => "auto_approve",
    RequireApproval => "require_approval",
    Block => "block",
});

/// Approver decision recorded in `transaction_approvals`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalDecision {
    Approved,
    Rejected,
}

impl_str_enum!(ApprovalDecision, "approval decision", {
    Approved => "approved",
    Rejected => "rejected",
});

/// Address screening list type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AddressListKind {
    Whitelist,
    Blacklist,
}

impl_str_enum!(AddressListKind, "address list kind", {
    Whitelist => "whitelist",
    Blacklist => "blacklist",
});

/// Role assigned to an API key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApiKeyRole {
    /// Integrated application gateway (addresses, fees, balances, withdrawals).
    Gateway,
    /// Custody operator (accounts, rules, webhooks, address lists, audit logs).
    Operator,
    /// Human/automated transaction approver (approve/reject pending withdrawals).
    Approver,
}

impl_str_enum!(ApiKeyRole, "API key role", {
    Gateway => "gateway",
    Operator => "operator",
    Approver => "approver",
});

/// Webhook HMAC signing algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum SignatureAlgorithm {
    #[default]
    #[serde(rename = "hmac-sha256")]
    HmacSha256,
    #[serde(rename = "hmac-sha512")]
    HmacSha512,
}

impl_str_enum!(SignatureAlgorithm, "signature algorithm", {
    HmacSha256 => "hmac-sha256",
    HmacSha512 => "hmac-sha512",
});

/// Webhook delivery queue state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebhookDeliveryStatus {
    Pending,
    Delivered,
    Failed,
    Cancelled,
}

impl_str_enum!(WebhookDeliveryStatus, "webhook delivery status", {
    Pending => "pending",
    Delivered => "delivered",
    Failed => "failed",
    Cancelled => "cancelled",
});

/// Gas-tank funding lifecycle status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GasFundingStatus {
    Pending,
    Broadcasting,
    Confirmed,
    Failed,
}

impl_str_enum!(GasFundingStatus, "gas funding status", {
    Pending => "pending",
    Broadcasting => "broadcasting",
    Confirmed => "confirmed",
    Failed => "failed",
});
