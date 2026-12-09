//! Multi-approver M-of-N workflow service with authenticated caller binding,
//! HMAC-SHA256 `ApprovalAttestation` generation, and automatic sign+broadcast on quorum.

use std::collections::BTreeMap;
use std::str::FromStr;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use sigward_db::{NewAuditLog, NewTransactionApproval, TransactionApprovalRow, TransactionRow};
use sigward_models::{
    ApiKeyRole, ApprovalAttestation, ApprovalDecision, ApproveTransactionRequest, ChainId,
    FeeLevel, RejectTransactionRequest, SignTransactionRequest, SigwardError, SigwardResult,
    TransactionApprovalDto, TransactionDto, TransactionStatus,
};
use sigward_signer::sign_attestation_hmac;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::service::{tx_row_to_dto, CallerContext, CustodyService};
use crate::store::CoreStore;

type HmacSha256 = Hmac<Sha256>;

const RECORD_ATTESTATION_DOMAIN: &[u8] = b"sigward:approval-record:v1\0";

/// Key material used by [`ApprovalService`] to generate HMAC-SHA256 [`ApprovalAttestation`]s.
///
/// Supports per-approver HMAC secrets (matching `sigward-signer`'s `approver_keys`) with an
/// optional fallback service attestation key. All secret bytes are scrubbed on drop.
#[derive(Clone)]
pub struct AttestationKeyConfig {
    default_secret: Zeroizing<Vec<u8>>,
    per_approver_secrets: BTreeMap<String, Zeroizing<Vec<u8>>>,
}

impl std::fmt::Debug for AttestationKeyConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AttestationKeyConfig")
            .field("has_default_secret", &!self.default_secret.is_empty())
            .field("per_approver_count", &self.per_approver_secrets.len())
            .finish()
    }
}

impl AttestationKeyConfig {
    pub fn from_service_secret(secret: impl AsRef<[u8]>) -> SigwardResult<Self> {
        let bytes = secret.as_ref();
        if bytes.is_empty() {
            return Err(SigwardError::Configuration(
                "attestation HMAC secret cannot be empty".to_string(),
            ));
        }
        Ok(Self {
            default_secret: Zeroizing::new(bytes.to_vec()),
            per_approver_secrets: BTreeMap::new(),
        })
    }

    pub fn with_approver_secret(
        mut self,
        approver_key_id: impl Into<String>,
        secret: impl AsRef<[u8]>,
    ) -> Self {
        self.per_approver_secrets.insert(
            approver_key_id.into(),
            Zeroizing::new(secret.as_ref().to_vec()),
        );
        self
    }

    pub fn secret_for(&self, approver_key_id: &str) -> &[u8] {
        self.per_approver_secrets
            .get(approver_key_id)
            .map(|s| s.as_slice())
            .unwrap_or_else(|| self.default_secret.as_slice())
    }

    /// Generates an HMAC-SHA256 [`ApprovalAttestation`] bound to a concrete [`SignTransactionRequest`],
    /// using the exact canonical format verified by `sigward-signer::CircuitBreakerGuard`.
    pub fn sign_tx_attestation(
        &self,
        req: &SignTransactionRequest,
        approver_key_id: &str,
        decision: ApprovalDecision,
        approved_at: DateTime<Utc>,
    ) -> SigwardResult<ApprovalAttestation> {
        let secret = self.secret_for(approver_key_id);
        sign_attestation_hmac(req, approver_key_id, decision, approved_at, secret)
    }

    /// Computes a deterministic HMAC-SHA256 record attestation stored on `transaction_approvals`
    /// at the time the operator submits their vote (prior to unsigned tx construction).
    pub fn sign_approval_record(
        &self,
        tx: &TransactionRow,
        approver_key_id: &str,
        decision: ApprovalDecision,
        approved_at: DateTime<Utc>,
    ) -> SigwardResult<String> {
        let secret = self.secret_for(approver_key_id);
        let mut mac = HmacSha256::new_from_slice(secret)
            .map_err(|e| SigwardError::SigningFailed(format!("HMAC init failed: {e}")))?;
        mac.update(RECORD_ATTESTATION_DOMAIN);
        mac.update(tx.id.as_bytes());
        mac.update(tx.chain.as_bytes());
        mac.update(b"\0");
        mac.update(tx.asset_id.as_bytes());
        mac.update(b"\0");
        mac.update(tx.dest_address.as_bytes());
        mac.update(b"\0");
        mac.update(tx.amount.normalize().to_string().as_bytes());
        mac.update(b"\0");
        mac.update(approver_key_id.as_bytes());
        mac.update(b"\0");
        mac.update(decision.as_str().as_bytes());
        mac.update(b"\0");
        mac.update(&approved_at.timestamp().to_be_bytes());
        let mut bytes = mac.finalize().into_bytes();
        let hex_sig = hex::encode(bytes);
        bytes.zeroize();
        Ok(hex_sig)
    }
}

/// Pending approval item combining the transaction with votes recorded so far.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingApprovalItem {
    pub transaction: TransactionDto,
    pub required_approvals: i32,
    pub approvals_received: usize,
    pub approvals: Vec<TransactionApprovalDto>,
}

/// Result returned when an operator approves or rejects a pending transaction.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalActionResult {
    pub approval: TransactionApprovalDto,
    pub transaction: TransactionDto,
    pub quorum_reached: bool,
    pub approvals_received: usize,
    pub required_approvals: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attestation: Option<ApprovalAttestation>,
}

/// Manages M-of-N approval votes, cryptographic HMAC-SHA256 attestations, and
/// automatic signing + broadcast once quorum is satisfied.
#[derive(Clone)]
pub struct ApprovalService {
    store: Arc<dyn CoreStore>,
    custody: Arc<CustodyService>,
    attestation_keys: Arc<AttestationKeyConfig>,
}

impl ApprovalService {
    pub fn new(
        store: Arc<dyn CoreStore>,
        custody: Arc<CustodyService>,
        attestation_keys: AttestationKeyConfig,
    ) -> Self {
        Self {
            store,
            custody,
            attestation_keys: Arc::new(attestation_keys),
        }
    }

    pub fn attestation_keys(&self) -> &AttestationKeyConfig {
        &self.attestation_keys
    }

    /// Lists all transactions currently in `pending_approval` status along with their votes.
    pub async fn list_pending(&self) -> SigwardResult<Vec<PendingApprovalItem>> {
        let pending_txs = self.store.list_pending_approval_txs().await?;
        let mut out = Vec::with_capacity(pending_txs.len());
        for tx in pending_txs {
            let required = self.required_approvals_for_tx(&tx).await?;
            let rows = self.store.list_approvals_for_tx(tx.id).await?;
            let approved_count = rows
                .iter()
                .filter(|r| r.decision == ApprovalDecision::Approved.as_str())
                .count();
            let approvals = rows
                .into_iter()
                .map(approval_row_to_dto)
                .collect::<SigwardResult<Vec<_>>>()?;
            out.push(PendingApprovalItem {
                transaction: tx_row_to_dto(&tx)?,
                required_approvals: required,
                approvals_received: approved_count,
                approvals,
            });
        }
        Ok(out)
    }

    /// Records an approval from `caller` (NEVER trusting any approver identity from the body).
    ///
    /// When the number of distinct `approved` votes reaches the rule's `required_approvals` (`M`),
    /// automatically builds, cryptographically attests, signs via `SignerClient`, broadcasts via
    /// `ChainAdapter`, and updates transaction status to `confirming`.
    pub async fn approve_transaction(
        &self,
        tx_id: Uuid,
        caller: &CallerContext,
        req: &ApproveTransactionRequest,
    ) -> SigwardResult<ApprovalActionResult> {
        Self::ensure_approver_role(caller)?;

        let tx = self
            .store
            .get_tx_by_id(tx_id)
            .await?
            .ok_or_else(|| SigwardError::NotFound(format!("transaction {tx_id}")))?;

        let status = TransactionStatus::from_str(&tx.status)?;
        if status != TransactionStatus::PendingApproval {
            return Err(SigwardError::Conflict(format!(
                "transaction {tx_id} is in status '{status}', expected 'pending_approval'"
            )));
        }

        let (required_approvals, allowed_approvers) = self.rule_quorum_for_tx(&tx).await?;
        if let Some(ref allowed) = allowed_approvers {
            if !allowed.is_empty() && !allowed.iter().any(|k| k == &caller.key_id) {
                return Err(SigwardError::Forbidden(format!(
                    "approver '{}' is not authorized by matched approval rule",
                    caller.key_id
                )));
            }
        }

        // Strict authenticated caller binding: approver_key_id comes ONLY from `caller.key_id`.
        let approver_key_id = caller.key_id.clone();
        let approved_at = Utc::now();

        let record_sig = match req.attestation_signature.as_deref() {
            Some(sig) if !sig.trim().is_empty() => sig.trim().to_string(),
            _ => self.attestation_keys.sign_approval_record(
                &tx,
                &approver_key_id,
                ApprovalDecision::Approved,
                approved_at,
            )?,
        };

        let approval_row = self
            .store
            .record_approval(&NewTransactionApproval {
                transaction_id: tx_id,
                approver_key_id: approver_key_id.clone(),
                decision: ApprovalDecision::Approved,
                reason: req.reason.clone(),
                attestation_signature: Some(record_sig.clone()),
                ip_address: caller.ip_address.clone(),
                user_agent: caller.user_agent.clone(),
            })
            .await?;

        self.store
            .append_audit_log(&NewAuditLog {
                event_type: "transaction.approval_recorded".to_string(),
                actor_type: caller.actor_type.clone(),
                actor_id: Some(approver_key_id.clone()),
                actor_ip: caller.ip_address.clone(),
                resource_type: Some("transaction".to_string()),
                resource_id: Some(tx_id.to_string()),
                action: "approve".to_string(),
                old_values: None,
                new_values: Some(serde_json::json!({
                    "approver_key_id": approver_key_id,
                    "decision": "approved",
                    "reason": req.reason,
                })),
                metadata: serde_json::json!({ "role": caller.role.as_str() }),
            })
            .await?;

        let all_approvals = self.store.list_approvals_for_tx(tx_id).await?;
        let approved_rows: Vec<&TransactionApprovalRow> = all_approvals
            .iter()
            .filter(|a| a.decision == ApprovalDecision::Approved.as_str())
            .collect();
        let approvals_received = approved_rows.len();

        let record_attestation = ApprovalAttestation {
            transaction_id: tx_id,
            approver_key_id: approver_key_id.clone(),
            decision: ApprovalDecision::Approved,
            approved_at: approval_row.created_at,
            attestation_signature: record_sig,
        };

        if (approvals_received as i32) < required_approvals {
            let refreshed = self.store.get_tx_by_id(tx_id).await?.unwrap_or(tx);
            return Ok(ApprovalActionResult {
                approval: approval_row_to_dto(approval_row)?,
                transaction: tx_row_to_dto(&refreshed)?,
                quorum_reached: false,
                approvals_received,
                required_approvals,
                attestation: Some(record_attestation),
            });
        }

        // Quorum M reached! Mark Approved and automatically trigger sign + broadcast.
        self.store
            .update_tx_status(tx_id, TransactionStatus::Approved, Some("quorum_reached"))
            .await?;

        let chain = ChainId::from_str(&tx.chain)?;
        let fee_level = tx
            .metadata
            .get("fee_level")
            .and_then(|v| v.as_str())
            .and_then(|s| FeeLevel::from_str(s).ok())
            .unwrap_or_default();

        let approved_pairs: Vec<(String, DateTime<Utc>)> = approved_rows
            .iter()
            .map(|r| (r.approver_key_id.clone(), r.created_at))
            .collect();

        let updated_tx = self
            .custody
            .execute_approved_withdrawal(
                tx_id,
                chain,
                fee_level,
                &approved_pairs,
                &self.attestation_keys,
                caller,
            )
            .await?;

        Ok(ApprovalActionResult {
            approval: approval_row_to_dto(approval_row)?,
            transaction: tx_row_to_dto(&updated_tx)?,
            quorum_reached: true,
            approvals_received,
            required_approvals,
            attestation: Some(record_attestation),
        })
    }

    /// Records a rejection from `caller` and immediately transitions the transaction to `rejected`.
    pub async fn reject_transaction(
        &self,
        tx_id: Uuid,
        caller: &CallerContext,
        req: &RejectTransactionRequest,
    ) -> SigwardResult<ApprovalActionResult> {
        Self::ensure_approver_role(caller)?;

        let tx = self
            .store
            .get_tx_by_id(tx_id)
            .await?
            .ok_or_else(|| SigwardError::NotFound(format!("transaction {tx_id}")))?;

        let status = TransactionStatus::from_str(&tx.status)?;
        if status != TransactionStatus::PendingApproval {
            return Err(SigwardError::Conflict(format!(
                "transaction {tx_id} is in status '{status}', expected 'pending_approval'"
            )));
        }

        let approver_key_id = caller.key_id.clone();
        let rejected_at = Utc::now();
        let record_sig = self.attestation_keys.sign_approval_record(
            &tx,
            &approver_key_id,
            ApprovalDecision::Rejected,
            rejected_at,
        )?;

        let approval_row = self
            .store
            .record_approval(&NewTransactionApproval {
                transaction_id: tx_id,
                approver_key_id: approver_key_id.clone(),
                decision: ApprovalDecision::Rejected,
                reason: Some(req.reason.clone()),
                attestation_signature: Some(record_sig.clone()),
                ip_address: caller.ip_address.clone(),
                user_agent: caller.user_agent.clone(),
            })
            .await?;

        let updated_tx = self
            .store
            .update_tx_status(tx_id, TransactionStatus::Rejected, Some(&req.reason))
            .await?;

        self.store
            .append_audit_log(&NewAuditLog {
                event_type: "transaction.rejected".to_string(),
                actor_type: caller.actor_type.clone(),
                actor_id: Some(approver_key_id.clone()),
                actor_ip: caller.ip_address.clone(),
                resource_type: Some("transaction".to_string()),
                resource_id: Some(tx_id.to_string()),
                action: "reject".to_string(),
                old_values: Some(serde_json::json!({ "status": "pending_approval" })),
                new_values: Some(serde_json::json!({
                    "status": "rejected",
                    "approver_key_id": approver_key_id,
                    "reason": req.reason,
                })),
                metadata: serde_json::json!({ "role": caller.role.as_str() }),
            })
            .await?;

        let required = self.required_approvals_for_tx(&tx).await?;
        let approved_count = self
            .store
            .count_approvals_by_decision(tx_id, ApprovalDecision::Approved)
            .await? as usize;

        Ok(ApprovalActionResult {
            approval: approval_row_to_dto(approval_row)?,
            transaction: tx_row_to_dto(&updated_tx)?,
            quorum_reached: false,
            approvals_received: approved_count,
            required_approvals: required,
            attestation: Some(ApprovalAttestation {
                transaction_id: tx_id,
                approver_key_id,
                decision: ApprovalDecision::Rejected,
                approved_at: rejected_at,
                attestation_signature: record_sig,
            }),
        })
    }

    fn ensure_approver_role(caller: &CallerContext) -> SigwardResult<()> {
        match caller.role {
            ApiKeyRole::Operator | ApiKeyRole::Approver => Ok(()),
            ApiKeyRole::Gateway => Err(SigwardError::Forbidden(
                "gateway API keys cannot approve or reject transactions".to_string(),
            )),
        }
    }

    async fn required_approvals_for_tx(&self, tx: &TransactionRow) -> SigwardResult<i32> {
        let (required, _) = self.rule_quorum_for_tx(tx).await?;
        Ok(required)
    }

    async fn rule_quorum_for_tx(
        &self,
        tx: &TransactionRow,
    ) -> SigwardResult<(i32, Option<Vec<String>>)> {
        if let Some(rule_id) = tx.matched_rule_id {
            if let Some(rule) = self.store.get_rule(rule_id).await? {
                return Ok((rule.required_approvals.max(1), rule.approver_key_ids));
            }
        }
        let from_meta = tx
            .metadata
            .get("required_approvals")
            .and_then(|v| v.as_i64())
            .map(|n| n as i32)
            .unwrap_or(1)
            .max(1);
        Ok((from_meta, None))
    }
}

pub fn approval_row_to_dto(row: TransactionApprovalRow) -> SigwardResult<TransactionApprovalDto> {
    Ok(TransactionApprovalDto {
        id: row.id,
        transaction_id: row.transaction_id,
        approver_key_id: row.approver_key_id,
        decision: ApprovalDecision::from_str(&row.decision)?,
        reason: row.reason,
        attestation_signature: row.attestation_signature,
        ip_address: row.ip_address,
        created_at: row.created_at,
    })
}
