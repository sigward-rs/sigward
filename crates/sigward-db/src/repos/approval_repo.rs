use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sigward_models::{ApprovalDecision, RuleAction};
use sqlx::FromRow;
use uuid::Uuid;

use crate::{DbError, DbPool, DbResult};

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct ApprovalRuleRow {
    pub id: Uuid,
    pub name: String,
    pub description: Option<String>,
    pub priority: i32,
    pub is_active: bool,
    pub conditions: serde_json::Value,
    pub action: String,
    pub required_approvals: i32,
    pub approver_key_ids: Option<Vec<String>>,
    pub approver_role: Option<String>,
    pub auto_approve_delay_seconds: Option<i32>,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct NewApprovalRule {
    pub name: String,
    pub description: Option<String>,
    pub priority: i32,
    pub is_active: bool,
    pub conditions: serde_json::Value,
    pub action: RuleAction,
    pub required_approvals: i32,
    pub approver_key_ids: Option<Vec<String>>,
    pub approver_role: Option<String>,
    pub auto_approve_delay_seconds: Option<i32>,
    pub created_by: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct TransactionApprovalRow {
    pub id: Uuid,
    pub transaction_id: Uuid,
    pub approver_key_id: String,
    pub decision: String,
    pub reason: Option<String>,
    pub attestation_signature: Option<String>,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct NewTransactionApproval {
    pub transaction_id: Uuid,
    pub approver_key_id: String,
    pub decision: ApprovalDecision,
    pub reason: Option<String>,
    pub attestation_signature: Option<String>,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
}

#[derive(Debug, Clone, Copy)]
pub struct ApprovalRepo<'a> {
    pool: &'a DbPool,
}

impl<'a> ApprovalRepo<'a> {
    pub fn new(pool: &'a DbPool) -> Self {
        Self { pool }
    }

    pub async fn create_rule(&self, input: &NewApprovalRule) -> DbResult<ApprovalRuleRow> {
        sqlx::query_as::<_, ApprovalRuleRow>(
            r#"
            INSERT INTO approval_rules (
                name, description, priority, is_active, conditions, action,
                required_approvals, approver_key_ids, approver_role,
                auto_approve_delay_seconds, created_by
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
            RETURNING *
            "#,
        )
        .bind(&input.name)
        .bind(&input.description)
        .bind(input.priority)
        .bind(input.is_active)
        .bind(&input.conditions)
        .bind(input.action.as_str())
        .bind(input.required_approvals)
        .bind(&input.approver_key_ids)
        .bind(&input.approver_role)
        .bind(input.auto_approve_delay_seconds)
        .bind(&input.created_by)
        .fetch_one(self.pool)
        .await
        .map_err(|e| DbError::from_sqlx_with_conflict(e, "approval_rules"))
    }

    pub async fn get_rule(&self, id: Uuid) -> DbResult<Option<ApprovalRuleRow>> {
        let row =
            sqlx::query_as::<_, ApprovalRuleRow>("SELECT * FROM approval_rules WHERE id = $1")
                .bind(id)
                .fetch_optional(self.pool)
                .await?;
        Ok(row)
    }

    pub async fn list_active_rules(&self) -> DbResult<Vec<ApprovalRuleRow>> {
        let rows = sqlx::query_as::<_, ApprovalRuleRow>(
            "SELECT * FROM approval_rules WHERE is_active = TRUE ORDER BY priority ASC, created_at ASC",
        )
        .fetch_all(self.pool)
        .await?;
        Ok(rows)
    }

    pub async fn list_all_rules(&self) -> DbResult<Vec<ApprovalRuleRow>> {
        let rows = sqlx::query_as::<_, ApprovalRuleRow>(
            "SELECT * FROM approval_rules ORDER BY priority ASC, created_at ASC",
        )
        .fetch_all(self.pool)
        .await?;
        Ok(rows)
    }

    pub async fn delete_rule(&self, id: Uuid) -> DbResult<bool> {
        let res = sqlx::query("DELETE FROM approval_rules WHERE id = $1")
            .bind(id)
            .execute(self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn record_approval(
        &self,
        input: &NewTransactionApproval,
    ) -> DbResult<TransactionApprovalRow> {
        sqlx::query_as::<_, TransactionApprovalRow>(
            r#"
            INSERT INTO transaction_approvals (
                transaction_id, approver_key_id, decision, reason,
                attestation_signature, ip_address, user_agent
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7)
            RETURNING *
            "#,
        )
        .bind(input.transaction_id)
        .bind(&input.approver_key_id)
        .bind(input.decision.as_str())
        .bind(&input.reason)
        .bind(&input.attestation_signature)
        .bind(&input.ip_address)
        .bind(&input.user_agent)
        .fetch_one(self.pool)
        .await
        .map_err(|e| DbError::from_sqlx_with_conflict(e, "transaction_approvals"))
    }

    pub async fn list_approvals_for_tx(
        &self,
        transaction_id: Uuid,
    ) -> DbResult<Vec<TransactionApprovalRow>> {
        let rows = sqlx::query_as::<_, TransactionApprovalRow>(
            "SELECT * FROM transaction_approvals WHERE transaction_id = $1 ORDER BY created_at ASC",
        )
        .bind(transaction_id)
        .fetch_all(self.pool)
        .await?;
        Ok(rows)
    }

    pub async fn count_by_decision(
        &self,
        transaction_id: Uuid,
        decision: ApprovalDecision,
    ) -> DbResult<i64> {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM transaction_approvals WHERE transaction_id = $1 AND decision = $2",
        )
        .bind(transaction_id)
        .bind(decision.as_str())
        .fetch_one(self.pool)
        .await?;
        Ok(count)
    }
}
