//! Transaction policy engine evaluating ordered approval rules, destination
//! blacklists/whitelists, per-transaction amount bounds, and rolling 24h velocity caps.

use std::collections::BTreeMap;
use std::str::FromStr;
use std::sync::Arc;

use chrono::{Duration, Utc};
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use sigward_db::ApprovalRuleRow;
use sigward_models::{
    normalize_asset_id, ChainId, RuleAction, RuleConditions, SigwardError, SigwardResult,
    TransactionDirection,
};
use uuid::Uuid;

use crate::store::CoreStore;

/// Global policy engine configuration complementing dynamic database `approval_rules`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyConfig {
    /// Per-asset rolling 24-hour outflow caps (keyed by `"chain:ASSET"` or `"ASSET"`).
    /// When `rolling_24h_outflow + tx.amount > cap`, `velocity_exceeded_action` is triggered.
    #[serde(default)]
    pub max_24h_outflow_per_asset: BTreeMap<String, Decimal>,
    /// Action taken when a configured rolling 24h velocity cap is exceeded (defaults to `Block`).
    #[serde(default = "default_velocity_action")]
    pub velocity_exceeded_action: RuleAction,
    /// When `true` and the whitelist for `chain` has at least one entry, any destination
    /// address NOT in the whitelist is automatically blocked.
    #[serde(default)]
    pub enforce_whitelist_when_non_empty: bool,
    /// Fallback quorum (`M`) required when no active rule matches a transaction (fail-closed).
    #[serde(default = "default_fallback_approvals")]
    pub default_required_approvals: i32,
}

fn default_velocity_action() -> RuleAction {
    RuleAction::Block
}

fn default_fallback_approvals() -> i32 {
    1
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            max_24h_outflow_per_asset: BTreeMap::new(),
            velocity_exceeded_action: RuleAction::Block,
            enforce_whitelist_when_non_empty: false,
            default_required_approvals: 1,
        }
    }
}

/// Candidate transaction attributes evaluated by [`PolicyEngine`].
#[derive(Debug, Clone)]
pub struct PolicyEvalInput {
    pub chain: ChainId,
    pub asset_id: String,
    pub direction: TransactionDirection,
    pub source_account_id: Option<Uuid>,
    pub dest_address: String,
    pub amount: Decimal,
}

/// Outcome returned by [`PolicyEngine::evaluate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyDecision {
    AutoApprove {
        rule_id: Option<Uuid>,
        rule_name: Option<String>,
    },
    RequireApproval {
        rule_id: Option<Uuid>,
        rule_name: Option<String>,
        required_approvals: i32,
        approver_key_ids: Option<Vec<String>>,
        approver_role: Option<String>,
        auto_approve_delay_seconds: Option<i32>,
        reason: String,
    },
    Block {
        rule_id: Option<Uuid>,
        rule_name: Option<String>,
        reason: String,
    },
}

impl PolicyDecision {
    pub fn action(&self) -> RuleAction {
        match self {
            PolicyDecision::AutoApprove { .. } => RuleAction::AutoApprove,
            PolicyDecision::RequireApproval { .. } => RuleAction::RequireApproval,
            PolicyDecision::Block { .. } => RuleAction::Block,
        }
    }
}

/// Rule & screening policy engine backed by [`CoreStore`].
#[derive(Clone)]
pub struct PolicyEngine {
    store: Arc<dyn CoreStore>,
    config: PolicyConfig,
}

impl PolicyEngine {
    pub fn new(store: Arc<dyn CoreStore>, config: PolicyConfig) -> Self {
        Self { store, config }
    }

    pub fn config(&self) -> &PolicyConfig {
        &self.config
    }

    /// Evaluates a transaction against destination lists, rolling 24h velocity caps,
    /// and all active `approval_rules` ordered by `priority ASC`.
    ///
    /// Security invariants:
    /// - Blacklisted destinations are ALWAYS blocked.
    /// - Matching `RuleAction::Block` rules are NEVER ignored or shadowed by `AutoApprove`.
    /// - Fail-closed: if no rule matches, `RequireApproval` is returned.
    pub async fn evaluate(&self, input: &PolicyEvalInput) -> SigwardResult<PolicyDecision> {
        if input.amount <= Decimal::ZERO {
            return Err(SigwardError::Validation(
                "transaction amount must be strictly positive".to_string(),
            ));
        }

        let norm_asset = normalize_asset_id(&input.asset_id);

        // 1. Address list screening (blacklist & whitelist).
        let is_blacklisted = self
            .store
            .is_blacklisted(input.chain, &input.dest_address)
            .await?;
        if is_blacklisted {
            return Ok(PolicyDecision::Block {
                rule_id: None,
                rule_name: Some("address_blacklist".to_string()),
                reason: format!(
                    "destination address '{}' is blacklisted on {}",
                    input.dest_address, input.chain
                ),
            });
        }

        let is_whitelisted = self
            .store
            .is_whitelisted(input.chain, &input.dest_address)
            .await?;

        if self.config.enforce_whitelist_when_non_empty
            && !is_whitelisted
            && self.store.has_whitelist_entries(input.chain).await?
        {
            return Ok(PolicyDecision::Block {
                rule_id: None,
                rule_name: Some("address_whitelist_enforcement".to_string()),
                reason: format!(
                    "destination address '{}' is not in whitelist for {}",
                    input.dest_address, input.chain
                ),
            });
        }

        // 2. Rolling 24h velocity check against store history.
        let since = Utc::now() - Duration::hours(24);
        let rolling_24h = self
            .store
            .rolling_24h_outflow(input.chain, &norm_asset, since)
            .await?;

        if let Some(cap) = self.lookup_velocity_cap(input.chain, &norm_asset) {
            if rolling_24h + input.amount > cap {
                let reason = format!(
                    "rolling 24h outflow ({rolling_24h}) + requested amount ({}) exceeds 24h velocity limit ({cap}) for {norm_asset} on {}",
                    input.amount, input.chain
                );
                return Ok(match self.config.velocity_exceeded_action {
                    RuleAction::Block => PolicyDecision::Block {
                        rule_id: None,
                        rule_name: Some("velocity_24h_cap".to_string()),
                        reason,
                    },
                    RuleAction::RequireApproval | RuleAction::AutoApprove => {
                        PolicyDecision::RequireApproval {
                            rule_id: None,
                            rule_name: Some("velocity_24h_cap".to_string()),
                            required_approvals: self.config.default_required_approvals.max(1),
                            approver_key_ids: None,
                            approver_role: None,
                            auto_approve_delay_seconds: None,
                            reason,
                        }
                    }
                });
            }
        }

        // 3. Fetch active rules ordered by `priority ASC`.
        let mut rules = self.store.list_active_rules().await?;
        rules.sort_by(|a, b| {
            a.priority
                .cmp(&b.priority)
                .then(a.created_at.cmp(&b.created_at))
        });

        let ctx = RuleMatchContext {
            input,
            norm_asset: &norm_asset,
            is_blacklisted,
            is_whitelisted,
            rolling_24h_outflow: rolling_24h,
        };

        // Pass A: NEVER ignore a matching `Block` rule regardless of any `AutoApprove` rule.
        for rule in &rules {
            let action = RuleAction::from_str(&rule.action)?;
            if action == RuleAction::Block && rule_matches(rule, &ctx)? {
                return Ok(PolicyDecision::Block {
                    rule_id: Some(rule.id),
                    rule_name: Some(rule.name.clone()),
                    reason: rule
                        .description
                        .clone()
                        .unwrap_or_else(|| format!("blocked by policy rule '{}'", rule.name)),
                });
            }
        }

        // Pass B: Evaluate remaining active rules in strict `priority ASC` order.
        for rule in &rules {
            let action = RuleAction::from_str(&rule.action)?;
            if action == RuleAction::Block {
                continue;
            }
            if rule_matches(rule, &ctx)? {
                return Ok(match action {
                    RuleAction::AutoApprove => PolicyDecision::AutoApprove {
                        rule_id: Some(rule.id),
                        rule_name: Some(rule.name.clone()),
                    },
                    RuleAction::RequireApproval => PolicyDecision::RequireApproval {
                        rule_id: Some(rule.id),
                        rule_name: Some(rule.name.clone()),
                        required_approvals: rule.required_approvals.max(1),
                        approver_key_ids: rule.approver_key_ids.clone(),
                        approver_role: rule.approver_role.clone(),
                        auto_approve_delay_seconds: rule.auto_approve_delay_seconds,
                        reason: rule.description.clone().unwrap_or_else(|| {
                            format!(
                                "approval required ({} approver(s)) by rule '{}'",
                                rule.required_approvals.max(1),
                                rule.name
                            )
                        }),
                    },
                    RuleAction::Block => unreachable!("handled in pass A"),
                });
            }
        }

        // 4. Fail-closed default when no rule matches.
        Ok(PolicyDecision::RequireApproval {
            rule_id: None,
            rule_name: None,
            required_approvals: self.config.default_required_approvals.max(1),
            approver_key_ids: None,
            approver_role: None,
            auto_approve_delay_seconds: None,
            reason: "no active policy rule matched; manual approval required by default"
                .to_string(),
        })
    }

    fn lookup_velocity_cap(&self, chain: ChainId, norm_asset: &str) -> Option<Decimal> {
        let scoped = format!("{}:{norm_asset}", chain.as_str());
        self.config
            .max_24h_outflow_per_asset
            .get(&scoped)
            .or_else(|| self.config.max_24h_outflow_per_asset.get(norm_asset))
            .copied()
    }
}

struct RuleMatchContext<'a> {
    input: &'a PolicyEvalInput,
    norm_asset: &'a str,
    is_blacklisted: bool,
    is_whitelisted: bool,
    rolling_24h_outflow: Decimal,
}

fn rule_matches(rule: &ApprovalRuleRow, ctx: &RuleMatchContext<'_>) -> SigwardResult<bool> {
    let conditions: RuleConditions =
        serde_json::from_value(rule.conditions.clone()).map_err(|e| {
            SigwardError::Configuration(format!(
                "invalid conditions JSON on approval rule '{}': {e}",
                rule.name
            ))
        })?;

    if !conditions.chains.is_empty() && !conditions.chains.contains(&ctx.input.chain) {
        return Ok(false);
    }

    if !conditions.asset_ids.is_empty()
        && !conditions
            .asset_ids
            .iter()
            .any(|a| normalize_asset_id(a) == ctx.norm_asset)
    {
        return Ok(false);
    }

    if !conditions.exclude_asset_ids.is_empty()
        && conditions
            .exclude_asset_ids
            .iter()
            .any(|a| normalize_asset_id(a) == ctx.norm_asset)
    {
        return Ok(false);
    }

    if !conditions.directions.is_empty() && !conditions.directions.contains(&ctx.input.direction) {
        return Ok(false);
    }

    if !conditions.source_account_ids.is_empty() {
        match ctx.input.source_account_id {
            Some(src) if conditions.source_account_ids.contains(&src) => {}
            _ => return Ok(false),
        }
    }

    if let Some(min_amt) = conditions.min_amount {
        if ctx.input.amount < min_amt {
            return Ok(false);
        }
    }

    if let Some(max_amt) = conditions.max_amount {
        if ctx.input.amount > max_amt {
            return Ok(false);
        }
    }

    if let Some(expected_bl) = conditions.dest_in_blacklist {
        if ctx.is_blacklisted != expected_bl {
            return Ok(false);
        }
    }

    if let Some(expected_wl) = conditions.dest_in_whitelist {
        if ctx.is_whitelisted != expected_wl {
            return Ok(false);
        }
    }

    // Optional rule-level rolling 24h velocity threshold in conditions JSON
    // (`"min_24h_outflow"` or `"max_24h_outflow"`).
    // When `"max_24h_outflow"` is specified on a rule:
    //   - For `AutoApprove` rules: only matches while `rolling_24h + amount <= max_24h_outflow`.
    //   - For `Block` / `RequireApproval` rules: matches when `rolling_24h + amount > max_24h_outflow`.
    if let Some(raw_cap) = rule
        .conditions
        .get("max_24h_outflow")
        .and_then(|v| v.as_str())
    {
        let cap = Decimal::from_str(raw_cap.trim()).map_err(|e| {
            SigwardError::Configuration(format!(
                "invalid max_24h_outflow '{raw_cap}' on rule '{}': {e}",
                rule.name
            ))
        })?;
        let projected = ctx.rolling_24h_outflow + ctx.input.amount;
        let action = RuleAction::from_str(&rule.action)?;
        match action {
            RuleAction::AutoApprove => {
                if projected > cap {
                    return Ok(false);
                }
            }
            RuleAction::Block | RuleAction::RequireApproval => {
                if projected <= cap {
                    return Ok(false);
                }
            }
        }
    }

    Ok(true)
}
