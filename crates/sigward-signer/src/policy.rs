//! Defense-in-depth signer-side circuit breakers, destination screening,
//! and cryptographic M-of-N approval attestation verification.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::path::Path;
use std::str::FromStr;
use std::sync::Mutex;

use chrono::{DateTime, Duration, Utc};
use ed25519_dalek::{Signature as Ed25519Signature, Signer, SigningKey, VerifyingKey};
use hmac::{Hmac, Mac};
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sigward_models::{
    ApprovalAttestation, ApprovalDecision, ChainId, CircuitBreakerPolicy, SignTransactionRequest,
    SigwardError, SigwardResult,
};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

type HmacSha256 = Hmac<Sha256>;

const TX_DIGEST_DOMAIN: &[u8] = b"sigward:tx-digest:v1\0";
const ATTESTATION_DOMAIN: &[u8] = b"sigward:approval-attestation:v1\0";

/// Verification key configured for an authorized transaction approver.
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ApproverKeyConfig {
    /// 32-byte Ed25519 verifying public key (64 hex chars).
    Ed25519 { public_key_hex: String },
    /// Shared HMAC-SHA256 secret (hex-encoded; scrubbed on drop).
    HmacSha256 { secret_hex: String },
}

impl fmt::Debug for ApproverKeyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ApproverKeyConfig::Ed25519 { public_key_hex } => f
                .debug_struct("Ed25519")
                .field("public_key_hex", public_key_hex)
                .finish(),
            ApproverKeyConfig::HmacSha256 { .. } => f
                .debug_struct("HmacSha256")
                .field("secret_hex", &"[REDACTED]")
                .finish(),
        }
    }
}

impl Drop for ApproverKeyConfig {
    fn drop(&mut self) {
        if let ApproverKeyConfig::HmacSha256 { secret_hex } = self {
            secret_hex.zeroize();
        }
    }
}

/// Complete defense-in-depth policy enforced independently inside `sigward-signer`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SignerPolicyConfig {
    /// Core velocity, per-tx, and attestation thresholds.
    #[serde(default)]
    pub circuit_breaker: CircuitBreakerPolicy,
    /// Optional alias/override for per-asset `auto_approve_max` amounts
    /// (transactions strictly exceeding this value require M-of-N attestations).
    #[serde(default)]
    pub auto_approve_max: BTreeMap<String, String>,
    /// Optional per-chain or `"*"` destination whitelist. If non-empty for a chain
    /// (or `"*"`), destinations MUST appear in the whitelist.
    #[serde(default)]
    pub whitelist: BTreeMap<String, Vec<String>>,
    /// Per-chain or `"*"` destination blacklist. Matching destinations are always rejected.
    #[serde(default)]
    pub blacklist: BTreeMap<String, Vec<String>>,
    /// Trusted approver public/HMAC keys keyed by `approver_key_id`.
    #[serde(default)]
    pub approver_keys: BTreeMap<String, ApproverKeyConfig>,
    /// Optional explicit override for minimum distinct valid approvals (M in M-of-N).
    #[serde(default)]
    pub required_approvals: Option<u32>,
}

impl SignerPolicyConfig {
    /// Loads policy configuration from a JSON file on disk (fail-closed on any parse error).
    pub fn from_json_file(path: &Path) -> SigwardResult<Self> {
        let raw = std::fs::read_to_string(path).map_err(|e| {
            SigwardError::Configuration(format!(
                "failed to read signer policy config '{}': {e}",
                path.display()
            ))
        })?;
        serde_json::from_str(&raw).map_err(|e| {
            SigwardError::Configuration(format!(
                "failed to parse signer policy JSON '{}': {e}",
                path.display()
            ))
        })
    }
}

/// Computes the canonical 32-byte SHA-256 digest of a [`SignTransactionRequest`]
/// over all security-critical fields so approval attestations are cryptographically
/// bound to the exact transaction being signed.
pub fn canonical_tx_digest(req: &SignTransactionRequest) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(TX_DIGEST_DOMAIN);
    hasher.update(req.transaction_id.as_bytes());
    hasher.update(req.seed_id.as_bytes());
    update_len_prefixed(&mut hasher, req.chain.as_str().as_bytes());
    update_len_prefixed(&mut hasher, req.network.as_str().as_bytes());
    update_len_prefixed(&mut hasher, req.asset_id.as_bytes());
    update_len_prefixed(&mut hasher, req.to_address.as_bytes());
    update_len_prefixed(
        &mut hasher,
        req.memo_tag.as_deref().unwrap_or_default().as_bytes(),
    );
    update_len_prefixed(&mut hasher, req.amount.normalize().to_string().as_bytes());
    let fee_str = req
        .fee
        .map(|f| f.normalize().to_string())
        .unwrap_or_default();
    update_len_prefixed(&mut hasher, fee_str.as_bytes());
    update_len_prefixed(
        &mut hasher,
        req.unsigned_payload_hex.to_ascii_lowercase().as_bytes(),
    );

    let mut out = [0u8; 32];
    out.copy_from_slice(&hasher.finalize());
    out
}

/// Builds the canonical byte payload signed by an operator approver for an attestation.
pub fn canonical_attestation_message(
    tx_digest: &[u8; 32],
    attestation: &ApprovalAttestation,
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(128);
    msg.extend_from_slice(ATTESTATION_DOMAIN);
    msg.extend_from_slice(tx_digest);
    msg.extend_from_slice(attestation.transaction_id.as_bytes());
    push_len_prefixed(&mut msg, attestation.approver_key_id.as_bytes());
    push_len_prefixed(&mut msg, attestation.decision.as_str().as_bytes());
    msg.extend_from_slice(&attestation.approved_at.timestamp().to_be_bytes());
    msg
}

/// Produces a cryptographically signed Ed25519 [`ApprovalAttestation`] for `req`.
pub fn sign_attestation_ed25519(
    req: &SignTransactionRequest,
    approver_key_id: impl Into<String>,
    decision: ApprovalDecision,
    approved_at: DateTime<Utc>,
    signing_key: &SigningKey,
) -> ApprovalAttestation {
    let tx_digest = canonical_tx_digest(req);
    let mut att = ApprovalAttestation {
        transaction_id: req.transaction_id,
        approver_key_id: approver_key_id.into(),
        decision,
        approved_at,
        attestation_signature: String::new(),
    };
    let msg = canonical_attestation_message(&tx_digest, &att);
    let sig = signing_key.sign(&msg);
    att.attestation_signature = hex::encode(sig.to_bytes());
    att
}

/// Produces a cryptographically signed HMAC-SHA256 [`ApprovalAttestation`] for `req`.
pub fn sign_attestation_hmac(
    req: &SignTransactionRequest,
    approver_key_id: impl Into<String>,
    decision: ApprovalDecision,
    approved_at: DateTime<Utc>,
    secret: &[u8],
) -> SigwardResult<ApprovalAttestation> {
    let tx_digest = canonical_tx_digest(req);
    let mut att = ApprovalAttestation {
        transaction_id: req.transaction_id,
        approver_key_id: approver_key_id.into(),
        decision,
        approved_at,
        attestation_signature: String::new(),
    };
    let msg = canonical_attestation_message(&tx_digest, &att);
    let mut mac = HmacSha256::new_from_slice(secret)
        .map_err(|e| SigwardError::SigningFailed(format!("HMAC init failed: {e}")))?;
    mac.update(&msg);
    att.attestation_signature = hex::encode(mac.finalize().into_bytes());
    Ok(att)
}

fn update_len_prefixed(hasher: &mut Sha256, data: &[u8]) {
    hasher.update((data.len() as u32).to_be_bytes());
    hasher.update(data);
}

fn push_len_prefixed(buf: &mut Vec<u8>, data: &[u8]) {
    buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
    buf.extend_from_slice(data);
}

type OutflowHistoryMap = HashMap<(ChainId, String), Vec<(DateTime<Utc>, Decimal)>>;

#[derive(Default)]
struct GuardState {
    tripped: bool,
    trip_reason: Option<String>,
    /// Rolling 24h outflow history keyed by `(ChainId, asset_id)`.
    outflows: OutflowHistoryMap,
    /// Rolling 1-minute signing timestamps across all chains.
    sig_timestamps: Vec<DateTime<Utc>>,
}

/// Independent defense-in-depth policy guard living inside `sigward-signer`.
pub struct CircuitBreakerGuard {
    config: SignerPolicyConfig,
    state: Mutex<GuardState>,
}

impl CircuitBreakerGuard {
    pub fn new(config: SignerPolicyConfig) -> Self {
        Self {
            config,
            state: Mutex::new(GuardState::default()),
        }
    }

    pub fn config(&self) -> &SignerPolicyConfig {
        &self.config
    }

    /// Manually trips the circuit breaker, halting all signing operations.
    pub fn trip(&self, reason: impl Into<String>) {
        if let Ok(mut state) = self.state.lock() {
            state.tripped = true;
            state.trip_reason = Some(reason.into());
        }
    }

    /// Resets a manually tripped circuit breaker.
    pub fn reset(&self) {
        if let Ok(mut state) = self.state.lock() {
            state.tripped = false;
            state.trip_reason = None;
        }
    }

    pub fn is_tripped(&self) -> bool {
        self.state.lock().map(|s| s.tripped).unwrap_or(true)
    }

    /// Evaluates all defense-in-depth checks (destination lists, per-tx cap,
    /// rolling 1h/24h velocity caps, rate limits, and cryptographic M-of-N
    /// approval attestations).
    ///
    /// Does not record outflow until [`record_signed`] is called upon successful signing.
    pub fn check_request(&self, req: &SignTransactionRequest) -> SigwardResult<()> {
        self.check_request_at(req, Utc::now())
    }

    /// Deterministic timestamp variant of [`check_request`] useful for tests.
    pub fn check_request_at(
        &self,
        req: &SignTransactionRequest,
        now: DateTime<Utc>,
    ) -> SigwardResult<()> {
        if req.amount <= Decimal::ZERO {
            return Err(SigwardError::Validation(
                "signing request amount must be strictly positive".to_string(),
            ));
        }

        // 1. Destination blacklist / whitelist screening (always enforced).
        self.check_destination_lists(req.chain, &req.to_address)?;

        // 2. Cryptographic M-of-N approval attestation verification when exceeding auto_approve_max.
        self.verify_attestations_if_required(req)?;

        // 3. Circuit breaker state, per-tx cap, rolling 1h/24h velocity & per-minute rate limits.
        let mut state = self
            .state
            .lock()
            .map_err(|_| SigwardError::CircuitBreakerTripped("guard lock poisoned".to_string()))?;

        if state.tripped {
            return Err(SigwardError::CircuitBreakerTripped(
                state
                    .trip_reason
                    .clone()
                    .unwrap_or_else(|| "circuit breaker is tripped".to_string()),
            ));
        }

        if !self.config.circuit_breaker.enabled {
            return Ok(());
        }

        // Per-tx max cap.
        if let Some(max_tx) = lookup_asset_decimal(
            &self.config.circuit_breaker.max_single_tx_per_asset,
            req.chain,
            &req.asset_id,
        )? {
            if req.amount > max_tx {
                return Err(SigwardError::CircuitBreakerTripped(format!(
                    "amount {} exceeds per-tx cap {} for {} on {}",
                    req.amount, max_tx, req.asset_id, req.chain
                )));
            }
        }

        // Rolling 24h & 1h velocity caps per `(chain, asset_id)`.
        let cutoff_24h = now - Duration::hours(24);
        let cutoff_1h = now - Duration::hours(1);
        let key = (req.chain, req.asset_id.clone());

        if let Some(history) = state.outflows.get_mut(&key) {
            history.retain(|(ts, _)| *ts >= cutoff_24h);
        }

        let (hourly_sum, daily_sum) = state
            .outflows
            .get(&key)
            .map(|history| {
                let mut h = Decimal::ZERO;
                let mut d = Decimal::ZERO;
                for (ts, amt) in history {
                    if *ts >= cutoff_24h {
                        d += *amt;
                    }
                    if *ts >= cutoff_1h {
                        h += *amt;
                    }
                }
                (h, d)
            })
            .unwrap_or((Decimal::ZERO, Decimal::ZERO));

        if let Some(max_hourly) = lookup_asset_decimal(
            &self.config.circuit_breaker.max_hourly_outflow_per_asset,
            req.chain,
            &req.asset_id,
        )? {
            if hourly_sum + req.amount > max_hourly {
                return Err(SigwardError::CircuitBreakerTripped(format!(
                    "rolling 1h outflow {} + {} exceeds cap {} for {} on {}",
                    hourly_sum, req.amount, max_hourly, req.asset_id, req.chain
                )));
            }
        }

        if let Some(max_daily) = lookup_asset_decimal(
            &self.config.circuit_breaker.max_daily_outflow_per_asset,
            req.chain,
            &req.asset_id,
        )? {
            if daily_sum + req.amount > max_daily {
                return Err(SigwardError::CircuitBreakerTripped(format!(
                    "rolling 24h outflow {} + {} exceeds cap {} for {} on {}",
                    daily_sum, req.amount, max_daily, req.asset_id, req.chain
                )));
            }
        }

        // Per-minute signature rate limit.
        let cutoff_1m = now - Duration::minutes(1);
        state.sig_timestamps.retain(|ts| *ts >= cutoff_1m);
        if let Some(max_rpm) = self.config.circuit_breaker.max_signatures_per_minute {
            if state.sig_timestamps.len() >= max_rpm as usize {
                return Err(SigwardError::CircuitBreakerTripped(format!(
                    "signature rate limit exceeded ({max_rpm}/min)"
                )));
            }
        }

        Ok(())
    }

    /// Records a successfully signed transaction into the rolling velocity & rate windows.
    pub fn record_signed(&self, req: &SignTransactionRequest) {
        self.record_signed_at(req, Utc::now());
    }

    pub fn record_signed_at(&self, req: &SignTransactionRequest, now: DateTime<Utc>) {
        if let Ok(mut state) = self.state.lock() {
            let cutoff_24h = now - Duration::hours(24);
            let entry = state
                .outflows
                .entry((req.chain, req.asset_id.clone()))
                .or_default();
            entry.retain(|(ts, _)| *ts >= cutoff_24h);
            entry.push((now, req.amount));

            let cutoff_1m = now - Duration::minutes(1);
            state.sig_timestamps.retain(|ts| *ts >= cutoff_1m);
            state.sig_timestamps.push(now);
        }
    }

    fn check_destination_lists(&self, chain: ChainId, destination: &str) -> SigwardResult<()> {
        let norm_dest = normalize_address(chain, destination);

        // Blacklist check (chain-specific + global "*").
        for list_key in [chain.as_str(), "*"] {
            if let Some(blocked) = self.config.blacklist.get(list_key) {
                if blocked
                    .iter()
                    .any(|addr| normalize_address(chain, addr) == norm_dest)
                {
                    return Err(SigwardError::TransactionBlocked(format!(
                        "destination address '{destination}' is blacklisted on {chain}"
                    )));
                }
            }
        }

        // Whitelist check: if non-empty for this chain or "*", destination MUST be present.
        let chain_wl = self.config.whitelist.get(chain.as_str());
        let global_wl = self.config.whitelist.get("*");
        let has_whitelist =
            chain_wl.is_some_and(|v| !v.is_empty()) || global_wl.is_some_and(|v| !v.is_empty());

        if has_whitelist {
            let in_chain = chain_wl.is_some_and(|list| {
                list.iter()
                    .any(|addr| normalize_address(chain, addr) == norm_dest)
            });
            let in_global = global_wl.is_some_and(|list| {
                list.iter()
                    .any(|addr| normalize_address(chain, addr) == norm_dest)
            });
            if !in_chain && !in_global {
                return Err(SigwardError::TransactionBlocked(format!(
                    "destination address '{destination}' is not in signer whitelist for {chain}"
                )));
            }
        }

        Ok(())
    }

    fn verify_attestations_if_required(&self, req: &SignTransactionRequest) -> SigwardResult<()> {
        let threshold =
            match lookup_asset_decimal(&self.config.auto_approve_max, req.chain, &req.asset_id)? {
                Some(v) => Some(v),
                None => lookup_asset_decimal(
                    &self.config.circuit_breaker.attestation_threshold_per_asset,
                    req.chain,
                    &req.asset_id,
                )?,
            };

        let Some(auto_max) = threshold else {
            return Ok(());
        };

        if req.amount <= auto_max {
            return Ok(());
        }

        let required = self
            .config
            .required_approvals
            .unwrap_or(self.config.circuit_breaker.min_attestations_above_threshold)
            .max(1);

        if req.approvals.is_empty() {
            return Err(SigwardError::ApprovalRequired(format!(
                "amount {} exceeds auto_approve_max {} for {}; {} cryptographic approval(s) required",
                req.amount, auto_max, req.asset_id, required
            )));
        }

        let tx_digest = canonical_tx_digest(req);
        let mut seen_approvers: HashSet<&str> = HashSet::new();
        let mut valid_count: u32 = 0;

        for att in &req.approvals {
            if att.transaction_id != req.transaction_id {
                return Err(SigwardError::ApprovalRequired(format!(
                    "approval attestation transaction_id mismatch (expected {}, got {})",
                    req.transaction_id, att.transaction_id
                )));
            }
            if !seen_approvers.insert(att.approver_key_id.as_str()) {
                return Err(SigwardError::ApprovalRequired(format!(
                    "duplicate approval attestation from approver '{}'",
                    att.approver_key_id
                )));
            }
            if att.decision == ApprovalDecision::Rejected {
                return Err(SigwardError::TransactionBlocked(format!(
                    "transaction rejected by approver '{}'",
                    att.approver_key_id
                )));
            }

            let key_cfg = self
                .config
                .approver_keys
                .get(&att.approver_key_id)
                .ok_or_else(|| {
                    SigwardError::ApprovalRequired(format!(
                        "unknown approver key id '{}'",
                        att.approver_key_id
                    ))
                })?;

            verify_single_attestation(&tx_digest, att, key_cfg)?;
            valid_count += 1;
        }

        if valid_count < required {
            return Err(SigwardError::ApprovalRequired(format!(
                "insufficient valid approvals: got {valid_count}, required {required}"
            )));
        }

        Ok(())
    }
}

fn verify_single_attestation(
    tx_digest: &[u8; 32],
    att: &ApprovalAttestation,
    key_cfg: &ApproverKeyConfig,
) -> SigwardResult<()> {
    let message = canonical_attestation_message(tx_digest, att);
    let sig_bytes = hex::decode(att.attestation_signature.trim().trim_start_matches("0x"))
        .map_err(|_| {
            SigwardError::ApprovalRequired(format!(
                "malformed hex attestation signature from '{}'",
                att.approver_key_id
            ))
        })?;

    match key_cfg {
        ApproverKeyConfig::Ed25519 { public_key_hex } => {
            let pub_bytes =
                hex::decode(public_key_hex.trim().trim_start_matches("0x")).map_err(|e| {
                    SigwardError::Configuration(format!("invalid approver Ed25519 pubkey hex: {e}"))
                })?;
            let pub_arr: [u8; 32] = pub_bytes.try_into().map_err(|_| {
                SigwardError::Configuration("approver Ed25519 pubkey must be 32 bytes".to_string())
            })?;
            let verifying_key = VerifyingKey::from_bytes(&pub_arr).map_err(|e| {
                SigwardError::Configuration(format!("invalid approver Ed25519 pubkey: {e}"))
            })?;
            let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| {
                SigwardError::ApprovalRequired(format!(
                    "Ed25519 attestation signature from '{}' must be 64 bytes",
                    att.approver_key_id
                ))
            })?;
            let sig = Ed25519Signature::from_bytes(&sig_arr);
            verifying_key.verify_strict(&message, &sig).map_err(|_| {
                SigwardError::ApprovalRequired(format!(
                    "forged or tampered Ed25519 approval attestation from '{}'",
                    att.approver_key_id
                ))
            })
        }
        ApproverKeyConfig::HmacSha256 { secret_hex } => {
            let mut secret =
                hex::decode(secret_hex.trim().trim_start_matches("0x")).map_err(|e| {
                    SigwardError::Configuration(format!("invalid approver HMAC secret hex: {e}"))
                })?;
            let mac_res = HmacSha256::new_from_slice(&secret);
            secret.zeroize();
            let mut mac = mac_res.map_err(|e| {
                SigwardError::Configuration(format!("HMAC approver key init failed: {e}"))
            })?;
            mac.update(&message);
            let expected = mac.finalize().into_bytes();
            let valid = sig_bytes.len() == expected.len()
                && bool::from(sig_bytes.as_slice().ct_eq(expected.as_slice()));
            if !valid {
                return Err(SigwardError::ApprovalRequired(format!(
                    "forged or tampered HMAC approval attestation from '{}'",
                    att.approver_key_id
                )));
            }
            Ok(())
        }
    }
}

fn lookup_asset_decimal(
    map: &BTreeMap<String, String>,
    chain: ChainId,
    asset_id: &str,
) -> SigwardResult<Option<Decimal>> {
    let scoped_key = format!("{}:{asset_id}", chain.as_str());
    let raw = map.get(&scoped_key).or_else(|| map.get(asset_id));
    match raw {
        Some(s) => {
            let val = Decimal::from_str(s.trim()).map_err(|e| {
                SigwardError::Configuration(format!(
                    "invalid policy decimal value '{s}' for {asset_id}: {e}"
                ))
            })?;
            Ok(Some(val))
        }
        None => Ok(None),
    }
}

fn normalize_address(chain: ChainId, addr: &str) -> String {
    let trimmed = addr.trim();
    match chain {
        ChainId::Ethereum | ChainId::Bsc => trimmed.to_ascii_lowercase(),
        ChainId::Bitcoin | ChainId::Litecoin
            if trimmed.to_ascii_lowercase().starts_with("bc1")
                || trimmed.to_ascii_lowercase().starts_with("tb1")
                || trimmed.to_ascii_lowercase().starts_with("ltc1")
                || trimmed.to_ascii_lowercase().starts_with("tltc1") =>
        {
            trimmed.to_ascii_lowercase()
        }
        _ => trimmed.to_string(),
    }
}
