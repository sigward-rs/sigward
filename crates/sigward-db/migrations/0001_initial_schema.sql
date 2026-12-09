-- Sigward Initial PostgreSQL Schema
-- Clean-slate schema using TEXT + CHECK constraints (no brittle PG ENUMs)
-- and consistent updated_at triggers across all mutable tables.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- ---------------------------------------------------------------------------
-- 1. master_seeds
-- ---------------------------------------------------------------------------
CREATE TABLE master_seeds (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL UNIQUE,
    encrypted_seed BYTEA NOT NULL,
    nonce BYTEA NOT NULL,
    salt BYTEA NOT NULL,
    seed_fingerprint TEXT NOT NULL,
    kdf_params JSONB NOT NULL DEFAULT '{}'::jsonb,
    encryption_version INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'rotating', 'archived', 'compromised')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    rotated_at TIMESTAMPTZ
);

CREATE INDEX idx_master_seeds_status ON master_seeds(status);

-- ---------------------------------------------------------------------------
-- 2. accounts
-- ---------------------------------------------------------------------------
CREATE TABLE accounts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    external_id TEXT UNIQUE,
    name TEXT NOT NULL,
    account_type TEXT NOT NULL
        CHECK (account_type IN ('captive', 'omnibus', 'withdrawal', 'fee_reserve')),
    master_seed_id UUID NOT NULL REFERENCES master_seeds(id),
    account_index INTEGER NOT NULL CHECK (account_index >= 0),
    is_hidden BOOLEAN NOT NULL DEFAULT FALSE,
    status TEXT NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'frozen', 'archived')),
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_accounts_seed_index UNIQUE (master_seed_id, account_index)
);

CREATE INDEX idx_accounts_type ON accounts(account_type);
CREATE INDEX idx_accounts_status ON accounts(status);

-- ---------------------------------------------------------------------------
-- 3. deposit_addresses
-- ---------------------------------------------------------------------------
CREATE TABLE deposit_addresses (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    chain TEXT NOT NULL
        CHECK (chain IN ('bitcoin', 'litecoin', 'dogecoin', 'ethereum', 'bsc', 'solana', 'tron', 'ton', 'xrpl')),
    asset_id TEXT NOT NULL,
    external_user_id TEXT,
    address TEXT NOT NULL,
    memo_tag TEXT,
    derivation_path TEXT NOT NULL,
    derivation_index INTEGER NOT NULL CHECK (derivation_index >= 0),
    address_strategy TEXT NOT NULL
        CHECK (address_strategy IN ('unique_derived', 'shared_omnibus_with_tag')),
    callback_url TEXT,
    label TEXT,
    is_used BOOLEAN NOT NULL DEFAULT FALSE,
    status TEXT NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'archived')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Unique derived addresses cannot be assigned twice on the same chain.
CREATE UNIQUE INDEX uq_deposit_addresses_unique_chain_addr
    ON deposit_addresses(chain, address)
    WHERE memo_tag IS NULL;

-- Shared omnibus addresses (TON/XRPL) are unique by (chain, address, memo_tag).
CREATE UNIQUE INDEX uq_deposit_addresses_shared_tag
    ON deposit_addresses(chain, address, memo_tag)
    WHERE memo_tag IS NOT NULL;

CREATE INDEX idx_deposit_addresses_account ON deposit_addresses(account_id);
CREATE INDEX idx_deposit_addresses_chain_active ON deposit_addresses(chain, status) WHERE status = 'active';
CREATE INDEX idx_deposit_addresses_user ON deposit_addresses(external_user_id, asset_id)
    WHERE external_user_id IS NOT NULL;

-- ---------------------------------------------------------------------------
-- 4. destination_tag_sequences (atomic allocator for TON/XRPL omnibus tags)
-- ---------------------------------------------------------------------------
CREATE TABLE destination_tag_sequences (
    chain TEXT NOT NULL
        CHECK (chain IN ('bitcoin', 'litecoin', 'dogecoin', 'ethereum', 'bsc', 'solana', 'tron', 'ton', 'xrpl')),
    address TEXT NOT NULL,
    next_tag BIGINT NOT NULL DEFAULT 100000 CHECK (next_tag >= 1),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    PRIMARY KEY (chain, address)
);

-- ---------------------------------------------------------------------------
-- 5. approval_rules
-- ---------------------------------------------------------------------------
CREATE TABLE approval_rules (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL UNIQUE,
    description TEXT,
    priority INTEGER NOT NULL DEFAULT 100,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    conditions JSONB NOT NULL DEFAULT '{}'::jsonb,
    action TEXT NOT NULL DEFAULT 'require_approval'
        CHECK (action IN ('auto_approve', 'require_approval', 'block')),
    required_approvals INTEGER NOT NULL DEFAULT 1 CHECK (required_approvals >= 0),
    approver_key_ids TEXT[],
    approver_role TEXT,
    auto_approve_delay_seconds INTEGER CHECK (auto_approve_delay_seconds IS NULL OR auto_approve_delay_seconds >= 0),
    created_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_approval_rules_priority ON approval_rules(priority) WHERE is_active;

-- ---------------------------------------------------------------------------
-- 6. transactions
-- ---------------------------------------------------------------------------
CREATE TABLE transactions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    external_id TEXT UNIQUE,
    idempotency_key TEXT UNIQUE,
    direction TEXT NOT NULL
        CHECK (direction IN ('deposit', 'withdrawal', 'sweep', 'consolidation', 'gas_funding', 'internal')),
    chain TEXT NOT NULL
        CHECK (chain IN ('bitcoin', 'litecoin', 'dogecoin', 'ethereum', 'bsc', 'solana', 'tron', 'ton', 'xrpl')),
    asset_id TEXT NOT NULL,
    source_account_id UUID REFERENCES accounts(id),
    source_address TEXT,
    dest_account_id UUID REFERENCES accounts(id),
    dest_address TEXT NOT NULL,
    memo_tag TEXT,
    amount NUMERIC(36, 18) NOT NULL CHECK (amount > 0),
    fee NUMERIC(36, 18) CHECK (fee IS NULL OR fee >= 0),
    fee_asset_id TEXT,
    tx_hash TEXT,
    raw_tx TEXT,
    signed_tx TEXT,
    confirmations INTEGER NOT NULL DEFAULT 0 CHECK (confirmations >= 0),
    required_confirmations INTEGER NOT NULL DEFAULT 1 CHECK (required_confirmations >= 0),
    block_number BIGINT,
    block_hash TEXT,
    status TEXT NOT NULL DEFAULT 'pending_authorization'
        CHECK (status IN (
            'pending_authorization',
            'pending_approval',
            'approved',
            'rejected',
            'pending_signature',
            'signed',
            'broadcasting',
            'pending_confirmation',
            'confirming',
            'completed',
            'failed',
            'cancelled',
            'blocked'
        )),
    sub_status TEXT,
    failure_reason TEXT,
    requires_approval BOOLEAN NOT NULL DEFAULT FALSE,
    matched_rule_id UUID REFERENCES approval_rules(id) ON DELETE SET NULL,
    auto_approve_after TIMESTAMPTZ,
    callback_url TEXT,
    note TEXT,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    signed_at TIMESTAMPTZ,
    broadcast_at TIMESTAMPTZ,
    confirmed_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ
);

CREATE INDEX idx_transactions_chain_status ON transactions(chain, status);
CREATE INDEX idx_transactions_tx_hash ON transactions(tx_hash) WHERE tx_hash IS NOT NULL;
CREATE INDEX idx_transactions_source_account ON transactions(source_account_id) WHERE source_account_id IS NOT NULL;
CREATE INDEX idx_transactions_dest_account ON transactions(dest_account_id) WHERE dest_account_id IS NOT NULL;
CREATE INDEX idx_transactions_pending_approval ON transactions(status, auto_approve_after)
    WHERE status = 'pending_approval';
CREATE INDEX idx_transactions_in_flight ON transactions(chain, status)
    WHERE status IN ('broadcasting', 'pending_confirmation', 'confirming');
CREATE UNIQUE INDEX uq_transactions_deposit_dedup
    ON transactions(chain, tx_hash, asset_id, dest_address, COALESCE(memo_tag, ''))
    WHERE tx_hash IS NOT NULL AND direction = 'deposit';

-- ---------------------------------------------------------------------------
-- 7. utxos (atomic FOR UPDATE SKIP LOCKED coin selection)
-- ---------------------------------------------------------------------------
CREATE TABLE utxos (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    chain TEXT NOT NULL
        CHECK (chain IN ('bitcoin', 'litecoin', 'dogecoin')),
    asset_id TEXT NOT NULL,
    account_id UUID REFERENCES accounts(id) ON DELETE SET NULL,
    deposit_address_id UUID REFERENCES deposit_addresses(id) ON DELETE SET NULL,
    tx_hash TEXT NOT NULL,
    vout INTEGER NOT NULL CHECK (vout >= 0),
    address TEXT NOT NULL,
    derivation_path TEXT NOT NULL,
    script_pubkey TEXT NOT NULL,
    amount NUMERIC(36, 18) NOT NULL CHECK (amount > 0),
    amount_satoshis BIGINT NOT NULL CHECK (amount_satoshis > 0),
    confirmations INTEGER NOT NULL DEFAULT 0 CHECK (confirmations >= 0),
    block_height BIGINT,
    is_spent BOOLEAN NOT NULL DEFAULT FALSE,
    spent_by_tx_id UUID REFERENCES transactions(id) ON DELETE SET NULL,
    locked_by_tx_id UUID REFERENCES transactions(id) ON DELETE SET NULL,
    locked_until TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_utxos_outpoint UNIQUE (chain, tx_hash, vout)
);

CREATE INDEX idx_utxos_spendable ON utxos(chain, is_spent, locked_until)
    WHERE NOT is_spent;
CREATE INDEX idx_utxos_locked_tx ON utxos(locked_by_tx_id)
    WHERE locked_by_tx_id IS NOT NULL;
CREATE INDEX idx_utxos_address ON utxos(chain, address);

-- ---------------------------------------------------------------------------
-- 8. evm_nonces (atomic per-(chain, address) sequence)
-- ---------------------------------------------------------------------------
CREATE TABLE evm_nonces (
    chain TEXT NOT NULL
        CHECK (chain IN ('ethereum', 'bsc')),
    address TEXT NOT NULL,
    next_nonce BIGINT NOT NULL DEFAULT 0 CHECK (next_nonce >= 0),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    PRIMARY KEY (chain, address)
);

-- ---------------------------------------------------------------------------
-- 9. transaction_approvals
-- ---------------------------------------------------------------------------
CREATE TABLE transaction_approvals (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    transaction_id UUID NOT NULL REFERENCES transactions(id) ON DELETE CASCADE,
    approver_key_id TEXT NOT NULL,
    decision TEXT NOT NULL
        CHECK (decision IN ('approved', 'rejected')),
    reason TEXT,
    attestation_signature TEXT,
    ip_address TEXT,
    user_agent TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_tx_approver UNIQUE (transaction_id, approver_key_id)
);

CREATE INDEX idx_tx_approvals_tx ON transaction_approvals(transaction_id);
CREATE INDEX idx_tx_approvals_approver ON transaction_approvals(approver_key_id);

-- ---------------------------------------------------------------------------
-- 10. address_lists (whitelist | blacklist)
-- ---------------------------------------------------------------------------
CREATE TABLE address_lists (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    list_kind TEXT NOT NULL
        CHECK (list_kind IN ('whitelist', 'blacklist')),
    chain TEXT NOT NULL
        CHECK (chain IN ('bitcoin', 'litecoin', 'dogecoin', 'ethereum', 'bsc', 'solana', 'tron', 'ton', 'xrpl')),
    address TEXT NOT NULL,
    label TEXT,
    reason TEXT,
    source TEXT,
    created_by TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_address_lists_entry UNIQUE (list_kind, chain, address)
);

CREATE INDEX idx_address_lists_lookup ON address_lists(list_kind, chain, address);

-- ---------------------------------------------------------------------------
-- 11. api_keys
-- ---------------------------------------------------------------------------
CREATE TABLE api_keys (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    key_id TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    key_hash TEXT NOT NULL,
    hmac_secret_encrypted BYTEA NOT NULL,
    hmac_secret_nonce BYTEA NOT NULL,
    role TEXT NOT NULL
        CHECK (role IN ('gateway', 'operator', 'approver')),
    active BOOLEAN NOT NULL DEFAULT TRUE,
    last_used_at TIMESTAMPTZ,
    expires_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_api_keys_active ON api_keys(key_id) WHERE active;

-- ---------------------------------------------------------------------------
-- 12. webhook_endpoints
-- ---------------------------------------------------------------------------
CREATE TABLE webhook_endpoints (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL,
    url TEXT NOT NULL,
    secret TEXT NOT NULL,
    sig_alg TEXT NOT NULL DEFAULT 'hmac-sha256'
        CHECK (sig_alg IN ('hmac-sha256', 'hmac-sha512')),
    events TEXT[] NOT NULL,
    active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_webhook_endpoints_active ON webhook_endpoints(active) WHERE active;

-- ---------------------------------------------------------------------------
-- 13. webhook_deliveries
-- ---------------------------------------------------------------------------
CREATE TABLE webhook_deliveries (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    event_id TEXT NOT NULL UNIQUE,
    endpoint_id UUID NOT NULL REFERENCES webhook_endpoints(id) ON DELETE CASCADE,
    event_type TEXT NOT NULL,
    payload JSONB NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'delivered', 'failed', 'cancelled')),
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    max_attempts INTEGER NOT NULL DEFAULT 8 CHECK (max_attempts >= 1),
    http_status INTEGER,
    last_error TEXT,
    last_attempt_at TIMESTAMPTZ,
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    delivered_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_webhook_deliveries_due ON webhook_deliveries(status, next_attempt_at)
    WHERE status = 'pending';
CREATE INDEX idx_webhook_deliveries_endpoint ON webhook_deliveries(endpoint_id);

-- ---------------------------------------------------------------------------
-- 14. chain_sync_cursors
-- ---------------------------------------------------------------------------
CREATE TABLE chain_sync_cursors (
    chain TEXT PRIMARY KEY
        CHECK (chain IN ('bitcoin', 'litecoin', 'dogecoin', 'ethereum', 'bsc', 'solana', 'tron', 'ton', 'xrpl')),
    last_block_height BIGINT NOT NULL DEFAULT 0 CHECK (last_block_height >= 0),
    last_block_hash TEXT,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ---------------------------------------------------------------------------
-- 15. gas_tank_fundings
-- ---------------------------------------------------------------------------
CREATE TABLE gas_tank_fundings (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    chain TEXT NOT NULL
        CHECK (chain IN ('bitcoin', 'litecoin', 'dogecoin', 'ethereum', 'bsc', 'solana', 'tron', 'ton', 'xrpl')),
    fee_asset_id TEXT NOT NULL,
    source_address TEXT NOT NULL,
    target_address TEXT NOT NULL,
    deposit_address_id UUID REFERENCES deposit_addresses(id) ON DELETE SET NULL,
    amount NUMERIC(36, 18) NOT NULL CHECK (amount > 0),
    tx_hash TEXT,
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'broadcasting', 'confirmed', 'failed')),
    failure_reason TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    confirmed_at TIMESTAMPTZ
);

CREATE INDEX idx_gas_tank_target_status ON gas_tank_fundings(chain, target_address, status);

-- ---------------------------------------------------------------------------
-- 16. audit_log (append-only)
-- ---------------------------------------------------------------------------
CREATE TABLE audit_log (
    id BIGSERIAL PRIMARY KEY,
    event_type TEXT NOT NULL,
    actor_type TEXT NOT NULL,
    actor_id TEXT,
    actor_ip TEXT,
    resource_type TEXT,
    resource_id TEXT,
    action TEXT NOT NULL,
    old_values JSONB,
    new_values JSONB,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_audit_log_resource ON audit_log(resource_type, resource_id);
CREATE INDEX idx_audit_log_actor ON audit_log(actor_type, actor_id);
CREATE INDEX idx_audit_log_event ON audit_log(event_type);
CREATE INDEX idx_audit_log_created_at ON audit_log(created_at DESC);

-- ---------------------------------------------------------------------------
-- updated_at trigger function (applied strictly to tables with updated_at)
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION sigward_touch_updated_at()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_master_seeds_updated_at
    BEFORE UPDATE ON master_seeds
    FOR EACH ROW EXECUTE FUNCTION sigward_touch_updated_at();

CREATE TRIGGER trg_accounts_updated_at
    BEFORE UPDATE ON accounts
    FOR EACH ROW EXECUTE FUNCTION sigward_touch_updated_at();

CREATE TRIGGER trg_deposit_addresses_updated_at
    BEFORE UPDATE ON deposit_addresses
    FOR EACH ROW EXECUTE FUNCTION sigward_touch_updated_at();

CREATE TRIGGER trg_destination_tag_sequences_updated_at
    BEFORE UPDATE ON destination_tag_sequences
    FOR EACH ROW EXECUTE FUNCTION sigward_touch_updated_at();

CREATE TRIGGER trg_approval_rules_updated_at
    BEFORE UPDATE ON approval_rules
    FOR EACH ROW EXECUTE FUNCTION sigward_touch_updated_at();

CREATE TRIGGER trg_transactions_updated_at
    BEFORE UPDATE ON transactions
    FOR EACH ROW EXECUTE FUNCTION sigward_touch_updated_at();

CREATE TRIGGER trg_utxos_updated_at
    BEFORE UPDATE ON utxos
    FOR EACH ROW EXECUTE FUNCTION sigward_touch_updated_at();

CREATE TRIGGER trg_evm_nonces_updated_at
    BEFORE UPDATE ON evm_nonces
    FOR EACH ROW EXECUTE FUNCTION sigward_touch_updated_at();

CREATE TRIGGER trg_address_lists_updated_at
    BEFORE UPDATE ON address_lists
    FOR EACH ROW EXECUTE FUNCTION sigward_touch_updated_at();

CREATE TRIGGER trg_api_keys_updated_at
    BEFORE UPDATE ON api_keys
    FOR EACH ROW EXECUTE FUNCTION sigward_touch_updated_at();

CREATE TRIGGER trg_webhook_endpoints_updated_at
    BEFORE UPDATE ON webhook_endpoints
    FOR EACH ROW EXECUTE FUNCTION sigward_touch_updated_at();

CREATE TRIGGER trg_webhook_deliveries_updated_at
    BEFORE UPDATE ON webhook_deliveries
    FOR EACH ROW EXECUTE FUNCTION sigward_touch_updated_at();

CREATE TRIGGER trg_chain_sync_cursors_updated_at
    BEFORE UPDATE ON chain_sync_cursors
    FOR EACH ROW EXECUTE FUNCTION sigward_touch_updated_at();

CREATE TRIGGER trg_gas_tank_fundings_updated_at
    BEFORE UPDATE ON gas_tank_fundings
    FOR EACH ROW EXECUTE FUNCTION sigward_touch_updated_at();
