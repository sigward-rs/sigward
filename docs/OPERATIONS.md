# Sigward Production Key-Custody Operations Runbook

This runbook covers key generation, envelope encryption, isolated signer deployment, circuit-breaker policy tuning, testnet bring-up, webhook integration, and disaster recovery for **Sigward**.

---

## 1. Security Architecture Overview

Sigward enforces a strict process and privilege boundary between the **control plane** (`sigward`) and the **signing plane** (`sigward-signer`):

- **`sigward` (Control Plane — `serve`, `monitor`, `all`)**:
  - Holds **zero private keys** and **never** accesses `master_seeds` plaintext or encryption passphrases/KMS tokens.
  - Manages REST API authentication (HMAC-SHA256 + replay window), RBAC (`gateway` / `operator` / `approver`), policy rules, UTXO/nonce concurrency locks, deposit monitoring, sweeping, and webhook delivery.
  - Communicates with `sigward-signer` exclusively over a length-prefixed JSON RPC channel via **Unix Domain Socket (`0600`)** or **Mutual-TLS TCP (`tokio-rustls`)**.
- **`sigward-signer` (Isolated Signing Daemon)**:
  - Runs in a minimal distroless container (`Dockerfile.signer`) with `--read-only` rootfs, `cap_drop: ALL`, `no-new-privileges`, and non-root UID `65532`.
  - Fails closed at startup if transport, database, or encryption credentials are missing.
  - Zeroizes master seeds, derived private keys, passphrases, and AES keys on both success and error paths (`zeroize` / `ZeroizeOnDrop`).
  - Independently enforces defense-in-depth **circuit breakers**, destination **whitelist/blacklist**, and **cryptographic M-of-N approval attestation verification** even if the control plane is compromised.

---

## 2. BIP-39 Master Seed Generation & Offline Backup

### Ceremony Requirements (Production Mainnet)
1. **Air-gapped generation**: Generate a 24-word (256-bit entropy) BIP-39 mnemonic on an offline, hardware-RNG-backed machine (never in a shared terminal, CI runner, or cloud shell with history logging enabled).
2. **Optional BIP-39 passphrase**: If using a BIP-39 25th-word passphrase, treat it with the same quorum split as the mnemonic; losing it permanently changes all derived addresses.
3. **Seed fingerprint verification**: Record the 64-hex SHA-256 `seed_fingerprint` produced at seed import time. Both `sigward-signer` (`Ping` / `GetStatus`) and `LocalEncryptedKeyStore` verify this fingerprint in constant time on every decrypt.
4. **Physical quorum backup**:
   - Split the 24-word mnemonic using Shamir Secret Sharing (SLIP-0039, e.g., 3-of-5 shares) or tamper-evident steel plates stored across geographically separated safes.
   - Never photograph, email, Slack, or store plaintext mnemonics in cloud object storage.
5. **Test-restore drill**: Before funding mainnet addresses, restore the backup on a clean staging instance and confirm the derived `seed_fingerprint` and index-0 addresses match across all 9 chains:
   - Bitcoin (`m/84'/0'/0'/0/0`, `bc1...`)
   - Litecoin (`m/84'/2'/0'/0/0`, `ltc1...`)
   - Dogecoin (`m/44'/3'/0'/0/0`, `D...`)
   - Ethereum / BSC (`m/44'/60'/0'/0/0`, `0x...` EIP-55)
   - Solana (`m/44'/501'/0'/0'`, Base58 Ed25519)
   - TRON (`m/44'/195'/0'/0/0`, `T...`)
   - TON (`m/44'/607'/0'`, Wallet v4r2 Base64URL)
   - XRPL (`m/44'/144'/0'/0/0`, `r...`)

---

## 3. Envelope Encryption Modes (`sigward-signer`)

`sigward-signer` supports three keystore encryption backends selected via `--keystore-mode` / `SIGWARD_KEYSTORE_MODE`. All modes store encrypted ciphertext in PostgreSQL `master_seeds` and cache decrypted seeds in a bounded-TTL zeroized memory cache (`SIGWARD_SEED_CACHE_TTL_SECS`, default `300s`).

### Mode A: Local Argon2id + AES-256-GCM (`--keystore-mode local`)
Best for self-hosted single-enclave deployments and staging/testnet environments.
- KDF parameters: Argon2id (`65536 KiB` memory, `3` iterations, `1` lane) with fresh 32-byte salt and 12-byte CSPRNG GCM nonce per seed.
- **Required env**: `SIGWARD_SEED_PASSPHRASE` (fail-closed; no default exists).
- Inject via Docker secrets, systemd `LoadCredential=`, or Vault Agent — never hardcode in compose files.

### Mode B: HashiCorp Vault Transit (`--keystore-mode vault-transit`) — **Recommended for Production**
Master seeds are envelope-encrypted by Vault Transit (`POST /v1/{mount}/encrypt/{key}` and `/decrypt/{key}`); the wrapping key never leaves Vault (or Vault's HSM Auto-Unseal module).

```bash
# 1. Enable Transit secrets engine and create a non-exportable AES-256-GCM96 key
vault secrets enable transit
vault write -f transit/keys/sigward-master-seed type=aes256-gcm96

# 2. Create a least-privilege policy restricted ONLY to encrypt/decrypt on this key
vault policy write sigward-signer - <<'EOF'
path "transit/encrypt/sigward-master-seed" {
  capabilities = ["update"]
}
path "transit/decrypt/sigward-master-seed" {
  capabilities = ["update"]
}
EOF

# 3. Start sigward-signer in vault-transit mode
SIGWARD_KEYSTORE_MODE=vault-transit \
VAULT_ADDR=https://vault.internal:8200 \
VAULT_TOKEN="<short-lived-approle-or-k8s-token>" \
VAULT_TRANSIT_MOUNT=transit \
VAULT_TRANSIT_KEY=sigward-master-seed \
sigward-signer --unix-socket /run/sigward/signer.sock
```

### Mode C: External KMS Envelope (`--keystore-mode kms`)
Supports AWS KMS, GCP Cloud KMS, or an internal HSM KMS proxy via `HttpKmsClient` (`KmsEnvelopeWrapper`).
- Required env: `SIGWARD_KMS_ENDPOINT`, `SIGWARD_KMS_KEY_ID`, `SIGWARD_KMS_AUTH_TOKEN`.
- Enforce IAM/workload-identity conditions restricting `kms:Decrypt` strictly to the `sigward-signer` service principal and VPC endpoint.

---

## 4. `sigward-signer` Isolation (UDS vs. mTLS) & Circuit-Breaker Tuning

### Transport Selection

| Deployment Topology | Recommended Transport | Isolation Controls |
|---|---|---|
| Same host / Kubernetes Pod sidecar | **Unix Domain Socket** (`--unix-socket /run/sigward/signer.sock`) | Socket created with mode `0600`, shared volume mounted `noexec,nosuid`, matching non-root UID `65532`, zero network ports opened on signer |
| Separate host / Nitro Enclave / HSM VLAN | **Mutual-TLS TCP** (`--mtls-addr 0.0.0.0:9443`) | Pinned internal CA (`--mtls-client-ca`), short-lived SPIFFE/X.509 client cert on `sigward`, firewall allowing port `9443` ONLY from control-plane IP |

### Mutual-TLS Certificate Setup Example
```bash
# Generate private CA, signer server cert, and control-plane client cert (use Vault PKI or cfssl in prod)
sigward-signer \
  --mtls-addr 10.0.10.5:9443 \
  --mtls-server-cert /etc/sigward-signer/tls/server.crt \
  --mtls-server-key  /etc/sigward-signer/tls/server.key \
  --mtls-client-ca   /etc/sigward-signer/tls/client-ca.crt \
  --policy-config    /etc/sigward-signer/policy.json \
  --keystore-mode    vault-transit
```

### Circuit-Breaker & M-of-N Attestation Policy (`policy.json`)
Mount a read-only `policy.json` into `sigward-signer` (`--policy-config /etc/sigward-signer/policy.json`). Even if the REST API database is tampered with, `sigward-signer` will refuse any transaction violating these limits:

```json
{
  "circuit_breaker": {
    "enabled": true,
    "max_single_tx_per_asset": {
      "BTC": "2.0",
      "ETH": "50.0",
      "USDT_ETH": "100000",
      "USDC_SOL": "100000",
      "USDT_TRX": "100000"
    },
    "max_hourly_outflow_per_asset": {
      "BTC": "5.0",
      "ETH": "100.0",
      "USDT_ETH": "250000"
    },
    "max_daily_outflow_per_asset": {
      "BTC": "15.0",
      "ETH": "300.0",
      "USDT_ETH": "750000"
    },
    "max_signatures_per_minute": 30,
    "min_attestations_above_threshold": 2,
    "attestation_threshold_per_asset": {
      "BTC": "0.25",
      "ETH": "5.0",
      "USDT_ETH": "10000"
    }
  },
  "auto_approve_max": {
    "BTC": "0.25",
    "ETH": "5.0",
    "USDT_ETH": "10000"
  },
  "blacklist": {
    "ethereum": [
      "0x000000000000000000000000000000000000dead"
    ]
  },
  "approver_keys": {
    "ops-approver-1": {
      "type": "ed25519",
      "public_key_hex": "<64-hex-ed25519-pubkey>"
    },
    "ops-approver-2": {
      "type": "ed25519",
      "public_key_hex": "<64-hex-ed25519-pubkey>"
    }
  },
  "required_approvals": 2
}
```

**Tuning guidance:**
- Set `max_single_tx_per_asset` to the largest legitimate automated payout + sweep batch.
- Keep `max_hourly_outflow_per_asset` and `max_daily_outflow_per_asset` tight enough to bound hot-wallet blast radius during an incident.
- Keep `auto_approve_max` aligned with your control-plane `approval_rules` so any withdrawal above threshold requires valid Ed25519/HMAC operator attestations from distinct `approver_keys`.
- Monitor `sigward_signer_errors_total` and `GET /health` (`signer.healthy`) in Prometheus/Alertmanager; page on-call immediately on `CIRCUIT_BREAKER_TRIPPED`.

---

## 5. Testnet Quickstart

### Docker Compose (Fastest Local/Staging Bring-Up)
```bash
# 1. Set required secrets (do not commit .env)
export POSTGRES_PASSWORD="$(openssl rand -hex 24)"
export SIGWARD_SEED_PASSPHRASE="$(openssl rand -hex 32)"

# 2. Start PostgreSQL, run embedded migrations, start sigward-signer and sigward (testnet)
docker compose up -d --build

# 3. Verify health and loaded testnet asset registry
curl -fsS http://127.0.0.1:8950/health | jq .
docker compose exec sigward sigward --network testnet admin list-assets
```

### Running Directly from Source
```bash
export DATABASE_URL="postgres://sigward:sigward@127.0.0.1:5432/sigward"
export SIGWARD_SEED_PASSPHRASE="$(openssl rand -hex 32)"

# Apply embedded PostgreSQL migrations
cargo run --package sigward-cli --bin sigward -- migrate

# Terminal 1: Start isolated signer daemon
cargo run --package sigward-signer --bin sigward-signer -- \
  --unix-socket /tmp/sigward-signer.sock \
  --keystore-mode local

# Terminal 2: Start control plane (API + deposit monitor + sweeper + webhooks)
cargo run --package sigward-cli --bin sigward -- \
  --network testnet \
  --signer-socket /tmp/sigward-signer.sock \
  all --bind 127.0.0.1:8950
```

### Webhook Verification (Consumer Side)
Every outbound webhook POST includes:
- `X-Custody-Event`: `deposit.confirming | deposit.confirmed | withdrawal.confirming | withdrawal.completed | withdrawal.failed`
- `X-Custody-Event-Id`: stable UUID across all retries (use as idempotency key in your ledger!)
- `X-Custody-Timestamp`: Unix epoch seconds
- `X-Custody-Signature`: `sha256=<hex>` (default) or `sha512=<hex>` computed as `HMAC(secret, "{timestamp}.{raw_body}")`

Reject requests whose `X-Custody-Timestamp` deviates by more than ±300 seconds, verify the HMAC in constant time against the exact raw HTTP body bytes, and deduplicate by `X-Custody-Event-Id`.

---

## 6. Monitoring, Alerting & Gas-Tank Operations

- **Prometheus metrics**: Scrape `GET /metrics` on `sigward`. Alert on:
  - Signer RPC unavailability or circuit-breaker trips (`503`).
  - Stale `chain_sync_cursors.updated_at` (> 3x poll interval per active chain).
  - Dead-lettered webhook deliveries (`SELECT count(*) FROM webhook_deliveries WHERE status = 'failed'`).
  - Failed gas-tank top-ups (`SELECT * FROM gas_tank_fundings WHERE status = 'failed'`).
- **Gas-Tank maintenance**:
  - Keep dedicated Gas-Tank accounts funded with modest native balances (`ETH`, `BNB_BSC`, `TRX`) for ERC-20/BEP-20/TRC-20 sweeping.
  - Note: **Solana** (`SOL` & SPL) uses native fee-payer sponsorship (`SolanaSweeper`) and requires zero gas-funding hops. **TON** and **XRPL** use `shared_omnibus_with_tag`, so deposits land directly in the omnibus address without sweeping.
  - Never over-fund Gas-Tank accounts; replenish periodically from cold treasury.

---

## 7. Disaster Recovery & Incident Response

### Scenario A: Control-Plane (`sigward`) Host Loss
1. Provision a replacement host/container with `DATABASE_URL` and signer UDS/mTLS access.
2. Start `sigward`. Persistent cursors in `chain_sync_cursors`, in-flight `transactions`, `utxos`, `evm_nonces`, `gas_tank_fundings`, and pending `webhook_deliveries` resume automatically without skipping blocks or duplicating webhook events.

### Scenario B: PostgreSQL Failure / Corruption
1. Enable continuous WAL archiving (`pgBackRest` / managed RDS PITR) with encrypted backups and RPO < 60 seconds.
2. Restore PostgreSQL to latest consistent WAL point.
3. Run `sigward admin check-db` and inspect `chain_sync_cursors`. If any cursor is ahead of unrecorded deposits, rewind `chain_sync_cursors.last_block_height` by a safe buffer (e.g., 50 blocks); deposit ingestion is idempotent via `uq_transactions_deposit_dedup` and UTXO `uq_utxos_outpoint`.
4. Release any stale UTXO locks from crashed withdrawals (`UtxoRepo::release_expired_locks` runs automatically on monitor startup/ticks) and verify `evm_nonces` against on-chain `eth_getTransactionCount("pending")`.

### Scenario C: Suspected Key or Control-Plane Compromise
1. **Immediate containment**: Stop `sigward-signer` (or revoke its Vault/KMS decrypt policy / trip the circuit breaker). Stopping `sigward-signer` halts all signing immediately across all 9 chains.
2. **Freeze API access**: Deactivate compromised `api_keys` rows (`active = FALSE`) and inspect the append-only `audit_log` table.
3. **Seed rotation**:
   - Mark the compromised seed `status = 'compromised'` in `master_seeds`.
   - Perform a new offline BIP-39 ceremony, import the new active master seed, and derive fresh omnibus/withdrawal addresses.
   - Sweep remaining funds from old omnibus/captive addresses to the new omnibus (or cold storage) under manual operator approval, then archive old deposit addresses.

### Scenario D: Full Infrastructure Loss (Cold Recovery from Seed Backup)
1. Reconstruct the 24-word BIP-39 mnemonic from offline quorum shares on a clean, verified host.
2. Initialize a fresh PostgreSQL database (`sigward migrate`), encrypt & import the recovered seed under a fresh Vault Transit/KMS key, and verify `seed_fingerprint`.
3. Re-derive deterministic HD addresses for account indices `0..N` across all 9 chains using `sigward-keys` / `sigward-signer` (`DerivePublicKey`) to reconcile and sweep all balances.
