# Changelog

All notable changes to **Sigward** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-09

Initial production release of **Sigward**, a self-hosted, institutional-grade multi-chain cryptocurrency custody vault written in Rust.

### Added

- **Isolated Signing Daemon (`sigward-signer` & `sigward-keys`)**:
  - Dedicated non-root signer binary reachable exclusively over Unix domain sockets (`0600`) or mutual TLS (mTLS), keeping master seeds and private keys completely outside the API and monitor processes.
  - BIP-39 / BIP-32 / BIP-44 / BIP-84 (`secp256k1`) and SLIP-0010 (`ed25519`) deterministic key derivation with zeroized in-memory secret handling.
  - Pluggable envelope encryption backends: local Argon2id + AES-256-GCM, HashiCorp Vault Transit, and external HTTP KMS.
  - Signer-side circuit breakers, velocity/cap policy checks, and HMAC-SHA256 operator approval attestation verification.
- **9-Chain Protocol Engines (`sigward-chains`)**:
  - **UTXO**: Bitcoin (`BTC`, BIP-84 P2WPKH), Litecoin (`LTC`, BIP-84 P2WPKH), and Dogecoin (`DOGE`, BIP-44 P2PKH) with BIP-143/legacy signing, coin selection, UTXO monitoring, and automated sweeping.
  - **EVM**: Ethereum (`ETH` + ERC-20) and BNB Smart Chain (`BNB_BSC` + BEP-20) with EIP-55 validation, EIP-1559 transaction building, log/deposit monitoring, gas-tank funding, and token sweeping.
  - **Solana**: Native `SOL` and SPL token transfers, ATA handling, deposit watchers, and sweepers.
  - **TRON**: `TRX` and TRC-20 transfers, Base58Check address validation, energy/bandwidth fee estimation, and sweeping.
  - **TON**: `TON` and Jettons with Cell/BOC serialization, shared omnibus + memo-tag attribution, and sweeping.
  - **XRP Ledger**: `XRP` and IOU support with canonical binary serialization, shared omnibus + destination-tag allocation, and sweeping.
- **Core Custody Orchestration & PostgreSQL Persistence (`sigward-core` & `sigward-db`)**:
  - Priority-ordered declarative policy engine (`block`, `require_approval` M-of-N, `auto_approve`), destination whitelist/blacklist screening, and rolling 24-hour outflow velocity caps.
  - Embedded `sqlx 0.8` PostgreSQL migrations with atomic `FOR UPDATE SKIP LOCKED` UTXO locking, monotonic EVM nonce reservation, idempotent withdrawal creation, atomic destination-tag sequences, and tamper-evident audit logs.
  - Config-driven TOML asset registries (`config/assets.mainnet.toml` and `config/assets.testnet.toml`).
- **Gateway HTTP API & Rust Client SDK (`sigward-server` & `sigward-client`)**:
  - Axum 0.8 REST API (`/v1/*` gateway endpoints, `/v1/admin/*` operator/approver endpoints, `/health`, `/metrics`, `/openapi.json`) with constant-time HMAC-SHA256 request authentication, replay-window protection, RBAC, and hardened CORS.
  - Optional Fireblocks-compatible DTO facade (`/compat/fireblocks/v1/*`).
  - Typed async Rust client SDK (`SigwardClient`).
- **Deposit Monitor, Automated Sweeper & Webhooks (`sigward-monitor`)**:
  - Persistent block/cursor deposit watchers, multi-chain sweep & gas-tank funding coordinator, and DB-backed HMAC-SHA256/SHA512 webhook dispatcher with exponential backoff, jitter, and dead-letter tracking.
- **Unified CLI & Operations Packaging (`sigward-cli`)**:
  - Unified `sigward` binary (`serve`, `monitor`, `all`, `migrate`, `admin` subcommands).
  - Hardened multi-stage and prebuilt container images (`debian:bookworm-slim` for `sigward`, `gcr.io/distroless/cc-debian12:nonroot` for `sigward-signer`), `docker-compose.yml`, `config/sigward.example.toml`, and `docs/OPERATIONS.md`.
  - Automated CI and multi-arch (`linux/amd64`, `linux/arm64`) GHCR & GitHub Release pipelines.
