<div align="center">
  <img src="https://raw.githubusercontent.com/sigward-rs/assets/main/logo/sigward-logo-transparent.png" alt="Sigward Logo" width="180" />
  <h1>Sigward</h1>
  <p><strong>Self-hosted, institutional-grade multi-chain crypto custody vault in Rust.</strong></p>
  <p>
    <a href="LICENSE-MIT"><img src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg" alt="License: MIT OR Apache-2.0" /></a>
    <img src="https://img.shields.io/badge/rust-2021%20%7C%201.82%2B-orange.svg" alt="Rust 2021" />
    <img src="https://img.shields.io/badge/chains-9%20supported-2ea043.svg" alt="9 Chains Supported" />
  </p>
</div>

---

> **If Sigward helps you or saves you money on custody fees, please consider sponsoring us.**
>
> Maintaining a secure, audited, multi-chain custody stack takes ongoing engineering effort. Sponsor development via [GitHub Sponsors](https://github.com/sponsors/tikaydaes).

---

## Overview

**Sigward** is a modular, self-hosted cryptocurrency custody platform written in Rust. It is engineered for exchanges, gaming platforms, fintechs, and treasuries that want full sovereign control over private keys, transaction policy enforcement, multi-approver workflows, deposit monitoring, and automated sweeping — without recurring per-wallet or AUM custody fees.

### Key Architectural Principles

- **Isolated Signing Boundary (`sigward-signer`)**: Master seeds and private key material live strictly inside a dedicated signer process reachable only over Unix domain sockets or mTLS — never inside the HTTP API or chain monitor processes.
- **Defense-in-Depth Policy & Approvals**: Declarative priority-ordered approval rules (`auto_approve`, `require_approval`, `block`), whitelist/blacklist screening, cryptographic approval attestations, and signer-side circuit breakers.
- **Config-Driven Multi-Chain Asset Registry**: All native assets and tokens (ERC-20, BEP-20, SPL, TRC-20, Jettons) are defined in versioned TOML presets (`config/assets.mainnet.toml`, `config/assets.testnet.toml`) with zero hardcoded mock contracts in Rust code.
- **Exact Financial Arithmetic**: All amounts, fees, and balances use `rust_decimal::Decimal` serialized as canonical decimal strings across REST APIs, webhooks, and PostgreSQL `NUMERIC(36, 18)`.
- **Atomic Concurrency Safety**: PostgreSQL `FOR UPDATE SKIP LOCKED` UTXO reservation, atomic per-`(chain, address)` EVM nonce sequencing, idempotent withdrawal creation, and atomic destination-tag allocation for shared omnibus chains.
- **Flexible Integration Surface**: Canonical REST API + HMAC-SHA256 / HMAC-SHA512 signed webhooks + optional Fireblocks-compatible DTO layer.

## Supported Chains (9 Chains)

| Chain | `ChainId` | Family | Native Asset | Token Standards | Address Strategy | Curve & Derivation |
| --- | --- | --- | --- | --- | --- | --- |
| Bitcoin | `bitcoin` | `utxo` | `BTC` | — | Unique derived (P2WPKH) | `secp256k1` (BIP-84) |
| Litecoin | `litecoin` | `utxo` | `LTC` | — | Unique derived (P2WPKH) | `secp256k1` (BIP-84) |
| Dogecoin | `dogecoin` | `utxo` | `DOGE` | — | Unique derived (P2PKH) | `secp256k1` (BIP-44) |
| Ethereum | `ethereum` | `evm` | `ETH` | ERC-20 (`USDT_ETH`, `USDC_ETH`, …) | Unique derived (EIP-55) | `secp256k1` (BIP-44) |
| BNB Smart Chain | `bsc` | `evm` | `BNB_BSC` | BEP-20 (`USDT_BSC`, `USDC_BSC`, …) | Unique derived (EIP-55) | `secp256k1` (BIP-44) |
| Solana | `solana` | `solana` | `SOL` | SPL (`USDC_SOL`, `USDT_SOL`, …) | Unique derived | `ed25519` (SLIP-0010) |
| TRON | `tron` | `tron` | `TRX` | TRC-20 (`USDT_TRX`, …) | Unique derived | `secp256k1` (BIP-44) |
| TON | `ton` | `ton` | `TON` | Jettons | Shared omnibus + memo/tag | `ed25519` (SLIP-0010) |
| XRP Ledger | `xrpl` | `xrpl` | `XRP` | XRPL IOUs | Shared omnibus + destination tag | `secp256k1` (BIP-44) |

## Architecture

```
                         ┌───────────────────────────┐
  Gateway / Ops / CLI ──▶│      sigward-server       │
                         │  (Axum REST + Auth/HMAC)  │
                         └─────────────┬─────────────┘
                                       │
                                       ▼
                         ┌───────────────────────────┐      ┌──────────────────────────┐
                         │       sigward-core        │─────▶│      sigward-signer      │
                         │ (Policy, Approvals, Tx)   │ UDS/ │ (Isolated Keys + Circuit │
                         └──────┬─────────────┬──────┘ mTLS │  Breaker + Attestations) │
                                │             │             └──────────────────────────┘
                                ▼             ▼
                         ┌─────────────┐ ┌──────────────────┐
                         │ sigward-db  │ │  sigward-chains  │
                         │ (Postgres)  │ │  (9 Chain RPCs)  │
                         └──────▲──────┘ └────────▲─────────┘
                                │                 │
                         ┌──────┴─────────────────┴─────────┐
                         │         sigward-monitor          │
                         │ (Deposits, Sweeper, Webhooks)    │
                         └──────────────────────────────────┘
```

### Workspace Crates

| Crate | Responsibility |
| --- | --- |
| `sigward-models` | Canonical `ChainId`, config-driven `AssetRegistry`, REST & Fireblocks DTOs, signer RPC protocol, error envelopes |
| `sigward-db` | PostgreSQL `sqlx 0.8` migrations, atomic UTXO/nonce/tag repositories, audit log & webhook delivery storage |
| `sigward-keys` | Key store traits, Argon2id + AES-256-GCM envelope encryption, BIP-32/44/84 & SLIP-0010 derivation |
| `sigward-signer` | Isolated signing daemon (`sigward-signer` binary) and Unix socket / mTLS `SignerClient` |
| `sigward-chains` | Frozen multi-chain adapter, monitor, and sweeper traits + implementations for all 6 chain families |
| `sigward-core` | Transaction orchestration, policy/approval rules engine, balance aggregation, gas-tank coordination |
| `sigward-server` | Axum 0.8 HTTP API, API-key + HMAC auth middleware, RBAC (`gateway`, `operator`, `approver`) |
| `sigward-monitor` | Deposit confirmation watchers, automated UTXO/EVM/token sweepers, HMAC-signed webhook dispatcher |
| `sigward-client` | Typed Rust SDK for integrating applications with Sigward |
| `sigward-cli` | Unified `sigward` binary (`serve`, `monitor`, `all`, `migrate`, `admin`) |

## Quickstart

### Prerequisites

- Rust 1.82+ (`edition = "2021"`)
- PostgreSQL 15+

### Build & Test

```bash
cargo check --workspace
cargo test --workspace
```

### Run Database Migrations & Services

```bash
export DATABASE_URL="postgres://sigward:sigward@localhost:5432/sigward"

# Apply embedded PostgreSQL migrations
cargo run -p sigward-cli -- migrate

# Start the isolated signing daemon
cargo run -p sigward-signer -- --socket /run/sigward/signer.sock

# Start API server + deposit monitor together
cargo run -p sigward-cli -- all --network testnet
```

## License

Dual-licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option.
