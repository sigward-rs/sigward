use std::str::FromStr;
use std::sync::Arc;

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use ed25519_dalek::{Signer as _, SigningKey};
use rust_decimal::Decimal;
use serde_json::{json, Value};
use sigward_models::{AssetConfig, AssetRegistry, ChainId, FeeLevel, NetworkMode};
use wiremock::matchers::{body_partial_json, method};
use wiremock::{Mock, MockServer, ResponseTemplate};

use crate::solana::{
    assemble_signed_transaction, associated_token_program_id, bytes_are_on_ed25519_curve,
    compact_u16_bytes, compute_budget_program_id, compute_budget_set_limit_instruction,
    compute_budget_set_price_instruction, compute_priority_fee_tiers, compute_total_fee_lamports,
    create_program_address, decode_compact_u16, find_program_address, get_associated_token_address,
    lamports_to_sol, parse_solana_pubkey, parse_solana_signature, spl_token_program_id,
    spl_transfer_checked_instruction, system_transfer_instruction, validate_solana_address,
    verify_signed_transaction, AccountMeta, Instruction, Message, Pubkey, SolanaAdapter,
    SolanaAdapterConfig, SolanaMonitor, SolanaMonitorConfig, SolanaSweeper, SolanaSweeperConfig,
    ASSOCIATED_TOKEN_PROGRAM_ID_STR, COMPUTE_BUDGET_PROGRAM_ID_STR, SPL_TOKEN_2022_PROGRAM_ID_STR,
    SPL_TOKEN_PROGRAM_ID_STR, SYSTEM_PROGRAM_ID, SYSTEM_PROGRAM_ID_STR,
};
use crate::traits::{
    BuildTxRequest, ChainAdapter, ChainMonitor, ChainSweeper, FeeEstimateRequest, OnChainTxState,
    SignedTx, SweepRequest, SweepSource, SyncCursor, WatchedAddress,
};

fn test_keypair(seed_byte: u8) -> (SigningKey, Pubkey) {
    let sk = SigningKey::from_bytes(&[seed_byte; 32]);
    let pk = Pubkey::new(sk.verifying_key().to_bytes());
    (sk, pk)
}

fn mainnet_sol_assets() -> (AssetConfig, AssetConfig) {
    let registry = AssetRegistry::mainnet_preset().expect("mainnet preset should load");
    let sol = registry.get_required("SOL").unwrap().clone();
    let usdc = registry.get_required("USDC_SOL").unwrap().clone();
    (sol, usdc)
}

fn sample_blockhash() -> ([u8; 32], String) {
    let bytes = [0xABu8; 32];
    let b58 = bs58::encode(&bytes).into_string();
    (bytes, b58)
}

// ---------------------------------------------------------------------------
// 1. Base58 Address & Signature Validation
// ---------------------------------------------------------------------------

#[test]
fn validates_solana_base58_addresses_strictly() {
    assert!(validate_solana_address(SYSTEM_PROGRAM_ID_STR));
    assert!(validate_solana_address(COMPUTE_BUDGET_PROGRAM_ID_STR));
    assert!(validate_solana_address(SPL_TOKEN_PROGRAM_ID_STR));
    assert!(validate_solana_address(SPL_TOKEN_2022_PROGRAM_ID_STR));
    assert!(validate_solana_address(ASSOCIATED_TOKEN_PROGRAM_ID_STR));
    assert!(validate_solana_address(
        "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"
    ));

    let (_sk, pk) = test_keypair(42);
    assert!(validate_solana_address(&pk.to_base58()));
    assert_eq!(parse_solana_pubkey(&pk.to_base58()).unwrap(), pk);

    // Reject malformed inputs
    assert!(!validate_solana_address(""));
    assert!(!validate_solana_address(
        " 11111111111111111111111111111111"
    ));
    assert!(!validate_solana_address(
        "11111111111111111111111111111111 "
    ));
    assert!(!validate_solana_address("1111111111111111111111111111111")); // 31 zero bytes
    assert!(!validate_solana_address(
        "111111111111111111111111111111111"
    )); // 33 zero bytes
    assert!(!validate_solana_address("0OIl1111111111111111111111111111")); // invalid Base58 chars
    assert!(!validate_solana_address(
        "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"
    ));

    // Signature validation (64 bytes)
    let sig_b58 = bs58::encode([0x55u8; 64]).into_string();
    assert_eq!(parse_solana_signature(&sig_b58).unwrap(), [0x55u8; 64]);
    assert!(parse_solana_signature(&pk.to_base58()).is_err()); // 32 bytes != 64 bytes
}

// ---------------------------------------------------------------------------
// 2. Compact-u16 (shortvec) Codec
// ---------------------------------------------------------------------------

#[test]
fn compact_u16_encodes_and_decodes_canonical_vectors() {
    let vectors: &[(u16, &[u8])] = &[
        (0, &[0x00]),
        (1, &[0x01]),
        (127, &[0x7f]),
        (128, &[0x80, 0x01]),
        (255, &[0xff, 0x01]),
        (16_383, &[0xff, 0x7f]),
        (16_384, &[0x80, 0x80, 0x01]),
        (32_768, &[0x80, 0x80, 0x02]),
        (65_535, &[0xff, 0xff, 0x03]),
    ];

    for &(value, expected) in vectors {
        let encoded = compact_u16_bytes(value);
        assert_eq!(encoded.as_slice(), expected, "encode mismatch for {value}");
        let (decoded, consumed) = decode_compact_u16(&encoded).unwrap();
        assert_eq!(decoded, value);
        assert_eq!(consumed, expected.len());
    }

    // Reject truncated, non-canonical, and overflowing inputs
    assert!(decode_compact_u16(&[]).is_err());
    assert!(decode_compact_u16(&[0x80]).is_err());
    assert!(decode_compact_u16(&[0x80, 0x80]).is_err());
    assert!(decode_compact_u16(&[0x80, 0x00]).is_err()); // non-canonical
    assert!(decode_compact_u16(&[0x80, 0x80, 0x00]).is_err()); // non-canonical
    assert!(decode_compact_u16(&[0x80, 0x80, 0x04]).is_err()); // u16 overflow
}

// ---------------------------------------------------------------------------
// 3. Canonical Message Serialization, Deduplication & Instruction Encoding
// ---------------------------------------------------------------------------

#[test]
fn canonical_message_serialization_matches_exact_solana_wire_vector() {
    let payer = Pubkey::new([0x11u8; 32]);
    let recipient = Pubkey::new([0x22u8; 32]);
    let blockhash = [0x33u8; 32];
    let lamports: u64 = 1_500_000_000;

    let ix = system_transfer_instruction(&payer, &recipient, lamports);
    assert_eq!(ix.program_id, SYSTEM_PROGRAM_ID);
    assert_eq!(ix.data.len(), 12);
    assert_eq!(&ix.data[0..4], &2u32.to_le_bytes());
    assert_eq!(&ix.data[4..12], &lamports.to_le_bytes());

    let msg = Message::compile(&[ix], &payer, blockhash).unwrap();
    assert_eq!(msg.header.num_required_signatures, 1);
    assert_eq!(msg.header.num_readonly_signed_accounts, 0);
    assert_eq!(msg.header.num_readonly_unsigned_accounts, 1);
    assert_eq!(msg.account_keys, vec![payer, recipient, SYSTEM_PROGRAM_ID]);

    let bytes = msg.serialize();

    // Manually construct the exact canonical wire bytes and compare byte-for-byte.
    let mut expected = Vec::new();
    expected.extend_from_slice(&[1, 0, 1]); // header
    expected.push(3); // compact_u16(3 accounts)
    expected.extend_from_slice(&[0x11u8; 32]); // payer (writable signer)
    expected.extend_from_slice(&[0x22u8; 32]); // recipient (writable non-signer)
    expected.extend_from_slice(&[0x00u8; 32]); // system program (readonly non-signer)
    expected.extend_from_slice(&[0x33u8; 32]); // recent_blockhash
    expected.push(1); // compact_u16(1 instruction)
    expected.push(2); // program_id_index = 2 (SystemProgram)
    expected.push(2); // compact_u16(2 account indices)
    expected.extend_from_slice(&[0, 1]); // [payer, recipient]
    expected.push(12); // compact_u16(12 data bytes)
    expected.extend_from_slice(&2u32.to_le_bytes());
    expected.extend_from_slice(&lamports.to_le_bytes());

    assert_eq!(bytes, expected);
    assert_eq!(Message::deserialize(&bytes).unwrap(), msg);

    // Reject malformed trailing bytes and versioned prefix
    let mut with_trailing = bytes.clone();
    with_trailing.push(0x00);
    assert!(Message::deserialize(&with_trailing).is_err());

    let mut versioned = bytes;
    versioned[0] |= 0x80;
    assert!(Message::deserialize(&versioned).is_err());
}

#[test]
fn message_compilation_deduplicates_merges_privileges_and_sorts_buckets() {
    let payer = Pubkey::new([0x99u8; 32]);
    let signer_rw = Pubkey::new([0x50u8; 32]);
    let signer_ro = Pubkey::new([0x40u8; 32]);
    let unsigned_rw = Pubkey::new([0x30u8; 32]);
    let unsigned_ro = Pubkey::new([0x20u8; 32]);
    let prog = Pubkey::new([0x10u8; 32]);

    // Reference `signer_rw` first as readonly non-signer, then as writable signer;
    // privileges must merge to writable signer and key must appear exactly once.
    let ix1 = Instruction {
        program_id: prog,
        accounts: vec![
            AccountMeta::readonly(signer_rw),
            AccountMeta::readonly_signer(signer_ro),
            AccountMeta::readonly(unsigned_ro),
        ],
        data: vec![1, 2],
    };
    let ix2 = Instruction {
        program_id: prog,
        accounts: vec![
            AccountMeta::writable_signer(signer_rw),
            AccountMeta::writable(unsigned_rw),
            AccountMeta::readonly(payer), // payer must stay index 0 writable signer
        ],
        data: vec![3, 4],
    };

    let msg = Message::compile(&[ix1, ix2], &payer, [0x77u8; 32]).unwrap();
    assert_eq!(msg.header.num_required_signatures, 3);
    assert_eq!(msg.header.num_readonly_signed_accounts, 1);
    assert_eq!(msg.header.num_readonly_unsigned_accounts, 2);
    assert_eq!(
        msg.account_keys,
        vec![
            payer,       // writable signer #0 (payer always first)
            signer_rw,   // writable signer #1
            signer_ro,   // readonly signer #2
            unsigned_rw, // writable non-signer #3
            prog,        // readonly non-signer #4 (0x10 < 0x20)
            unsigned_ro, // readonly non-signer #5
        ]
    );
    assert_eq!(msg.signer_keys(), &[payer, signer_rw, signer_ro]);
}

#[test]
fn compute_budget_and_spl_transfer_checked_instructions_encode_correctly() {
    let limit_ix = compute_budget_set_limit_instruction(100_000);
    assert_eq!(limit_ix.program_id, compute_budget_program_id());
    assert!(limit_ix.accounts.is_empty());
    assert_eq!(limit_ix.data.len(), 5);
    assert_eq!(limit_ix.data[0], 2u8);
    assert_eq!(&limit_ix.data[1..5], &100_000u32.to_le_bytes());

    let price_ix = compute_budget_set_price_instruction(25_000);
    assert_eq!(price_ix.program_id, compute_budget_program_id());
    assert!(price_ix.accounts.is_empty());
    assert_eq!(price_ix.data.len(), 9);
    assert_eq!(price_ix.data[0], 3u8);
    assert_eq!(&price_ix.data[1..9], &25_000u64.to_le_bytes());

    let src_ata = Pubkey::new([0x01u8; 32]);
    let mint = Pubkey::from_str("EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v").unwrap();
    let dst_ata = Pubkey::new([0x02u8; 32]);
    let auth = Pubkey::new([0x03u8; 32]);
    let transfer_ix =
        spl_transfer_checked_instruction(&src_ata, &mint, &dst_ata, &auth, 12_345_678, 6);

    assert_eq!(transfer_ix.program_id, spl_token_program_id());
    assert_eq!(
        transfer_ix.accounts,
        vec![
            AccountMeta::writable(src_ata),
            AccountMeta::readonly(mint),
            AccountMeta::writable(dst_ata),
            AccountMeta::readonly_signer(auth),
        ]
    );
    assert_eq!(transfer_ix.data.len(), 10);
    assert_eq!(transfer_ix.data[0], 12u8);
    assert_eq!(&transfer_ix.data[1..9], &12_345_678u64.to_le_bytes());
    assert_eq!(transfer_ix.data[9], 6u8);
}

// ---------------------------------------------------------------------------
// 4. PDA & Associated Token Account Derivation
// ---------------------------------------------------------------------------

#[test]
fn pda_and_associated_token_account_derivation_are_canonical_and_off_curve() {
    let (_sk, owner) = test_keypair(7);
    assert!(owner.is_on_curve());
    assert!(bytes_are_on_ed25519_curve(owner.as_bytes()));

    let usdc_mint = Pubkey::from_str("EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v").unwrap();
    let token_prog = spl_token_program_id();
    let ata_prog = associated_token_program_id();

    let (pda, bump) = find_program_address(
        &[
            owner.as_bytes(),
            token_prog.as_bytes(),
            usdc_mint.as_bytes(),
        ],
        &ata_prog,
    )
    .unwrap();

    // PDA must be strictly off the Ed25519 curve.
    assert!(!pda.is_on_curve());

    // Every bump strictly higher than `bump` must have failed (landed on curve).
    for higher_bump in (bump.saturating_add(1))..=255 {
        if bump == 255 {
            break;
        }
        let bump_bytes = [higher_bump];
        assert!(create_program_address(
            &[
                owner.as_bytes(),
                token_prog.as_bytes(),
                usdc_mint.as_bytes(),
                &bump_bytes
            ],
            &ata_prog
        )
        .is_err());
    }

    // `get_associated_token_address` must match `find_program_address`.
    let ata = get_associated_token_address(&owner, &usdc_mint).unwrap();
    assert_eq!(ata, pda);
    assert!(validate_solana_address(&ata.to_base58()));

    // Different owners produce distinct ATAs.
    let (_sk2, other_owner) = test_keypair(8);
    let other_ata = get_associated_token_address(&other_owner, &usdc_mint).unwrap();
    assert_ne!(ata, other_ata);

    // Enforce Solana seed limits
    assert!(create_program_address(&[&[0u8; 33]], &ata_prog).is_err());
    let too_many: Vec<&[u8]> = vec![b"a"; 17];
    assert!(create_program_address(&too_many, &ata_prog).is_err());
}

// ---------------------------------------------------------------------------
// 5. Signed Transaction Assembly & Ed25519 Verification
// ---------------------------------------------------------------------------

#[test]
fn signed_transaction_assembly_and_ed25519_verification_roundtrip() {
    let (payer_sk, payer_pk) = test_keypair(1);
    let (source_sk, source_pk) = test_keypair(2);
    let (_dest_sk, dest_pk) = test_keypair(3);
    let (bh, _) = sample_blockhash();

    let ix = system_transfer_instruction(&source_pk, &dest_pk, 500_000_000);
    let msg = Message::compile(&[ix], &payer_pk, bh).unwrap();
    assert_eq!(msg.signer_keys(), &[payer_pk, source_pk]);

    let msg_bytes = msg.serialize();
    let sig0 = payer_sk.sign(&msg_bytes).to_bytes();
    let sig1 = source_sk.sign(&msg_bytes).to_bytes();

    let raw_tx = assemble_signed_transaction(&msg_bytes, &[sig0, sig1]).unwrap();
    assert_eq!(raw_tx[0], 2u8); // compact_u16(2 signatures)
    assert_eq!(&raw_tx[1..65], &sig0);
    assert_eq!(&raw_tx[65..129], &sig1);
    assert_eq!(&raw_tx[129..], msg_bytes.as_slice());

    let verified = verify_signed_transaction(&raw_tx).unwrap();
    assert_eq!(verified.signatures, vec![sig0, sig1]);
    assert_eq!(verified.message, msg);
    assert_eq!(
        verified.tx_hash().unwrap(),
        bs58::encode(&sig0).into_string()
    );

    // Wrong signature order must fail Ed25519 verification
    assert!(assemble_signed_transaction(&msg_bytes, &[sig1, sig0]).is_err());
    // Wrong signature count must fail
    assert!(assemble_signed_transaction(&msg_bytes, &[sig0]).is_err());
    // Tampering with serialized message bytes must fail verification
    let mut tampered = raw_tx.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    assert!(verify_signed_transaction(&tampered).is_err());
}

// ---------------------------------------------------------------------------
// 6. Wiremock RPC Tests — SolanaAdapter
// ---------------------------------------------------------------------------

#[tokio::test]
async fn adapter_get_balance_native_sol_and_spl_token() {
    let server = MockServer::start().await;
    let adapter = SolanaAdapter::from_rpc_url(server.uri(), NetworkMode::Mainnet).unwrap();
    let (sol, usdc) = mainnet_sol_assets();
    let (_sk, owner) = test_keypair(10);
    let owner_str = owner.to_base58();
    let mint_str = usdc.contract_address.as_ref().unwrap();

    // Native SOL getBalance
    Mock::given(method("POST"))
        .and(body_partial_json(json!({ "method": "getBalance" })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": { "context": { "slot": 250000000 }, "value": 2_500_000_000u64 }
        })))
        .mount(&server)
        .await;

    let sol_bal = adapter.get_balance(&owner_str, &sol).await.unwrap();
    assert_eq!(sol_bal.chain, ChainId::Solana);
    assert_eq!(sol_bal.asset_id, "SOL");
    assert_eq!(sol_bal.atomic_confirmed, 2_500_000_000);
    assert_eq!(sol_bal.confirmed, Decimal::from_str("2.5").unwrap());

    // SPL getTokenAccountsByOwner (two token accounts summed)
    Mock::given(method("POST"))
        .and(body_partial_json(
            json!({ "method": "getTokenAccountsByOwner" }),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "result": {
                "context": { "slot": 250000001 },
                "value": [
                    {
                        "pubkey": "TokenAcct1111111111111111111111111111111111",
                        "account": {
                            "data": {
                                "parsed": {
                                    "info": {
                                        "mint": mint_str,
                                        "owner": owner_str,
                                        "tokenAmount": {
                                            "amount": "15500000",
                                            "decimals": 6,
                                            "uiAmountString": "15.5"
                                        }
                                    }
                                }
                            }
                        }
                    },
                    {
                        "pubkey": "TokenAcct2222222222222222222222222222222222",
                        "account": {
                            "data": {
                                "parsed": {
                                    "info": {
                                        "mint": mint_str,
                                        "owner": owner_str,
                                        "tokenAmount": {
                                            "amount": "4500000",
                                            "decimals": 6,
                                            "uiAmountString": "4.5"
                                        }
                                    }
                                }
                            }
                        }
                    }
                ]
            }
        })))
        .mount(&server)
        .await;

    let usdc_bal = adapter.get_balance(&owner_str, &usdc).await.unwrap();
    assert_eq!(usdc_bal.asset_id, "USDC_SOL");
    assert_eq!(usdc_bal.atomic_confirmed, 20_000_000);
    assert_eq!(usdc_bal.confirmed, Decimal::from(20));
}

#[tokio::test]
async fn adapter_estimate_fee_computes_percentiles_and_base_fee() {
    let server = MockServer::start().await;
    let adapter = SolanaAdapter::new(
        SolanaAdapterConfig::new(server.uri(), NetworkMode::Mainnet)
            .with_compute_unit_limits(50_000, 100_000),
    )
    .unwrap();
    let (sol, _usdc) = mainnet_sol_assets();
    let (_sk1, from_pk) = test_keypair(11);
    let (_sk2, to_pk) = test_keypair(12);

    Mock::given(method("POST"))
        .and(body_partial_json(
            json!({ "method": "getRecentPrioritizationFees" }),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": [
                { "slot": 1, "prioritizationFee": 0 },
                { "slot": 2, "prioritizationFee": 10000 },
                { "slot": 3, "prioritizationFee": 20000 },
                { "slot": 4, "prioritizationFee": 40000 },
                { "slot": 5, "prioritizationFee": 80000 },
                { "slot": 6, "prioritizationFee": 100000 },
                { "slot": 7, "prioritizationFee": 200000 },
                { "slot": 8, "prioritizationFee": 500000 }
            ]
        })))
        .mount(&server)
        .await;

    let tiers = compute_priority_fee_tiers(vec![
        0, 10_000, 20_000, 40_000, 80_000, 100_000, 200_000, 500_000,
    ]);
    assert!(tiers.economy <= tiers.standard && tiers.standard <= tiers.priority);
    assert_eq!(tiers.economy, 10_000);
    assert_eq!(tiers.standard, 40_000);
    assert_eq!(tiers.priority, 200_000);

    let est = adapter
        .estimate_fee(&FeeEstimateRequest {
            asset: sol,
            from_address: Some(from_pk.to_base58()),
            to_address: to_pk.to_base58(),
            amount: Decimal::from(1),
            fee_level: FeeLevel::Standard,
        })
        .await
        .unwrap();

    assert_eq!(est.chain, ChainId::Solana);
    assert_eq!(est.fee_asset_id, "SOL");
    assert_eq!(est.gas_limit, Some(50_000));
    assert_eq!(est.unit_price.as_deref(), Some("40000 microlamports/CU"));
    assert_eq!(
        est.economy,
        lamports_to_sol(compute_total_fee_lamports(1, 50_000, 10_000))
    );
    assert_eq!(
        est.standard,
        lamports_to_sol(compute_total_fee_lamports(1, 50_000, 40_000))
    );
    assert_eq!(
        est.priority,
        lamports_to_sol(compute_total_fee_lamports(1, 50_000, 200_000))
    );
    assert!(est.economy <= est.standard && est.standard <= est.priority);
}

#[tokio::test]
async fn adapter_build_unsigned_tx_deterministic_native_and_spl() {
    let adapter = SolanaAdapter::from_rpc_url("http://127.0.0.1:1", NetworkMode::Mainnet).unwrap();
    let (sol, usdc) = mainnet_sol_assets();
    let (from_sk, from_pk) = test_keypair(20);
    let (_to_sk, to_pk) = test_keypair(21);
    let (bh_bytes, bh_str) = sample_blockhash();

    // 1. Native SOL transfer with deterministic metadata blockhash
    let native_req = BuildTxRequest {
        asset: sol,
        from_address: from_pk.to_base58(),
        from_derivation_path: "m/44'/501'/0'/0'".to_string(),
        to_address: to_pk.to_base58(),
        memo_tag: None,
        amount: Decimal::from_str("0.75").unwrap(),
        fee_level: FeeLevel::Economy,
        nonce: None,
        utxos: Vec::new(),
        change_address: None,
        metadata: json!({
            "recent_blockhash": bh_str,
            "priority_fee_micro_lamports": 5000
        }),
    };

    let unsigned_sol = adapter.build_unsigned_tx(&native_req).await.unwrap();
    assert_eq!(unsigned_sol.chain, ChainId::Solana);
    assert_eq!(unsigned_sol.asset_id, "SOL");
    assert_eq!(unsigned_sol.derivation_paths, vec!["m/44'/501'/0'/0'"]);

    let msg = Message::deserialize(&unsigned_sol.unsigned_payload).unwrap();
    assert_eq!(msg.recent_blockhash, bh_bytes);
    assert_eq!(msg.signer_keys(), &[from_pk]);
    assert_eq!(msg.instructions.len(), 3); // SetComputeUnitLimit + SetComputeUnitPrice + SystemTransfer

    // Verify end-to-end Ed25519 signing against raw Message bytes
    let sig = from_sk.sign(&unsigned_sol.unsigned_payload).to_bytes();
    let signed_wire = assemble_signed_transaction(&unsigned_sol.unsigned_payload, &[sig]).unwrap();
    assert!(verify_signed_transaction(&signed_wire).is_ok());

    // 2. SPL USDC_SOL transfer between derived ATAs
    let spl_req = BuildTxRequest {
        asset: usdc.clone(),
        from_address: from_pk.to_base58(),
        from_derivation_path: "m/44'/501'/0'/0'".to_string(),
        to_address: to_pk.to_base58(),
        memo_tag: None,
        amount: Decimal::from_str("42.5").unwrap(),
        fee_level: FeeLevel::Standard,
        nonce: None,
        utxos: Vec::new(),
        change_address: None,
        metadata: json!({
            "recent_blockhash": bh_str,
            "priority_fee_micro_lamports": 0
        }),
    };

    let unsigned_spl = adapter.build_unsigned_tx(&spl_req).await.unwrap();
    assert_eq!(unsigned_spl.asset_id, "USDC_SOL");
    assert_eq!(unsigned_spl.derivation_paths, vec!["m/44'/501'/0'/0'"]);

    let mint_pk = Pubkey::from_str(usdc.contract_address.as_deref().unwrap()).unwrap();
    let expected_src_ata = get_associated_token_address(&from_pk, &mint_pk).unwrap();
    let expected_dst_ata = get_associated_token_address(&to_pk, &mint_pk).unwrap();

    let spl_msg = Message::deserialize(&unsigned_spl.unsigned_payload).unwrap();
    assert_eq!(spl_msg.signer_keys(), &[from_pk]);
    assert!(spl_msg.account_keys.contains(&expected_src_ata));
    assert!(spl_msg.account_keys.contains(&expected_dst_ata));
    assert!(spl_msg.account_keys.contains(&mint_pk));
    assert!(spl_msg.account_keys.contains(&spl_token_program_id()));

    // Verify last instruction is SPL TransferChecked for 42_500_000 (6 decimals)
    let transfer_ix = spl_msg.instructions.last().unwrap();
    assert_eq!(
        spl_msg.account_keys[usize::from(transfer_ix.program_id_index)],
        spl_token_program_id()
    );
    assert_eq!(transfer_ix.data[0], 12u8);
    assert_eq!(&transfer_ix.data[1..9], &42_500_000u64.to_le_bytes());
    assert_eq!(transfer_ix.data[9], 6u8);
}

#[tokio::test]
async fn adapter_broadcast_status_and_latest_slot_over_rpc() {
    let server = MockServer::start().await;
    let adapter = SolanaAdapter::from_rpc_url(server.uri(), NetworkMode::Mainnet).unwrap();
    let (from_sk, from_pk) = test_keypair(30);
    let (_to_sk, to_pk) = test_keypair(31);
    let (bh_bytes, bh_str) = sample_blockhash();

    // Build and sign a real Solana transaction
    let msg = Message::compile(
        &[system_transfer_instruction(&from_pk, &to_pk, 1_000_000)],
        &from_pk,
        bh_bytes,
    )
    .unwrap();
    let msg_bytes = msg.serialize();
    let sig = from_sk.sign(&msg_bytes).to_bytes();
    let signed_payload = assemble_signed_transaction(&msg_bytes, &[sig]).unwrap();
    let expected_tx_hash = bs58::encode(&sig).into_string();
    let expected_b64 = BASE64_STANDARD.encode(&signed_payload);

    // sendTransaction mock verifying base64 payload & skipPreflight: false
    Mock::given(method("POST"))
        .and(body_partial_json(json!({
            "method": "sendTransaction",
            "params": [
                expected_b64,
                { "encoding": "base64", "skipPreflight": false }
            ]
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": expected_tx_hash
        })))
        .mount(&server)
        .await;

    let broadcast = adapter
        .broadcast_tx(&SignedTx {
            chain: ChainId::Solana,
            signed_payload,
            tx_hash: Some(expected_tx_hash.clone()),
            metadata: json!({ "recent_blockhash": bh_str }),
        })
        .await
        .unwrap();
    assert_eq!(broadcast.chain, ChainId::Solana);
    assert_eq!(broadcast.tx_hash, expected_tx_hash);

    // getSlot mock
    Mock::given(method("POST"))
        .and(body_partial_json(json!({ "method": "getSlot" })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "result": 295_000_123u64
        })))
        .mount(&server)
        .await;

    assert_eq!(
        adapter.get_latest_block_height().await.unwrap(),
        295_000_123
    );

    // getSignatureStatuses: processed -> Pending, confirmed -> Confirming, finalized -> Confirmed, err -> Failed, null -> Unknown
    let sig_processed = bs58::encode([0x01u8; 64]).into_string();
    let sig_confirmed = bs58::encode([0x02u8; 64]).into_string();
    let sig_finalized = bs58::encode([0x03u8; 64]).into_string();
    let sig_failed = bs58::encode([0x04u8; 64]).into_string();
    let sig_unknown = bs58::encode([0x05u8; 64]).into_string();

    let status_cases: Vec<(&str, Value, OnChainTxState, u32)> = vec![
        (
            &sig_processed,
            json!({ "slot": 100, "confirmations": 0, "err": null, "confirmationStatus": "processed" }),
            OnChainTxState::Pending,
            0,
        ),
        (
            &sig_confirmed,
            json!({ "slot": 101, "confirmations": 12, "err": null, "confirmationStatus": "confirmed" }),
            OnChainTxState::Confirming,
            12,
        ),
        (
            &sig_finalized,
            json!({ "slot": 102, "confirmations": null, "err": null, "confirmationStatus": "finalized" }),
            OnChainTxState::Confirmed,
            32,
        ),
        (
            &sig_failed,
            json!({ "slot": 103, "confirmations": 5, "err": { "InstructionError": [0, "Custom"] }, "confirmationStatus": "confirmed" }),
            OnChainTxState::Failed,
            5,
        ),
        (&sig_unknown, Value::Null, OnChainTxState::Unknown, 0),
    ];

    for (tx_sig, rpc_entry, expected_state, expected_confs) in status_cases {
        Mock::given(method("POST"))
            .and(body_partial_json(json!({
                "method": "getSignatureStatuses",
                "params": [[tx_sig]]
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "jsonrpc": "2.0",
                "id": 3,
                "result": {
                    "context": { "slot": 150 },
                    "value": [rpc_entry]
                }
            })))
            .mount(&server)
            .await;

        let res = adapter.get_tx_status(tx_sig).await.unwrap();
        assert_eq!(res.state, expected_state, "state mismatch for {tx_sig}");
        assert_eq!(
            res.confirmations, expected_confs,
            "confirmations mismatch for {tx_sig}"
        );
        if expected_state == OnChainTxState::Failed {
            assert!(res.failure_reason.is_some());
        }
    }
}

// ---------------------------------------------------------------------------
// 7. Wiremock RPC Tests — SolanaMonitor
// ---------------------------------------------------------------------------

#[tokio::test]
async fn monitor_detects_native_sol_and_spl_deposits_and_skips_failed_and_old_slots() {
    let server = MockServer::start().await;
    let adapter =
        Arc::new(SolanaAdapter::from_rpc_url(server.uri(), NetworkMode::Mainnet).unwrap());
    let registry = AssetRegistry::mainnet_preset().unwrap();
    let monitor = SolanaMonitor::from_registry(
        adapter,
        &registry,
        SolanaMonitorConfig {
            signatures_per_address: 20,
            scan_derived_atas: true,
        },
    )
    .unwrap();

    let (_sender_sk, sender_pk) = test_keypair(40);
    let (_deposit_sk, deposit_pk) = test_keypair(41);
    let usdc_mint = registry
        .get_required("USDC_SOL")
        .unwrap()
        .contract_address
        .clone()
        .unwrap();
    let usdc_mint_pk = Pubkey::from_str(&usdc_mint).unwrap();
    let deposit_ata = get_associated_token_address(&deposit_pk, &usdc_mint_pk).unwrap();
    let sender_ata = get_associated_token_address(&sender_pk, &usdc_mint_pk).unwrap();

    let sig_old = bs58::encode([0xA0u8; 64]).into_string();
    let sig_sol = bs58::encode([0xA1u8; 64]).into_string();
    let sig_failed_in_list = bs58::encode([0xA2u8; 64]).into_string();
    let sig_failed_in_tx = bs58::encode([0xA3u8; 64]).into_string();
    let sig_spl = bs58::encode([0xA4u8; 64]).into_string();

    // getSlot -> 205
    Mock::given(method("POST"))
        .and(body_partial_json(json!({ "method": "getSlot" })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": 205u64
        })))
        .mount(&server)
        .await;

    // getSignaturesForAddress for deposit owner wallet
    Mock::given(method("POST"))
        .and(body_partial_json(json!({
            "method": "getSignaturesForAddress",
            "params": [deposit_pk.to_base58()]
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "result": [
                { "signature": sig_old, "slot": 199, "err": null, "blockTime": 1700000000, "confirmationStatus": "finalized" },
                { "signature": sig_sol, "slot": 201, "err": null, "blockTime": 1700000010, "confirmationStatus": "confirmed" },
                { "signature": sig_failed_in_list, "slot": 202, "err": { "InstructionError": [0, "Custom"] }, "blockTime": 1700000015, "confirmationStatus": "confirmed" },
                { "signature": sig_failed_in_tx, "slot": 203, "err": null, "blockTime": 1700000020, "confirmationStatus": "confirmed" }
            ]
        })))
        .mount(&server)
        .await;

    // getSignaturesForAddress for derived USDC ATA
    Mock::given(method("POST"))
        .and(body_partial_json(json!({
            "method": "getSignaturesForAddress",
            "params": [deposit_ata.to_base58()]
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": 3,
            "result": [
                { "signature": sig_spl, "slot": 204, "err": null, "blockTime": 1700000030, "confirmationStatus": "finalized" }
            ]
        })))
        .mount(&server)
        .await;

    // getTransaction for native SOL deposit (jsonParsed accountKeys)
    Mock::given(method("POST"))
        .and(body_partial_json(json!({
            "method": "getTransaction",
            "params": [sig_sol]
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": 4,
            "result": {
                "slot": 201,
                "blockTime": 1700000010,
                "transaction": {
                    "signatures": [sig_sol],
                    "message": {
                        "accountKeys": [
                            { "pubkey": sender_pk.to_base58(), "signer": true, "writable": true },
                            { "pubkey": deposit_pk.to_base58(), "signer": false, "writable": true },
                            { "pubkey": SYSTEM_PROGRAM_ID_STR, "signer": false, "writable": false }
                        ]
                    }
                },
                "meta": {
                    "err": null,
                    "fee": 5000,
                    "preBalances": [5_000_000_000u64, 100_000_000u64, 1u64],
                    "postBalances": [3_749_995_000u64, 1_350_000_000u64, 1u64],
                    "preTokenBalances": [],
                    "postTokenBalances": []
                }
            }
        })))
        .mount(&server)
        .await;

    // getTransaction for tx that has meta.err != null (must be skipped!)
    Mock::given(method("POST"))
        .and(body_partial_json(json!({
            "method": "getTransaction",
            "params": [sig_failed_in_tx]
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": 5,
            "result": {
                "slot": 203,
                "blockTime": 1700000020,
                "transaction": {
                    "signatures": [sig_failed_in_tx],
                    "message": {
                        "accountKeys": [sender_pk.to_base58(), deposit_pk.to_base58()]
                    }
                },
                "meta": {
                    "err": { "InstructionError": [0, "InsufficientFunds"] },
                    "fee": 5000,
                    "preBalances": [1_000_000_000u64, 0u64],
                    "postBalances": [999_995_000u64, 500_000_000u64],
                    "preTokenBalances": [],
                    "postTokenBalances": []
                }
            }
        })))
        .mount(&server)
        .await;

    // getTransaction for SPL USDC deposit (plain string accountKeys)
    Mock::given(method("POST"))
        .and(body_partial_json(json!({
            "method": "getTransaction",
            "params": [sig_spl]
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": 6,
            "result": {
                "slot": 204,
                "blockTime": 1700000030,
                "transaction": {
                    "signatures": [sig_spl],
                    "message": {
                        "accountKeys": [
                            sender_pk.to_base58(),
                            sender_ata.to_base58(),
                            deposit_ata.to_base58(),
                            usdc_mint,
                            SPL_TOKEN_PROGRAM_ID_STR
                        ]
                    }
                },
                "meta": {
                    "err": null,
                    "fee": 5000,
                    "preBalances": [1_000_000_000u64, 2_039_280u64, 2_039_280u64, 1u64, 1u64],
                    "postBalances": [999_995_000u64, 2_039_280u64, 2_039_280u64, 1u64, 1u64],
                    "preTokenBalances": [
                        {
                            "accountIndex": 1,
                            "mint": usdc_mint,
                            "owner": sender_pk.to_base58(),
                            "uiTokenAmount": { "amount": "100000000", "decimals": 6 }
                        },
                        {
                            "accountIndex": 2,
                            "mint": usdc_mint,
                            "owner": deposit_pk.to_base58(),
                            "uiTokenAmount": { "amount": "5000000", "decimals": 6 }
                        }
                    ],
                    "postTokenBalances": [
                        {
                            "accountIndex": 1,
                            "mint": usdc_mint,
                            "owner": sender_pk.to_base58(),
                            "uiTokenAmount": { "amount": "75000000", "decimals": 6 }
                        },
                        {
                            "accountIndex": 2,
                            "mint": usdc_mint,
                            "owner": deposit_pk.to_base58(),
                            "uiTokenAmount": { "amount": "30000000", "decimals": 6 }
                        }
                    ]
                }
            }
        })))
        .mount(&server)
        .await;

    let watched = vec![
        WatchedAddress {
            address: deposit_pk.to_base58(),
            memo_tag: None,
            asset_id: "SOL".to_string(),
            derivation_path: "m/44'/501'/0'/1'".to_string(),
        },
        WatchedAddress {
            address: deposit_pk.to_base58(),
            memo_tag: None,
            asset_id: "USDC_SOL".to_string(),
            derivation_path: "m/44'/501'/0'/1'".to_string(),
        },
    ];
    let cursor = SyncCursor {
        last_block_height: 200,
        last_block_hash: None,
    };

    let poll = monitor
        .poll_deposits(&watched, Some(&cursor))
        .await
        .unwrap();

    assert_eq!(poll.new_cursor.last_block_height, 205);
    assert_eq!(poll.deposits.len(), 2);

    let sol_dep = &poll.deposits[0];
    assert_eq!(sol_dep.asset_id, "SOL");
    assert_eq!(sol_dep.tx_hash, sig_sol);
    assert_eq!(sol_dep.to_address, deposit_pk.to_base58());
    assert_eq!(
        sol_dep.from_address.as_deref(),
        Some(sender_pk.to_base58().as_str())
    );
    assert_eq!(sol_dep.amount, Decimal::from_str("1.25").unwrap());
    assert_eq!(sol_dep.amount_atomic, Some(1_250_000_000));
    assert_eq!(sol_dep.block_height, Some(201));
    assert_eq!(sol_dep.confirmations, 5); // 205 - 201 + 1

    let spl_dep = &poll.deposits[1];
    assert_eq!(spl_dep.asset_id, "USDC_SOL");
    assert_eq!(spl_dep.tx_hash, sig_spl);
    assert_eq!(spl_dep.to_address, deposit_pk.to_base58());
    assert_eq!(
        spl_dep.from_address.as_deref(),
        Some(sender_pk.to_base58().as_str())
    );
    assert_eq!(spl_dep.amount, Decimal::from(25));
    assert_eq!(spl_dep.amount_atomic, Some(25_000_000));
    assert_eq!(spl_dep.block_height, Some(204));
    assert_eq!(spl_dep.confirmations, 32); // finalized
}

// ---------------------------------------------------------------------------
// 8. Wiremock RPC Tests — Fee-Payer Sponsored SolanaSweeper
// ---------------------------------------------------------------------------

#[tokio::test]
async fn sweeper_builds_two_signer_fee_payer_sponsored_native_and_spl_sweeps() {
    let server = MockServer::start().await;
    let adapter =
        Arc::new(SolanaAdapter::from_rpc_url(server.uri(), NetworkMode::Mainnet).unwrap());
    let (sol, usdc) = mainnet_sol_assets();
    let (fee_payer_sk, fee_payer_pk) = test_keypair(50);
    let (captive_sk, captive_pk) = test_keypair(51);
    let (_omnibus_sk, omnibus_pk) = test_keypair(52);
    let (bh_bytes, bh_str) = sample_blockhash();

    Mock::given(method("POST"))
        .and(body_partial_json(json!({ "method": "getLatestBlockhash" })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "context": { "slot": 300 },
                "value": { "blockhash": bh_str, "lastValidBlockHeight": 450 }
            }
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(body_partial_json(
            json!({ "method": "getRecentPrioritizationFees" }),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "result": [
                { "slot": 299, "prioritizationFee": 5000 },
                { "slot": 300, "prioritizationFee": 5000 }
            ]
        })))
        .mount(&server)
        .await;

    let sweeper = SolanaSweeper::new(
        adapter.clone(),
        SolanaSweeperConfig::new(fee_payer_pk.to_base58(), "m/44'/501'/0'/0'"),
    )
    .unwrap();

    // 1. Native SOL sponsored sweep: 100% of 0.5 SOL swept, fee_payer pays tx fee!
    let sol_plan = sweeper
        .plan_sweep(&SweepRequest {
            asset: sol.clone(),
            fee_asset: sol.clone(),
            sources: vec![SweepSource {
                address: captive_pk.to_base58(),
                derivation_path: "m/44'/501'/0'/7'".to_string(),
                balance: Decimal::from_str("0.5").unwrap(),
                utxos: Vec::new(),
            }],
            omnibus_address: omnibus_pk.to_base58(),
            fee_level: FeeLevel::Standard,
        })
        .await
        .unwrap()
        .expect("should produce native SOL sweep plan");

    assert_eq!(sol_plan.chain, ChainId::Solana);
    assert_eq!(sol_plan.asset_id, "SOL");
    assert_eq!(sol_plan.total_amount, Decimal::from_str("0.5").unwrap());
    assert!(sol_plan.needs_gas_funding.is_none());
    assert_eq!(sol_plan.source_addresses, vec![captive_pk.to_base58()]);

    let sol_unsigned = sol_plan.unsigned_tx.expect("must have unsigned tx");
    assert_eq!(
        sol_unsigned.derivation_paths,
        vec!["m/44'/501'/0'/0'", "m/44'/501'/0'/7'"]
    );

    let sol_msg = Message::deserialize(&sol_unsigned.unsigned_payload).unwrap();
    assert_eq!(sol_msg.recent_blockhash, bh_bytes);
    assert_eq!(sol_msg.header.num_required_signatures, 2);
    assert_eq!(sol_msg.signer_keys(), &[fee_payer_pk, captive_pk]);

    // End-to-end 2-signer Ed25519 signature check (signer #0 = fee_payer, signer #1 = captive)
    let sig0 = fee_payer_sk.sign(&sol_unsigned.unsigned_payload).to_bytes();
    let sig1 = captive_sk.sign(&sol_unsigned.unsigned_payload).to_bytes();
    let signed_sol =
        assemble_signed_transaction(&sol_unsigned.unsigned_payload, &[sig0, sig1]).unwrap();
    assert!(verify_signed_transaction(&signed_sol).is_ok());

    // 2. SPL USDC_SOL sponsored sweep: zero gas-funding hop needed!
    let spl_plan = sweeper
        .plan_sweep(&SweepRequest {
            asset: usdc.clone(),
            fee_asset: sol.clone(),
            sources: vec![SweepSource {
                address: captive_pk.to_base58(),
                derivation_path: "m/44'/501'/0'/7'".to_string(),
                balance: Decimal::from_str("125.5").unwrap(),
                utxos: Vec::new(),
            }],
            omnibus_address: omnibus_pk.to_base58(),
            fee_level: FeeLevel::Priority,
        })
        .await
        .unwrap()
        .expect("should produce SPL sweep plan");

    assert_eq!(spl_plan.asset_id, "USDC_SOL");
    assert_eq!(spl_plan.fee_asset_id, "SOL");
    assert_eq!(spl_plan.total_amount, Decimal::from_str("125.5").unwrap());
    assert!(spl_plan.needs_gas_funding.is_none());

    let spl_unsigned = spl_plan.unsigned_tx.expect("must have unsigned tx");
    assert_eq!(
        spl_unsigned.derivation_paths,
        vec!["m/44'/501'/0'/0'", "m/44'/501'/0'/7'"]
    );

    let spl_msg = Message::deserialize(&spl_unsigned.unsigned_payload).unwrap();
    assert_eq!(spl_msg.header.num_required_signatures, 2);
    assert_eq!(spl_msg.header.num_readonly_signed_accounts, 1); // captive authority is readonly signer
    assert_eq!(spl_msg.signer_keys(), &[fee_payer_pk, captive_pk]);

    // Verify 2-signer Ed25519 signature over SPL sweep message
    let spl_sig0 = fee_payer_sk.sign(&spl_unsigned.unsigned_payload).to_bytes();
    let spl_sig1 = captive_sk.sign(&spl_unsigned.unsigned_payload).to_bytes();
    let signed_spl =
        assemble_signed_transaction(&spl_unsigned.unsigned_payload, &[spl_sig0, spl_sig1]).unwrap();
    assert!(verify_signed_transaction(&signed_spl).is_ok());

    // 3. Respects `min_sweep` and optional `rent_exempt_reserve_lamports`
    let below_min = sweeper
        .plan_sweep(&SweepRequest {
            asset: sol.clone(),
            fee_asset: sol.clone(),
            sources: vec![SweepSource {
                address: captive_pk.to_base58(),
                derivation_path: "m/44'/501'/0'/7'".to_string(),
                balance: Decimal::from_str("0.05").unwrap(), // < 0.1 min_sweep
                utxos: Vec::new(),
            }],
            omnibus_address: omnibus_pk.to_base58(),
            fee_level: FeeLevel::Standard,
        })
        .await
        .unwrap();
    assert!(below_min.is_none());

    let rent_reserve_sweeper = SolanaSweeper::new(
        adapter,
        SolanaSweeperConfig::new(fee_payer_pk.to_base58(), "m/44'/501'/0'/0'")
            .with_rent_exempt_reserve_lamports(890_880),
    )
    .unwrap();

    // Balance 0.1005 SOL - 0.00089088 SOL reserve = 0.09960912 SOL < 0.1 SOL min_sweep -> None
    let below_after_rent = rent_reserve_sweeper
        .plan_sweep(&SweepRequest {
            asset: sol.clone(),
            fee_asset: sol.clone(),
            sources: vec![SweepSource {
                address: captive_pk.to_base58(),
                derivation_path: "m/44'/501'/0'/7'".to_string(),
                balance: Decimal::from_str("0.1005").unwrap(),
                utxos: Vec::new(),
            }],
            omnibus_address: omnibus_pk.to_base58(),
            fee_level: FeeLevel::Standard,
        })
        .await
        .unwrap();
    assert!(below_after_rent.is_none());

    // Balance 0.5 SOL - 0.00089088 SOL reserve = 0.49910912 SOL swept
    let with_rent = rent_reserve_sweeper
        .plan_sweep(&SweepRequest {
            asset: sol.clone(),
            fee_asset: sol,
            sources: vec![SweepSource {
                address: captive_pk.to_base58(),
                derivation_path: "m/44'/501'/0'/7'".to_string(),
                balance: Decimal::from_str("0.5").unwrap(),
                utxos: Vec::new(),
            }],
            omnibus_address: omnibus_pk.to_base58(),
            fee_level: FeeLevel::Standard,
        })
        .await
        .unwrap()
        .expect("should sweep balance minus rent-exempt reserve");
    assert_eq!(
        with_rent.total_amount,
        Decimal::from_str("0.49910912").unwrap()
    );
}

#[tokio::test]
async fn sweeper_multi_source_aligns_derivation_paths_with_canonical_signer_order() {
    let server = MockServer::start().await;
    let adapter =
        Arc::new(SolanaAdapter::from_rpc_url(server.uri(), NetworkMode::Mainnet).unwrap());
    let (sol, _) = mainnet_sol_assets();
    let (fee_payer_sk, fee_payer_pk) = test_keypair(60);
    let (src_a_sk, src_a_pk) = test_keypair(61);
    let (src_b_sk, src_b_pk) = test_keypair(62);
    let (_omnibus_sk, omnibus_pk) = test_keypair(63);
    let (_, bh_str) = sample_blockhash();

    Mock::given(method("POST"))
        .and(body_partial_json(json!({ "method": "getLatestBlockhash" })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "context": { "slot": 400 },
                "value": { "blockhash": bh_str, "lastValidBlockHeight": 550 }
            }
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(body_partial_json(
            json!({ "method": "getRecentPrioritizationFees" }),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "result": []
        })))
        .mount(&server)
        .await;

    let sweeper = SolanaSweeper::new(
        adapter,
        SolanaSweeperConfig::new(fee_payer_pk.to_base58(), "m/44'/501'/0'/0'"),
    )
    .unwrap();

    let plan = sweeper
        .plan_sweep(&SweepRequest {
            asset: sol.clone(),
            fee_asset: sol,
            sources: vec![
                SweepSource {
                    address: src_a_pk.to_base58(),
                    derivation_path: "m/44'/501'/0'/1'".to_string(),
                    balance: Decimal::from_str("0.25").unwrap(),
                    utxos: Vec::new(),
                },
                SweepSource {
                    address: src_b_pk.to_base58(),
                    derivation_path: "m/44'/501'/0'/2'".to_string(),
                    balance: Decimal::from_str("0.75").unwrap(),
                    utxos: Vec::new(),
                },
            ],
            omnibus_address: omnibus_pk.to_base58(),
            fee_level: FeeLevel::Standard,
        })
        .await
        .unwrap()
        .expect("should build multi-source sweep plan");

    assert_eq!(plan.total_amount, Decimal::from(1));
    assert!(plan.needs_gas_funding.is_none());

    let unsigned = plan.unsigned_tx.unwrap();
    let msg = Message::deserialize(&unsigned.unsigned_payload).unwrap();
    assert_eq!(msg.header.num_required_signatures, 3);
    assert_eq!(unsigned.derivation_paths.len(), 3);
    assert_eq!(unsigned.derivation_paths[0], "m/44'/501'/0'/0'");

    // Sign each slot according to `unsigned.derivation_paths` (as `sigward-signer` does!)
    let sigs: Vec<[u8; 64]> = unsigned
        .derivation_paths
        .iter()
        .map(|path| match path.as_str() {
            "m/44'/501'/0'/0'" => fee_payer_sk.sign(&unsigned.unsigned_payload).to_bytes(),
            "m/44'/501'/0'/1'" => src_a_sk.sign(&unsigned.unsigned_payload).to_bytes(),
            "m/44'/501'/0'/2'" => src_b_sk.sign(&unsigned.unsigned_payload).to_bytes(),
            other => panic!("unexpected path {other}"),
        })
        .collect();

    let raw_tx = assemble_signed_transaction(&unsigned.unsigned_payload, &sigs).unwrap();
    assert!(verify_signed_transaction(&raw_tx).is_ok());
}

#[tokio::test]
async fn adapter_build_unsigned_tx_fetches_rpc_blockhash_and_supports_create_dest_ata() {
    let server = MockServer::start().await;
    let adapter = SolanaAdapter::from_rpc_url(server.uri(), NetworkMode::Mainnet).unwrap();
    let (_sol, usdc) = mainnet_sol_assets();
    let (payer_sk, payer_pk) = test_keypair(70);
    let (from_sk, from_pk) = test_keypair(71);
    let (_to_sk, to_pk) = test_keypair(72);
    let (bh_bytes, bh_str) = sample_blockhash();

    Mock::given(method("POST"))
        .and(body_partial_json(json!({ "method": "getLatestBlockhash" })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "context": { "slot": 500 },
                "value": { "blockhash": bh_str, "lastValidBlockHeight": 650 }
            }
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(body_partial_json(
            json!({ "method": "getRecentPrioritizationFees" }),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "result": [
                { "slot": 499, "prioritizationFee": 2000 },
                { "slot": 500, "prioritizationFee": 8000 }
            ]
        })))
        .mount(&server)
        .await;

    let req = BuildTxRequest {
        asset: usdc,
        from_address: from_pk.to_base58(),
        from_derivation_path: "m/44'/501'/0'/5'".to_string(),
        to_address: to_pk.to_base58(),
        memo_tag: None,
        amount: Decimal::from_str("10.25").unwrap(),
        fee_level: FeeLevel::Priority,
        nonce: None,
        utxos: Vec::new(),
        change_address: None,
        metadata: json!({
            "fee_payer_address": payer_pk.to_base58(),
            "fee_payer_derivation_path": "m/44'/501'/0'/0'",
            "create_dest_ata": true
        }),
    };

    let unsigned = adapter.build_unsigned_tx(&req).await.unwrap();
    assert_eq!(
        unsigned.derivation_paths,
        vec!["m/44'/501'/0'/0'", "m/44'/501'/0'/5'"]
    );

    let msg = Message::deserialize(&unsigned.unsigned_payload).unwrap();
    assert_eq!(msg.recent_blockhash, bh_bytes);
    assert_eq!(msg.signer_keys(), &[payer_pk, from_pk]);
    // SetComputeUnitLimit + SetComputeUnitPrice + CreateIdempotent ATA + TransferChecked
    assert_eq!(msg.instructions.len(), 4);
    assert!(msg.account_keys.contains(&associated_token_program_id()));
    assert!(msg.account_keys.contains(&SYSTEM_PROGRAM_ID));
    assert!(msg.account_keys.contains(&spl_token_program_id()));

    let sig0 = payer_sk.sign(&unsigned.unsigned_payload).to_bytes();
    let sig1 = from_sk.sign(&unsigned.unsigned_payload).to_bytes();
    let raw_tx = assemble_signed_transaction(&unsigned.unsigned_payload, &[sig0, sig1]).unwrap();
    assert!(verify_signed_transaction(&raw_tx).is_ok());
}

#[tokio::test]
async fn adapter_rejects_invalid_addresses_wrong_chain_and_malformed_broadcast() {
    let adapter = SolanaAdapter::from_rpc_url("http://127.0.0.1:1", NetworkMode::Mainnet).unwrap();
    let registry = AssetRegistry::mainnet_preset().unwrap();
    let eth = registry.get_required("ETH").unwrap().clone();
    let sol = registry.get_required("SOL").unwrap().clone();
    let (_sk, pk) = test_keypair(80);
    let (_, bh_str) = sample_blockhash();

    // Wrong chain rejected
    assert!(adapter.get_balance(&pk.to_base58(), &eth).await.is_err());

    // Invalid address rejected
    assert!(adapter
        .get_balance("not-a-solana-addr", &sol)
        .await
        .is_err());

    // Zero amount rejected
    let zero_req = BuildTxRequest {
        asset: sol,
        from_address: pk.to_base58(),
        from_derivation_path: "m/44'/501'/0'/0'".to_string(),
        to_address: pk.to_base58(),
        memo_tag: None,
        amount: Decimal::ZERO,
        fee_level: FeeLevel::Standard,
        nonce: None,
        utxos: Vec::new(),
        change_address: None,
        metadata: json!({ "recent_blockhash": bh_str }),
    };
    assert!(adapter.build_unsigned_tx(&zero_req).await.is_err());

    // Malformed signed payload rejected before RPC
    assert!(adapter
        .broadcast_tx(&SignedTx {
            chain: ChainId::Solana,
            signed_payload: vec![1, 2, 3],
            tx_hash: None,
            metadata: json!({}),
        })
        .await
        .is_err());

    // Empty fee sample fallback tiers are monotonically ordered
    let fallback = compute_priority_fee_tiers(Vec::new());
    assert!(fallback.economy <= fallback.standard && fallback.standard <= fallback.priority);
}
