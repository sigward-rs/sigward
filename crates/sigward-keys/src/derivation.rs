//! Deterministic BIP-39 / BIP-32 / BIP-44 / BIP-84 (secp256k1) and SLIP-0010 (Ed25519)
//! HD key derivation and address formatting for all 9 Sigward blockchains.

use std::fmt;

use base64::Engine;
use bech32::Hrp;
use bip39::{Language, Mnemonic};
use crc::{Crc, CRC_16_XMODEM};
use ed25519_dalek::SigningKey as Ed25519SigningKey;
use hmac::{Hmac, Mac};
use k256::elliptic_curve::ff::PrimeField;
use k256::{NonZeroScalar, Scalar, SecretKey as Secp256k1SecretKey};
use ripemd::Ripemd160;
use sha2::{Digest, Sha256, Sha512};
use sha3::Keccak256;
use sigward_models::{ChainId, KeyCurve, NetworkMode, SigwardError, SigwardResult};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::encryption::compute_seed_fingerprint;
use crate::slip0010::derive_ed25519_key;
use crate::{DerivationPath, MasterSeedBytes, PrivateKeyBytes, PublicKeyResult};

type HmacSha512 = Hmac<Sha512>;

const SECP256K1_BIP32_SEED_KEY: &[u8] = b"Bitcoin seed";
const HARDENED_OFFSET: u32 = 0x8000_0000;

/// Official TON Wallet v4r2 compiled TVM code cell representation hash (SHA-256).
pub const TON_WALLET_V4R2_CODE_HASH: [u8; 32] = [
    0xfe, 0xb5, 0xff, 0x68, 0x20, 0xe2, 0xff, 0x0d, 0x94, 0x83, 0xe7, 0xe0, 0xd6, 0x2c, 0x81, 0x7d,
    0x84, 0x67, 0x89, 0xfb, 0x4a, 0xe5, 0x80, 0xc8, 0x78, 0x86, 0x6d, 0x95, 0x9d, 0xab, 0xd5, 0xc0,
];
/// Official TON Wallet v4r2 compiled code cell depth.
pub const TON_WALLET_V4R2_CODE_DEPTH: u16 = 7;
/// Default TON Wallet v4r2 subwallet ID (`698983191` / `0x29a9a317`).
pub const TON_WALLET_V4R2_DEFAULT_SUBWALLET_ID: u32 = 698_983_191;

/// High-level BIP-39 master seed wrapper with strict `ZeroizeOnDrop` and redacted `Debug`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MasterSeed {
    seed: [u8; 64],
}

impl fmt::Debug for MasterSeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterSeed([REDACTED])")
    }
}

impl MasterSeed {
    /// Generates a new random 24-word BIP-39 mnemonic and its derived 64-byte seed.
    pub fn generate(passphrase: &str) -> SigwardResult<(Zeroizing<String>, Self)> {
        let mut entropy = Zeroizing::new([0u8; 32]);
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut *entropy);
        let mnemonic = Mnemonic::from_entropy_in(Language::English, &*entropy)
            .map_err(|e| SigwardError::KeyDerivation(format!("mnemonic generation failed: {e}")))?;
        let phrase = Zeroizing::new(mnemonic.to_string());
        let seed = Self::from_mnemonic(&mnemonic, passphrase);
        Ok((phrase, seed))
    }

    /// Parses an English BIP-39 mnemonic phrase and derives the 64-byte seed.
    pub fn from_phrase(phrase: &str, passphrase: &str) -> SigwardResult<Self> {
        let mnemonic = Mnemonic::parse_in_normalized(Language::English, phrase)
            .map_err(|e| SigwardError::KeyDerivation(format!("invalid BIP-39 mnemonic: {e}")))?;
        Ok(Self::from_mnemonic(&mnemonic, passphrase))
    }

    /// Derives a 64-byte seed from a parsed BIP-39 [`Mnemonic`].
    pub fn from_mnemonic(mnemonic: &Mnemonic, passphrase: &str) -> Self {
        let seed = mnemonic.to_seed(passphrase);
        Self { seed }
    }

    /// Constructs a [`MasterSeed`] from raw 64-byte seed material.
    pub fn from_bytes(bytes: &[u8]) -> SigwardResult<Self> {
        if bytes.len() != 64 {
            return Err(SigwardError::KeyDerivation(format!(
                "master seed must be exactly 64 bytes, got {}",
                bytes.len()
            )));
        }
        let mut seed = [0u8; 64];
        seed.copy_from_slice(bytes);
        Ok(Self { seed })
    }

    pub fn as_bytes(&self) -> &[u8; 64] {
        &self.seed
    }

    pub fn to_seed_bytes(&self) -> MasterSeedBytes {
        MasterSeedBytes::new(self.seed.to_vec())
    }

    pub fn fingerprint(&self) -> String {
        compute_seed_fingerprint(&self.seed)
    }
}

/// Derives a 32-byte secp256k1 private key via BIP-32, zeroizing every
/// intermediate private scalar and chain code on both success and error paths.
pub fn derive_secp256k1_key(seed: &[u8], path: &DerivationPath) -> SigwardResult<PrivateKeyBytes> {
    if seed.len() < 16 || seed.len() > 64 {
        return Err(SigwardError::KeyDerivation(format!(
            "BIP-32 seed length must be 16..=64 bytes, got {}",
            seed.len()
        )));
    }

    let mut mac = HmacSha512::new_from_slice(SECP256K1_BIP32_SEED_KEY)
        .map_err(|e| SigwardError::KeyDerivation(format!("HMAC init failed: {e}")))?;
    mac.update(seed);
    let mut digest = Zeroizing::new(mac.finalize().into_bytes());

    let mut key_bytes = Zeroizing::new([0u8; 32]);
    let mut chain_code = Zeroizing::new([0u8; 32]);
    key_bytes.copy_from_slice(&digest[..32]);
    chain_code.copy_from_slice(&digest[32..]);

    // Validate master key is a valid non-zero secp256k1 scalar (< n).
    let mut current_scalar = scalar_from_be_nonzero(&key_bytes)?;

    for segment in path.segments() {
        let mut data = Zeroizing::new([0u8; 37]);
        if segment.hardened {
            let idx = segment.index.checked_add(HARDENED_OFFSET).ok_or_else(|| {
                SigwardError::KeyDerivation("hardened index overflow".to_string())
            })?;
            data[0] = 0x00;
            data[1..33].copy_from_slice(&*key_bytes);
            data[33..37].copy_from_slice(&idx.to_be_bytes());
        } else {
            let secret = Secp256k1SecretKey::from_bytes((&*key_bytes).into())
                .map_err(|e| SigwardError::KeyDerivation(format!("secp256k1 key error: {e}")))?;
            let pubkey_compressed = secret.public_key().to_sec1_bytes();
            data[0..33].copy_from_slice(&pubkey_compressed);
            data[33..37].copy_from_slice(&segment.index.to_be_bytes());
        }

        let mut child_mac = HmacSha512::new_from_slice(&*chain_code)
            .map_err(|e| SigwardError::KeyDerivation(format!("HMAC child init failed: {e}")))?;
        child_mac.update(&*data);
        *digest = child_mac.finalize().into_bytes();

        let mut tweak_bytes = Zeroizing::new([0u8; 32]);
        tweak_bytes.copy_from_slice(&digest[..32]);
        let tweak = scalar_from_be_lt_order(&tweak_bytes)?;

        let sum = *current_scalar + tweak;
        let next_scalar =
            Option::<NonZeroScalar>::from(NonZeroScalar::new(sum)).ok_or_else(|| {
                SigwardError::KeyDerivation("BIP-32 derived zero child scalar".to_string())
            })?;

        let next_bytes = next_scalar.to_bytes();
        key_bytes.copy_from_slice(&next_bytes);
        chain_code.copy_from_slice(&digest[32..]);
        current_scalar = next_scalar;
    }

    Ok(PrivateKeyBytes::new(*key_bytes))
}

fn scalar_from_be_lt_order(bytes: &[u8; 32]) -> SigwardResult<Scalar> {
    let opt = Scalar::from_repr((*bytes).into());
    Option::<Scalar>::from(opt).ok_or_else(|| {
        SigwardError::KeyDerivation("BIP-32 scalar >= secp256k1 curve order".to_string())
    })
}

fn scalar_from_be_nonzero(bytes: &[u8; 32]) -> SigwardResult<NonZeroScalar> {
    let scalar = scalar_from_be_lt_order(bytes)?;
    Option::<NonZeroScalar>::from(NonZeroScalar::new(scalar))
        .ok_or_else(|| SigwardError::KeyDerivation("BIP-32 scalar is zero".to_string()))
}

// ---------------------------------------------------------------------------
// Chain-Specific Address Formatters (All 9 Chains)
// ---------------------------------------------------------------------------

fn hash160(data: &[u8]) -> [u8; 20] {
    let sha = Sha256::digest(data);
    let ripe = Ripemd160::digest(sha);
    let mut out = [0u8; 20];
    out.copy_from_slice(&ripe);
    out
}

/// Formats a Bitcoin P2WPKH Bech32 address (`bc1q...` mainnet, `tb1q...` testnet).
pub fn format_bitcoin_p2wpkh(
    compressed_pubkey: &[u8; 33],
    network: NetworkMode,
) -> SigwardResult<String> {
    let hrp_str = match network {
        NetworkMode::Mainnet => "bc",
        NetworkMode::Testnet => "tb",
    };
    let hrp = Hrp::parse(hrp_str)
        .map_err(|e| SigwardError::KeyDerivation(format!("invalid HRP {hrp_str}: {e}")))?;
    let program = hash160(compressed_pubkey);
    bech32::segwit::encode_v0(hrp, &program)
        .map_err(|e| SigwardError::KeyDerivation(format!("Bitcoin Bech32 encode failed: {e}")))
}

/// Formats a Litecoin P2WPKH Bech32 address (`ltc1q...` mainnet, `tltc1q...` testnet).
pub fn format_litecoin_p2wpkh(
    compressed_pubkey: &[u8; 33],
    network: NetworkMode,
) -> SigwardResult<String> {
    let hrp_str = match network {
        NetworkMode::Mainnet => "ltc",
        NetworkMode::Testnet => "tltc",
    };
    let hrp = Hrp::parse(hrp_str)
        .map_err(|e| SigwardError::KeyDerivation(format!("invalid HRP {hrp_str}: {e}")))?;
    let program = hash160(compressed_pubkey);
    bech32::segwit::encode_v0(hrp, &program)
        .map_err(|e| SigwardError::KeyDerivation(format!("Litecoin Bech32 encode failed: {e}")))
}

/// Formats a Dogecoin P2PKH Base58Check address (`0x1e` `D...` mainnet, `0x71` testnet).
pub fn format_dogecoin_p2pkh(compressed_pubkey: &[u8; 33], network: NetworkMode) -> String {
    let version = match network {
        NetworkMode::Mainnet => 0x1e,
        NetworkMode::Testnet => 0x71,
    };
    let h160 = hash160(compressed_pubkey);
    let mut payload = [0u8; 21];
    payload[0] = version;
    payload[1..21].copy_from_slice(&h160);
    bs58::encode(&payload).with_check().into_string()
}

/// Formats an EIP-55 checksummed EVM address (`0x...`) from the 64-byte
/// uncompressed secp256k1 public key (X || Y, without the `0x04` prefix).
pub fn format_evm_eip55(uncompressed_xy: &[u8; 64]) -> String {
    let digest = Keccak256::digest(uncompressed_xy);
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&digest[12..32]);
    eip55_checksum_encode(&addr)
}

/// Applies EIP-55 mixed-case checksumming to a 20-byte EVM address.
pub fn eip55_checksum_encode(addr: &[u8; 20]) -> String {
    let lower = hex::encode(addr);
    let hash = Keccak256::digest(lower.as_bytes());
    let mut out = String::with_capacity(42);
    out.push_str("0x");
    for (i, ch) in lower.chars().enumerate() {
        let nibble = if i % 2 == 0 {
            (hash[i / 2] >> 4) & 0x0f
        } else {
            hash[i / 2] & 0x0f
        };
        if ch.is_ascii_alphabetic() && nibble >= 8 {
            out.push(ch.to_ascii_uppercase());
        } else {
            out.push(ch);
        }
    }
    out
}

/// Formats a Tron Base58Check address (`0x41` prefix -> `T...`) from the 64-byte
/// uncompressed secp256k1 public key (X || Y).
pub fn format_tron_address(uncompressed_xy: &[u8; 64]) -> String {
    let digest = Keccak256::digest(uncompressed_xy);
    let mut payload = [0u8; 21];
    payload[0] = 0x41;
    payload[1..21].copy_from_slice(&digest[12..32]);
    bs58::encode(&payload).with_check().into_string()
}

/// Formats an XRPL classic address (`r...`) using the XRPL Base58Check alphabet
/// (`rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz`).
pub fn format_xrpl_address(compressed_pubkey: &[u8; 33]) -> String {
    let h160 = hash160(compressed_pubkey);
    let mut payload = [0u8; 21];
    payload[0] = 0x00;
    payload[1..21].copy_from_slice(&h160);
    bs58::encode(&payload)
        .with_alphabet(bs58::Alphabet::RIPPLE)
        .with_check()
        .into_string()
}

/// Formats a Solana address as Base58 of the 32-byte Ed25519 public key.
pub fn format_solana_address(ed25519_pubkey: &[u8; 32]) -> String {
    bs58::encode(ed25519_pubkey).into_string()
}

/// Computes the 32-byte TON Wallet v4r2 account ID (StateInit cell representation hash)
/// for the given 32-byte Ed25519 public key and `subwallet_id`.
pub fn ton_wallet_v4r2_account_id(ed25519_pubkey: &[u8; 32], subwallet_id: u32) -> [u8; 32] {
    // Data cell: seqno(32)=0 || subwallet_id(32) || pubkey(256) || plugins_dict(1)=0 -> 321 bits.
    // d1 = 0 refs, d2 = floor(321/8) + ceil(321/8) = 40 + 41 = 81 (0x51).
    let mut data_repr = [0u8; 2 + 41];
    data_repr[0] = 0x00;
    data_repr[1] = 0x51;
    // seqno = 0u32 at bytes 2..6
    data_repr[6..10].copy_from_slice(&subwallet_id.to_be_bytes());
    data_repr[10..42].copy_from_slice(ed25519_pubkey);
    // Final bit `0` + completion tag `1` + six `0` padding bits = 0b0100_0000 = 0x40.
    data_repr[42] = 0x40;
    let data_hash = Sha256::digest(data_repr);

    // StateInit cell: bits `00110` (split_depth=0, special=0, code=1, data=1, library=0)
    // padded with completion tag `100` -> 0b0011_0100 = 0x34.
    // d1 = 2 refs (0x02), d2 = floor(5/8) + ceil(5/8) = 0 + 1 = 0x01.
    // Ref 0: Wallet v4r2 code cell (depth = 7, hash = TON_WALLET_V4R2_CODE_HASH)
    // Ref 1: Data cell (depth = 0, hash = data_hash)
    let mut state_init_repr = [0u8; 2 + 1 + 2 + 2 + 32 + 32];
    state_init_repr[0] = 0x02;
    state_init_repr[1] = 0x01;
    state_init_repr[2] = 0x34;
    state_init_repr[3..5].copy_from_slice(&TON_WALLET_V4R2_CODE_DEPTH.to_be_bytes());
    state_init_repr[5..7].copy_from_slice(&0u16.to_be_bytes());
    state_init_repr[7..39].copy_from_slice(&TON_WALLET_V4R2_CODE_HASH);
    state_init_repr[39..71].copy_from_slice(&data_hash);

    let account_hash = Sha256::digest(state_init_repr);
    let mut out = [0u8; 32];
    out.copy_from_slice(&account_hash);
    out
}

/// Formats a TON Wallet v4r2 user-friendly address (Base64URL with CRC16-CCITT XMODEM).
///
/// Tag byte:
/// - Mainnet bounceable: `0x11` (`EQ...`), non-bounceable: `0x51` (`UQ...`)
/// - Testnet bounceable: `0x91` (`kQ...`), non-bounceable: `0xd1` (`0Q...`)
pub fn format_ton_wallet_v4r2_address(
    ed25519_pubkey: &[u8; 32],
    network: NetworkMode,
    bounceable: bool,
) -> String {
    let account_id =
        ton_wallet_v4r2_account_id(ed25519_pubkey, TON_WALLET_V4R2_DEFAULT_SUBWALLET_ID);
    let mut tag: u8 = if bounceable { 0x11 } else { 0x51 };
    if matches!(network, NetworkMode::Testnet) {
        tag |= 0x80;
    }

    let mut payload = [0u8; 36];
    payload[0] = tag;
    payload[1] = 0x00; // basechain workchain 0
    payload[2..34].copy_from_slice(&account_id);

    let crc = Crc::<u16>::new(&CRC_16_XMODEM).checksum(&payload[..34]);
    payload[34..36].copy_from_slice(&crc.to_be_bytes());

    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload)
}

// ---------------------------------------------------------------------------
// Unified 9-Chain HD Key Deriver
// ---------------------------------------------------------------------------

/// Deterministic HD key deriver supporting all 9 Sigward chains across
/// secp256k1 (BIP-32/44/84) and Ed25519 (SLIP-0010).
#[derive(Debug, Default, Clone, Copy)]
pub struct HdKeyDeriver;

impl HdKeyDeriver {
    pub fn new() -> Self {
        Self
    }

    /// Derives the raw 32-byte private key for `chain` at `path`.
    pub fn derive_private_key(
        &self,
        seed: &MasterSeedBytes,
        chain: ChainId,
        path: &DerivationPath,
    ) -> SigwardResult<PrivateKeyBytes> {
        match chain.curve() {
            KeyCurve::Secp256k1 => derive_secp256k1_key(seed.as_bytes(), path),
            KeyCurve::Ed25519 => derive_ed25519_key(seed.as_bytes(), path),
        }
    }

    /// Derives the public key and chain-formatted address for `(chain, network, path)`
    /// while zeroizing the temporary private key immediately on exit.
    pub fn derive_public_key(
        &self,
        seed: &MasterSeedBytes,
        chain: ChainId,
        network: NetworkMode,
        path: &DerivationPath,
    ) -> SigwardResult<PublicKeyResult> {
        let priv_key = self.derive_private_key(seed, chain, path)?;
        let curve = chain.curve();

        match curve {
            KeyCurve::Secp256k1 => {
                let secret =
                    Secp256k1SecretKey::from_bytes(priv_key.as_bytes().into()).map_err(|e| {
                        SigwardError::KeyDerivation(format!("secp256k1 secret error: {e}"))
                    })?;
                let pubkey = secret.public_key();

                let compressed_box = pubkey.to_sec1_bytes();
                let mut compressed = [0u8; 33];
                compressed.copy_from_slice(&compressed_box);

                let uncompressed_ep = k256::EncodedPoint::from(&pubkey);
                let uncompressed_bytes = uncompressed_ep.as_bytes();
                let mut uncompressed_xy = [0u8; 64];
                if uncompressed_bytes.len() == 65 {
                    uncompressed_xy.copy_from_slice(&uncompressed_bytes[1..65]);
                } else {
                    use k256::elliptic_curve::sec1::ToEncodedPoint;
                    let ep = pubkey.to_encoded_point(false);
                    uncompressed_xy.copy_from_slice(&ep.as_bytes()[1..65]);
                }

                let address = match chain {
                    ChainId::Bitcoin => format_bitcoin_p2wpkh(&compressed, network)?,
                    ChainId::Litecoin => format_litecoin_p2wpkh(&compressed, network)?,
                    ChainId::Dogecoin => format_dogecoin_p2pkh(&compressed, network),
                    ChainId::Ethereum | ChainId::Bsc => format_evm_eip55(&uncompressed_xy),
                    ChainId::Tron => format_tron_address(&uncompressed_xy),
                    ChainId::Xrpl => format_xrpl_address(&compressed),
                    ChainId::Solana | ChainId::Ton => unreachable!("Ed25519 curve"),
                };

                Ok(PublicKeyResult {
                    chain,
                    curve,
                    public_key: compressed.to_vec(),
                    address,
                    derivation_path: path.clone(),
                })
            }
            KeyCurve::Ed25519 => {
                let signing_key = Ed25519SigningKey::from_bytes(priv_key.as_bytes());
                let pubkey = signing_key.verifying_key().to_bytes();

                let address = match chain {
                    ChainId::Solana => format_solana_address(&pubkey),
                    ChainId::Ton => format_ton_wallet_v4r2_address(&pubkey, network, false),
                    _ => unreachable!("secp256k1 curve"),
                };

                Ok(PublicKeyResult {
                    chain,
                    curve,
                    public_key: pubkey.to_vec(),
                    address,
                    derivation_path: path.clone(),
                })
            }
        }
    }

    /// Convenience helper deriving the canonical path for `(chain, network, account_index, address_index)`.
    pub fn derive_for_account(
        &self,
        seed: &MasterSeedBytes,
        chain: ChainId,
        network: NetworkMode,
        account_index: u32,
        address_index: u32,
    ) -> SigwardResult<PublicKeyResult> {
        let path = DerivationPath::for_chain(chain, network, account_index, address_index);
        self.derive_public_key(seed, chain, network, &path)
    }
}
