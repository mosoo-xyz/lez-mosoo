//! Cryptographic key derivation, destination binding, dual-nullifier separation,
//! and wallet-signature seed recovery (RFP-022).
//!
//! Uses direct RFC-2104 HMAC (`SHA-256` / `SHA-512`) and RFC-5869 HKDF-SHA256 over
//! audited `sha2` primitives so the zkVM guest and host share identical behavior without
//! external KDF dependencies.

use alloy_primitives::{keccak256, U256};
use sha2::{Digest, Sha256, Sha512};

use crate::error::MosooError;

/// Domain tag for HKDF destination binding (`salt`).
pub const DESTINATION_DOMAIN: &[u8] = b"mosoo_destination_v1";

/// Domain tag for L1 refund destination commitment.
pub const DESTINATION_COMMIT_DOMAIN: &[u8] = b"mosoo_dest_commit_v1:";

/// Domain separation tag for the LEZ public burn spend nullifier.
pub const LEZ_SPEND_NULLIFIER_DOMAIN: &[u8] = b"mosoo_lez_spend_v1";

/// Domain separation tag for the L1 EVM settlement nullifier.
pub const EVM_SETTLE_NULLIFIER_DOMAIN: &[u8] = b"mosoo_evm_settle_v1";

/// Domain tag for HMAC-SHA512 wallet recovery derivation.
pub const RECOVERY_MESSAGE_DOMAIN: &[u8] = b"mosoo_recovery_v1";

/// `keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)")`.
pub const EIP712_DOMAIN_TYPEHASH: [u8; 32] = [
    0x8b, 0x73, 0xc3, 0xc6, 0x9b, 0xb8, 0xfe, 0x3d, 0x51, 0x2e, 0xcc, 0x4c, 0xf7, 0x59, 0xcc, 0x79,
    0x23, 0x9f, 0x7b, 0x17, 0x9b, 0x0f, 0xfa, 0xca, 0xa9, 0xa7, 0x5d, 0x52, 0x2b, 0x39, 0x40, 0x0f,
];

/// secp256k1 curve group order `n`.
pub const SECP256K1_ORDER_BE: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];

/// Maximum canonical EIP-2 low-`s` value (`SECP256K1_ORDER_BE / 2`).
pub const SECP256K1_HALF_ORDER_BE: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0x5d, 0x57, 0x6e, 0x73, 0x57, 0xa4, 0x50, 0x1d, 0xdf, 0xe9, 0x2f, 0x46, 0x68, 0x1b, 0x20, 0xa0,
];

/// Computes RFC-2104 HMAC-SHA256.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut k_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let hashed: [u8; 32] = Sha256::digest(key).into();
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut i_pad = [0x36u8; BLOCK_SIZE];
    let mut o_pad = [0x5cu8; BLOCK_SIZE];
    for idx in 0..BLOCK_SIZE {
        i_pad[idx] ^= k_block[idx];
        o_pad[idx] ^= k_block[idx];
    }

    let mut inner = Sha256::new();
    inner.update(i_pad);
    inner.update(data);
    let inner_hash: [u8; 32] = inner.finalize().into();

    let mut outer = Sha256::new();
    outer.update(o_pad);
    outer.update(inner_hash);
    outer.finalize().into()
}

/// Computes RFC-2104 HMAC-SHA512.
pub fn hmac_sha512(key: &[u8], data: &[u8]) -> [u8; 64] {
    const BLOCK_SIZE: usize = 128;
    let mut k_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let hashed: [u8; 64] = Sha512::digest(key).into();
        k_block[..64].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut i_pad = [0x36u8; BLOCK_SIZE];
    let mut o_pad = [0x5cu8; BLOCK_SIZE];
    for idx in 0..BLOCK_SIZE {
        i_pad[idx] ^= k_block[idx];
        o_pad[idx] ^= k_block[idx];
    }

    let mut inner = Sha512::new();
    inner.update(i_pad);
    inner.update(data);
    let inner_hash: [u8; 64] = inner.finalize().into();

    let mut outer = Sha512::new();
    outer.update(o_pad);
    outer.update(inner_hash);
    outer.finalize().into()
}

/// RFC-5869 HKDF-Extract using HMAC-SHA256.
pub fn hkdf_sha256_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let actual_salt = if salt.is_empty() {
        &[0u8; 32][..]
    } else {
        salt
    };
    hmac_sha256(actual_salt, ikm)
}

/// RFC-5869 HKDF-Expand using HMAC-SHA256 (supports up to `255 * 32 = 8160` output bytes).
pub fn hkdf_sha256_expand(
    prk: &[u8; 32],
    info: &[u8],
    out_len: usize,
) -> Result<Vec<u8>, MosooError> {
    if out_len > 255 * 32 {
        return Err(MosooError::Serialization(
            "HKDF-SHA256 output length exceeds 8160 bytes".into(),
        ));
    }
    if out_len == 0 {
        return Ok(Vec::new());
    }

    let mut okm = Vec::with_capacity(out_len);
    let mut prev: Vec<u8> = Vec::new();
    let mut counter = 1u8;

    while okm.len() < out_len {
        let mut msg = Vec::with_capacity(prev.len() + info.len() + 1);
        msg.extend_from_slice(&prev);
        msg.extend_from_slice(info);
        msg.push(counter);
        let block = hmac_sha256(prk, &msg);
        let take = (out_len - okm.len()).min(32);
        okm.extend_from_slice(&block[..take]);
        prev = block.to_vec();
        counter = counter.saturating_add(1);
    }

    Ok(okm)
}

/// Single-shot RFC-5869 HKDF-SHA256.
pub fn hkdf_sha256(
    salt: &[u8],
    ikm: &[u8],
    info: &[u8],
    out_len: usize,
) -> Result<Vec<u8>, MosooError> {
    let prk = hkdf_sha256_extract(salt, ikm);
    hkdf_sha256_expand(&prk, info, out_len)
}

/// Derives a domain-separated 32-byte destination secret bound to `(chain_id, bridge_instance)`.
/// Rejects an all-zero input secret.
pub fn derive_destination_secret(
    secret: &[u8; 32],
    chain_id: u64,
    bridge_instance: &[u8; 32],
) -> Result<[u8; 32], MosooError> {
    if secret.iter().all(|&b| b == 0) {
        return Err(MosooError::InvalidBootstrap(
            "destination binding rejects zero secret".into(),
        ));
    }
    if bridge_instance.iter().all(|&b| b == 0) {
        return Err(MosooError::InvalidBootstrap(
            "destination binding rejects zero bridge_instance".into(),
        ));
    }

    let mut info = Vec::with_capacity(40);
    info.extend_from_slice(&chain_id.to_le_bytes());
    info.extend_from_slice(bridge_instance);

    let okm = hkdf_sha256(DESTINATION_DOMAIN, secret, &info, 32)?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&okm);
    Ok(out)
}

/// Derives a canonical non-zero scalar strictly below `order_be` using HKDF rejection sampling.
/// Prevents modulo bias when generating secp256k1 or alternate field scalars from deposit secrets.
pub fn derive_non_zero_scalar_be(
    secret: &[u8; 32],
    chain_id: u64,
    bridge_instance: &[u8; 32],
    order_be: &[u8; 32],
) -> Result<[u8; 32], MosooError> {
    if secret.iter().all(|&b| b == 0) {
        return Err(MosooError::InvalidBootstrap(
            "scalar derivation rejects zero secret".into(),
        ));
    }
    if order_be.iter().all(|&b| b == 0) {
        return Err(MosooError::InvalidBootstrap(
            "curve order must be non-zero".into(),
        ));
    }

    let prk = hkdf_sha256_extract(DESTINATION_DOMAIN, secret);
    let mut base_info = [0u8; 44];
    base_info[0..8].copy_from_slice(&chain_id.to_le_bytes());
    base_info[8..40].copy_from_slice(bridge_instance);

    for attempt in 0u32..256u32 {
        base_info[40..44].copy_from_slice(&attempt.to_le_bytes());
        let okm = hkdf_sha256_expand(&prk, &base_info, 32)?;
        let candidate_non_zero = okm.iter().any(|&b| b != 0);
        if candidate_non_zero && okm.as_slice() < order_be.as_slice() {
            let mut out = [0u8; 32];
            out.copy_from_slice(&okm);
            return Ok(out);
        }
    }

    Err(MosooError::Internal(
        "scalar rejection sampling exhausted attempts".into(),
    ))
}

/// Derives an unlinkable public L1 refund-destination commitment without exposing `secret`.
pub fn derive_destination_commitment(
    chain_id: u64,
    bridge_instance: &[u8; 32],
    refund_destination: &[u8; 20],
    secret: &[u8; 32],
) -> Result<[u8; 32], MosooError> {
    if secret.iter().all(|&b| b == 0) || refund_destination.iter().all(|&b| b == 0) {
        return Err(MosooError::InvalidBootstrap(
            "destination commitment requires non-zero refund address and secret".into(),
        ));
    }
    let mut hasher = Sha256::new();
    hasher.update(DESTINATION_COMMIT_DOMAIN);
    hasher.update(chain_id.to_le_bytes());
    hasher.update(bridge_instance);
    hasher.update(refund_destination);
    hasher.update(secret);
    Ok(hasher.finalize().into())
}

/// Derives the LEZ-visible spend nullifier from `burn_nullifier_secret`.
/// Domain separated from [`derive_evm_settlement_nullifier`] to block cross-chain linkage.
pub fn derive_lez_spend_nullifier(
    burn_nullifier_secret: &[u8; 32],
) -> Result<[u8; 32], MosooError> {
    if burn_nullifier_secret.iter().all(|&b| b == 0) {
        return Err(MosooError::InvalidBootstrap(
            "LEZ spend nullifier rejects zero burn secret".into(),
        ));
    }
    let mut hasher = Sha256::new();
    hasher.update(LEZ_SPEND_NULLIFIER_DOMAIN);
    hasher.update(burn_nullifier_secret);
    Ok(hasher.finalize().into())
}

/// Derives the L1 EVM settlement nullifier revealed only inside the outbound ZK proof journal.
pub fn derive_evm_settlement_nullifier(
    burn_nullifier_secret: &[u8; 32],
) -> Result<[u8; 32], MosooError> {
    if burn_nullifier_secret.iter().all(|&b| b == 0) {
        return Err(MosooError::InvalidBootstrap(
            "EVM settlement nullifier rejects zero burn secret".into(),
        ));
    }
    let mut hasher = Sha256::new();
    hasher.update(EVM_SETTLE_NULLIFIER_DOMAIN);
    hasher.update(burn_nullifier_secret);
    Ok(hasher.finalize().into())
}

/// Computes canonical EIP-712 domain separator for `"MosooBridge"` version `"1"`.
pub fn recovery_domain_separator(chain_id: u64, verifying_contract: &[u8; 20]) -> [u8; 32] {
    let name_hash = keccak256(b"MosooBridge");
    let version_hash = keccak256(b"1");
    let mut encoded = Vec::with_capacity(160);
    encoded.extend_from_slice(&EIP712_DOMAIN_TYPEHASH);
    encoded.extend_from_slice(name_hash.as_slice());
    encoded.extend_from_slice(version_hash.as_slice());
    encoded.extend_from_slice(&U256::from(chain_id).to_be_bytes::<32>());
    encoded.extend_from_slice(&[0u8; 12]);
    encoded.extend_from_slice(verifying_contract);
    keccak256(&encoded).0
}

/// Computes canonical EIP-712 structured digest for deterministic recovery signing across wallets.
pub fn recovery_eip712_digest(
    chain_id: u64,
    verifying_contract: &[u8; 20],
    leaf_index: u64,
) -> [u8; 32] {
    let typehash = keccak256(
        b"MosooRecovery(string schema,uint256 chainId,address verifyingContract,uint64 leafIndex)",
    );
    let schema_hash = keccak256(RECOVERY_MESSAGE_DOMAIN);

    let mut struct_enc = Vec::with_capacity(160);
    struct_enc.extend_from_slice(typehash.as_slice());
    struct_enc.extend_from_slice(schema_hash.as_slice());
    struct_enc.extend_from_slice(&U256::from(chain_id).to_be_bytes::<32>());
    struct_enc.extend_from_slice(&[0u8; 12]);
    struct_enc.extend_from_slice(verifying_contract);
    struct_enc.extend_from_slice(&[0u8; 24]);
    struct_enc.extend_from_slice(&leaf_index.to_be_bytes());
    let struct_hash = keccak256(&struct_enc);

    let domain_sep = recovery_domain_separator(chain_id, verifying_contract);
    let mut digest_input = Vec::with_capacity(66);
    digest_input.extend_from_slice(b"\x19\x01");
    digest_input.extend_from_slice(&domain_sep);
    digest_input.extend_from_slice(struct_hash.as_slice());
    keccak256(&digest_input).0
}

/// Normalizes a 65-byte secp256k1 `[r(32), s(32), v(1)]` signature to `v in {27, 28}`,
/// rejecting non-zero failures and high-`s` malleable forms (`s > SECP256K1_HALF_ORDER_BE`).
pub fn normalize_recovery_signature(sig: &[u8; 65]) -> Result<[u8; 65], MosooError> {
    let r = &sig[0..32];
    let s = &sig[32..64];
    let raw_v = sig[64];

    if r.iter().all(|&b| b == 0) || r >= &SECP256K1_ORDER_BE[..] {
        return Err(MosooError::InvalidSignature);
    }
    if s.iter().all(|&b| b == 0) || s > &SECP256K1_HALF_ORDER_BE[..] {
        return Err(MosooError::InvalidSignature);
    }
    let norm_v = match raw_v {
        0 | 27 => 27u8,
        1 | 28 => 28u8,
        _ => return Err(MosooError::InvalidSignature),
    };

    let mut out = *sig;
    out[64] = norm_v;
    Ok(out)
}

/// Deterministically derives `(secret, nullifier_secret)` from a normalized 65-byte wallet signature
/// via `HMAC-SHA512(normalized_sig, "mosoo_recovery_v1" || chain_id_le8 || verifying_contract || leaf_index_le8)`.
pub fn derive_recovery_secrets(
    wallet_sig: &[u8; 65],
    chain_id: u64,
    verifying_contract: &[u8; 20],
    leaf_index: u64,
) -> Result<([u8; 32], [u8; 32]), MosooError> {
    if verifying_contract.iter().all(|&b| b == 0) {
        return Err(MosooError::InvalidBootstrap(
            "recovery requires non-zero verifying contract".into(),
        ));
    }
    let normalized = normalize_recovery_signature(wallet_sig)?;

    let mut msg = Vec::with_capacity(RECOVERY_MESSAGE_DOMAIN.len() + 8 + 20 + 8);
    msg.extend_from_slice(RECOVERY_MESSAGE_DOMAIN);
    msg.extend_from_slice(&chain_id.to_le_bytes());
    msg.extend_from_slice(verifying_contract);
    msg.extend_from_slice(&leaf_index.to_le_bytes());

    let digest = hmac_sha512(&normalized, &msg);
    let mut secret = [0u8; 32];
    let mut nullifier_secret = [0u8; 32];
    secret.copy_from_slice(&digest[0..32]);
    nullifier_secret.copy_from_slice(&digest[32..64]);
    Ok((secret, nullifier_secret))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc4231_hmac_vectors_match() {
        // Test Case 1: key = 0x0b * 20, data = "Hi There"
        let key = [0x0bu8; 20];
        let data = b"Hi There";
        let mac256 = hmac_sha256(&key, data);
        assert_eq!(
            hex::encode(mac256),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        let mac512 = hmac_sha512(&key, data);
        assert_eq!(
            hex::encode(mac512),
            "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854"
        );
    }

    #[test]
    fn rfc5869_hkdf_sha256_case1_matches() {
        let ikm = [0x0bu8; 22];
        let salt = hex::decode("000102030405060708090a0b0c").unwrap();
        let info = hex::decode("f0f1f2f3f4f5f6f7f8f9").unwrap();
        let okm = hkdf_sha256(&salt, &ikm, &info, 42).unwrap();
        assert_eq!(
            hex::encode(okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
    }

    #[test]
    fn destination_binding_and_dual_nullifier_isolation() {
        let secret = [0x42u8; 32];
        let burn_secret = [0x77u8; 32];
        let inst_a = [0x11u8; 32];
        let inst_b = [0x22u8; 32];

        let d_a = derive_destination_secret(&secret, 11_155_111, &inst_a).unwrap();
        let d_b = derive_destination_secret(&secret, 11_155_111, &inst_b).unwrap();
        let d_chain = derive_destination_secret(&secret, 1, &inst_a).unwrap();
        assert_ne!(d_a, d_b);
        assert_ne!(d_a, d_chain);

        let s =
            derive_non_zero_scalar_be(&secret, 11_155_111, &inst_a, &SECP256K1_ORDER_BE).unwrap();
        assert!(s.as_slice() < SECP256K1_ORDER_BE.as_slice());
        assert!(s.iter().any(|&b| b != 0));

        let lez_nul = derive_lez_spend_nullifier(&burn_secret).unwrap();
        let evm_nul = derive_evm_settlement_nullifier(&burn_secret).unwrap();
        assert_ne!(lez_nul, evm_nul);

        assert!(derive_destination_secret(&[0u8; 32], 1, &inst_a).is_err());
        assert!(derive_lez_spend_nullifier(&[0u8; 32]).is_err());
        assert!(derive_evm_settlement_nullifier(&[0u8; 32]).is_err());
    }

    #[test]
    fn recovery_signature_normalization_and_deterministic_secrets() {
        let contract = [0xab; 20];
        let mut sig_v0 = [0u8; 65];
        sig_v0[0..32].copy_from_slice(&[0x12u8; 32]);
        sig_v0[32..64].copy_from_slice(&[0x34u8; 32]);
        sig_v0[64] = 0;

        let mut sig_v27 = sig_v0;
        sig_v27[64] = 27;

        let (s1, n1) = derive_recovery_secrets(&sig_v0, 11_155_111, &contract, 7).unwrap();
        let (s2, n2) = derive_recovery_secrets(&sig_v27, 11_155_111, &contract, 7).unwrap();
        assert_eq!(s1, s2);
        assert_eq!(n1, n2);
        assert_ne!(s1, n1);

        let (s_other_leaf, _) =
            derive_recovery_secrets(&sig_v27, 11_155_111, &contract, 8).unwrap();
        assert_ne!(s1, s_other_leaf);

        // High-s malleable signature rejected.
        let mut high_s = sig_v27;
        high_s[32..64].copy_from_slice(&SECP256K1_ORDER_BE);
        assert!(derive_recovery_secrets(&high_s, 11_155_111, &contract, 7).is_err());

        // Invalid recovery id rejected.
        let mut bad_v = sig_v27;
        bad_v[64] = 29;
        assert!(derive_recovery_secrets(&bad_v, 11_155_111, &contract, 7).is_err());
    }

    #[test]
    fn destination_golden_vectors_match_implemented_derivation() {
        let raw = include_str!("../../vectors/destination_golden.json");
        let parsed: serde_json::Value = serde_json::from_str(raw).unwrap();
        let pos = parsed.get("positive").unwrap();

        let secret: [u8; 32] = hex::decode(pos["secret_hex"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let burn_secret: [u8; 32] = hex::decode(pos["burn_secret_hex"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let instance: [u8; 32] = hex::decode(pos["bridge_instance_hex"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let locker: [u8; 20] = hex::decode(pos["verifying_contract_hex"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let sig_bytes: [u8; 65] = hex::decode(pos["wallet_sig_hex"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let chain_id = pos["chain_id"].as_u64().unwrap();
        let leaf_index = pos["leaf_index"].as_u64().unwrap();

        assert_eq!(
            hex::encode(derive_destination_secret(&secret, chain_id, &instance).unwrap()),
            pos["expected_destination_secret_hex"].as_str().unwrap()
        );
        assert_eq!(
            hex::encode(derive_lez_spend_nullifier(&burn_secret).unwrap()),
            pos["expected_lez_spend_nullifier_hex"].as_str().unwrap()
        );
        assert_eq!(
            hex::encode(derive_evm_settlement_nullifier(&burn_secret).unwrap()),
            pos["expected_evm_settlement_nullifier_hex"]
                .as_str()
                .unwrap()
        );
        let (rec_sec, rec_nul) =
            derive_recovery_secrets(&sig_bytes, chain_id, &locker, leaf_index).unwrap();
        assert_eq!(
            hex::encode(rec_sec),
            pos["expected_recovery_secret_hex"].as_str().unwrap()
        );
        assert_eq!(
            hex::encode(rec_nul),
            pos["expected_recovery_nullifier_secret_hex"]
                .as_str()
                .unwrap()
        );

        let refund: [u8; 20] = hex::decode(pos["refund_destination_hex"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        assert_eq!(
            hex::encode(
                derive_destination_commitment(chain_id, &instance, &refund, &secret).unwrap()
            ),
            pos["expected_destination_commitment_hex"].as_str().unwrap()
        );
        assert_eq!(
            hex::encode(
                derive_non_zero_scalar_be(&secret, chain_id, &instance, &SECP256K1_ORDER_BE)
                    .unwrap()
            ),
            pos["expected_non_zero_scalar_be_hex"].as_str().unwrap()
        );

        // Domain-separated EIP-712 digests differ across chains and leaf indices.
        assert_ne!(
            recovery_eip712_digest(chain_id, &locker, leaf_index),
            recovery_eip712_digest(chain_id, &locker, leaf_index + 1)
        );
        assert_ne!(
            recovery_eip712_digest(chain_id, &locker, leaf_index),
            recovery_eip712_digest(1, &locker, leaf_index)
        );

        // Negative tamper vectors must fail closed.
        let neg = parsed.get("negative").unwrap();
        let zero_secret: [u8; 32] = hex::decode(neg["zero_secret_hex"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let zero_instance: [u8; 32] = hex::decode(neg["zero_instance_hex"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let zero_contract: [u8; 20] = hex::decode(neg["zero_contract_hex"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let high_s_sig: [u8; 65] = hex::decode(neg["high_s_sig_hex"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let invalid_v_sig: [u8; 65] = hex::decode(neg["invalid_v_sig_hex"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();

        assert!(derive_destination_secret(&zero_secret, chain_id, &instance).is_err());
        assert!(derive_destination_secret(&secret, chain_id, &zero_instance).is_err());
        assert!(derive_recovery_secrets(&sig_bytes, chain_id, &zero_contract, leaf_index).is_err());
        assert!(derive_recovery_secrets(&high_s_sig, chain_id, &locker, leaf_index).is_err());
        assert!(derive_recovery_secrets(&invalid_v_sig, chain_id, &locker, leaf_index).is_err());
    }
}
