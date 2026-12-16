use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use ml_dsa::signature::{Signer, Verifier};
use ml_dsa::{EncodedSignature, MlDsa65, Signature, SigningKey, VerifyingKey};
use ml_kem::kem::{Decapsulate, Encapsulate};
use ml_kem::{Ciphertext, MlKem768};
use rand_core::OsRng;
use sha3::Sha3_256;
use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey};

use crate::error::{CoreError, Result};
use crate::header::{
    FLAG_SIGNED_MLDSA65, MLKEM768_CT_LEN, PQENV_MAGIC, PQENV_VERSION, PqEnvHeader,
    SUITE_HYBRID_X25519_MLKEM768_AES256GCM, WRAPPED_DEK_LEN,
};
use crate::keys::{HybridKemKeyPair, HybridKemPublicKey, SecretBytes};
use crate::tenant::TenantContext;

/// Compact binary legacy header simulating brownfield RSA-2048 wrapped objects:
/// Magic `"LEGENV"` (6B) | AlgId (1B: 0x01=RSA2048-OAEP) | WrappedLen (2B BE) | WrappedDEK (256B) | PayloadDigest (32B)
pub const LEGACY_MAGIC: &[u8; 6] = b"LEGENV";
pub const LEGACY_ALG_RSA2048_OAEP: u8 = 0x01;

#[derive(Clone, Debug)]
pub struct LegacyHeader {
    pub alg_id: u8,
    pub wrapped_dek: Vec<u8>,
    pub payload_binding_digest: [u8; 32],
}

impl LegacyHeader {
    pub fn to_bytes(&self) -> Vec<u8> {
        let len = self.wrapped_dek.len() as u16;
        let mut buf = Vec::with_capacity(6 + 1 + 2 + self.wrapped_dek.len() + 32);
        buf.extend_from_slice(LEGACY_MAGIC);
        buf.push(self.alg_id);
        buf.extend_from_slice(&len.to_be_bytes());
        buf.extend_from_slice(&self.wrapped_dek);
        buf.extend_from_slice(&self.payload_binding_digest);
        buf
    }

    pub fn from_bytes(data: &[u8]) -> Result<Self> {
        if data.len() < 9 {
            return Err(CoreError::TruncatedHeader {
                expected: 9,
                actual: data.len(),
            });
        }
        if &data[0..6] != LEGACY_MAGIC {
            return Err(CoreError::InvalidMagic);
        }
        let alg_id = data[6];
        let wrapped_len = u16::from_be_bytes([data[7], data[8]]) as usize;
        let total = 9 + wrapped_len + 32;
        if data.len() < total {
            return Err(CoreError::TruncatedHeader {
                expected: total,
                actual: data.len(),
            });
        }
        let wrapped_dek = data[9..9 + wrapped_len].to_vec();
        let mut payload_binding_digest = [0u8; 32];
        payload_binding_digest.copy_from_slice(&data[9 + wrapped_len..total]);
        Ok(Self {
            alg_id,
            wrapped_dek,
            payload_binding_digest,
        })
    }

    pub fn total_len(&self) -> usize {
        9 + self.wrapped_dek.len() + 32
    }
}

/// Builds deterministic Authenticated Associated Data (AAD) binding header metadata, tenant, and payload digest.
pub fn build_aad(
    version: u8,
    suite_id: u8,
    tenant_hash: &[u8; 16],
    payload_binding_digest: &[u8; 32],
) -> [u8; 56] {
    let mut aad = [0u8; 56];
    aad[0..6].copy_from_slice(PQENV_MAGIC);
    aad[6] = version;
    aad[7] = suite_id;
    aad[8..24].copy_from_slice(tenant_hash);
    aad[24..56].copy_from_slice(payload_binding_digest);
    aad
}

/// Derives `KEK_hybrid` (32B) and ephemeral `nonce` (12B) from `ss_cl || ss_pq` via `HKDF-SHA3-256`.
pub fn derive_kek_and_nonce(
    ss_cl: &[u8; 32],
    ss_pq: &[u8; 32],
    tenant: &TenantContext,
) -> Result<(SecretBytes<32>, [u8; 12])> {
    let mut ikm = SecretBytes([0u8; 64]);
    ikm.0[0..32].copy_from_slice(ss_cl);
    ikm.0[32..64].copy_from_slice(ss_pq);

    let mut info = Vec::with_capacity(13 + tenant.tenant_id.len());
    info.extend_from_slice(b"PQENV-v1-KEK-");
    info.extend_from_slice(tenant.tenant_id.as_bytes());

    let hk = Hkdf::<Sha3_256>::new(Some(&tenant.tenant_salt), &ikm.0);
    let mut okm = SecretBytes([0u8; 44]);
    hk.expand(&info, &mut okm.0)
        .map_err(|_| CoreError::KdfFailed)?;

    let mut kek = [0u8; 32];
    kek.copy_from_slice(&okm.0[0..32]);
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&okm.0[32..44]);

    Ok((SecretBytes(kek), nonce))
}

/// Wraps a plaintext `DEK_i` into a `PQENV1` header using Hybrid `X25519 + ML-KEM-768` and optional `ML-DSA-65`.
pub fn wrap_dek_pqc(
    dek: &SecretBytes<32>,
    payload_binding_digest: [u8; 32],
    tenant: &TenantContext,
    recipient_pk: &HybridKemPublicKey,
    signing_sk: Option<&SigningKey<MlDsa65>>,
) -> Result<PqEnvHeader> {
    let mut rng = OsRng;

    // 1. Classical X25519 ephemeral encapsulation
    let eph_sk = EphemeralSecret::random_from_rng(&mut rng);
    let eph_pk = X25519PublicKey::from(&eph_sk);
    let ss_cl_shared = eph_sk.diffie_hellman(&recipient_pk.x25519_pk);
    let ss_cl = SecretBytes(*ss_cl_shared.as_bytes());

    // 2. Post-quantum ML-KEM-768 encapsulation
    let (mlkem_ct, mlkem_ss) = recipient_pk
        .mlkem_ek
        .encapsulate(&mut rng)
        .map_err(|_| CoreError::MlKemFailed)?;
    let mut ss_pq_bytes = [0u8; 32];
    ss_pq_bytes.copy_from_slice(mlkem_ss.as_slice());
    let ss_pq = SecretBytes(ss_pq_bytes);

    // 3. Derive KEK_hybrid + nonce via HKDF-SHA3-256
    let (kek_hybrid, nonce_bytes) = derive_kek_and_nonce(&ss_cl.0, &ss_pq.0, tenant)?;

    // 4. Wrap DEK with AES-256-GCM + AAD binding
    let tenant_hash = tenant.namespace_hash();
    let aad = build_aad(
        PQENV_VERSION,
        SUITE_HYBRID_X25519_MLKEM768_AES256GCM,
        &tenant_hash,
        &payload_binding_digest,
    );
    let cipher = Aes256Gcm::new_from_slice(kek_hybrid.as_bytes()).map_err(|_| CoreError::AeadFailed)?;
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: dek.as_bytes(),
                aad: &aad,
            },
        )
        .map_err(|_| CoreError::AeadFailed)?;
    if ct.len() != WRAPPED_DEK_LEN {
        return Err(CoreError::AeadFailed);
    }

    let mut wrapped_dek = [0u8; WRAPPED_DEK_LEN];
    wrapped_dek.copy_from_slice(&ct);

    let mut mlkem768_ciphertext = [0u8; MLKEM768_CT_LEN];
    mlkem768_ciphertext.copy_from_slice(mlkem_ct.as_slice());

    let flags = if signing_sk.is_some() {
        FLAG_SIGNED_MLDSA65
    } else {
        0
    };

    let mut header = PqEnvHeader {
        version: PQENV_VERSION,
        suite_id: SUITE_HYBRID_X25519_MLKEM768_AES256GCM,
        flags,
        tenant_hash,
        x25519_ephemeral_pk: *eph_pk.as_bytes(),
        mlkem768_ciphertext,
        wrapped_dek,
        payload_binding_digest,
        mldsa65_signature: None,
    };

    // 5. Optional ML-DSA-65 header signature
    if let Some(sk) = signing_sk {
        let unsigned = header.to_unsigned_bytes();
        let sig: Signature<MlDsa65> = sk.sign(&unsigned);
        header.mldsa65_signature = Some(sig.encode().as_slice().to_vec());
    }

    Ok(header)
}

/// Unwraps `DEK_i` from a `PQENV1` header, verifying `ML-DSA-65` signature (if present or strict), tenant hash, and `AAD`.
pub fn unwrap_dek_pqc(
    header: &PqEnvHeader,
    tenant: &TenantContext,
    recipient_kp: &HybridKemKeyPair,
    verifying_vk: Option<&VerifyingKey<MlDsa65>>,
    strict_signature: bool,
) -> Result<SecretBytes<32>> {
    // 1. Check tenant namespace hash
    if header.tenant_hash != tenant.namespace_hash() {
        return Err(CoreError::TenantMismatch);
    }

    // 2. Verify ML-DSA-65 signature
    if strict_signature || header.is_signed() {
        let sig_bytes = header
            .mldsa65_signature
            .as_deref()
            .ok_or(CoreError::MissingSignature)?;
        let vk = verifying_vk.ok_or(CoreError::MissingSignature)?;
        let encoded = EncodedSignature::<MlDsa65>::try_from(sig_bytes)
            .map_err(|_| CoreError::SignatureInvalid)?;
        let sig = Signature::<MlDsa65>::decode(&encoded).ok_or(CoreError::SignatureInvalid)?;
        let unsigned = header.to_unsigned_bytes();
        vk.verify(&unsigned, &sig)
            .map_err(|_| CoreError::SignatureInvalid)?;
    }

    // 3. Decapsulate X25519
    let eph_pk = X25519PublicKey::from(header.x25519_ephemeral_pk);
    let ss_cl_shared = recipient_kp.x25519_sk.diffie_hellman(&eph_pk);
    let ss_cl = SecretBytes(*ss_cl_shared.as_bytes());

    // 4. Decapsulate ML-KEM-768
    let ct = Ciphertext::<MlKem768>::try_from(header.mlkem768_ciphertext.as_slice())
        .map_err(|_| CoreError::MlKemFailed)?;
    let mlkem_ss = recipient_kp
        .mlkem_dk
        .decapsulate(&ct)
        .map_err(|_| CoreError::MlKemFailed)?;
    let mut ss_pq_bytes = [0u8; 32];
    ss_pq_bytes.copy_from_slice(mlkem_ss.as_slice());
    let ss_pq = SecretBytes(ss_pq_bytes);

    // 5. Derive KEK_hybrid + nonce
    let (kek_hybrid, nonce_bytes) = derive_kek_and_nonce(&ss_cl.0, &ss_pq.0, tenant)?;

    // 6. Decrypt DEK with AAD binding
    let aad = build_aad(
        header.version,
        header.suite_id,
        &header.tenant_hash,
        &header.payload_binding_digest,
    );
    let cipher = Aes256Gcm::new_from_slice(kek_hybrid.as_bytes()).map_err(|_| CoreError::AeadFailed)?;
    let mut plain = cipher
        .decrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: &header.wrapped_dek,
                aad: &aad,
            },
        )
        .map_err(|_| CoreError::AeadFailed)?;

    if plain.len() != 32 {
        return Err(CoreError::AeadFailed);
    }
    let mut dek = [0u8; 32];
    dek.copy_from_slice(&plain);
    zeroize::Zeroize::zeroize(&mut plain);
    Ok(SecretBytes(dek))
}
