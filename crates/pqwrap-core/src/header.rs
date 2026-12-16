use crate::error::{CoreError, Result};

/// Magic bytes identifying a `PQENV1` cryptographic envelope header.
pub const PQENV_MAGIC: &[u8; 6] = b"PQENV1";
pub const PQENV_VERSION: u8 = 0x01;

/// Cipher suite ID for `X25519 + ML-KEM-768 + HKDF-SHA3-256 + AES-256-GCM (+ optional ML-DSA-65)`.
pub const SUITE_HYBRID_X25519_MLKEM768_AES256GCM: u8 = 0x01;

pub const FLAG_SIGNED_MLDSA65: u8 = 0x01;

pub const X25519_PK_LEN: usize = 32;
pub const MLKEM768_CT_LEN: usize = 1088;
pub const WRAPPED_DEK_LEN: usize = 48; // 32B DEK + 16B AES-GCM tag
pub const PAYLOAD_DIGEST_LEN: usize = 32;
pub const MLDSA65_SIG_LEN: usize = 3309;

/// Fixed unsigned header size in bytes:
/// 6 (magic) + 1 (ver) + 1 (suite) + 1 (flags) + 3 (reserved) + 4 (header_len)
/// + 16 (tenant_hash) + 32 (x25519_pk) + 1088 (mlkem_ct) + 48 (wrapped_dek) + 32 (payload_digest)
pub const UNSIGNED_HEADER_LEN: usize =
    6 + 1 + 1 + 1 + 3 + 4 + 16 + X25519_PK_LEN + MLKEM768_CT_LEN + WRAPPED_DEK_LEN + PAYLOAD_DIGEST_LEN;

pub const SIGNED_HEADER_LEN: usize = UNSIGNED_HEADER_LEN + MLDSA65_SIG_LEN;

/// Binary `PQENV1` cryptographic envelope header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqEnvHeader {
    pub version: u8,
    pub suite_id: u8,
    pub flags: u8,
    pub tenant_hash: [u8; 16],
    pub x25519_ephemeral_pk: [u8; X25519_PK_LEN],
    pub mlkem768_ciphertext: [u8; MLKEM768_CT_LEN],
    pub wrapped_dek: [u8; WRAPPED_DEK_LEN],
    pub payload_binding_digest: [u8; PAYLOAD_DIGEST_LEN],
    pub mldsa65_signature: Option<Vec<u8>>,
}

impl PqEnvHeader {
    /// Returns true if the header flag indicates an `ML-DSA-65` signature.
    pub fn is_signed(&self) -> bool {
        (self.flags & FLAG_SIGNED_MLDSA65) != 0
    }

    /// Total serialized length in bytes.
    pub fn total_len(&self) -> usize {
        if self.is_signed() {
            SIGNED_HEADER_LEN
        } else {
            UNSIGNED_HEADER_LEN
        }
    }

    /// Serializes the unsigned prefix (everything before the optional `ML-DSA-65` signature).
    pub fn to_unsigned_bytes(&self) -> Vec<u8> {
        let total = self.total_len() as u32;
        let mut buf = Vec::with_capacity(UNSIGNED_HEADER_LEN);
        buf.extend_from_slice(PQENV_MAGIC);
        buf.push(self.version);
        buf.push(self.suite_id);
        buf.push(self.flags);
        buf.extend_from_slice(&[0u8; 3]);
        buf.extend_from_slice(&total.to_be_bytes());
        buf.extend_from_slice(&self.tenant_hash);
        buf.extend_from_slice(&self.x25519_ephemeral_pk);
        buf.extend_from_slice(&self.mlkem768_ciphertext);
        buf.extend_from_slice(&self.wrapped_dek);
        buf.extend_from_slice(&self.payload_binding_digest);
        buf
    }

    /// Serializes the complete `PQENV1` header into bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut buf = self.to_unsigned_bytes();
        if let Some(sig) = &self.mldsa65_signature {
            if sig.len() != MLDSA65_SIG_LEN {
                return Err(CoreError::HeaderLengthMismatch {
                    encoded: MLDSA65_SIG_LEN,
                    actual: sig.len(),
                });
            }
            buf.extend_from_slice(sig);
        }
        Ok(buf)
    }

    /// Parses a `PQENV1` header from a byte slice (may contain trailing payload bytes).
    pub fn from_bytes(data: &[u8]) -> Result<Self> {
        if data.len() < UNSIGNED_HEADER_LEN {
            return Err(CoreError::TruncatedHeader {
                expected: UNSIGNED_HEADER_LEN,
                actual: data.len(),
            });
        }
        if &data[0..6] != PQENV_MAGIC {
            return Err(CoreError::InvalidMagic);
        }
        let version = data[6];
        if version != PQENV_VERSION {
            return Err(CoreError::UnsupportedVersion(version));
        }
        let suite_id = data[7];
        if suite_id != SUITE_HYBRID_X25519_MLKEM768_AES256GCM {
            return Err(CoreError::UnsupportedSuite(suite_id));
        }
        let flags = data[8];
        let encoded_len = u32::from_be_bytes([data[12], data[13], data[14], data[15]]) as usize;
        let signed = (flags & FLAG_SIGNED_MLDSA65) != 0;
        let expected_len = if signed {
            SIGNED_HEADER_LEN
        } else {
            UNSIGNED_HEADER_LEN
        };
        if encoded_len != expected_len {
            return Err(CoreError::HeaderLengthMismatch {
                encoded: encoded_len,
                actual: expected_len,
            });
        }
        if data.len() < expected_len {
            return Err(CoreError::TruncatedHeader {
                expected: expected_len,
                actual: data.len(),
            });
        }

        let mut offset = 16;
        let mut tenant_hash = [0u8; 16];
        tenant_hash.copy_from_slice(&data[offset..offset + 16]);
        offset += 16;

        let mut x25519_ephemeral_pk = [0u8; X25519_PK_LEN];
        x25519_ephemeral_pk.copy_from_slice(&data[offset..offset + X25519_PK_LEN]);
        offset += X25519_PK_LEN;

        let mut mlkem768_ciphertext = [0u8; MLKEM768_CT_LEN];
        mlkem768_ciphertext.copy_from_slice(&data[offset..offset + MLKEM768_CT_LEN]);
        offset += MLKEM768_CT_LEN;

        let mut wrapped_dek = [0u8; WRAPPED_DEK_LEN];
        wrapped_dek.copy_from_slice(&data[offset..offset + WRAPPED_DEK_LEN]);
        offset += WRAPPED_DEK_LEN;

        let mut payload_binding_digest = [0u8; PAYLOAD_DIGEST_LEN];
        payload_binding_digest.copy_from_slice(&data[offset..offset + PAYLOAD_DIGEST_LEN]);
        offset += PAYLOAD_DIGEST_LEN;

        let mldsa65_signature = if signed {
            Some(data[offset..offset + MLDSA65_SIG_LEN].to_vec())
        } else {
            None
        };

        Ok(Self {
            version,
            suite_id,
            flags,
            tenant_hash,
            x25519_ephemeral_pk,
            mlkem768_ciphertext,
            wrapped_dek,
            payload_binding_digest,
            mldsa65_signature,
        })
    }
}
