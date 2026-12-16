use ml_dsa::signature::{Signer, Verifier};
use ml_dsa::{EncodedSignature, MlDsa65, Signature, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::error::{CoreError, Result};
use crate::tenant::TenantContext;

/// Cryptographic Bill of Materials (CBOM) proof record emitted per migrated object.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CbomRecord {
    pub tenant_id: String,
    pub object_key: String,
    pub pre_algorithm: String,
    pub post_algorithm: String,
    pub payload_binding_digest_hex: String,
    pub header_bytes_written: usize,
    pub timestamp_unix: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mldsa65_signature_hex: Option<String>,
}

impl CbomRecord {
    pub fn new(
        tenant: &TenantContext,
        object_key: impl Into<String>,
        pre_algorithm: impl Into<String>,
        post_algorithm: impl Into<String>,
        payload_binding_digest: &[u8; 32],
        header_bytes_written: usize,
        timestamp_unix: u64,
    ) -> Self {
        Self {
            tenant_id: tenant.tenant_id.clone(),
            object_key: object_key.into(),
            pre_algorithm: pre_algorithm.into(),
            post_algorithm: post_algorithm.into(),
            payload_binding_digest_hex: hex::encode(payload_binding_digest),
            header_bytes_written,
            timestamp_unix,
            mldsa65_signature_hex: None,
        }
    }

    /// Canonical unsigned CBOR representation used for signing & verification.
    pub fn canonical_unsigned_cbor(&self) -> Result<Vec<u8>> {
        let mut unsigned = self.clone();
        unsigned.mldsa65_signature_hex = None;
        let mut buf = Vec::new();
        ciborium::into_writer(&unsigned, &mut buf)
            .map_err(|e| CoreError::Serialization(e.to_string()))?;
        Ok(buf)
    }

    /// Signs the CBOM record with `ML-DSA-65`.
    pub fn sign(&mut self, sk: &SigningKey<MlDsa65>) -> Result<()> {
        let msg = self.canonical_unsigned_cbor()?;
        let sig: Signature<MlDsa65> = sk.sign(&msg);
        let encoded = sig.encode();
        self.mldsa65_signature_hex = Some(hex::encode(encoded.as_slice()));
        Ok(())
    }

    /// Verifies the `ML-DSA-65` signature on this CBOM record.
    pub fn verify(&self, vk: &VerifyingKey<MlDsa65>) -> Result<()> {
        let sig_hex = self
            .mldsa65_signature_hex
            .as_deref()
            .ok_or(CoreError::MissingSignature)?;
        let sig_bytes = hex::decode(sig_hex).map_err(|_| CoreError::SignatureInvalid)?;
        let encoded = EncodedSignature::<MlDsa65>::try_from(sig_bytes.as_slice())
            .map_err(|_| CoreError::SignatureInvalid)?;
        let sig = Signature::<MlDsa65>::decode(&encoded).ok_or(CoreError::SignatureInvalid)?;
        let msg = self.canonical_unsigned_cbor()?;
        vk.verify(&msg, &sig)
            .map_err(|_| CoreError::SignatureInvalid)
    }
}
