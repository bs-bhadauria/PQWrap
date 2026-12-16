use thiserror::Error;

/// Errors returned by `pqwrap-core` cryptographic and framing operations.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error("invalid PQENV1 magic bytes")]
    InvalidMagic,

    #[error("unsupported PQENV version: {0}")]
    UnsupportedVersion(u8),

    #[error("unsupported cipher suite ID: {0}")]
    UnsupportedSuite(u8),

    #[error("malformed header: expected at least {expected} bytes, got {actual}")]
    TruncatedHeader { expected: usize, actual: usize },

    #[error("header length mismatch: encoded {encoded}, actual {actual}")]
    HeaderLengthMismatch { encoded: usize, actual: usize },

    #[error("tenant namespace hash mismatch")]
    TenantMismatch,

    #[error("payload binding digest mismatch")]
    PayloadBindingMismatch,

    #[error("legacy key unwrap failed: {0}")]
    LegacyUnwrapFailed(String),

    #[error("AEAD encryption/decryption failed")]
    AeadFailed,

    #[error("ML-KEM encapsulation/decapsulation failed")]
    MlKemFailed,

    #[error("ML-DSA-65 signature missing in strict verification mode")]
    MissingSignature,

    #[error("ML-DSA-65 signature verification failed")]
    SignatureInvalid,

    #[error("key derivation failed")]
    KdfFailed,

    #[error("serialization error: {0}")]
    Serialization(String),
}

pub type Result<T> = std::result::Result<T, CoreError>;
