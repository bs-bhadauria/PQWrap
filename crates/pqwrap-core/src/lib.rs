//! PQWrap Cryptographic Core (`PQENV1`, Hybrid `X25519 + ML-KEM-768`, `ML-DSA-65`, `zeroize`, CBOM).

pub mod cbom;
pub mod error;
pub mod header;
pub mod keys;
pub mod rewrap;
pub mod tenant;

pub use cbom::CbomRecord;
pub use error::{CoreError, Result};
pub use header::{
    PQENV_MAGIC, PQENV_VERSION, PqEnvHeader, SIGNED_HEADER_LEN,
    SUITE_HYBRID_X25519_MLKEM768_AES256GCM, UNSIGNED_HEADER_LEN,
};
pub use keys::{HybridKemKeyPair, HybridKemPublicKey, LegacyRsaKeyPair, SecretBytes, SigningKeyPair};
pub use rewrap::{
    LEGACY_ALG_RSA2048_OAEP, LEGACY_MAGIC, LegacyHeader, build_aad, derive_kek_and_nonce,
    unwrap_dek_pqc, wrap_dek_pqc,
};
pub use tenant::{DEFAULT_TENANT_ID, TenantContext};
