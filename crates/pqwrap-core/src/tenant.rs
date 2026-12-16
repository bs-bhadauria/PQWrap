use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Default tenant ID for single-tenant open-source CLI usage.
pub const DEFAULT_TENANT_ID: &str = "local-default";

/// Day-1 multi-tenant context propagated across all crypto, storage, search, and audit APIs.
#[derive(Clone, Debug, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct TenantContext {
    pub tenant_id: String,
    pub tenant_salt: [u8; 32],
}

impl TenantContext {
    /// Creates a new `TenantContext` with an explicit ID and 32-byte salt.
    pub fn new(tenant_id: impl Into<String>, tenant_salt: [u8; 32]) -> Self {
        Self {
            tenant_id: tenant_id.into(),
            tenant_salt,
        }
    }

    /// Creates a deterministic local-default context for CLI/testing.
    pub fn local_default() -> Self {
        let mut salt = [0u8; 32];
        let digest = Sha3_256::digest(b"pqwrap-local-default-salt-v1");
        salt.copy_from_slice(&digest);
        Self {
            tenant_id: DEFAULT_TENANT_ID.to_string(),
            tenant_salt: salt,
        }
    }

    /// Computes the 16-byte truncated SHA3-256 namespace hash embedded in `PQENV1` headers.
    pub fn namespace_hash(&self) -> [u8; 16] {
        let digest = Sha3_256::digest(self.tenant_id.as_bytes());
        let mut out = [0u8; 16];
        out.copy_from_slice(&digest[..16]);
        out
    }
}
