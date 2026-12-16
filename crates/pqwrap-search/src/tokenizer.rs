use std::collections::BTreeSet;

use hmac::{Hmac, Mac};
use pqwrap_core::{SecretBytes, TenantContext};
use sha3::Sha3_256;

type HmacSha3_256 = Hmac<Sha3_256>;

/// Computes a deterministic, tenant-isolated, length-prefixed `HMAC-SHA3-256` blind-index token.
///
/// Even if Tenant A and Tenant B index the identical keyword `"invoice"`, their resulting
/// 256-bit HMAC tokens are cryptographically unlinkable due to `tenant_id` and `tenant_salt`.
pub fn compute_blind_token(
    tenant: &TenantContext,
    k_index: &SecretBytes<32>,
    raw_token: &str,
) -> [u8; 32] {
    let normalized = raw_token.trim().to_lowercase();
    let mut mac =
        HmacSha3_256::new_from_slice(k_index.as_bytes()).expect("HMAC accepts any key length");

    let tid_bytes = tenant.tenant_id.as_bytes();
    mac.update(&(tid_bytes.len() as u32).to_be_bytes());
    mac.update(tid_bytes);
    mac.update(&tenant.tenant_salt);

    let tok_bytes = normalized.as_bytes();
    mac.update(&(tok_bytes.len() as u32).to_be_bytes());
    mac.update(tok_bytes);

    mac.finalize().into_bytes().into()
}

/// Extracts normalized, deduplicated alphanumeric tokens from a document/metadata string.
pub fn extract_tokens(text: &str) -> Vec<String> {
    let mut set = BTreeSet::new();
    for part in text.split(|c: char| !c.is_alphanumeric() && c != '_' && c != '-') {
        let trimmed = part.trim().to_lowercase();
        if !trimmed.is_empty() {
            set.insert(trimmed);
        }
    }
    set.into_iter().collect()
}
