use axum::http::{HeaderMap, StatusCode};
use rand_core::{OsRng, RngCore};
use sha3::{Digest, Sha3_256};

/// Generates a 256-bit random API key prefixed with `pqw_`.
pub fn generate_api_key() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    format!("pqw_{}", hex::encode(bytes))
}

/// Computes the `SHA3-256` hex digest of an API key for storage & constant-time-style lookup.
pub fn hash_api_key(token: &str) -> String {
    let digest = Sha3_256::digest(token.as_bytes());
    hex::encode(digest)
}

/// Extracts a `Bearer <token>` from the HTTP `Authorization` header.
pub fn extract_bearer(headers: &HeaderMap) -> Result<&str, (StatusCode, String)> {
    let auth_val = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or((
            StatusCode::UNAUTHORIZED,
            "missing Authorization: Bearer <api_key> header".to_string(),
        ))?;

    let token = auth_val.strip_prefix("Bearer ").ok_or((
        StatusCode::UNAUTHORIZED,
        "invalid Authorization scheme; expected Bearer <api_key>".to_string(),
    ))?;

    if token.is_empty() {
        return Err((StatusCode::UNAUTHORIZED, "empty Bearer token".to_string()));
    }
    Ok(token)
}
