//! PQWrap Tenant-Scoped PQC Blind Index Search Engine (`HMAC-SHA3-256` + `RoaringBitmap` + `redb`).

pub mod error;
pub mod index;
pub mod tokenizer;

pub use error::{Result, SearchError};
pub use index::BlindIndexStore;
pub use tokenizer::{compute_blind_token, extract_tokens};
