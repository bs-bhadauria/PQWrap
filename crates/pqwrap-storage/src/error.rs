use pqwrap_core::CoreError;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("core crypto error: {0}")]
    Core(#[from] CoreError),

    #[error("S3 operation failed: {0}")]
    S3(String),

    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("AEAD payload decryption failed")]
    PayloadDecryptFailed,
}

pub type Result<T> = std::result::Result<T, StorageError>;
