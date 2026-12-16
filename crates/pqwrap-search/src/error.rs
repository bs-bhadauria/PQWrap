use pqwrap_core::CoreError;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SearchError {
    #[error("core error: {0}")]
    Core(#[from] CoreError),

    #[error("database error: {0}")]
    Db(String),

    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("invalid query: {0}")]
    InvalidQuery(String),
}

pub type Result<T> = std::result::Result<T, SearchError>;
