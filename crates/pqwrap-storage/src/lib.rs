//! PQWrap In-Place Cloud Storage Adapter (S3 / MinIO / R2 / GCS).

pub mod error;
pub mod meter;
pub mod s3;

pub use error::{Result, StorageError};
pub use meter::{TransferMeter, TransferStats};
pub use s3::{MigrationMetrics, S3Config, S3StorageAdapter, SeededObjectInfo};
