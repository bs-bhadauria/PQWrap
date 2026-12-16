use std::sync::atomic::{AtomicU64, Ordering};

/// Snapshot of exact bytes transferred and API calls made during an operation.
#[derive(Clone, Copy, Debug, Default)]
pub struct TransferStats {
    pub bytes_downloaded: u64,
    pub bytes_uploaded: u64,
    pub api_calls: u64,
}

impl TransferStats {
    pub fn total_bytes(&self) -> u64 {
        self.bytes_downloaded + self.bytes_uploaded
    }
}

/// Thread-safe byte counter for empirical bandwidth-reduction ($\eta_{BW}$) measurements.
#[derive(Debug, Default)]
pub struct TransferMeter {
    bytes_downloaded: AtomicU64,
    bytes_uploaded: AtomicU64,
    api_calls: AtomicU64,
}

impl TransferMeter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_download(&self, bytes: u64) {
        self.bytes_downloaded.fetch_add(bytes, Ordering::Relaxed);
        self.api_calls.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_upload(&self, bytes: u64) {
        self.bytes_uploaded.fetch_add(bytes, Ordering::Relaxed);
        self.api_calls.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_api_call(&self) {
        self.api_calls.fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> TransferStats {
        TransferStats {
            bytes_downloaded: self.bytes_downloaded.load(Ordering::Relaxed),
            bytes_uploaded: self.bytes_uploaded.load(Ordering::Relaxed),
            api_calls: self.api_calls.load(Ordering::Relaxed),
        }
    }

    pub fn reset(&self) {
        self.bytes_downloaded.store(0, Ordering::Relaxed);
        self.bytes_uploaded.store(0, Ordering::Relaxed);
        self.api_calls.store(0, Ordering::Relaxed);
    }
}
