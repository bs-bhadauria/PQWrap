use std::time::{Instant, SystemTime, UNIX_EPOCH};

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use aws_config::BehaviorVersion;
use aws_sdk_s3::Client;
use aws_sdk_s3::config::{Credentials, Region};
use aws_sdk_s3::error::DisplayErrorContext;
use aws_sdk_s3::primitives::ByteStream;
use ml_dsa::{MlDsa65, SigningKey, VerifyingKey};
use pqwrap_core::{
    CbomRecord, HybridKemKeyPair, HybridKemPublicKey, LEGACY_ALG_RSA2048_OAEP, LegacyHeader,
    LegacyRsaKeyPair, PqEnvHeader, SecretBytes, TenantContext, unwrap_dek_pqc, wrap_dek_pqc,
};
use rand::RngCore;
use sha2::{Digest, Sha256};

use crate::error::{Result, StorageError};
use crate::meter::{TransferMeter, TransferStats};

/// Configuration for connecting to an S3-compatible endpoint (MinIO, AWS S3, R2, GCS).
#[derive(Clone, Debug)]
pub struct S3Config {
    pub endpoint_url: Option<String>,
    pub region: String,
    pub access_key: String,
    pub secret_key: String,
    pub force_path_style: bool,
}

impl S3Config {
    pub fn local_minio() -> Self {
        Self {
            endpoint_url: Some("http://127.0.0.1:9000".to_string()),
            region: "us-east-1".to_string(),
            access_key: "pqwrapadmin".to_string(),
            secret_key: "pqwrapsecretpassword".to_string(),
            force_path_style: true,
        }
    }
}

/// Metrics returned by a single object migration (in-place or baseline).
#[derive(Clone, Debug)]
pub struct MigrationMetrics {
    pub object_key: String,
    pub object_size_bytes: u64,
    pub transfer: TransferStats,
    pub elapsed_ms: f64,
    pub cbom: CbomRecord,
}

/// Metadata recorded when seeding a brownfield legacy object.
#[derive(Clone, Debug)]
pub struct SeededObjectInfo {
    pub object_key: String,
    pub total_bytes: usize,
    pub legacy_header_bytes: usize,
    pub plaintext_sha256: [u8; 32],
}

/// S3-compatible storage adapter with empirical byte-transfer metering.
pub struct S3StorageAdapter {
    client: Client,
    meter: TransferMeter,
}

impl S3StorageAdapter {
    pub async fn connect(cfg: &S3Config) -> Self {
        let creds = Credentials::new(
            &cfg.access_key,
            &cfg.secret_key,
            None,
            None,
            "pqwrap-static",
        );
        let shared = aws_config::defaults(BehaviorVersion::latest())
            .region(Region::new(cfg.region.clone()))
            .credentials_provider(creds)
            .load()
            .await;

        let mut s3_cfg = aws_sdk_s3::config::Builder::from(&shared)
            .force_path_style(cfg.force_path_style);
        if let Some(url) = &cfg.endpoint_url {
            s3_cfg = s3_cfg.endpoint_url(url);
        }

        Self {
            client: Client::from_conf(s3_cfg.build()),
            meter: TransferMeter::new(),
        }
    }

    pub fn reset_meter(&self) {
        self.meter.reset();
    }

    pub fn meter_snapshot(&self) -> TransferStats {
        self.meter.snapshot()
    }

    async fn get_object_chunked(&self, bucket: &str, key: &str, total_size: u64) -> Result<Vec<u8>> {
        const CHUNK_SIZE: u64 = 64 * 1024 * 1024;
        if total_size <= CHUNK_SIZE {
            let resp = self
                .client
                .get_object()
                .bucket(bucket)
                .key(key)
                .send()
                .await
                .map_err(|e| StorageError::S3(e.to_string()))?;
            let bytes = resp
                .body
                .collect()
                .await
                .map_err(|e| StorageError::S3(e.to_string()))?
                .into_bytes();
            return Ok(bytes.to_vec());
        }

        let mut out = Vec::with_capacity(total_size as usize);
        let mut offset = 0u64;
        while offset < total_size {
            let end = (offset + CHUNK_SIZE - 1).min(total_size - 1);
            let range = format!("bytes={offset}-{end}");
            let resp = self
                .client
                .get_object()
                .bucket(bucket)
                .key(key)
                .range(range)
                .send()
                .await
                .map_err(|e| StorageError::S3(e.to_string()))?;
            let chunk = resp
                .body
                .collect()
                .await
                .map_err(|e| StorageError::S3(e.to_string()))?
                .into_bytes();
            out.extend_from_slice(&chunk);
            offset = end + 1;
        }
        Ok(out)
    }

    async fn put_object_chunked(&self, bucket: &str, key: &str, data: Vec<u8>) -> Result<()> {
        const CHUNK_SIZE: usize = 16 * 1024 * 1024;
        if data.len() <= CHUNK_SIZE {
            self.client
                .put_object()
                .bucket(bucket)
                .key(key)
                .body(ByteStream::from(data))
                .send()
                .await
                .map_err(|e| StorageError::S3(e.to_string()))?;
            return Ok(());
        }

        let mpu = self
            .client
            .create_multipart_upload()
            .bucket(bucket)
            .key(key)
            .send()
            .await
            .map_err(|e| StorageError::S3(e.to_string()))?;
        let upload_id = mpu
            .upload_id()
            .ok_or_else(|| StorageError::S3("missing upload_id".to_string()))?;

        let mut completed_parts = Vec::new();
        for (idx, chunk) in data.chunks(CHUNK_SIZE).enumerate() {
            let part_number = (idx + 1) as i32;
            let resp = self
                .client
                .upload_part()
                .bucket(bucket)
                .key(key)
                .upload_id(upload_id)
                .part_number(part_number)
                .body(ByteStream::from(chunk.to_vec()))
                .send()
                .await
                .map_err(|e| StorageError::S3(e.to_string()))?;
            completed_parts.push(
                aws_sdk_s3::types::CompletedPart::builder()
                    .part_number(part_number)
                    .set_e_tag(resp.e_tag().map(|s| s.to_string()))
                    .build(),
            );
        }

        let completed = aws_sdk_s3::types::CompletedMultipartUpload::builder()
            .set_parts(Some(completed_parts))
            .build();
        self.client
            .complete_multipart_upload()
            .bucket(bucket)
            .key(key)
            .upload_id(upload_id)
            .multipart_upload(completed)
            .send()
            .await
            .map_err(|e| StorageError::S3(e.to_string()))?;
        Ok(())
    }

    pub async fn ensure_bucket(&self, bucket: &str) -> Result<()> {
        match self.client.head_bucket().bucket(bucket).send().await {
            Ok(_) => Ok(()),
            Err(_) => {
                self.client
                    .create_bucket()
                    .bucket(bucket)
                    .send()
                    .await
                    .map_err(|e| StorageError::S3(format!("{}", DisplayErrorContext(&e))))?;
                Ok(())
            }
        }
    }

    /// Generates and uploads a simulated brownfield legacy object (`[LegacyHeader || 12B Nonce || AES-256-GCM(plaintext)]`).
    pub async fn seed_legacy_object(
        &self,
        bucket: &str,
        key: &str,
        plaintext_size: usize,
        legacy_rsa: &LegacyRsaKeyPair,
    ) -> Result<SeededObjectInfo> {
        let mut plaintext = vec![0u8; plaintext_size];
        rand::thread_rng().fill_bytes(&mut plaintext);
        self.seed_legacy_bytes(bucket, key, &plaintext, legacy_rsa)
            .await
    }

    /// Encrypts and uploads caller-supplied plaintext bytes as a brownfield legacy RSA-2048 object.
    pub async fn seed_legacy_bytes(
        &self,
        bucket: &str,
        key: &str,
        plaintext: &[u8],
        legacy_rsa: &LegacyRsaKeyPair,
    ) -> Result<SeededObjectInfo> {
        let plaintext_sha256: [u8; 32] = Sha256::digest(plaintext).into();

        let mut dek = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut dek);
        let mut nonce_bytes = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut nonce_bytes);

        let cipher =
            Aes256Gcm::new_from_slice(&dek).map_err(|_| StorageError::PayloadDecryptFailed)?;
        let ct = cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), plaintext)
            .map_err(|_| StorageError::PayloadDecryptFailed)?;

        let mut payload_body = Vec::with_capacity(12 + ct.len());
        payload_body.extend_from_slice(&nonce_bytes);
        payload_body.extend_from_slice(&ct);
        drop(ct);

        let payload_digest: [u8; 32] = Sha256::digest(&payload_body).into();
        let wrapped_dek = legacy_rsa.wrap_dek(&dek)?;
        let legacy_hdr = LegacyHeader {
            alg_id: LEGACY_ALG_RSA2048_OAEP,
            wrapped_dek,
            payload_binding_digest: payload_digest,
        };
        let hdr_bytes = legacy_hdr.to_bytes();
        let legacy_header_bytes = hdr_bytes.len();

        let mut full_obj = Vec::with_capacity(legacy_header_bytes + payload_body.len());
        full_obj.extend_from_slice(&hdr_bytes);
        full_obj.extend_from_slice(&payload_body);
        let total_bytes = full_obj.len();

        self.put_object_chunked(bucket, key, full_obj).await?;

        Ok(SeededObjectInfo {
            object_key: key.to_string(),
            total_bytes,
            legacy_header_bytes,
            plaintext_sha256,
        })
    }

    /// In-place PQC envelope re-wrap: Range-fetches ONLY the legacy header (`bytes=0-4095`),
    /// re-wraps `DEK_i` under `X25519 + ML-KEM-768` (+ `ML-DSA-65`), and writes `<key>.pqenv`
    /// without downloading or modifying the encrypted payload.
    pub async fn rewrap_in_place(
        &self,
        bucket: &str,
        key: &str,
        tenant: &TenantContext,
        legacy_rsa: &LegacyRsaKeyPair,
        hybrid_pk: &HybridKemPublicKey,
        signing_sk: Option<&SigningKey<MlDsa65>>,
    ) -> Result<MigrationMetrics> {
        self.meter.reset();
        let t0 = Instant::now();

        // 1. HeadObject to record total object size
        let head = self
            .client
            .head_object()
            .bucket(bucket)
            .key(key)
            .send()
            .await
            .map_err(|e| StorageError::S3(e.to_string()))?;
        self.meter.record_api_call();
        let object_size_bytes = head.content_length().unwrap_or(0) as u64;

        // 2. Range-fetch ONLY the legacy header (first 4096 bytes)
        let resp = self
            .client
            .get_object()
            .bucket(bucket)
            .key(key)
            .range("bytes=0-4095")
            .send()
            .await
            .map_err(|e| StorageError::S3(e.to_string()))?;
        let hdr_chunk = resp
            .body
            .collect()
            .await
            .map_err(|e| StorageError::S3(e.to_string()))?
            .into_bytes();
        self.meter.record_download(hdr_chunk.len() as u64);

        // 3. Unwrap legacy DEK and re-wrap into PQENV1
        let legacy_hdr = LegacyHeader::from_bytes(&hdr_chunk)?;
        let dek = legacy_rsa.unwrap_dek(&legacy_hdr.wrapped_dek)?;
        let pqc_hdr = wrap_dek_pqc(
            &dek,
            legacy_hdr.payload_binding_digest,
            tenant,
            hybrid_pk,
            signing_sk,
        )?;
        let pqc_bytes = pqc_hdr.to_bytes()?;
        let pqc_len = pqc_bytes.len();

        // 4. Write signed PQENV1 sidecar envelope `<key>.pqenv` (0 payload bytes transferred)
        let env_key = format!("{key}.pqenv");
        self.client
            .put_object()
            .bucket(bucket)
            .key(&env_key)
            .body(ByteStream::from(pqc_bytes))
            .send()
            .await
            .map_err(|e| StorageError::S3(e.to_string()))?;
        self.meter.record_upload(pqc_len as u64);

        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let mut cbom = CbomRecord::new(
            tenant,
            key,
            "RSA-2048-OAEP+AES-256-GCM",
            "X25519+ML-KEM-768+AES-256-GCM+ML-DSA-65",
            &legacy_hdr.payload_binding_digest,
            pqc_len,
            ts,
        );
        if let Some(sk) = signing_sk {
            cbom.sign(sk)?;
        }

        Ok(MigrationMetrics {
            object_key: key.to_string(),
            object_size_bytes,
            transfer: self.meter.snapshot(),
            elapsed_ms,
            cbom,
        })
    }

    /// Baseline Full Re-Encryption: downloads entire object, decrypts payload, generates fresh DEK,
    /// re-encrypts entire payload, and re-uploads full object. Used for A/B empirical comparison.
    pub async fn baseline_full_reencrypt(
        &self,
        bucket: &str,
        key: &str,
        tenant: &TenantContext,
        legacy_rsa: &LegacyRsaKeyPair,
        hybrid_pk: &HybridKemPublicKey,
        signing_sk: Option<&SigningKey<MlDsa65>>,
    ) -> Result<MigrationMetrics> {
        self.meter.reset();
        let t0 = Instant::now();

        let head = self
            .client
            .head_object()
            .bucket(bucket)
            .key(key)
            .send()
            .await
            .map_err(|e| StorageError::S3(e.to_string()))?;
        let object_size_bytes = head.content_length().unwrap_or(0) as u64;
        let full_bytes = self.get_object_chunked(bucket, key, object_size_bytes).await?;
        self.meter.record_download(full_bytes.len() as u64);

        let legacy_hdr = LegacyHeader::from_bytes(&full_bytes)?;
        let legacy_len = legacy_hdr.total_len();
        let old_dek = legacy_rsa.unwrap_dek(&legacy_hdr.wrapped_dek)?;

        let payload = &full_bytes[legacy_len..];
        let old_cipher =
            Aes256Gcm::new_from_slice(old_dek.as_bytes()).map_err(|_| StorageError::PayloadDecryptFailed)?;
        let plaintext = old_cipher
            .decrypt(Nonce::from_slice(&payload[..12]), &payload[12..])
            .map_err(|_| StorageError::PayloadDecryptFailed)?;

        // Re-encrypt entire payload with fresh DEK
        let mut new_dek = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut new_dek);
        let mut new_nonce = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut new_nonce);
        let new_cipher =
            Aes256Gcm::new_from_slice(&new_dek).map_err(|_| StorageError::PayloadDecryptFailed)?;
        let new_ct = new_cipher
            .encrypt(Nonce::from_slice(&new_nonce), plaintext.as_slice())
            .map_err(|_| StorageError::PayloadDecryptFailed)?;
        drop(plaintext);
        drop(full_bytes);

        let mut new_body = Vec::with_capacity(12 + new_ct.len());
        new_body.extend_from_slice(&new_nonce);
        new_body.extend_from_slice(&new_ct);
        drop(new_ct);
        let new_digest: [u8; 32] = Sha256::digest(&new_body).into();

        let pqc_hdr = wrap_dek_pqc(
            &SecretBytes(new_dek),
            new_digest,
            tenant,
            hybrid_pk,
            signing_sk,
        )?;
        let pqc_bytes = pqc_hdr.to_bytes()?;
        let pqc_len = pqc_bytes.len();

        let mut reuploaded = Vec::with_capacity(pqc_len + new_body.len());
        reuploaded.extend_from_slice(&pqc_bytes);
        reuploaded.extend_from_slice(&new_body);
        let upload_len = reuploaded.len() as u64;

        let dst_key = format!("{key}.baseline-reenc");
        self.put_object_chunked(bucket, &dst_key, reuploaded).await?;
        self.meter.record_upload(upload_len);

        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let cbom = CbomRecord::new(
            tenant,
            key,
            "RSA-2048-OAEP+AES-256-GCM",
            "X25519+ML-KEM-768+AES-256-GCM+ML-DSA-65",
            &new_digest,
            pqc_len,
            ts,
        );

        Ok(MigrationMetrics {
            object_key: key.to_string(),
            object_size_bytes,
            transfer: self.meter.snapshot(),
            elapsed_ms,
            cbom,
        })
    }

    /// Reads `<key>.pqenv`, verifies `ML-DSA-65` + `PQENV1`, unwraps `DEK_i`, fetches the encrypted
    /// payload range from `<key>`, and decrypts the original plaintext for end-to-end verification.
    pub async fn verify_and_decrypt_rewrapped(
        &self,
        bucket: &str,
        key: &str,
        legacy_header_len: usize,
        tenant: &TenantContext,
        hybrid_kp: &HybridKemKeyPair,
        verifying_vk: Option<&VerifyingKey<MlDsa65>>,
        strict_signature: bool,
    ) -> Result<Vec<u8>> {
        let env_key = format!("{key}.pqenv");
        let env_resp = self
            .client
            .get_object()
            .bucket(bucket)
            .key(&env_key)
            .send()
            .await
            .map_err(|e| StorageError::S3(e.to_string()))?;
        let env_bytes = env_resp
            .body
            .collect()
            .await
            .map_err(|e| StorageError::S3(e.to_string()))?
            .into_bytes();

        let pqc_hdr = PqEnvHeader::from_bytes(&env_bytes)?;
        let dek = unwrap_dek_pqc(&pqc_hdr, tenant, hybrid_kp, verifying_vk, strict_signature)?;

        let range_spec = format!("bytes={legacy_header_len}-");
        let payload_resp = self
            .client
            .get_object()
            .bucket(bucket)
            .key(key)
            .range(range_spec)
            .send()
            .await
            .map_err(|e| StorageError::S3(e.to_string()))?;
        let payload = payload_resp
            .body
            .collect()
            .await
            .map_err(|e| StorageError::S3(e.to_string()))?
            .into_bytes();

        let cipher =
            Aes256Gcm::new_from_slice(dek.as_bytes()).map_err(|_| StorageError::PayloadDecryptFailed)?;
        cipher
            .decrypt(Nonce::from_slice(&payload[..12]), &payload[12..])
            .map_err(|_| StorageError::PayloadDecryptFailed)
    }
}
