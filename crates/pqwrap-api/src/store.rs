use std::path::Path;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{Context, Result};
use pqwrap_core::{
    CbomRecord, HybridKemKeyPair, LegacyRsaKeyPair, SecretBytes, SigningKeyPair, TenantContext,
};
use rand_core::{OsRng, RngCore};
use redb::{Database, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

const TENANTS_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("tenants");
const CBOM_TABLE: TableDefinition<(&str, u64), &[u8]> = TableDefinition::new("cbom_logs");
const USAGE_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("tenant_usage");

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct TenantUsage {
    pub tenant_id: String,
    pub rewrapped_objects: u64,
    pub header_bytes_written: u64,
    pub bytes_saved: u64,
    pub indexed_documents: u64,
    pub search_queries: u64,
}

#[derive(Serialize, Deserialize)]
struct SealedKeyMaterial {
    x25519_seed: [u8; 32],
    mlkem_dk_bytes: Vec<u8>,
    mldsa_seed: [u8; 32],
    k_index: [u8; 32],
    legacy_rsa_pkcs8_der: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
struct PersistedTenantRecord {
    tenant_id: String,
    tenant_salt: [u8; 32],
    api_key_sha3_hex: String,
    nonce: [u8; 12],
    sealed_keys_ct: Vec<u8>,
}

/// Decrypted in-memory view of a persisted tenant bundle.
pub struct UnsealedTenant {
    pub context: TenantContext,
    pub api_key_sha3_hex: String,
    pub hybrid_kp: HybridKemKeyPair,
    pub sign_kp: SigningKeyPair,
    pub k_index: SecretBytes<32>,
    pub legacy_rsa: LegacyRsaKeyPair,
}

/// Persistent, AES-256-GCM-sealed `redb` store for tenants, CBOM audit logs, and usage metering.
pub struct ControlPlaneStore {
    db: Database,
    master_seal_key: SecretBytes<32>,
}

impl ControlPlaneStore {
    pub fn open(db_path: impl AsRef<Path>) -> Result<Self> {
        let db_path = db_path.as_ref();
        let master_seal_key = load_or_create_master_key(db_path)?;

        let db = Database::create(db_path).context("open control plane redb")?;
        let write_txn = db.begin_write()?;
        {
            let _ = write_txn.open_table(TENANTS_TABLE)?;
            let _ = write_txn.open_table(CBOM_TABLE)?;
            let _ = write_txn.open_table(USAGE_TABLE)?;
        }
        write_txn.commit()?;

        Ok(Self {
            db,
            master_seal_key,
        })
    }

    pub fn tenant_exists(&self, tenant_id: &str) -> Result<bool> {
        let read_txn = self.db.begin_read()?;
        let tbl = read_txn.open_table(TENANTS_TABLE)?;
        Ok(tbl.get(tenant_id)?.is_some())
    }

    /// Creates, seals, and persists a new tenant with isolated PQC, legacy RSA, and blind-index keys.
    pub fn create_tenant(&self, tenant_id: &str, api_key_sha3_hex: String) -> Result<UnsealedTenant> {
        let mut salt = [0u8; 32];
        let mut x25519_seed = [0u8; 32];
        let mut mldsa_seed = [0u8; 32];
        let mut k_index = [0u8; 32];
        OsRng.fill_bytes(&mut salt);
        OsRng.fill_bytes(&mut x25519_seed);
        OsRng.fill_bytes(&mut mldsa_seed);
        OsRng.fill_bytes(&mut k_index);

        let temp_hybrid = HybridKemKeyPair::generate();
        let mlkem_dk_bytes = temp_hybrid.to_mlkem_dk_bytes();
        let hybrid_kp = HybridKemKeyPair::from_persisted(x25519_seed, &mlkem_dk_bytes)?;
        let sign_kp = SigningKeyPair::from_seed(mldsa_seed);
        let legacy_rsa = LegacyRsaKeyPair::generate()?;
        let legacy_rsa_pkcs8_der = legacy_rsa.to_pkcs8_der()?;

        let mut sealed_material = SealedKeyMaterial {
            x25519_seed,
            mlkem_dk_bytes,
            mldsa_seed,
            k_index,
            legacy_rsa_pkcs8_der,
        };
        let mut plain_json = serde_json::to_vec(&sealed_material)?;
        sealed_material.x25519_seed.zeroize();
        sealed_material.mldsa_seed.zeroize();
        sealed_material.k_index.zeroize();

        let mut nonce = [0u8; 12];
        OsRng.fill_bytes(&mut nonce);
        let cipher = Aes256Gcm::new_from_slice(self.master_seal_key.as_bytes())
            .map_err(|_| anyhow::anyhow!("invalid master key"))?;
        let sealed_keys_ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &plain_json,
                    aad: tenant_id.as_bytes(),
                },
            )
            .map_err(|_| anyhow::anyhow!("seal tenant keys failed"))?;
        plain_json.zeroize();

        let record = PersistedTenantRecord {
            tenant_id: tenant_id.to_string(),
            tenant_salt: salt,
            api_key_sha3_hex: api_key_sha3_hex.clone(),
            nonce,
            sealed_keys_ct,
        };
        let rec_bytes = serde_json::to_vec(&record)?;

        let usage = TenantUsage {
            tenant_id: tenant_id.to_string(),
            ..Default::default()
        };
        let usage_bytes = serde_json::to_vec(&usage)?;

        let write_txn = self.db.begin_write()?;
        {
            let mut t_tbl = write_txn.open_table(TENANTS_TABLE)?;
            t_tbl.insert(tenant_id, rec_bytes.as_slice())?;
            let mut u_tbl = write_txn.open_table(USAGE_TABLE)?;
            u_tbl.insert(tenant_id, usage_bytes.as_slice())?;
        }
        write_txn.commit()?;

        Ok(UnsealedTenant {
            context: TenantContext::new(tenant_id.to_string(), salt),
            api_key_sha3_hex,
            hybrid_kp,
            sign_kp,
            k_index: SecretBytes(k_index),
            legacy_rsa,
        })
    }

    /// Loads and unseals a tenant from `redb`, verifying `AES-256-GCM` integrity bound to `tenant_id`.
    pub fn load_tenant(&self, tenant_id: &str) -> Result<Option<UnsealedTenant>> {
        let read_txn = self.db.begin_read()?;
        let tbl = read_txn.open_table(TENANTS_TABLE)?;
        let Some(guard) = tbl.get(tenant_id)? else {
            return Ok(None);
        };
        let record: PersistedTenantRecord = serde_json::from_slice(guard.value())?;

        let cipher = Aes256Gcm::new_from_slice(self.master_seal_key.as_bytes())
            .map_err(|_| anyhow::anyhow!("invalid master key"))?;
        let mut plain_json = cipher
            .decrypt(
                Nonce::from_slice(&record.nonce),
                Payload {
                    msg: &record.sealed_keys_ct,
                    aad: tenant_id.as_bytes(),
                },
            )
            .map_err(|_| anyhow::anyhow!("unseal tenant keys failed"))?;

        let mut mat: SealedKeyMaterial = serde_json::from_slice(&plain_json)?;
        plain_json.zeroize();

        let hybrid_kp = HybridKemKeyPair::from_persisted(mat.x25519_seed, &mat.mlkem_dk_bytes)?;
        let sign_kp = SigningKeyPair::from_seed(mat.mldsa_seed);
        let legacy_rsa = LegacyRsaKeyPair::from_pkcs8_der(&mat.legacy_rsa_pkcs8_der)?;
        let k_index = SecretBytes(mat.k_index);

        mat.x25519_seed.zeroize();
        mat.mldsa_seed.zeroize();
        mat.k_index.zeroize();

        Ok(Some(UnsealedTenant {
            context: TenantContext::new(record.tenant_id, record.tenant_salt),
            api_key_sha3_hex: record.api_key_sha3_hex,
            hybrid_kp,
            sign_kp,
            k_index,
            legacy_rsa,
        }))
    }

    pub fn get_usage(&self, tenant_id: &str) -> Result<TenantUsage> {
        let read_txn = self.db.begin_read()?;
        let tbl = read_txn.open_table(USAGE_TABLE)?;
        if let Some(guard) = tbl.get(tenant_id)? {
            Ok(serde_json::from_slice(guard.value())?)
        } else {
            Ok(TenantUsage {
                tenant_id: tenant_id.to_string(),
                ..Default::default()
            })
        }
    }

    pub fn update_usage<F>(&self, tenant_id: &str, f: F) -> Result<TenantUsage>
    where
        F: FnOnce(&mut TenantUsage),
    {
        let mut usage = self.get_usage(tenant_id)?;
        f(&mut usage);
        let bytes = serde_json::to_vec(&usage)?;
        let write_txn = self.db.begin_write()?;
        {
            let mut tbl = write_txn.open_table(USAGE_TABLE)?;
            tbl.insert(tenant_id, bytes.as_slice())?;
        }
        write_txn.commit()?;
        Ok(usage)
    }

    pub fn append_cbom(&self, tenant_id: &str, cbom: &CbomRecord) -> Result<()> {
        let bytes = serde_json::to_vec(cbom)?;
        let write_txn = self.db.begin_write()?;
        {
            let mut tbl = write_txn.open_table(CBOM_TABLE)?;
            let next_seq = {
                let mut count = 0u64;
                for entry in tbl.range((tenant_id, 0u64)..=(tenant_id, u64::MAX))? {
                    let _ = entry?;
                    count += 1;
                }
                count
            };
            tbl.insert((tenant_id, next_seq), bytes.as_slice())?;
        }
        write_txn.commit()?;
        Ok(())
    }

    pub fn list_cbom(&self, tenant_id: &str) -> Result<Vec<CbomRecord>> {
        let read_txn = self.db.begin_read()?;
        let tbl = read_txn.open_table(CBOM_TABLE)?;
        let mut out = Vec::new();
        for entry in tbl.range((tenant_id, 0u64)..=(tenant_id, u64::MAX))? {
            let (_, val) = entry?;
            let rec: CbomRecord = serde_json::from_slice(val.value())?;
            out.push(rec);
        }
        Ok(out)
    }
}

fn load_or_create_master_key(db_path: &Path) -> Result<SecretBytes<32>> {
    if let Ok(hex_key) = std::env::var("PQWRAP_MASTER_KEY") {
        let raw = hex::decode(hex_key.trim()).context("invalid PQWRAP_MASTER_KEY hex")?;
        anyhow::ensure!(raw.len() == 32, "PQWRAP_MASTER_KEY must be 32 bytes (64 hex chars)");
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&raw);
        return Ok(SecretBytes(arr));
    }

    let key_path = db_path.with_extension("master.key");
    if key_path.exists() {
        let hex_str = std::fs::read_to_string(&key_path)?;
        let raw = hex::decode(hex_str.trim()).context("corrupt master.key")?;
        anyhow::ensure!(raw.len() == 32, "master.key must be 32 bytes");
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&raw);
        return Ok(SecretBytes(arr));
    }

    let mut key = [0u8; 32];
    OsRng.fill_bytes(&mut key);
    if let Some(parent) = key_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    std::fs::write(&key_path, hex::encode(key))?;
    Ok(SecretBytes(key))
}
