use std::collections::HashMap;
use std::path::Path;

use pqwrap_core::{SecretBytes, TenantContext};
use redb::{Database, ReadableTable, TableDefinition};
use roaring::RoaringBitmap;

use crate::error::{Result, SearchError};
use crate::tokenizer::compute_blind_token;

/// Composite key `(tenant_id, token_hmac_32B)` -> serialized `RoaringBitmap`
const POSTINGS_TABLE: TableDefinition<(&str, &[u8]), &[u8]> =
    TableDefinition::new("blind_index_postings");

/// Composite key `(tenant_id, doc_id)` -> `object_key`
const DOC_CATALOG_TABLE: TableDefinition<(&str, u32), &str> =
    TableDefinition::new("object_manifests");

/// `tenant_id` -> next `u32` doc_id
const TENANT_SEQ_TABLE: TableDefinition<&str, u32> = TableDefinition::new("tenant_sequences");

/// Embedded, tenant-partitioned PQC-safe blind index backed by `redb` + `RoaringBitmap`.
pub struct BlindIndexStore {
    db: Database,
}

impl BlindIndexStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let db = Database::create(path).map_err(|e| SearchError::Db(e.to_string()))?;
        let write_txn = db.begin_write().map_err(|e| SearchError::Db(e.to_string()))?;
        {
            let _ = write_txn
                .open_table(POSTINGS_TABLE)
                .map_err(|e| SearchError::Db(e.to_string()))?;
            let _ = write_txn
                .open_table(DOC_CATALOG_TABLE)
                .map_err(|e| SearchError::Db(e.to_string()))?;
            let _ = write_txn
                .open_table(TENANT_SEQ_TABLE)
                .map_err(|e| SearchError::Db(e.to_string()))?;
        }
        write_txn
            .commit()
            .map_err(|e| SearchError::Db(e.to_string()))?;
        Ok(Self { db })
    }

    /// Indexes a batch of `(object_key, tokens)` for `tenant` in a single atomic transaction.
    pub fn index_batch(
        &self,
        tenant: &TenantContext,
        k_index: &SecretBytes<32>,
        docs: &[(&str, Vec<String>)],
    ) -> Result<usize> {
        let write_txn = self
            .db
            .begin_write()
            .map_err(|e| SearchError::Db(e.to_string()))?;

        let mut new_postings: HashMap<[u8; 32], RoaringBitmap> = HashMap::new();
        let tid = tenant.tenant_id.as_str();

        {
            let mut seq_tbl = write_txn
                .open_table(TENANT_SEQ_TABLE)
                .map_err(|e| SearchError::Db(e.to_string()))?;
            let mut doc_tbl = write_txn
                .open_table(DOC_CATALOG_TABLE)
                .map_err(|e| SearchError::Db(e.to_string()))?;
            let mut post_tbl = write_txn
                .open_table(POSTINGS_TABLE)
                .map_err(|e| SearchError::Db(e.to_string()))?;

            let mut next_id = seq_tbl
                .get(tid)
                .map_err(|e| SearchError::Db(e.to_string()))?
                .map(|v| v.value())
                .unwrap_or(0);

            for (object_key, tokens) in docs {
                let doc_id = next_id;
                next_id += 1;
                doc_tbl
                    .insert((tid, doc_id), *object_key)
                    .map_err(|e| SearchError::Db(e.to_string()))?;

                for tok in tokens {
                    let hmac = compute_blind_token(tenant, k_index, tok);
                    let bm = if let Some(existing) = new_postings.get_mut(&hmac) {
                        existing
                    } else {
                        let loaded = match post_tbl
                            .get((tid, hmac.as_slice()))
                            .map_err(|e| SearchError::Db(e.to_string()))?
                        {
                            Some(bytes) => RoaringBitmap::deserialize_from(bytes.value())?,
                            None => RoaringBitmap::new(),
                        };
                        new_postings.insert(hmac, loaded);
                        new_postings.get_mut(&hmac).unwrap()
                    };
                    bm.insert(doc_id);
                }
            }

            seq_tbl
                .insert(tid, next_id)
                .map_err(|e| SearchError::Db(e.to_string()))?;

            let mut buf = Vec::new();
            for (hmac, bm) in &new_postings {
                buf.clear();
                bm.serialize_into(&mut buf)?;
                post_tbl
                    .insert((tid, hmac.as_slice()), buf.as_slice())
                    .map_err(|e| SearchError::Db(e.to_string()))?;
            }
        }

        write_txn
            .commit()
            .map_err(|e| SearchError::Db(e.to_string()))?;
        Ok(docs.len())
    }

    /// Executes a tenant-scoped boolean query (`AND`, `OR`, `NOT`, left-to-right).
    /// Example: `"invoice AND 2026 NOT draft"`.
    pub fn search_query(
        &self,
        tenant: &TenantContext,
        k_index: &SecretBytes<32>,
        query: &str,
    ) -> Result<Vec<String>> {
        let parts: Vec<&str> = query.split_whitespace().collect();
        if parts.is_empty() {
            return Err(SearchError::InvalidQuery("empty query".to_string()));
        }

        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| SearchError::Db(e.to_string()))?;
        let post_tbl = read_txn
            .open_table(POSTINGS_TABLE)
            .map_err(|e| SearchError::Db(e.to_string()))?;
        let doc_tbl = read_txn
            .open_table(DOC_CATALOG_TABLE)
            .map_err(|e| SearchError::Db(e.to_string()))?;

        let tid = tenant.tenant_id.as_str();
        let fetch_bitmap = |term: &str| -> Result<RoaringBitmap> {
            let hmac = compute_blind_token(tenant, k_index, term);
            match post_tbl
                .get((tid, hmac.as_slice()))
                .map_err(|e| SearchError::Db(e.to_string()))?
            {
                Some(bytes) => Ok(RoaringBitmap::deserialize_from(bytes.value())?),
                None => Ok(RoaringBitmap::new()),
            }
        };

        let mut current = fetch_bitmap(parts[0])?;
        let mut i = 1;
        while i < parts.len() {
            let op = parts[i].to_uppercase();
            if op == "AND" || op == "OR" || op == "NOT" {
                let term = parts
                    .get(i + 1)
                    .ok_or_else(|| SearchError::InvalidQuery(format!("missing operand after {op}")))?;
                let rhs = fetch_bitmap(term)?;
                match op.as_str() {
                    "AND" => current &= rhs,
                    "OR" => current |= rhs,
                    "NOT" => current -= rhs,
                    _ => unreachable!(),
                }
                i += 2;
            } else {
                // Implicit AND
                let rhs = fetch_bitmap(parts[i])?;
                current &= rhs;
                i += 1;
            }
        }

        let mut results = Vec::with_capacity(current.len() as usize);
        for doc_id in current.iter() {
            if let Some(key) = doc_tbl
                .get((tid, doc_id))
                .map_err(|e| SearchError::Db(e.to_string()))?
            {
                results.push(key.value().to_string());
            }
        }
        Ok(results)
    }

    /// Returns the number of distinct HMAC posting keys stored for a tenant (for isolation/overhead tests).
    pub fn posting_key_count(&self, tenant_id: &str) -> Result<usize> {
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| SearchError::Db(e.to_string()))?;
        let post_tbl = read_txn
            .open_table(POSTINGS_TABLE)
            .map_err(|e| SearchError::Db(e.to_string()))?;
        let mut count = 0usize;
        for entry in post_tbl
            .iter()
            .map_err(|e| SearchError::Db(e.to_string()))?
        {
            let (k, _) = entry.map_err(|e| SearchError::Db(e.to_string()))?;
            if k.value().0 == tenant_id {
                count += 1;
            }
        }
        Ok(count)
    }
}
