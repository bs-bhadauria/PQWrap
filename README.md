# PQWrap — Zero-Knowledge Post-Quantum Envelope Re-Wrapper & Searchable Cloud Storage Engine

**PQWrap** upgrades existing brownfield cloud objects (encrypted with classical RSA-2048/ECC Data Encryption Keys) to quantum-resistant hybrid encryption (`X25519 + ML-KEM-768`, FIPS 203) **in-place**—transferring only the compact cryptographic envelope (`~8.6 KB`) without downloading or re-encrypting the payload—while building a **tenant-isolated, quantum-safe blind index** (`HMAC-SHA3-256` + `RoaringBitmap`) and emitting `ML-DSA-65`-signed Cryptographic Bill of Materials (CBOM) proofs.

---

## Architecture

| Crate | Purpose | Key Primitives |
| :--- | :--- | :--- |
| [`pqwrap-core`](crates/pqwrap-core/src/lib.rs) | `PQENV1` binary framing, hybrid KEM, `ML-DSA-65` signing, `zeroize`, CBOM | `x25519-dalek`, `ml-kem`, `ml-dsa`, `hkdf`, `sha3`, `aes-gcm`, `zeroize` |
| [`pqwrap-storage`](crates/pqwrap-storage/src/lib.rs) | S3/MinIO/R2/SeaweedFS adapter, `Range` header fetch, `.pqenv` re-wrap, byte-meter | `aws-sdk-s3`, `TransferMeter` |
| [`pqwrap-search`](crates/pqwrap-search/src/lib.rs) | Tenant-scoped blind index & boolean query engine (`AND` / `OR` / `NOT`) | `HMAC-SHA3-256`, `redb`, `roaring` |
| [`pqwrap-cli`](crates/pqwrap-cli/src/main.rs) | Self-hosted CLI & reproducible benchmark runner (`pqwrap`) | `clap`, `tokio` |
| [`pqwrap-api`](crates/pqwrap-api/src/lib.rs) | Multi-tenant SaaS REST API gateway & usage metering | `axum`, `tokio` |

### Day-1 Multi-Tenant Hooks
1. **Explicit `tenant_id` propagation** across every core, storage, search, CLI, and API call.
2. **Composite-key partitioning** `(tenant_id, token_hmac)` and `(tenant_id, doc_id)` in `redb`.
3. **Per-tenant salt & key isolation:** `HMAC-SHA3-256(K_index, len(tenant_id) || tenant_id || tenant_salt || len(token) || token)` ensures identical keywords across tenants are cryptographically unlinkable.

---

## Quick Start (CLI & Docker)

### Native Rust Build
```bash
cargo build --release --workspace
cargo test -p pqwrap-core -p pqwrap-search -p pqwrap-api
```

### Docker Release (`pqwrap:0.1.0`)
```bash
docker build -t pqwrap:0.1.0 .
docker run --rm pqwrap:0.1.0 --help
```

### CLI Commands
```bash
# Index encrypted object metadata under a tenant
pqwrap index --db pqwrap_index.rdb --tenant acme-corp --key "archive/inv-2026.enc" --text "invoice 2026 confidential"

# Query the blind index (boolean AND / OR / NOT)
pqwrap search --db pqwrap_index.rdb --tenant acme-corp --query "invoice AND 2026 NOT draft"

# Run S3 migration A/B benchmark (PQWrap In-Place vs. Full Re-Encryption)
pqwrap bench-migration --endpoint http://127.0.0.1:9000 --out results/migration_bench.json

# End-to-end real file (e.g. multi-page PDF) verification on cloud S3 / Tigris
pqwrap demo-file --input ./paper.pdf --output ./restored.pdf --endpoint https://t3.storage.dev --region auto --bucket <bucket> --access-key <key> --secret-key <secret>

# Run blind-index search scale benchmark (10k -> 1M docs)
pqwrap bench-search --include-1m --out results/search_bench.json
```

---

### Multi-Tenant SaaS API (`pqwrap-api`)
> See [docs/USER_GUIDE.md](docs/USER_GUIDE.md) for a step-by-step organization setup and deployment walkthrough.

Start the API server (`0.0.0.0:8080`):
```bash
cargo run --release --bin pqwrap-api
```

| Method & Route | Description |
| :--- | :--- |
| `GET /health` | Liveness & version check |
| `POST /v1/tenants/{tenant_id}/provision` | Provision isolated hybrid KEM, `ML-DSA-65`, and blind-index keys |
| `POST /v1/tenants/{tenant_id}/index` | Index document tokens under tenant's blind index |
| `GET /v1/tenants/{tenant_id}/search?q=...` | Execute tenant-scoped boolean blind-index search |
| `POST /v1/tenants/{tenant_id}/rewrap` | Re-wrap object envelope into `PQENV1` & emit signed CBOM |
| `GET /v1/tenants/{tenant_id}/cbom` | Retrieve `ML-DSA-65`-signed CBOM audit log |
| `GET /v1/tenants/{tenant_id}/usage` | Retrieve tenant usage & billing counters |

---

## Empirical Benchmarks

### 1. Cryptographic Microbenchmarks (`pqwrap-core`, Criterion Release)
| Primitive / Operation | Median Latency |
| :--- | ---: |
| `x25519_encaps` | 37.0 µs |
| `mlkem768_encaps` | 37.8 µs |
| `mlkem768_decaps` | 47.2 µs |
| `hkdf_sha3_256_derive` | 3.02 µs |
| `mldsa65_sign_header` | 686.6 µs |
| `mldsa65_verify_header` | 41.1 µs |
| `full_rewrap_signed_pqenv1` | 558.5 µs |
| `full_unwrap_verify_pqenv1` | 139.1 µs |

### 2. S3 Migration A/B Benchmarks

#### A. Live Cloud Storage (Backblaze B2 `us-east-005` over Internet)
| Object Size | PQWrap Bytes | Baseline Bytes | Bandwidth Savings ($\eta_{\text{BW}}$) | PQWrap p50 | Baseline p50 | Speedup |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **10 KB** | 8,637 B | 25,374 B | 65.9612% | 1,341.37 ms | 1,901.02 ms | 1.4x |
| **1 MB** | 8,637 B | 2,102,046 B | 99.5891% | 1,624.54 ms | 4,034.57 ms | 2.5x |
| **10 MB** | 8,637 B | 20,976,414 B | **99.9588%** | 1,717.07 ms | 19,615.18 ms | **11.4x** |
| **100 MB** | 8,637 B | 209,720,094 B | **99.9959%** | **1,770.24 ms** | **141,481.93 ms** | **79.9x** |

#### B. Live Cloud Storage (Tigris Data `t3.storage.dev` over Internet)
| Object Size | PQWrap Bytes | Baseline Bytes | Bandwidth Savings ($\eta_{\text{BW}}$) | PQWrap p50 | Baseline p50 | Speedup |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **10 KB** | 8,637 B | 25,374 B | 65.9612% | 1,325.88 ms | 1,654.84 ms | 1.2x |
| **1 MB** | 8,637 B | 2,102,046 B | 99.5891% | 811.09 ms | 1,999.67 ms | 2.5x |
| **10 MB** | 8,637 B | 20,976,414 B | **99.9588%** | 835.20 ms | 13,413.73 ms | **16.1x** |
| **100 MB** | 8,637 B | 209,720,094 B | **99.9959%** | **873.18 ms** | **103,144.05 ms** | **118.1x** |

#### C. Real Multi-Page PDF End-to-End Verification (`pqwrap demo-file` on Tigris Data)
* **Input:** `Asynchronous_FL_Research_Paper.pdf` (`1,960,588 B`, SHA-256 `c95693606cd087851fa7b14bc7e80076a00026604c227f7c41ee3ea48c1a57b4`)
* **In-Place PQC Re-Wrap:** Uploaded `4,541 B` `PQENV1` header (`8,637 B` total network transfer, **~99.78% savings** vs. full re-encrypt)
* **Tamper Rejection:** 1-bit flip in signed header rejected with `SignatureInvalid`
* **Decryption & Integrity:** Restored `1,960,588 B` PDF from `.pqenv` + PQC key with **`Exact byte-for-byte match: true`**

#### D. Local S3-Compatible Storage (SeaweedFS 4.58)
| Object Size | PQWrap Bytes | Baseline Bytes | Bandwidth Savings ($\eta_{\text{BW}}$) | PQWrap p50 | Baseline p50 | Speedup |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **10 KB** | 8,637 B | 25,374 B | 65.9612% | 5.00 ms | 4.37 ms | 0.9x |
| **1 MB** | 8,637 B | 2,102,046 B | 99.5891% | 4.43 ms | 16.37 ms | 3.7x |
| **10 MB** | 8,637 B | 20,976,414 B | **99.9588%** | 8.71 ms | 114.70 ms | **13.2x** |
| **100 MB** | 8,637 B | 209,720,094 B | **99.9959%** | **7.33 ms** | **1,019.16 ms** | **139.0x** |

### 3. Blind-Index Search Scale Benchmark (`redb` + `RoaringBitmap`)
| Indexed Docs | Index Time | DB Size | Query p50 | Query p95 | Query p99 |
| :--- | ---: | ---: | ---: | ---: | ---: |
| **10,000** | 133.9 ms | 2,580 KB | 0.063 ms | 0.095 ms | 0.109 ms |
| **100,000** | 882.3 ms | 16,972 KB | 0.323 ms | 0.462 ms | 0.555 ms |
| **1,000,000** | 10,206.0 ms | 132,108 KB | **4.953 ms** | 5.837 ms | **9.393 ms** |
