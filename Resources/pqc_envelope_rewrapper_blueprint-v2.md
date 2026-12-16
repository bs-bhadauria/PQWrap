# Project Blueprint: Zero-Knowledge Post-Quantum Envelope Re-Wrapper & Searchable Cloud Storage Engine

**Document Version:** 2.0 (Updated with Multi-Tenant Readiness & Phased SaaS Strategy)  
**Target Execution Environment:** Antigravity Agentic Workspace  
**Project Type:** Open-Source Security Infrastructure Tool -> Research-Backed Multi-Tenant SaaS Product  
**Core Domain:** Post-Quantum Cryptography (PQC), Cloud Storage Security, Searchable Symmetric Encryption (SSE)

---

## 1. Executive Summary

Organizations store petabytes of sensitive data in cloud object storage (AWS S3, Cloudflare R2, MinIO, Google Cloud Storage) encrypted using classical envelope encryption (RSA-2048/4096 or ECDH P-256/X25519 wrapping AES-256 Data Encryption Keys). These archives are prime targets for **Harvest Now, Decrypt Later (HNDL)** attacks, where adversaries exfiltrate encrypted blobs today to decrypt them once cryptographically relevant quantum computers (CRQCs) arrive.

While cloud providers now support post-quantum algorithms (such as **ML-KEM-768** / FIPS 203) for *newly uploaded* files, migrating **existing brownfield archives** currently requires downloading, decrypting, re-encrypting, and re-uploading entire objects—incurring prohibitive egress fees, high I/O latency, broken object audit trails, and temporary plaintext exposure. Furthermore, migrating to client-side PQC encryption destroys native cloud search capabilities.

This project introduces a **Zero-Knowledge PQC Envelope Re-Wrapper and Blind-Index Search Engine**: a streaming cryptographic migration and query system that upgrades legacy encrypted cloud objects to quantum-resistant hybrid encryption (`X25519 + ML-KEM-768`) **in-place** (by fetching and rewriting only the compact cryptographic header/metadata) while generating a **quantum-safe searchable blind index** (`HMAC-SHA3-256`) for zero-knowledge queries without client-side bulk decryption.

### Strategic Delivery Model ("Core First, SaaS Wrapper Later")
The system is architected to be built and validated in **three progressive stages** without requiring code rewrites:
1. **Stage 1 (Research & Core Engine):** Build the cryptographic core, in-place storage adapter, and empirical benchmark suite with lightweight Day-1 tenant isolation hooks (`tenant_id` namespacing).
2. **Stage 2 (Open-Source CLI / Self-Hosted Tool):** Release the core engine as a developer-friendly CLI and Docker container for single-tenant self-hosted deployments.
3. **Stage 3 (Multi-Tenant Hosted SaaS):** Wrap the proven core engine with authentication, billing, and a multi-tenant web control plane once core performance and research metrics are verified.

---

## 2. Current Market Status & State of the Art

### 2.1 What Already Exists in Production
1. **NIST PQC Standardization (2024–2026):** NIST finalized FIPS 203 (**ML-KEM**, formerly CRYSTALS-Kyber) for key encapsulation and FIPS 204 (**ML-DSA**, formerly CRYSTALS-Dilithium) / FIPS 205 (**SLH-DSA**) for digital signatures.
2. **Greenfield Cloud KMS Support:** AWS KMS, Google Cloud KMS, and Cloudflare support hybrid post-quantum TLS and hybrid KEM operations for *new* encryption workflows.
3. **Open-Source Cryptographic Libraries:** Mature implementations exist via Open Quantum Safe (`liboqs`), OpenSSL 3.5+, Cloudflare `circl` (Go), and RustCrypto (`ml-kem`, `x25519-dalek`).

### 2.2 Where Current Solutions Fail (The Unsolved Market Gaps)
* **Gap 1 — The Brownfield Migration Bottleneck:** Existing tools treat PQC upgrade as a full object rewrite (`Download -> Decrypt Payload -> Re-Encrypt Payload -> Upload`). For a 100 TB archive with 10 million objects, full re-encryption wastes massive bandwidth, compute, and S3 API PUT/GET costs, while altering object timestamps and breaking immutable compliance logs.
* **Gap 2 — Loss of Searchability Under Zero-Knowledge PQC:** Once enterprises enforce client-side PQC envelope encryption to prevent cloud provider snooping or HNDL exposure, standard server-side indexing breaks. Users cannot query tags, filenames, or document keywords without downloading and decrypting entire buckets locally.
* **Gap 3 — Lack of Crypto-Agile Key Versioning & Auditability:** Most custom encryption wrappers hardcode a single key structure rather than supporting deterministic, authenticated header framing (`AAD` binding) that allows seamless future upgrades (e.g., `ML-KEM-768` to `ML-KEM-1024` or `HQC`) with cryptographic proof of migration.

---

## 3. Problem Statement & Core Objectives

### 3.1 Formal Problem Statement
Given a cloud object $O_i = (H_{	ext{classical}}, C_{	ext{payload}})$ belonging to tenant $T_k$, where $C_{	ext{payload}} = 	ext{AES-256-GCM}(	ext{DEK}_i, M_i)$ is an immutable ciphertext payload and $H_{	ext{classical}}$ is a header containing $	ext{Encap}_{	ext{RSA/ECC}}(	ext{KEK}_{	ext{old}}, 	ext{DEK}_i)$:
1. **In-Place Envelope Upgrade:** Transform $O_i ightarrow O'_i = (H_{	ext{PQC}}, C_{	ext{payload}})$ such that $	ext{DEK}_i$ is re-encapsulated under a hybrid post-quantum key encapsulation mechanism ($	ext{X25519} \parallel 	ext{ML-KEM-768}$) **without reading, transferring, or modifying $C_{	ext{payload}}$**.
2. **Zero-Knowledge Multi-Tenant Blind Search Index:** Construct a tenant-isolated, collision-resistant blind index $I(T_k, O'_i)$ enabling exact-match and multi-keyword boolean queries over encrypted metadata/content without revealing plaintext tokens, query patterns, or cross-tenant correlations to the storage provider.
3. **Cryptographic Integrity & Proof:** Guarantee that header replacement cannot be stripped, downgraded, or mismatched with $C_{	ext{payload}}$ via Authenticated Associated Data (AAD) binding and post-quantum digital signatures (`ML-DSA-65`).

---

## 4. Proposed Architecture & Cryptographic Protocol

### 4.1 System Components
1. **Header Framing & Range-Fetch Engine (Data Plane):**
   * Uses HTTP `Range` requests (`bytes=0-4095`) and S3 Object Metadata / Multipart Copy-with-Metadata APIs to isolate the cryptographic envelope header from the encrypted payload body.
2. **Enclave / Memory-Safe Re-Wrapping Core (Crypto Plane):**
   * Unwraps the legacy $	ext{DEK}_i$ inside locked memory (`mlock` / zeroized buffers in Rust or Go).
   * Performs Hybrid Key Encapsulation (`X25519 + ML-KEM-768`) to derive a new hybrid Key Encryption Key ($	ext{KEK}_{	ext{hybrid}}$) via `HKDF-SHA3-256`.
   * Wraps $	ext{DEK}_i$ using `AES-256-KW` (RFC 3394) or `AES-256-GCM` and signs the new header manifest with `ML-DSA-65`.
3. **Tenant-Isolated PQC-Safe Blind Indexer (Search Plane):**
   * Extracts normalized tokens (tags, titles, or extracted document keywords during initial ingest or authorized audit).
   * Computes deterministic, tenant-scoped keyed pseudonyms using `HMAC-SHA3-256(K_index, tenant_id || tenant_salt || token)` (256-bit security against Grover's quantum search algorithm).
   * Stores postings in an encrypted inverted index partitioned by `tenant_id` (e.g., encrypted SQLite/redb shard with Roaring Bitmaps).
4. **Cryptographic Bill of Materials (CBOM) & Audit Ledger:**
   * Emits verifiable JSON/CBOR migration proofs scoped by `tenant_id`, recording pre-migration algorithm, post-migration hybrid suite, object ETag/SHA-256 digest, and `ML-DSA-65` signature.

### 4.2 Binary Envelope Header Specification (`PQENV v1`)
```text
+-------------------------------------------------------------------+
| Magic Bytes (6B): "PQENV1" | Version (1B) | Suite ID (1B)         |
+-------------------------------------------------------------------+
| Tenant Key Namespace Hash (16 bytes - Truncated SHA3-256)         |
+-------------------------------------------------------------------+
| Classical Ephemeral PubKey (X25519: 32 bytes)                     |
+-------------------------------------------------------------------+
| Post-Quantum KEM Ciphertext (ML-KEM-768: 1,088 bytes)             |
+-------------------------------------------------------------------+
| Wrapped DEK + Auth Tag (AES-256-GCM / KW: 48 bytes)               |
+-------------------------------------------------------------------+
| Payload SHA-256 Binding Digest (32 bytes)                         |
+-------------------------------------------------------------------+
| ML-DSA-65 Header Signature (3,309 bytes) [Optional Strict Mode]   |
+-------------------------------------------------------------------+
Total Header Footprint: ~1.2 KB (unsigned) / ~4.5 KB (ML-DSA signed)
```

### 4.3 Hybrid Key Derivation & Re-Wrapping Flow
1. **Unwrap Legacy DEK:**
   $$	ext{DEK}_i = 	ext{Unwrap}_{	ext{classical}}(	ext{SK}_{	ext{legacy}}(T_k), H_{	ext{classical}}.	ext{wrapped\_dek})$$
2. **Generate Hybrid Shared Secret:**
   $$(ct_{	ext{pq}}, ss_{	ext{pq}}) \leftarrow 	ext{ML-KEM-768.Encaps}(	ext{PK}_{	ext{pq}}(T_k))$$
   $$(pk_{	ext{cl}}, ss_{	ext{cl}}) \leftarrow 	ext{X25519.Encaps}(	ext{PK}_{	ext{cl}}(T_k))$$
   $$	ext{KEK}_{	ext{hybrid}} = 	ext{HKDF-SHA3-256}(	ext{salt}, ss_{	ext{cl}} \parallel ss_{	ext{pq}}, 	ext{"PQENV-v1-KEK-"} \parallel T_k)$$
3. **Re-Wrap DEK with Payload & Tenant Binding:**
   $$	ext{AAD} = 	ext{Magic} \parallel 	ext{SuiteID} \parallel 	ext{Hash}(T_k) \parallel 	ext{SHA256}(C_{	ext{payload}})$$
   $$C_{	ext{DEK}} = 	ext{AEAD.Encrypt}(	ext{KEK}_{	ext{hybrid}}, 	ext{nonce}, 	ext{DEK}_i, 	ext{AAD})$$
4. **Zeroize Sensitive Memory:** Overwrite $	ext{DEK}_i$, $ss_{	ext{cl}}$, and $ss_{	ext{pq}}$ immediately after wrapping.

---

## 5. Multi-Tenant Architecture & SaaS Evolution Strategy

Rather than building full SaaS infrastructure (auth, billing, UI) prematurely before validating core cryptography and benchmarks, the system follows a **"Day-1 Hooks, Day-2 SaaS Wrapper"** architecture:

### 5.1 What Must Be Built Into the Core From Day 1 (Zero-Rewrite Hooks)
1. **Explicit `tenant_id` Context Propagation:**
   * Every core API, CLI command, key-manager lookup, and re-wrap job accepts a `tenant_id` string (defaulting to `"local-default"` in open-source CLI mode).
2. **Database & Index Schema Partitioning:**
   * Every table in the blind-index store (`blind_index_postings`, `object_manifests`, `cbom_audit_logs`) uses `(tenant_id, ...)` as its leading primary/composite key, enabling instant migration to PostgreSQL Row-Level Security (RLS) or sharded storage later.
3. **Cryptographic Namespace & Salt Isolation:**
   * Each tenant uses an isolated `tenant_salt` and `K_index` for blind-index HMAC computation. Even if Tenant A and Tenant B index the exact same keyword (`"invoice"`), their resulting search tokens are cryptographically unlinkable.

### 5.2 What Is Deferred Until Post-Validation (SaaS Control Plane Layer)
Once the open-source engine and research benchmarks are complete, the following SaaS components attach cleanly on top of the core library without modifying cryptographic code:
* **Identity & Access Management:** OAuth2/OIDC login, organization workspaces, RBAC, and API key provisioning.
* **Cloud Connector Onboarding:** IAM Role assumption (AWS STS `AssumeRole`) and scoped R2/GCS credentials per tenant.
* **Usage Metering & Billing:** Tracking migrated object counts, header bytes processed, and search queries per `tenant_id` for Stripe/Razorpay subscription tiers.
* **Web Dashboard & CBOM Explorer:** Multi-tenant React/Next.js dashboard displaying PQC readiness scores, compliance certificates, and scheduled key-rotation policies.

---

## 6. Recommended Tech Stack (Open-Source & SaaS Ready)

### Option A: High-Performance Systems Stack (Recommended for Production & Benchmarks)
* **Core Engine Language:** **Rust** (memory safety, zero-cost abstractions, `zeroize` crate for guaranteed secret scrubbing).
* **PQC & Classical Cryptography:**
  * `ml-kem` (RustCrypto FIPS 203 implementation) or `oqs` (Open Quantum Safe bindings)
  * `ml-dsa` (FIPS 204 header signing)
  * `x25519-dalek`, `aes-gcm`, `sha3`, `hmac`, `hkdf`
* **Cloud Storage Abstraction:** `opendal` (Apache OpenDAL) or `aws-sdk-s3` (supports S3, Cloudflare R2, MinIO, GCS natively).
* **Search & Metadata Store:** Embedded `redb` or `SQLite` (with `tenant_id` composite keys and Roaring Bitmaps for compressed blind-index posting lists; cleanly upgradable to PostgreSQL + RLS for SaaS).
* **API & SaaS Control Plane (Stage 3):** `Axum` (REST/gRPC API) + Next.js dashboard for CBOM visualization and key rotation policies.

### Option B: Rapid Research & Prototyping Stack
* **Core Language:** **Go** (using Cloudflare's battle-tested `cloudflare/circl` library for hybrid `X25519Kyber768` / `ML-KEM-768` + `aws-sdk-go-v2`).
* **Benchmarking & Analysis:** Python (`matplotlib`, `pandas`, `locust`) for automated empirical evaluation and paper-ready plots.

---

## 7. Research Methodology & Verification Metrics

To ensure this project stands as a **research-backed product** rather than a simple demo, the implementation must include a reproducible benchmarking suite measuring:

### 7.1 Primary Quantitative Metrics
1. **Bandwidth Reduction Ratio ($\eta_{	ext{BW}}$):**
   $$\eta_{	ext{BW}} = 1 - rac{	ext{Bytes Transferred (Header Re-Wrap)}}{	ext{Bytes Transferred (Full Re-Encryption)}}$$
   * *Target Proof:* $>99.9\%$ bandwidth savings on objects $\ge 10	ext{ MB}$ (transferring ~4.5 KB instead of 10 MB–1 GB).
2. **Migration Throughput & Latency (Objects/sec & p50/p95/p99 Latency):**
   * Compare full re-encryption vs. header-only re-wrapping across object sizes: **10 KB, 1 MB, 10 MB, 100 MB, 1 GB** on local MinIO and live S3/R2 buckets.
3. **Cryptographic Overhead Breakdown:**
   * Microbenchmarks (in microseconds) isolating `X25519` encaps, `ML-KEM-768` encaps, `HKDF-SHA3`, `ML-DSA-65` sign/verify, and network RTT.
4. **Blind-Index Search Latency & Isolation Verification:**
   * Query latency (ms) across **10k, 100k, and 1M indexed documents** using `HMAC-SHA3-256` blind indexes vs. client-side download-and-decrypt baseline.
   * Storage overhead of blind index (% of raw corpus size) and cross-tenant token unlinkability tests.
5. **Security & Correctness Proofs:**
   * Automated negative test suite verifying tamper detection (bit-flip in payload invalidates AAD binding; downgrade attempt to classical-only suite fails signature verification; cross-tenant query returns zero leakage).

---

## 8. Phased Execution Roadmap (For Antigravity Workspace)

### Phase 1: Cryptographic Core & Binary Framing (`v0.1-core`)
* Implement `PQENV1` header serialization/deserialization (including the 16-byte `tenant_id` namespace hash).
* Implement hybrid `X25519 + ML-KEM-768` encapsulation, `HKDF-SHA3-256` key derivation, `AES-256-GCM` DEK wrapping, and `ML-DSA-65` header signing.
* Enforce strict memory zeroization (`zeroize`) and AAD binding unit tests.

### Phase 2: In-Place Cloud Storage Adapter (`v0.2-storage`)
* Spin up local **MinIO** (S3-compatible) via Docker for deterministic testing.
* Build legacy object generator (simulating RSA-2048 / X25519 wrapped files of varying sizes).
* Implement `Range`-based header extraction and atomic S3 metadata/header update without payload re-upload.

### Phase 3: Tenant-Scoped PQC Blind Index Search Engine (`v0.3-search`)
* Implement `HMAC-SHA3-256` tokenizer with `tenant_id` + per-tenant cryptographic salt and length padding.
* Build compressed posting-list storage (`(tenant_id, token_hmac) -> RoaringBitmap`) and CLI query interface (`pqvault search --tenant default --query "invoice AND 2026"`).

### Phase 4: Empirical Benchmarking & Research Proof Suite (`v0.4-research`)
* Run automated benchmark matrix (10 KB to 1 GB objects; 1k to 1M index entries).
* Export verified CSV/JSON metrics and generate comparative performance graphs proving bandwidth, latency, and search speedups.

### Phase 5: Open-Source Release & Multi-Tenant SaaS Wrapper (`v1.0-saas`)
* Package core engine as an open-source CLI + Docker release.
* Build the multi-tenant `Axum` API gateway, OAuth/IAM bucket onboarding, usage metering, and CBOM web dashboard on top of the existing `tenant_id` hooks.
