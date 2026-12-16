# PQWrap — Organization User & Deployment Guide

This guide explains how an organization (for example, **FinSafe Corp**, a FinTech or Healthcare company storing terabytes of encrypted documents on AWS S3, Cloudflare R2, or MinIO) sets up and uses **PQWrap** step by step.

---

## 1. Why Organizations Use PQWrap

1. **Upgrade Legacy Archives Without Re-Uploading Data:**
   Organizations store millions of files encrypted with classical RSA-2048/ECC Data Encryption Keys (DEKs), making them vulnerable to *Harvest Now, Decrypt Later* (HNDL) quantum attacks. Traditional re-encryption downloads, decrypts, re-encrypts, and re-uploads every file—incurring massive S3 egress/API costs and days of downtime. PQWrap reads only the first `4 KB` header (`Range: bytes=0-4095`), re-wraps the DEK under **Hybrid `X25519 + ML-KEM-768`**, signs it with **`ML-DSA-65`**, and writes a `4.5 KB` `.pqenv` envelope back to storage (**99.9959% bandwidth savings** at `100 MB`).
2. **Search Encrypted Storage Without Decrypting:**
   PQWrap builds a tenant-isolated `HMAC-SHA3-256` blind index (`redb` + `RoaringBitmap`), allowing boolean queries (`AND` / `OR` / `NOT`) across **1,000,000 documents in ~4.95 ms** without exposing plaintext keywords.
3. **Auditor-Ready Compliance Proofs (CBOM):**
   Every upgraded object emits an `ML-DSA-65`-signed Cryptographic Bill of Materials (CBOM) record.

---

## 2. Where PQWrap Runs (Deployment Models)

### Option A: Self-Hosted Inside Your Own VPC (Recommended for Regulated Enterprises)
* Deploy `pqwrap-api` (or the `pqwrap:0.1.0` Docker container) on a small Linux VM (`2 vCPU, 2 GB RAM`) in the **same cloud region** as your S3/R2/MinIO bucket.
* Plaintext keys and data **never leave your private cloud network**.

### Option B: Hosted Multi-Tenant SaaS
* Run `pqwrap-api` centrally as a multi-tenant control plane. Each customer organization receives an isolated `tenant_id`, its own `AES-256-GCM`-sealed key bundle, per-tenant salted blind-index tokens, and a dedicated `pqw_...` Bearer API key.

---

## 3. Prerequisites

1. **Object Storage Bucket:** AWS S3, Cloudflare R2, MinIO, or GCS (`bucket`, `region`, `access_key`, `secret_key`).
2. **Host Machine:** Linux VM/container with `pqwrap-api` or `pqwrap:0.1.0` Docker image.
3. **Master Seal Key (`PQWRAP_MASTER_KEY`):** A 32-byte (64 hex character) secret used to encrypt tenant keys at rest in `redb`.

---

## 4. Step-by-Step Setup & Usage

### Step 1: Start the PQWrap Control Plane
```bash
export PQWRAP_MASTER_KEY="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
export PQWRAP_S3_ENDPOINT="https://s3.ap-south-1.amazonaws.com" # Optional for AWS; required for MinIO/R2
cargo run --release --bin pqwrap-api
```
* Control Plane UI: `http://127.0.0.1:8080/`
* REST API Base: `http://127.0.0.1:8080/v1`

---

### Step 2: Provision Your Organization (Once)
Via the Web UI (`http://127.0.0.1:8080/`), enter your `tenant_id` (e.g. `finsafe-corp`) and click **Provision**, or call:
```bash
curl -X POST http://127.0.0.1:8080/v1/tenants/finsafe-corp/provision
```
Response:
```json
{
  "tenant_id": "finsafe-corp",
  "namespace_hash_hex": "6f669e87d308...",
  "api_key": "pqw_8f3a...",
  "status": "provisioned"
}
```
> **Important:** Save the returned `pqw_...` API key securely. Only its `SHA3-256` hash is stored on the server, and every subsequent request requires `Authorization: Bearer <api_key>`.

---

### Step 3: Upgrade Existing S3 Objects In-Place
To upgrade `s3://finsafe-vault/2026/kyc-1042.pdf` without downloading its payload:
```bash
curl -X POST http://127.0.0.1:8080/v1/tenants/finsafe-corp/rewrap \
  -H "Authorization: Bearer pqw_8f3a..." \
  -H "Content-Type: application/json" \
  -d '{
    "object_key": "2026/kyc-1042.pdf",
    "bucket": "finsafe-vault",
    "region": "ap-south-1",
    "access_key": "YOUR_AWS_ACCESS_KEY",
    "secret_key": "YOUR_AWS_SECRET_KEY"
  }'
```
PQWrap fetches `bytes=0-4095`, unwraps the legacy DEK in zeroized memory, re-wraps it into `PQENV1`, writes `2026/kyc-1042.pdf.pqenv` (`4,541 B`), and returns the signed CBOM record plus exact `bytes_saved`.

---

### Step 4: Index & Search Encrypted Archives
Index document metadata/keywords into the tenant's isolated blind index:
```bash
curl -X POST http://127.0.0.1:8080/v1/tenants/finsafe-corp/index \
  -H "Authorization: Bearer pqw_8f3a..." \
  -H "Content-Type: application/json" \
  -d '{
    "object_key": "2026/kyc-1042.pdf",
    "text": "kyc 2026 verified mumbai"
  }'
```
Query using boolean operators (`AND`, `OR`, `NOT`) without touching S3 or decrypting payloads:
```bash
curl -H "Authorization: Bearer pqw_8f3a..." \
  "http://127.0.0.1:8080/v1/tenants/finsafe-corp/search?q=kyc%20AND%202026%20NOT%20draft"
```

---

### Step 5: Export Audit Proofs (CBOM) & Usage Metrics
Retrieve all `ML-DSA-65`-signed migration proofs for compliance audits:
```bash
curl -H "Authorization: Bearer pqw_8f3a..." \
  http://127.0.0.1:8080/v1/tenants/finsafe-corp/cbom
```
Check tenant usage & bandwidth savings:
```bash
curl -H "Authorization: Bearer pqw_8f3a..." \
  http://127.0.0.1:8080/v1/tenants/finsafe-corp/usage
```
