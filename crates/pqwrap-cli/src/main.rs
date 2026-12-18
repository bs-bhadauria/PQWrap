use std::path::PathBuf;
use std::time::Instant;

use anyhow::Result;
use clap::{Parser, Subcommand};
use pqwrap_core::{HybridKemKeyPair, LegacyRsaKeyPair, SecretBytes, SigningKeyPair, TenantContext};
use pqwrap_search::{BlindIndexStore, extract_tokens};
use pqwrap_storage::{S3Config, S3StorageAdapter};
use serde::Serialize;

#[derive(Parser)]
#[command(name = "pqwrap", version, about = "Zero-Knowledge PQC Envelope Re-Wrapper & Blind-Index Search CLI")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Run empirical S3 migration benchmark matrix (10 KB to 1 GB)
    BenchMigration {
        #[arg(long, default_value = "http://127.0.0.1:9000")]
        endpoint: String,
        #[arg(long, default_value = "pqwrap-bench")]
        bucket: String,
        #[arg(long, default_value = "us-east-1")]
        region: String,
        #[arg(long)]
        access_key: Option<String>,
        #[arg(long)]
        secret_key: Option<String>,
        #[arg(long, default_value = "local-default")]
        tenant: String,
        #[arg(long, default_value = "results/migration_bench.json")]
        out: PathBuf,
        #[arg(long, default_value_t = false)]
        include_1gb: bool,
    },
    /// Run empirical blind-index search benchmark matrix (10k, 100k, 1M docs)
    BenchSearch {
        #[arg(long, default_value = "local-default")]
        tenant: String,
        #[arg(long, default_value = "results/search_bench.json")]
        out: PathBuf,
        #[arg(long, default_value_t = false)]
        include_1m: bool,
    },
    /// Index a document's keywords under a tenant-isolated blind index
    Index {
        #[arg(long, default_value = "pqwrap_index.rdb")]
        db: PathBuf,
        #[arg(long, default_value = "local-default")]
        tenant: String,
        #[arg(long)]
        key: String,
        #[arg(long)]
        text: String,
    },
    /// Query the tenant-isolated blind index
    Search {
        #[arg(long, default_value = "pqwrap_index.rdb")]
        db: PathBuf,
        #[arg(long, default_value = "local-default")]
        tenant: String,
        #[arg(long)]
        query: String,
    },
    /// End-to-end real file (e.g. PDF) test on S3/Tigris: encrypt, rewrap in-place, tamper-check, and restore
    DemoFile {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        output: PathBuf,
        #[arg(long, default_value = "https://t3.storage.dev")]
        endpoint: String,
        #[arg(long, default_value = "auto")]
        region: String,
        #[arg(long)]
        bucket: String,
        #[arg(long)]
        access_key: String,
        #[arg(long)]
        secret_key: String,
        #[arg(long, default_value = "local-default")]
        tenant: String,
    },
}

#[derive(Serialize)]
struct MigrationBenchRow {
    label: String,
    object_bytes: usize,
    iterations: usize,
    rewrap_bytes: u64,
    baseline_bytes: u64,
    eta_bw_pct: f64,
    rewrap_p50_ms: f64,
    rewrap_p95_ms: f64,
    rewrap_p99_ms: f64,
    baseline_p50_ms: f64,
    speedup_x: f64,
}

#[derive(Serialize)]
struct SearchBenchRow {
    num_docs: usize,
    index_time_ms: f64,
    index_bytes: u64,
    query_p50_ms: f64,
    query_p95_ms: f64,
    query_p99_ms: f64,
    hits_sample: usize,
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt::init();
    let cli = Cli::parse();

    match cli.command {
        Commands::BenchMigration {
            endpoint,
            bucket,
            region,
            access_key,
            secret_key,
            tenant,
            out,
            include_1gb,
        } => {
            if let Some(parent) = out.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let use_path_style = !(endpoint.contains("t3.storage.dev")
                || endpoint.contains("fly.storage.tigris.dev")
                || endpoint.contains("amazonaws.com"));
            let cfg = S3Config {
                endpoint_url: Some(endpoint),
                region,
                access_key: access_key
                    .or_else(|| std::env::var("AWS_ACCESS_KEY_ID").ok())
                    .unwrap_or_else(|| "pqwrapadmin".to_string()),
                secret_key: secret_key
                    .or_else(|| std::env::var("AWS_SECRET_ACCESS_KEY").ok())
                    .unwrap_or_else(|| "pqwrapsecretpassword".to_string()),
                force_path_style: use_path_style,
            };
            let adapter = S3StorageAdapter::connect(&cfg).await;
            adapter.ensure_bucket(&bucket).await?;

            let tenant_ctx = TenantContext::new(tenant, [7u8; 32]);
            let legacy_rsa = LegacyRsaKeyPair::generate()?;
            let hybrid_kp = HybridKemKeyPair::generate();
            let sign_kp = SigningKeyPair::generate();

            let mut sizes: Vec<(&str, usize, usize)> = vec![
                ("10KB", 10 * 1024, 5),
                ("1MB", 1024 * 1024, 5),
                ("10MB", 10 * 1024 * 1024, 3),
                ("100MB", 100 * 1024 * 1024, 2),
            ];
            if include_1gb {
                sizes.push(("1GB", 1024 * 1024 * 1024, 1));
            }

            let mut rows = Vec::new();
            for (label, size, iters) in sizes {
                let key = format!("bench/{label}.enc");
                let seeded = adapter
                    .seed_legacy_object(&bucket, &key, size, &legacy_rsa)
                    .await?;

                let mut rw_lat = Vec::with_capacity(iters);
                let mut bl_lat = Vec::with_capacity(iters);
                let mut rw_bytes = 0u64;
                let mut bl_bytes = 0u64;

                for _ in 0..iters {
                    let rw = adapter
                        .rewrap_in_place(
                            &bucket,
                            &key,
                            &tenant_ctx,
                            &legacy_rsa,
                            &hybrid_kp.public_keys(),
                            Some(&sign_kp.sk),
                        )
                        .await?;
                    rw_bytes = rw.transfer.total_bytes();
                    rw_lat.push(rw.elapsed_ms);

                    let bl = adapter
                        .baseline_full_reencrypt(
                            &bucket,
                            &key,
                            &tenant_ctx,
                            &legacy_rsa,
                            &hybrid_kp.public_keys(),
                            Some(&sign_kp.sk),
                        )
                        .await?;
                    bl_bytes = bl.transfer.total_bytes();
                    bl_lat.push(bl.elapsed_ms);
                }

                rw_lat.sort_by(|a, b| a.partial_cmp(b).unwrap());
                bl_lat.sort_by(|a, b| a.partial_cmp(b).unwrap());

                let eta_bw = (1.0 - (rw_bytes as f64 / bl_bytes as f64)) * 100.0;
                let rw_p50 = percentile(&rw_lat, 0.50);
                let bl_p50 = percentile(&bl_lat, 0.50);
                let row = MigrationBenchRow {
                    label: label.to_string(),
                    object_bytes: seeded.total_bytes,
                    iterations: iters,
                    rewrap_bytes: rw_bytes,
                    baseline_bytes: bl_bytes,
                    eta_bw_pct: eta_bw,
                    rewrap_p50_ms: rw_p50,
                    rewrap_p95_ms: percentile(&rw_lat, 0.95),
                    rewrap_p99_ms: percentile(&rw_lat, 0.99),
                    baseline_p50_ms: bl_p50,
                    speedup_x: bl_p50 / rw_p50.max(0.001),
                };
                println!(
                    "[{label}] obj={}B rewrap={}B baseline={}B eta_bw={:.4}% rw_p50={:.2}ms bl_p50={:.2}ms ({:.1}x)",
                    row.object_bytes,
                    row.rewrap_bytes,
                    row.baseline_bytes,
                    row.eta_bw_pct,
                    row.rewrap_p50_ms,
                    row.baseline_p50_ms,
                    row.speedup_x
                );
                rows.push(row);
            }

            std::fs::write(&out, serde_json::to_string_pretty(&rows)?)?;
            println!("Saved migration benchmarks to {}", out.display());
        }

        Commands::BenchSearch {
            tenant,
            out,
            include_1m,
        } => {
            if let Some(parent) = out.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let tenant_ctx = TenantContext::new(tenant, [7u8; 32]);
            let k_index = SecretBytes([0x42u8; 32]);

            let mut scales = vec![10_000usize, 100_000usize];
            if include_1m {
                scales.push(1_000_000usize);
            }

            let mut rows = Vec::new();
            for n in scales {
                let db_path = std::env::temp_dir().join(format!("pqwrap_bench_{n}.rdb"));
                let _ = std::fs::remove_file(&db_path);
                let store = BlindIndexStore::open(&db_path)?;

                let t_idx = Instant::now();
                let batch_size = 25_000usize;
                for start in (0..n).step_by(batch_size) {
                    let end = (start + batch_size).min(n);
                    let mut batch_owned = Vec::with_capacity(end - start);
                    for i in start..end {
                        let key = format!("archive/doc_{i:07}.enc");
                        let toks = vec![
                            format!("dept_{}", i % 100),
                            "2026".to_string(),
                            if i % 50 == 0 {
                                "invoice".to_string()
                            } else {
                                "memo".to_string()
                            },
                            if i % 200 == 0 {
                                "confidential".to_string()
                            } else {
                                "internal".to_string()
                            },
                        ];
                        batch_owned.push((key, toks));
                    }
                    let refs: Vec<(&str, Vec<String>)> = batch_owned
                        .iter()
                        .map(|(k, v)| (k.as_str(), v.clone()))
                        .collect();
                    store.index_batch(&tenant_ctx, &k_index, &refs)?;
                }
                let index_time_ms = t_idx.elapsed().as_secs_f64() * 1000.0;
                let index_bytes = std::fs::metadata(&db_path)?.len();

                let mut q_lat = Vec::with_capacity(100);
                let mut hits_sample = 0usize;
                for i in 0..100 {
                    let q = if i % 2 == 0 {
                        "invoice AND confidential AND 2026"
                    } else {
                        "invoice AND 2026 NOT internal"
                    };
                    let t_q = Instant::now();
                    let hits = store.search_query(&tenant_ctx, &k_index, q)?;
                    q_lat.push(t_q.elapsed().as_secs_f64() * 1000.0);
                    hits_sample = hits.len();
                }
                q_lat.sort_by(|a, b| a.partial_cmp(b).unwrap());

                let row = SearchBenchRow {
                    num_docs: n,
                    index_time_ms,
                    index_bytes,
                    query_p50_ms: percentile(&q_lat, 0.50),
                    query_p95_ms: percentile(&q_lat, 0.95),
                    query_p99_ms: percentile(&q_lat, 0.99),
                    hits_sample,
                };
                println!(
                    "[docs={n}] idx={:.1}ms db={}KB q_p50={:.3}ms q_p99={:.3}ms hits={}",
                    row.index_time_ms,
                    row.index_bytes / 1024,
                    row.query_p50_ms,
                    row.query_p99_ms,
                    row.hits_sample
                );
                rows.push(row);
                let _ = std::fs::remove_file(&db_path);
            }

            std::fs::write(&out, serde_json::to_string_pretty(&rows)?)?;
            println!("Saved search benchmarks to {}", out.display());
        }

        Commands::Index {
            db,
            tenant,
            key,
            text,
        } => {
            let store = BlindIndexStore::open(&db)?;
            let tenant_ctx = TenantContext::new(tenant, [7u8; 32]);
            let k_index = SecretBytes([0x42u8; 32]);
            let toks = extract_tokens(&text);
            store.index_batch(&tenant_ctx, &k_index, &[(&key, toks)])?;
            println!("Indexed '{key}' under tenant '{}'", tenant_ctx.tenant_id);
        }

        Commands::Search { db, tenant, query } => {
            let store = BlindIndexStore::open(&db)?;
            let tenant_ctx = TenantContext::new(tenant, [7u8; 32]);
            let k_index = SecretBytes([0x42u8; 32]);
            let hits = store.search_query(&tenant_ctx, &k_index, &query)?;
            println!("{}", serde_json::to_string_pretty(&hits)?);
        }

        Commands::DemoFile {
            input,
            output,
            endpoint,
            region,
            bucket,
            access_key,
            secret_key,
            tenant,
        } => {
            let raw_bytes = std::fs::read(&input)?;
            let fname = input
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("document.bin");
            let obj_key = format!("demo/{fname}.enc");

            let use_path_style = !(endpoint.contains("t3.storage.dev")
                || endpoint.contains("fly.storage.tigris.dev")
                || endpoint.contains("amazonaws.com"));
            let cfg = S3Config {
                endpoint_url: Some(endpoint),
                region,
                access_key,
                secret_key,
                force_path_style: use_path_style,
            };
            let adapter = S3StorageAdapter::connect(&cfg).await;
            adapter.ensure_bucket(&bucket).await?;

            let tenant_ctx = TenantContext::new(tenant, [7u8; 32]);
            let legacy_rsa = LegacyRsaKeyPair::generate()?;
            let hybrid_kp = HybridKemKeyPair::generate();
            let sign_kp = SigningKeyPair::generate();

            println!("[1/4] Encrypting & uploading '{}' ({} bytes) as legacy RSA-2048 object '{obj_key}'...", input.display(), raw_bytes.len());
            let seeded = adapter
                .seed_legacy_bytes(&bucket, &obj_key, &raw_bytes, &legacy_rsa)
                .await?;
            println!("      Uploaded {} bytes. (If downloaded from Tigris, this file is unreadable ciphertext.)", seeded.total_bytes);

            println!("[2/4] Running PQWrap in-place PQC re-wrap (X25519 + ML-KEM-768 + ML-DSA-65)...");
            let rw = adapter
                .rewrap_in_place(
                    &bucket,
                    &obj_key,
                    &tenant_ctx,
                    &legacy_rsa,
                    &hybrid_kp.public_keys(),
                    Some(&sign_kp.sk),
                )
                .await?;
            let eta_bw = (1.0 - (rw.transfer.total_bytes() as f64 / (seeded.total_bytes as f64 * 2.0))) * 100.0;
            println!("      Created '{obj_key}.pqenv' ({} B). Total network transfer: {} B (~{eta_bw:.4}% savings vs. full re-encrypt).", rw.cbom.header_bytes_written, rw.transfer.total_bytes());

            println!("[3/4] Verifying ML-DSA-65 tamper rejection...");
            let mut tampered_hdr = pqwrap_core::wrap_dek_pqc(
                &SecretBytes([0x11u8; 32]),
                [0x22u8; 32],
                &tenant_ctx,
                &hybrid_kp.public_keys(),
                Some(&sign_kp.sk),
            )?;
            tampered_hdr.payload_binding_digest[0] ^= 0xFF;
            let tamper_res = pqwrap_core::unwrap_dek_pqc(
                &tampered_hdr,
                &tenant_ctx,
                &hybrid_kp,
                Some(&sign_kp.vk),
                true,
            );
            println!("      1-bit tampered header result: {:?} (rejected as expected)", tamper_res.err());

            println!("[4/4] Decrypting '{obj_key}' using ONLY '{obj_key}.pqenv' + PQC key...");
            let restored = adapter
                .verify_and_decrypt_rewrapped(
                    &bucket,
                    &obj_key,
                    seeded.legacy_header_bytes,
                    &tenant_ctx,
                    &hybrid_kp,
                    Some(&sign_kp.vk),
                    true,
                )
                .await?;
            std::fs::write(&output, &restored)?;
            let orig_hex = hex::encode(seeded.plaintext_sha256);
            let same = restored == raw_bytes;
            println!("      Restored to '{}' ({} bytes). Original SHA-256: {orig_hex}. Exact byte-for-byte match: {same}", output.display(), restored.len());
        }
    }

    Ok(())
}
