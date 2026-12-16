use pqwrap_core::{SecretBytes, TenantContext};
use pqwrap_search::{BlindIndexStore, compute_blind_token, extract_tokens};
use std::time::Instant;

#[test]
fn test_boolean_search_and_cross_tenant_isolation() {
    let dir = std::env::temp_dir().join(format!("pqwrap_search_test_{}.rdb", std::process::id()));
    let _ = std::fs::remove_file(&dir);
    let store = BlindIndexStore::open(&dir).expect("open redb");

    let tenant_a = TenantContext::new("tenant-alpha", [11u8; 32]);
    let tenant_b = TenantContext::new("tenant-beta", [22u8; 32]);
    let k_a = SecretBytes([0xAAu8; 32]);
    let k_b = SecretBytes([0xBBu8; 32]);

    // Unlinkability: identical keyword produces completely different 256-bit HMACs
    let tok_a = compute_blind_token(&tenant_a, &k_a, "invoice");
    let tok_b = compute_blind_token(&tenant_b, &k_b, "invoice");
    assert_ne!(tok_a, tok_b);

    // Even with the SAME k_index, different tenant_id/salt produces unlinkable tokens
    let tok_b_same_key = compute_blind_token(&tenant_b, &k_a, "invoice");
    assert_ne!(tok_a, tok_b_same_key);

    let docs_a = vec![
        ("a/inv_2026_final.pdf", extract_tokens("invoice 2026 final approved")),
        ("a/inv_2026_draft.pdf", extract_tokens("invoice 2026 draft")),
        ("a/report_2025.pdf", extract_tokens("annual report 2025")),
    ];
    store.index_batch(&tenant_a, &k_a, &docs_a).expect("index a");

    let docs_b = vec![
        ("b/inv_2026_secret.pdf", extract_tokens("invoice 2026 secret")),
    ];
    store.index_batch(&tenant_b, &k_b, &docs_b).expect("index b");

    let res_and_not = store
        .search_query(&tenant_a, &k_a, "invoice AND 2026 NOT draft")
        .expect("search");
    assert_eq!(res_and_not, vec!["a/inv_2026_final.pdf"]);

    let res_or = store
        .search_query(&tenant_a, &k_a, "draft OR report")
        .expect("search or");
    assert_eq!(res_or, vec!["a/inv_2026_draft.pdf", "a/report_2025.pdf"]);

    // Cross-tenant isolation: tenant_a cannot see tenant_b's "secret" or docs
    let res_cross = store
        .search_query(&tenant_a, &k_a, "secret")
        .expect("cross search");
    assert!(res_cross.is_empty());

    let res_b = store
        .search_query(&tenant_b, &k_b, "invoice AND 2026")
        .expect("search b");
    assert_eq!(res_b, vec!["b/inv_2026_secret.pdf"]);

    let _ = std::fs::remove_file(&dir);
}

#[test]
fn test_10k_document_scale_and_latency() {
    let dir = std::env::temp_dir().join(format!("pqwrap_search_10k_{}.rdb", std::process::id()));
    let _ = std::fs::remove_file(&dir);
    let store = BlindIndexStore::open(&dir).expect("open redb");

    let tenant = TenantContext::local_default();
    let k_index = SecretBytes([0x42u8; 32]);

    let mut docs = Vec::with_capacity(10_000);
    for i in 0..10_000 {
        let key = format!("bucket/doc_{i:05}.enc");
        let mut toks = vec![
            format!("shard_{}", i % 100),
            "2026".to_string(),
            if i % 50 == 0 { "invoice".to_string() } else { "memo".to_string() },
        ];
        if i % 200 == 0 {
            toks.push("confidential".to_string());
        }
        docs.push((key, toks));
    }
    let doc_refs: Vec<(&str, Vec<String>)> = docs
        .iter()
        .map(|(k, v)| (k.as_str(), v.clone()))
        .collect();

    let t_idx = Instant::now();
    store
        .index_batch(&tenant, &k_index, &doc_refs)
        .expect("index 10k");
    let idx_ms = t_idx.elapsed().as_secs_f64() * 1000.0;

    let t_q = Instant::now();
    let hits = store
        .search_query(&tenant, &k_index, "invoice AND confidential AND 2026")
        .expect("query 10k");
    let q_ms = t_q.elapsed().as_secs_f64() * 1000.0;

    assert_eq!(hits.len(), 50); // 10,000 / 200 = 50
    println!("10k index_ms={idx_ms:.2}ms, query_ms={q_ms:.3}ms, hits={}", hits.len());

    let _ = std::fs::remove_file(&dir);
}
