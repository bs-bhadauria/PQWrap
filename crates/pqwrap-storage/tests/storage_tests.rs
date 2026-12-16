use pqwrap_core::{HybridKemKeyPair, LegacyRsaKeyPair, SigningKeyPair, TenantContext};
use pqwrap_storage::{S3Config, S3StorageAdapter};
use sha2::{Digest, Sha256};

#[tokio::test]
async fn test_s3_inplace_rewrap_vs_baseline_and_decrypt_verify() {
    let endpoint = std::env::var("PQWRAP_S3_ENDPOINT")
        .unwrap_or_else(|_| "http://127.0.0.1:9000".to_string());
    let mut cfg = S3Config::local_minio();
    cfg.endpoint_url = Some(endpoint);

    let adapter = S3StorageAdapter::connect(&cfg).await;
    let bucket = "pqwrap-gate2-test";
    adapter.ensure_bucket(bucket).await.expect("ensure bucket");

    let tenant = TenantContext::local_default();
    let legacy_rsa = LegacyRsaKeyPair::generate().expect("rsa");
    let hybrid_kp = HybridKemKeyPair::generate();
    let sign_kp = SigningKeyPair::generate();

    // Test across 10 KB and 10 MB
    for (label, size) in [("10kb", 10 * 1024usize), ("10mb", 10 * 1024 * 1024usize)] {
        let key = format!("gate2/obj_{label}.enc");
        let seeded = adapter
            .seed_legacy_object(bucket, &key, size, &legacy_rsa)
            .await
            .expect("seed legacy");

        let rewrap = adapter
            .rewrap_in_place(
                bucket,
                &key,
                &tenant,
                &legacy_rsa,
                &hybrid_kp.public_keys(),
                Some(&sign_kp.sk),
            )
            .await
            .expect("rewrap in-place");

        let baseline = adapter
            .baseline_full_reencrypt(
                bucket,
                &key,
                &tenant,
                &legacy_rsa,
                &hybrid_kp.public_keys(),
                Some(&sign_kp.sk),
            )
            .await
            .expect("baseline full reencrypt");

        // Verify byte-meter guarantees
        assert!(
            rewrap.transfer.total_bytes() < 10_000,
            "expected <10KB transferred for in-place rewrap, got {}",
            rewrap.transfer.total_bytes()
        );

        let bw_savings =
            1.0 - (rewrap.transfer.total_bytes() as f64 / baseline.transfer.total_bytes() as f64);
        println!(
            "[{label}] obj_bytes={} rewrap_bytes={} baseline_bytes={} eta_bw={:.4}% rewrap_ms={:.2} baseline_ms={:.2}",
            seeded.total_bytes,
            rewrap.transfer.total_bytes(),
            baseline.transfer.total_bytes(),
            bw_savings * 100.0,
            rewrap.elapsed_ms,
            baseline.elapsed_ms
        );

        if size >= 10 * 1024 * 1024 {
            assert!(
                bw_savings > 0.999,
                "expected >99.9% bandwidth savings on 10MB, got {:.4}%",
                bw_savings * 100.0
            );
        }

        // Verify decrypted plaintext matches original SHA-256 byte-for-byte
        let recovered_plain = adapter
            .verify_and_decrypt_rewrapped(
                bucket,
                &key,
                seeded.legacy_header_bytes,
                &tenant,
                &hybrid_kp,
                Some(&sign_kp.vk),
                true,
            )
            .await
            .expect("decrypt rewrapped");

        let recovered_sha: [u8; 32] = Sha256::digest(&recovered_plain).into();
        assert_eq!(recovered_sha, seeded.plaintext_sha256);
    }
}
