use criterion::{Criterion, black_box, criterion_group, criterion_main};
use ml_dsa::signature::{Signer, Verifier};
use ml_kem::kem::{Decapsulate, Encapsulate};
use pqwrap_core::{
    HybridKemKeyPair, SecretBytes, SigningKeyPair, TenantContext, derive_kek_and_nonce,
    unwrap_dek_pqc, wrap_dek_pqc,
};
use rand_core::OsRng;
use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey};

fn bench_crypto_primitives(c: &mut Criterion) {
    let tenant = TenantContext::local_default();
    let hybrid_kp = HybridKemKeyPair::generate();
    let hybrid_pk = hybrid_kp.public_keys();
    let sign_kp = SigningKeyPair::generate();
    let dek = SecretBytes([42u8; 32]);
    let digest = [9u8; 32];

    let mut group = c.benchmark_group("pqwrap_core_primitives");

    group.bench_function("x25519_encaps", |b| {
        b.iter(|| {
            let eph = EphemeralSecret::random_from_rng(OsRng);
            let ss = eph.diffie_hellman(black_box(&hybrid_pk.x25519_pk));
            black_box(ss);
        });
    });

    group.bench_function("mlkem768_encaps", |b| {
        b.iter(|| {
            let res = hybrid_pk.mlkem_ek.encapsulate(&mut OsRng).unwrap();
            black_box(res);
        });
    });

    let (sample_ct, _) = hybrid_pk.mlkem_ek.encapsulate(&mut OsRng).unwrap();
    group.bench_function("mlkem768_decaps", |b| {
        b.iter(|| {
            let ss = hybrid_kp.mlkem_dk.decapsulate(black_box(&sample_ct)).unwrap();
            black_box(ss);
        });
    });

    let ss_cl = [1u8; 32];
    let ss_pq = [2u8; 32];
    group.bench_function("hkdf_sha3_256_derive", |b| {
        b.iter(|| {
            let res = derive_kek_and_nonce(black_box(&ss_cl), black_box(&ss_pq), &tenant).unwrap();
            black_box(res);
        });
    });

    let msg = [0xABu8; 1232];
    group.bench_function("mldsa65_sign_header", |b| {
        b.iter(|| {
            let sig = sign_kp.sk.sign(black_box(&msg));
            black_box(sig);
        });
    });

    let sig = sign_kp.sk.sign(&msg);
    group.bench_function("mldsa65_verify_header", |b| {
        b.iter(|| {
            sign_kp.vk.verify(black_box(&msg), black_box(&sig)).unwrap();
        });
    });

    group.bench_function("full_rewrap_signed_pqenv1", |b| {
        b.iter(|| {
            let hdr = wrap_dek_pqc(
                black_box(&dek),
                digest,
                &tenant,
                &hybrid_pk,
                Some(&sign_kp.sk),
            )
            .unwrap();
            black_box(hdr);
        });
    });

    let signed_hdr = wrap_dek_pqc(&dek, digest, &tenant, &hybrid_pk, Some(&sign_kp.sk)).unwrap();
    group.bench_function("full_unwrap_verify_pqenv1", |b| {
        b.iter(|| {
            let out = unwrap_dek_pqc(
                black_box(&signed_hdr),
                &tenant,
                &hybrid_kp,
                Some(&sign_kp.vk),
                true,
            )
            .unwrap();
            black_box(out);
        });
    });

    group.finish();
}

criterion_group!(benches, bench_crypto_primitives);
criterion_main!(benches);
