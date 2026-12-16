use pqwrap_core::{
    CbomRecord, CoreError, HybridKemKeyPair, LEGACY_ALG_RSA2048_OAEP, LegacyHeader,
    LegacyRsaKeyPair, PqEnvHeader, SIGNED_HEADER_LEN, SecretBytes, SigningKeyPair, TenantContext,
    UNSIGNED_HEADER_LEN, unwrap_dek_pqc, wrap_dek_pqc,
};
use rand_core::{OsRng, RngCore};

fn random_dek() -> SecretBytes<32> {
    let mut b = [0u8; 32];
    OsRng.fill_bytes(&mut b);
    SecretBytes(b)
}

fn random_digest() -> [u8; 32] {
    let mut d = [0u8; 32];
    OsRng.fill_bytes(&mut d);
    d
}

#[test]
fn test_signed_pqc_wrap_unwrap_roundtrip() {
    let tenant = TenantContext::local_default();
    let legacy_rsa = LegacyRsaKeyPair::generate().expect("RSA keygen");
    let hybrid_kp = HybridKemKeyPair::generate();
    let sign_kp = SigningKeyPair::generate();

    let dek = random_dek();
    let payload_digest = random_digest();

    // Simulate legacy header
    let wrapped_legacy = legacy_rsa.wrap_dek(dek.as_bytes()).expect("legacy wrap");
    let legacy_hdr = LegacyHeader {
        alg_id: LEGACY_ALG_RSA2048_OAEP,
        wrapped_dek: wrapped_legacy,
        payload_binding_digest: payload_digest,
    };
    let legacy_bytes = legacy_hdr.to_bytes();
    let parsed_legacy = LegacyHeader::from_bytes(&legacy_bytes).expect("legacy parse");
    let unwrapped_dek = legacy_rsa
        .unwrap_dek(&parsed_legacy.wrapped_dek)
        .expect("legacy unwrap");
    assert_eq!(unwrapped_dek.as_bytes(), dek.as_bytes());

    // Re-wrap into PQENV1 signed header
    let pqc_hdr = wrap_dek_pqc(
        &unwrapped_dek,
        parsed_legacy.payload_binding_digest,
        &tenant,
        &hybrid_kp.public_keys(),
        Some(&sign_kp.sk),
    )
    .expect("pqc wrap");

    let serialized = pqc_hdr.to_bytes().expect("serialize");
    assert_eq!(serialized.len(), SIGNED_HEADER_LEN);

    let parsed = PqEnvHeader::from_bytes(&serialized).expect("parse");
    let recovered = unwrap_dek_pqc(&parsed, &tenant, &hybrid_kp, Some(&sign_kp.vk), true)
        .expect("pqc unwrap");
    assert_eq!(recovered.as_bytes(), dek.as_bytes());
}

#[test]
fn test_unsigned_pqc_header_len_and_roundtrip() {
    let tenant = TenantContext::new("tenant-alpha", [7u8; 32]);
    let hybrid_kp = HybridKemKeyPair::generate();
    let dek = random_dek();
    let digest = random_digest();

    let hdr = wrap_dek_pqc(&dek, digest, &tenant, &hybrid_kp.public_keys(), None).expect("wrap");
    let bytes = hdr.to_bytes().expect("serialize");
    assert_eq!(bytes.len(), UNSIGNED_HEADER_LEN);

    let parsed = PqEnvHeader::from_bytes(&bytes).expect("parse");
    let recovered = unwrap_dek_pqc(&parsed, &tenant, &hybrid_kp, None, false).expect("unwrap");
    assert_eq!(recovered.as_bytes(), dek.as_bytes());
}

#[test]
fn test_negative_payload_digest_tamper_fails_aad_and_sig() {
    let tenant = TenantContext::local_default();
    let hybrid_kp = HybridKemKeyPair::generate();
    let sign_kp = SigningKeyPair::generate();
    let dek = random_dek();
    let digest = random_digest();

    // Test unsigned tamper (proves AAD binding fails even without signature)
    let mut hdr_unsigned =
        wrap_dek_pqc(&dek, digest, &tenant, &hybrid_kp.public_keys(), None).expect("wrap");
    hdr_unsigned.payload_binding_digest[0] ^= 0xFF;
    let err = unwrap_dek_pqc(&hdr_unsigned, &tenant, &hybrid_kp, None, false);
    assert!(matches!(err, Err(CoreError::AeadFailed)));

    // Test signed tamper (proves ML-DSA-65 signature fails first)
    let mut hdr_signed =
        wrap_dek_pqc(&dek, digest, &tenant, &hybrid_kp.public_keys(), Some(&sign_kp.sk))
            .expect("wrap");
    hdr_signed.payload_binding_digest[0] ^= 0x01;
    let err_sig = unwrap_dek_pqc(&hdr_signed, &tenant, &hybrid_kp, Some(&sign_kp.vk), true);
    assert!(matches!(err_sig, Err(CoreError::SignatureInvalid)));
}

#[test]
fn test_negative_downgrade_attack_rejected_in_strict_mode() {
    let tenant = TenantContext::local_default();
    let hybrid_kp = HybridKemKeyPair::generate();
    let sign_kp = SigningKeyPair::generate();
    let dek = random_dek();
    let digest = random_digest();

    // Unsigned header (stripped signature / downgrade) rejected when strict_signature=true
    let hdr = wrap_dek_pqc(&dek, digest, &tenant, &hybrid_kp.public_keys(), None).expect("wrap");
    let err = unwrap_dek_pqc(&hdr, &tenant, &hybrid_kp, Some(&sign_kp.vk), true);
    assert!(matches!(err, Err(CoreError::MissingSignature)));

    // Tampered suite ID rejected by parser
    let mut bytes = hdr.to_bytes().expect("bytes");
    bytes[7] = 0x00; // classical-only fake suite
    let parse_err = PqEnvHeader::from_bytes(&bytes);
    assert!(matches!(parse_err, Err(CoreError::UnsupportedSuite(0x00))));
}

#[test]
fn test_negative_cross_tenant_unwrap_rejected() {
    let tenant_a = TenantContext::new("tenant-a", [1u8; 32]);
    let tenant_b = TenantContext::new("tenant-b", [2u8; 32]);
    let hybrid_kp = HybridKemKeyPair::generate();
    let dek = random_dek();
    let digest = random_digest();

    let hdr = wrap_dek_pqc(&dek, digest, &tenant_a, &hybrid_kp.public_keys(), None).expect("wrap");
    let err = unwrap_dek_pqc(&hdr, &tenant_b, &hybrid_kp, None, false);
    assert!(matches!(err, Err(CoreError::TenantMismatch)));
}

#[test]
fn test_cbom_sign_and_verify() {
    let tenant = TenantContext::local_default();
    let sign_kp = SigningKeyPair::generate();
    let digest = random_digest();

    let mut cbom = CbomRecord::new(
        &tenant,
        "archive/2026/contract.pdf",
        "RSA-2048-OAEP+AES-256-GCM",
        "X25519+ML-KEM-768+AES-256-GCM+ML-DSA-65",
        &digest,
        SIGNED_HEADER_LEN,
        1797379200,
    );
    cbom.sign(&sign_kp.sk).expect("sign cbom");
    cbom.verify(&sign_kp.vk).expect("verify cbom");

    // Tamper object_key -> verify fails
    cbom.object_key = "archive/2026/tampered.pdf".to_string();
    let err = cbom.verify(&sign_kp.vk);
    assert!(matches!(err, Err(CoreError::SignatureInvalid)));
}
