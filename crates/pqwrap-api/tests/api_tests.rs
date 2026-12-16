use axum::body::Body;
use http::{Request, StatusCode};
use pqwrap_api::{AppState, build_router};
use serde_json::Value;
use tower::ServiceExt;

#[tokio::test]
async fn test_multi_tenant_api_isolation_and_metering() {
    let db = std::env::temp_dir().join(format!("pqwrap_api_test_{}.rdb", std::process::id()));
    let _ = std::fs::remove_file(&db);
    let state = AppState::open(&db).expect("open state");
    let app = build_router(state);

    // 0. Dashboard UI route returns 200 OK
    let ui_resp = app
        .clone()
        .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(ui_resp.status(), StatusCode::OK);

    // 1. Provision Tenant A and Tenant B
    for tid in ["acme-corp", "globex-inc"] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/v1/tenants/{tid}/provision"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
    }

    // 2. Index under acme-corp
    let idx_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/tenants/acme-corp/index")
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"object_key":"s3://acme/inv-01.enc","text":"invoice 2026 confidential"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(idx_resp.status(), StatusCode::OK);

    // 3. Search under acme-corp -> finds hit
    let s_acme = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/tenants/acme-corp/search?q=invoice%20AND%202026")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(s_acme.status(), StatusCode::OK);
    let body = axum::body::to_bytes(s_acme.into_body(), usize::MAX).await.unwrap();
    let v: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["hits"].as_array().unwrap().len(), 1);

    // 4. Search under globex-inc -> 0 hits (strict isolation)
    let s_globex = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/tenants/globex-inc/search?q=invoice%20AND%202026")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(s_globex.status(), StatusCode::OK);
    let body_g = axum::body::to_bytes(s_globex.into_body(), usize::MAX).await.unwrap();
    let vg: Value = serde_json::from_slice(&body_g).unwrap();
    assert!(vg["hits"].as_array().unwrap().is_empty());

    // 5. Rewrap under acme-corp & verify CBOM + Usage metering
    let rw_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/tenants/acme-corp/rewrap")
                .header("content-type", "application/json")
                .body(Body::from(format!(
                    r#"{{"object_key":"s3://acme/inv-01.enc","payload_size_bytes":10485760,"payload_digest_hex":"{}"}}"#,
                    "aa".repeat(32)
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rw_resp.status(), StatusCode::OK);

    let usage_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/tenants/acme-corp/usage")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let u_body = axum::body::to_bytes(usage_resp.into_body(), usize::MAX).await.unwrap();
    let u: Value = serde_json::from_slice(&u_body).unwrap();
    assert_eq!(u["rewrapped_objects"], 1);
    assert_eq!(u["indexed_documents"], 1);
    assert_eq!(u["search_queries"], 1);
    assert_eq!(u["header_bytes_written"], 4541);

    let _ = std::fs::remove_file(&db);
}
