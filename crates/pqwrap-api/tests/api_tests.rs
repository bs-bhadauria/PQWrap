use axum::body::Body;
use http::{Request, StatusCode};
use pqwrap_api::{AppState, build_router};
use serde_json::Value;
use tower::ServiceExt;

#[tokio::test]
async fn test_auth_persistence_and_multi_tenant_isolation() {
    let base = std::env::temp_dir().join(format!("pqwrap_hardened_test_{}", std::process::id()));
    let db = base.with_extension("rdb");
    let ctrl_db = db.with_extension("control.rdb");
    let master_key = db.with_extension("control.master.key");
    let _ = std::fs::remove_file(&db);
    let _ = std::fs::remove_file(&ctrl_db);
    let _ = std::fs::remove_file(&master_key);

    let acme_key: String;
    let globex_key: String;

    // Phase A: Provision, Index, Search, Rewrap, Verify 401/403/409
    {
        let state = AppState::open(&db).expect("open state");
        let app = build_router(state);

        // 0. Dashboard UI returns 200 OK
        let ui_resp = app
            .clone()
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(ui_resp.status(), StatusCode::OK);

        // 1. Provision acme-corp & globex-inc
        let p_acme = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/tenants/acme-corp/provision")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(p_acme.status(), StatusCode::CREATED);
        let v_acme: Value = serde_json::from_slice(
            &axum::body::to_bytes(p_acme.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        acme_key = v_acme["api_key"].as_str().unwrap().to_string();
        assert!(acme_key.starts_with("pqw_"));

        // Duplicate provision -> 409 Conflict
        let p_dup = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/tenants/acme-corp/provision")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(p_dup.status(), StatusCode::CONFLICT);

        let p_globex = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/tenants/globex-inc/provision")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(p_globex.status(), StatusCode::CREATED);
        let v_globex: Value = serde_json::from_slice(
            &axum::body::to_bytes(p_globex.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        globex_key = v_globex["api_key"].as_str().unwrap().to_string();

        // 2. Unauthenticated request -> 401 Unauthorized
        let unauth = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/v1/tenants/acme-corp/usage")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        // 3. Cross-tenant key -> 403 Forbidden
        let cross = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/v1/tenants/globex-inc/usage")
                    .header("authorization", format!("Bearer {acme_key}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(cross.status(), StatusCode::FORBIDDEN);

        // 4. Index & Rewrap under acme-corp
        let idx_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/tenants/acme-corp/index")
                    .header("authorization", format!("Bearer {acme_key}"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"object_key":"s3://acme/inv-01.enc","text":"invoice 2026 confidential"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(idx_resp.status(), StatusCode::OK);

        let rw_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/tenants/acme-corp/rewrap")
                    .header("authorization", format!("Bearer {acme_key}"))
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

        // Globex cannot see Acme's indexed doc
        let s_globex = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/v1/tenants/globex-inc/search?q=invoice%20AND%202026")
                    .header("authorization", format!("Bearer {globex_key}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(s_globex.status(), StatusCode::OK);
        let vg: Value = serde_json::from_slice(
            &axum::body::to_bytes(s_globex.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(vg["hits"].as_array().unwrap().is_empty());
    }

    // Phase B: Simulate Server Restart — reopen AppState from disk and verify everything persists!
    {
        let state2 = AppState::open(&db).expect("reopen state");
        let app2 = build_router(state2);

        let s_acme = app2
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/v1/tenants/acme-corp/search?q=invoice%20AND%202026")
                    .header("authorization", format!("Bearer {acme_key}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(s_acme.status(), StatusCode::OK);
        let va: Value = serde_json::from_slice(
            &axum::body::to_bytes(s_acme.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(va["hits"].as_array().unwrap().len(), 1);

        let cbom_resp = app2
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/v1/tenants/acme-corp/cbom")
                    .header("authorization", format!("Bearer {acme_key}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(cbom_resp.status(), StatusCode::OK);
        let cboms: Value = serde_json::from_slice(
            &axum::body::to_bytes(cbom_resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(cboms.as_array().unwrap().len(), 1);

        let usage_resp = app2
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/v1/tenants/acme-corp/usage")
                    .header("authorization", format!("Bearer {acme_key}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(usage_resp.status(), StatusCode::OK);
        let u: Value = serde_json::from_slice(
            &axum::body::to_bytes(usage_resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(u["rewrapped_objects"], 1);
        assert_eq!(u["indexed_documents"], 1);
        assert_eq!(u["search_queries"], 1);
        assert_eq!(u["header_bytes_written"], 4541);
    }

    let _ = std::fs::remove_file(&db);
    let _ = std::fs::remove_file(&ctrl_db);
    let _ = std::fs::remove_file(&master_key);
}
