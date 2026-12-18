pub mod auth;
pub mod store;

use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Html;
use axum::routing::{get, post};
use axum::{Json, Router};
use pqwrap_core::{CbomRecord, SecretBytes, wrap_dek_pqc};
use pqwrap_search::{BlindIndexStore, extract_tokens};
use pqwrap_storage::{S3Config, S3StorageAdapter};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};

use crate::auth::{extract_bearer, generate_api_key, hash_api_key};
use crate::store::{ControlPlaneStore, TenantUsage, UnsealedTenant};

pub struct AppState {
    pub control_store: ControlPlaneStore,
    pub search_store: BlindIndexStore,
}

impl AppState {
    pub fn open(index_db_path: impl AsRef<Path>) -> anyhow::Result<Arc<Self>> {
        let index_path = index_db_path.as_ref();
        let control_path = index_path.with_extension("control.rdb");
        let search_store = BlindIndexStore::open(index_path)?;
        let control_store = ControlPlaneStore::open(&control_path)?;
        Ok(Arc::new(Self {
            control_store,
            search_store,
        }))
    }
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    version: &'static str,
}

#[derive(Serialize)]
struct ProvisionResponse {
    tenant_id: String,
    namespace_hash_hex: String,
    api_key: String,
    status: &'static str,
}

#[derive(Deserialize)]
pub struct IndexRequest {
    pub object_key: String,
    pub text: String,
}

#[derive(Serialize)]
struct IndexResponse {
    tenant_id: String,
    object_key: String,
    tokens_indexed: usize,
}

#[derive(Deserialize)]
pub struct SearchParams {
    pub q: String,
}

#[derive(Serialize)]
struct SearchResponse {
    tenant_id: String,
    query: String,
    hits: Vec<String>,
}

#[derive(Deserialize)]
pub struct RewrapRequest {
    pub object_key: String,
    #[serde(default)]
    pub payload_size_bytes: Option<u64>,
    #[serde(default)]
    pub payload_digest_hex: Option<String>,
    #[serde(default)]
    pub bucket: Option<String>,
    #[serde(default)]
    pub endpoint_url: Option<String>,
    #[serde(default)]
    pub region: Option<String>,
    #[serde(default)]
    pub access_key: Option<String>,
    #[serde(default)]
    pub secret_key: Option<String>,
}

#[derive(Deserialize)]
pub struct SeedLegacyRequest {
    pub object_key: String,
    #[serde(default)]
    pub payload_size_bytes: Option<usize>,
    pub bucket: String,
    #[serde(default)]
    pub endpoint_url: Option<String>,
    #[serde(default)]
    pub region: Option<String>,
    #[serde(default)]
    pub access_key: Option<String>,
    #[serde(default)]
    pub secret_key: Option<String>,
}

#[derive(Serialize)]
struct SeedLegacyResponse {
    tenant_id: String,
    bucket: String,
    object_key: String,
    total_bytes: usize,
    legacy_header_bytes: usize,
}

#[derive(Serialize)]
struct RewrapResponse {
    tenant_id: String,
    object_key: String,
    mode: &'static str,
    header_bytes: usize,
    bytes_transferred: u64,
    bytes_saved: u64,
    cbom: CbomRecord,
}

async fn dashboard() -> Html<&'static str> {
    Html(include_str!("dashboard.html"))
}

async fn health() -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok",
        version: env!("CARGO_PKG_VERSION"),
    })
}

fn authenticate_tenant(
    state: &AppState,
    tenant_id: &str,
    headers: &HeaderMap,
) -> Result<UnsealedTenant, (StatusCode, String)> {
    let token = extract_bearer(headers)?;
    let tenant = state
        .control_store
        .load_tenant(tenant_id)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .ok_or((StatusCode::NOT_FOUND, format!("unknown tenant: {tenant_id}")))?;

    if hash_api_key(token) != tenant.api_key_sha3_hex {
        return Err((
            StatusCode::FORBIDDEN,
            "API key does not match tenant".to_string(),
        ));
    }
    Ok(tenant)
}

async fn provision_tenant(
    State(state): State<Arc<AppState>>,
    AxumPath(tenant_id): AxumPath<String>,
) -> Result<(StatusCode, Json<ProvisionResponse>), (StatusCode, String)> {
    let exists = state
        .control_store
        .tenant_exists(&tenant_id)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    if exists {
        return Err((
            StatusCode::CONFLICT,
            format!("tenant '{tenant_id}' is already provisioned"),
        ));
    }

    let api_key = generate_api_key();
    let api_key_hash = hash_api_key(&api_key);
    let tenant = state
        .control_store
        .create_tenant(&tenant_id, api_key_hash)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let ns_hex = hex::encode(tenant.context.namespace_hash());
    Ok((
        StatusCode::CREATED,
        Json(ProvisionResponse {
            tenant_id,
            namespace_hash_hex: ns_hex,
            api_key,
            status: "provisioned",
        }),
    ))
}

async fn index_document(
    State(state): State<Arc<AppState>>,
    AxumPath(tenant_id): AxumPath<String>,
    headers: HeaderMap,
    Json(req): Json<IndexRequest>,
) -> Result<Json<IndexResponse>, (StatusCode, String)> {
    let tenant = authenticate_tenant(&state, &tenant_id, &headers)?;
    let toks = extract_tokens(&req.text);
    let count = toks.len();

    state
        .search_store
        .index_batch(
            &tenant.context,
            &tenant.k_index,
            &[(req.object_key.as_str(), toks)],
        )
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    state
        .control_store
        .update_usage(&tenant_id, |u| u.indexed_documents += 1)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    Ok(Json(IndexResponse {
        tenant_id,
        object_key: req.object_key,
        tokens_indexed: count,
    }))
}

async fn search_documents(
    State(state): State<Arc<AppState>>,
    AxumPath(tenant_id): AxumPath<String>,
    headers: HeaderMap,
    Query(params): Query<SearchParams>,
) -> Result<Json<SearchResponse>, (StatusCode, String)> {
    let tenant = authenticate_tenant(&state, &tenant_id, &headers)?;

    let hits = state
        .search_store
        .search_query(&tenant.context, &tenant.k_index, &params.q)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;

    state
        .control_store
        .update_usage(&tenant_id, |u| u.search_queries += 1)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    Ok(Json(SearchResponse {
        tenant_id,
        query: params.q,
        hits,
    }))
}

fn build_s3_config(
    endpoint_url: Option<String>,
    region: Option<String>,
    access_key: Option<String>,
    secret_key: Option<String>,
) -> S3Config {
    let mut cfg = S3Config::local_minio();
    if let Some(ep) = endpoint_url
        .filter(|s| !s.trim().is_empty())
        .or_else(|| std::env::var("PQWRAP_S3_ENDPOINT").ok())
    {
        let normalized = if ep.starts_with("http://") || ep.starts_with("https://") {
            ep
        } else {
            format!("https://{ep}")
        };
        cfg.endpoint_url = Some(normalized);
    }
    if let Some(reg) = region
        .filter(|s| !s.trim().is_empty())
        .or_else(|| std::env::var("PQWRAP_S3_REGION").ok())
    {
        cfg.region = reg;
    }
    if let Some(ak) = access_key
        .filter(|s| !s.trim().is_empty())
        .or_else(|| std::env::var("AWS_ACCESS_KEY_ID").ok())
    {
        cfg.access_key = ak;
    }
    if let Some(sk) = secret_key
        .filter(|s| !s.trim().is_empty())
        .or_else(|| std::env::var("AWS_SECRET_ACCESS_KEY").ok())
    {
        cfg.secret_key = sk;
    }
    cfg
}

async fn seed_legacy_object(
    State(state): State<Arc<AppState>>,
    AxumPath(tenant_id): AxumPath<String>,
    headers: HeaderMap,
    Json(req): Json<SeedLegacyRequest>,
) -> Result<Json<SeedLegacyResponse>, (StatusCode, String)> {
    let tenant = authenticate_tenant(&state, &tenant_id, &headers)?;
    let cfg = build_s3_config(req.endpoint_url, req.region, req.access_key, req.secret_key);
    let adapter = S3StorageAdapter::connect(&cfg).await;
    let size = req.payload_size_bytes.unwrap_or(1_048_576);

    let info = adapter
        .seed_legacy_object(&req.bucket, &req.object_key, size, &tenant.legacy_rsa)
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, e.to_string()))?;

    Ok(Json(SeedLegacyResponse {
        tenant_id,
        bucket: req.bucket,
        object_key: info.object_key,
        total_bytes: info.total_bytes,
        legacy_header_bytes: info.legacy_header_bytes,
    }))
}

async fn rewrap_object(
    State(state): State<Arc<AppState>>,
    AxumPath(tenant_id): AxumPath<String>,
    headers: HeaderMap,
    Json(req): Json<RewrapRequest>,
) -> Result<Json<RewrapResponse>, (StatusCode, String)> {
    let tenant = authenticate_tenant(&state, &tenant_id, &headers)?;

    if let Some(bucket) = req.bucket.filter(|b| !b.trim().is_empty()) {
        let cfg = build_s3_config(req.endpoint_url, req.region, req.access_key, req.secret_key);

        let adapter = S3StorageAdapter::connect(&cfg).await;
        let metrics = adapter
            .rewrap_in_place(
                &bucket,
                &req.object_key,
                &tenant.context,
                &tenant.legacy_rsa,
                &tenant.hybrid_kp.public_keys(),
                Some(&tenant.sign_kp.sk),
            )
            .await
            .map_err(|e| (StatusCode::BAD_GATEWAY, e.to_string()))?;

        let bytes_transferred = metrics.transfer.total_bytes();
        let bytes_saved = metrics.object_size_bytes.saturating_sub(bytes_transferred);
        let header_bytes = metrics.cbom.header_bytes_written;

        state
            .control_store
            .append_cbom(&tenant_id, &metrics.cbom)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        state
            .control_store
            .update_usage(&tenant_id, |u| {
                u.rewrapped_objects += 1;
                u.header_bytes_written += header_bytes as u64;
                u.bytes_saved += bytes_saved;
            })
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

        return Ok(Json(RewrapResponse {
            tenant_id,
            object_key: req.object_key,
            mode: "live-s3-inplace",
            header_bytes,
            bytes_transferred,
            bytes_saved,
            cbom: metrics.cbom,
        }));
    }

    // Envelope-only mode (when no S3 bucket is specified)
    let digest_hex = req
        .payload_digest_hex
        .unwrap_or_else(|| "aa".repeat(32));
    let digest_bytes = hex::decode(&digest_hex)
        .map_err(|_| (StatusCode::BAD_REQUEST, "invalid payload_digest_hex".to_string()))?;
    if digest_bytes.len() != 32 {
        return Err((
            StatusCode::BAD_REQUEST,
            "payload_digest_hex must be 32 bytes".to_string(),
        ));
    }
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&digest_bytes);

    let mut dek = [0u8; 32];
    OsRng.fill_bytes(&mut dek);

    let hdr = wrap_dek_pqc(
        &SecretBytes(dek),
        digest,
        &tenant.context,
        &tenant.hybrid_kp.public_keys(),
        Some(&tenant.sign_kp.sk),
    )
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let header_bytes = hdr.total_len();
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let mut cbom = CbomRecord::new(
        &tenant.context,
        &req.object_key,
        "RSA-2048-OAEP+AES-256-GCM",
        "X25519+ML-KEM-768+AES-256-GCM+ML-DSA-65",
        &digest,
        header_bytes,
        ts,
    );
    cbom.sign(&tenant.sign_kp.sk)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let payload_size = req.payload_size_bytes.unwrap_or(10_485_760);
    let bytes_saved = payload_size.saturating_sub(header_bytes as u64);

    state
        .control_store
        .append_cbom(&tenant_id, &cbom)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    state
        .control_store
        .update_usage(&tenant_id, |u| {
            u.rewrapped_objects += 1;
            u.header_bytes_written += header_bytes as u64;
            u.bytes_saved += bytes_saved;
        })
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    Ok(Json(RewrapResponse {
        tenant_id,
        object_key: req.object_key,
        mode: "envelope-only",
        header_bytes,
        bytes_transferred: header_bytes as u64,
        bytes_saved,
        cbom,
    }))
}

async fn get_cbom(
    State(state): State<Arc<AppState>>,
    AxumPath(tenant_id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<Vec<CbomRecord>>, (StatusCode, String)> {
    let _tenant = authenticate_tenant(&state, &tenant_id, &headers)?;
    let logs = state
        .control_store
        .list_cbom(&tenant_id)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(logs))
}

async fn get_usage(
    State(state): State<Arc<AppState>>,
    AxumPath(tenant_id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<TenantUsage>, (StatusCode, String)> {
    let _tenant = authenticate_tenant(&state, &tenant_id, &headers)?;
    let usage = state
        .control_store
        .get_usage(&tenant_id)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(usage))
}

pub fn build_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/", get(dashboard))
        .route("/health", get(health))
        .route("/v1/tenants/{tenant_id}/provision", post(provision_tenant))
        .route("/v1/tenants/{tenant_id}/index", post(index_document))
        .route("/v1/tenants/{tenant_id}/search", get(search_documents))
        .route("/v1/tenants/{tenant_id}/seed-legacy", post(seed_legacy_object))
        .route("/v1/tenants/{tenant_id}/rewrap", post(rewrap_object))
        .route("/v1/tenants/{tenant_id}/cbom", get(get_cbom))
        .route("/v1/tenants/{tenant_id}/usage", get(get_usage))
        .with_state(state)
}
