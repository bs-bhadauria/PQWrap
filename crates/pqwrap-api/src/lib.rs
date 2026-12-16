use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::{Path as AxumPath, Query, State};
use axum::http::StatusCode;
use axum::response::Html;
use axum::routing::{get, post};
use axum::{Json, Router};
use pqwrap_core::{
    CbomRecord, HybridKemKeyPair, SecretBytes, SigningKeyPair, TenantContext, wrap_dek_pqc,
};
use pqwrap_search::{BlindIndexStore, extract_tokens};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};

/// Per-tenant cryptographic bundle & usage metering state.
pub struct TenantBundle {
    pub context: TenantContext,
    pub hybrid_kp: HybridKemKeyPair,
    pub sign_kp: SigningKeyPair,
    pub k_index: SecretBytes<32>,
    pub cbom_logs: Vec<CbomRecord>,
    pub usage: TenantUsage,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct TenantUsage {
    pub tenant_id: String,
    pub rewrapped_objects: u64,
    pub header_bytes_written: u64,
    pub indexed_documents: u64,
    pub search_queries: u64,
}

pub struct AppState {
    pub tenants: RwLock<HashMap<String, TenantBundle>>,
    pub search_store: BlindIndexStore,
}

impl AppState {
    pub fn open(index_db_path: impl AsRef<Path>) -> anyhow::Result<Arc<Self>> {
        let search_store = BlindIndexStore::open(index_db_path)?;
        Ok(Arc::new(Self {
            tenants: RwLock::new(HashMap::new()),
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
    pub payload_size_bytes: u64,
    pub payload_digest_hex: String,
}

#[derive(Serialize)]
struct RewrapResponse {
    tenant_id: String,
    object_key: String,
    header_bytes: usize,
    cbom: CbomRecord,
}

async fn health() -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok",
        version: env!("CARGO_PKG_VERSION"),
    })
}

async fn provision_tenant(
    State(state): State<Arc<AppState>>,
    AxumPath(tenant_id): AxumPath<String>,
) -> (StatusCode, Json<ProvisionResponse>) {
    let mut salt = [0u8; 32];
    let mut k_idx = [0u8; 32];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut k_idx);

    let ctx = TenantContext::new(tenant_id.clone(), salt);
    let ns_hex = hex::encode(ctx.namespace_hash());

    let mut tenants = state.tenants.write().unwrap();
    tenants.entry(tenant_id.clone()).or_insert_with(|| TenantBundle {
        context: ctx,
        hybrid_kp: HybridKemKeyPair::generate(),
        sign_kp: SigningKeyPair::generate(),
        k_index: SecretBytes(k_idx),
        cbom_logs: Vec::new(),
        usage: TenantUsage {
            tenant_id: tenant_id.clone(),
            ..Default::default()
        },
    });

    (
        StatusCode::CREATED,
        Json(ProvisionResponse {
            tenant_id,
            namespace_hash_hex: ns_hex,
            status: "provisioned",
        }),
    )
}

async fn index_document(
    State(state): State<Arc<AppState>>,
    AxumPath(tenant_id): AxumPath<String>,
    Json(req): Json<IndexRequest>,
) -> Result<Json<IndexResponse>, (StatusCode, String)> {
    let toks = extract_tokens(&req.text);
    let count = toks.len();

    let mut tenants = state.tenants.write().unwrap();
    let bundle = tenants
        .get_mut(&tenant_id)
        .ok_or((StatusCode::NOT_FOUND, format!("unknown tenant: {tenant_id}")))?;

    state
        .search_store
        .index_batch(
            &bundle.context,
            &bundle.k_index,
            &[(req.object_key.as_str(), toks)],
        )
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    bundle.usage.indexed_documents += 1;

    Ok(Json(IndexResponse {
        tenant_id,
        object_key: req.object_key,
        tokens_indexed: count,
    }))
}

async fn search_documents(
    State(state): State<Arc<AppState>>,
    AxumPath(tenant_id): AxumPath<String>,
    Query(params): Query<SearchParams>,
) -> Result<Json<SearchResponse>, (StatusCode, String)> {
    let mut tenants = state.tenants.write().unwrap();
    let bundle = tenants
        .get_mut(&tenant_id)
        .ok_or((StatusCode::NOT_FOUND, format!("unknown tenant: {tenant_id}")))?;

    let hits = state
        .search_store
        .search_query(&bundle.context, &bundle.k_index, &params.q)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;

    bundle.usage.search_queries += 1;

    Ok(Json(SearchResponse {
        tenant_id,
        query: params.q,
        hits,
    }))
}

async fn rewrap_object(
    State(state): State<Arc<AppState>>,
    AxumPath(tenant_id): AxumPath<String>,
    Json(req): Json<RewrapRequest>,
) -> Result<Json<RewrapResponse>, (StatusCode, String)> {
    let digest_bytes = hex::decode(&req.payload_digest_hex)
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

    let mut tenants = state.tenants.write().unwrap();
    let bundle = tenants
        .get_mut(&tenant_id)
        .ok_or((StatusCode::NOT_FOUND, format!("unknown tenant: {tenant_id}")))?;

    let hdr = wrap_dek_pqc(
        &SecretBytes(dek),
        digest,
        &bundle.context,
        &bundle.hybrid_kp.public_keys(),
        Some(&bundle.sign_kp.sk),
    )
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let header_bytes = hdr.total_len();
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let mut cbom = CbomRecord::new(
        &bundle.context,
        &req.object_key,
        "RSA-2048-OAEP+AES-256-GCM",
        "X25519+ML-KEM-768+AES-256-GCM+ML-DSA-65",
        &digest,
        header_bytes,
        ts,
    );
    cbom.sign(&bundle.sign_kp.sk)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    bundle.cbom_logs.push(cbom.clone());
    bundle.usage.rewrapped_objects += 1;
    bundle.usage.header_bytes_written += header_bytes as u64;

    let _ = req.payload_size_bytes;

    Ok(Json(RewrapResponse {
        tenant_id,
        object_key: req.object_key,
        header_bytes,
        cbom,
    }))
}

async fn get_cbom(
    State(state): State<Arc<AppState>>,
    AxumPath(tenant_id): AxumPath<String>,
) -> Result<Json<Vec<CbomRecord>>, (StatusCode, String)> {
    let tenants = state.tenants.read().unwrap();
    let bundle = tenants
        .get(&tenant_id)
        .ok_or((StatusCode::NOT_FOUND, format!("unknown tenant: {tenant_id}")))?;
    Ok(Json(bundle.cbom_logs.clone()))
}

async fn get_usage(
    State(state): State<Arc<AppState>>,
    AxumPath(tenant_id): AxumPath<String>,
) -> Result<Json<TenantUsage>, (StatusCode, String)> {
    let tenants = state.tenants.read().unwrap();
    let bundle = tenants
        .get(&tenant_id)
        .ok_or((StatusCode::NOT_FOUND, format!("unknown tenant: {tenant_id}")))?;
    Ok(Json(bundle.usage.clone()))
}

async fn dashboard() -> Html<&'static str> {
    Html(include_str!("dashboard.html"))
}

pub fn build_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/", get(dashboard))
        .route("/health", get(health))
        .route("/v1/tenants/{tenant_id}/provision", post(provision_tenant))
        .route("/v1/tenants/{tenant_id}/index", post(index_document))
        .route("/v1/tenants/{tenant_id}/search", get(search_documents))
        .route("/v1/tenants/{tenant_id}/rewrap", post(rewrap_object))
        .route("/v1/tenants/{tenant_id}/cbom", get(get_cbom))
        .route("/v1/tenants/{tenant_id}/usage", get(get_usage))
        .with_state(state)
}
