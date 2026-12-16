use pqwrap_api::{AppState, build_router};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt::init();
    let state = AppState::open("pqwrap_saas_index.rdb")?;
    let app = build_router(state);

    let listener = tokio::net::TcpListener::bind("0.0.0.0:8080").await?;
    tracing::info!("pqwrap-api listening on 0.0.0.0:8080");
    axum::serve(listener, app).await?;
    Ok(())
}
