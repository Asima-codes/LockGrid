pub mod config;
pub mod db;
pub mod error;
pub mod handlers;
pub mod middleware;
pub mod models;
pub mod routes;
pub mod services;
pub mod utils;

use secrecy::ExposeSecret;
use sqlx::PgPool;
use std::sync::Arc;

use crate::config::Config;

/// Shared application state accessible by all handlers via Axum's State extractor.
#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub db: PgPool,
}

/// Run the application server.
pub async fn run(config: Config) -> Result<(), anyhow::Error> {
    // Initialize logging
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    // Create database connection pool
    let pool = db::create_pool(config.database_url.expose_secret()).await?;

    // Run migrations
    db::run_migrations(&pool).await?;

    // Build application state
    let state = AppState {
        config: Arc::new(config),
        db: pool,
    };

    // Bind the listener first (before creating the router which takes state)
    let addr = format!(
        "{}:{}",
        state.config.server_host, state.config.server_port
    );
    tracing::info!("LockGrid server starting on {}", addr);
    let listener = tokio::net::TcpListener::bind(&addr).await?;

    // Create router (consumes state)
    let app = routes::create_router(state);

    axum::serve(listener, app).await?;

    Ok(())
}
