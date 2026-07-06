use LockGrid::config::Config;
use LockGrid::db;
use LockGrid::routes;
use LockGrid::AppState;
use axum::Router;
use secrecy::SecretString;
use sqlx::PgPool;
use std::sync::Arc;

/// Test helper that sets up the application for testing.
/// Uses the DATABASE_URL environment variable or skips tests.
pub struct TestApp {
    pub pool: PgPool,
    pub app: Router,
    pub config: Arc<Config>,
}

impl TestApp {
    /// Create a new test app instance.
    /// Requires DATABASE_URL to be set. Panics if not.
    pub async fn new() -> Self {
        let database_url =
            std::env::var("DATABASE_URL").expect("DATABASE_URL must be set for integration tests");

        let config = Config {
            server_host: "127.0.0.1".to_string(),
            server_port: 0,
            database_url: SecretString::new(database_url.clone().into()),
            jwt_secret: SecretString::new("test-jwt-secret-for-integration-tests".into()),
            jwt_access_token_expiration: 3600,
            jwt_refresh_token_expiration: 86400,
        };

        let pool = db::create_pool(&database_url).await.unwrap();

        // Run migrations
        db::run_migrations(&pool).await.unwrap();

        let config = Arc::new(config);
        let state = AppState {
            config: config.clone(),
            db: pool.clone(),
        };

        let app = routes::create_router(state);

        Self { pool, app, config }
    }

    /// Clean up test data between tests.
    pub async fn cleanup(&self) {
        // Delete in reverse dependency order
        sqlx::query("DELETE FROM audit_logs").execute(&self.pool).await.unwrap();
        sqlx::query("DELETE FROM api_keys").execute(&self.pool).await.unwrap();
        sqlx::query("DELETE FROM sessions").execute(&self.pool).await.unwrap();
        sqlx::query("DELETE FROM member_roles").execute(&self.pool).await.unwrap();
        sqlx::query("DELETE FROM role_permissions").execute(&self.pool).await.unwrap();
        sqlx::query("DELETE FROM roles").execute(&self.pool).await.unwrap();
        sqlx::query("DELETE FROM memberships").execute(&self.pool).await.unwrap();
        sqlx::query("DELETE FROM organizations").execute(&self.pool).await.unwrap();
        sqlx::query("DELETE FROM permissions").execute(&self.pool).await.unwrap();
        sqlx::query("DELETE FROM users").execute(&self.pool).await.unwrap();
    }
}
