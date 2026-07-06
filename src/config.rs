use std::env;
use secrecy::SecretString;

/// Application configuration loaded from environment variables.
pub struct Config {
    pub server_host: String,
    pub server_port: u16,
    pub database_url: SecretString,
    pub jwt_secret: SecretString,
    pub jwt_access_token_expiration: i64,
    pub jwt_refresh_token_expiration: i64,
}

impl Config {
    /// Load configuration from environment variables.
    /// Uses dotenvy to load .env file if present, then reads env vars.
    pub fn from_env() -> Result<Self, anyhow::Error> {
        // Try to load .env file, ignore if not found
        let _ = dotenvy::dotenv();

        Ok(Config {
            server_host: env::var("SERVER_HOST").unwrap_or_else(|_| "0.0.0.0".to_string()),
            server_port: env::var("SERVER_PORT")
                .unwrap_or_else(|_| "8080".to_string())
                .parse()?,
            database_url: SecretString::new(
                env::var("DATABASE_URL")?.into(),
            ),
            jwt_secret: SecretString::new(
                env::var("JWT_SECRET")?.into(),
            ),
            jwt_access_token_expiration: env::var("JWT_ACCESS_TOKEN_EXPIRATION")
                .unwrap_or_else(|_| "900".to_string())
                .parse()?,
            jwt_refresh_token_expiration: env::var("JWT_REFRESH_TOKEN_EXPIRATION")
                .unwrap_or_else(|_| "604800".to_string())
                .parse()?,
        })
    }
}
