use axum::{
    extract::FromRequestParts,
    http::{header::AUTHORIZATION, request::Parts, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use secrecy::ExposeSecret;
use serde_json::json;
use uuid::Uuid;

use crate::AppState;

/// Extractor that reads the authenticated user ID from a JWT access token
/// or an API key. Supports two authentication methods:
///
/// 1. `Authorization: Bearer <jwt_token>` (user JWT)
/// 2. `X-API-Key: lkg_<prefix>_<random>` (API key)
///
/// The JWT method is tried first, then falls back to API key.
#[derive(Debug, Clone)]
pub struct AuthenticatedUser {
    pub user_id: Uuid,
}

impl FromRequestParts<AppState> for AuthenticatedUser {
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        // Try JWT authentication first
        if let Ok(user_id) = authenticate_jwt(parts, state) {
            parts.extensions.insert(user_id);
            return Ok(AuthenticatedUser { user_id });
        }

        // Fall back to API key authentication
        if let Ok(user_id) = authenticate_api_key(parts, state).await {
            parts.extensions.insert(user_id);
            return Ok(AuthenticatedUser { user_id });
        }

        Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "Authentication required. Provide a valid JWT token (Authorization: Bearer <token>) or API key (X-API-Key: <key>)." })),
        )
            .into_response())
    }
}

/// Try to authenticate using a JWT Bearer token.
fn authenticate_jwt(parts: &Parts, state: &AppState) -> Result<Uuid, ()> {
    let auth_header = parts
        .headers
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .ok_or(())?;

    let token = auth_header.strip_prefix("Bearer ").ok_or(())?;

    let secret = state.config.jwt_secret.expose_secret().to_string();
    let user_id =
        crate::utils::jwt::decode_access_token(token, &secret).map_err(|_| ())?;

    Ok(user_id)
}

/// Try to authenticate using an API key from the X-API-Key header.
/// The key is looked up by its prefix, then verified against the stored hash.
async fn authenticate_api_key(parts: &Parts, state: &AppState) -> Result<Uuid, ()> {
    use crate::models::api_key::ApiKey;

    let api_key = parts
        .headers
        .get("X-API-Key")
        .and_then(|value| value.to_str().ok())
        .ok_or(())?;

    // API keys have format: lkg_<prefix>_<random>
    // The prefix is the first 12 characters: "lkg_XXXXXXXX"
    if api_key.len() < 12 {
        return Err(());
    }
    let prefix = &api_key[..12];

    // Find the API key by prefix in the database
    let key_row = sqlx::query_as::<_, ApiKey>(
        "SELECT * FROM api_keys WHERE key_prefix = $1 AND is_active = TRUE
         AND (expires_at IS NULL OR expires_at > NOW())",
    )
    .bind(prefix)
    .fetch_optional(&state.db)
    .await
    .map_err(|_| ())?
    .ok_or(())?;

    // Verify the full key against the stored hash
    let valid = bcrypt::verify(api_key, &key_row.key_hash).unwrap_or(false);
    if !valid {
        return Err(());
    }

    // Return the user who created the API key (or a fallback)
    key_row.created_by.ok_or(())
}
