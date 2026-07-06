use axum::{
    extract::{Request, State},
    http::header::AUTHORIZATION,
    middleware::Next,
    response::Response,
    Json,
};
use secrecy::ExposeSecret;
use serde_json::json;
use uuid::Uuid;

use crate::AppState;

/// Middleware that verifies the user is a member of the organization
/// specified in the URL path. Protects organization-scoped routes.
///
/// This middleware:
/// 1. Extracts the JWT from the Authorization header
/// 2. Decodes it to get the user_id
/// 3. Stores the user_id in request extensions (for downstream handlers)
/// 4. Checks if the user is a member of the organization in the URL path
pub async fn require_organization_membership(
    State(state): State<AppState>,
    mut req: Request,
    next: Next,
) -> Result<Response, (axum::http::StatusCode, Json<serde_json::Value>)> {
    // Extract and validate the JWT from the Authorization header
    let auth_header = req
        .headers()
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| {
            (
                axum::http::StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "Missing authorization header" })),
            )
        })?;

    let token = auth_header
        .strip_prefix("Bearer ")
        .ok_or_else(|| {
            (
                axum::http::StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "Invalid authorization header format" })),
            )
        })?;

    let secret = state.config.jwt_secret.expose_secret().to_string();
    let user_id = crate::utils::jwt::decode_access_token(token, &secret)
        .map_err(|_| {
            (
                axum::http::StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "Invalid or expired token" })),
            )
        })?;

    // Store the user_id in request extensions for downstream handlers
    req.extensions_mut().insert(user_id);

    // Extract organization_id from the URL path
    let path = req.uri().path();
    let org_id = extract_org_id_from_path(path);

    if let Some(org_id) = org_id {
        let is_member = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM memberships WHERE user_id = $1 AND organization_id = $2",
        )
        .bind(user_id)
        .bind(org_id)
        .fetch_one(&state.db)
        .await
        .map_err(|_| {
            (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "Database error" })),
            )
        })?;

        if is_member == 0 {
            return Err((
                axum::http::StatusCode::FORBIDDEN,
                Json(json!({
                    "error": "You are not a member of this organization"
                })),
            ));
        }
    }

    Ok(next.run(req).await)
}

/// Simple extraction of organization ID from URL path.
/// Looks for a UUID after "/organizations/" in the path.
fn extract_org_id_from_path(path: &str) -> Option<Uuid> {
    let parts: Vec<&str> = path.split('/').collect();
    for (i, part) in parts.iter().enumerate() {
        if *part == "organizations" {
            if let Some(next) = parts.get(i + 1) {
                if let Ok(uuid) = Uuid::parse_str(next) {
                    return Some(uuid);
                }
            }
        }
    }
    None
}
