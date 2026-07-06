use axum::{
    extract::State,
    http::HeaderMap,
    Json,
};
use serde_json::json;
use validator::Validate;

use crate::error::{AppError, AppResult};
use crate::models::audit_log::AuditEntry;
use crate::models::user::{LoginRequest, RegisterUserRequest, UserResponse};
use crate::services::audit;
use crate::services::auth;
use crate::AppState;

/// Extract the User-Agent header value from the request headers.
fn get_user_agent(headers: &HeaderMap) -> Option<String> {
    headers
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
}


pub async fn register(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<RegisterUserRequest>,
) -> AppResult<Json<serde_json::Value>> {
    // Validate input
    req.validate()
        .map_err(|e| AppError::ValidationError(e.to_string()))?;

    let ip_address = headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .or_else(|| {
            headers
                .get("x-real-ip")
                .and_then(|v| v.to_str().ok())
        })
        .map(|s| s.to_string());

    let device_info = get_user_agent(&headers);
    let tokens = auth::register(
        &state.db,
        &state.config,
        &req,
        ip_address.clone(),
        device_info,
    )
    .await?;

    // Audit log
    let _ = audit::log_action(
        &state.db,
        &AuditEntry {
            actor_id: Some(tokens.user.id),
            action: "user:register".to_string(),
            resource_type: "user".to_string(),
            resource_id: Some(tokens.user.id.to_string()),
            details: Some(json!({ "email": req.email })),
            ip_address,
        },
    )
    .await;

    Ok(Json(json!({
        "user": UserResponse::from(tokens.user),
        "access_token": tokens.access_token,
        "refresh_token": tokens.refresh_token,
    })))
}

/// POST /auth/login
pub async fn login(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<LoginRequest>,
) -> AppResult<Json<serde_json::Value>> {
    req.validate()
        .map_err(|e| AppError::ValidationError(e.to_string()))?;

    let ip_address = headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    let device_info = get_user_agent(&headers);
    let tokens = auth::login(
        &state.db,
        &state.config,
        &req,
        ip_address.clone(),
        device_info,
    )
    .await?;

    // Audit log
    let _ = audit::log_action(
        &state.db,
        &AuditEntry {
            actor_id: Some(tokens.user.id),
            action: "user:login".to_string(),
            resource_type: "user".to_string(),
            resource_id: Some(tokens.user.id.to_string()),
            details: None,
            ip_address,
        },
    )
    .await;

    Ok(Json(json!({
        "user": UserResponse::from(tokens.user),
        "access_token": tokens.access_token,
        "refresh_token": tokens.refresh_token,
    })))
}

/// POST /auth/refresh
pub async fn refresh(
    State(state): State<AppState>,
    Json(body): Json<serde_json::Value>,
) -> AppResult<Json<serde_json::Value>> {
    let refresh_token = body
        .get("refresh_token")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("refresh_token is required".to_string()))?;

    let tokens = auth::refresh(&state.db, &state.config, refresh_token).await?;

    Ok(Json(json!({
        "user": UserResponse::from(tokens.user),
        "access_token": tokens.access_token,
        "refresh_token": tokens.refresh_token,
    })))
}

/// POST /auth/logout
pub async fn logout(
    State(state): State<AppState>,
    Json(body): Json<serde_json::Value>,
) -> AppResult<Json<serde_json::Value>> {
    let refresh_token = body
        .get("refresh_token")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("refresh_token is required".to_string()))?;

    auth::logout(&state.db, &state.config, refresh_token).await?;

    Ok(Json(json!({ "message": "Logged out successfully" })))
}
