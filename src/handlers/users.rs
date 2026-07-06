use axum::{extract::State, Json};
use serde_json::json;
use validator::Validate;

use crate::error::{AppError, AppResult};
use crate::models::user::{ChangePasswordRequest, UpdateUserRequest, UserResponse};
use crate::services::auth;
use crate::utils::extractors::AuthenticatedUser;
use crate::AppState;

/// GET /users/me
pub async fn get_profile(
    State(state): State<AppState>,
    user: AuthenticatedUser,
) -> AppResult<Json<UserResponse>> {
    let user_data = auth::get_profile(&state.db, user.user_id).await?;
    Ok(Json(UserResponse::from(user_data)))
}

/// PATCH /users/me
pub async fn update_profile(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Json(req): Json<UpdateUserRequest>,
) -> AppResult<Json<UserResponse>> {
    req.validate()
        .map_err(|e| AppError::ValidationError(e.to_string()))?;

    let user_data = auth::update_profile(&state.db, user.user_id, &req).await?;
    Ok(Json(UserResponse::from(user_data)))
}

/// POST /users/me/change-password
pub async fn change_password(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Json(req): Json<ChangePasswordRequest>,
) -> AppResult<Json<serde_json::Value>> {
    req.validate()
        .map_err(|e| AppError::ValidationError(e.to_string()))?;

    auth::change_password(&state.db, user.user_id, &req).await?;

    Ok(Json(json!({ "message": "Password changed successfully" })))
}
