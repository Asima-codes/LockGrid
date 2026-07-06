use axum::{
    extract::{Path, Query, State},
    Json,
};
use serde_json::json;
use uuid::Uuid;

use crate::error::{AppError, AppResult};
use crate::models::session::{Session, SessionResponse};
use crate::utils::extractors::AuthenticatedUser;
use crate::utils::pagination::{PaginatedResponse, PaginationParams};
use crate::AppState;

/// GET /sessions
pub async fn list_sessions(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Query(pagination): Query<PaginationParams>,
) -> AppResult<Json<PaginatedResponse<SessionResponse>>> {
    let sessions = sqlx::query_as::<_, Session>(
        "SELECT * FROM sessions WHERE user_id = $1
         ORDER BY created_at DESC
         LIMIT $2 OFFSET $3",
    )
    .bind(user.user_id)
    .bind(pagination.limit())
    .bind(pagination.offset())
    .fetch_all(&state.db)
    .await?;

    let total = sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM sessions WHERE user_id = $1",
    )
    .bind(user.user_id)
    .fetch_one(&state.db)
    .await?;

    let data: Vec<SessionResponse> = sessions.into_iter().map(Into::into).collect();
    Ok(Json(PaginatedResponse::new(data, total, &pagination)))
}

/// DELETE /sessions/{id}
pub async fn revoke_session(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Path(session_id): Path<Uuid>,
) -> AppResult<Json<serde_json::Value>> {
    // Only the owner can revoke their own session
    let result = sqlx::query(
        "UPDATE sessions SET revoked_at = NOW() WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL",
    )
    .bind(session_id)
    .bind(user.user_id)
    .execute(&state.db)
    .await?;

    if result.rows_affected() == 0 {
        return Err(AppError::NotFound("Session not found or already revoked".to_string()));
    }

    Ok(Json(json!({ "message": "Session revoked successfully" })))
}
