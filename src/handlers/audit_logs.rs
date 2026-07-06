use axum::{
    extract::{Query, State},
    Json,
};

use crate::error::AppResult;
use crate::models::audit_log::AuditLogResponse;
use crate::services::audit;
use crate::utils::extractors::AuthenticatedUser;
use crate::utils::pagination::{PaginatedResponse, PaginationParams};
use crate::AppState;


pub async fn list_audit_logs(
    State(state): State<AppState>,
    _user: AuthenticatedUser,
    Query(pagination): Query<PaginationParams>,
) -> AppResult<Json<PaginatedResponse<AuditLogResponse>>> {
    let logs = audit::get_audit_logs(
        &state.db,
        pagination.offset(),
        pagination.limit(),
        pagination.actor_id,
    )
    .await?;

    let total = audit::count_audit_logs(&state.db, pagination.actor_id).await?;

    let data: Vec<AuditLogResponse> = logs.into_iter().map(Into::into).collect();
    Ok(Json(PaginatedResponse::new(data, total, &pagination)))
}
