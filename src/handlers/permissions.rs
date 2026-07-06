use axum::{
    extract::{Path, Query, State},
    Json,
};
use serde_json::json;
use uuid::Uuid;
use validator::Validate;

use crate::error::{AppError, AppResult};
use crate::models::permission::{CreatePermissionRequest, PermissionResponse};
use crate::services::audit;
use crate::services::permission;
use crate::models::audit_log::AuditEntry;
use crate::utils::extractors::AuthenticatedUser;
use crate::utils::pagination::{PaginatedResponse, PaginationParams};
use crate::AppState;

/// POST /permissions
pub async fn create_permission(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Json(req): Json<CreatePermissionRequest>,
) -> AppResult<Json<PermissionResponse>> {
    req.validate()
        .map_err(|e| AppError::ValidationError(e.to_string()))?;

    let perm = permission::create_permission(&state.db, &req).await?;

    // Audit log
    let _ = audit::log_action(
        &state.db,
        &AuditEntry {
            actor_id: Some(user.user_id),
            action: "permission:create".to_string(),
            resource_type: "permission".to_string(),
            resource_id: Some(perm.id.to_string()),
            details: Some(json!({ "name": req.name })),
            ip_address: None,
        },
    )
    .await;

    Ok(Json(PermissionResponse::from(perm)))
}

/// GET /permissions
pub async fn list_permissions(
    State(state): State<AppState>,
    _user: AuthenticatedUser,
    Query(pagination): Query<PaginationParams>,
) -> AppResult<Json<PaginatedResponse<PermissionResponse>>> {
    let perms = permission::get_all_permissions(
        &state.db,
        pagination.offset(),
        pagination.limit(),
    )
    .await?;

    let total = permission::count_permissions(&state.db).await?;

    let data: Vec<PermissionResponse> = perms.into_iter().map(Into::into).collect();
    Ok(Json(PaginatedResponse::new(data, total, &pagination)))
}

/// POST /roles/{role_id}/permissions
pub async fn assign_permissions_to_role(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Path(role_id): Path<Uuid>,
    Json(body): Json<serde_json::Value>,
) -> AppResult<Json<serde_json::Value>> {
    let permission_ids: Vec<Uuid> = body
        .get("permission_ids")
        .and_then(|v| v.as_array())
        .ok_or_else(|| AppError::BadRequest("permission_ids is required".to_string()))?
        .iter()
        .filter_map(|v| v.as_str().and_then(|s| s.parse().ok()))
        .collect();

    if permission_ids.is_empty() {
        return Err(AppError::BadRequest(
            "At least one valid permission ID is required".to_string(),
        ));
    }

    // Look up the role to find its organization
    let role = sqlx::query_as::<_, crate::models::role::Role>(
        "SELECT * FROM roles WHERE id = $1",
    )
    .bind(role_id)
    .fetch_optional(&state.db)
    .await?
    .ok_or(AppError::NotFound("Role not found".to_string()))?;

    // Check authorization: needs role:update permission in the organization
    let has_perm = permission::has_permission(
        &state.db,
        user.user_id,
        role.organization_id,
        "role:update",
    )
    .await?;

    if !has_perm {
        return Err(AppError::Forbidden(
            "You do not have permission to assign permissions to this role".to_string(),
        ));
    }

    permission::assign_permissions_to_role(&state.db, role_id, &permission_ids).await?;

    // Audit log
    let _ = audit::log_action(
        &state.db,
        &AuditEntry {
            actor_id: Some(user.user_id),
            action: "permission:assign".to_string(),
            resource_type: "role_permission".to_string(),
            resource_id: Some(role_id.to_string()),
            details: Some(json!({ "permission_ids": permission_ids })),
            ip_address: None,
        },
    )
    .await;

    Ok(Json(json!({ "message": "Permissions assigned successfully" })))
}

/// GET /organizations/{org_id}/permissions
/// Get all effective permissions for the current user in an organization.
pub async fn get_my_permissions(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Path(org_id): Path<Uuid>,
) -> AppResult<Json<serde_json::Value>> {
    let perms = permission::get_user_permissions(&state.db, user.user_id, org_id).await?;

    Ok(Json(json!({ "permissions": perms })))
}

/// GET /organizations/{org_id}/check-permission
/// Check if the current user has a specific permission in an organization.
pub async fn check_permission(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Path(org_id): Path<Uuid>,
    axum::extract::Query(params): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> AppResult<Json<serde_json::Value>> {
    let permission_name = params
        .get("permission")
        .ok_or_else(|| AppError::BadRequest("permission query parameter is required".to_string()))?;

    let has_perm =
        permission::has_permission(&state.db, user.user_id, org_id, permission_name).await?;

    Ok(Json(json!({
        "permission": permission_name,
        "has_permission": has_perm,
    })))
}
