use axum::{
    extract::{Path, Query, State},
    Json,
};
use serde_json::json;
use uuid::Uuid;
use validator::Validate;

use crate::error::{AppError, AppResult};
use crate::models::role::{CreateRoleRequest, RoleResponse, UpdateRoleRequest};
use crate::services::audit;
use crate::services::permission;
use crate::models::audit_log::AuditEntry;
use crate::utils::extractors::AuthenticatedUser;
use crate::utils::pagination::{PaginatedResponse, PaginationParams};
use crate::AppState;

/// POST /organizations/{id}/roles
pub async fn create_role(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Path(org_id): Path<Uuid>,
    Json(req): Json<CreateRoleRequest>,
) -> AppResult<Json<RoleResponse>> {
    req.validate()
        .map_err(|e| AppError::ValidationError(e.to_string()))?;

    // Check authorization
    let has_perm = permission::has_permission(
        &state.db,
        user.user_id,
        org_id,
        "role:create",
    )
    .await?;

    if !has_perm {
        return Err(AppError::Forbidden(
            "You do not have permission to create roles".to_string(),
        ));
    }

    let role = permission::create_role(&state.db, org_id, &req).await?;

    // Audit log
    let _ = audit::log_action(
        &state.db,
        &AuditEntry {
            actor_id: Some(user.user_id),
            action: "role:create".to_string(),
            resource_type: "role".to_string(),
            resource_id: Some(role.id.to_string()),
            details: Some(json!({ "name": req.name, "organization_id": org_id.to_string() })),
            ip_address: None,
        },
    )
    .await;

    Ok(Json(RoleResponse::from(role)))
}

/// GET /organizations/{id}/roles
pub async fn list_roles(
    State(state): State<AppState>,
    Path(org_id): Path<Uuid>,
    Query(pagination): Query<PaginationParams>,
) -> AppResult<Json<PaginatedResponse<RoleResponse>>> {
    let roles = permission::get_organization_roles(
        &state.db,
        org_id,
        pagination.offset(),
        pagination.limit(),
    )
    .await?;

    let total = permission::count_organization_roles(&state.db, org_id).await?;

    let data: Vec<RoleResponse> = roles.into_iter().map(Into::into).collect();
    Ok(Json(PaginatedResponse::new(data, total, &pagination)))
}

/// PATCH /roles/{id}
pub async fn update_role(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Path(role_id): Path<Uuid>,
    Json(req): Json<UpdateRoleRequest>,
) -> AppResult<Json<RoleResponse>> {
    // Get the role to find its organization
    let role = sqlx::query_as::<_, crate::models::role::Role>(
        "SELECT * FROM roles WHERE id = $1",
    )
    .bind(role_id)
    .fetch_optional(&state.db)
    .await?
    .ok_or(AppError::NotFound("Role not found".to_string()))?;

    // Check authorization
    let has_perm = permission::has_permission(
        &state.db,
        user.user_id,
        role.organization_id,
        "role:update",
    )
    .await?;

    if !has_perm {
        return Err(AppError::Forbidden(
            "You do not have permission to update roles".to_string(),
        ));
    }

    let updated_role = permission::update_role(&state.db, role_id, &req).await?;

    Ok(Json(RoleResponse::from(updated_role)))
}

/// DELETE /roles/{id}
pub async fn delete_role(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Path(role_id): Path<Uuid>,
) -> AppResult<Json<serde_json::Value>> {
    // Get the role to find its organization
    let role = sqlx::query_as::<_, crate::models::role::Role>(
        "SELECT * FROM roles WHERE id = $1",
    )
    .bind(role_id)
    .fetch_optional(&state.db)
    .await?
    .ok_or(AppError::NotFound("Role not found".to_string()))?;

    // Check authorization
    let has_perm = permission::has_permission(
        &state.db,
        user.user_id,
        role.organization_id,
        "role:delete",
    )
    .await?;

    if !has_perm {
        return Err(AppError::Forbidden(
            "You do not have permission to delete roles".to_string(),
        ));
    }

    permission::delete_role(&state.db, role_id).await?;

    Ok(Json(json!({ "message": "Role deleted successfully" })))
}
