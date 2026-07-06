use axum::{
    extract::{Path, Query, State},
    Json,
};
use serde_json::json;
use uuid::Uuid;
use validator::Validate;

use crate::error::{AppError, AppResult};
use crate::models::organization::{
    CreateOrganizationRequest, OrganizationResponse, UpdateOrganizationRequest,
};
use crate::services::audit;
use crate::services::organization;
use crate::services::permission;
use crate::models::audit_log::AuditEntry;
use crate::utils::extractors::AuthenticatedUser;
use crate::utils::pagination::{PaginatedResponse, PaginationParams};
use crate::AppState;

/// POST /organizations
pub async fn create_organization(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Json(req): Json<CreateOrganizationRequest>,
) -> AppResult<Json<OrganizationResponse>> {
    req.validate()
        .map_err(|e| AppError::ValidationError(e.to_string()))?;

    let org = organization::create_organization(&state.db, user.user_id, &req).await?;

    // Audit log
    let _ = audit::log_action(
        &state.db,
        &AuditEntry {
            actor_id: Some(user.user_id),
            action: "organization:create".to_string(),
            resource_type: "organization".to_string(),
            resource_id: Some(org.id.to_string()),
            details: Some(json!({ "name": req.name })),
            ip_address: None,
        },
    )
    .await;

    Ok(Json(OrganizationResponse::from(org)))
}

/// GET /organizations
pub async fn list_organizations(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Query(pagination): Query<PaginationParams>,
) -> AppResult<Json<PaginatedResponse<OrganizationResponse>>> {
    let orgs = organization::get_user_organizations(
        &state.db,
        user.user_id,
        pagination.offset(),
        pagination.limit(),
    )
    .await?;

    let total = organization::count_user_organizations(&state.db, user.user_id).await?;

    let data: Vec<OrganizationResponse> = orgs.into_iter().map(Into::into).collect();
    Ok(Json(PaginatedResponse::new(data, total, &pagination)))
}

/// GET /organizations/{id}
pub async fn get_organization(
    State(state): State<AppState>,
    Path(org_id): Path<Uuid>,
) -> AppResult<Json<OrganizationResponse>> {
    let org = organization::get_organization(&state.db, org_id).await?;
    Ok(Json(OrganizationResponse::from(org)))
}

/// PATCH /organizations/{id}
pub async fn update_organization(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Path(org_id): Path<Uuid>,
    Json(req): Json<UpdateOrganizationRequest>,
) -> AppResult<Json<OrganizationResponse>> {
    // Check authorization
    let has_perm = permission::has_permission(
        &state.db,
        user.user_id,
        org_id,
        "organization:update",
    )
    .await?;

    if !has_perm {
        return Err(AppError::Forbidden(
            "You do not have permission to update this organization".to_string(),
        ));
    }

    let org = organization::update_organization(&state.db, org_id, &req).await?;

    // Audit log
    let _ = audit::log_action(
        &state.db,
        &AuditEntry {
            actor_id: Some(user.user_id),
            action: "organization:update".to_string(),
            resource_type: "organization".to_string(),
            resource_id: Some(org_id.to_string()),
            details: None,
            ip_address: None,
        },
    )
    .await;

    Ok(Json(OrganizationResponse::from(org)))
}

/// GET /organizations/{id}/members
pub async fn list_members(
    State(state): State<AppState>,
    Path(org_id): Path<Uuid>,
    Query(pagination): Query<PaginationParams>,
) -> AppResult<Json<PaginatedResponse<serde_json::Value>>> {
    let members = organization::get_members(
        &state.db,
        org_id,
        pagination.offset(),
        pagination.limit(),
    )
    .await?;

    let total = organization::count_members(&state.db, org_id).await?;

    let data: Vec<serde_json::Value> = members
        .into_iter()
        .map(|m| {
            json!({
                "id": m.id,
                "user_id": m.user_id,
                "user_name": m.user_name,
                "user_email": m.user_email,
                "created_at": m.created_at,
            })
        })
        .collect();

    Ok(Json(PaginatedResponse::new(data, total, &pagination)))
}

/// POST /organizations/{id}/members
pub async fn add_member(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Path(org_id): Path<Uuid>,
    Json(body): Json<serde_json::Value>,
) -> AppResult<Json<serde_json::Value>> {
    // Check authorization: need user:create permission
    let has_perm = permission::has_permission(
        &state.db,
        user.user_id,
        org_id,
        "user:create",
    )
    .await?;

    if !has_perm {
        return Err(AppError::Forbidden(
            "You do not have permission to add members".to_string(),
        ));
    }

    let target_user_id: Uuid = body
        .get("user_id")
        .and_then(|v| v.as_str())
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| AppError::BadRequest("Valid user_id is required".to_string()))?;

    let membership = organization::add_member(&state.db, org_id, target_user_id).await?;

    // Assign roles if provided
    if let Some(role_ids) = body.get("role_ids").and_then(|v| v.as_array()) {
        let ids: Vec<Uuid> = role_ids
            .iter()
            .filter_map(|v| v.as_str().and_then(|s| s.parse().ok()))
            .collect();

        if !ids.is_empty() {
            let _ = permission::assign_role_to_member(&state.db, membership.id, &ids).await;
        }
    }

    // Audit log
    let _ = audit::log_action(
        &state.db,
        &AuditEntry {
            actor_id: Some(user.user_id),
            action: "member:add".to_string(),
            resource_type: "membership".to_string(),
            resource_id: Some(membership.id.to_string()),
            details: Some(json!({ "target_user_id": target_user_id.to_string() })),
            ip_address: None,
        },
    )
    .await;

    Ok(Json(json!({ "message": "Member added successfully", "membership_id": membership.id })))
}

/// DELETE /organizations/{id}/members/{user_id}
pub async fn remove_member(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Path((org_id, target_user_id)): Path<(Uuid, Uuid)>,
) -> AppResult<Json<serde_json::Value>> {
    // Check authorization
    let has_perm = permission::has_permission(
        &state.db,
        user.user_id,
        org_id,
        "user:delete",
    )
    .await?;

    if !has_perm {
        return Err(AppError::Forbidden(
            "You do not have permission to remove members".to_string(),
        ));
    }

    organization::remove_member(&state.db, org_id, target_user_id).await?;

    // Audit log
    let _ = audit::log_action(
        &state.db,
        &AuditEntry {
            actor_id: Some(user.user_id),
            action: "member:remove".to_string(),
            resource_type: "membership".to_string(),
            resource_id: None,
            details: Some(json!({ "target_user_id": target_user_id.to_string() })),
            ip_address: None,
        },
    )
    .await;

    Ok(Json(json!({ "message": "Member removed successfully" })))
}
