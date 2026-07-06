use sqlx::PgPool;
use uuid::Uuid;

use crate::error::{AppError, AppResult};
use crate::models::permission::{CreatePermissionRequest, Permission};
use crate::models::role::{CreateRoleRequest, Role, UpdateRoleRequest};

/// Create a new permission.
pub async fn create_permission(
    pool: &PgPool,
    req: &CreatePermissionRequest,
) -> AppResult<Permission> {
    let permission = sqlx::query_as::<_, Permission>(
        "INSERT INTO permissions (name, description) VALUES ($1, $2) RETURNING *",
    )
    .bind(&req.name)
    .bind(&req.description)
    .fetch_one(pool)
    .await?;

    Ok(permission)
}

/// Get all permissions with pagination.
pub async fn get_all_permissions(
    pool: &PgPool,
    offset: i64,
    limit: i64,
) -> AppResult<Vec<Permission>> {
    let permissions = sqlx::query_as::<_, Permission>(
        "SELECT * FROM permissions ORDER BY name ASC LIMIT $1 OFFSET $2",
    )
    .bind(limit)
    .bind(offset)
    .fetch_all(pool)
    .await?;

    Ok(permissions)
}

/// Count total permissions.
pub async fn count_permissions(pool: &PgPool) -> AppResult<i64> {
    let count =
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM permissions")
            .fetch_one(pool)
            .await?;

    Ok(count)
}

/// Create a role within an organization.
pub async fn create_role(
    pool: &PgPool,
    org_id: Uuid,
    req: &CreateRoleRequest,
) -> AppResult<Role> {
    let role = sqlx::query_as::<_, Role>(
        "INSERT INTO roles (organization_id, name, description) VALUES ($1, $2, $3) RETURNING *",
    )
    .bind(org_id)
    .bind(&req.name)
    .bind(&req.description)
    .fetch_one(pool)
    .await?;

    // Assign permissions to the role if any were provided
    if let Some(permission_ids) = &req.permission_ids {
        for perm_id in permission_ids {
            let _ = sqlx::query(
                "INSERT INTO role_permissions (role_id, permission_id) VALUES ($1, $2)
                 ON CONFLICT DO NOTHING",
            )
            .bind(role.id)
            .bind(perm_id)
            .execute(pool)
            .await;
        }
    }

    Ok(role)
}

/// Get all roles for an organization.
pub async fn get_organization_roles(
    pool: &PgPool,
    org_id: Uuid,
    offset: i64,
    limit: i64,
) -> AppResult<Vec<Role>> {
    let roles = sqlx::query_as::<_, Role>(
        "SELECT * FROM roles WHERE organization_id = $1
         ORDER BY created_at ASC
         LIMIT $2 OFFSET $3",
    )
    .bind(org_id)
    .bind(limit)
    .bind(offset)
    .fetch_all(pool)
    .await?;

    Ok(roles)
}

/// Count roles in an organization.
pub async fn count_organization_roles(pool: &PgPool, org_id: Uuid) -> AppResult<i64> {
    let count = sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM roles WHERE organization_id = $1",
    )
    .bind(org_id)
    .fetch_one(pool)
    .await?;

    Ok(count)
}

/// Update a role.
pub async fn update_role(
    pool: &PgPool,
    role_id: Uuid,
    req: &UpdateRoleRequest,
) -> AppResult<Role> {
    let role = sqlx::query_as::<_, Role>(
        "UPDATE roles
         SET name = COALESCE($1, name),
             description = COALESCE($2, description),
             updated_at = NOW()
         WHERE id = $3
         RETURNING *",
    )
    .bind(&req.name)
    .bind(&req.description)
    .bind(role_id)
    .fetch_optional(pool)
    .await?
    .ok_or(AppError::NotFound("Role not found".to_string()))?;

    Ok(role)
}

/// Delete a role (cannot delete system roles).
pub async fn delete_role(pool: &PgPool, role_id: Uuid) -> AppResult<()> {
    // Check if the role is a system role
    let role = sqlx::query_as::<_, Role>("SELECT * FROM roles WHERE id = $1")
        .bind(role_id)
        .fetch_optional(pool)
        .await?
        .ok_or(AppError::NotFound("Role not found".to_string()))?;

    if role.is_system {
        return Err(AppError::BadRequest(
            "Cannot delete a system role".to_string(),
        ));
    }

    sqlx::query("DELETE FROM roles WHERE id = $1")
        .bind(role_id)
        .execute(pool)
        .await?;

    Ok(())
}

/// Assign permissions to a role.
pub async fn assign_permissions_to_role(
    pool: &PgPool,
    role_id: Uuid,
    permission_ids: &[Uuid],
) -> AppResult<()> {
    for perm_id in permission_ids {
        sqlx::query(
            "INSERT INTO role_permissions (role_id, permission_id) VALUES ($1, $2)
             ON CONFLICT DO NOTHING",
        )
        .bind(role_id)
        .bind(perm_id)
        .execute(pool)
        .await?;
    }

    Ok(())
}

/// Assign a role to a membership.
pub async fn assign_role_to_member(
    pool: &PgPool,
    membership_id: Uuid,
    role_ids: &[Uuid],
) -> AppResult<()> {
    for role_id in role_ids {
        sqlx::query(
            "INSERT INTO member_roles (membership_id, role_id) VALUES ($1, $2)
             ON CONFLICT DO NOTHING",
        )
        .bind(membership_id)
        .bind(role_id)
        .execute(pool)
        .await?;
    }

    Ok(())
}

// =============================================================================
// Authorization Engine
// =============================================================================

/// Check whether a user has a specific permission within an organization.
///
/// This is the core authorization function. It works by:
/// 1. Finding the user's membership in the organization.
/// 2. Getting all roles assigned to that membership.
/// 3. Checking if any of those roles have the required permission.
///
/// Returns true if the user has the permission, false otherwise.
pub async fn has_permission(
    pool: &PgPool,
    user_id: Uuid,
    organization_id: Uuid,
    permission_name: &str,
) -> AppResult<bool> {
    let result = sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*)
         FROM memberships m
         JOIN member_roles mr ON mr.membership_id = m.id
         JOIN role_permissions rp ON rp.role_id = mr.role_id
         JOIN permissions p ON p.id = rp.permission_id
         WHERE m.user_id = $1
           AND m.organization_id = $2
           AND p.name = $3",
    )
    .bind(user_id)
    .bind(organization_id)
    .bind(permission_name)
    .fetch_one(pool)
    .await?;

    Ok(result > 0)
}

/// Get all permissions for a user within an organization.
pub async fn get_user_permissions(
    pool: &PgPool,
    user_id: Uuid,
    organization_id: Uuid,
) -> AppResult<Vec<String>> {
    let permissions = sqlx::query_scalar::<_, String>(
        "SELECT DISTINCT p.name
         FROM memberships m
         JOIN member_roles mr ON mr.membership_id = m.id
         JOIN role_permissions rp ON rp.role_id = mr.role_id
         JOIN permissions p ON p.id = rp.permission_id
         WHERE m.user_id = $1
           AND m.organization_id = $2
         ORDER BY p.name",
    )
    .bind(user_id)
    .bind(organization_id)
    .fetch_all(pool)
    .await?;

    Ok(permissions)
}
