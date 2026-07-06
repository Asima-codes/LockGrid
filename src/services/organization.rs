use sqlx::PgPool;
use uuid::Uuid;

use crate::error::{AppError, AppResult};
use crate::models::membership::{MemberResponse, Membership};
use crate::models::organization::{CreateOrganizationRequest, Organization, UpdateOrganizationRequest};

/// Create a new organization and add the creator as an owner member.
pub async fn create_organization(
    pool: &PgPool,
    user_id: Uuid,
    req: &CreateOrganizationRequest,
) -> AppResult<Organization> {
    // Insert the organization
    let org = sqlx::query_as::<_, Organization>(
        "INSERT INTO organizations (name, description) VALUES ($1, $2) RETURNING *",
    )
    .bind(&req.name)
    .bind(&req.description)
    .fetch_one(pool)
    .await?;

    // Add the creator as a member
    sqlx::query(
        "INSERT INTO memberships (user_id, organization_id) VALUES ($1, $2)",
    )
    .bind(user_id)
    .bind(org.id)
    .execute(pool)
    .await?;

    // Create default Owner role and assign it to the creator
    let owner_role = sqlx::query_as::<_, crate::models::role::Role>(
        "INSERT INTO roles (organization_id, name, description, is_system)
         VALUES ($1, 'Owner', 'Full access to all organization resources', TRUE)
         RETURNING *",
    )
    .bind(org.id)
    .fetch_one(pool)
    .await?;

    // Assign Owner role to the creator's membership
    let membership = sqlx::query_as::<_, Membership>(
        "SELECT * FROM memberships WHERE user_id = $1 AND organization_id = $2",
    )
    .bind(user_id)
    .bind(org.id)
    .fetch_one(pool)
    .await?;

    sqlx::query("INSERT INTO member_roles (membership_id, role_id) VALUES ($1, $2)")
        .bind(membership.id)
        .bind(owner_role.id)
        .execute(pool)
        .await?;

    Ok(org)
}

/// Get all organizations the user is a member of.
pub async fn get_user_organizations(
    pool: &PgPool,
    user_id: Uuid,
    offset: i64,
    limit: i64,
) -> AppResult<Vec<Organization>> {
    let orgs = sqlx::query_as::<_, Organization>(
        "SELECT o.* FROM organizations o
         INNER JOIN memberships m ON m.organization_id = o.id
         WHERE m.user_id = $1
         ORDER BY o.created_at DESC
         LIMIT $2 OFFSET $3",
    )
    .bind(user_id)
    .bind(limit)
    .bind(offset)
    .fetch_all(pool)
    .await?;

    Ok(orgs)
}

/// Get total count of organizations for a user.
pub async fn count_user_organizations(pool: &PgPool, user_id: Uuid) -> AppResult<i64> {
    let count = sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM memberships WHERE user_id = $1",
    )
    .bind(user_id)
    .fetch_one(pool)
    .await?;

    Ok(count)
}

/// Get a single organization by ID.
pub async fn get_organization(pool: &PgPool, org_id: Uuid) -> AppResult<Organization> {
    let org = sqlx::query_as::<_, Organization>("SELECT * FROM organizations WHERE id = $1")
        .bind(org_id)
        .fetch_optional(pool)
        .await?
        .ok_or(AppError::NotFound("Organization not found".to_string()))?;

    Ok(org)
}

/// Update an organization.
pub async fn update_organization(
    pool: &PgPool,
    org_id: Uuid,
    req: &UpdateOrganizationRequest,
) -> AppResult<Organization> {
    let org = sqlx::query_as::<_, Organization>(
        "UPDATE organizations
         SET name = COALESCE($1, name),
             description = COALESCE($2, description),
             updated_at = NOW()
         WHERE id = $3
         RETURNING *",
    )
    .bind(&req.name)
    .bind(&req.description)
    .bind(org_id)
    .fetch_optional(pool)
    .await?
    .ok_or(AppError::NotFound("Organization not found".to_string()))?;

    Ok(org)
}

/// Add a member to an organization.
pub async fn add_member(
    pool: &PgPool,
    org_id: Uuid,
    user_id: Uuid,
) -> AppResult<Membership> {
    let membership = sqlx::query_as::<_, Membership>(
        "INSERT INTO memberships (user_id, organization_id) VALUES ($1, $2) RETURNING *",
    )
    .bind(user_id)
    .bind(org_id)
    .fetch_one(pool)
    .await?;

    Ok(membership)
}

/// Remove a member from an organization.
pub async fn remove_member(pool: &PgPool, org_id: Uuid, user_id: Uuid) -> AppResult<()> {
    let result = sqlx::query(
        "DELETE FROM memberships WHERE organization_id = $1 AND user_id = $2",
    )
    .bind(org_id)
    .bind(user_id)
    .execute(pool)
    .await?;

    if result.rows_affected() == 0 {
        return Err(AppError::NotFound("Membership not found".to_string()));
    }

    Ok(())
}

/// Get all members of an organization.
pub async fn get_members(
    pool: &PgPool,
    org_id: Uuid,
    offset: i64,
    limit: i64,
) -> AppResult<Vec<MemberResponse>> {
    let members = sqlx::query_as::<_, (Uuid, Uuid, String, String, Uuid, chrono::DateTime<chrono::Utc>)>(
        "SELECT m.id, m.user_id, u.name, u.email, m.organization_id, m.created_at
         FROM memberships m
         INNER JOIN users u ON u.id = m.user_id
         WHERE m.organization_id = $1
         ORDER BY m.created_at DESC
         LIMIT $2 OFFSET $3",
    )
    .bind(org_id)
    .bind(limit)
    .bind(offset)
    .fetch_all(pool)
    .await?;

    Ok(members
        .into_iter()
        .map(|(id, user_id, user_name, user_email, org_id, created_at)| MemberResponse {
            id,
            user_id,
            user_name,
            user_email,
            organization_id: org_id,
            created_at,
        })
        .collect())
}

/// Count members in an organization.
pub async fn count_members(pool: &PgPool, org_id: Uuid) -> AppResult<i64> {
    let count = sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM memberships WHERE organization_id = $1",
    )
    .bind(org_id)
    .fetch_one(pool)
    .await?;

    Ok(count)
}

/// Check if a user is a member of an organization.
pub async fn is_member(pool: &PgPool, user_id: Uuid, org_id: Uuid) -> AppResult<bool> {
    let count = sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM memberships WHERE user_id = $1 AND organization_id = $2",
    )
    .bind(user_id)
    .bind(org_id)
    .fetch_one(pool)
    .await?;

    Ok(count > 0)
}
