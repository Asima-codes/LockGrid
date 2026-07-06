use sqlx::PgPool;
use uuid::Uuid;

use crate::error::AppResult;
use crate::models::audit_log::{AuditEntry, AuditLog};

/// Record an action in the audit log.
pub async fn log_action(pool: &PgPool, entry: &AuditEntry) -> AppResult<AuditLog> {
    let log = sqlx::query_as::<_, AuditLog>(
        "INSERT INTO audit_logs (actor_id, action, resource_type, resource_id, details, ip_address)
         VALUES ($1, $2, $3, $4, $5, $6) RETURNING *",
    )
    .bind(entry.actor_id)
    .bind(&entry.action)
    .bind(&entry.resource_type)
    .bind(&entry.resource_id)
    .bind(&entry.details)
    .bind(&entry.ip_address)
    .fetch_one(pool)
    .await?;

    Ok(log)
}

/// Retrieve audit logs with pagination.
pub async fn get_audit_logs(
    pool: &PgPool,
    offset: i64,
    limit: i64,
    actor_id: Option<Uuid>,
) -> AppResult<Vec<AuditLog>> {
    let logs = if let Some(aid) = actor_id {
        sqlx::query_as::<_, AuditLog>(
            "SELECT * FROM audit_logs WHERE actor_id = $1
             ORDER BY created_at DESC LIMIT $2 OFFSET $3",
        )
        .bind(aid)
        .bind(limit)
        .bind(offset)
        .fetch_all(pool)
        .await?
    } else {
        sqlx::query_as::<_, AuditLog>(
            "SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT $1 OFFSET $2",
        )
        .bind(limit)
        .bind(offset)
        .fetch_all(pool)
        .await?
    };

    Ok(logs)
}

/// Count audit log entries.
pub async fn count_audit_logs(
    pool: &PgPool,
    actor_id: Option<Uuid>,
) -> AppResult<i64> {
    let count = if let Some(aid) = actor_id {
        sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM audit_logs WHERE actor_id = $1",
        )
        .bind(aid)
        .fetch_one(pool)
        .await?
    } else {
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM audit_logs")
            .fetch_one(pool)
            .await?
    };

    Ok(count)
}
