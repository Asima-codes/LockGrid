use axum::{
    extract::{Path, Query, State},
    Json,
};
use serde_json::json;
use uuid::Uuid;

use crate::error::{AppError, AppResult};
use crate::models::api_key::{ApiKey, ApiKeyResponse, CreateApiKeyResponse};
use crate::services::audit;
use crate::services::permission;
use crate::models::audit_log::AuditEntry;
use crate::utils::extractors::AuthenticatedUser;
use crate::utils::pagination::{PaginatedResponse, PaginationParams};
use crate::AppState;
pub async fn create_api_key(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Path(org_id): Path<Uuid>,
    Json(body): Json<serde_json::Value>,
) -> AppResult<Json<serde_json::Value>> {
    
    let has_perm = permission::has_permission(
        &state.db,
        user.user_id,
        org_id,
        "api_key:create",
    )
    .await?;

    if !has_perm {
        return Err(AppError::Forbidden(
            "You do not have permission to create API keys".to_string(),
        ));
    }

    let name = body
        .get("name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("name is required".to_string()))?;

    let description = body.get("description").and_then(|v| v.as_str());
    let scopes: Vec<String> = body
        .get("scopes")
        .and_then(|v| v.as_array())
        .map(|arr| arr.iter().filter_map(|v| v.as_str().map(|s| s.to_string())).collect())
        .unwrap_or_default();

    let expires_at = body
        .get("expires_at")
        .and_then(|v| v.as_str())
        .and_then(|s| {
            chrono::DateTime::parse_from_rfc3339(s)
                .ok()
                .map(|dt| dt.with_timezone(&chrono::Utc))
        });

   
    let raw_key = generate_api_key();
    let (key_prefix, key_hash) = hash_api_key(&raw_key);

    let api_key = sqlx::query_as::<_, ApiKey>(
        "INSERT INTO api_keys (organization_id, name, key_hash, key_prefix, description, scopes, expires_at, created_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING *",
    )
    .bind(org_id)
    .bind(name)
    .bind(&key_hash)
    .bind(&key_prefix)
    .bind(description)
    .bind(&scopes)
    .bind(expires_at)
    .bind(user.user_id)
    .fetch_one(&state.db)
    .await?;

    
    let _ = audit::log_action(
        &state.db,
        &AuditEntry {
            actor_id: Some(user.user_id),
            action: "api_key:create".to_string(),
            resource_type: "api_key".to_string(),
            resource_id: Some(api_key.id.to_string()),
            details: Some(json!({ "name": name, "organization_id": org_id.to_string() })),
            ip_address: None,
        },
    )
    .await;

    Ok(Json(json!(CreateApiKeyResponse {
        id: api_key.id,
        name: api_key.name,
        key_prefix: api_key.key_prefix,
        raw_key,
        description: api_key.description,
        scopes: api_key.scopes,
        expires_at: api_key.expires_at,
        created_at: api_key.created_at,
    })))
}
pub async fn list_api_keys(
    State(state): State<AppState>,
    Path(org_id): Path<Uuid>,
    Query(pagination): Query<PaginationParams>,
) -> AppResult<Json<PaginatedResponse<ApiKeyResponse>>> {
    let keys = sqlx::query_as::<_, ApiKey>(
        "SELECT * FROM api_keys WHERE organization_id = $1
         ORDER BY created_at DESC
         LIMIT $2 OFFSET $3",
    )
    .bind(org_id)
    .bind(pagination.limit())
    .bind(pagination.offset())
    .fetch_all(&state.db)
    .await?;

    let total = sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM api_keys WHERE organization_id = $1",
    )
    .bind(org_id)
    .fetch_one(&state.db)
    .await?;

    let data: Vec<ApiKeyResponse> = keys.into_iter().map(Into::into).collect();
    Ok(Json(PaginatedResponse::new(data, total, &pagination)))
}


pub async fn delete_api_key(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Path(key_id): Path<Uuid>,
) -> AppResult<Json<serde_json::Value>> {
   
    let key = sqlx::query_as::<_, ApiKey>("SELECT * FROM api_keys WHERE id = $1")
        .bind(key_id)
        .fetch_optional(&state.db)
        .await?
        .ok_or(AppError::NotFound("API key not found".to_string()))?;

    // Check authorization
    let has_perm = permission::has_permission(
        &state.db,
        user.user_id,
        key.organization_id,
        "api_key:delete",
    )
    .await?;

    if !has_perm {
        return Err(AppError::Forbidden(
            "You do not have permission to delete API keys".to_string(),
        ));
    }

    sqlx::query("DELETE FROM api_keys WHERE id = $1")
        .bind(key_id)
        .execute(&state.db)
        .await?;

    // Audit log
    let _ = audit::log_action(
        &state.db,
        &AuditEntry {
            actor_id: Some(user.user_id),
            action: "api_key:delete".to_string(),
            resource_type: "api_key".to_string(),
            resource_id: Some(key_id.to_string()),
            details: Some(json!({ "name": key.name })),
            ip_address: None,
        },
    )
    .await;

    Ok(Json(json!({ "message": "API key deleted successfully" })))
}

fn generate_api_key() -> String {
    use rand::Rng;
    let random_bytes: [u8; 32] = rand::random();
    let encoded = base64_encode(&random_bytes);
    let prefix: String = (0..8)
        .map(|_| {
            let idx: usize = rand::thread_rng().gen_range(0..36);
            "abcdefghijklmnopqrstuvwxyz0123456789".chars().nth(idx).unwrap()
        })
        .collect();

    format!("lkg_{}_{}", prefix, &encoded[..32])
}


fn hash_api_key(raw_key: &str) -> (String, String) {
    let prefix = raw_key[..12].to_string(); // "lkg_XXXXXXXX"
    let hash = bcrypt::hash(raw_key, bcrypt::DEFAULT_COST).unwrap_or_else(|_| "invalid".to_string());
    (prefix, hash)
}

fn base64_encode(bytes: &[u8]) -> String {
    const CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut result = String::new();
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        result.push(CHARS[((triple >> 18) & 0x3F) as usize] as char);
        result.push(CHARS[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            result.push(CHARS[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            result.push('=');
        }
        if chunk.len() > 2 {
            result.push(CHARS[(triple & 0x3F) as usize] as char);
        } else {
            result.push('=');
        }
    }
    result
}
