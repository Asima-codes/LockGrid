use secrecy::ExposeSecret;
use sqlx::PgPool;
use uuid::Uuid;

use crate::error::{AppError, AppResult};
use crate::models::session::Session;
use crate::models::user::{
    ChangePasswordRequest, LoginRequest, RegisterUserRequest, UpdateUserRequest, User,
};
use crate::utils::jwt::{create_access_token, create_refresh_token, decode_refresh_token};
use crate::utils::password::{hash_password, verify_password};
use crate::Config;

/// Response returned after a successful login or token refresh.
pub struct AuthTokens {
    pub access_token: String,
    pub refresh_token: String,
    pub user: User,
}

/// Register a new user account.
/// Returns the created user with auth tokens.
pub async fn register(
    pool: &PgPool,
    config: &Config,
    req: &RegisterUserRequest,
    ip_address: Option<String>,
    device_info: Option<String>,
) -> AppResult<AuthTokens> {
    // Check if email is already taken
    let existing = sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM users WHERE email = $1",
    )
    .bind(&req.email)
    .fetch_one(pool)
    .await?;

    if existing > 0 {
        return Err(AppError::Conflict("Email already registered".to_string()));
    }

    // Hash the password
    let password_hash =
        hash_password(&req.password).map_err(|e| AppError::BadRequest(e.to_string()))?;

    // Insert the new user
    let user = sqlx::query_as::<_, User>(
        "INSERT INTO users (email, password_hash, name) VALUES ($1, $2, $3) RETURNING *",
    )
    .bind(&req.email)
    .bind(&password_hash)
    .bind(&req.name)
    .fetch_one(pool)
    .await?;

    // Create a session and generate tokens
    let tokens = create_session_and_tokens(pool, config, &user, ip_address, device_info).await?;

    Ok(tokens)
}

/// Authenticate a user with email and password.
pub async fn login(
    pool: &PgPool,
    config: &Config,
    req: &LoginRequest,
    ip_address: Option<String>,
    device_info: Option<String>,
) -> AppResult<AuthTokens> {
    // Find user by email
    let user = sqlx::query_as::<_, User>("SELECT * FROM users WHERE email = $1")
        .bind(&req.email)
        .fetch_optional(pool)
        .await?
        .ok_or(AppError::Unauthorized)?;

    // Verify password
    let valid = verify_password(&req.password, &user.password_hash)
        .map_err(|_| AppError::Unauthorized)?;

    if !valid {
        return Err(AppError::Unauthorized);
    }

    // Create a session and generate tokens
    let tokens = create_session_and_tokens(pool, config, &user, ip_address, device_info).await?;

    Ok(tokens)
}

/// Refresh tokens using a valid refresh token.
pub async fn refresh(
    pool: &PgPool,
    config: &Config,
    refresh_token: &str,
) -> AppResult<AuthTokens> {
    let secret = config.jwt_secret.expose_secret();

    // Decode the refresh token
    let claims = decode_refresh_token(refresh_token, secret)?;

    // Verify the session exists and is not revoked
    let session = sqlx::query_as::<_, Session>(
        "SELECT * FROM sessions WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL",
    )
    .bind(claims.session_id)
    .bind(claims.sub)
    .fetch_optional(pool)
    .await?
    .ok_or(AppError::Unauthorized)?;

    // Check if session has expired
    if session.expires_at < chrono::Utc::now() {
        return Err(AppError::Unauthorized);
    }

    // Get the user
    let user = sqlx::query_as::<_, User>("SELECT * FROM users WHERE id = $1")
        .bind(claims.sub)
        .fetch_one(pool)
        .await?;

    // Generate new tokens
    let access_token = create_access_token(
        user.id,
        secret,
        config.jwt_access_token_expiration,
    )?;

    let new_refresh_token = create_refresh_token(
        user.id,
        session.id,
        secret,
        config.jwt_refresh_token_expiration,
    )?;

    // Update the session's refresh token
    sqlx::query("UPDATE sessions SET refresh_token = $1 WHERE id = $2")
        .bind(&new_refresh_token)
        .bind(session.id)
        .execute(pool)
        .await?;

    Ok(AuthTokens {
        access_token,
        refresh_token: new_refresh_token,
        user,
    })
}

/// Log out a user by revoking the session associated with the refresh token.
pub async fn logout(pool: &PgPool, config: &Config, refresh_token: &str) -> AppResult<()> {
    let secret = config.jwt_secret.expose_secret();
    let claims = decode_refresh_token(refresh_token, secret)?;

    // Revoke the session
    sqlx::query("UPDATE sessions SET revoked_at = NOW() WHERE id = $1 AND revoked_at IS NULL")
        .bind(claims.session_id)
        .execute(pool)
        .await?;

    Ok(())
}

/// Get the currently authenticated user's profile.
pub async fn get_profile(pool: &PgPool, user_id: Uuid) -> AppResult<User> {
    let user = sqlx::query_as::<_, User>("SELECT * FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_one(pool)
        .await?;

    Ok(user)
}

/// Update the currently authenticated user's profile.
pub async fn update_profile(
    pool: &PgPool,
    user_id: Uuid,
    req: &UpdateUserRequest,
) -> AppResult<User> {
    let user = sqlx::query_as::<_, User>(
        "UPDATE users SET name = COALESCE($1, name), updated_at = NOW() WHERE id = $2 RETURNING *",
    )
    .bind(&req.name)
    .bind(user_id)
    .fetch_one(pool)
    .await?;

    Ok(user)
}

/// Change the current user's password.
/// Verifies the current password before updating.
pub async fn change_password(
    pool: &PgPool,
    user_id: Uuid,
    req: &ChangePasswordRequest,
) -> AppResult<()> {
    // Fetch the user to get the current password hash
    let user = sqlx::query_as::<_, User>("SELECT * FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_optional(pool)
        .await?
        .ok_or(AppError::NotFound("User not found".to_string()))?;

    // Verify current password
    let valid = verify_password(&req.current_password, &user.password_hash)
        .map_err(|_| AppError::Unauthorized)?;

    if !valid {
        return Err(AppError::Unauthorized);
    }

    // Hash the new password
    let new_hash =
        hash_password(&req.new_password).map_err(|e| AppError::BadRequest(e.to_string()))?;

    // Update password in database
    sqlx::query("UPDATE users SET password_hash = $1, updated_at = NOW() WHERE id = $2")
        .bind(&new_hash)
        .bind(user_id)
        .execute(pool)
        .await?;

    Ok(())
}

/// Helper: create a session and generate both access + refresh tokens.
async fn create_session_and_tokens(
    pool: &PgPool,
    config: &Config,
    user: &User,
    ip_address: Option<String>,
    device_info: Option<String>,
) -> AppResult<AuthTokens> {
    let secret = config.jwt_secret.expose_secret();

    // Create a new session
    let session = sqlx::query_as::<_, Session>(
        "INSERT INTO sessions (user_id, refresh_token, ip_address, device_info, expires_at)
         VALUES ($1, '', $2, $3, NOW() + $4::interval)
         RETURNING *",
    )
    .bind(user.id)
    .bind(&ip_address)
    .bind(&device_info)
    .bind(format!("{} seconds", config.jwt_refresh_token_expiration))
    .fetch_one(pool)
    .await?;

    // Generate tokens
    let access_token = create_access_token(
        user.id,
        secret,
        config.jwt_access_token_expiration,
    )?;

    let refresh_token = create_refresh_token(
        user.id,
        session.id,
        secret,
        config.jwt_refresh_token_expiration,
    )?;

    // Update the session with the actual refresh token
    sqlx::query("UPDATE sessions SET refresh_token = $1 WHERE id = $2")
        .bind(&refresh_token)
        .bind(session.id)
        .execute(pool)
        .await?;

    Ok(AuthTokens {
        access_token,
        refresh_token,
        user: user.clone(),
    })
}
