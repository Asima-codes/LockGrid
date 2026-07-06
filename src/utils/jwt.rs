use chrono::{Duration, Utc};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{AppError, AppResult};

/// HMAC-SHA256 based JWT implementation.
/// We avoid the `jsonwebtoken` crate to keep dependencies simple
/// and avoid MSRV issues with transitive dependencies.

type HmacSha256 = Hmac<Sha256>;

/// Claims stored inside a JWT access token.
#[derive(Debug, Serialize, Deserialize)]
pub struct AccessTokenClaims {
    pub sub: Uuid,
    pub exp: usize,
    pub iat: usize,
}

/// Claims stored inside a JWT refresh token.
#[derive(Debug, Serialize, Deserialize)]
pub struct RefreshTokenClaims {
    pub sub: Uuid,
    pub session_id: Uuid,
    pub exp: usize,
    pub iat: usize,
}

/// Base64 URL-safe encoding (no padding).
fn base64_encode(data: &[u8]) -> String {
    // Use the base64 crate with URL_SAFE_NO_PAD configuration
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)
}

/// Base64 URL-safe decoding.
fn base64_decode(data: &str) -> Result<Vec<u8>, base64::DecodeError> {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(data)
}

/// Create a JWT token with the given claims and secret.
fn create_token<T: Serialize>(claims: &T, secret: &str) -> AppResult<String> {
    // Create JWT header
    let header = serde_json::json!({"alg": "HS256", "typ": "JWT"});
    let header_str = serde_json::to_string(&header)
        .map_err(|e| AppError::BadRequest(format!("JWT header error: {}", e)))?;
    let header_b64 = base64_encode(header_str.as_bytes());

    // Create payload
    let payload_str = serde_json::to_string(claims)
        .map_err(|e| AppError::BadRequest(format!("JWT payload error: {}", e)))?;
    let payload_b64 = base64_encode(payload_str.as_bytes());

    // Create signature: HMAC-SHA256(header.payload, secret)
    let signing_input = format!("{}.{}", header_b64, payload_b64);
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
        .map_err(|e| AppError::BadRequest(format!("HMAC key error: {}", e)))?;
    mac.update(signing_input.as_bytes());
    let signature = mac.finalize().into_bytes();
    let signature_b64 = base64_encode(&signature);

    Ok(format!("{}.{}", signing_input, signature_b64))
}

/// Decode and validate a JWT token.
/// Returns the payload as a JSON Value for further processing.
fn decode_token(token: &str, secret: &str) -> AppResult<serde_json::Value> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(AppError::Unauthorized);
    }

    let header_b64 = parts[0];
    let payload_b64 = parts[1];
    let signature_b64 = parts[2];

    // Verify signature
    let signing_input = format!("{}.{}", header_b64, payload_b64);
    let signature_bytes = base64_decode(signature_b64)
        .map_err(|_| AppError::Unauthorized)?;

    let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
        .map_err(|_| AppError::Unauthorized)?;
    mac.update(signing_input.as_bytes());
    mac.verify_slice(&signature_bytes)
        .map_err(|_| AppError::Unauthorized)?;

    // Decode payload
    let payload_bytes = base64_decode(payload_b64)
        .map_err(|_| AppError::Unauthorized)?;

    let payload: serde_json::Value = serde_json::from_slice(&payload_bytes)
        .map_err(|_| AppError::Unauthorized)?;

    // Check expiration
    if let Some(exp) = payload.get("exp").and_then(|v| v.as_i64()) {
        let now = Utc::now().timestamp() as i64;
        if now > exp {
            return Err(AppError::Unauthorized);
        }
    }

    Ok(payload)
}

/// Generate an access token for a given user.
pub fn create_access_token(
    user_id: Uuid,
    secret: &str,
    expiration_seconds: i64,
) -> AppResult<String> {
    let now = Utc::now();
    let expiration = now + Duration::seconds(expiration_seconds);

    let claims = AccessTokenClaims {
        sub: user_id,
        exp: expiration.timestamp() as usize,
        iat: now.timestamp() as usize,
    };

    create_token(&claims, secret)
}

/// Generate a refresh token for a given user and session.
pub fn create_refresh_token(
    user_id: Uuid,
    session_id: Uuid,
    secret: &str,
    expiration_seconds: i64,
) -> AppResult<String> {
    let now = Utc::now();
    let expiration = now + Duration::seconds(expiration_seconds);

    let claims = RefreshTokenClaims {
        sub: user_id,
        session_id,
        exp: expiration.timestamp() as usize,
        iat: now.timestamp() as usize,
    };

    create_token(&claims, secret)
}

/// Decode and validate an access token.
pub fn decode_access_token(token: &str, secret: &str) -> AppResult<Uuid> {
    let payload = decode_token(token, secret)?;

    let sub = payload
        .get("sub")
        .and_then(|v| v.as_str())
        .and_then(|s| s.parse::<Uuid>().ok())
        .ok_or(AppError::Unauthorized)?;

    Ok(sub)
}

/// Decode and validate a refresh token.
pub fn decode_refresh_token(token: &str, secret: &str) -> AppResult<RefreshTokenClaims> {
    let payload = decode_token(token, secret)?;

    let sub = payload
        .get("sub")
        .and_then(|v| v.as_str())
        .and_then(|s| s.parse::<Uuid>().ok())
        .ok_or(AppError::Unauthorized)?;

    let session_id = payload
        .get("session_id")
        .and_then(|v| v.as_str())
        .and_then(|s| s.parse::<Uuid>().ok())
        .ok_or(AppError::Unauthorized)?;

    Ok(RefreshTokenClaims {
        sub,
        session_id,
        exp: 0,
        iat: 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_SECRET: &str = "test-secret-key-for-unit-tests";

    #[test]
    fn test_create_and_decode_access_token() {
        let user_id = Uuid::new_v4();
        let token = create_access_token(user_id, TEST_SECRET, 3600).unwrap();

        let decoded_id = decode_access_token(&token, TEST_SECRET).unwrap();
        assert_eq!(decoded_id, user_id);
    }

    #[test]
    fn test_invalid_token_returns_unauthorized() {
        let result = decode_access_token("invalid-token", TEST_SECRET);
        assert!(matches!(result, Err(AppError::Unauthorized)));
    }

    #[test]
    fn test_tampered_token_returns_unauthorized() {
        let user_id = Uuid::new_v4();
        let token = create_access_token(user_id, TEST_SECRET, 3600).unwrap();

        // Tamper with the payload
        let parts: Vec<&str> = token.split('.').collect();
        let tampered = format!("{}.tampered.{}", parts[0], parts[2]);
        let result = decode_access_token(&tampered, TEST_SECRET);
        assert!(matches!(result, Err(AppError::Unauthorized)));
    }

    #[test]
    fn test_wrong_secret_fails() {
        let user_id = Uuid::new_v4();
        let token = create_access_token(user_id, TEST_SECRET, 3600).unwrap();

        let result = decode_access_token(&token, "wrong-secret");
        assert!(matches!(result, Err(AppError::Unauthorized)));
    }

    #[test]
    fn test_create_and_decode_refresh_token() {
        let user_id = Uuid::new_v4();
        let session_id = Uuid::new_v4();
        let token = create_refresh_token(user_id, session_id, TEST_SECRET, 604800).unwrap();

        let claims = decode_refresh_token(&token, TEST_SECRET).unwrap();
        assert_eq!(claims.sub, user_id);
        assert_eq!(claims.session_id, session_id);
    }
}
