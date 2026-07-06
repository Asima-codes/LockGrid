use axum::body::Body;
use axum::http::Request;
use serde_json::json;
use tower::util::ServiceExt;

mod common;

/// Test the complete user registration flow.
#[tokio::test]
async fn test_user_registration_and_login() {
    let app = common::TestApp::new().await;
    app.cleanup().await;

    // Register a new user
    let response = app
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/auth/register")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_string(&json!({
                        "email": "alice@example.com",
                        "password": "password123",
                        "name": "Alice"
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), 200);

    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let result: serde_json::Value = serde_json::from_slice(&body).unwrap();

    assert!(result.get("access_token").is_some());
    assert!(result.get("refresh_token").is_some());
    assert_eq!(result["user"]["email"], "alice@example.com");
    assert_eq!(result["user"]["name"], "Alice");

    // Try registering with the same email (should fail)
    let response = app
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/auth/register")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_string(&json!({
                        "email": "alice@example.com",
                        "password": "password123",
                        "name": "Alice Again"
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), 409);

    // Login with correct credentials
    let response = app
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/auth/login")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_string(&json!({
                        "email": "alice@example.com",
                        "password": "password123"
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), 200);

    // Login with wrong password (should fail)
    let response = app
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/auth/login")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_string(&json!({
                        "email": "alice@example.com",
                        "password": "wrongpassword"
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), 401);

    app.cleanup().await;
}

/// Test organization creation and membership management.
#[tokio::test]
async fn test_organization_flow() {
    let app = common::TestApp::new().await;
    app.cleanup().await;

    // Register two users
    let alice_token = register_and_login(&app, "alice@orgtest.com", "password123", "Alice").await;
    let bob_token = register_and_login(&app, "bob@orgtest.com", "password123", "Bob").await;

    // Alice creates an organization
    let response = app
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/organizations")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {}", alice_token))
                .body(Body::from(
                    serde_json::to_string(&json!({
                        "name": "Acme Corp",
                        "description": "Test organization"
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), 200);

    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let org: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let org_id = org["id"].as_str().unwrap().to_string();

    // Alice lists her organizations
    let response = app
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/organizations")
                .header("authorization", format!("Bearer {}", alice_token))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), 200);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let orgs: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(orgs["data"].as_array().unwrap().len(), 1);
    assert_eq!(orgs["total"], 1);

    // Bob cannot see Alice's org
    let response = app
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/organizations")
                .header("authorization", format!("Bearer {}", bob_token))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), 200);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let bob_orgs: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(bob_orgs["total"], 0);

    app.cleanup().await;
}

/// Test the permission system.
#[tokio::test]
async fn test_permission_system() {
    let app = common::TestApp::new().await;
    app.cleanup().await;

    // Register users
    let alice_token = register_and_login(&app, "alice@permtest.com", "password123", "Alice").await;

    // Alice creates an org
    let org_id = create_org(&app, &alice_token, "PermTest Org").await;
    let org_uuid = uuid::Uuid::parse_str(&org_id).unwrap();

    // Create permissions directly via the database
    sqlx::query("INSERT INTO permissions (name, description) VALUES ($1, $2)")
        .bind("user:create")
        .bind("Create new users")
        .execute(&app.pool)
        .await
        .unwrap();

    sqlx::query("INSERT INTO permissions (name, description) VALUES ($1, $2)")
        .bind("organization:update")
        .bind("Update organization settings")
        .execute(&app.pool)
        .await
        .unwrap();

    // Check that Alice (as Owner) has the permissions
    let has_perm = LockGrid::services::permission::has_permission(
        &app.pool,
        get_user_id(&app, "alice@permtest.com").await,
        org_uuid,
        "user:create",
    )
    .await
    .unwrap();
    assert!(has_perm, "Owner should have user:create permission");

    // Check Bob has no permissions yet
    let has_perm = LockGrid::services::permission::has_permission(
        &app.pool,
        get_user_id(&app, "bob@permtest.com").await,
        org_uuid,
        "user:create",
    )
    .await
    .unwrap();
    assert!(!has_perm, "Non-member Bob should not have permissions");

    app.cleanup().await;
}

/// Test token refresh flow.
#[tokio::test]
async fn test_token_refresh() {
    let app = common::TestApp::new().await;
    app.cleanup().await;

    // Register
    let response = app
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/auth/register")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_string(&json!({
                        "email": "refresh@test.com",
                        "password": "password123",
                        "name": "Refresh Tester"
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let result: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let refresh_token = result["refresh_token"].as_str().unwrap().to_string();

    // Refresh tokens
    let response = app
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/auth/refresh")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_string(&json!({
                        "refresh_token": refresh_token
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), 200);

    // Logout
    let response = app
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/auth/logout")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_string(&json!({
                        "refresh_token": refresh_token
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), 200);

    app.cleanup().await;
}

// =============================================================================
// Helper functions
// =============================================================================

/// Register a user and return the access token.
async fn register_and_login(app: &common::TestApp, email: &str, password: &str, name: &str) -> String {
    let response = app
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/auth/register")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_string(&json!({
                        "email": email,
                        "password": password,
                        "name": name
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let result: serde_json::Value = serde_json::from_slice(&body).unwrap();
    result["access_token"].as_str().unwrap().to_string()
}

/// Create an organization and return its ID.
async fn create_org(app: &common::TestApp, token: &str, name: &str) -> String {
    let response = app
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/organizations")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {}", token))
                .body(Body::from(
                    serde_json::to_string(&json!({
                        "name": name,
                        "description": ""
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), 200);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let org: serde_json::Value = serde_json::from_slice(&body).unwrap();
    org["id"].as_str().unwrap().to_string()
}

/// Get a user ID by email from the database.
async fn get_user_id(app: &common::TestApp, email: &str) -> uuid::Uuid {
    sqlx::query_scalar::<_, uuid::Uuid>("SELECT id FROM users WHERE email = $1")
        .bind(email)
        .fetch_one(&app.pool)
        .await
        .unwrap()
}
