use axum::routing::{delete, get, patch, post};
use axum::{middleware, Router};
use tower_http::cors::CorsLayer;
use tower_http::trace::TraceLayer;

use crate::handlers;
use crate::middleware::auth::require_organization_membership;
use crate::AppState;

/// Build the application router with all routes.
pub fn create_router(state: AppState) -> Router {
    // Organization-scoped routes that require membership
    let org_routes = Router::new()
        .route(
            "/organizations/{id}",
            get(handlers::organizations::get_organization),
        )
        .route(
            "/organizations/{id}",
            patch(handlers::organizations::update_organization),
        )
        .route(
            "/organizations/{id}/members",
            get(handlers::organizations::list_members),
        )
        .route(
            "/organizations/{id}/members",
            post(handlers::organizations::add_member),
        )
        .route(
            "/organizations/{id}/members/{user_id}",
            delete(handlers::organizations::remove_member),
        )
        .route(
            "/organizations/{id}/roles",
            post(handlers::roles::create_role),
        )
        .route(
            "/organizations/{id}/roles",
            get(handlers::roles::list_roles),
        )
        .route(
            "/organizations/{id}/api-keys",
            post(handlers::api_keys::create_api_key),
        )
        .route(
            "/organizations/{id}/api-keys",
            get(handlers::api_keys::list_api_keys),
        )
        .route(
            "/organizations/{org_id}/permissions",
            get(handlers::permissions::get_my_permissions),
        )
        .route(
            "/organizations/{org_id}/check-permission",
            get(handlers::permissions::check_permission),
        )
        .layer(middleware::from_fn_with_state(
            state.clone(),
            require_organization_membership,
        ));

    Router::new()
        // Auth routes (public)
        .route("/auth/register", post(handlers::auth::register))
        .route("/auth/login", post(handlers::auth::login))
        .route("/auth/refresh", post(handlers::auth::refresh))
        .route("/auth/logout", post(handlers::auth::logout))
        // User routes (authenticated via extractor)
        .route("/users/me", get(handlers::users::get_profile))
        .route("/users/me", patch(handlers::users::update_profile))
        .route(
            "/users/me/change-password",
            post(handlers::users::change_password),
        )
        // Organization top-level routes (authenticated via extractor)
        .route("/organizations", post(handlers::organizations::create_organization))
        .route("/organizations", get(handlers::organizations::list_organizations))
        // Role routes (not org-scoped — use extractor for auth)
        .route("/roles/{id}", patch(handlers::roles::update_role))
        .route("/roles/{id}", delete(handlers::roles::delete_role))
        // Permission routes
        .route("/permissions", post(handlers::permissions::create_permission))
        .route("/permissions", get(handlers::permissions::list_permissions))
        .route(
            "/roles/{role_id}/permissions",
            post(handlers::permissions::assign_permissions_to_role),
        )
        // Session routes
        .route("/sessions", get(handlers::sessions::list_sessions))
        .route("/sessions/{id}", delete(handlers::sessions::revoke_session))
        // API key routes (not org-scoped)
        .route("/api-keys/{id}", delete(handlers::api_keys::delete_api_key))
        // Audit log routes
        .route("/audit-logs", get(handlers::audit_logs::list_audit_logs))
        // Merge org-scoped routes
        .merge(org_routes)
        // Shared middleware
        .layer(TraceLayer::new_for_http())
        .layer(CorsLayer::permissive())
        .with_state(state)
}
