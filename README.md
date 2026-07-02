# LockGrid — Identity & Access Management (IAM) Platform

LockGrid is an authentication and authorization platform built with **Rust**, **Axum**, and **PostgreSQL**.

It answers three fundamental questions:
1. **Who is the user?** — Authentication (JWT, sessions)
2. **Which organization does the user belong to?** — Organization membership
3. **What is the user allowed to do?** — Role-based access control (RBAC)

---

## Features

- **Authentication:** Register, login, logout, JWT access + refresh tokens
- **User Management:** Profile viewing and updating
- **Organizations:** Create, update, list organizations; manage members
- **Roles:** Create, update, delete roles with custom permissions
- **Permissions:** Define granular permissions (e.g., `user:create`, `organization:update`)
- **Authorization Engine:** Check if a user has a specific permission within an organization
- **Sessions:** View and revoke active sessions
- **API Keys:** Generate and manage scoped API keys for programmatic access
- **Audit Logging:** Record all important actions for traceability
- **Pagination, Filtering, Input Validation, Error Handling**

---

## Tech Stack

| Component      | Technology                           |
|----------------|--------------------------------------|
| Language       | Rust (edition 2024)                  |
| Web Framework  | Axum 0.8                            |
| Database       | PostgreSQL                           |
| ORM            | SQLx 0.8 (with compile-time queries) |
| Auth           | HMAC-SHA256 JWT, bcrypt              |
| Migrations     | SQLx migrate                         |
| Logging        | Tracing + tracing-subscriber         |

---

## Quick Start

### Prerequisites

- Rust 1.85+
- PostgreSQL 16+
- Docker (optional)

### 1. Clone and configure

```bash
cp .env.example .env
# Edit .env with your database URL and secrets
```

### 2. Setup database

```bash
createdb lockgrid
```

### 3. Run the server

```bash
cargo run
```

The server starts at `http://0.0.0.0:8080`.

### 4. Run tests

```bash
# Unit tests only (no DB required)
cargo test --lib

# All tests (requires DATABASE_URL to be set)
cargo test
```

---

## Project Structure

```
src/
├── main.rs              # Entry point
├── lib.rs               # App setup, shared state
├── config.rs            # Environment configuration
├── db.rs                # Database pool and migrations
├── error.rs             # Unified error handling
├── models/              # Data types and DB row mappings
│   ├── user.rs
│   ├── organization.rs
│   ├── membership.rs
│   ├── role.rs
│   ├── permission.rs
│   ├── session.rs
│   ├── api_key.rs
│   └── audit_log.rs
├── handlers/            # HTTP request handlers
│   ├── auth.rs
│   ├── users.rs
│   ├── organizations.rs
│   ├── roles.rs
│   ├── permissions.rs
│   ├── sessions.rs
│   ├── api_keys.rs
│   └── audit_logs.rs
├── services/            # Business logic layer
│   ├── auth.rs
│   ├── organization.rs
│   ├── permission.rs    # (includes authorization engine)
│   └── audit.rs
├── middleware/           # Request middleware
├── routes/              # Router configuration
└── utils/               # Shared utilities
    ├── jwt.rs           # JWT encode/decode
    ├── password.rs      # Hashing and verification
    ├── pagination.rs    # Pagination helpers
    └── extractors.rs    # Auth extractor
migrations/              # SQL migrations
tests/                   # Integration tests
docs/                    # API documentation
```

---

## API Overview

| Method | Path                          | Description                        |
|--------|-------------------------------|------------------------------------|
| POST   | `/auth/register`              | Register a new user                |
| POST   | `/auth/login`                 | Login with email + password        |
| POST   | `/auth/refresh`               | Refresh access token               |
| POST   | `/auth/logout`                | Logout (revoke session)            |
| GET    | `/users/me`                   | Get current user profile           |
| PATCH  | `/users/me`                   | Update current user profile        |
| POST   | `/organizations`              | Create organization                |
| GET    | `/organizations`              | List user's organizations          |
| GET    | `/organizations/{id}`         | Get organization details           |
| PATCH  | `/organizations/{id}`         | Update organization                |
| GET    | `/organizations/{id}/members` | List organization members          |
| POST   | `/organizations/{id}/members` | Add member to organization         |
| DELETE | `/organizations/{id}/members/{user_id}` | Remove member            |
| POST   | `/organizations/{id}/roles`   | Create role                        |
| GET    | `/organizations/{id}/roles`   | List roles                         |
| PATCH  | `/roles/{id}`                 | Update role                        |
| DELETE | `/roles/{id}`                 | Delete role                        |
| POST   | `/permissions`                | Create permission                  |
| GET    | `/permissions`                | List permissions                   |
| POST   | `/roles/{role_id}/permissions`| Assign permissions to role         |
| GET    | `/organizations/{id}/permissions` | Get user's permissions in org  |
| GET    | `/organizations/{id}/check-permission?permission=...` | Check permission |
| GET    | `/sessions`                   | List active sessions               |
| DELETE | `/sessions/{id}`              | Revoke a session                   |
| POST   | `/organizations/{id}/api-keys`| Create API key                     |
| GET    | `/organizations/{id}/api-keys`| List API keys                      |
| DELETE | `/api-keys/{id}`              | Delete API key                     |
| GET    | `/audit-logs`                 | List audit logs                    |

See [docs/api.md](docs/api.md) for detailed request/response examples.

---

## Database Design

![Database Schema](docs/schema.png)

**Tables:** `users`, `organizations`, `memberships`, `roles`, `permissions`, `role_permissions`, `member_roles`, `sessions`, `api_keys`, `audit_logs`

Key design decisions:
- **UUID primary keys** for all tables — avoids sequential ID guessing
- **ON DELETE CASCADE** on foreign keys — clean removal when parent is deleted
- **UNIQUE(user_id, organization_id)** — prevents duplicate memberships
- **is_system flag on roles** — protects Owner/Admin roles from deletion
- **key_hash + key_prefix** — API keys are hashed; only prefix stored for identification
- **JSONB for audit details** — flexible metadata storage per event

---

## Authorization Flow

```
Request → Auth Middleware (JWT validation)
                        ↓
              Extract user_id from token
                        ↓
         Handler checks permission via has_permission()
                        ↓
    permission::has_permission(user_id, org_id, "permission:name")
                        ↓
    SQL: check if user's roles include the required permission
                        ↓
                Allow / Deny
```

---

## Docker

```bash
# Build and start
docker-compose up --build

# Run tests
docker-compose exec app cargo test
```

---

## Environment Variables

| Variable                    | Default      | Description                    |
|-----------------------------|--------------|--------------------------------|
| `SERVER_HOST`               | `0.0.0.0`    | Server bind address            |
| `SERVER_PORT`               | `8080`       | Server port                    |
| `DATABASE_URL`              | —            | PostgreSQL connection string   |
| `JWT_SECRET`                | —            | HMAC signing secret            |
| `JWT_ACCESS_TOKEN_EXPIRATION` | `900`      | Access token TTL (seconds)     |
| `JWT_REFRESH_TOKEN_EXPIRATION` | `604800`  | Refresh token TTL (seconds)    |
| `RUST_LOG`                  | `info`       | Logging level                  |

---

## Design Decisions

- **Three-layer architecture** (handlers → services → models) for clean separation
- **HMAC-SHA256 JWT** instead of RS256 — simpler, no key management overhead
- **bcrypt for passwords** — industry-standard adaptive hashing
- **SQLx with compile-time checking** — catch SQL errors during compilation
- **Simple RBAC** — roles assigned to memberships, permissions to roles
- **System roles** — Owner role created automatically with organization
