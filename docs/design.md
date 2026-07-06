# LockGrid — Technical Design Document

## 1. System Overview

LockGrid is an Identity & Access Management (IAM) platform built with Rust, Axum, and PostgreSQL. It provides authentication (JWT-based login), authorization (RBAC), organization management, session management, API keys, and audit logging.

The platform answers three fundamental questions:
1. **Who is the user?** — Authentication via JWT + sessions
2. **Which organization does the user belong to?** — Organization membership model
3. **What is the user allowed to do?** — Role-based permission evaluation

---

## 2. Architecture

```
┌─────────────┐     ┌──────────────┐     ┌────────────┐
│   Client    │────▶│   Axum HTTP  │────▶│ Handlers   │
│  (REST API) │     │   Server     │     │ (Routes)   │
└─────────────┘     └──────────────┘     └─────┬──────┘
                                               │
                                               ▼
                                        ┌──────────────┐
                                        │  Services    │
                                        │ (Biz Logic)  │
                                        └──────┬───────┘
                                               │
                                               ▼
                                        ┌──────────────┐
                                        │   PostgreSQL │
                                        │   (SQLx)     │
                                        └──────────────┘
```

### Component Responsibilities

| Layer | Responsibility |
|-------|---------------|
| **Handlers** | Parse HTTP requests, validate input, call services, format responses |
| **Services** | Business logic, orchestration, authorization checks |
| **Models** | Data structures, DB row mappings, request/response types |
| **Utils** | Cross-cutting concerns: JWT, password hashing, pagination |
| **Middleware** | Auth extraction, request logging |
| **Config** | Environment variable loading |
| **Error** | Unified error type with HTTP mapping |

---

## 3. Database Design

### Entity Relationship

```
users ──< memberships >── organizations
  │                           │
  │                     member_roles
  │                           │
  └──< sessions          roles
                            │
                      role_permissions
                            │
                      permissions

organizations ──< api_keys

users ──< audit_logs
```

### Tables

#### users
| Column | Type | Constraints |
|--------|------|-------------|
| id | UUID | PK, default gen_random_uuid() |
| email | VARCHAR(255) | UNIQUE, NOT NULL |
| password_hash | VARCHAR(255) | NOT NULL |
| name | VARCHAR(255) | NOT NULL |
| created_at | TIMESTAMPTZ | NOT NULL, default NOW() |
| updated_at | TIMESTAMPTZ | NOT NULL, default NOW() |

#### organizations
| Column | Type | Constraints |
|--------|------|-------------|
| id | UUID | PK |
| name | VARCHAR(255) | NOT NULL |
| description | TEXT | |
| created_at | TIMESTAMPTZ | NOT NULL |
| updated_at | TIMESTAMPTZ | NOT NULL |

#### memberships
| Column | Type | Constraints |
|--------|------|-------------|
| id | UUID | PK |
| user_id | UUID | FK → users, CASCADE |
| organization_id | UUID | FK → organizations, CASCADE |
| created_at | TIMESTAMPTZ | NOT NULL |
| UNIQUE(user_id, organization_id) | | Prevents duplicate membership |

#### roles
| Column | Type | Constraints |
|--------|------|-------------|
| id | UUID | PK |
| organization_id | UUID | FK → organizations, CASCADE |
| name | VARCHAR(255) | NOT NULL |
| description | TEXT | |
| is_system | BOOLEAN | default FALSE (protects Owner/Admin) |
| created_at | TIMESTAMPTZ | NOT NULL |
| updated_at | TIMESTAMPTZ | NOT NULL |
| UNIQUE(organization_id, name) | | Unique role names per org |

#### permissions
| Column | Type | Constraints |
|--------|------|-------------|
| id | UUID | PK |
| name | VARCHAR(255) | UNIQUE, NOT NULL (e.g., "user:create") |
| description | TEXT | |
| created_at | TIMESTAMPTZ | NOT NULL |

#### role_permissions
| Column | Type | Constraints |
|--------|------|-------------|
| role_id | UUID | FK → roles, CASCADE |
| permission_id | UUID | FK → permissions, CASCADE |
| PRIMARY KEY(role_id, permission_id) | | |

#### member_roles
| Column | Type | Constraints |
|--------|------|-------------|
| membership_id | UUID | FK → memberships, CASCADE |
| role_id | UUID | FK → roles, CASCADE |
| PRIMARY KEY(membership_id, role_id) | | |

#### sessions
| Column | Type | Constraints |
|--------|------|-------------|
| id | UUID | PK |
| user_id | UUID | FK → users, CASCADE |
| refresh_token | VARCHAR(512) | NOT NULL |
| device_info | VARCHAR(255) | |
| ip_address | VARCHAR(45) | |
| expires_at | TIMESTAMPTZ | NOT NULL |
| revoked_at | TIMESTAMPTZ | |
| created_at | TIMESTAMPTZ | NOT NULL |

#### api_keys
| Column | Type | Constraints |
|--------|------|-------------|
| id | UUID | PK |
| organization_id | UUID | FK → organizations, CASCADE |
| name | VARCHAR(255) | NOT NULL |
| key_hash | VARCHAR(255) | NOT NULL (bcrypt hash) |
| key_prefix | VARCHAR(20) | NOT NULL (for identification) |
| description | TEXT | |
| scopes | TEXT[] | default '{}' |
| expires_at | TIMESTAMPTZ | |
| is_active | BOOLEAN | default TRUE |
| created_by | UUID | FK → users |
| created_at | TIMESTAMPTZ | NOT NULL |
| updated_at | TIMESTAMPTZ | NOT NULL |

#### audit_logs
| Column | Type | Constraints |
|--------|------|-------------|
| id | UUID | PK |
| actor_id | UUID | FK → users |
| action | VARCHAR(255) | NOT NULL (e.g., "user:register") |
| resource_type | VARCHAR(255) | NOT NULL |
| resource_id | VARCHAR(255) | |
| details | JSONB | Flexible metadata |
| ip_address | VARCHAR(45) | |
| created_at | TIMESTAMPTZ | NOT NULL |

### Indexes

| Table | Index | Purpose |
|-------|-------|---------|
| memberships | (user_id) | Fast lookup of user's orgs |
| memberships | (organization_id) | Fast lookup of org's members |
| roles | (organization_id) | Fast lookup of org's roles |
| sessions | (user_id) | Fast lookup of user's sessions |
| sessions | (refresh_token) | Fast session lookup for token refresh |
| api_keys | (organization_id) | Fast lookup of org's keys |
| audit_logs | (actor_id) | Filter by actor |
| audit_logs | (created_at) | Time-ordered queries |

### Constraints Justification

- **ON DELETE CASCADE**: When a user/organization is deleted, all related data (memberships, roles, sessions, keys) is automatically removed, preventing orphaned records.
- **UNIQUE(user_id, organization_id)**: A user cannot be added to the same organization twice.
- **UNIQUE(organization_id, name)**: Role names are unique within each organization.
- **CHECK constraints**: Handled at the application level for flexibility.
- **is_system flag**: Prevents deletion of critical roles (Owner, Admin).

---

## 4. Authentication Flow

### Registration
```
1. Client sends POST /auth/register with email, password, name
2. Server validates input (email format, password length)
3. Server checks if email already exists → 409 if duplicate
4. Server hashes password with bcrypt
5. Server inserts user into database
6. Server creates a session record
7. Server generates access token (JWT, 15 min TTL) and refresh token (JWT, 7 day TTL)
8. Server logs audit entry: "user:register"
9. Returns user object + tokens
```

### Login
```
1. Client sends POST /auth/login with email, password
2. Server finds user by email → 401 if not found
3. Server verifies password against bcrypt hash → 401 if mismatch
4. Server creates a new session record
5. Server generates access + refresh tokens
6. Server logs audit entry: "user:login"
7. Returns user object + tokens
```

### Token Refresh
```
1. Client sends POST /auth/refresh with refresh_token
2. Server decodes and validates the JWT refresh token
3. Server looks up the session by session_id from token
4. Server checks session is not revoked and not expired → 401 if invalid
5. Server generates new access + refresh tokens
6. Server updates the session's refresh token
7. Returns user object + new tokens
```

### Authorization
```
1. Request arrives at protected route with Authorization: Bearer <token>
2. AuthenticatedUser extractor validates JWT and extracts user_id
3. Handler calls has_permission(user_id, org_id, "permission:name")
4. SQL query joins memberships → member_roles → role_permissions → permissions
5. If COUNT > 0, user has permission; otherwise 403 Forbidden
```

---

## 5. API Design

All endpoints follow RESTful conventions:

- **Resources are nouns**: `/users`, `/organizations`, `/roles`, `/permissions`
- **HTTP methods map to CRUD**: POST (create), GET (read), PATCH (update), DELETE (delete)
- **Nested resources**: `/organizations/{id}/members`, `/organizations/{id}/roles`
- **Pagination**: Uniform `?page=&per_page=` query params, paginated responses with `{ data, page, per_page, total }`
- **Errors**: Consistent `{ "error": "message" }` format with appropriate HTTP status codes
- **Versioning**: Not yet needed; prefix with `/v1/` if needed later

---

## 6. Design Decisions

### HMAC-SHA256 JWT instead of RS256
- Simpler: no key pair management, no certificate distribution
- Single shared secret is sufficient for a monolith
- If microservices or third-party verification is needed later, RS256 can be added

### bcrypt for Password Hashing
- Industry standard for password storage
- Adaptive cost factor (future-proof as hardware improves)
- Built-in salt prevents rainbow table attacks

### SQLx instead of Diesel/SeaORM
- Compile-time query checking catches SQL errors early
- Full control over SQL — no ORM overhead or magic
- More transparent during debugging and viva explanation
- Lighter compile-time footprint

### UUID Primary Keys
- No sequential ID guessing (security by obscurity layer)
- Globally unique — simplifies future sharding/migration
- Can be generated client-side if needed

### Two-Table Role Model (role_permissions + member_roles)
- Many-to-many relationships for maximum flexibility
- Roles can be shared across members; permissions can be shared across roles
- Normalized design avoids data duplication

### Audit Logging as Database Inserts
- Simple, reliable, transactional
- No external dependency (e.g., Kafka, Elasticsearch)
- JSONB column for flexible event metadata
- Indexed on actor_id and created_at for efficient querying

### Service Layer Abstraction
- Handlers are thin — they only handle HTTP concerns
- Business logic lives in services — testable without HTTP
- Models are pure data — no behavior

---

## 7. Tradeoffs

| Decision | Chosen Approach | Alternative | Why Chosen |
|----------|----------------|-------------|------------|
| Caching | None (v1) | Redis | Simplicity; cache added in v2 if needed |
| Rate Limiting | None (v1) | Token bucket | Not required for MVP |
| Background Jobs | None (v1) | Sidekiq-style | Not required for MVP |
| Email Invitations | None (v1) | SendGrid/Mailgun | Out of scope; add manually |
| Role Hierarchy | Flat roles | Hierarchical (Owner > Admin > Manager) | Simplicity; hierarchy can be layered on top |
| API Key Auth | Bearer token | Custom header | Consistency with user auth |

---

## 8. Security Considerations

- Passwords are hashed with bcrypt (never stored in plaintext)
- API keys are hashed with bcrypt (full key shown only once at creation)
- JWT tokens have configurable expiration (15 min access, 7 day refresh)
- Sessions can be individually revoked
- Input validation on all endpoints (email format, password length, required fields)
- SQL injection prevented by parameterized queries (SQLx)
- CORS is permissive (configure for production)
- Audit log provides non-repudiation

---

## 9. Testing Strategy

### Unit Tests
- Password hashing + verification (bcrypt)
- JWT encode/decode (access + refresh tokens)
- Token tampering detection
- Token expiration enforcement

### Integration Tests
- User registration flow (success + duplicate email + wrong password)
- Organization creation and listing
- Permission checking for Owner vs. non-member
- Token refresh and logout
- Tests use a real PostgreSQL database via TestApp helper
- Each test cleans up its data to avoid interference

---

## 10. Future Improvements

- Redis caching for permission lookups (reduce DB load)
- Rate limiting on auth endpoints (prevent brute force)
- Role hierarchy (Owner > Admin > Manager > Viewer)
- Organization invitations via email
- Webhook support for events
- CI/CD pipeline (GitHub Actions)
- Live deployment (Fly.io / Railway)
