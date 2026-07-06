# LockGrid API Documentation

All endpoints return JSON responses. Authenticated endpoints require a Bearer token in the Authorization header.

---

## Authentication

### POST /auth/register

Create a new user account.

**Request:**
```json
{
    "email": "alice@example.com",
    "password": "password123",
    "name": "Alice"
}
```

**Response (200):**
```json
{
    "user": {
        "id": "uuid",
        "email": "alice@example.com",
        "name": "Alice",
        "created_at": "2024-01-01T00:00:00Z"
    },
    "access_token": "eyJ...",
    "refresh_token": "eyJ..."
}
```

**Error (409):** Email already registered.

---

### POST /auth/login

Authenticate with email and password.

**Request:**
```json
{
    "email": "alice@example.com",
    "password": "password123"
}
```

**Response (200):**
```json
{
    "user": { ... },
    "access_token": "eyJ...",
    "refresh_token": "eyJ..."
}
```

**Error (401):** Invalid credentials.

---

### POST /auth/refresh

Exchange a refresh token for new tokens.

**Request:**
```json
{
    "refresh_token": "eyJ..."
}
```

**Response (200):**
```json
{
    "user": { ... },
    "access_token": "eyJ...",
    "refresh_token": "eyJ..."
}
```

---

### POST /auth/logout

Revoke a session using its refresh token.

**Request:**
```json
{
    "refresh_token": "eyJ..."
}
```

**Response (200):**
```json
{
    "message": "Logged out successfully"
}
```

---

## User Management

### GET /users/me

Get the current authenticated user's profile.

**Headers:** `Authorization: Bearer <access_token>`

**Response (200):**
```json
{
    "id": "uuid",
    "email": "alice@example.com",
    "name": "Alice",
    "created_at": "2024-01-01T00:00:00Z"
}
```

---

### PATCH /users/me

Update the current user's profile.

**Headers:** `Authorization: Bearer <access_token>`

**Request:**
```json
{
    "name": "Alice Updated"
}
```

**Response (200):** Updated user object.

---

## Organizations

### POST /organizations

Create a new organization. The creator becomes an Owner member.

**Headers:** `Authorization: Bearer <access_token>`

**Request:**
```json
{
    "name": "Acme Corp",
    "description": "Optional description"
}
```

**Response (200):**
```json
{
    "id": "uuid",
    "name": "Acme Corp",
    "description": "Optional description",
    "created_at": "2024-01-01T00:00:00Z"
}
```

---

### GET /organizations

List organizations the user belongs to.

**Headers:** `Authorization: Bearer <access_token>`

**Query Parameters:** `page` (default: 1), `per_page` (default: 20, max: 100)

**Response (200):**
```json
{
    "data": [ { ... } ],
    "page": 1,
    "per_page": 20,
    "total": 1
}
```

---

### GET /organizations/{id}

Get a specific organization.

**Response (200):** Organization object.

---

### PATCH /organizations/{id}

Update an organization. Requires `organization:update` permission.

**Headers:** `Authorization: Bearer <access_token>`

**Request:**
```json
{
    "name": "New Name",
    "description": "New description"
}
```

---

### GET /organizations/{id}/members

List members of an organization.

**Response (200):**
```json
{
    "data": [
        {
            "id": "uuid",
            "user_id": "uuid",
            "user_name": "Alice",
            "user_email": "alice@example.com",
            "created_at": "2024-01-01T00:00:00Z"
        }
    ],
    "page": 1,
    "per_page": 20,
    "total": 1
}
```

---

### POST /organizations/{id}/members

Add a member to an organization. Requires `user:create` permission.

**Headers:** `Authorization: Bearer <access_token>`

**Request:**
```json
{
    "user_id": "uuid",
    "role_ids": ["uuid1", "uuid2"]
}
```

**Response (200):**
```json
{
    "message": "Member added successfully",
    "membership_id": "uuid"
}
```

---

### DELETE /organizations/{id}/members/{user_id}

Remove a member from an organization. Requires `user:delete` permission.

**Headers:** `Authorization: Bearer <access_token>`

**Response (200):**
```json
{
    "message": "Member removed successfully"
}
```

---

## Roles

### POST /organizations/{id}/roles

Create a role. Requires `role:create` permission.

**Headers:** `Authorization: Bearer <access_token>`

**Request:**
```json
{
    "name": "Manager",
    "description": "Can manage team members",
    "permission_ids": ["uuid1", "uuid2"]
}
```

---

### GET /organizations/{id}/roles

List roles in an organization.

**Response (200):** Paginated list of roles.

---

### PATCH /roles/{id}

Update a role. Requires `role:update` permission.

**Request:**
```json
{
    "name": "Senior Manager",
    "description": "Updated description"
}
```

---

### DELETE /roles/{id}

Delete a role. Requires `role:delete` permission. System roles (Owner) cannot be deleted.

**Response (200):**
```json
{
    "message": "Role deleted successfully"
}
```

---

## Permissions

### POST /permissions

Create a new permission.

**Headers:** `Authorization: Bearer <access_token>`

**Request:**
```json
{
    "name": "user:create",
    "description": "Create new users in the organization"
}
```

**Naming convention:** `<resource>:<action>` e.g., `user:create`, `organization:update`, `role:delete`, `api_key:create`

---

### GET /permissions

List all permissions.

**Response (200):** Paginated list of permissions.

---

### POST /roles/{role_id}/permissions

Assign permissions to a role.

**Headers:** `Authorization: Bearer <access_token>`

**Request:**
```json
{
    "permission_ids": ["uuid1", "uuid2", "uuid3"]
}
```

---

### GET /organizations/{org_id}/permissions

Get all effective permissions for the current user within an organization.

**Headers:** `Authorization: Bearer <access_token>`

**Response (200):**
```json
{
    "permissions": ["user:create", "organization:update"]
}
```

---

### GET /organizations/{org_id}/check-permission?permission=user:create

Check if the current user has a specific permission.

**Headers:** `Authorization: Bearer <access_token>`

**Response (200):**
```json
{
    "permission": "user:create",
    "has_permission": true
}
```

---

## Sessions

### GET /sessions

List active sessions for the current user.

**Headers:** `Authorization: Bearer <access_token>`

**Response (200):** Paginated list of sessions.

---

### DELETE /sessions/{id}

Revoke a specific session.

**Headers:** `Authorization: Bearer <access_token>`

**Response (200):**
```json
{
    "message": "Session revoked successfully"
}
```

---

## API Keys

### POST /organizations/{id}/api-keys

Create an API key. Requires `api_key:create` permission.

**Headers:** `Authorization: Bearer <access_token>`

**Request:**
```json
{
    "name": "Production Key",
    "description": "Used by backend services",
    "scopes": ["user:read", "organization:read"],
    "expires_at": "2025-01-01T00:00:00Z"
}
```

**Response (200):**
```json
{
    "id": "uuid",
    "name": "Production Key",
    "key_prefix": "lkg_abc12345",
    "raw_key": "lkg_abc12345_...",
    "description": "Used by backend services",
    "scopes": ["user:read", "organization:read"],
    "expires_at": "2025-01-01T00:00:00Z",
    "created_at": "2024-01-01T00:00:00Z"
}
```

**Important:** The `raw_key` is only shown once at creation. Store it securely.

---

### GET /organizations/{id}/api-keys

List API keys for an organization.

**Response (200):** Paginated list of API keys (without raw key).

---

### DELETE /api-keys/{id}

Delete an API key. Requires `api_key:delete` permission.

---

## Audit Logs

### GET /audit-logs

List audit log entries.

**Query Parameters:** `page`, `per_page`, `actor_id` (optional filter)

**Response (200):**
```json
{
    "data": [
        {
            "id": "uuid",
            "actor_id": "uuid",
            "action": "user:register",
            "resource_type": "user",
            "resource_id": "uuid",
            "details": { "email": "alice@example.com" },
            "created_at": "2024-01-01T00:00:00Z"
        }
    ],
    "page": 1,
    "per_page": 20,
    "total": 42
}
```

---

## Error Responses

All errors follow the format:
```json
{
    "error": "Description of the error"
}
```

| Status Code | Meaning               |
|-------------|-----------------------|
| 400         | Bad request           |
| 401         | Unauthorized          |
| 403         | Forbidden             |
| 404         | Not found             |
| 409         | Conflict              |
| 422         | Validation error      |
| 500         | Internal server error |
