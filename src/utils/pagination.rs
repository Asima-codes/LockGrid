use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Combined pagination and filter parameters extracted from query string.
/// This is a single struct to avoid duplicate Query extractor issues in Axum.
#[derive(Debug, Deserialize)]
pub struct PaginationParams {
    pub page: Option<i64>,
    pub per_page: Option<i64>,
    pub actor_id: Option<Uuid>,
}

impl PaginationParams {
    /// Get the current page number (default: 1).
    pub fn page(&self) -> i64 {
        self.page.unwrap_or(1).max(1)
    }

    /// Get the number of items per page (default: 20, max: 100).
    pub fn per_page(&self) -> i64 {
        self.per_page.unwrap_or(20).clamp(1, 100)
    }

    /// Get the SQL OFFSET value.
    pub fn offset(&self) -> i64 {
        (self.page() - 1) * self.per_page()
    }

    /// Get the SQL LIMIT value.
    pub fn limit(&self) -> i64 {
        self.per_page()
    }
}

/// Generic paginated response wrapper.
#[derive(Debug, Serialize)]
pub struct PaginatedResponse<T: Serialize> {
    pub data: Vec<T>,
    pub page: i64,
    pub per_page: i64,
    pub total: i64,
}

impl<T: Serialize> PaginatedResponse<T> {
    pub fn new(data: Vec<T>, total: i64, params: &PaginationParams) -> Self {
        PaginatedResponse {
            data,
            page: params.page(),
            per_page: params.per_page(),
            total,
        }
    }
}
