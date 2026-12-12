use serde::{Deserialize, Serialize};
use zephyrvox_types::{RoleKey, Snowflake};
use zephyrvox_wire::Page;

use crate::{
    ApiClient, ApiResponse, HttpError, HttpMethod, PageQuery, pagination::format_query_path,
};

/// Invite metadata returned by `GET /api/v1/admin/invites` and `POST /api/v1/admin/invites`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Invite {
    /// Invite Snowflake ID.
    pub id: Snowflake,
    /// Role key granted upon registration.
    pub role_key: RoleKey,
    /// Remaining redemption uses (`0` = unlimited).
    pub uses_left: i64,
    /// Optional expiration Unix millisecond timestamp.
    pub expires_at: Option<i64>,
    /// Creation Unix millisecond timestamp.
    pub created_at: i64,
}

/// Response returned once upon creating an invite (`POST /api/v1/admin/invites`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteCreated {
    /// One-time plaintext invite code (only shown on creation).
    pub code: String,
    /// Created invite metadata.
    pub invite: Invite,
}

/// Request payload for `POST /api/v1/admin/invites`.
#[derive(Debug, Clone, Default, Serialize)]
pub struct CreateInviteRequest {
    /// Optional role key granted on redemption (defaults to `member`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role: Option<RoleKey>,
    /// Optional max redemption uses (omit for unlimited).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uses: Option<i64>,
    /// Optional expiration Unix millisecond timestamp.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
}

/// Server runtime metrics returned by `GET /api/v1/admin/metrics`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AdminMetrics {
    /// Raw structured operational metrics document.
    #[serde(flatten)]
    pub raw: serde_json::Map<String, serde_json::Value>,
}

/// Server administration API (`/api/v1/admin/*`).
pub struct AdminApi<'a> {
    client: &'a ApiClient,
}

impl<'a> AdminApi<'a> {
    pub(crate) fn new(client: &'a ApiClient) -> Self {
        Self { client }
    }

    /// Reads operational metrics (`GET /api/v1/admin/metrics`).
    pub async fn metrics(&self) -> Result<ApiResponse<AdminMetrics>, HttpError> {
        self.client
            .send_json_authed(HttpMethod::Get, "admin/metrics", None::<&()>, None, false)
            .await
    }

    /// Lists invite records (`GET /api/v1/admin/invites`).
    pub async fn list_invites(
        &self,
        page: PageQuery,
    ) -> Result<ApiResponse<Page<Invite>>, HttpError> {
        let mut pairs = Vec::new();
        page.append_pairs(&mut pairs);
        let path = format_query_path("admin/invites", &pairs);
        self.client
            .send_json_authed(HttpMethod::Get, &path, None::<&()>, None, false)
            .await
    }

    /// Creates a new invite code (`POST /api/v1/admin/invites`).
    pub async fn create_invite(
        &self,
        request: CreateInviteRequest,
    ) -> Result<ApiResponse<InviteCreated>, HttpError> {
        self.client
            .send_json_authed(
                HttpMethod::Post,
                "admin/invites",
                Some(&request),
                None,
                true,
            )
            .await
    }

    /// Deletes an invite (`DELETE /api/v1/admin/invites/:id`).
    pub async fn delete_invite(&self, id: Snowflake) -> Result<ApiResponse<()>, HttpError> {
        self.client
            .send_no_content_authed(
                HttpMethod::Delete,
                &format!("admin/invites/{id}"),
                None::<&()>,
                None,
                true,
            )
            .await
    }
}
