use serde::Serialize;
use zephyrvox_types::{AccessPrincipal, Etag, Group, Snowflake, Visibility};
use zephyrvox_wire::Page;

use crate::{
    AccessEntry, ApiClient, ApiResponse, HttpError, HttpMethod, PageQuery,
    pagination::format_query_path,
};

/// Request payload for `POST /api/v1/groups`.
#[derive(Debug, Clone, Serialize)]
pub struct CreateGroupRequest {
    /// Display name.
    pub name: String,
    /// Sort position.
    pub position: i64,
    /// Visibility (`public` or `private`).
    pub visibility: Visibility,
}

/// Request payload for `PATCH /api/v1/groups/:id`.
#[derive(Debug, Clone, Default, Serialize)]
pub struct UpdateGroupRequest {
    /// Optional updated name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Optional updated sort position.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub position: Option<i64>,
    /// Optional updated visibility.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub visibility: Option<Visibility>,
}

/// Channel groups domain API (`/api/v1/groups*`) with compile-time `If-Match` safety.
pub struct GroupApi<'a> {
    client: &'a ApiClient,
}

impl<'a> GroupApi<'a> {
    pub(crate) fn new(client: &'a ApiClient) -> Self {
        Self { client }
    }

    /// Lists visible channel groups (`GET /api/v1/groups`).
    pub async fn list(&self, page: PageQuery) -> Result<ApiResponse<Page<Group>>, HttpError> {
        let mut pairs = Vec::new();
        page.append_pairs(&mut pairs);
        let path = format_query_path("groups", &pairs);
        self.client
            .send_json_authed(HttpMethod::Get, &path, None::<&()>, None, false)
            .await
    }

    /// Fetches one visible group by ID (`GET /api/v1/groups/:id`).
    pub async fn get(&self, id: Snowflake) -> Result<ApiResponse<Group>, HttpError> {
        self.client
            .send_json_authed(HttpMethod::Get, &format!("groups/{id}"), None::<&()>, None, false)
            .await
    }

    /// Creates a new channel group (`POST /api/v1/groups`).
    pub async fn create(&self, request: CreateGroupRequest) -> Result<ApiResponse<Group>, HttpError> {
        self.client
            .send_json_authed(HttpMethod::Post, "groups", Some(&request), None, true)
            .await
    }

    /// Updates an existing group (`PATCH /api/v1/groups/:id`), requiring its current [`Etag`].
    pub async fn update(
        &self,
        id: Snowflake,
        if_match: &Etag,
        request: UpdateGroupRequest,
    ) -> Result<ApiResponse<Group>, HttpError> {
        self.client
            .send_json_authed(
                HttpMethod::Patch,
                &format!("groups/{id}"),
                Some(&request),
                Some(if_match),
                true,
            )
            .await
    }

    /// Deletes an empty group (`DELETE /api/v1/groups/:id`), requiring its current [`Etag`].
    pub async fn delete(
        &self,
        id: Snowflake,
        if_match: &Etag,
    ) -> Result<ApiResponse<()>, HttpError> {
        self.client
            .send_no_content_authed(
                HttpMethod::Delete,
                &format!("groups/{id}"),
                None::<&()>,
                Some(if_match),
                true,
            )
            .await
    }

    /// Lists ACL entries for a group (`GET /api/v1/groups/:id/access`).
    pub async fn list_access(
        &self,
        id: Snowflake,
        page: PageQuery,
    ) -> Result<ApiResponse<Page<AccessEntry>>, HttpError> {
        let mut pairs = Vec::new();
        page.append_pairs(&mut pairs);
        let path = format_query_path(&format!("groups/{id}/access"), &pairs);
        self.client
            .send_json_authed(HttpMethod::Get, &path, None::<&()>, None, false)
            .await
    }

    /// Grants a user or role access to a group (`POST /api/v1/groups/:id/access`).
    pub async fn add_access(
        &self,
        id: Snowflake,
        if_match: &Etag,
        principal: AccessPrincipal,
    ) -> Result<ApiResponse<AccessEntry>, HttpError> {
        self.client
            .send_json_authed(
                HttpMethod::Post,
                &format!("groups/{id}/access"),
                Some(&principal),
                Some(if_match),
                true,
            )
            .await
    }

    /// Revokes one ACL entry from a group (`DELETE /api/v1/groups/:id/access/:access_id`).
    pub async fn delete_access(
        &self,
        id: Snowflake,
        access_id: Snowflake,
        if_match: &Etag,
    ) -> Result<ApiResponse<()>, HttpError> {
        self.client
            .send_no_content_authed(
                HttpMethod::Delete,
                &format!("groups/{id}/access/{access_id}"),
                None::<&()>,
                Some(if_match),
                true,
            )
            .await
    }
}
