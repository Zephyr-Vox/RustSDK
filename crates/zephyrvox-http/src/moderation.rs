use serde::{Deserialize, Serialize};
use zephyrvox_types::{EntityVersion, Etag, MuteKind, Scope, Snowflake};
use zephyrvox_wire::Page;

use crate::{
    ApiClient, ApiResponse, HttpError, HttpMethod, PageQuery, pagination::format_query_path,
};

/// Moderation mute record returned by `/api/v1/mutes`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mute {
    /// Mute Snowflake ID.
    pub id: Snowflake,
    /// Target scope (`server`, `group`, or `channel`).
    pub scope: Scope,
    /// Muted user ID.
    pub user_id: Snowflake,
    /// Muted category (`text`, `voice`, `desktop_audio`).
    pub kind: MuteKind,
    /// Optional expiration Unix millisecond timestamp.
    pub expires_at: Option<i64>,
    /// Reason text.
    pub reason: String,
    /// Creation timestamp in Unix milliseconds.
    pub created_at: i64,
    /// Monotonic entity version.
    pub version: EntityVersion,
    /// Strong entity tag for `If-Match`.
    pub etag: Etag,
}

/// Query filter for `GET /api/v1/mutes`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListMutesQuery {
    /// Target moderation scope (required by the server).
    pub scope: Scope,
    /// Optional muted user filter.
    pub user_id: Option<Snowflake>,
    /// Optional mute category filter.
    pub kind: Option<MuteKind>,
    /// Pagination options.
    pub page: PageQuery,
}

impl ListMutesQuery {
    /// Creates a mute list query for one exact [`Scope`].
    pub const fn new(scope: Scope) -> Self {
        Self {
            scope,
            user_id: None,
            kind: None,
            page: PageQuery::new(50, 0),
        }
    }
}

/// Request payload for `POST /api/v1/mutes`.
#[derive(Debug, Clone, Serialize)]
pub struct CreateMuteRequest {
    /// Target scope.
    pub scope: Scope,
    /// Target user ID.
    pub user_id: Snowflake,
    /// Mute category.
    pub kind: MuteKind,
    /// Optional expiration Unix millisecond timestamp (`None` = indefinite).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
    /// Optional reason text.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Request payload for `PATCH /api/v1/mutes/:id`.
#[derive(Debug, Clone, Default, Serialize)]
pub struct UpdateMuteRequest {
    /// Optional updated reason.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Optional updated expiration (`Some(None)` makes indefinite, `Some(Some(ms))` sets timestamp).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<Option<i64>>,
}

/// Moderation mutes domain API (`/api/v1/mutes*`) with compile-time `If-Match` safety.
pub struct ModerationApi<'a> {
    client: &'a ApiClient,
}

impl<'a> ModerationApi<'a> {
    pub(crate) fn new(client: &'a ApiClient) -> Self {
        Self { client }
    }

    /// Lists moderation mutes (`GET /api/v1/mutes`).
    pub async fn list(&self, query: ListMutesQuery) -> Result<ApiResponse<Page<Mute>>, HttpError> {
        let mut pairs = vec![("scope_type", query.scope.scope_type().to_owned())];
        if let Some(id) = query.scope.id() {
            pairs.push(("scope_id", id.to_string()));
        }
        if let Some(user_id) = query.user_id {
            pairs.push(("user_id", user_id.to_string()));
        }
        if let Some(kind) = query.kind {
            pairs.push(("kind", kind.as_str().to_owned()));
        }
        query.page.append_pairs(&mut pairs);
        let path = format_query_path("mutes", &pairs);
        self.client
            .send_json_authed(HttpMethod::Get, &path, None::<&()>, None, false)
            .await
    }

    /// Creates a moderation mute (`POST /api/v1/mutes`).
    pub async fn create(&self, request: CreateMuteRequest) -> Result<ApiResponse<Mute>, HttpError> {
        self.client
            .send_json_authed(HttpMethod::Post, "mutes", Some(&request), None, true)
            .await
    }

    /// Updates a mute (`PATCH /api/v1/mutes/:id`), requiring its current [`Etag`].
    pub async fn update(
        &self,
        id: Snowflake,
        if_match: &Etag,
        request: UpdateMuteRequest,
    ) -> Result<ApiResponse<Mute>, HttpError> {
        self.client
            .send_json_authed(
                HttpMethod::Patch,
                &format!("mutes/{id}"),
                Some(&request),
                Some(if_match),
                true,
            )
            .await
    }

    /// Removes a mute (`DELETE /api/v1/mutes/:id`), requiring its current [`Etag`].
    pub async fn delete(
        &self,
        id: Snowflake,
        if_match: &Etag,
    ) -> Result<ApiResponse<()>, HttpError> {
        self.client
            .send_no_content_authed(
                HttpMethod::Delete,
                &format!("mutes/{id}"),
                None::<&()>,
                Some(if_match),
                true,
            )
            .await
    }
}
