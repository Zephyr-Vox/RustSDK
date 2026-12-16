use serde::{Deserialize, Serialize};
use zephyrvox_types::{AccessPrincipal, Channel, ChannelMode, Etag, Snowflake, Visibility};
use zephyrvox_wire::Page;

use crate::{
    ApiClient, ApiResponse, HttpError, HttpMethod, PageQuery, pagination::format_query_path,
};

/// Access control list entry for a group or channel.
///
/// Uses the strongly typed [`AccessPrincipal`] enum identically for both reading
/// and writing (eliminating raw `principal_type`/`user_id`/`role_key` triads).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessEntry {
    /// ACL entry Snowflake ID.
    pub id: Snowflake,
    /// Granted user or role principal.
    #[serde(flatten)]
    pub principal: AccessPrincipal,
    /// Creation timestamp in Unix milliseconds.
    pub created_at: i64,
}

/// Response returned by `POST /api/v1/channels/:id/access`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelAccessEntry {
    /// Granted channel ACL entry.
    #[serde(flatten)]
    pub entry: AccessEntry,
    /// Updated parent group ETag when [`ChannelAccessGrant::WithParent`] was used.
    #[serde(default)]
    pub parent_etag: Option<Etag>,
}

/// Compile-time-safe channel access grant specification.
///
/// Makes it impossible to request `grant_parent: true` without also providing
/// the parent group's current [`Etag`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChannelAccessGrant {
    /// Grant access to the channel only.
    ChannelOnly(AccessPrincipal),
    /// Atomically grant access to both the channel and its private parent group.
    WithParent {
        /// Principal to grant.
        principal: AccessPrincipal,
        /// Current strong ETag of the parent group.
        parent_etag: Etag,
    },
}

/// Query filter for `GET /api/v1/channels`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ListChannelsQuery {
    /// Optional parent group filter.
    pub group_id: Option<Snowflake>,
    /// Pagination options.
    pub page: PageQuery,
}

/// Request payload for `POST /api/v1/channels`.
#[derive(Debug, Clone, Serialize)]
pub struct CreateChannelRequest {
    /// Optional parent group ID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group_id: Option<Snowflake>,
    /// Display name.
    pub name: String,
    /// Channel mode (`text`, `voice`, `announcement`).
    pub mode: ChannelMode,
    /// Whether this channel is temporary.
    pub temporary: bool,
    /// Channel visibility (`public` or `private`).
    pub visibility: Visibility,
    /// Voice participant cap (`0` = unlimited).
    pub capacity: i64,
    /// Sort position.
    pub position: i64,
    /// Whether pinned.
    pub pinned: bool,
}

/// Request payload for `PATCH /api/v1/channels/:id`.
#[derive(Debug, Clone, Default, Serialize)]
pub struct UpdateChannelRequest {
    /// Optional new parent group (`Some(None)` ungroups to top-level, `None` keeps unchanged).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group_id: Option<Option<Snowflake>>,
    /// Optional updated name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Optional updated visibility.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub visibility: Option<Visibility>,
    /// Optional updated voice capacity.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capacity: Option<i64>,
    /// Optional updated sort position.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub position: Option<i64>,
    /// Optional updated pinned flag.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pinned: Option<bool>,
}

/// Channels domain API (`/api/v1/channels*`) with compile-time `If-Match` safety.
///
/// Voice join/attach/leave moved exclusively to WebSocket commands in Protocol v1.
pub struct ChannelApi<'a> {
    client: &'a ApiClient,
}

impl<'a> ChannelApi<'a> {
    pub(crate) fn new(client: &'a ApiClient) -> Self {
        Self { client }
    }

    /// Lists visible channels (`GET /api/v1/channels`).
    pub async fn list(
        &self,
        query: ListChannelsQuery,
    ) -> Result<ApiResponse<Page<Channel>>, HttpError> {
        let mut pairs = Vec::new();
        if let Some(group_id) = query.group_id {
            pairs.push(("group_id", group_id.to_string()));
        }
        query.page.append_pairs(&mut pairs);
        let path = format_query_path("channels", &pairs);
        self.client
            .send_json_authed(HttpMethod::Get, &path, None::<&()>, None, false)
            .await
    }

    /// Fetches one visible channel by ID (`GET /api/v1/channels/:id`).
    pub async fn get(&self, id: Snowflake) -> Result<ApiResponse<Channel>, HttpError> {
        self.client
            .send_json_authed(
                HttpMethod::Get,
                &format!("channels/{id}"),
                None::<&()>,
                None,
                false,
            )
            .await
    }

    /// Creates a channel (`POST /api/v1/channels`).
    pub async fn create(
        &self,
        request: CreateChannelRequest,
    ) -> Result<ApiResponse<Channel>, HttpError> {
        self.client
            .send_json_authed(HttpMethod::Post, "channels", Some(&request), None, true)
            .await
    }

    /// Updates a channel (`PATCH /api/v1/channels/:id`), requiring its current [`Etag`].
    pub async fn update(
        &self,
        id: Snowflake,
        if_match: &Etag,
        request: UpdateChannelRequest,
    ) -> Result<ApiResponse<Channel>, HttpError> {
        self.client
            .send_json_authed(
                HttpMethod::Patch,
                &format!("channels/{id}"),
                Some(&request),
                Some(if_match),
                true,
            )
            .await
    }

    /// Deletes a channel (`DELETE /api/v1/channels/:id`), requiring its current [`Etag`].
    pub async fn delete(
        &self,
        id: Snowflake,
        if_match: &Etag,
    ) -> Result<ApiResponse<()>, HttpError> {
        self.client
            .send_no_content_authed(
                HttpMethod::Delete,
                &format!("channels/{id}"),
                None::<&()>,
                Some(if_match),
                true,
            )
            .await
    }

    /// Lists ACL entries for a channel (`GET /api/v1/channels/:id/access`).
    pub async fn list_access(
        &self,
        id: Snowflake,
        page: PageQuery,
    ) -> Result<ApiResponse<Page<AccessEntry>>, HttpError> {
        let mut pairs = Vec::new();
        page.append_pairs(&mut pairs);
        let path = format_query_path(&format!("channels/{id}/access"), &pairs);
        self.client
            .send_json_authed(HttpMethod::Get, &path, None::<&()>, None, false)
            .await
    }

    /// Grants access to a channel (and optionally its private parent group) (`POST /api/v1/channels/:id/access`).
    pub async fn add_access(
        &self,
        id: Snowflake,
        if_match: &Etag,
        grant: ChannelAccessGrant,
    ) -> Result<ApiResponse<ChannelAccessEntry>, HttpError> {
        #[derive(Serialize)]
        struct Wire<'r> {
            #[serde(flatten)]
            principal: &'r AccessPrincipal,
            #[serde(skip_serializing_if = "std::ops::Not::not")]
            grant_parent: bool,
            #[serde(skip_serializing_if = "Option::is_none")]
            parent_etag: Option<&'r Etag>,
        }
        let body = match &grant {
            ChannelAccessGrant::ChannelOnly(principal) => Wire {
                principal,
                grant_parent: false,
                parent_etag: None,
            },
            ChannelAccessGrant::WithParent {
                principal,
                parent_etag,
            } => Wire {
                principal,
                grant_parent: true,
                parent_etag: Some(parent_etag),
            },
        };
        self.client
            .send_json_authed(
                HttpMethod::Post,
                &format!("channels/{id}/access"),
                Some(&body),
                Some(if_match),
                true,
            )
            .await
    }

    /// Revokes one ACL entry from a channel (`DELETE /api/v1/channels/:id/access/:access_id`).
    pub async fn delete_access(
        &self,
        id: Snowflake,
        access_id: Snowflake,
        if_match: &Etag,
    ) -> Result<ApiResponse<()>, HttpError> {
        self.client
            .send_no_content_authed(
                HttpMethod::Delete,
                &format!("channels/{id}/access/{access_id}"),
                None::<&()>,
                Some(if_match),
                true,
            )
            .await
    }

    /// Kicks a member out of a voice channel (`POST /api/v1/channels/:id/members/:user_id/kick`).
    pub async fn kick_member(
        &self,
        channel_id: Snowflake,
        user_id: Snowflake,
    ) -> Result<ApiResponse<()>, HttpError> {
        self.client
            .send_no_content_authed(
                HttpMethod::Post,
                &format!("channels/{channel_id}/members/{user_id}/kick"),
                None::<&()>,
                None,
                true,
            )
            .await
    }
}
