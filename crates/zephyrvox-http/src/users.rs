use bytes::{BufMut, Bytes, BytesMut};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use zephyrvox_types::{Permission, RoleKey, SecretString, Snowflake};
use zephyrvox_wire::{HEADER_IDEMPOTENCY_KEY, Page};

use crate::{
    ApiClient, ApiResponse, HttpError, HttpMethod, HttpRequest, PageQuery, UploadProgress,
    UserSummary,
    client::{decode_api_response, decode_error_response, parse_response_meta},
    pagination::format_query_path,
};

/// Authenticated self profile returned by `GET /api/v1/me`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeResult {
    /// Base user profile.
    #[serde(flatten)]
    pub user: UserSummary,
    /// Server-level effective permissions.
    #[serde(default)]
    pub permissions: Vec<Permission>,
}

/// Detailed administrative user record returned by `GET /api/v1/users` and `GET /api/v1/users/:id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserDetail {
    /// Base user profile.
    #[serde(flatten)]
    pub user: UserSummary,
    /// Server-scoped role keys bound to the user.
    #[serde(default)]
    pub roles: Vec<RoleKey>,
    /// Whether the account is currently banned.
    pub banned: bool,
    /// Last login Unix millisecond timestamp, if any.
    pub last_login_at: Option<i64>,
    /// Account creation Unix millisecond timestamp.
    pub created_at: i64,
}

/// Request payload for `PATCH /api/v1/me`.
#[derive(Debug, Clone, Serialize)]
pub struct UpdateProfileRequest {
    /// New display nickname.
    pub nickname: String,
}

/// Request payload for `POST /api/v1/me/password`.
#[derive(Debug, Clone)]
pub struct ChangePasswordRequest {
    /// Current account password.
    pub current_password: SecretString,
    /// Replacement password.
    pub new_password: SecretString,
}

impl ChangePasswordRequest {
    /// Creates a self password-change request.
    pub fn new(
        current_password: impl Into<SecretString>,
        new_password: impl Into<SecretString>,
    ) -> Self {
        Self {
            current_password: current_password.into(),
            new_password: new_password.into(),
        }
    }
}

/// Request payload for `PATCH /api/v1/users/:id`.
#[derive(Debug, Clone, Default, Serialize)]
pub struct UpdateUserRequest {
    /// Optional updated nickname.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nickname: Option<String>,
}

/// Request payload for `POST /api/v1/users/:id/password`.
#[derive(Debug, Clone)]
pub struct ResetPasswordRequest {
    /// Replacement password set by an administrator.
    pub new_password: SecretString,
}

impl ResetPasswordRequest {
    /// Creates an administrative password reset request.
    pub fn new(new_password: impl Into<SecretString>) -> Self {
        Self {
            new_password: new_password.into(),
        }
    }
}

/// Response returned by `POST /api/v1/me/avatar`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AvatarUpload {
    /// Bare uploaded avatar object filename (`<avatar_base_path>/<avatar>`).
    pub avatar: String,
}

/// Raw avatar image payload downloaded from `<avatar_base_path>/<file>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AvatarBytes {
    /// MIME content type returned by the server (typically `image/jpeg`).
    pub content_type: String,
    /// Encoded image bytes.
    pub bytes: Bytes,
}

/// User self-service and administrative API (`/api/v1/me*`, `/api/v1/users*`).
pub struct UserApi<'a> {
    client: &'a ApiClient,
}

impl<'a> UserApi<'a> {
    pub(crate) fn new(client: &'a ApiClient) -> Self {
        Self { client }
    }

    /// Fetches the authenticated user's profile and server permissions (`GET /api/v1/me`).
    pub async fn me(&self) -> Result<ApiResponse<MeResult>, HttpError> {
        self.client
            .send_json_authed(HttpMethod::Get, "me", None::<&()>, None, false)
            .await
    }

    /// Updates the authenticated user's display nickname (`PATCH /api/v1/me`).
    pub async fn update_me(
        &self,
        request: UpdateProfileRequest,
    ) -> Result<ApiResponse<UserSummary>, HttpError> {
        self.client
            .send_json_authed(HttpMethod::Patch, "me", Some(&request), None, true)
            .await
    }

    /// Changes the authenticated user's password (`POST /api/v1/me/password`).
    ///
    /// On success the server revokes all active sessions, so local tokens are cleared.
    pub async fn change_password(
        &self,
        request: ChangePasswordRequest,
    ) -> Result<ApiResponse<()>, HttpError> {
        #[derive(Serialize)]
        struct Wire<'r> {
            old_password: &'r str,
            new_password: &'r str,
        }
        let body = Wire {
            old_password: request.current_password.as_str(),
            new_password: request.new_password.as_str(),
        };
        let resp = self
            .client
            .send_no_content_authed(HttpMethod::Post, "me/password", Some(&body), None, true)
            .await?;
        self.client.clear_tokens().await?;
        Ok(resp)
    }

    /// Uploads a new avatar image (`POST /api/v1/me/avatar`) with optional chunked upload progress.
    pub async fn upload_avatar(
        &self,
        filename: &str,
        content_type: &str,
        data: Bytes,
        progress: Option<watch::Sender<UploadProgress>>,
    ) -> Result<ApiResponse<AvatarUpload>, HttpError> {
        if filename.is_empty() || filename.contains('"') || filename.contains(['\r', '\n']) {
            return Err(HttpError::InvalidRequest("invalid avatar filename".to_owned()));
        }
        if content_type.is_empty() || content_type.contains(['\r', '\n']) {
            return Err(HttpError::InvalidRequest(
                "invalid avatar content_type".to_owned(),
            ));
        }

        let boundary = format!("----ZephyrVoxBoundary{}", crate::generate_idempotency_key());
        let mut body = BytesMut::with_capacity(data.len() + 256);
        body.put_slice(format!("--{boundary}\r\n").as_bytes());
        body.put_slice(
            format!("Content-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\n")
                .as_bytes(),
        );
        body.put_slice(format!("Content-Type: {content_type}\r\n\r\n").as_bytes());
        body.put_slice(&data);
        body.put_slice(format!("\r\n--{boundary}--\r\n").as_bytes());

        let url = self.client.resolve_url("me/avatar")?;
        let headers = vec![
            (
                "Content-Type".to_owned(),
                format!("multipart/form-data; boundary={boundary}"),
            ),
            (
                HEADER_IDEMPOTENCY_KEY.to_owned(),
                self.client.mutation_idempotency_key(),
            ),
        ];
        let resp = self
            .client
            .send_authed_raw(
                HttpMethod::Post,
                url,
                headers,
                Some(body.freeze()),
                progress,
            )
            .await?;
        decode_api_response(resp)
    }

    /// Deletes the authenticated user's avatar (`DELETE /api/v1/me/avatar`).
    pub async fn delete_avatar(&self) -> Result<ApiResponse<()>, HttpError> {
        self.client
            .send_no_content_authed(HttpMethod::Delete, "me/avatar", None::<&()>, None, true)
            .await
    }

    /// Downloads a public avatar object from `<avatar_base_path>/<filename>`.
    pub async fn fetch_avatar(
        &self,
        avatar_base_path: &str,
        filename: &str,
    ) -> Result<AvatarBytes, HttpError> {
        if filename.is_empty()
            || filename.contains("..")
            || !filename
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        {
            return Err(HttpError::InvalidRequest(
                "avatar filename must be a bare object name".to_owned(),
            ));
        }
        let base = avatar_base_path.trim_end_matches('/');
        let path = format!("{base}/{filename}");
        let url = self.client.resolve_url(&path)?;
        let resp = self
            .client
            .send_raw_public(HttpRequest {
                method: HttpMethod::Get,
                url,
                headers: Vec::new(),
                body: None,
            })
            .await?;
        if !(200..300).contains(&resp.status) {
            let meta = parse_response_meta(&resp);
            return Err(decode_error_response(resp.status, &resp.body, meta));
        }
        let content_type = resp
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            .map(|(_, v)| v.clone())
            .unwrap_or_else(|| "application/octet-stream".to_owned());
        Ok(AvatarBytes {
            content_type,
            bytes: resp.body,
        })
    }

    /// Lists user accounts with unified pagination (`GET /api/v1/users`).
    pub async fn list(&self, page: PageQuery) -> Result<ApiResponse<Page<UserDetail>>, HttpError> {
        let mut pairs = Vec::new();
        page.append_pairs(&mut pairs);
        let path = format_query_path("users", &pairs);
        self.client
            .send_json_authed(HttpMethod::Get, &path, None::<&()>, None, false)
            .await
    }

    /// Fetches one user account's administrative details (`GET /api/v1/users/:id`).
    pub async fn get(&self, user_id: Snowflake) -> Result<ApiResponse<UserDetail>, HttpError> {
        self.client
            .send_json_authed(
                HttpMethod::Get,
                &format!("users/{user_id}"),
                None::<&()>,
                None,
                false,
            )
            .await
    }

    /// Administratively updates another user's profile (`PATCH /api/v1/users/:id`).
    pub async fn update(
        &self,
        user_id: Snowflake,
        request: UpdateUserRequest,
    ) -> Result<ApiResponse<UserSummary>, HttpError> {
        self.client
            .send_json_authed(
                HttpMethod::Patch,
                &format!("users/{user_id}"),
                Some(&request),
                None,
                true,
            )
            .await
    }

    /// Administratively resets another user's password (`POST /api/v1/users/:id/password`).
    pub async fn reset_password(
        &self,
        user_id: Snowflake,
        request: ResetPasswordRequest,
    ) -> Result<ApiResponse<()>, HttpError> {
        #[derive(Serialize)]
        struct Wire<'r> {
            password: &'r str,
        }
        let body = Wire {
            password: request.new_password.as_str(),
        };
        self.client
            .send_no_content_authed(
                HttpMethod::Post,
                &format!("users/{user_id}/password"),
                Some(&body),
                None,
                true,
            )
            .await
    }

    /// Kicks a user, terminating their active sessions and voice (`POST /api/v1/users/:id/kick`).
    pub async fn kick(&self, user_id: Snowflake) -> Result<ApiResponse<()>, HttpError> {
        self.client
            .send_no_content_authed(
                HttpMethod::Post,
                &format!("users/{user_id}/kick"),
                None::<&()>,
                None,
                true,
            )
            .await
    }

    /// Bans a user (`POST /api/v1/users/:id/ban`).
    pub async fn ban(&self, user_id: Snowflake) -> Result<ApiResponse<()>, HttpError> {
        self.client
            .send_no_content_authed(
                HttpMethod::Post,
                &format!("users/{user_id}/ban"),
                None::<&()>,
                None,
                true,
            )
            .await
    }

    /// Unbans a user (`POST /api/v1/users/:id/unban`).
    pub async fn unban(&self, user_id: Snowflake) -> Result<ApiResponse<()>, HttpError> {
        self.client
            .send_no_content_authed(
                HttpMethod::Post,
                &format!("users/{user_id}/unban"),
                None::<&()>,
                None,
                true,
            )
            .await
    }

    /// Permanently deletes a user account (`DELETE /api/v1/users/:id`).
    pub async fn delete(&self, user_id: Snowflake) -> Result<ApiResponse<()>, HttpError> {
        self.client
            .send_no_content_authed(
                HttpMethod::Delete,
                &format!("users/{user_id}"),
                None::<&()>,
                None,
                true,
            )
            .await
    }
}
