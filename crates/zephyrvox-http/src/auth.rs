use serde::{Deserialize, Serialize};
use zephyrvox_types::{SecretString, Snowflake, TokenPair};

use crate::{ApiClient, ApiResponse, HttpError, HttpMethod};

/// Basic user profile returned by activation, registration, login, and profile updates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserSummary {
    /// User Snowflake ID.
    pub id: Snowflake,
    /// Login username.
    pub username: String,
    /// Display nickname.
    pub nickname: String,
    /// Optional bare avatar filename (`<avatar_base_path>/<avatar>`).
    pub avatar: Option<String>,
}

/// Request payload for `POST /api/v1/admin/activate`.
#[derive(Debug, Clone)]
pub struct ActivateRequest {
    /// One-time 16-character activation code displayed on server startup.
    pub code: SecretString,
    /// Owner account username.
    pub username: String,
    /// Owner account password.
    pub password: SecretString,
    /// Optional display nickname (defaults to username).
    pub nickname: Option<String>,
}

impl ActivateRequest {
    /// Creates an activation request with required fields.
    pub fn new(
        code: impl Into<SecretString>,
        username: impl Into<String>,
        password: impl Into<SecretString>,
    ) -> Self {
        Self {
            code: code.into(),
            username: username.into(),
            password: password.into(),
            nickname: None,
        }
    }

    /// Sets an optional display nickname.
    pub fn with_nickname(mut self, nickname: impl Into<String>) -> Self {
        self.nickname = Some(nickname.into());
        self
    }
}

/// Request payload for `POST /api/v1/auth/register`.
#[derive(Debug, Clone)]
pub struct RegisterRequest {
    /// Desired username.
    pub username: String,
    /// Account password.
    pub password: SecretString,
    /// Optional display nickname.
    pub nickname: Option<String>,
    /// Optional invite code (required when `registration_mode == InviteOnly`).
    pub invite: Option<SecretString>,
}

impl RegisterRequest {
    /// Creates a registration request with required credentials.
    pub fn new(username: impl Into<String>, password: impl Into<SecretString>) -> Self {
        Self {
            username: username.into(),
            password: password.into(),
            nickname: None,
            invite: None,
        }
    }

    /// Sets an optional display nickname.
    pub fn with_nickname(mut self, nickname: impl Into<String>) -> Self {
        self.nickname = Some(nickname.into());
        self
    }

    /// Attaches an invite code.
    pub fn with_invite(mut self, invite: impl Into<SecretString>) -> Self {
        self.invite = Some(invite.into());
        self
    }
}

/// Request payload for `POST /api/v1/auth/login`.
#[derive(Debug, Clone)]
pub struct LoginRequest {
    /// Account username.
    pub username: String,
    /// Account password.
    pub password: SecretString,
    /// Stable per-device identifier (used for multi-device session & voice authority).
    pub device_id: String,
}

impl LoginRequest {
    /// Creates a login request.
    pub fn new(
        username: impl Into<String>,
        password: impl Into<SecretString>,
        device_id: impl Into<String>,
    ) -> Self {
        Self {
            username: username.into(),
            password: password.into(),
            device_id: device_id.into(),
        }
    }
}

/// Result returned by a successful login (`POST /api/v1/auth/login`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginResult {
    /// Issued access/refresh token pair (also installed into the client's [`crate::CredentialStore`]).
    pub tokens: TokenPair,
    /// Authenticated user profile.
    pub user: UserSummary,
}

/// Authentication domain API (`/api/v1/auth/*` and `/api/v1/admin/activate`).
pub struct AuthApi<'a> {
    client: &'a ApiClient,
}

impl<'a> AuthApi<'a> {
    pub(crate) fn new(client: &'a ApiClient) -> Self {
        Self { client }
    }

    /// Redeems the server's activation code and creates the initial owner (`POST /api/v1/admin/activate`).
    pub async fn activate(
        &self,
        request: ActivateRequest,
    ) -> Result<ApiResponse<UserSummary>, HttpError> {
        #[derive(Serialize)]
        struct Wire<'r> {
            code: &'r str,
            username: &'r str,
            password: &'r str,
            #[serde(skip_serializing_if = "Option::is_none")]
            nickname: Option<&'r str>,
        }
        let body = Wire {
            code: request.code.as_str(),
            username: &request.username,
            password: request.password.as_str(),
            nickname: request.nickname.as_deref(),
        };
        self.client
            .send_json_public(HttpMethod::Post, "admin/activate", Some(&body), true)
            .await
    }

    /// Registers a new account (`POST /api/v1/auth/register`).
    pub async fn register(
        &self,
        request: RegisterRequest,
    ) -> Result<ApiResponse<UserSummary>, HttpError> {
        #[derive(Serialize)]
        struct Wire<'r> {
            username: &'r str,
            password: &'r str,
            #[serde(skip_serializing_if = "Option::is_none")]
            nickname: Option<&'r str>,
            #[serde(skip_serializing_if = "Option::is_none")]
            invite: Option<&'r str>,
        }
        let body = Wire {
            username: &request.username,
            password: request.password.as_str(),
            nickname: request.nickname.as_deref(),
            invite: request.invite.as_ref().map(SecretString::as_str),
        };
        self.client
            .send_json_public(HttpMethod::Post, "auth/register", Some(&body), true)
            .await
    }

    /// Authenticates and installs the issued [`TokenPair`] into the client's store (`POST /api/v1/auth/login`).
    pub async fn login(&self, request: LoginRequest) -> Result<ApiResponse<LoginResult>, HttpError> {
        #[derive(Serialize)]
        struct WireReq<'r> {
            username: &'r str,
            password: &'r str,
            device_id: &'r str,
        }
        #[derive(Deserialize)]
        struct WireResp {
            access_token: String,
            refresh_token: String,
            access_expires_in_ms: i64,
            access_expires_at: i64,
            server_time: i64,
            user: UserSummary,
        }

        let body = WireReq {
            username: &request.username,
            password: request.password.as_str(),
            device_id: &request.device_id,
        };
        let resp: ApiResponse<WireResp> = self
            .client
            .send_json_public(HttpMethod::Post, "auth/login", Some(&body), false)
            .await?;
        let tokens = TokenPair::from_wire(
            resp.data.access_token,
            resp.data.refresh_token,
            resp.data.access_expires_in_ms,
            resp.data.access_expires_at,
            resp.data.server_time,
        )
        .map_err(|err| HttpError::InvalidResponse(err.to_string()))?;

        self.client.install_tokens(tokens.clone()).await?;
        Ok(ApiResponse {
            data: LoginResult {
                tokens,
                user: resp.data.user,
            },
            meta: resp.meta,
        })
    }

    /// Rotates the active refresh token via the detached single-flight refresh engine.
    pub async fn refresh(&self) -> Result<TokenPair, HttpError> {
        let (pair, _) = self.client.refresh_access(None).await?;
        Ok(pair)
    }

    /// Logs out the current session (`POST /api/v1/auth/logout`) and safely clears local
    /// credentials via CAS even if the network is unreachable or the session already expired.
    pub async fn logout(&self) -> Result<(), HttpError> {
        let snapshot = match self.client.current_access_token().await {
            Ok((_, generation)) => {
                let pair = self.client.current_token_pair().await?;
                pair.map(|p| (p.refresh_token().clone(), generation))
            }
            Err(HttpError::AuthRequired) => return Ok(()),
            Err(err) => return Err(err),
        };
        let Some((refresh_token, generation)) = snapshot else {
            return Ok(());
        };

        #[derive(Serialize)]
        struct Wire<'r> {
            refresh_token: &'r str,
        }
        let body = Wire {
            refresh_token: refresh_token.as_str(),
        };
        let result: Result<ApiResponse<serde_json::Value>, HttpError> = self
            .client
            .send_json_public(HttpMethod::Post, "auth/logout", Some(&body), false)
            .await;

        // Always CAS-clear the snapshotted generation so offline logout never leaves
        // stale tokens behind, while never clobbering a concurrent fresh login.
        self.client.clear_tokens_if_generation(generation).await;

        match result {
            Ok(_) => Ok(()),
            // Best-effort offline / already-expired logout is considered clean.
            Err(HttpError::Api { status: 204 | 401, .. }) => Ok(()),
            Err(HttpError::InvalidResponse(_)) => Ok(()),
            Err(err) => Err(err),
        }
    }
}
