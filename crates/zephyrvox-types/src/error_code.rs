use std::{collections::BTreeMap, fmt, time::Duration};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Global Protocol v1 semantic error code (`<domain>.<reason>`).
///
/// Shared across HTTP error envelopes and WebSocket `command.error` frames so
/// desktop UI layers can match errors exhaustively for localization and guided
/// recovery flows without inspecting endpoint-local numeric codes.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ErrorCode {
    // request.*
    /// Request parameters failed validation (inspect `ProtocolError::fields`).
    RequestInvalidParameters,
    /// Request payload was syntactically malformed.
    RequestMalformed,
    /// Generic target route or resource was not found.
    RequestNotFound,
    /// HTTP method not allowed on route.
    RequestMethodNotAllowed,
    /// Request body exceeded size limit.
    RequestPayloadTooLarge,
    /// Unsupported `Content-Type`.
    RequestUnsupportedMediaType,
    /// Missing required `If-Match` or `parent_etag` precondition (HTTP 428).
    RequestPreconditionRequired,
    /// Stale `If-Match` or `parent_etag` precondition (HTTP 412).
    RequestPreconditionFailed,
    /// `Idempotency-Key` was reused with a different request payload (HTTP 409).
    RequestIdempotencyMismatch,

    // server.*
    /// Rate limit exceeded (check `ProtocolError::retry_after`).
    ServerRateLimited,
    /// Server temporarily unavailable.
    ServerUnavailable,
    /// Server command queue overloaded.
    ServerOverloaded,
    /// Unexpected internal server error.
    ServerInternalError,

    // auth.*
    /// Missing or invalid bearer token.
    AuthUnauthorized,
    /// Access token expired; client should refresh.
    AuthTokenExpired,
    /// Wrong username or password.
    AuthInvalidCredentials,
    /// Refresh token missing, expired, or invalid.
    AuthRefreshInvalid,
    /// Refresh token reuse/theft detected; session family revoked.
    AuthRefreshReused,
    /// Account is banned.
    AuthAccountBanned,
    /// Requested username is already registered.
    AuthUsernameTaken,
    /// Invite code is invalid or exhausted.
    AuthInviteInvalid,
    /// Invite record was not found.
    AuthInviteNotFound,
    /// Invite code has expired.
    AuthInviteExpired,
    /// Activation code is invalid or expired.
    AuthActivationInvalid,
    /// Server has already been activated with an owner.
    AuthOwnerAlreadyExists,
    /// Public registration is disabled.
    AuthRegistrationDisabled,
    /// Current password did not match on password change.
    AuthInvalidPassword,

    // user.*
    /// Target user was not found.
    UserNotFound,
    /// Action cannot target the acting user themselves.
    UserSelfAction,
    /// Uploaded avatar exceeds server size limit.
    UserAvatarTooLarge,

    // rbac.*
    /// Actor lacks required permission.
    RbacForbidden,
    /// Target user or role outranks or is protected from the actor.
    RbacProtectedTarget,
    /// Operation would leave the server without an owner.
    RbacLastOwnerProtected,
    /// Built-in or immutable role cannot be modified or deleted.
    RbacRoleProtected,
    /// Role is still referenced by bindings or ACL entries and cannot be deleted.
    RbacRoleInUse,
    /// Target role was not found.
    RbacRoleNotFound,
    /// Role key already exists.
    RbacRoleAlreadyExists,
    /// Target role binding was not found.
    RbacBindingNotFound,

    // group.*
    /// Target group was not found.
    GroupNotFound,
    /// Group still contains channels and cannot be deleted.
    GroupNotEmpty,
    /// Server group count limit reached.
    GroupLimitReached,

    // channel.*
    /// Target channel was not found.
    ChannelNotFound,
    /// Voice channel has reached its configured capacity.
    ChannelFull,
    /// Target channel is not a voice channel.
    ChannelNotVoice,
    /// Granting channel access requires granting access to its private parent group.
    ChannelPrivateParentRequired,
    /// Server channel or ACL entry count limit reached.
    ChannelLimitReached,

    // moderation.*
    /// Target mute was not found.
    ModerationMuteNotFound,
    /// Overlapping active mute already exists for that scope/user/kind.
    ModerationMuteConflict,
    /// Server moderation mute limit reached.
    ModerationMuteLimitReached,

    // sync.*
    /// Command requires the WebSocket connection to be synchronized (`Live`) first.
    SyncIncomplete,
    /// Too many in-flight WebSocket commands.
    SyncTooManyInflight,

    // voice.*
    /// Control connection is not eligible for voice operations.
    VoiceControlUnavailable,
    /// Another device holds the active voice session; retry with `force_new: true`.
    VoiceTakeoverRequired,
    /// Voice command referenced a stale voice session ID.
    VoiceSessionStale,
    /// Detached voice session expired before `voice.attach`.
    VoiceSessionExpired,
    /// Voice session was explicitly revoked (e.g. kicked/access lost).
    VoiceSessionRevoked,
    /// User is not currently in a voice channel.
    VoiceNotInChannel,

    /// Forward-compatible fallback for new `<domain>.<reason>` codes.
    Unknown {
        /// Leading domain segment before `.`.
        domain: String,
        /// Trailing reason segment after `.`.
        reason: String,
    },
}

impl ErrorCode {
    /// Parses a `<domain>.<reason>` wire string.
    pub fn parse(raw: &str) -> Self {
        match raw {
            "request.invalid_parameters" => Self::RequestInvalidParameters,
            "request.malformed" => Self::RequestMalformed,
            "request.not_found" => Self::RequestNotFound,
            "request.method_not_allowed" => Self::RequestMethodNotAllowed,
            "request.payload_too_large" => Self::RequestPayloadTooLarge,
            "request.unsupported_media_type" => Self::RequestUnsupportedMediaType,
            "request.precondition_required" => Self::RequestPreconditionRequired,
            "request.precondition_failed" => Self::RequestPreconditionFailed,
            "request.idempotency_mismatch" => Self::RequestIdempotencyMismatch,

            "server.rate_limited" => Self::ServerRateLimited,
            "server.unavailable" => Self::ServerUnavailable,
            "server.overloaded" => Self::ServerOverloaded,
            "server.internal_error" => Self::ServerInternalError,

            "auth.unauthorized" => Self::AuthUnauthorized,
            "auth.token_expired" => Self::AuthTokenExpired,
            "auth.invalid_credentials" => Self::AuthInvalidCredentials,
            "auth.refresh_invalid" => Self::AuthRefreshInvalid,
            "auth.refresh_reused" => Self::AuthRefreshReused,
            "auth.account_banned" => Self::AuthAccountBanned,
            "auth.username_taken" => Self::AuthUsernameTaken,
            "auth.invite_invalid" => Self::AuthInviteInvalid,
            "auth.invite_not_found" => Self::AuthInviteNotFound,
            "auth.invite_expired" => Self::AuthInviteExpired,
            "auth.activation_invalid" => Self::AuthActivationInvalid,
            "auth.owner_already_exists" => Self::AuthOwnerAlreadyExists,
            "auth.registration_disabled" => Self::AuthRegistrationDisabled,
            "auth.invalid_password" => Self::AuthInvalidPassword,

            "user.not_found" => Self::UserNotFound,
            "user.self_action" => Self::UserSelfAction,
            "user.avatar_too_large" => Self::UserAvatarTooLarge,

            "rbac.forbidden" => Self::RbacForbidden,
            "rbac.protected_target" => Self::RbacProtectedTarget,
            "rbac.last_owner_protected" => Self::RbacLastOwnerProtected,
            "rbac.role_protected" => Self::RbacRoleProtected,
            "rbac.role_in_use" => Self::RbacRoleInUse,
            "rbac.role_not_found" => Self::RbacRoleNotFound,
            "rbac.role_already_exists" => Self::RbacRoleAlreadyExists,
            "rbac.binding_not_found" => Self::RbacBindingNotFound,

            "group.not_found" => Self::GroupNotFound,
            "group.not_empty" => Self::GroupNotEmpty,
            "group.limit_reached" => Self::GroupLimitReached,

            "channel.not_found" => Self::ChannelNotFound,
            "channel.full" => Self::ChannelFull,
            "channel.not_voice" => Self::ChannelNotVoice,
            "channel.private_parent_required" => Self::ChannelPrivateParentRequired,
            "channel.limit_reached" => Self::ChannelLimitReached,

            "moderation.mute_not_found" => Self::ModerationMuteNotFound,
            "moderation.mute_conflict" => Self::ModerationMuteConflict,
            "moderation.limit_reached" => Self::ModerationMuteLimitReached,

            "sync.incomplete" => Self::SyncIncomplete,
            "sync.too_many_inflight" => Self::SyncTooManyInflight,

            "voice.control_unavailable" => Self::VoiceControlUnavailable,
            "voice.takeover_required" => Self::VoiceTakeoverRequired,
            "voice.session_stale" => Self::VoiceSessionStale,
            "voice.session_expired" => Self::VoiceSessionExpired,
            "voice.session_revoked" => Self::VoiceSessionRevoked,
            "voice.not_in_channel" => Self::VoiceNotInChannel,

            other => match other.split_once('.') {
                Some((domain, reason)) => Self::Unknown {
                    domain: domain.to_owned(),
                    reason: reason.to_owned(),
                },
                None => Self::Unknown {
                    domain: "unknown".to_owned(),
                    reason: other.to_owned(),
                },
            },
        }
    }

    /// Returns the wire `<domain>.<reason>` string for known variants.
    pub fn as_str(&self) -> std::borrow::Cow<'_, str> {
        use std::borrow::Cow;
        match self {
            Self::RequestInvalidParameters => Cow::Borrowed("request.invalid_parameters"),
            Self::RequestMalformed => Cow::Borrowed("request.malformed"),
            Self::RequestNotFound => Cow::Borrowed("request.not_found"),
            Self::RequestMethodNotAllowed => Cow::Borrowed("request.method_not_allowed"),
            Self::RequestPayloadTooLarge => Cow::Borrowed("request.payload_too_large"),
            Self::RequestUnsupportedMediaType => Cow::Borrowed("request.unsupported_media_type"),
            Self::RequestPreconditionRequired => Cow::Borrowed("request.precondition_required"),
            Self::RequestPreconditionFailed => Cow::Borrowed("request.precondition_failed"),
            Self::RequestIdempotencyMismatch => Cow::Borrowed("request.idempotency_mismatch"),

            Self::ServerRateLimited => Cow::Borrowed("server.rate_limited"),
            Self::ServerUnavailable => Cow::Borrowed("server.unavailable"),
            Self::ServerOverloaded => Cow::Borrowed("server.overloaded"),
            Self::ServerInternalError => Cow::Borrowed("server.internal_error"),

            Self::AuthUnauthorized => Cow::Borrowed("auth.unauthorized"),
            Self::AuthTokenExpired => Cow::Borrowed("auth.token_expired"),
            Self::AuthInvalidCredentials => Cow::Borrowed("auth.invalid_credentials"),
            Self::AuthRefreshInvalid => Cow::Borrowed("auth.refresh_invalid"),
            Self::AuthRefreshReused => Cow::Borrowed("auth.refresh_reused"),
            Self::AuthAccountBanned => Cow::Borrowed("auth.account_banned"),
            Self::AuthUsernameTaken => Cow::Borrowed("auth.username_taken"),
            Self::AuthInviteInvalid => Cow::Borrowed("auth.invite_invalid"),
            Self::AuthInviteNotFound => Cow::Borrowed("auth.invite_not_found"),
            Self::AuthInviteExpired => Cow::Borrowed("auth.invite_expired"),
            Self::AuthActivationInvalid => Cow::Borrowed("auth.activation_invalid"),
            Self::AuthOwnerAlreadyExists => Cow::Borrowed("auth.owner_already_exists"),
            Self::AuthRegistrationDisabled => Cow::Borrowed("auth.registration_disabled"),
            Self::AuthInvalidPassword => Cow::Borrowed("auth.invalid_password"),

            Self::UserNotFound => Cow::Borrowed("user.not_found"),
            Self::UserSelfAction => Cow::Borrowed("user.self_action"),
            Self::UserAvatarTooLarge => Cow::Borrowed("user.avatar_too_large"),

            Self::RbacForbidden => Cow::Borrowed("rbac.forbidden"),
            Self::RbacProtectedTarget => Cow::Borrowed("rbac.protected_target"),
            Self::RbacLastOwnerProtected => Cow::Borrowed("rbac.last_owner_protected"),
            Self::RbacRoleProtected => Cow::Borrowed("rbac.role_protected"),
            Self::RbacRoleInUse => Cow::Borrowed("rbac.role_in_use"),
            Self::RbacRoleNotFound => Cow::Borrowed("rbac.role_not_found"),
            Self::RbacRoleAlreadyExists => Cow::Borrowed("rbac.role_already_exists"),
            Self::RbacBindingNotFound => Cow::Borrowed("rbac.binding_not_found"),

            Self::GroupNotFound => Cow::Borrowed("group.not_found"),
            Self::GroupNotEmpty => Cow::Borrowed("group.not_empty"),
            Self::GroupLimitReached => Cow::Borrowed("group.limit_reached"),

            Self::ChannelNotFound => Cow::Borrowed("channel.not_found"),
            Self::ChannelFull => Cow::Borrowed("channel.full"),
            Self::ChannelNotVoice => Cow::Borrowed("channel.not_voice"),
            Self::ChannelPrivateParentRequired => Cow::Borrowed("channel.private_parent_required"),
            Self::ChannelLimitReached => Cow::Borrowed("channel.limit_reached"),

            Self::ModerationMuteNotFound => Cow::Borrowed("moderation.mute_not_found"),
            Self::ModerationMuteConflict => Cow::Borrowed("moderation.mute_conflict"),
            Self::ModerationMuteLimitReached => Cow::Borrowed("moderation.limit_reached"),

            Self::SyncIncomplete => Cow::Borrowed("sync.incomplete"),
            Self::SyncTooManyInflight => Cow::Borrowed("sync.too_many_inflight"),

            Self::VoiceControlUnavailable => Cow::Borrowed("voice.control_unavailable"),
            Self::VoiceTakeoverRequired => Cow::Borrowed("voice.takeover_required"),
            Self::VoiceSessionStale => Cow::Borrowed("voice.session_stale"),
            Self::VoiceSessionExpired => Cow::Borrowed("voice.session_expired"),
            Self::VoiceSessionRevoked => Cow::Borrowed("voice.session_revoked"),
            Self::VoiceNotInChannel => Cow::Borrowed("voice.not_in_channel"),

            Self::Unknown { domain, reason } => Cow::Owned(format!("{domain}.{reason}")),
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.as_str())
    }
}

impl Serialize for ErrorCode {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.as_str())
    }
}

impl<'de> Deserialize<'de> for ErrorCode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Ok(Self::parse(&raw))
    }
}

/// Structured protocol error returned by HTTP APIs and WS `command.error` frames.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtocolError {
    /// Global semantic `<domain>.<reason>` error code.
    pub code: ErrorCode,
    /// Human-readable diagnostic message from the server.
    pub message: String,
    /// Whether retrying the identical request later may succeed.
    pub retryable: bool,
    /// Per-field validation messages keyed by bare field name.
    pub fields: BTreeMap<String, String>,
    /// Optional structured error details (e.g. `voice.takeover_required` occupant info).
    pub details: serde_json::Value,
    /// Server-requested retry delay parsed from `Retry-After` (HTTP 429/503).
    pub retry_after: Option<Duration>,
}

impl ProtocolError {
    /// Creates a minimal protocol error with no field or detail metadata.
    pub fn new(code: ErrorCode, message: impl Into<String>, retryable: bool) -> Self {
        Self {
            code,
            message: message.into(),
            retryable,
            fields: BTreeMap::new(),
            details: serde_json::Value::Null,
            retry_after: None,
        }
    }
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.message.is_empty() {
            write!(f, "{}", self.code)
        } else {
            write!(f, "{}: {}", self.code, self.message)
        }
    }
}

impl std::error::Error for ProtocolError {}
