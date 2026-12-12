use std::{
    borrow::Cow,
    collections::BTreeMap,
    convert::Infallible,
    fmt,
    str::FromStr,
    time::Duration,
};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

macro_rules! define_error_codes {
    (
        $(#[$meta:meta])*
        pub enum $name:ident {
            $(
                $(#[$vmeta:meta])*
                $variant:ident => $wire:literal,
            )+
        }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum $name {
            $(
                $(#[$vmeta])*
                $variant,
            )+
            /// Forward-compatible fallback for unrecognized server error codes.
            ///
            /// For dotted codes (`"<domain>.<reason>"`), `domain` and `reason`
            /// hold the split halves; for dot-less codes, `domain` is empty so
            /// display and serialization round-trip losslessly.
            Unknown {
                /// Leading domain segment before `.` (empty when the wire code had no `.`).
                domain: String,
                /// Trailing reason segment after `.` (or the complete wire code if dot-less).
                reason: String,
            },
        }

        impl $name {
            /// Parses a `<domain>.<reason>` wire string, preserving unknown codes losslessly.
            pub fn parse(raw: &str) -> Self {
                match raw {
                    $($wire => Self::$variant,)+
                    other => match other.split_once('.') {
                        Some((domain, reason)) => Self::Unknown {
                            domain: domain.to_owned(),
                            reason: reason.to_owned(),
                        },
                        None => Self::Unknown {
                            domain: String::new(),
                            reason: other.to_owned(),
                        },
                    },
                }
            }

            /// Returns the canonical wire string representation.
            pub fn as_str(&self) -> Cow<'_, str> {
                match self {
                    $(Self::$variant => Cow::Borrowed($wire),)+
                    Self::Unknown { domain, reason } if domain.is_empty() => {
                        Cow::Borrowed(reason.as_str())
                    }
                    Self::Unknown { domain, reason } => Cow::Owned(format!("{domain}.{reason}")),
                }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                match self {
                    $(Self::$variant => f.write_str($wire),)+
                    Self::Unknown { domain, reason } if domain.is_empty() => f.write_str(reason),
                    Self::Unknown { domain, reason } => write!(f, "{domain}.{reason}"),
                }
            }
        }

        impl FromStr for $name {
            type Err = Infallible;

            fn from_str(value: &str) -> Result<Self, Self::Err> {
                Ok(Self::parse(value))
            }
        }

        impl From<&str> for $name {
            fn from(value: &str) -> Self {
                Self::parse(value)
            }
        }

        impl From<String> for $name {
            fn from(value: String) -> Self {
                Self::parse(&value)
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.collect_str(self)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let raw = String::deserialize(deserializer)?;
                Ok(Self::parse(&raw))
            }
        }
    };
}

define_error_codes! {
    /// Global Protocol v1 semantic error code (`<domain>.<reason>`).
    ///
    /// Replaces legacy per-endpoint numeric error codes so UI clients can match
    /// variants exhaustively for localized messages and recovery flows.
    pub enum ErrorCode {
        /// Request query/body validation failed (`request.invalid_parameters`).
        RequestInvalidParameters => "request.invalid_parameters",
        /// Malformed JSON or framing (`request.malformed`).
        RequestMalformed => "request.malformed",
        /// Requested resource or route was not found (`request.not_found`).
        RequestNotFound => "request.not_found",
        /// HTTP method not allowed (`request.method_not_allowed`).
        RequestMethodNotAllowed => "request.method_not_allowed",
        /// Request payload exceeded server limit (`request.payload_too_large`).
        RequestPayloadTooLarge => "request.payload_too_large",
        /// Unsupported `Content-Type` (`request.unsupported_media_type`).
        RequestUnsupportedMediaType => "request.unsupported_media_type",
        /// Missing required `If-Match` precondition header (`request.precondition_required`).
        RequestPreconditionRequired => "request.precondition_required",
        /// Supplied `If-Match` ETag did not match current server state (`request.precondition_failed`).
        RequestPreconditionFailed => "request.precondition_failed",
        /// Same `Idempotency-Key` reused with a different request payload (`request.idempotency_mismatch`).
        RequestIdempotencyMismatch => "request.idempotency_mismatch",

        /// Caller exceeded rate limit (`server.rate_limited`).
        ServerRateLimited => "server.rate_limited",
        /// Server temporarily unavailable or shutting down (`server.unavailable`).
        ServerUnavailable => "server.unavailable",
        /// Server is overloaded; retry later (`server.overloaded`).
        ServerOverloaded => "server.overloaded",
        /// Unexpected internal server failure (`server.internal_error`).
        ServerInternalError => "server.internal_error",

        /// Missing or invalid authentication credentials (`auth.unauthorized`).
        AuthUnauthorized => "auth.unauthorized",
        /// Access token expired (`auth.token_expired`).
        AuthTokenExpired => "auth.token_expired",
        /// Wrong username or password (`auth.invalid_credentials`).
        AuthInvalidCredentials => "auth.invalid_credentials",
        /// Refresh token invalid, revoked, or expired (`auth.refresh_invalid`).
        AuthRefreshInvalid => "auth.refresh_invalid",
        /// Rotated refresh token reused outside grace window; session revoked (`auth.refresh_reused`).
        AuthRefreshReused => "auth.refresh_reused",
        /// Account is banned (`auth.account_banned`).
        AuthAccountBanned => "auth.account_banned",
        /// Username already registered (`auth.username_taken`).
        AuthUsernameTaken => "auth.username_taken",
        /// Invite code invalid or exhausted (`auth.invite_invalid`).
        AuthInviteInvalid => "auth.invite_invalid",
        /// Invite record not found (`auth.invite_not_found`).
        AuthInviteNotFound => "auth.invite_not_found",
        /// Invite code expired (`auth.invite_expired`).
        AuthInviteExpired => "auth.invite_expired",
        /// First-owner activation code invalid (`auth.activation_invalid`).
        AuthActivationInvalid => "auth.activation_invalid",
        /// Server already activated (`auth.owner_already_exists`).
        AuthOwnerAlreadyExists => "auth.owner_already_exists",
        /// Registration is closed on this server (`auth.registration_disabled`).
        AuthRegistrationDisabled => "auth.registration_disabled",
        /// Password did not satisfy policy (`auth.invalid_password`).
        AuthInvalidPassword => "auth.invalid_password",

        /// Target user not found (`user.not_found`).
        UserNotFound => "user.not_found",
        /// Self-targeted administrative action forbidden (`user.self_action`).
        UserSelfAction => "user.self_action",
        /// Avatar image exceeds configured size limit (`user.avatar_too_large`).
        UserAvatarTooLarge => "user.avatar_too_large",

        /// Caller lacks required RBAC permission (`rbac.forbidden`).
        RbacForbidden => "rbac.forbidden",
        /// Target user outranks or equals caller (`rbac.protected_target`).
        RbacProtectedTarget => "rbac.protected_target",
        /// Cannot remove or demote the last remaining server owner (`rbac.last_owner_protected`).
        RbacLastOwnerProtected => "rbac.last_owner_protected",
        /// Built-in or immutable role cannot be modified/deleted (`rbac.role_protected`).
        RbacRoleProtected => "rbac.role_protected",
        /// Role is still referenced by bindings or ACLs (`rbac.role_in_use`).
        RbacRoleInUse => "rbac.role_in_use",
        /// Role key not found (`rbac.role_not_found`).
        RbacRoleNotFound => "rbac.role_not_found",
        /// Role key already exists (`rbac.role_already_exists`).
        RbacRoleAlreadyExists => "rbac.role_already_exists",
        /// Role binding not found (`rbac.binding_not_found`).
        RbacBindingNotFound => "rbac.binding_not_found",

        /// Channel group not found (`group.not_found`).
        GroupNotFound => "group.not_found",
        /// Cannot delete a group that still contains channels (`group.not_empty`).
        GroupNotEmpty => "group.not_empty",
        /// Maximum group count reached (`group.limit_reached`).
        GroupLimitReached => "group.limit_reached",

        /// Channel not found or hidden (`channel.not_found`).
        ChannelNotFound => "channel.not_found",
        /// Voice channel has reached participant capacity (`channel.full`).
        ChannelFull => "channel.full",
        /// Channel does not support voice (`channel.not_voice`).
        ChannelNotVoice => "channel.not_voice",
        /// Private parent group must also be granted (`channel.private_parent_required`).
        ChannelPrivateParentRequired => "channel.private_parent_required",
        /// Maximum channel count reached (`channel.limit_reached`).
        ChannelLimitReached => "channel.limit_reached",

        /// Mute record not found (`moderation.mute_not_found`).
        ModerationMuteNotFound => "moderation.mute_not_found",
        /// Conflicting active mute already exists (`moderation.mute_conflict`).
        ModerationMuteConflict => "moderation.mute_conflict",
        /// Active mute limit reached (`moderation.limit_reached`).
        ModerationMuteLimitReached => "moderation.limit_reached",

        /// Command rejected because WS sync has not reached `Live` (`sync.incomplete`).
        SyncIncomplete => "sync.incomplete",
        /// Too many concurrent in-flight WS commands (`sync.too_many_inflight`).
        SyncTooManyInflight => "sync.too_many_inflight",

        /// Voice control plane unavailable (`voice.control_unavailable`).
        VoiceControlUnavailable => "voice.control_unavailable",
        /// User is already in voice on another device; retry with `force_new: true` (`voice.takeover_required`).
        VoiceTakeoverRequired => "voice.takeover_required",
        /// Voice session ID does not match current authority (`voice.session_stale`).
        VoiceSessionStale => "voice.session_stale",
        /// Detached voice grace window expired (`voice.session_expired`).
        VoiceSessionExpired => "voice.session_expired",
        /// Voice session was revoked (`voice.session_revoked`).
        VoiceSessionRevoked => "voice.session_revoked",
        /// Caller is not currently in any voice channel (`voice.not_in_channel`).
        VoiceNotInChannel => "voice.not_in_channel",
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
