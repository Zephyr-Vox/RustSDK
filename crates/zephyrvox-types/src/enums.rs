use std::{convert::Infallible, fmt, str::FromStr};

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

use crate::{RoleKey, Snowflake};

macro_rules! string_enum {
    (
        $(#[$meta:meta])*
        pub enum $name:ident {
            $(
                $(#[$vmeta:meta])*
                $variant:ident => $wire:literal $(| $alias:literal)*,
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
            /// Forward-compatible fallback for unrecognized server values.
            Unknown(String),
        }

        impl $name {
            /// Returns the canonical wire string representation.
            pub fn as_str(&self) -> &str {
                match self {
                    $(Self::$variant => $wire,)+
                    Self::Unknown(raw) => raw.as_str(),
                }
            }

            /// Parses a wire string, preserving unknown values losslessly.
            pub fn parse(value: &str) -> Self {
                match value {
                    $($wire $(| $alias)* => Self::$variant,)+
                    other => Self::Unknown(other.to_owned()),
                }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                self.as_str()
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
                match value.as_str() {
                    $($wire $(| $alias)* => Self::$variant,)+
                    _ => Self::Unknown(value),
                }
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(self.as_str())
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let raw = String::deserialize(deserializer)?;
                Ok(Self::from(raw))
            }
        }
    };
}

/// Unified resource scope used by events, RBAC, moderation, and permission queries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Scope {
    /// Server-wide scope.
    Server,
    /// Channel-group scope.
    Group {
        /// Target group ID.
        id: Snowflake,
    },
    /// Channel scope.
    Channel {
        /// Target channel ID.
        id: Snowflake,
    },
}

impl Scope {
    /// Returns the canonical scope key used by `SelfState::scoped_permissions`
    /// (`"server"`, `"group:<id>"`, `"channel:<id>"`).
    pub fn key(&self) -> String {
        match self {
            Self::Server => "server".to_owned(),
            Self::Group { id } => format!("group:{id}"),
            Self::Channel { id } => format!("channel:{id}"),
        }
    }

    /// Returns the wire `scope_type` query parameter string.
    pub const fn scope_type(&self) -> &'static str {
        match self {
            Self::Server => "server",
            Self::Group { .. } => "group",
            Self::Channel { .. } => "channel",
        }
    }

    /// Returns the optional scope resource ID.
    pub const fn id(&self) -> Option<Snowflake> {
        match self {
            Self::Server => None,
            Self::Group { id } | Self::Channel { id } => Some(*id),
        }
    }
}

string_enum! {
    /// User availability status.
    pub enum PresenceStatus {
        /// Actively online.
        Online => "online",
        /// Do not disturb.
        Dnd => "dnd",
        /// Away from keyboard.
        Afk => "afk",
        /// Connected but projected as offline to other users.
        Invisible => "invisible",
        /// Offline.
        Offline => "offline",
    }
}

string_enum! {
    /// Visibility of a user's presence activity.
    pub enum ActivityPrivacy {
        /// Visible to all authenticated users on the server.
        Public => "public",
        /// Visible only to the user themselves.
        Private => "private",
    }
}

string_enum! {
    /// Category of a user's presence activity.
    pub enum ActivityType {
        /// Playing an identified game.
        Playing => "playing",
        /// Listening to audio or music.
        Listening => "listening",
    }
}

string_enum! {
    /// Operating mode of a channel.
    pub enum ChannelMode {
        /// Text channel.
        Text => "text",
        /// Voice channel.
        Voice => "voice",
        /// Announcement channel.
        Announcement => "announcement",
    }
}

string_enum! {
    /// Resource visibility mode for groups and channels.
    pub enum Visibility {
        /// Visible to all authenticated users.
        Public => "public",
        /// Visible only to users granted explicit or role-based ACL access.
        Private => "private",
    }
}

string_enum! {
    /// Moderation mute media/message category.
    pub enum MuteKind {
        /// Text messaging mute.
        Text => "text",
        /// Microphone voice stream mute.
        Voice => "voice",
        /// Desktop audio stream mute.
        DesktopAudio => "desktop_audio",
    }
}

string_enum! {
    /// Public server registration policy advertised in [`crate::Metadata`].
    pub enum RegistrationMode {
        /// Anyone may register without an invite code.
        Open => "open",
        /// Registration requires a valid invite code.
        InviteOnly => "invite_only" | "invite",
        /// Registration is disabled.
        Closed => "closed",
    }
}

string_enum! {
    /// Server-estimated UDP voice congestion level.
    pub enum CongestionLevel {
        /// Healthy network conditions.
        Normal => "normal",
        /// Mild congestion detected.
        Mild => "mild",
        /// Severe congestion detected.
        Severe => "severe",
        /// Server or link overloaded.
        Overloaded => "overloaded",
    }
}

string_enum! {
    /// Canonical dot-separated RBAC permission capability.
    pub enum Permission {
        /// Wildcard granting every permission (server owner).
        All => "*",
        /// Manage server settings.
        ServerManage => "server.manage",
        /// Read server operational metrics.
        ServerMetrics => "server.metrics",
        /// Manage RBAC roles, bindings, and scope configs.
        RoleManage => "role.manage",
        /// Read user details and list accounts.
        UserRead => "user.read",
        /// Update other users' profiles or passwords.
        UserUpdate => "user.update",
        /// Delete user accounts.
        UserDelete => "user.delete",
        /// Kick or ban/unban users.
        UserKick => "user.kick",
        /// Create, list, and delete invite codes.
        InviteManage => "invite.manage",
        /// Create channel groups.
        GroupCreate => "group.create",
        /// Update, delete, and manage access for channel groups.
        GroupManage => "group.manage",
        /// Create permanent channels.
        ChannelCreate => "channel.create",
        /// Create temporary channels.
        ChannelCreateTemporary => "channel.create_temporary",
        /// Update or delete channels.
        ChannelManage => "channel.manage",
        /// Manage channel ACL entries.
        ChannelInvite => "channel.invite",
        /// Post in announcement channels.
        ChannelAnnounce => "channel.announce",
        /// Create, update, or remove moderation mutes.
        MemberMute => "member.mute",
    }
}

string_enum! {
    /// Terminal reason emitted by a server `auth.revoked` WebSocket frame.
    pub enum AuthRevokedReason {
        /// Session ended via logout.
        LoggedOut => "logged_out",
        /// Administrator kicked the user.
        Kicked => "kicked",
        /// Administrator banned the user.
        Banned => "banned",
        /// User changed their own password.
        PasswordChanged => "password_changed",
        /// Administrator reset the user's password.
        PasswordReset => "password_reset",
        /// Refresh token theft/reuse detected.
        RefreshReused => "refresh_reused",
        /// User account was deleted.
        AccountDeleted => "account_deleted",
    }
}

string_enum! {
    /// Cause of a `voice.authority.updated` state event.
    pub enum VoiceAuthorityReason {
        /// Joined a voice channel.
        Joined => "joined",
        /// Moved to another voice channel.
        ChannelMoved => "channel_moved",
        /// Re-attached a detached voice session to a reconnected WS.
        Attached => "attached",
        /// Voluntarily left the voice channel.
        Left => "left",
        /// Owning WS dropped abnormally; session entered detached grace.
        Detached => "detached",
        /// Detached voice session was not re-attached within the grace window.
        DetachTimeout => "detach_timeout",
        /// UDP session expired due to transport inactivity or TTL.
        UdpTimeout => "udp_timeout",
        /// Session was taken over or replaced by another join.
        SessionReplaced => "session_replaced",
        /// User was kicked.
        Kicked => "kicked",
        /// User was banned.
        Banned => "banned",
        /// Voice channel was deleted.
        ChannelDeleted => "channel_deleted",
        /// User lost access to the private voice channel.
        ChannelAccessLost => "channel_access_lost",
        /// User logged out.
        LoggedOut => "logged_out",
        /// Generic server-initiated revocation.
        Revoked => "revoked",
    }
}

string_enum! {
    /// Action taken by the server in response to a `voice.join` WS command.
    pub enum VoiceJoinAction {
        /// A new UDP voice session was created.
        Created => "created",
        /// An existing UDP voice session on the same channel was reused.
        Reused => "reused",
        /// The existing UDP voice session was moved to a new channel.
        Moved => "moved",
    }
}

/// ACL principal used identically for reading and writing group/channel access entries.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum AccessPrincipal {
    /// A specific user account.
    User(Snowflake),
    /// A role key.
    Role(RoleKey),
}

#[derive(Serialize)]
struct WireAccessPrincipalOut<'a> {
    principal_type: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    user_id: Option<Snowflake>,
    #[serde(skip_serializing_if = "Option::is_none")]
    role_key: Option<&'a RoleKey>,
}

#[derive(Deserialize)]
struct WireAccessPrincipalIn {
    principal_type: String,
    user_id: Option<Snowflake>,
    role_key: Option<RoleKey>,
}

impl Serialize for AccessPrincipal {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let wire = match self {
            Self::User(id) => WireAccessPrincipalOut {
                principal_type: "user",
                user_id: Some(*id),
                role_key: None,
            },
            Self::Role(key) => WireAccessPrincipalOut {
                principal_type: "role",
                user_id: None,
                role_key: Some(key),
            },
        };
        wire.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for AccessPrincipal {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = WireAccessPrincipalIn::deserialize(deserializer)?;
        match wire.principal_type.as_str() {
            "user" => wire
                .user_id
                .map(Self::User)
                .ok_or_else(|| de::Error::missing_field("user_id")),
            "role" => wire
                .role_key
                .map(Self::Role)
                .ok_or_else(|| de::Error::missing_field("role_key")),
            other => Err(de::Error::custom(format!(
                "unsupported access principal_type: {other}"
            ))),
        }
    }
}

/// One-byte revocation reason carried in a ZVX1 `0x05 REVOCATION` control datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VoiceRevocationReason {
    /// Voluntary leave (`1`).
    Left,
    /// Replaced by another join (`2`).
    Replaced,
    /// Kicked (`3`).
    Kicked,
    /// Banned (`4`).
    Banned,
    /// Transport TTL or detach grace expired (`5`).
    Expired,
    /// Channel deleted (`6`).
    ChannelDeleted,
    /// Channel access lost (`7`).
    AccessLost,
    /// Forward-compatible unknown reason byte.
    Unknown(u8),
}

impl VoiceRevocationReason {
    /// Decodes a one-byte ZVX1 revocation reason.
    pub const fn from_byte(value: u8) -> Self {
        match value {
            1 => Self::Left,
            2 => Self::Replaced,
            3 => Self::Kicked,
            4 => Self::Banned,
            5 => Self::Expired,
            6 => Self::ChannelDeleted,
            7 => Self::AccessLost,
            other => Self::Unknown(other),
        }
    }

    /// Encodes the one-byte ZVX1 wire value.
    pub const fn to_byte(self) -> u8 {
        match self {
            Self::Left => 1,
            Self::Replaced => 2,
            Self::Kicked => 3,
            Self::Banned => 4,
            Self::Expired => 5,
            Self::ChannelDeleted => 6,
            Self::AccessLost => 7,
            Self::Unknown(other) => other,
        }
    }
}

/// Lifecycle state of the realtime WebSocket control connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ConnectionStatus {
    /// Not connected and not attempting to reconnect (can call `connect()`).
    Disconnected,
    /// Dialing TCP/TLS and completing the WebSocket handshake.
    Connecting,
    /// Performing `sync.hello` / snapshot / replay handoff.
    Syncing,
    /// Fully synchronized and receiving live state events.
    Live,
    /// Waiting in backoff or redialing after a transient disconnect.
    Reconnecting,
    /// Permanently closed after a terminal failure or `shutdown()`.
    Closed,
}

/// Lifecycle state of a UDP ZVX1 voice transport session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VoiceStatus {
    /// Sending initial `PING` packets to trigger `PATH_CHALLENGE`.
    Connecting,
    /// Replied with `PATH_RESPONSE` and awaiting `PATH_CONFIRMED` or first s2c media.
    ValidatingPath,
    /// Bidirectional UDP path validated and carrying audio.
    Active,
    /// Rebinding local UDP socket and re-validating path after network change or silence.
    Migrating,
    /// Server explicitly revoked the UDP session.
    Revoked(VoiceRevocationReason),
    /// Initial UDP path validation timed out (e.g., firewall/NAT blackhole).
    Unreachable,
    /// Session cleanly stopped (`BYE` sent or handle shut down).
    Closed,
}
