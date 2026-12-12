use std::{collections::BTreeMap, sync::Arc};

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

use crate::{
    ActivityPrivacy, ChannelMode, CommandId, ControlConnectionId, Cursor, EntityVersion, Etag,
    Geid, ModerationEpoch, MuteKind, Permission, PresenceStatus, RoleKey, Scope, ServerInfo,
    Snowflake, StateVersion, StreamEpoch, Visibility, VoiceAuthorityGeneration,
    VoiceAuthorityReason, VoiceSessionId,
};

/// Optional user activity attached to [`Presence`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresenceActivity {
    /// Display name of the activity.
    pub name: String,
    /// Activity visibility (`public` or `private`).
    pub privacy: ActivityPrivacy,
}

/// User availability and optional activity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Presence {
    /// Availability status.
    pub status: PresenceStatus,
    /// Optional activity (serialized as `null` when absent).
    pub activity: Option<PresenceActivity>,
}

impl Presence {
    /// Creates an `online` presence without activity.
    pub fn online() -> Self {
        Self {
            status: PresenceStatus::Online,
            activity: None,
        }
    }

    /// Creates a `dnd` (do-not-disturb) presence without activity.
    pub fn dnd() -> Self {
        Self {
            status: PresenceStatus::Dnd,
            activity: None,
        }
    }

    /// Creates an `afk` presence without activity.
    pub fn afk() -> Self {
        Self {
            status: PresenceStatus::Afk,
            activity: None,
        }
    }

    /// Creates an `invisible` presence without activity.
    pub fn invisible() -> Self {
        Self {
            status: PresenceStatus::Invisible,
            activity: None,
        }
    }

    /// Attaches an activity to this presence.
    pub fn with_activity(mut self, name: impl Into<String>, privacy: ActivityPrivacy) -> Self {
        self.activity = Some(PresenceActivity {
            name: name.into(),
            privacy,
        });
        self
    }
}

/// Privacy-projected user profile and live presence stored in `ClientState::users`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserPresence {
    /// User's Snowflake ID.
    pub id: Snowflake,
    /// User's display nickname.
    pub nickname: String,
    /// Optional bare avatar filename (`<avatar_base_path>/<avatar>`).
    pub avatar: Option<String>,
    /// Current presence projection.
    pub presence: Presence,
}

/// RBAC role definition shared by snapshots, state events, and HTTP RBAC endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Role {
    /// Unique role key.
    pub key: RoleKey,
    /// Human-readable role name.
    pub display_name: String,
    /// Role hierarchy rank (higher outranks lower).
    pub rank: i64,
    /// Whether this role is built-in (`owner`, `admin`, `member`).
    pub builtin: bool,
    /// Whether this role is immutable (present on RBAC REST responses; defaults to `false` in snapshots).
    #[serde(default)]
    pub immutable: bool,
    /// Creation timestamp in Unix milliseconds (present on RBAC REST responses).
    #[serde(default)]
    pub created_at: Option<i64>,
    /// Last update timestamp in Unix milliseconds (present on RBAC REST responses).
    #[serde(default)]
    pub updated_at: Option<i64>,
    /// Monotonic entity version.
    pub version: EntityVersion,
    /// Strong entity tag for `If-Match`.
    pub etag: Etag,
}

/// Channel group visible to the authenticated user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Group {
    /// Group Snowflake ID.
    pub id: Snowflake,
    /// Display name.
    pub name: String,
    /// Sort position.
    pub position: i64,
    /// Group visibility (`public` or `private`).
    pub visibility: Visibility,
    /// Monotonic entity version.
    pub version: EntityVersion,
    /// Strong entity tag for `If-Match`.
    pub etag: Etag,
}

/// Channel visible to the authenticated user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Channel {
    /// Channel Snowflake ID.
    pub id: Snowflake,
    /// Optional parent group ID (`None` for top-level channels).
    pub group_id: Option<Snowflake>,
    /// Display name.
    pub name: String,
    /// Operating mode (`text`, `voice`, `announcement`).
    pub mode: ChannelMode,
    /// Whether the channel is temporary and auto-deleted when empty.
    pub temporary: bool,
    /// Channel visibility (`public` or `private`).
    pub visibility: Visibility,
    /// Maximum voice participants (`0` = unlimited).
    pub capacity: i64,
    /// Sort position.
    pub position: i64,
    /// Whether pinned to top of its group/list.
    pub pinned: bool,
    /// Monotonic entity version.
    pub version: EntityVersion,
    /// Strong entity tag for `If-Match`.
    pub etag: Etag,
}

/// Runtime membership of one user inside a voice channel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VoiceMembership {
    /// Participating user ID.
    pub user_id: Snowflake,
    /// Voice channel ID.
    pub channel_id: Snowflake,
    /// Join timestamp in Unix milliseconds.
    pub joined_at: i64,
}

/// Active moderation mute affecting the authenticated user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveMute {
    /// Mute Snowflake ID.
    pub id: Snowflake,
    /// Scope where the mute applies.
    pub scope: Scope,
    /// Muted category (`text`, `voice`, `desktop_audio`).
    pub kind: MuteKind,
    /// Reason text.
    pub reason: String,
    /// Optional expiry timestamp in Unix milliseconds.
    pub expires_at: Option<i64>,
}

/// Attachment state of the authenticated user's active voice authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VoiceAuthorityState {
    /// Bound to an active WebSocket control connection.
    Attached {
        /// Owning control connection ID.
        control_connection_id: ControlConnectionId,
    },
    /// Temporarily detached during an abnormal WS disconnect grace window.
    Detached {
        /// Unix millisecond deadline when the detached session will expire.
        detach_expires_at: i64,
    },
}

/// Authenticated user's authoritative voice session tuple.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VoiceAuthority {
    /// Voice channel ID.
    pub channel_id: Snowflake,
    /// UDP voice session ID.
    pub voice_session_id: VoiceSessionId,
    /// Monotonic authority generation counter.
    pub voice_authority_generation: VoiceAuthorityGeneration,
    /// Owning device identifier.
    pub device_id: String,
    /// Attached vs detached state.
    pub state: VoiceAuthorityState,
}

impl VoiceAuthority {
    /// Returns the owning control connection ID if currently attached.
    pub const fn control_connection_id(&self) -> Option<ControlConnectionId> {
        match self.state {
            VoiceAuthorityState::Attached {
                control_connection_id,
            } => Some(control_connection_id),
            VoiceAuthorityState::Detached { .. } => None,
        }
    }

    /// Reports whether the authority is currently in the detached grace state.
    pub const fn is_detached(&self) -> bool {
        matches!(self.state, VoiceAuthorityState::Detached { .. })
    }
}

#[derive(Serialize, Deserialize)]
struct WireVoiceAuthority {
    channel_id: Snowflake,
    voice_session_id: VoiceSessionId,
    voice_authority_generation: VoiceAuthorityGeneration,
    device_id: String,
    state: String,
    control_connection_id: Option<ControlConnectionId>,
    detach_expires_at: Option<i64>,
}

impl Serialize for VoiceAuthority {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let (state, control_connection_id, detach_expires_at) = match self.state {
            VoiceAuthorityState::Attached {
                control_connection_id,
            } => ("attached".to_owned(), Some(control_connection_id), None),
            VoiceAuthorityState::Detached { detach_expires_at } => {
                ("detached".to_owned(), None, Some(detach_expires_at))
            }
        };
        WireVoiceAuthority {
            channel_id: self.channel_id,
            voice_session_id: self.voice_session_id,
            voice_authority_generation: self.voice_authority_generation,
            device_id: self.device_id.clone(),
            state,
            control_connection_id,
            detach_expires_at,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for VoiceAuthority {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = WireVoiceAuthority::deserialize(deserializer)?;
        let state = match wire.state.as_str() {
            "attached" => VoiceAuthorityState::Attached {
                control_connection_id: wire
                    .control_connection_id
                    .ok_or_else(|| de::Error::missing_field("control_connection_id"))?,
            },
            "detached" => VoiceAuthorityState::Detached {
                detach_expires_at: wire
                    .detach_expires_at
                    .ok_or_else(|| de::Error::missing_field("detach_expires_at"))?,
            },
            other => {
                return Err(de::Error::custom(format!(
                    "unsupported voice_authority state: {other}"
                )));
            }
        };
        Ok(Self {
            channel_id: wire.channel_id,
            voice_session_id: wire.voice_session_id,
            voice_authority_generation: wire.voice_authority_generation,
            device_id: wire.device_id,
            state,
        })
    }
}

/// Authenticated user's single-source-of-truth authority projection.
///
/// Profile and presence fields (`nickname`, `avatar`, `presence`) live solely in
/// `ClientState::users[self_state.user_id]` (accessible via [`ClientState::self_user`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfState {
    /// Authenticated user's Snowflake ID.
    pub user_id: Snowflake,
    /// Immutable/login username.
    pub username: String,
    /// Server-level role keys bound to the user.
    #[serde(default)]
    pub server_role_keys: Vec<RoleKey>,
    /// Effective permissions at server scope.
    #[serde(default)]
    pub server_permissions: Vec<Permission>,
    /// Sparse per-scope effective permission overrides keyed by `"group:<id>"` or `"channel:<id>"`.
    #[serde(default)]
    pub scoped_permissions: BTreeMap<String, Vec<Permission>>,
    /// Active moderation mutes affecting the user.
    #[serde(default)]
    pub active_mutes: Vec<ActiveMute>,
    /// Current voice authority tuple, if in a voice channel.
    pub voice_authority: Option<VoiceAuthority>,
}

/// Raw snapshot state payload inside [`StateSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotState {
    /// Server identity.
    pub server: ServerInfo,
    /// Authenticated user's authority projection.
    pub self_state: SelfState,
    /// All visible users and their presence projections.
    pub users: Vec<UserPresence>,
    /// All role definitions.
    pub roles: Vec<Role>,
    /// All visible channel groups.
    pub groups: Vec<Group>,
    /// All visible channels.
    pub channels: Vec<Channel>,
    /// All visible voice memberships.
    pub voice_memberships: Vec<VoiceMembership>,
}

/// Wire layout helper because `self` is a Rust keyword.
#[derive(Serialize, Deserialize)]
struct WireSnapshotState {
    server: ServerInfo,
    #[serde(rename = "self")]
    self_state: SelfState,
    users: Vec<UserPresence>,
    roles: Vec<Role>,
    groups: Vec<Group>,
    channels: Vec<Channel>,
    voice_memberships: Vec<VoiceMembership>,
}

/// Complete replace-style snapshot returned by `GET /api/v1/state/snapshot`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateSnapshot {
    /// Authenticated opaque cursor at this snapshot boundary.
    pub cursor: Cursor,
    /// Process stream epoch.
    pub stream_epoch: StreamEpoch,
    /// Highest applied GEID reflected by this snapshot.
    pub geid: Geid,
    /// Monotonic state projection version.
    pub state_version: StateVersion,
    /// Full authoritative state projection.
    pub state: SnapshotState,
}

#[derive(Serialize, Deserialize)]
struct WireStateSnapshot {
    cursor: Cursor,
    stream_epoch: StreamEpoch,
    geid: Geid,
    state_version: StateVersion,
    state: WireSnapshotState,
}

impl Serialize for StateSnapshot {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        WireStateSnapshot {
            cursor: self.cursor.clone(),
            stream_epoch: self.stream_epoch,
            geid: self.geid,
            state_version: self.state_version,
            state: WireSnapshotState {
                server: self.state.server.clone(),
                self_state: self.state.self_state.clone(),
                users: self.state.users.clone(),
                roles: self.state.roles.clone(),
                groups: self.state.groups.clone(),
                channels: self.state.channels.clone(),
                voice_memberships: self.state.voice_memberships.clone(),
            },
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for StateSnapshot {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = WireStateSnapshot::deserialize(deserializer)?;
        Ok(Self {
            cursor: wire.cursor,
            stream_epoch: wire.stream_epoch,
            geid: wire.geid,
            state_version: wire.state_version,
            state: SnapshotState {
                server: wire.state.server,
                self_state: wire.state.self_state,
                users: wire.state.users,
                roles: wire.state.roles,
                groups: wire.state.groups,
                channels: wire.state.channels,
                voice_memberships: wire.state.voice_memberships,
            },
        })
    }
}

// ---------------------------------------------------------------------------
// Strongly typed StateEvent & StateEventKind
// ---------------------------------------------------------------------------

/// One ordered Protocol v1 state event delivered via live `state.event` or `sync.replay`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateEvent {
    /// Globally ordered event identifier.
    pub geid: Geid,
    /// Opaque cursor (present on live `state.event`, omitted on `sync.replay` items).
    pub cursor: Option<Cursor>,
    /// Scope affected by this event.
    pub scope: Scope,
    /// Command ID that caused this event, if triggered by a sequenced command.
    pub causation_id: Option<CommandId>,
    /// Server Unix millisecond timestamp.
    pub server_time: i64,
    /// Strongly typed parsed event payload.
    pub kind: StateEventKind,
}

impl StateEvent {
    /// Returns the wire `event_type` string for this event.
    pub fn event_type(&self) -> &str {
        self.kind.event_type()
    }
}

/// Strongly typed payload for every Protocol v1 state event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StateEventKind {
    /// A new channel group was created (`group.created`).
    GroupCreated(Group),
    /// A channel group was updated (`group.updated`).
    GroupUpdated(Group),
    /// A channel group was deleted (`group.deleted`).
    GroupDeleted {
        /// Deleted group ID.
        id: Snowflake,
        /// Final entity version.
        version: EntityVersion,
    },
    /// A group's ACL entries changed (`group.access.updated`).
    GroupAccessUpdated {
        /// Affected group ID.
        group_id: Snowflake,
        /// Updated group version.
        version: EntityVersion,
    },
    /// A new channel was created (`channel.created`).
    ChannelCreated(Channel),
    /// A channel was updated (`channel.updated`).
    ChannelUpdated(Channel),
    /// A channel was deleted (`channel.deleted`).
    ChannelDeleted {
        /// Deleted channel ID.
        id: Snowflake,
        /// Final entity version.
        version: EntityVersion,
    },
    /// A channel's ACL entries changed (`channel.access.updated`).
    ChannelAccessUpdated {
        /// Affected channel ID.
        channel_id: Snowflake,
        /// Updated channel version.
        version: EntityVersion,
    },
    /// A new RBAC role was created (`rbac.role.created`).
    RoleCreated(Role),
    /// An RBAC role was updated (`rbac.role.updated`).
    RoleUpdated(Role),
    /// An RBAC role was deleted (`rbac.role.deleted`).
    RoleDeleted {
        /// Deleted role key.
        key: RoleKey,
    },
    /// RBAC role bindings changed at a scope (`rbac.binding.updated`).
    RbacBindingUpdated {
        /// Affected scope.
        scope: Scope,
        /// State version at which the change committed.
        entity_version: StateVersion,
    },
    /// RBAC permission configuration changed at a scope (`rbac.config.updated`).
    RbacConfigUpdated {
        /// Affected scope.
        scope: Scope,
        /// State version at which the change committed.
        entity_version: StateVersion,
    },
    /// Server ownership transferred (`owner.transferred`).
    OwnerTransferred {
        /// Former owner user ID.
        previous_owner_id: Snowflake,
        /// New owner user ID.
        new_owner_id: Snowflake,
    },
    /// A new user registered or activated (`user.created`).
    UserCreated(UserPresence),
    /// A user's profile changed (`user.updated`).
    UserUpdated(UserPresence),
    /// A user account was deleted (`user.deleted`).
    UserDeleted {
        /// Deleted user ID.
        id: Snowflake,
    },
    /// A user's presence changed (`presence.updated`).
    PresenceUpdated(UserPresence),
    /// Authenticated user's own authority projection changed (`self.updated`).
    SelfUpdated(SelfState),
    /// A user joined a voice channel (`channel.member.joined`).
    ChannelMemberJoined(VoiceMembership),
    /// A user left a voice channel (`channel.member.left`).
    ChannelMemberLeft {
        /// Departing user ID.
        user_id: Snowflake,
        /// Departed channel ID.
        channel_id: Snowflake,
    },
    /// Authenticated user's voice authority changed (`voice.authority.updated`).
    VoiceAuthorityUpdated {
        /// New authority tuple, or `None` if cleared/revoked.
        authority: Option<VoiceAuthority>,
        /// Previous voice session ID, if transitioning from one.
        previous_voice_session_id: Option<VoiceSessionId>,
        /// Semantic reason for the authority transition.
        reason: VoiceAuthorityReason,
    },
    /// Moderation mutes were created or updated (`moderation.mute.updated`).
    ModerationMuteUpdated {
        /// Affected scope.
        scope: Scope,
        /// New server moderation invalidation epoch.
        moderation_epoch: ModerationEpoch,
    },
    /// Moderation mutes were removed (`moderation.mute.removed`).
    ModerationMuteRemoved {
        /// Affected scope.
        scope: Scope,
        /// New server moderation invalidation epoch.
        moderation_epoch: ModerationEpoch,
    },
    /// Server identity info changed (`server.updated`).
    ServerUpdated(ServerInfo),
    /// Forward-compatible fallback for unrecognized future event types.
    Unknown {
        /// Raw wire event type string.
        event_type: String,
        /// Raw JSON payload.
        payload: serde_json::Value,
    },
}

impl StateEventKind {
    /// Returns the wire `event_type` name.
    pub fn event_type(&self) -> &str {
        match self {
            Self::GroupCreated(_) => "group.created",
            Self::GroupUpdated(_) => "group.updated",
            Self::GroupDeleted { .. } => "group.deleted",
            Self::GroupAccessUpdated { .. } => "group.access.updated",
            Self::ChannelCreated(_) => "channel.created",
            Self::ChannelUpdated(_) => "channel.updated",
            Self::ChannelDeleted { .. } => "channel.deleted",
            Self::ChannelAccessUpdated { .. } => "channel.access.updated",
            Self::RoleCreated(_) => "rbac.role.created",
            Self::RoleUpdated(_) => "rbac.role.updated",
            Self::RoleDeleted { .. } => "rbac.role.deleted",
            Self::RbacBindingUpdated { .. } => "rbac.binding.updated",
            Self::RbacConfigUpdated { .. } => "rbac.config.updated",
            Self::OwnerTransferred { .. } => "owner.transferred",
            Self::UserCreated(_) => "user.created",
            Self::UserUpdated(_) => "user.updated",
            Self::UserDeleted { .. } => "user.deleted",
            Self::PresenceUpdated(_) => "presence.updated",
            Self::SelfUpdated(_) => "self.updated",
            Self::ChannelMemberJoined(_) => "channel.member.joined",
            Self::ChannelMemberLeft { .. } => "channel.member.left",
            Self::VoiceAuthorityUpdated { .. } => "voice.authority.updated",
            Self::ModerationMuteUpdated { .. } => "moderation.mute.updated",
            Self::ModerationMuteRemoved { .. } => "moderation.mute.removed",
            Self::ServerUpdated(_) => "server.updated",
            Self::Unknown { event_type, .. } => event_type.as_str(),
        }
    }
}

#[derive(Deserialize)]
struct WireStateEvent {
    geid: Geid,
    #[serde(default)]
    cursor: Option<Cursor>,
    scope: Scope,
    event_type: String,
    #[serde(default)]
    causation_id: Option<CommandId>,
    server_time: i64,
    payload: serde_json::Value,
}

#[derive(Serialize)]
struct WireStateEventOut<'a> {
    geid: Geid,
    #[serde(skip_serializing_if = "Option::is_none")]
    cursor: Option<&'a Cursor>,
    scope: Scope,
    event_type: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    causation_id: Option<CommandId>,
    server_time: i64,
    payload: serde_json::Value,
}

impl<'de> Deserialize<'de> for StateEvent {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = WireStateEvent::deserialize(deserializer)?;
        let kind = parse_event_kind(&wire.event_type, wire.payload).map_err(de::Error::custom)?;
        Ok(Self {
            geid: wire.geid,
            cursor: wire.cursor,
            scope: wire.scope,
            causation_id: wire.causation_id,
            server_time: wire.server_time,
            kind,
        })
    }
}

impl Serialize for StateEvent {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let payload = serialize_event_kind(&self.kind).map_err(serde::ser::Error::custom)?;
        WireStateEventOut {
            geid: self.geid,
            cursor: self.cursor.as_ref(),
            scope: self.scope,
            event_type: self.event_type(),
            causation_id: self.causation_id,
            server_time: self.server_time,
            payload,
        }
        .serialize(serializer)
    }
}

fn parse_event_kind(
    event_type: &str,
    payload: serde_json::Value,
) -> Result<StateEventKind, serde_json::Error> {
    match event_type {
        "group.created" => Ok(StateEventKind::GroupCreated(serde_json::from_value(
            payload,
        )?)),
        "group.updated" => Ok(StateEventKind::GroupUpdated(serde_json::from_value(
            payload,
        )?)),
        "group.deleted" => {
            #[derive(Deserialize)]
            struct Payload {
                id: Snowflake,
                #[serde(default)]
                version: EntityVersion,
            }
            let p: Payload = serde_json::from_value(payload)?;
            Ok(StateEventKind::GroupDeleted {
                id: p.id,
                version: p.version,
            })
        }
        "group.access.updated" => {
            #[derive(Deserialize)]
            struct Payload {
                group_id: Snowflake,
                version: EntityVersion,
            }
            let p: Payload = serde_json::from_value(payload)?;
            Ok(StateEventKind::GroupAccessUpdated {
                group_id: p.group_id,
                version: p.version,
            })
        }
        "channel.created" => Ok(StateEventKind::ChannelCreated(serde_json::from_value(
            payload,
        )?)),
        "channel.updated" => Ok(StateEventKind::ChannelUpdated(serde_json::from_value(
            payload,
        )?)),
        "channel.deleted" => {
            #[derive(Deserialize)]
            struct Payload {
                id: Snowflake,
                #[serde(default)]
                version: EntityVersion,
            }
            let p: Payload = serde_json::from_value(payload)?;
            Ok(StateEventKind::ChannelDeleted {
                id: p.id,
                version: p.version,
            })
        }
        "channel.access.updated" => {
            #[derive(Deserialize)]
            struct Payload {
                channel_id: Snowflake,
                version: EntityVersion,
            }
            let p: Payload = serde_json::from_value(payload)?;
            Ok(StateEventKind::ChannelAccessUpdated {
                channel_id: p.channel_id,
                version: p.version,
            })
        }
        "rbac.role.created" => Ok(StateEventKind::RoleCreated(serde_json::from_value(
            payload,
        )?)),
        "rbac.role.updated" => Ok(StateEventKind::RoleUpdated(serde_json::from_value(
            payload,
        )?)),
        "rbac.role.deleted" => {
            #[derive(Deserialize)]
            struct Payload {
                key: RoleKey,
            }
            let p: Payload = serde_json::from_value(payload)?;
            Ok(StateEventKind::RoleDeleted { key: p.key })
        }
        "rbac.binding.updated" => {
            #[derive(Deserialize)]
            struct Payload {
                scope: Scope,
                entity_version: StateVersion,
            }
            let p: Payload = serde_json::from_value(payload)?;
            Ok(StateEventKind::RbacBindingUpdated {
                scope: p.scope,
                entity_version: p.entity_version,
            })
        }
        "rbac.config.updated" => {
            #[derive(Deserialize)]
            struct Payload {
                scope: Scope,
                entity_version: StateVersion,
            }
            let p: Payload = serde_json::from_value(payload)?;
            Ok(StateEventKind::RbacConfigUpdated {
                scope: p.scope,
                entity_version: p.entity_version,
            })
        }
        "owner.transferred" => {
            #[derive(Deserialize)]
            struct Payload {
                previous_owner_id: Snowflake,
                new_owner_id: Snowflake,
            }
            let p: Payload = serde_json::from_value(payload)?;
            Ok(StateEventKind::OwnerTransferred {
                previous_owner_id: p.previous_owner_id,
                new_owner_id: p.new_owner_id,
            })
        }
        "user.created" => {
            #[derive(Deserialize)]
            struct Payload {
                user: UserPresence,
            }
            let p: Payload = serde_json::from_value(payload)?;
            Ok(StateEventKind::UserCreated(p.user))
        }
        "user.updated" => {
            #[derive(Deserialize)]
            struct Payload {
                user: UserPresence,
            }
            let p: Payload = serde_json::from_value(payload)?;
            Ok(StateEventKind::UserUpdated(p.user))
        }
        "user.deleted" => {
            #[derive(Deserialize)]
            struct Payload {
                id: Snowflake,
            }
            let p: Payload = serde_json::from_value(payload)?;
            Ok(StateEventKind::UserDeleted { id: p.id })
        }
        "presence.updated" => {
            #[derive(Deserialize)]
            struct Payload {
                user: UserPresence,
            }
            let p: Payload = serde_json::from_value(payload)?;
            Ok(StateEventKind::PresenceUpdated(p.user))
        }
        "self.updated" => {
            #[derive(Deserialize)]
            struct Payload {
                #[serde(rename = "self")]
                self_state: SelfState,
            }
            let p: Payload = serde_json::from_value(payload)?;
            Ok(StateEventKind::SelfUpdated(p.self_state))
        }
        "channel.member.joined" => {
            #[derive(Deserialize)]
            struct Payload {
                membership: VoiceMembership,
            }
            let p: Payload = serde_json::from_value(payload)?;
            Ok(StateEventKind::ChannelMemberJoined(p.membership))
        }
        "channel.member.left" => {
            #[derive(Deserialize)]
            struct Payload {
                user_id: Snowflake,
                channel_id: Snowflake,
            }
            let p: Payload = serde_json::from_value(payload)?;
            Ok(StateEventKind::ChannelMemberLeft {
                user_id: p.user_id,
                channel_id: p.channel_id,
            })
        }
        "voice.authority.updated" => {
            #[derive(Deserialize)]
            struct Payload {
                authority: Option<VoiceAuthority>,
                #[serde(default)]
                previous_voice_session_id: Option<VoiceSessionId>,
                reason: VoiceAuthorityReason,
            }
            let p: Payload = serde_json::from_value(payload)?;
            Ok(StateEventKind::VoiceAuthorityUpdated {
                authority: p.authority,
                previous_voice_session_id: p.previous_voice_session_id,
                reason: p.reason,
            })
        }
        "moderation.mute.updated" => {
            #[derive(Deserialize)]
            struct Payload {
                scope: Scope,
                moderation_epoch: ModerationEpoch,
            }
            let p: Payload = serde_json::from_value(payload)?;
            Ok(StateEventKind::ModerationMuteUpdated {
                scope: p.scope,
                moderation_epoch: p.moderation_epoch,
            })
        }
        "moderation.mute.removed" => {
            #[derive(Deserialize)]
            struct Payload {
                scope: Scope,
                moderation_epoch: ModerationEpoch,
            }
            let p: Payload = serde_json::from_value(payload)?;
            Ok(StateEventKind::ModerationMuteRemoved {
                scope: p.scope,
                moderation_epoch: p.moderation_epoch,
            })
        }
        "server.updated" => Ok(StateEventKind::ServerUpdated(serde_json::from_value(
            payload,
        )?)),
        other => Ok(StateEventKind::Unknown {
            event_type: other.to_owned(),
            payload,
        }),
    }
}

fn serialize_event_kind(kind: &StateEventKind) -> Result<serde_json::Value, serde_json::Error> {
    match kind {
        StateEventKind::GroupCreated(v) | StateEventKind::GroupUpdated(v) => {
            serde_json::to_value(v)
        }
        StateEventKind::GroupDeleted { id, version } => {
            serde_json::to_value(serde_json::json!({ "id": id, "version": version }))
        }
        StateEventKind::GroupAccessUpdated { group_id, version } => {
            serde_json::to_value(serde_json::json!({ "group_id": group_id, "version": version }))
        }
        StateEventKind::ChannelCreated(v) | StateEventKind::ChannelUpdated(v) => {
            serde_json::to_value(v)
        }
        StateEventKind::ChannelDeleted { id, version } => {
            serde_json::to_value(serde_json::json!({ "id": id, "version": version }))
        }
        StateEventKind::ChannelAccessUpdated {
            channel_id,
            version,
        } => serde_json::to_value(
            serde_json::json!({ "channel_id": channel_id, "version": version }),
        ),
        StateEventKind::RoleCreated(v) | StateEventKind::RoleUpdated(v) => serde_json::to_value(v),
        StateEventKind::RoleDeleted { key } => {
            serde_json::to_value(serde_json::json!({ "key": key }))
        }
        StateEventKind::RbacBindingUpdated {
            scope,
            entity_version,
        }
        | StateEventKind::RbacConfigUpdated {
            scope,
            entity_version,
        } => serde_json::to_value(
            serde_json::json!({ "scope": scope, "entity_version": entity_version }),
        ),
        StateEventKind::OwnerTransferred {
            previous_owner_id,
            new_owner_id,
        } => serde_json::to_value(serde_json::json!({
            "previous_owner_id": previous_owner_id,
            "new_owner_id": new_owner_id,
        })),
        StateEventKind::UserCreated(u)
        | StateEventKind::UserUpdated(u)
        | StateEventKind::PresenceUpdated(u) => {
            serde_json::to_value(serde_json::json!({ "user": u }))
        }
        StateEventKind::UserDeleted { id } => {
            serde_json::to_value(serde_json::json!({ "id": id }))
        }
        StateEventKind::SelfUpdated(s) => serde_json::to_value(serde_json::json!({ "self": s })),
        StateEventKind::ChannelMemberJoined(m) => {
            serde_json::to_value(serde_json::json!({ "membership": m }))
        }
        StateEventKind::ChannelMemberLeft {
            user_id,
            channel_id,
        } => serde_json::to_value(serde_json::json!({
            "user_id": user_id,
            "channel_id": channel_id,
        })),
        StateEventKind::VoiceAuthorityUpdated {
            authority,
            previous_voice_session_id,
            reason,
        } => serde_json::to_value(serde_json::json!({
            "authority": authority,
            "previous_voice_session_id": previous_voice_session_id,
            "reason": reason,
        })),
        StateEventKind::ModerationMuteUpdated {
            scope,
            moderation_epoch,
        }
        | StateEventKind::ModerationMuteRemoved {
            scope,
            moderation_epoch,
        } => serde_json::to_value(serde_json::json!({
            "scope": scope,
            "moderation_epoch": moderation_epoch,
        })),
        StateEventKind::ServerUpdated(s) => serde_json::to_value(s),
        StateEventKind::Unknown { payload, .. } => Ok(payload.clone()),
    }
}

// ---------------------------------------------------------------------------
// Structurally shared ClientState projection
// ---------------------------------------------------------------------------

/// Immutable client-side state projection with per-collection structural sharing.
///
/// Each entity collection is stored behind an [`Arc`] so applying an incremental
/// [`StateEvent`] via [`ClientState::apply_event`] clones only the modified map
/// (via [`Arc::make_mut`]) while sharing every untouched collection with prior
/// UI snapshots in $O(1)$.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientState {
    /// Current stream epoch.
    pub stream_epoch: StreamEpoch,
    /// Highest applied GEID.
    pub geid: Geid,
    /// Latest known state version.
    pub state_version: StateVersion,
    /// Latest authenticated opaque cursor.
    pub cursor: Cursor,
    /// Server software identity.
    pub server: Arc<ServerInfo>,
    /// Authenticated user's authority projection.
    pub self_state: Arc<SelfState>,
    /// Visible users indexed by Snowflake ID.
    pub users: Arc<BTreeMap<Snowflake, Arc<UserPresence>>>,
    /// Role definitions indexed by role key.
    pub roles: Arc<BTreeMap<RoleKey, Arc<Role>>>,
    /// Visible channel groups indexed by Snowflake ID.
    pub groups: Arc<BTreeMap<Snowflake, Arc<Group>>>,
    /// Visible channels indexed by Snowflake ID.
    pub channels: Arc<BTreeMap<Snowflake, Arc<Channel>>>,
    /// Active voice memberships indexed by participating user ID.
    pub voice_memberships: Arc<BTreeMap<Snowflake, Arc<VoiceMembership>>>,
}

impl ClientState {
    /// Builds a fresh client state projection from an HTTP [`StateSnapshot`].
    pub fn from_snapshot(snapshot: StateSnapshot) -> Self {
        let users = snapshot
            .state
            .users
            .into_iter()
            .map(|u| (u.id, Arc::new(u)))
            .collect();
        let roles = snapshot
            .state
            .roles
            .into_iter()
            .map(|r| (r.key.clone(), Arc::new(r)))
            .collect();
        let groups = snapshot
            .state
            .groups
            .into_iter()
            .map(|g| (g.id, Arc::new(g)))
            .collect();
        let channels = snapshot
            .state
            .channels
            .into_iter()
            .map(|c| (c.id, Arc::new(c)))
            .collect();
        let voice_memberships = snapshot
            .state
            .voice_memberships
            .into_iter()
            .map(|m| (m.user_id, Arc::new(m)))
            .collect();
        Self {
            stream_epoch: snapshot.stream_epoch,
            geid: snapshot.geid,
            state_version: snapshot.state_version,
            cursor: snapshot.cursor,
            server: Arc::new(snapshot.state.server),
            self_state: Arc::new(snapshot.state.self_state),
            users: Arc::new(users),
            roles: Arc::new(roles),
            groups: Arc::new(groups),
            channels: Arc::new(channels),
            voice_memberships: Arc::new(voice_memberships),
        }
    }

    /// Returns the authenticated user's profile and presence from `users` (single source of truth).
    pub fn self_user(&self) -> Option<&UserPresence> {
        self.users.get(&self.self_state.user_id).map(Arc::as_ref)
    }

    /// Resolves effective permissions for `scope` following `channel -> group -> server` precedence.
    pub fn effective_permissions(&self, scope: &Scope) -> &[Permission] {
        match scope {
            Scope::Server => &self.self_state.server_permissions,
            Scope::Group { id } => self
                .self_state
                .scoped_permissions
                .get(&format!("group:{id}"))
                .map(Vec::as_slice)
                .unwrap_or(&self.self_state.server_permissions),
            Scope::Channel { id } => {
                if let Some(perms) = self
                    .self_state
                    .scoped_permissions
                    .get(&format!("channel:{id}"))
                {
                    return perms.as_slice();
                }
                if let Some(group_id) = self.channels.get(id).and_then(|c| c.group_id)
                    && let Some(perms) = self
                        .self_state
                        .scoped_permissions
                        .get(&format!("group:{group_id}"))
                {
                    return perms.as_slice();
                }
                &self.self_state.server_permissions
            }
        }
    }

    /// Reports whether the authenticated user holds `permission` (or wildcard `*`) at `scope`.
    pub fn has_permission(&self, scope: &Scope, permission: &Permission) -> bool {
        self.effective_permissions(scope)
            .iter()
            .any(|p| p == &Permission::All || p == permission)
    }

    /// Reports whether the authenticated user currently has an active mute of `kind`
    /// covering `channel_id` (server, parent group, or channel scope).
    pub fn is_muted_in_channel(&self, channel_id: Snowflake, kind: &MuteKind) -> bool {
        let parent_group = self.channels.get(&channel_id).and_then(|c| c.group_id);
        self.self_state.active_mutes.iter().any(|mute| {
            &mute.kind == kind
                && match mute.scope {
                    Scope::Server => true,
                    Scope::Group { id } => parent_group == Some(id),
                    Scope::Channel { id } => id == channel_id,
                }
        })
    }

    /// Iterates over all voice memberships currently inside `channel_id`.
    pub fn channel_members(&self, channel_id: Snowflake) -> impl Iterator<Item = &VoiceMembership> {
        self.voice_memberships
            .values()
            .map(Arc::as_ref)
            .filter(move |m| m.channel_id == channel_id)
    }

    /// Applies one ordered [`StateEvent`] in-place using copy-on-write per collection.
    ///
    /// Events with `geid <= self.geid` are ignored idempotently so replay overlap
    /// never corrupts newer state.
    pub fn apply_event(&mut self, event: &StateEvent) {
        if event.geid <= self.geid {
            return;
        }
        self.geid = event.geid;
        if let Some(cursor) = &event.cursor {
            self.cursor = cursor.clone();
        }
        match &event.kind {
            StateEventKind::GroupCreated(group) | StateEventKind::GroupUpdated(group) => {
                Arc::make_mut(&mut self.groups).insert(group.id, Arc::new(group.clone()));
            }
            StateEventKind::GroupDeleted { id, .. } => {
                Arc::make_mut(&mut self.groups).remove(id);
                let removed_channels: Vec<Snowflake> = self
                    .channels
                    .values()
                    .filter(|ch| ch.group_id == Some(*id))
                    .map(|ch| ch.id)
                    .collect();
                if !removed_channels.is_empty() {
                    let channels = Arc::make_mut(&mut self.channels);
                    for ch_id in &removed_channels {
                        channels.remove(ch_id);
                    }
                    let memberships = Arc::make_mut(&mut self.voice_memberships);
                    memberships.retain(|_, m| !removed_channels.contains(&m.channel_id));
                }
            }
            StateEventKind::ChannelCreated(channel) | StateEventKind::ChannelUpdated(channel) => {
                Arc::make_mut(&mut self.channels).insert(channel.id, Arc::new(channel.clone()));
            }
            StateEventKind::ChannelDeleted { id, .. } => {
                Arc::make_mut(&mut self.channels).remove(id);
                if self
                    .voice_memberships
                    .values()
                    .any(|m| m.channel_id == *id)
                {
                    Arc::make_mut(&mut self.voice_memberships).retain(|_, m| m.channel_id != *id);
                }
            }
            StateEventKind::RoleCreated(role) | StateEventKind::RoleUpdated(role) => {
                Arc::make_mut(&mut self.roles).insert(role.key.clone(), Arc::new(role.clone()));
            }
            StateEventKind::RoleDeleted { key } => {
                Arc::make_mut(&mut self.roles).remove(key);
            }
            StateEventKind::UserCreated(user)
            | StateEventKind::UserUpdated(user)
            | StateEventKind::PresenceUpdated(user) => {
                Arc::make_mut(&mut self.users).insert(user.id, Arc::new(user.clone()));
            }
            StateEventKind::UserDeleted { id } => {
                Arc::make_mut(&mut self.users).remove(id);
                if self.voice_memberships.contains_key(id) {
                    Arc::make_mut(&mut self.voice_memberships).remove(id);
                }
            }
            StateEventKind::SelfUpdated(self_state) => {
                self.self_state = Arc::new(self_state.clone());
            }
            StateEventKind::ChannelMemberJoined(membership) => {
                Arc::make_mut(&mut self.voice_memberships)
                    .insert(membership.user_id, Arc::new(membership.clone()));
            }
            StateEventKind::ChannelMemberLeft {
                user_id,
                channel_id,
            } => {
                if self
                    .voice_memberships
                    .get(user_id)
                    .is_some_and(|m| m.channel_id == *channel_id)
                {
                    Arc::make_mut(&mut self.voice_memberships).remove(user_id);
                }
            }
            StateEventKind::VoiceAuthorityUpdated { authority, .. } => {
                Arc::make_mut(&mut self.self_state).voice_authority = authority.clone();
            }
            StateEventKind::ServerUpdated(info) => {
                self.server = Arc::new(info.clone());
            }
            StateEventKind::GroupAccessUpdated { .. }
            | StateEventKind::ChannelAccessUpdated { .. }
            | StateEventKind::RbacBindingUpdated { .. }
            | StateEventKind::RbacConfigUpdated { .. }
            | StateEventKind::OwnerTransferred { .. }
            | StateEventKind::ModerationMuteUpdated { .. }
            | StateEventKind::ModerationMuteRemoved { .. }
            | StateEventKind::Unknown { .. } => {}
        }
    }

    /// Updates checkpoint metadata when `sync.complete` arrives.
    pub fn advance_sync_complete(
        &mut self,
        cursor: Cursor,
        stream_epoch: StreamEpoch,
        geid: Geid,
        state_version: StateVersion,
    ) {
        self.cursor = cursor;
        self.stream_epoch = stream_epoch;
        if geid > self.geid {
            self.geid = geid;
        }
        if state_version > self.state_version {
            self.state_version = state_version;
        }
    }
}
