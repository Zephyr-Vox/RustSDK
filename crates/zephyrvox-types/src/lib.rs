//! Pure domain types for ZephyrVox Protocol v1.
//!
//! This crate has zero networking or async runtime dependencies. Every
//! identifier, enum, error code, secret wrapper, discovery document, state
//! event, and immutable state projection is defined once here and shared
//! across the entire workspace.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod enums;
mod error_code;
pub mod hex;
mod ids;
mod media;
mod metadata;
mod secrets;
mod state;

pub use enums::{
    AccessPrincipal, ActivityPrivacy, ActivityType, AuthRevokedReason, ChannelMode,
    CongestionLevel, ConnectionStatus, MuteKind, Permission, PresenceStatus, RegistrationMode,
    Scope, Visibility, VoiceAuthorityReason, VoiceJoinAction, VoiceRevocationReason, VoiceStatus,
};
pub use error_code::{ErrorCode, ProtocolError};
pub use ids::{
    CommandId, ControlConnectionId, Cursor, EntityVersion, Etag, Geid, IdError, ModerationEpoch,
    RoleKey, SessionId, Snowflake, StateVersion, StreamEpoch, StreamTypeId,
    VoiceAuthorityGeneration, VoiceSessionId,
};
pub use media::{
    ActiveVoiceStreams, InboundMedia, OutboundMedia, VoiceStats, VoiceTransportMetrics,
};
pub use metadata::{
    AuthMetadata, Metadata, RealtimeMetadata, ServerInfo, VoiceCodec, VoiceEndpoint, VoiceMetadata,
    VoiceStreamType,
};
pub use secrets::{AccessToken, RefreshToken, SecretString, TokenError, TokenPair};
pub use state::{
    ActiveMute, Channel, ClientState, Group, Presence, PresenceActivity, Role, SelfState,
    SnapshotState, StateEvent, StateEventKind, StateSnapshot, UserPresence, VoiceAuthority,
    VoiceAuthorityState, VoiceMembership,
};
