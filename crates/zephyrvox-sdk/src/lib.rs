//! High-level Protocol v1 client SDK for ZephyrVox CommunityServer.
//!
//! Designed for both async Tokio services and native GUI runtimes (such as GPUI):
//! - Zero-`.await` synchronous read access to [`ClientState`], [`Metadata`],
//!   [`ConnectionStatus`], [`VoiceStatus`], [`VoiceSession`], and debounced
//!   [`ActiveVoiceStreams`]
//! - Explicit [`tokio::runtime::Handle`] injection via [`ClientConfig::with_runtime`]
//! - Single canonical export set with zero naming collisions or alias clutter
//! - Low-level transport primitives organized cleanly under [`transport`]

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod client;
mod config;
mod error;
mod events;
mod provider;
mod voice;

/// Lower-level HTTP, WebSocket, and UDP transport APIs for advanced callers.
pub mod transport {
    /// Protocol v1 HTTP REST domain APIs and transport traits.
    pub mod http {
        pub use zephyrvox_http::*;
    }

    /// Protocol v1 WebSocket realtime engine and connector traits.
    pub mod realtime {
        pub use zephyrvox_realtime::*;
    }

    /// Protocol v1 ZVX1 UDP voice codec and raw session types.
    pub mod voice {
        pub use zephyrvox_voice::*;
    }
}

pub use client::Client;
pub use config::{ClientConfig, VoiceJoinOptions};
pub use error::SdkError;
pub use events::{ClientEvent, EventStream, VoiceEvent};
pub use voice::VoiceSession;

// Canonical HTTP API & credential store types.
pub use zephyrvox_http::{
    AccessEntry, ActivateRequest, AdminApi, AdminMetrics, ApiClient, ApiResponse, AuthApi,
    AvatarBytes, AvatarUpload, ChangePasswordRequest, ChannelAccessEntry, ChannelAccessGrant,
    ChannelApi, CreateBindingRequest, CreateChannelRequest, CreateGroupRequest,
    CreateInviteRequest, CreateMuteRequest, CreateRoleRequest, CredentialStore,
    CredentialStoreError, GroupApi, HttpError, Invite, InviteCreated, ListBindingsQuery,
    ListChannelsQuery, ListMutesQuery, LoginRequest, LoginResult, MeResult, MemoryCredentialStore,
    ModerationApi, Mute, OwnerTransfer, PageQuery, PermissionConfig, RbacApi, RegisterRequest,
    ResetPasswordRequest, RoleBinding, UpdateChannelRequest, UpdateGroupRequest, UpdateMuteRequest,
    UpdateProfileRequest, UpdateRoleRequest, UpdateUserRequest, UploadProgress, UserApi,
    UserDetail, UserSummary,
};

// Canonical realtime coordination types.
pub use zephyrvox_realtime::{
    CloseReason, PresenceSetAck, RealtimeError, ReconnectPolicy, StateStore, VoiceStateSetAck,
};

// Canonical voice error types.
pub use zephyrvox_voice::{PacketError, VoiceError};

// Canonical wire & ServerCard types.
pub use zephyrvox_wire::{
    Fingerprint, PROTOCOL_VERSION, Page, ResponseMeta, ServerCard, ServerCardError,
    TransportScheme, WsCloseCode,
};

// Canonical domain types (single source of truth).
pub use zephyrvox_types::*;
