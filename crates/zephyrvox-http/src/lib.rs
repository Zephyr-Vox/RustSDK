//! Protocol v1 HTTP REST client for ZephyrVox CommunityServer.
//!
//! Features:
//! - Shared TLS SPKI pin verification via [`zephyrvox_wire::tls`]
//! - Detached, uncancellable single-flight token refresh with fixed per-round
//!   `Idempotency-Key` (leveraging server's 30s refresh grace window)
//! - Compile-time `If-Match` / `parent_etag` enforcement on guarded mutations
//! - Automatic CSPRNG `Idempotency-Key` generation with optional scoped override
//! - Streaming multipart avatar upload with real-time [`UploadProgress`]
//! - Unified [`zephyrvox_wire::Page`] pagination across all list endpoints

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod admin;
mod auth;
mod channels;
mod client;
mod credentials;
mod errors;
mod groups;
mod moderation;
mod pagination;
mod rbac;
mod transport;
mod users;

pub use admin::{AdminApi, AdminMetrics, CreateInviteRequest, Invite, InviteCreated};
pub use auth::{ActivateRequest, AuthApi, LoginRequest, LoginResult, RegisterRequest, UserSummary};
pub use channels::{
    AccessEntry, ChannelAccessEntry, ChannelAccessGrant, ChannelApi, CreateChannelRequest,
    ListChannelsQuery, UpdateChannelRequest,
};
pub use client::{ApiClient, ApiResponse, generate_idempotency_key};
pub use credentials::{BoxFuture, CredentialStore, CredentialStoreError, MemoryCredentialStore};
pub use errors::HttpError;
pub use groups::{CreateGroupRequest, GroupApi, UpdateGroupRequest};
pub use moderation::{CreateMuteRequest, ListMutesQuery, ModerationApi, Mute, UpdateMuteRequest};
pub use pagination::PageQuery;
pub use rbac::{
    CreateBindingRequest, CreateRoleRequest, ListBindingsQuery, OwnerTransfer, PermissionConfig,
    RbacApi, RoleBinding, UpdateRoleRequest,
};
pub use transport::{
    HttpMethod, HttpRequest, HttpResponse, HttpTransport, ReqwestTransport, UploadProgress,
};
pub use users::{
    AvatarBytes, AvatarUpload, ChangePasswordRequest, MeResult, ResetPasswordRequest,
    UpdateProfileRequest, UpdateUserRequest, UserApi, UserDetail,
};
