use serde::{Deserialize, Serialize};

use crate::{MuteKind, RegistrationMode, StreamTypeId};

/// Server software identity shared by [`Metadata`] and [`crate::ClientState`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerInfo {
    /// Server display brand name (e.g. `"ZephyrVox"`).
    pub name: String,
    /// Running server software version string.
    pub version: String,
}

/// Public authentication and bootstrap discovery settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthMetadata {
    /// Registration policy (`open`, `invite_only`, `closed`).
    pub registration_mode: RegistrationMode,
    /// Whether the server still requires initial owner activation.
    pub activation_required: bool,
}

/// Server-published WebSocket transport and synchronization timings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealtimeMetadata {
    /// Relative WebSocket path (e.g. `"/api/v1/ws"`).
    pub ws_path: String,
    /// Server WebSocket ping cadence in milliseconds.
    pub ping_interval_ms: u64,
    /// Server liveness timeout window in milliseconds.
    pub liveness_timeout_ms: u64,
    /// Initial `sync.hello` deadline in milliseconds.
    pub hello_timeout_ms: u64,
    /// Per-round resync deadline in milliseconds.
    pub resync_round_timeout_ms: u64,
    /// Maximum consecutive resync rounds per connection.
    pub max_resync_rounds: u32,
    /// Maximum in-flight WS commands per connection.
    pub max_pending_commands: u32,
    /// Maximum sync replay frame size in bytes.
    pub max_frame_bytes: usize,
    /// Presence offline grace period after abnormal WS drop in milliseconds.
    pub presence_grace_ms: u64,
}

/// Advertised UDP voice transport endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VoiceEndpoint {
    /// Validated advertised hostname or IP address.
    pub host: String,
    /// UDP port number.
    pub port: u16,
}

/// Supported voice audio codec parameters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VoiceCodec {
    /// Codec name (e.g. `"opus"`).
    pub name: String,
    /// Clock rate in Hz (e.g. `48000`).
    pub clock_rate: u32,
    /// Audio channel count (e.g. `2`).
    pub channels: u8,
    /// Supported frame durations in milliseconds.
    pub ptime: Vec<u16>,
}

/// Registered non-control UDP media stream type descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VoiceStreamType {
    /// One-byte stream type ID (`1` = mic, `2` = desktop audio).
    pub id: StreamTypeId,
    /// Human-readable stream name (e.g. `"mic"`, `"desktop_audio"`).
    pub name: String,
    /// Moderation mute kind enforced for this stream.
    pub mute_kind: MuteKind,
}

/// Server-published UDP voice transport configuration and capabilities.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VoiceMetadata {
    /// Public UDP endpoint.
    pub endpoint: VoiceEndpoint,
    /// Idle UDP session TTL in milliseconds.
    pub session_ttl_ms: u64,
    /// Recommended client UDP `PING` cadence in milliseconds.
    pub ping_interval_ms: u64,
    /// Downlink silence threshold before migration/re-probe in milliseconds.
    pub liveness_timeout_ms: u64,
    /// Detached voice grace window during WS reconnect in milliseconds.
    pub detach_grace_ms: u64,
    /// Replay protection window size in packets.
    pub replay_window: u32,
    /// Maximum UDP datagram size in bytes.
    pub max_packet_size: usize,
    /// Supported media codecs.
    pub codecs: Vec<VoiceCodec>,
    /// Registered non-control media stream types.
    pub stream_types: Vec<VoiceStreamType>,
}

/// Complete public Protocol v1 discovery document returned by `GET /api/v1/metadata`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Metadata {
    /// Unified Protocol v1 version number (`1`).
    pub protocol_version: u8,
    /// Server identity and software version.
    pub server: ServerInfo,
    /// Registration and activation status.
    pub auth: AuthMetadata,
    /// Base URL path for avatar files (e.g. `"/api/v1/avatars"`).
    pub avatar_base_path: String,
    /// Realtime WebSocket timing and framing configuration.
    pub realtime: RealtimeMetadata,
    /// UDP voice endpoint, timings, codecs, and stream types.
    pub voice: VoiceMetadata,
    /// Enabled optional server feature flags.
    #[serde(default)]
    pub features: Vec<String>,
}

impl Metadata {
    /// Reports whether the server advertises a given feature flag.
    pub fn has_feature(&self, feature: &str) -> bool {
        self.features.iter().any(|item| item == feature)
    }
}
