/// Unified ZephyrVox protocol version covering HTTP, WebSocket, and UDP.
pub const PROTOCOL_VERSION: u8 = 1;

/// Base HTTP/WS API path prefix for Protocol v1.
pub const API_PREFIX: &str = "/api/v1";

/// 4-byte ZVX1 UDP datagram magic prefix.
pub const UDP_MAGIC: [u8; 4] = *b"ZVX1";

/// 1-byte ZVX1 wire protocol version (followed by 1 reserved `flags` byte = 0).
pub const UDP_PROTOCOL_VERSION: u8 = 1;

/// Outer ZVX1 header length: 4B magic + 1B version + 1B flags + 16B session_id + 8B seq = 30 bytes.
pub const UDP_OUTER_HEADER_SIZE: usize = 30;

/// Type-0 control inner header length: 1B stream_type(0) + 1B op = 2 bytes.
pub const UDP_CONTROL_HEADER_SIZE: usize = 2;

/// Compact c2s media inner header length: 1B stream_type + 2B media_seq + 1B flags = 4 bytes.
pub const UDP_C2S_MEDIA_HEADER_SIZE: usize = 4;

/// s2c media inner header length: 1B stream_type + 2B media_seq + 1B flags + 8B speaker_id = 12 bytes.
pub const UDP_S2C_MEDIA_HEADER_SIZE: usize = 12;

/// AES-256-GCM authentication tag size in bytes.
pub const UDP_AEAD_TAG_SIZE: usize = 16;

/// Maximum ZVX1 UDP datagram size in bytes (safe below IPv6 1280 MTU).
pub const UDP_MAX_PACKET_SIZE: usize = 1200;

/// Payload size of `PING` and `PONG` control packets (8B client timestamp in ms).
pub const UDP_PING_PAYLOAD_SIZE: usize = 8;

/// Payload size of `PATH_CHALLENGE` and `PATH_RESPONSE` opaque tokens.
pub const UDP_PATH_TOKEN_SIZE: usize = 16;

/// Anti-replay sliding window size in packets.
pub const UDP_REPLAY_WINDOW: usize = 128;

/// ZVX1 Protocol v1 type-0 UDP control opcodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum UdpControlOp {
    /// Client-to-server liveness/RTT probe (8B `client_ts_ms`).
    Ping = 0x01,
    /// Server-to-client RTT echo (8B `client_ts_ms`).
    Pong = 0x02,
    /// Server-to-client path validation challenge (16B token).
    PathChallenge = 0x03,
    /// Client-to-server path validation response (16B token).
    PathResponse = 0x04,
    /// Server-to-client session revocation notice (1B reason code).
    Revocation = 0x05,
    /// Client-to-server graceful leave notice (0B payload).
    Bye = 0x06,
    /// Server-to-client explicit path confirmation (0B payload).
    PathConfirmed = 0x07,
}

impl UdpControlOp {
    /// Parses one wire control opcode byte.
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0x01 => Some(Self::Ping),
            0x02 => Some(Self::Pong),
            0x03 => Some(Self::PathChallenge),
            0x04 => Some(Self::PathResponse),
            0x05 => Some(Self::Revocation),
            0x06 => Some(Self::Bye),
            0x07 => Some(Self::PathConfirmed),
            _ => None,
        }
    }

    /// Returns the wire opcode byte.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Protocol v1 WebSocket close codes governing client reconnect policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WsCloseCode {
    /// Clean client-initiated shutdown (`1000`).
    Normal,
    /// Protocol or malformed frame violation (`4000`).
    ProtocolError,
    /// Access token lease expired (`4001`); refresh token then reconnect.
    TokenExpired,
    /// Session or account revoked (`4002`); terminal, do NOT reconnect.
    AuthRevoked,
    /// Sync failed, hello timeout, or max resync rounds exceeded (`4003`).
    SyncFailed,
    /// Outbound state lane overflowed (`4004`); reconnect and resync.
    SlowConsumer,
    /// Replaced by a newer WS via `?replaces=` (`4005`); old connection stops quietly.
    Replaced,
    /// Control frame rate limit abused (`4006`); reconnect with backoff.
    RateLimited,
    /// Server is shutting down or restarting (`4007`); reconnect with backoff.
    ServerShuttingDown,
    /// Concurrent connection cap exceeded (`4008`); terminal unless retried by user.
    SessionLimitExceeded,
    /// Any other RFC 6455 or application close code.
    Other(u16),
}

impl WsCloseCode {
    /// Classifies a raw WebSocket close status code.
    pub const fn from_u16(code: u16) -> Self {
        match code {
            1000 => Self::Normal,
            4000 => Self::ProtocolError,
            4001 => Self::TokenExpired,
            4002 => Self::AuthRevoked,
            4003 => Self::SyncFailed,
            4004 => Self::SlowConsumer,
            4005 => Self::Replaced,
            4006 => Self::RateLimited,
            4007 => Self::ServerShuttingDown,
            4008 => Self::SessionLimitExceeded,
            other => Self::Other(other),
        }
    }

    /// Returns the raw numeric WebSocket close code.
    pub const fn as_u16(self) -> u16 {
        match self {
            Self::Normal => 1000,
            Self::ProtocolError => 4000,
            Self::TokenExpired => 4001,
            Self::AuthRevoked => 4002,
            Self::SyncFailed => 4003,
            Self::SlowConsumer => 4004,
            Self::Replaced => 4005,
            Self::RateLimited => 4006,
            Self::ServerShuttingDown => 4007,
            Self::SessionLimitExceeded => 4008,
            Self::Other(code) => code,
        }
    }

    /// Reports whether automatic reconnect is permitted after this close code.
    pub const fn is_reconnectable(self) -> bool {
        matches!(
            self,
            Self::TokenExpired
                | Self::SyncFailed
                | Self::SlowConsumer
                | Self::RateLimited
                | Self::ServerShuttingDown
                | Self::Other(1001 | 1006 | 1011..=1013)
        )
    }

    /// Reports whether this close code requires refreshing the access token before redialing.
    pub const fn requires_token_refresh(self) -> bool {
        matches!(self, Self::TokenExpired)
    }
}
