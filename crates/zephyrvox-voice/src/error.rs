use thiserror::Error;

/// Errors raised while encoding or decoding ZVX1 UDP packets.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PacketError {
    /// Transport sequence number must be non-zero (`>= 1`).
    #[error("UDP transport sequence must be non-zero")]
    SequenceZero,
    /// Packet buffer was too short for the required header/tag.
    #[error("UDP datagram too short ({actual} bytes)")]
    PacketTooShort {
        /// Observed packet length.
        actual: usize,
    },
    /// Packet exceeded the ZVX1 1200-byte MTU cap.
    #[error("UDP datagram exceeds maximum packet size ({actual} > {max})")]
    PacketTooLarge {
        /// Maximum allowed size.
        max: usize,
        /// Observed size.
        actual: usize,
    },
    /// Media payload was empty or exceeded the session's `max_payload`.
    #[error("invalid media payload length: {actual} (max {max})")]
    InvalidPayloadLength {
        /// Maximum allowed payload size.
        max: usize,
        /// Observed payload size.
        actual: usize,
    },
    /// Media stream type was `0` (reserved for control packets).
    #[error("media stream_type 0 is reserved for control frames")]
    ReservedStreamType,
    /// Outer magic prefix or protocol version did not match ZVX1 v1.
    #[error("invalid ZVX1 header")]
    InvalidHeader,
    /// Packet session ID did not match the active voice session.
    #[error("packet session ID mismatch")]
    SessionMismatch,
    /// Control frame opcode or payload size was invalid.
    #[error("invalid ZVX1 control frame")]
    InvalidControlFrame,
    /// Media header flags were non-zero or speaker ID was invalid.
    #[error("invalid ZVX1 media frame")]
    InvalidMediaFrame,
    /// AES-256-GCM encryption or authentication failed.
    #[error("AEAD authentication failed")]
    AuthenticationFailed,
}

/// Errors raised while starting or using a [`crate::VoiceSession`].
#[derive(Debug, Error)]
pub enum VoiceError {
    /// Session configuration was invalid.
    #[error("invalid voice session configuration: {0}")]
    InvalidConfig(String),
    /// UDP socket bind or I/O failed.
    #[error("UDP socket error: {0}")]
    Io(#[from] std::io::Error),
    /// Packet framing failed.
    #[error(transparent)]
    Packet(#[from] PacketError),
    /// Outbound media queue was full (caller may drop frame without blocking audio thread).
    #[error("outbound voice queue full")]
    QueueFull,
    /// Voice session has already closed or been revoked.
    #[error("voice session is closed")]
    Closed,
    /// UDP voice endpoint could not be reached or failed bidirectional path validation.
    #[error("UDP voice path is unreachable")]
    Unreachable,
}
