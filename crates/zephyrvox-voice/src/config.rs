use std::{net::SocketAddr, time::Duration};

use zephyrvox_types::{Snowflake, VoiceMetadata, VoiceSessionId};

use crate::{PacketCodec, SessionKey, VoiceError};

/// Configuration for one UDP ZVX1 [`crate::VoiceSession`].
#[derive(Debug, Clone)]
pub struct VoiceSessionConfig {
    /// Resolved remote UDP endpoint address.
    pub remote_addr: SocketAddr,
    /// Negotiated 128-bit UDP voice session identifier.
    pub session_id: VoiceSessionId,
    /// Target voice channel ID.
    pub channel_id: Snowflake,
    /// Optional local user ID so outbound speaking can also appear in [`zephyrvox_types::ActiveVoiceStreams`].
    pub self_user_id: Option<Snowflake>,
    /// Master AES-256-GCM session key, or `None` in plaintext mode.
    pub key: Option<SessionKey>,
    /// Negotiated maximum media payload size in bytes.
    pub max_payload: usize,
    /// Steady-state `PING` interval (Protocol v1 default: 5s).
    pub ping_interval: Duration,
    /// Downlink silence duration before in-worker socket migration (Protocol v1 default: 20s).
    pub liveness_timeout: Duration,
    /// Maximum wait for initial/migrated path confirmation (default: 5s).
    pub validation_timeout: Duration,
    /// Debounce hangover duration for `ActiveVoiceStreams` indicators (default: 250ms).
    pub speaker_hangover: Duration,
    /// Bounded outbound media queue capacity.
    pub outbound_capacity: usize,
    /// Broadcast inbound media channel capacity.
    pub inbound_capacity: usize,
    /// Optional Tokio runtime handle used to spawn the UDP worker from non-Tokio GUI threads.
    pub runtime: Option<tokio::runtime::Handle>,
}

impl VoiceSessionConfig {
    /// Builds a configuration with Protocol v1 default timings.
    pub fn new(
        remote_addr: SocketAddr,
        session_id: VoiceSessionId,
        channel_id: Snowflake,
        key: Option<SessionKey>,
        max_payload: usize,
    ) -> Self {
        let effective_max = if max_payload == 0 {
            PacketCodec::protocol_max_payload(key.is_some())
        } else {
            max_payload.min(PacketCodec::protocol_max_payload(key.is_some()))
        };
        Self {
            remote_addr,
            session_id,
            channel_id,
            self_user_id: None,
            key,
            max_payload: effective_max,
            ping_interval: Duration::from_secs(5),
            liveness_timeout: Duration::from_secs(20),
            validation_timeout: Duration::from_secs(5),
            speaker_hangover: Duration::from_millis(250),
            outbound_capacity: 64,
            inbound_capacity: 256,
            runtime: None,
        }
    }

    /// Applies server-advertised timings from [`VoiceMetadata`].
    pub fn with_metadata_timings(mut self, meta: &VoiceMetadata) -> Self {
        if meta.ping_interval_ms > 0 {
            self.ping_interval = Duration::from_millis(meta.ping_interval_ms);
        }
        if meta.liveness_timeout_ms > 0 {
            self.liveness_timeout = Duration::from_millis(meta.liveness_timeout_ms);
        }
        self
    }

    /// Sets the local user ID for local outbound speaking projection.
    pub fn with_self_user_id(mut self, user_id: Snowflake) -> Self {
        self.self_user_id = Some(user_id);
        self
    }

    /// Injects an explicit Tokio runtime handle (recommended for GPUI/native GUI hosts).
    pub fn with_runtime(mut self, handle: tokio::runtime::Handle) -> Self {
        self.runtime = Some(handle);
        self
    }

    /// Returns the effective `max_payload` clamped to the ZVX1 protocol ceiling.
    pub fn effective_max_payload(&self) -> usize {
        let ceiling = PacketCodec::protocol_max_payload(self.key.is_some());
        if self.max_payload == 0 {
            ceiling
        } else {
            self.max_payload.min(ceiling)
        }
    }

    /// Validates configuration invariants before binding a UDP socket.
    pub(crate) fn validate(&self) -> Result<(), VoiceError> {
        if self.remote_addr.port() == 0 {
            return Err(VoiceError::InvalidConfig(
                "remote voice UDP port must be non-zero".to_owned(),
            ));
        }
        if self.max_payload == 0 {
            return Err(VoiceError::InvalidConfig(
                "max_payload must be positive".to_owned(),
            ));
        }
        if self.ping_interval.is_zero()
            || self.liveness_timeout.is_zero()
            || self.validation_timeout.is_zero()
        {
            return Err(VoiceError::InvalidConfig(
                "voice timings must be positive".to_owned(),
            ));
        }
        if self.ping_interval >= self.liveness_timeout {
            return Err(VoiceError::InvalidConfig(
                "ping_interval must be strictly less than liveness_timeout".to_owned(),
            ));
        }
        if self.outbound_capacity == 0 || self.inbound_capacity == 0 {
            return Err(VoiceError::InvalidConfig(
                "channel capacities must be positive".to_owned(),
            ));
        }
        Ok(())
    }
}
