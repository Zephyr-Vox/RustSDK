use std::collections::{BTreeMap, BTreeSet};

use bytes::Bytes;
use serde::{Deserialize, Serialize};

use crate::{CongestionLevel, Snowflake, StreamTypeId, VoiceSessionId, VoiceStatus};

/// An outbound encoded audio frame submitted to the UDP voice worker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundMedia {
    /// Target non-control stream type (`1` = mic, `2` = desktop audio).
    pub stream_type: StreamTypeId,
    /// Per-stream wrapping 16-bit sequence number.
    pub media_seq: u16,
    /// Encoded audio frame bytes (e.g. Opus packet).
    pub payload: Bytes,
}

/// An authenticated inbound audio frame received from the UDP voice worker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboundMedia {
    /// Stream type (`1` = mic, `2` = desktop audio).
    pub stream_type: StreamTypeId,
    /// Per-stream wrapping 16-bit sequence number.
    pub media_seq: u16,
    /// Speaking user's Snowflake ID.
    pub speaker_id: Snowflake,
    /// Server-to-client 64-bit transport sequence number.
    pub transport_seq: u64,
    /// Encoded audio frame bytes.
    pub payload: Bytes,
}

/// Server-reported periodic voice transport telemetry (`voice.stats` WS frame).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VoiceStats {
    /// Active UDP voice session identifier.
    pub voice_session_id: VoiceSessionId,
    /// Server Unix millisecond timestamp.
    pub server_time: i64,
    /// Cumulative client-to-server packets received by the server.
    #[serde(default)]
    pub packets_received: u64,
    /// Cumulative client-to-server packets lost or dropped.
    #[serde(default)]
    pub packets_dropped: u64,
    /// Estimated packet loss percentage (`0.0..=100.0`).
    #[serde(default)]
    pub packet_loss_percent: f64,
    /// Estimated jitter in milliseconds, or `None` if unmeasured.
    #[serde(default)]
    pub jitter_ms: Option<i64>,
    /// Estimated round-trip latency in milliseconds, or `None` if unmeasured.
    #[serde(default)]
    pub latency_ms: Option<i64>,
    /// Recent uplink bitrate in bits per second.
    #[serde(default)]
    pub bitrate_bps: u64,
    /// Congestion assessment, or `None` if unmeasured.
    #[serde(default)]
    pub congestion_level: Option<CongestionLevel>,
}

/// Debounced UI-friendly snapshot of currently active speakers per stream type.
///
/// Published at low frequency via a `watch` channel whenever the active set
/// changes (with a hangover window such as 250ms), decoupled from the high-rate
/// encoded media frame pipeline.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ActiveVoiceStreams {
    /// Active speaker Snowflake IDs grouped by stream type.
    pub by_stream: BTreeMap<StreamTypeId, BTreeSet<Snowflake>>,
}

impl ActiveVoiceStreams {
    /// Returns the set of active users on one stream type, if any.
    pub fn speakers(&self, stream_type: StreamTypeId) -> Option<&BTreeSet<Snowflake>> {
        self.by_stream.get(&stream_type)
    }

    /// Reports whether `user_id` is currently active on `stream_type`.
    pub fn is_active(&self, stream_type: StreamTypeId, user_id: Snowflake) -> bool {
        self.by_stream
            .get(&stream_type)
            .is_some_and(|set| set.contains(&user_id))
    }

    /// Reports whether `user_id` is currently speaking on the microphone stream.
    pub fn is_speaking(&self, user_id: Snowflake) -> bool {
        self.is_active(StreamTypeId::MIC, user_id)
    }

    /// Reports whether `user_id` is currently streaming desktop audio.
    pub fn is_sharing_desktop_audio(&self, user_id: Snowflake) -> bool {
        self.is_active(StreamTypeId::DESKTOP_AUDIO, user_id)
    }

    /// Reports whether no streams have active speakers.
    pub fn is_empty(&self) -> bool {
        self.by_stream.values().all(BTreeSet::is_empty)
    }
}

/// Client-side locally observed UDP transport metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VoiceTransportMetrics {
    /// Current UDP transport lifecycle state.
    pub status: VoiceStatus,
    /// Most recent client-measured `PING`/`PONG` RTT in milliseconds.
    pub rtt_ms: Option<u32>,
    /// Cumulative client-to-server packets sent.
    pub packets_sent: u64,
    /// Cumulative server-to-client packets accepted.
    pub packets_received: u64,
    /// Cumulative inbound packets dropped (malformed, auth failure, replay, or unvalidated).
    pub packets_dropped: u64,
}

impl Default for VoiceTransportMetrics {
    fn default() -> Self {
        Self {
            status: VoiceStatus::Closed,
            rtt_ms: None,
            packets_sent: 0,
            packets_received: 0,
            packets_dropped: 0,
        }
    }
}
