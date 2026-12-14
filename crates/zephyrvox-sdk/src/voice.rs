use tokio::sync::{broadcast, watch};
use zephyrvox_types::{
    ActiveVoiceStreams, InboundMedia, OutboundMedia, Snowflake, VoiceSessionId, VoiceStatus,
    VoiceTransportMetrics,
};
use zephyrvox_voice::{VoiceError, VoiceSession as RawVoiceSession};

/// Generation-isolated handle to a live voice session managed by [`crate::Client`].
///
/// If the user moves channels or starts a newer voice session, stale `VoiceSession`
/// handles automatically observe generation mismatch and cannot accidentally close,
/// transmit into, or disrupt the active newer session.
#[derive(Clone)]
pub struct VoiceSession {
    raw: RawVoiceSession,
    generation: u64,
    generation_rx: watch::Receiver<u64>,
    channel_id: Snowflake,
}

impl std::fmt::Debug for VoiceSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VoiceSession")
            .field("session_id", &self.raw.session_id())
            .field("channel_id", &self.channel_id)
            .field("generation", &self.generation)
            .field("status", &self.status())
            .finish()
    }
}

impl VoiceSession {
    pub(crate) fn new(
        raw: RawVoiceSession,
        channel_id: Snowflake,
        generation: u64,
        generation_rx: watch::Receiver<u64>,
    ) -> Self {
        Self {
            raw,
            generation,
            generation_rx,
            channel_id,
        }
    }

    pub(crate) fn raw(&self) -> &RawVoiceSession {
        &self.raw
    }

    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }

    pub(crate) fn with_channel(&self, channel_id: Snowflake, generation: u64) -> Self {
        Self {
            raw: self.raw.clone(),
            generation,
            generation_rx: self.generation_rx.clone(),
            channel_id,
        }
    }

    /// Reports whether this handle still belongs to the client's current voice generation.
    pub fn is_current(&self) -> bool {
        *self.generation_rx.borrow() == self.generation
    }

    /// Returns the 128-bit UDP voice session identifier.
    pub fn session_id(&self) -> VoiceSessionId {
        self.raw.session_id()
    }

    /// Returns the voice channel ID associated with this handle.
    pub fn channel_id(&self) -> Snowflake {
        self.channel_id
    }

    /// Returns the negotiated maximum media payload size in bytes.
    pub fn max_payload(&self) -> usize {
        self.raw.max_payload()
    }

    /// Reports whether AES-256-GCM transport encryption is active.
    pub fn is_encrypted(&self) -> bool {
        self.raw.is_encrypted()
    }

    /// Synchronously returns the current UDP transport status (`Closed` if superseded).
    pub fn status(&self) -> VoiceStatus {
        if !self.is_current() {
            return VoiceStatus::Closed;
        }
        self.raw.status()
    }

    /// Subscribes to UDP transport status transitions.
    pub fn subscribe_status(&self) -> watch::Receiver<VoiceStatus> {
        self.raw.subscribe_status()
    }

    /// Synchronously returns locally observed UDP transport metrics (including RTT).
    pub fn metrics(&self) -> VoiceTransportMetrics {
        if !self.is_current() {
            return VoiceTransportMetrics {
                status: VoiceStatus::Closed,
                ..Default::default()
            };
        }
        self.raw.metrics()
    }

    /// Subscribes to locally observed UDP transport metrics.
    pub fn subscribe_metrics(&self) -> watch::Receiver<VoiceTransportMetrics> {
        self.raw.subscribe_metrics()
    }

    /// Synchronously returns the debounced snapshot of currently active speakers.
    pub fn active_streams(&self) -> ActiveVoiceStreams {
        if !self.is_current() {
            return ActiveVoiceStreams::default();
        }
        self.raw.active_streams()
    }

    /// Subscribes to debounced active speaker indicator updates for GUI rendering.
    pub fn subscribe_active_streams(&self) -> watch::Receiver<ActiveVoiceStreams> {
        self.raw.subscribe_active_streams()
    }

    /// Lazily subscribes to the high-frequency inbound encoded media stream (for AudioKit decoding).
    pub fn subscribe_media(&self) -> broadcast::Receiver<InboundMedia> {
        self.raw.subscribe_media()
    }

    /// Non-blocking hot-path submission of one outbound audio frame.
    pub fn try_send_media(&self, frame: OutboundMedia) -> Result<(), VoiceError> {
        if !self.is_current() {
            return Err(VoiceError::Closed);
        }
        self.raw.try_send_media(frame)
    }

    /// Async submission of one outbound audio frame.
    pub async fn send_media(&self, frame: OutboundMedia) -> Result<(), VoiceError> {
        if !self.is_current() {
            return Err(VoiceError::Closed);
        }
        self.raw.send_media(frame).await
    }

    /// Requests an immediate in-worker UDP socket rebind and path re-validation.
    pub fn trigger_migration(&self) {
        if self.is_current() {
            self.raw.trigger_migration();
        }
    }

    /// Awaits until the bidirectional UDP path is confirmed ([`VoiceStatus::Active`]),
    /// returning [`VoiceError::Unreachable`] if UDP path validation fails or
    /// [`VoiceError::Closed`] if superseded or closed.
    pub async fn wait_until_active(&self) -> Result<(), VoiceError> {
        let mut status_rx = self.subscribe_status();
        let mut gen_rx = self.generation_rx.clone();
        gen_rx.borrow_and_update();
        loop {
            if !self.is_current() {
                return Err(VoiceError::Closed);
            }
            match *status_rx.borrow() {
                VoiceStatus::Active => return Ok(()),
                VoiceStatus::Unreachable => return Err(VoiceError::Unreachable),
                VoiceStatus::Closed | VoiceStatus::Revoked(_) => {
                    return Err(VoiceError::Closed);
                }
                VoiceStatus::Connecting
                | VoiceStatus::ValidatingPath
                | VoiceStatus::Migrating => {}
            }
            tokio::select! {
                res = status_rx.changed() => {
                    if res.is_err() {
                        return Err(VoiceError::Closed);
                    }
                }
                res = gen_rx.changed() => {
                    if res.is_err() || !self.is_current() {
                        return Err(VoiceError::Closed);
                    }
                }
            }
        }
    }
}
