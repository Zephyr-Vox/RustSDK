use tokio::sync::mpsc;
use zephyrvox_realtime::CloseReason;
use zephyrvox_types::{
    AuthRevokedReason, ConnectionStatus, ControlConnectionId, Snowflake, StateEvent,
    VoiceAuthorityReason, VoiceSessionId, VoiceStats, VoiceStatus,
};
use zephyrvox_wire::WsCloseCode;

use crate::{SdkError, VoiceSession};

/// Strongly typed voice lifecycle events emitted inside [`ClientEvent::Voice`].
#[derive(Debug, Clone)]
pub enum VoiceEvent {
    /// Underlying UDP transport status transitioned (`Connecting` -> `ValidatingPath` -> `Active` -> ...).
    StatusChanged {
        /// Active voice session identifier.
        session_id: VoiceSessionId,
        /// New UDP transport status.
        status: VoiceStatus,
    },
    /// Joined a voice channel with a fresh UDP [`VoiceSession`].
    Joined {
        /// Joined voice channel ID.
        channel_id: Snowflake,
        /// Ready-to-use voice session handle.
        session: VoiceSession,
    },
    /// Moved from one voice channel to another.
    Moved {
        /// Previous voice channel ID.
        from_channel_id: Snowflake,
        /// Destination voice channel ID.
        to_channel_id: Snowflake,
        /// Active voice session handle.
        session: VoiceSession,
    },
    /// Reclaimed an existing detached UDP voice session after WS reconnect (zero audio drop).
    Attached {
        /// Channel ID where the session stayed active.
        channel_id: Snowflake,
        /// Reclaimed voice session handle.
        session: VoiceSession,
    },
    /// Voluntarily left the voice channel.
    Left {
        /// Departed channel ID.
        channel_id: Snowflake,
        /// Closed session ID.
        session_id: VoiceSessionId,
    },
    /// Server revoked or expired the voice session.
    Revoked {
        /// Channel ID where the session was active.
        channel_id: Snowflake,
        /// Revoked session ID.
        session_id: VoiceSessionId,
        /// Strongly typed revocation reason.
        reason: VoiceAuthorityReason,
    },
}

/// Strongly typed unified event stream produced by [`crate::Client`].
#[derive(Debug)]
pub enum ClientEvent {
    /// Control connection lifecycle status transitioned.
    ConnectionStatusChanged(ConnectionStatus),
    /// WebSocket handshake succeeded and server assigned `control_connection_id`.
    Ready {
        /// Server-assigned control connection ID.
        control_connection_id: ControlConnectionId,
    },
    /// Control connection dropped (possibly temporarily).
    Disconnected {
        /// Optional WebSocket close code.
        code: Option<WsCloseCode>,
        /// Close diagnostic string.
        reason: String,
        /// Whether automatic reconnection is scheduled.
        will_reconnect: bool,
    },
    /// Explicit terminal authentication revocation (`auth.revoked`) for localized UI dialogs.
    AuthRevoked(AuthRevokedReason),
    /// Control connection stopped permanently or disconnected cleanly.
    Closed(CloseReason),
    /// Full HTTP replacement snapshot was installed into [`crate::StateStore`].
    SnapshotReplaced,
    /// Strongly typed incremental state event was applied to [`crate::StateStore`].
    State(StateEvent),
    /// Voice session lifecycle transition.
    Voice(VoiceEvent),
    /// Periodic server-computed UDP voice telemetry.
    VoiceStats(VoiceStats),
    /// Background non-fatal error (e.g., failed automatic voice recovery).
    Error(SdkError),
}

/// Consumer end of [`crate::Client`]'s unified event stream.
///
/// Closes cleanly (returning `None`) once [`crate::Client::shutdown`] completes
/// draining all terminal events.
pub struct EventStream {
    rx: mpsc::Receiver<ClientEvent>,
}

impl EventStream {
    pub(crate) fn new(rx: mpsc::Receiver<ClientEvent>) -> Self {
        Self { rx }
    }

    /// Awaits the next [`ClientEvent`], returning `None` after permanent client shutdown.
    pub async fn recv(&mut self) -> Option<ClientEvent> {
        self.rx.recv().await
    }

    /// Attempts to receive the next queued event without awaiting.
    pub fn try_recv(&mut self) -> Result<ClientEvent, mpsc::error::TryRecvError> {
        self.rx.try_recv()
    }
}
