//! Host-facing lifecycle and state event stream.

use std::sync::Weak;

use tokio::sync::broadcast;

use zephyrvox_realtime::{ClientEvent as RealtimeClientEvent, ConnectionStatus};
use zephyrvox_types::{
    ControlConnectionId, Snowflake, StateEvent, VoiceAuthority, VoiceSessionId,
};
use zephyrvox_voice::RevocationReason;

use crate::{Client, client::ClientInner};

/// Events emitted by a [`crate::Client`] in control-plane order.
///
/// State events retain the realtime crate's validated payload.  UDP media is
/// intentionally delivered through [`crate::VoiceSession::recv`] rather than
/// this control stream so a slow audio consumer cannot delay state delivery.
#[derive(Debug, Clone, PartialEq)]
pub enum ClientEvent {
    /// The control connection changed lifecycle phase.
    Connection(ConnectionStatus),
    /// The server assigned a new control-connection identity.
    Ready {
        /// Server-assigned control connection identifier.
        control_connection_id: ControlConnectionId,
        /// Access lease expiry in Unix milliseconds.
        access_expires_at: i64,
    },
    /// Synchronization requires a complete snapshot/replay handoff.
    SyncRequired {
        /// Diagnostic reason supplied by the synchronizer or server.
        reason: String,
    },
    /// One validated ordered state event was installed.
    State(StateEvent),
    /// A voice authority or local media session changed lifecycle.
    Voice(VoiceEvent),
    /// Latest-only telemetry for one active voice session.
    VoiceStats(zephyrvox_realtime::VoiceStats),
    /// A socket generation ended before a replacement was ready.
    Disconnected {
        /// Sanitized diagnostic reason.
        reason: String,
    },
    /// An unknown forward-compatible frame was retained for diagnostics.
    Unknown(zephyrvox_realtime::UnknownFrame),
    /// A bounded facade event relay experienced lag or another non-terminal
    /// diagnostic condition.
    Error {
        /// Sanitized diagnostic message that contains no credentials or keys.
        message: String,
    },
}

/// Voice-specific events that share the facade event channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VoiceEvent {
    /// A new media session became available to the host.
    Joined {
        /// Voice channel containing the session.
        channel_id: zephyrvox_types::Snowflake,
        /// Server-assigned voice session identifier.
        session_id: VoiceSessionId,
    },
    /// The previous state snapshot no longer authorizes a voice session.
    Lost {
        /// Authority invalidated at the snapshot boundary.
        authority: VoiceAuthority,
    },
}

impl From<RealtimeClientEvent> for ClientEvent {
    fn from(event: RealtimeClientEvent) -> Self {
        match event {
            RealtimeClientEvent::StatusChanged(status) => Self::Connection(status),
            RealtimeClientEvent::Ready {
                control_connection_id,
                access_expires_at,
            } => Self::Ready {
                control_connection_id,
                access_expires_at,
            },
            RealtimeClientEvent::SyncRequired { reason } => Self::SyncRequired { reason },
            RealtimeClientEvent::State(event) => Self::State(event),
            RealtimeClientEvent::VoiceLost { authority } => {
                Self::Voice(VoiceEvent::Lost { authority })
            }
            RealtimeClientEvent::VoiceStats(stats) => Self::VoiceStats(stats),
            RealtimeClientEvent::Disconnected { reason } => Self::Disconnected { reason },
            RealtimeClientEvent::Unknown(frame) => Self::Unknown(frame),
        }
    }
}

/// A bounded receiver for high-level client events.
///
/// `EventStream` is deliberately a small wrapper around Tokio broadcast.  A
/// host may use `recv` in an async event loop or `try_recv` from a TUI tick;
/// when a receiver falls behind, Tokio's `Lagged` error remains observable.
pub struct EventStream {
    receiver: broadcast::Receiver<ClientEvent>,
}

impl EventStream {
    /// Receives the next event, preserving Tokio broadcast lag semantics.
    pub async fn recv(&mut self) -> Result<ClientEvent, broadcast::error::RecvError> {
        self.receiver.recv().await
    }

    /// Tries to receive an event without waiting.
    pub fn try_recv(&mut self) -> Result<ClientEvent, broadcast::error::TryRecvError> {
        self.receiver.try_recv()
    }

    /// Creates an independent cursor at the current event boundary.
    pub fn resubscribe(&self) -> Self {
        Self {
            receiver: self.receiver.resubscribe(),
        }
    }

    /// Returns the number of events that can be retained by the facade relay.
    pub const fn capacity() -> usize {
        256
    }
}

impl From<broadcast::Receiver<ClientEvent>> for EventStream {
    fn from(receiver: broadcast::Receiver<ClientEvent>) -> Self {
        Self { receiver }
    }
}

/// Relays realtime events and tears down media when its owner loses authority.
pub(crate) async fn relay_realtime_events(
    weak: Weak<ClientInner>,
    mut receiver: broadcast::Receiver<RealtimeClientEvent>,
    sender: broadcast::Sender<ClientEvent>,
    generation: u64,
) {
    loop {
        let Some(inner) = weak.upgrade() else {
            break;
        };
        if inner
            .connection_generation
            .load(std::sync::atomic::Ordering::Acquire)
            != generation
        {
            break;
        }
        let event = match receiver.recv().await {
            Ok(event) => event,
            Err(broadcast::error::RecvError::Lagged(missed)) => {
                let _ = sender.send(ClientEvent::Error {
                    message: format!("realtime event relay lagged by {missed} events"),
                });
                let client = Client { inner };
                if let Err(error) = client.reconcile_voice_after_lag(generation).await {
                    let _ = sender.send(ClientEvent::Error {
                        message: error.to_string(),
                    });
                }
                continue;
            }
            Err(broadcast::error::RecvError::Closed) => break,
        };
        let voice_state_action = classify_voice_state_event(&event);
        let voice_lost_authority = match &event {
            RealtimeClientEvent::VoiceLost { authority } => Some(authority.clone()),
            _ => None,
        };
        let stop_voice = matches!(
            &event,
            RealtimeClientEvent::VoiceLost { .. }
                | RealtimeClientEvent::Disconnected { .. }
                | RealtimeClientEvent::StatusChanged(
                    ConnectionStatus::Reconnecting | ConnectionStatus::Closed
                )
        );
        // Ordinary disconnects first enter Reconnecting and retain opt-in
        // intent. A terminal Closed status covers explicit close, auth
        // revocation, and exhausted retries, so it must discard that intent.
        let closed_connection = matches!(
            &event,
            RealtimeClientEvent::StatusChanged(ConnectionStatus::Closed)
        );
        let rejoin_voice = matches!(
            &event,
            RealtimeClientEvent::StatusChanged(ConnectionStatus::Live)
        );
        let _ = sender.send(ClientEvent::from(event));
        let Some(inner) = weak.upgrade() else {
            break;
        };
        if inner
            .connection_generation
            .load(std::sync::atomic::Ordering::Acquire)
            != generation
        {
            continue;
        }
        let client = Client { inner };
        if closed_connection {
            client.clear_voice_intent();
        }
        if let Some(authority) = voice_lost_authority {
            // Only clear auto-rejoin intent if the lost authority belonged to
            // the currently active control connection (a live revocation or
            // removal). When a reconnecting socket fetches a replacement
            // snapshot after an ordinary disconnect, the old WS's authority
            // is expected to be absent and must not erase opt-in rejoin intent.
            let current_control_id = client
                .control_connection()
                .await
                .and_then(|control| control.id());
            if current_control_id == Some(authority.control_connection_id) {
                client.clear_voice_intent();
            }
        }
        if let Some(action) = voice_state_action {
            if let Err(error) = client
                .apply_voice_state_action(generation, action)
                .await
            {
                let _ = sender.send(ClientEvent::Error {
                    message: error.to_string(),
                });
            }
        }
        if stop_voice {
            if let Err(error) = client.stop_voice_transport_for(Some(generation)).await {
                let _ = sender.send(ClientEvent::Error {
                    message: error.to_string(),
                });
            }
        }
        if rejoin_voice {
            if let Err(error) = client.rejoin_voice_if_configured().await {
                let _ = sender.send(ClientEvent::Error {
                    message: error.to_string(),
                });
            }
        }
    }
}

/// Action required on the local voice session when an authoritative realtime
/// state event reports revocation, disconnect, channel deletion, or authority
/// clearance.
pub(crate) enum VoiceStateAction {
    /// Stop local transport if its session matches `session_id` (or any when
    /// `None`) with an optional revocation reason, and clear rejoin intent.
    RevokeOrClear {
        session_id: Option<VoiceSessionId>,
        revocation: Option<RevocationReason>,
    },
    /// Stop local transport if its channel matches `channel_id` and clear
    /// rejoin intent.
    ChannelDeleted { channel_id: Snowflake },
}

fn classify_voice_state_event(event: &RealtimeClientEvent) -> Option<VoiceStateAction> {
    let RealtimeClientEvent::State(state_event) = event else {
        return None;
    };
    match state_event.event_type.as_str() {
        "voice.revoked" => {
            let session_id = state_event
                .data
                .get("voice_session_id")
                .and_then(|v| v.as_str())
                .and_then(|s| VoiceSessionId::parse_hex(s).ok());
            let reason = match state_event.data.get("reason").and_then(|v| v.as_str()) {
                Some("session_replaced") => RevocationReason::Replaced,
                _ => RevocationReason::Revoked,
            };
            Some(VoiceStateAction::RevokeOrClear {
                session_id,
                revocation: Some(reason),
            })
        }
        "voice.disconnected" => {
            let session_id = state_event
                .data
                .get("voice_session_id")
                .and_then(|v| v.as_str())
                .and_then(|s| VoiceSessionId::parse_hex(s).ok());
            Some(VoiceStateAction::RevokeOrClear {
                session_id,
                revocation: None,
            })
        }
        "voice.authority.updated" => {
            let has_authority = state_event
                .data
                .get("authority")
                .is_some_and(|v| !v.is_null());
            if has_authority {
                return None;
            }
            let previous_session_id = state_event
                .data
                .get("previous_voice_session_id")
                .and_then(|v| v.as_str())
                .and_then(|s| VoiceSessionId::parse_hex(s).ok());
            Some(VoiceStateAction::RevokeOrClear {
                session_id: previous_session_id,
                revocation: None,
            })
        }
        "channel.deleted" => {
            let channel_id = state_event
                .data
                .get("entity_id")
                .or_else(|| state_event.data.get("channel_id"))
                .and_then(|v| v.as_str())
                .and_then(|s| s.parse::<Snowflake>().ok())
                .or(state_event.scope.id)?;
            Some(VoiceStateAction::ChannelDeleted { channel_id })
        }
        _ => None,
    }
}
