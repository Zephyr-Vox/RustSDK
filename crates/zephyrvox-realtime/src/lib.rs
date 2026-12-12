//! Protocol v1 WebSocket realtime state-sync engine and voice signaling client.
//!
//! Features:
//! - Monotonic `sync_id` state machine supporting live in-place resync (`sync.hello(k+1)`)
//! - Non-blocking background snapshot fetch during resync so Ping/Pong and `auth.update` stay responsive
//! - `?replaces=<old_control_connection_id>` fast zombie-connection replacement on reconnect
//! - Cold-start `initial_presence` support
//! - Monotonic-clock access-token renewal with generation-based refresh deduplication
//! - Equal-Jitter reconnect backoff honoring `Retry-After` and `reconnect_now()` wakeups
//! - Built-in WS voice commands (`voice.join`, `voice.attach`, `voice.leave`)
//! - Shared TLS SPKI pin verification via [`zephyrvox_wire::tls`]

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod config;
mod connection;
mod engine;
mod error;
mod frame;
mod provider;
mod state_store;
mod transport;

pub use config::{RealtimeConfig, ReconnectPolicy};
pub use connection::ControlConnection;
pub use engine::RealtimeEvent;
pub use error::{CloseReason, RealtimeError};
pub use frame::{
    AuthUpdateAck, PresenceSetAck, VoiceAttachAck, VoiceJoinAck, VoiceLeaveAck,
};
pub use provider::{BoxFuture, RealtimeProvider};
pub use state_store::StateStore;
pub use transport::{
    TokioTungsteniteConnector, WebSocketConnector, WebSocketMessage, WebSocketSession,
};
