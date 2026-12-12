use std::{
    collections::VecDeque,
    fmt,
    sync::{Arc, Mutex},
};

use serde::Serialize;
use tokio::sync::mpsc;
use url::Url;
use zephyrvox_realtime::{
    BoxFuture, RealtimeError, WebSocketConnector, WebSocketMessage, WebSocketSession,
};
use zephyrvox_types::{
    AccessToken, AuthRevokedReason, ControlConnectionId, Cursor, Geid, StateEvent, StateVersion,
    StreamEpoch,
};
use zephyrvox_wire::WsCloseCode;

#[derive(Serialize)]
struct WireFrame<'a, T: Serialize> {
    #[serde(rename = "type")]
    frame_type: &'static str,
    data: &'a T,
}

#[derive(Serialize)]
struct ReadyData {
    control_connection_id: ControlConnectionId,
    access_expires_in_ms: i64,
    server_time: i64,
}

#[derive(Serialize)]
struct SyncCompleteData<'a> {
    sync_id: u64,
    cursor: &'a Cursor,
    stream_epoch: StreamEpoch,
    geid: Geid,
    state_version: StateVersion,
}

#[derive(Serialize)]
struct AuthRevokedData<'a> {
    reason: &'a AuthRevokedReason,
}

struct ChannelSession {
    inbound: mpsc::UnboundedReceiver<WebSocketMessage>,
    outbound: mpsc::UnboundedSender<WebSocketMessage>,
}

impl WebSocketSession for ChannelSession {
    fn send(&mut self, message: WebSocketMessage) -> BoxFuture<'_, Result<(), RealtimeError>> {
        let res = self
            .outbound
            .send(message)
            .map_err(|_| RealtimeError::Transport("mock WS handle dropped".to_owned()));
        Box::pin(async move { res })
    }

    fn next_message(&mut self) -> BoxFuture<'_, Result<Option<WebSocketMessage>, RealtimeError>> {
        Box::pin(async move { Ok(self.inbound.recv().await) })
    }

    fn close(&mut self, code: u16, reason: String) -> BoxFuture<'_, Result<(), RealtimeError>> {
        let _ = self
            .outbound
            .send(WebSocketMessage::Close(Some((code, reason))));
        Box::pin(async { Ok(()) })
    }
}

/// Server-side handle for driving one mock WebSocket session in tests.
#[derive(Debug)]
pub struct MockWsHandle {
    to_client: mpsc::UnboundedSender<WebSocketMessage>,
    from_client: mpsc::UnboundedReceiver<WebSocketMessage>,
}

impl MockWsHandle {
    /// Sends a raw [`WebSocketMessage`] to the client.
    pub fn send(&self, msg: WebSocketMessage) {
        let _ = self.to_client.send(msg);
    }

    /// Sends a serializable JSON text frame to the client.
    pub fn send_json<T: Serialize + ?Sized>(&self, value: &T) {
        let text = serde_json::to_string(value).expect("serialize mock WS frame");
        self.send(WebSocketMessage::Text(text));
    }

    /// Sends a Protocol v1 `connection.ready` frame.
    pub fn send_ready(&self, control_id: ControlConnectionId, access_expires_in_ms: i64) {
        self.send_json(&WireFrame {
            frame_type: "connection.ready",
            data: &ReadyData {
                control_connection_id: control_id,
                access_expires_in_ms,
                server_time: 1_000_000,
            },
        });
    }

    /// Sends a Protocol v1 `sync.complete` frame.
    pub fn send_sync_complete(
        &self,
        sync_id: u64,
        cursor: &Cursor,
        stream_epoch: StreamEpoch,
        geid: Geid,
        state_version: StateVersion,
    ) {
        self.send_json(&WireFrame {
            frame_type: "sync.complete",
            data: &SyncCompleteData {
                sync_id,
                cursor,
                stream_epoch,
                geid,
                state_version,
            },
        });
    }

    /// Sends a Protocol v1 `state.event` frame.
    pub fn send_state_event(&self, event: &StateEvent) {
        self.send_json(&WireFrame {
            frame_type: "state.event",
            data: event,
        });
    }

    /// Sends a Protocol v1 `auth.revoked` frame followed by close code `4002`.
    pub fn send_auth_revoked(&self, reason: AuthRevokedReason) {
        self.send_json(&WireFrame {
            frame_type: "auth.revoked",
            data: &AuthRevokedData { reason: &reason },
        });
        self.send(WebSocketMessage::Close(Some((
            WsCloseCode::AuthRevoked.as_u16(),
            reason.as_str().to_owned(),
        ))));
    }

    /// Receives the next frame sent by the client.
    pub async fn recv(&mut self) -> Option<WebSocketMessage> {
        self.from_client.recv().await
    }

    /// Receives the next client text frame and decodes it as JSON.
    ///
    /// Returns `None` if the client closed the connection, `Some(Ok(value))` for
    /// valid JSON text frames, or `Some(Err(err))` if the client sent malformed JSON.
    pub async fn recv_json(&mut self) -> Option<Result<serde_json::Value, serde_json::Error>> {
        while let Some(msg) = self.recv().await {
            if let WebSocketMessage::Text(text) = msg {
                return Some(serde_json::from_str(&text));
            }
        }
        None
    }
}

/// Queue-backed [`WebSocketConnector`] recording dialed URLs and access tokens for tests.
#[derive(Clone, Default)]
pub struct MockWsConnector {
    dialed: Arc<Mutex<Vec<(Url, AccessToken)>>>,
    outcomes: Arc<Mutex<VecDeque<Result<ChannelSession, RealtimeError>>>>,
}

impl fmt::Debug for MockWsConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let dialed_count = self.dialed.lock().unwrap_or_else(|e| e.into_inner()).len();
        let queued = self
            .outcomes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len();
        f.debug_struct("MockWsConnector")
            .field("dialed_count", &dialed_count)
            .field("queued_outcomes", &queued)
            .finish()
    }
}

impl MockWsConnector {
    /// Creates an empty mock WebSocket connector.
    pub fn new() -> Self {
        Self::default()
    }

    /// Queues one mock session and returns its server-side [`MockWsHandle`].
    pub fn enqueue_session(&self) -> MockWsHandle {
        let (to_client, inbound) = mpsc::unbounded_channel();
        let (outbound, from_client) = mpsc::unbounded_channel();
        self.outcomes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push_back(Ok(ChannelSession { inbound, outbound }));
        MockWsHandle {
            to_client,
            from_client,
        }
    }

    /// Queues a dial error (e.g., [`RealtimeError::TlsPinMismatch`] or transport failure).
    pub fn enqueue_error(&self, err: RealtimeError) {
        self.outcomes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push_back(Err(err));
    }

    /// Returns every dialed WebSocket URL in order.
    pub fn dialed_urls(&self) -> Vec<Url> {
        self.dialed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|(url, _)| url.clone())
            .collect()
    }

    /// Returns every dialed `(Url, AccessToken)` pair in order.
    pub fn dialed_connections(&self) -> Vec<(Url, AccessToken)> {
        self.dialed.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

impl WebSocketConnector for MockWsConnector {
    fn connect(
        &self,
        url: Url,
        token: &AccessToken,
    ) -> BoxFuture<'_, Result<Box<dyn WebSocketSession>, RealtimeError>> {
        self.dialed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((url, token.clone()));
        let next = self
            .outcomes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pop_front()
            .unwrap_or_else(|| {
                Err(RealtimeError::Transport(
                    "no mock WebSocket session queued".to_owned(),
                ))
            });
        Box::pin(async move { next.map(|session| Box::new(session) as Box<dyn WebSocketSession>) })
    }
}
