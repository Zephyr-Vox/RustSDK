use std::{collections::VecDeque, sync::Arc};

use tokio::sync::{Mutex, mpsc};
use url::Url;
use zephyrvox_realtime::{
    BoxFuture, RealtimeError, WebSocketConnector, WebSocketMessage, WebSocketSession,
};
use zephyrvox_types::{
    AccessToken, AuthRevokedReason, ControlConnectionId, Cursor, Geid, StateEvent, StateVersion,
    StreamEpoch,
};
use zephyrvox_wire::WsCloseCode;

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
pub struct MockWsHandle {
    to_client: mpsc::UnboundedSender<WebSocketMessage>,
    from_client: mpsc::UnboundedReceiver<WebSocketMessage>,
}

impl MockWsHandle {
    /// Sends a raw [`WebSocketMessage`] to the client.
    pub fn send(&self, msg: WebSocketMessage) {
        let _ = self.to_client.send(msg);
    }

    /// Sends a JSON text frame to the client.
    pub fn send_json(&self, value: &serde_json::Value) {
        self.send(WebSocketMessage::Text(value.to_string()));
    }

    /// Sends a Protocol v1 `connection.ready` frame.
    pub fn send_ready(&self, control_id: ControlConnectionId, access_expires_in_ms: i64) {
        self.send_json(&serde_json::json!({
            "type": "connection.ready",
            "data": {
                "control_connection_id": control_id,
                "access_expires_in_ms": access_expires_in_ms,
                "server_time": 1_000_000,
            }
        }));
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
        self.send_json(&serde_json::json!({
            "type": "sync.complete",
            "data": {
                "sync_id": sync_id,
                "cursor": cursor,
                "stream_epoch": stream_epoch,
                "geid": geid,
                "state_version": state_version,
            }
        }));
    }

    /// Sends a Protocol v1 `state.event` frame.
    pub fn send_state_event(&self, event: &StateEvent) {
        self.send_json(&serde_json::json!({
            "type": "state.event",
            "data": event,
        }));
    }

    /// Sends a Protocol v1 `auth.revoked` frame followed by close code `4002`.
    pub fn send_auth_revoked(&self, reason: AuthRevokedReason) {
        self.send_json(&serde_json::json!({
            "type": "auth.revoked",
            "data": { "reason": reason }
        }));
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
    pub async fn recv_json(&mut self) -> Option<serde_json::Value> {
        while let Some(msg) = self.recv().await {
            if let WebSocketMessage::Text(text) = msg {
                return serde_json::from_str(&text).ok();
            }
        }
        None
    }
}

/// Queue-backed [`WebSocketConnector`] recording dialed URLs for deterministic tests.
#[derive(Clone, Default)]
pub struct MockWsConnector {
    dialed_urls: Arc<Mutex<Vec<Url>>>,
    sessions: Arc<Mutex<VecDeque<ChannelSession>>>,
}

impl MockWsConnector {
    /// Creates an empty mock WebSocket connector.
    pub fn new() -> Self {
        Self::default()
    }

    /// Queues one mock session and returns its server-side [`MockWsHandle`].
    pub async fn enqueue_session(&self) -> MockWsHandle {
        let (to_client, inbound) = mpsc::unbounded_channel();
        let (outbound, from_client) = mpsc::unbounded_channel();
        self.sessions
            .lock()
            .await
            .push_back(ChannelSession { inbound, outbound });
        MockWsHandle {
            to_client,
            from_client,
        }
    }

    /// Returns every dialed WebSocket URL in order.
    pub async fn dialed_urls(&self) -> Vec<Url> {
        self.dialed_urls.lock().await.clone()
    }
}

impl WebSocketConnector for MockWsConnector {
    fn connect(
        &self,
        url: Url,
        _token: &AccessToken,
    ) -> BoxFuture<'_, Result<Box<dyn WebSocketSession>, RealtimeError>> {
        let dialed_urls = Arc::clone(&self.dialed_urls);
        let sessions = Arc::clone(&self.sessions);
        Box::pin(async move {
            dialed_urls.lock().await.push(url);
            let session = sessions.lock().await.pop_front().ok_or_else(|| {
                RealtimeError::Transport("no mock WebSocket session queued".to_owned())
            })?;
            Ok(Box::new(session) as Box<dyn WebSocketSession>)
        })
    }
}
