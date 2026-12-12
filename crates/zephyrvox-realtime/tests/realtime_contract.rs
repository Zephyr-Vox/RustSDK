use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use tokio::{
    sync::{Mutex, mpsc},
    time::timeout,
};
use url::Url;
use zephyrvox_realtime::{
    BoxFuture, CloseReason, ControlConnection, RealtimeConfig, RealtimeError, RealtimeEvent,
    RealtimeProvider, StateStore, WebSocketConnector, WebSocketMessage, WebSocketSession,
};
use zephyrvox_types::{
    AccessToken, AuthRevokedReason, ConnectionStatus, Cursor, Geid, Presence, SelfState,
    ServerInfo, SnapshotState, Snowflake, StateSnapshot, StateVersion, StreamEpoch, UserPresence,
};
use zephyrvox_wire::{ServerCard, WsCloseCode};

struct ChannelWsSession {
    inbound: mpsc::UnboundedReceiver<WebSocketMessage>,
    outbound: mpsc::UnboundedSender<WebSocketMessage>,
}

impl WebSocketSession for ChannelWsSession {
    fn send(&mut self, message: WebSocketMessage) -> BoxFuture<'_, Result<(), RealtimeError>> {
        let res = self
            .outbound
            .send(message)
            .map_err(|_| RealtimeError::Transport("mock peer dropped".to_owned()));
        Box::pin(async move { res })
    }

    fn next_message(&mut self) -> BoxFuture<'_, Result<Option<WebSocketMessage>, RealtimeError>> {
        Box::pin(async move { Ok(self.inbound.recv().await) })
    }

    fn close(&mut self, code: u16, reason: String) -> BoxFuture<'_, Result<(), RealtimeError>> {
        let _ = self.outbound.send(WebSocketMessage::Close(Some((code, reason))));
        Box::pin(async { Ok(()) })
    }
}

struct MockConnector {
    urls: Arc<Mutex<Vec<Url>>>,
    sessions: Arc<Mutex<Vec<ChannelWsSession>>>,
}

impl WebSocketConnector for MockConnector {
    fn connect(
        &self,
        url: Url,
        _token: &AccessToken,
    ) -> BoxFuture<'_, Result<Box<dyn WebSocketSession>, RealtimeError>> {
        let urls = Arc::clone(&self.urls);
        let sessions = Arc::clone(&self.sessions);
        Box::pin(async move {
            urls.lock().await.push(url);
            let mut guard = sessions.lock().await;
            if guard.is_empty() {
                return Err(RealtimeError::Transport("no mock session queued".to_owned()));
            }
            Ok(Box::new(guard.remove(0)) as Box<dyn WebSocketSession>)
        })
    }
}

struct MockProvider {
    epoch_callbacks: Arc<AtomicUsize>,
    snap_geid: Arc<AtomicUsize>,
}

impl RealtimeProvider for MockProvider {
    fn access_token(&self) -> BoxFuture<'_, Result<(AccessToken, u64), RealtimeError>> {
        Box::pin(async { Ok((AccessToken::new("access-1").unwrap(), 1)) })
    }

    fn refresh_access(
        &self,
        _failed_generation: u64,
    ) -> BoxFuture<'_, Result<(AccessToken, u64), RealtimeError>> {
        Box::pin(async { Ok((AccessToken::new("access-2").unwrap(), 2)) })
    }

    fn fetch_snapshot(&self) -> BoxFuture<'_, Result<StateSnapshot, RealtimeError>> {
        let geid = self.snap_geid.fetch_add(1, Ordering::SeqCst) as u64 + 1;
        Box::pin(async move {
            let uid = Snowflake::new(1).unwrap();
            Ok(StateSnapshot {
                cursor: Cursor::new(format!("cursor_{geid}")).unwrap(),
                stream_epoch: StreamEpoch::parse_hex("11111111111111111111111111111111").unwrap(),
                geid: Geid::new(geid),
                state_version: StateVersion::new(geid),
                state: SnapshotState {
                    server: ServerInfo {
                        name: "ZephyrVox".to_owned(),
                        version: "0.1.0".to_owned(),
                    },
                    self_state: SelfState {
                        user_id: uid,
                        username: "alice".to_owned(),
                        server_role_keys: vec![],
                        server_permissions: vec![],
                        scoped_permissions: Default::default(),
                        active_mutes: vec![],
                        voice_authority: None,
                    },
                    users: vec![UserPresence {
                        id: uid,
                        nickname: "Alice".to_owned(),
                        avatar: None,
                        presence: Presence::online(),
                    }],
                    roles: vec![],
                    groups: vec![],
                    channels: vec![],
                    voice_memberships: vec![],
                },
            })
        })
    }

    fn on_epoch_changed(&self) -> BoxFuture<'_, ()> {
        self.epoch_callbacks.fetch_add(1, Ordering::SeqCst);
        Box::pin(async {})
    }
}

#[tokio::test]
async fn live_inplace_resync_replaces_query_and_typed_auth_revoked() {
    let (s1_in_tx, s1_in_rx) = mpsc::unbounded_channel();
    let (s1_out_tx, mut s1_out_rx) = mpsc::unbounded_channel();
    let (s2_in_tx, s2_in_rx) = mpsc::unbounded_channel();
    let (s2_out_tx, mut s2_out_rx) = mpsc::unbounded_channel();

    let urls = Arc::new(Mutex::new(Vec::new()));
    let connector = Arc::new(MockConnector {
        urls: Arc::clone(&urls),
        sessions: Arc::new(Mutex::new(vec![
            ChannelWsSession {
                inbound: s1_in_rx,
                outbound: s1_out_tx,
            },
            ChannelWsSession {
                inbound: s2_in_rx,
                outbound: s2_out_tx,
            },
        ])),
    });
    let epoch_callbacks = Arc::new(AtomicUsize::new(0));
    let provider = Arc::new(MockProvider {
        epoch_callbacks: Arc::clone(&epoch_callbacks),
        snap_geid: Arc::new(AtomicUsize::new(0)),
    });
    let store = StateStore::new();
    let card = ServerCard::parse("zephyrvox://127.0.0.1:8745?v=1").unwrap();
    let mut cfg = RealtimeConfig {
        initial_presence: Some(Presence::invisible()),
        ..Default::default()
    };
    cfg.reconnect_policy.initial_delay = Duration::from_millis(10);

    let (conn, mut events) =
        ControlConnection::connect_with_connector(card, cfg, connector, provider, store.clone())
            .unwrap();

    // 1. Server sends connection.ready -> client fetches snapshot and sends sync.hello(sync_id=1) with initial_presence=invisible.
    s1_in_tx
        .send(WebSocketMessage::Text(
            r#"{"type":"connection.ready","data":{"control_connection_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","access_expires_in_ms":900000,"server_time":1000}}"#
                .to_owned(),
        ))
        .unwrap();

    let hello1 = match timeout(Duration::from_secs(2), s1_out_rx.recv())
        .await
        .unwrap()
        .unwrap()
    {
        WebSocketMessage::Text(t) => serde_json::from_str::<serde_json::Value>(&t).unwrap(),
        other => panic!("expected sync.hello, got {other:?}"),
    };
    assert_eq!(hello1["type"], "sync.hello");
    assert_eq!(hello1["data"]["sync_id"], 1);
    assert_eq!(hello1["data"]["initial_presence"]["status"], "invisible");

    // 2. Server completes sync_id=1 -> Live.
    s1_in_tx
        .send(WebSocketMessage::Text(
            r#"{"type":"sync.complete","data":{"sync_id":1,"cursor":"cursor_1","stream_epoch":"11111111111111111111111111111111","geid":"1","state_version":"1"}}"#
                .to_owned(),
        ))
        .unwrap();

    loop {
        if matches!(
            timeout(Duration::from_secs(2), events.recv())
                .await
                .unwrap()
                .unwrap(),
            RealtimeEvent::Live { .. }
        ) {
            break;
        }
    }
    assert_eq!(conn.status(), ConnectionStatus::Live);

    // 3. Server triggers Live in-place resync (epoch_changed) -> client invokes on_epoch_changed,
    // fetches fresh snapshot, and sends sync.hello(sync_id=2) on the SAME socket!
    s1_in_tx
        .send(WebSocketMessage::Text(
            r#"{"type":"sync.required","data":{"sync_id":1,"reason":"epoch_changed","jitter_ms":0}}"#
                .to_owned(),
        ))
        .unwrap();
    let hello2 = match timeout(Duration::from_secs(2), s1_out_rx.recv())
        .await
        .unwrap()
        .unwrap()
    {
        WebSocketMessage::Text(t) => serde_json::from_str::<serde_json::Value>(&t).unwrap(),
        other => panic!("expected resync sync.hello, got {other:?}"),
    };
    assert_eq!(hello2["data"]["sync_id"], 2);
    assert_eq!(epoch_callbacks.load(Ordering::SeqCst), 1);

    // 4. Server drops socket 1 with 4007 (ServerShuttingDown) -> client reconnects with ?replaces=aaaa...
    s1_in_tx
        .send(WebSocketMessage::Close(Some((
            WsCloseCode::ServerShuttingDown.as_u16(),
            "restarting".to_owned(),
        ))))
        .unwrap();

    // Wait for session 2 connection ready -> auth.revoked(banned) + 4002!
    s2_in_tx
        .send(WebSocketMessage::Text(
            r#"{"type":"connection.ready","data":{"control_connection_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","access_expires_in_ms":900000,"server_time":2000}}"#
                .to_owned(),
        ))
        .unwrap();
    let _ = timeout(Duration::from_secs(2), s2_out_rx.recv())
        .await
        .unwrap();

    let dialed = urls.lock().await;
    assert_eq!(dialed.len(), 2);
    assert_eq!(
        dialed[1].query(),
        Some("replaces=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
    );
    drop(dialed);

    s2_in_tx
        .send(WebSocketMessage::Text(
            r#"{"type":"auth.revoked","data":{"reason":"banned"}}"#.to_owned(),
        ))
        .unwrap();
    s2_in_tx
        .send(WebSocketMessage::Close(Some((
            WsCloseCode::AuthRevoked.as_u16(),
            "banned".to_owned(),
        ))))
        .unwrap();

    let mut saw_revoked = false;
    let mut saw_closed = false;
    while !saw_closed {
        match timeout(Duration::from_secs(2), events.recv())
            .await
            .unwrap()
            .unwrap()
        {
            RealtimeEvent::AuthRevoked(AuthRevokedReason::Banned) => saw_revoked = true,
            RealtimeEvent::Closed(CloseReason::AuthRevoked(AuthRevokedReason::Banned)) => {
                saw_closed = true
            }
            _ => {}
        }
    }
    assert!(saw_revoked);
    assert_eq!(
        conn.last_terminal_error(),
        Some(CloseReason::AuthRevoked(AuthRevokedReason::Banned))
    );
    assert_eq!(conn.status(), ConnectionStatus::Closed);
}
