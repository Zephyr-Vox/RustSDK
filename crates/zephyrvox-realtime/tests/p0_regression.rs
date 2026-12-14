use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use tokio::{
    sync::{Mutex, Notify, mpsc},
    time::timeout,
};
use url::Url;
use zephyrvox_realtime::{
    BoxFuture, CloseReason, ControlConnection, RealtimeConfig, RealtimeError, RealtimeEvent,
    RealtimeProvider, StateStore, WebSocketConnector, WebSocketMessage, WebSocketSession,
};
use zephyrvox_types::{
    AccessToken, ConnectionStatus, Cursor, ErrorCode, Geid, Presence, SelfState, ServerInfo,
    SnapshotState, Snowflake, StateSnapshot, StateVersion, StreamEpoch, UserPresence,
};
use zephyrvox_wire::{ServerCard, WsCloseCode};

struct ChannelWs {
    inbound: mpsc::UnboundedReceiver<WebSocketMessage>,
    outbound: mpsc::UnboundedSender<WebSocketMessage>,
}

impl WebSocketSession for ChannelWs {
    fn send(&mut self, message: WebSocketMessage) -> BoxFuture<'_, Result<(), RealtimeError>> {
        let res = self
            .outbound
            .send(message)
            .map_err(|_| RealtimeError::Transport("closed".to_owned()));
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

struct QueueConnector {
    actions: Arc<Mutex<Vec<Result<ChannelWs, RealtimeError>>>>,
}

impl WebSocketConnector for QueueConnector {
    fn connect(
        &self,
        _url: Url,
        _token: &AccessToken,
    ) -> BoxFuture<'_, Result<Box<dyn WebSocketSession>, RealtimeError>> {
        let actions = Arc::clone(&self.actions);
        Box::pin(async move {
            let mut guard = actions.lock().await;
            if guard.is_empty() {
                return Err(RealtimeError::UpgradeRejected {
                    status: 401,
                    code: Some(ErrorCode::AuthTokenExpired),
                    message: "always 401".to_owned(),
                    retry_after: None,
                });
            }
            guard
                .remove(0)
                .map(|ws| Box::new(ws) as Box<dyn WebSocketSession>)
        })
    }
}

struct TestProvider {
    refresh_calls: Arc<AtomicUsize>,
    snap_gate: Option<Arc<Notify>>,
    snap_geid: Arc<AtomicUsize>,
}

impl RealtimeProvider for TestProvider {
    fn access_token(&self) -> BoxFuture<'_, Result<(AccessToken, u64), RealtimeError>> {
        Box::pin(async { Ok((AccessToken::new("tok-1").unwrap(), 1)) })
    }
    fn refresh_access(
        &self,
        _failed_generation: u64,
    ) -> BoxFuture<'_, Result<(AccessToken, u64), RealtimeError>> {
        let n = self.refresh_calls.fetch_add(1, Ordering::SeqCst) as u64 + 2;
        Box::pin(async move { Ok((AccessToken::new(format!("tok-{n}")).unwrap(), n)) })
    }
    fn fetch_snapshot(&self) -> BoxFuture<'_, Result<StateSnapshot, RealtimeError>> {
        let gate = self.snap_gate.clone();
        let geid = self.snap_geid.fetch_add(1, Ordering::SeqCst) as u64 + 1;
        Box::pin(async move {
            if geid > 1
                && let Some(g) = gate
            {
                g.notified().await;
            }
            let uid = Snowflake::new(1).unwrap();
            Ok(StateSnapshot {
                cursor: Cursor::new(format!("c{geid}")).unwrap(),
                stream_epoch: StreamEpoch::parse_hex("11111111111111111111111111111111").unwrap(),
                geid: Geid::new(geid),
                state_version: StateVersion::new(geid),
                state: SnapshotState {
                    server: ServerInfo {
                        name: "Z".to_owned(),
                        version: "1".to_owned(),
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
}

#[tokio::test]
async fn p0_disconnect_does_not_deadlock_when_event_channel_is_full() {
    let (in_tx, in_rx) = mpsc::unbounded_channel();
    let (out_tx, mut out_rx) = mpsc::unbounded_channel();
    let connector = Arc::new(QueueConnector {
        actions: Arc::new(Mutex::new(vec![Ok(ChannelWs {
            inbound: in_rx,
            outbound: out_tx,
        })])),
    });
    let provider = Arc::new(TestProvider {
        refresh_calls: Arc::new(AtomicUsize::new(0)),
        snap_gate: None,
        snap_geid: Arc::new(AtomicUsize::new(0)),
    });
    let card = ServerCard::parse("zephyrvox://127.0.0.1:8745?v=1").unwrap();
    let cfg = RealtimeConfig {
        event_capacity: 16,
        ..Default::default()
    };

    let (conn, _unpolled_events) =
        ControlConnection::connect_with_connector(card, cfg, connector, provider, StateStore::new())
            .unwrap();

    in_tx
        .send(WebSocketMessage::Text(
            r#"{"type":"connection.ready","data":{"control_connection_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","access_expires_in_ms":900000,"server_time":1000}}"#
                .to_owned(),
        ))
        .unwrap();
    let _ = timeout(Duration::from_secs(2), out_rx.recv()).await.unwrap();
    in_tx
        .send(WebSocketMessage::Text(
            r#"{"type":"sync.complete","data":{"sync_id":1,"cursor":"c1","stream_epoch":"11111111111111111111111111111111","geid":"1","state_version":"1"}}"#
                .to_owned(),
        ))
        .unwrap();

    // Wait until Live before flooding.
    let mut status_rx = conn.subscribe_status();
    timeout(Duration::from_secs(2), async {
        while *status_rx.borrow() != ConnectionStatus::Live {
            status_rx.changed().await.unwrap();
        }
    })
    .await
    .unwrap();

    // Flood 40 valid state events into the unpolled 16-slot event channel!
    for geid in 2..=41 {
        let ev = zephyrvox_types::StateEvent {
            geid: Geid::new(geid),
            cursor: Some(Cursor::new(format!("c{geid}")).unwrap()),
            scope: zephyrvox_types::Scope::Server,
            causation_id: None,
            server_time: 2000,
            kind: zephyrvox_types::StateEventKind::PresenceUpdated(UserPresence {
                id: Snowflake::new(1).unwrap(),
                nickname: "Alice".to_owned(),
                avatar: None,
                presence: Presence::online(),
            }),
        };
        let frame = serde_json::json!({
            "type": "state.event",
            "data": ev,
        });
        in_tx
            .send(WebSocketMessage::Text(frame.to_string()))
            .unwrap();
    }
    tokio::time::sleep(Duration::from_millis(60)).await;

    // disconnect() MUST finish promptly without deadlocking on the full event channel!
    timeout(Duration::from_millis(500), conn.disconnect())
        .await
        .expect("disconnect() deadlocked because event_tx channel was full");
    drop(_unpolled_events);
}

#[tokio::test]
async fn p0_repeated_401_upgrade_terminates_instead_of_infinite_refresh_loop() {
    let refresh_calls = Arc::new(AtomicUsize::new(0));
    let connector = Arc::new(QueueConnector {
        actions: Arc::new(Mutex::new(vec![])), // always returns 401 AuthTokenExpired
    });
    let provider = Arc::new(TestProvider {
        refresh_calls: Arc::clone(&refresh_calls),
        snap_gate: None,
        snap_geid: Arc::new(AtomicUsize::new(0)),
    });
    let card = ServerCard::parse("zephyrvox://127.0.0.1:8745?v=1").unwrap();
    let mut cfg = RealtimeConfig::default();
    cfg.reconnect_policy.initial_delay = Duration::from_millis(5);
    cfg.reconnect_policy.max_delay = Duration::from_millis(10);

    let (conn, mut events) =
        ControlConnection::connect_with_connector(card, cfg, connector, provider, StateStore::new())
            .unwrap();

    let closed = timeout(Duration::from_secs(2), async {
        while let Some(ev) = events.recv().await {
            if let RealtimeEvent::Closed(reason) = ev {
                return reason;
            }
        }
        panic!("event stream ended without Closed");
    })
    .await
    .expect("repeated 401 caused infinite refresh loop instead of terminating!");

    assert!(matches!(closed, CloseReason::AuthExpired(_)));
    assert!(
        refresh_calls.load(Ordering::SeqCst) <= 3,
        "refresh_calls should be bounded, got {}",
        refresh_calls.load(Ordering::SeqCst)
    );
    assert_eq!(conn.status(), ConnectionStatus::Closed);
}

#[tokio::test]
async fn p0_stale_sync_complete_ignored_while_snapshot_fetch_in_flight() {
    let (in_tx, in_rx) = mpsc::unbounded_channel();
    let (out_tx, mut out_rx) = mpsc::unbounded_channel();
    let snap_gate = Arc::new(Notify::new());
    let connector = Arc::new(QueueConnector {
        actions: Arc::new(Mutex::new(vec![Ok(ChannelWs {
            inbound: in_rx,
            outbound: out_tx,
        })])),
    });
    let provider = Arc::new(TestProvider {
        refresh_calls: Arc::new(AtomicUsize::new(0)),
        snap_gate: Some(Arc::clone(&snap_gate)),
        snap_geid: Arc::new(AtomicUsize::new(0)),
    });
    let card = ServerCard::parse("zephyrvox://127.0.0.1:8745?v=1").unwrap();
    let (conn, _events) = ControlConnection::connect_with_connector(
        card,
        RealtimeConfig::default(),
        connector,
        provider,
        StateStore::new(),
    )
    .unwrap();

    in_tx
        .send(WebSocketMessage::Text(
            r#"{"type":"connection.ready","data":{"control_connection_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","access_expires_in_ms":900000,"server_time":1000}}"#
                .to_owned(),
        ))
        .unwrap();
    let _ = timeout(Duration::from_secs(2), out_rx.recv()).await.unwrap();
    in_tx
        .send(WebSocketMessage::Text(
            r#"{"type":"sync.complete","data":{"sync_id":1,"cursor":"c1","stream_epoch":"11111111111111111111111111111111","geid":"1","state_version":"1"}}"#
                .to_owned(),
        ))
        .unwrap();
    let mut rx = conn.subscribe_status();
    timeout(Duration::from_secs(2), async {
        while *rx.borrow() != ConnectionStatus::Live {
            rx.changed().await.unwrap();
        }
    })
    .await
    .unwrap();

    // Trigger SyncRequired -> snapshot fetch #2 is now paused on snap_gate!
    in_tx
        .send(WebSocketMessage::Text(
            r#"{"type":"sync.required","data":{"sync_id":1,"reason":"visibility_changed","jitter_ms":0}}"#
                .to_owned(),
        ))
        .unwrap();
    timeout(Duration::from_secs(2), async {
        while *rx.borrow() != ConnectionStatus::Syncing {
            rx.changed().await.unwrap();
        }
    })
    .await
    .unwrap();

    // A late/stale sync.complete with sync_id=1 arrives BEFORE snapshot #2 finishes!
    in_tx
        .send(WebSocketMessage::Text(
            r#"{"type":"sync.complete","data":{"sync_id":1,"cursor":"c1","stream_epoch":"11111111111111111111111111111111","geid":"1","state_version":"1"}}"#
                .to_owned(),
        ))
        .unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        conn.status(),
        ConnectionStatus::Syncing,
        "stale sync.complete(sync_id=1) during in-flight resync snapshot must NOT switch to Live!"
    );

    snap_gate.notify_one();
    conn.disconnect().await;
}

#[tokio::test]
async fn p0_close_code_4005_replaced_is_not_reported_as_client_disconnected() {
    let (in_tx, in_rx) = mpsc::unbounded_channel();
    let (out_tx, _out_rx) = mpsc::unbounded_channel();
    let connector = Arc::new(QueueConnector {
        actions: Arc::new(Mutex::new(vec![Ok(ChannelWs {
            inbound: in_rx,
            outbound: out_tx,
        })])),
    });
    let provider = Arc::new(TestProvider {
        refresh_calls: Arc::new(AtomicUsize::new(0)),
        snap_gate: None,
        snap_geid: Arc::new(AtomicUsize::new(0)),
    });
    let card = ServerCard::parse("zephyrvox://127.0.0.1:8745?v=1").unwrap();
    let (conn, mut events) = ControlConnection::connect_with_connector(
        card,
        RealtimeConfig::default(),
        connector,
        provider,
        StateStore::new(),
    )
    .unwrap();

    in_tx
        .send(WebSocketMessage::Close(Some((
            WsCloseCode::Replaced.as_u16(),
            "replaced by newer connection".to_owned(),
        ))))
        .unwrap();

    let closed = timeout(Duration::from_secs(2), async {
        while let Some(ev) = events.recv().await {
            if let RealtimeEvent::Closed(reason) = ev {
                return reason;
            }
        }
        panic!("missing Closed event");
    })
    .await
    .unwrap();

    assert_ne!(
        closed,
        CloseReason::ClientDisconnected,
        "server 4005 Replaced must not be misclassified as ClientDisconnected"
    );
    assert_eq!(conn.status(), ConnectionStatus::Closed);
}

#[tokio::test]
async fn p0_auth_update_uses_access_token_field_and_renews_in_place() {
    let (in_tx, in_rx) = mpsc::unbounded_channel();
    let (out_tx, mut out_rx) = mpsc::unbounded_channel();
    let connector = Arc::new(QueueConnector {
        actions: Arc::new(Mutex::new(vec![Ok(ChannelWs {
            inbound: in_rx,
            outbound: out_tx,
        })])),
    });
    let provider = Arc::new(TestProvider {
        refresh_calls: Arc::new(AtomicUsize::new(0)),
        snap_gate: None,
        snap_geid: Arc::new(AtomicUsize::new(0)),
    });
    let card = ServerCard::parse("zephyrvox://127.0.0.1:8745?v=1").unwrap();
    let (conn, _events) = ControlConnection::connect_with_connector(
        card,
        RealtimeConfig::default(),
        connector,
        provider,
        StateStore::new(),
    )
    .unwrap();

    // Short 2s TTL triggers proactive renewal at 75% (~1.5s) on the live socket.
    in_tx
        .send(WebSocketMessage::Text(
            r#"{"type":"connection.ready","data":{"control_connection_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","access_expires_in_ms":2000,"server_time":1000}}"#
                .to_owned(),
        ))
        .unwrap();
    let _hello = timeout(Duration::from_secs(2), out_rx.recv())
        .await
        .unwrap()
        .unwrap();
    in_tx
        .send(WebSocketMessage::Text(
            r#"{"type":"sync.complete","data":{"sync_id":1,"cursor":"c1","stream_epoch":"11111111111111111111111111111111","geid":"1","state_version":"1"}}"#
                .to_owned(),
        ))
        .unwrap();

    let auth_update_frame = timeout(Duration::from_secs(4), async {
        loop {
            match out_rx.recv().await.expect("socket stayed open") {
                WebSocketMessage::Text(t) => {
                    let v: serde_json::Value = serde_json::from_str(&t).unwrap();
                    if v["type"] == "auth.update" {
                        return v;
                    }
                }
                _ => continue,
            }
        }
    })
    .await
    .expect("proactive auth.update must fire before access token expires");

    assert_eq!(
        auth_update_frame["data"]["access_token"], "tok-2",
        "auth.update must send `access_token` matching Protocol v1 server schema"
    );
    assert!(
        auth_update_frame["data"].get("token").is_none(),
        "auth.update must not use deprecated `token` field"
    );

    let req_id = auth_update_frame["request_id"].as_str().unwrap();
    in_tx
        .send(WebSocketMessage::Text(format!(
            r#"{{"type":"command.ok","request_id":"{req_id}","data":{{"command_type":"auth.update","access_expires_in_ms":900000,"access_expires_at":901000,"server_time":1000}}}}"#
        )))
        .unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(
        conn.status(),
        ConnectionStatus::Live,
        "in-place auth.update renewal must keep the WebSocket Live without reconnecting"
    );
    conn.disconnect().await;
}
