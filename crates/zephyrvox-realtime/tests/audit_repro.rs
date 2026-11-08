mod support;

use std::{collections::VecDeque, sync::Arc, time::Duration};

use serde_json::Value;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::{Mutex, mpsc},
};
use zephyrvox_realtime::{
    ConnectionStatus, ControlConnection, RealtimeConfig, RealtimeError, ReconnectPolicy,
    ServerFrame, StateStore, SyncComplete, SyncMachine, TokioTungsteniteConnector,
    WebSocketConnector, WebSocketMessage, parse_server_frame,
};
use zephyrvox_types::{Cursor, EventScope, Presence, Snowflake, UserPresence};
use zephyrvox_wire::{ServerCard, TransportScheme};

use support::{
    FakeConnector, FakeProvider, FakeSession, control_id, empty_client_state, snapshot, state_event,
};

/// P0-3: CommunityServer rejects any sync.hello after entering syncPhaseLive
/// with close code 4004. Visibility transitions on a live socket must be
/// projected incrementally without sending sync.hello on the live socket.
#[tokio::test]
async fn repro_p0_3_visibility_transition_must_not_send_sync_hello_on_live_ws() {
    let card = ServerCard::new("localhost", 18080, TransportScheme::Plain, None, None).unwrap();
    let (incoming_tx, incoming_rx) = mpsc::channel(16);
    let (outgoing_tx, mut outgoing_rx) = mpsc::channel(16);

    incoming_tx
        .send(WebSocketMessage::Text(
            r#"{"type":"connection.ready","data":{"control_connection_id":"00000000000000000000000000000011","access_expires_at":4102444800000}}"#
                .to_owned(),
        ))
        .await
        .unwrap();

    let connector = Arc::new(FakeConnector {
        sessions: Arc::new(Mutex::new(VecDeque::from([FakeSession {
            incoming: incoming_rx,
            outgoing: outgoing_tx,
        }]))),
    });
    let config = RealtimeConfig::new().with_reconnect_policy(ReconnectPolicy::disabled());
    let connection =
        ControlConnection::connect_with_connector(Arc::new(FakeProvider), card, config, connector)
            .await
            .unwrap();

    // First sync.hello -> server enters syncPhaseLive and sends sync.complete.
    let first_hello: Value =
        serde_json::from_str(&outgoing_rx.recv().await.unwrap()).expect("hello");
    assert_eq!(first_hello["type"], "sync.hello");
    incoming_tx
        .send(WebSocketMessage::Text(
            r#"{"type":"sync.complete","data":{"cursor":"cursor-0"}}"#.to_owned(),
        ))
        .await
        .unwrap();
    connection.wait_until_live().await.unwrap();

    // Server sends a complete visibility grant sequence for a private group + channel.
    let frames = [
        serde_json::json!({
            "type": "state.event",
            "geid": "1",
            "cursor": "cursor-1",
            "class": "state",
            "scope": {"type": "group", "id": "10"},
            "event_type": "visibility.grant.begin",
            "server_time": 1700000000001_i64,
            "data": {"scope": {"type": "group", "id": "10"}}
        }),
        serde_json::json!({
            "type": "state.event",
            "geid": "2",
            "cursor": "cursor-2",
            "class": "state",
            "scope": {"type": "group", "id": "10"},
            "event_type": "visibility.fragment",
            "server_time": 1700000000002_i64,
            "data": {
                "fragment_id": "1-2-group:10",
                "scope": {"type": "group", "id": "10"},
                "part_index": 0,
                "part_count": 1,
                "data": {
                    "group": {"id": "10", "name": "Secret", "position": 1, "visibility": "private", "version": "1"},
                    "visible_child_ids": ["11"]
                }
            }
        }),
        serde_json::json!({
            "type": "state.event",
            "geid": "3",
            "cursor": "cursor-3",
            "class": "state",
            "scope": {"type": "group", "id": "10"},
            "event_type": "visibility.granted",
            "server_time": 1700000000003_i64,
            "data": {"scope": {"type": "group", "id": "10"}}
        }),
        serde_json::json!({
            "type": "state.event",
            "geid": "4",
            "cursor": "cursor-4",
            "class": "state",
            "scope": {"type": "server"},
            "event_type": "visibility.transition.complete",
            "server_time": 1700000000004_i64,
            "data": {"changed_scope_ids_digest": "abcd"}
        }),
    ];
    for frame in frames {
        incoming_tx
            .send(WebSocketMessage::Text(frame.to_string()))
            .await
            .unwrap();
    }

    // Wait briefly: client must NOT send an illegal second sync.hello on this live WS!
    let illegal = tokio::time::timeout(Duration::from_millis(100), outgoing_rx.recv()).await;
    assert!(
        illegal.is_err(),
        "client sent frame on live WS during visibility transition (would trigger 4004): {illegal:?}"
    );
    let state = connection.state().snapshot().await;
    assert_eq!(state.geid.get(), 4);
    assert!(state.groups.iter().any(|g| g.id == Snowflake::new(10).unwrap()));
    connection.close().await.unwrap();
}

/// P0-5 (WS): IPv6 ServerCard host "::1" produces url.host_str() == Some("[::1]"),
/// which TokioTungsteniteConnector::url_matches_card rejects as authority mismatch.
#[tokio::test]
async fn repro_p0_5_ipv6_websocket_connector_accepts_card_authority() {
    let Ok(listener) = TcpListener::bind("[::1]:0").await else {
        // Skip only if host kernel disables IPv6 loopback.
        return;
    };
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut req = [0_u8; 4096];
        let _ = socket.read(&mut req).await;
        let _ = socket
            .write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await;
    });

    let card = ServerCard::new("::1", port, TransportScheme::Plain, None, None).unwrap();
    let connector = TokioTungsteniteConnector::new(card);
    let url = url::Url::parse(&format!("ws://[::1]:{port}/api/v0/ws")).unwrap();
    let result = connector
        .connect(url, zephyrvox_realtime::AccessToken::new("token").unwrap())
        .await;

    // Must reach the server (returning 401 -> AuthenticationExpired), NOT fail with
    // Protocol("WebSocket URL does not match server card authority").
    let err = result.err();
    assert!(
        matches!(err, Some(RealtimeError::AuthenticationExpired)),
        "IPv6 WS connect failed before reaching server: {err:?}"
    );
    server.await.unwrap();
}

/// P1-9: CommunityServer sends close code 4005 (websocketCloseShutdown) during
/// graceful server restart. Client must reconnect rather than permanently closing.
#[tokio::test]
async fn repro_p1_9_close_code_4005_triggers_reconnect() {
    let card = ServerCard::new("localhost", 18080, TransportScheme::Plain, None, None).unwrap();
    let (tx1, rx1) = mpsc::channel(8);
    let (out_tx1, mut out_rx1) = mpsc::channel(8);
    tx1.send(WebSocketMessage::Text(
        r#"{"type":"connection.ready","data":{"control_connection_id":"00000000000000000000000000000011","access_expires_at":4102444800000}}"#
            .to_owned(),
    ))
    .await
    .unwrap();
    let (tx2, rx2) = mpsc::channel(8);
    let (out_tx2, mut out_rx2) = mpsc::channel(8);
    tx2.send(WebSocketMessage::Text(
        r#"{"type":"connection.ready","data":{"control_connection_id":"00000000000000000000000000000022","access_expires_at":4102444800000}}"#
            .to_owned(),
    ))
    .await
    .unwrap();

    let connector = Arc::new(FakeConnector {
        sessions: Arc::new(Mutex::new(VecDeque::from([
            FakeSession {
                incoming: rx1,
                outgoing: out_tx1,
            },
            FakeSession {
                incoming: rx2,
                outgoing: out_tx2,
            },
        ]))),
    });
    let policy = ReconnectPolicy::new(
        Duration::from_millis(1),
        Duration::from_millis(1),
        Duration::ZERO,
    )
    .unwrap()
    .with_maximum_attempts(Some(2));
    let config = RealtimeConfig::new().with_reconnect_policy(policy);
    let connection =
        ControlConnection::connect_with_connector(Arc::new(FakeProvider), card, config, connector)
            .await
            .unwrap();

    let _ = out_rx1.recv().await.unwrap();
    tx1.send(WebSocketMessage::Text(
        r#"{"type":"sync.complete","data":{"cursor":"cursor-0"}}"#.to_owned(),
    ))
    .await
    .unwrap();
    connection.wait_until_live().await.unwrap();

    // Graceful server shutdown close code 4005.
    tx1.send(WebSocketMessage::CloseFrame {
        code: Some(4005),
        reason: Some("server shutting down".to_owned()),
    })
    .await
    .unwrap();

    // Must reconnect and send sync.hello on the second socket.
    let hello2 = tokio::time::timeout(Duration::from_secs(1), out_rx2.recv())
        .await
        .expect("client did not reconnect after close code 4005")
        .expect("second socket hello");
    assert!(hello2.contains("sync.hello"));
    connection.close().await.unwrap();
}

/// P2-11: CommunityServer emits presence.updated (not self.updated) when the
/// user goes online or calls presence.set. state.self_user.presence must update.
#[tokio::test]
async fn repro_p2_11_presence_updated_updates_self_user_presence() {
    let mut snap = snapshot();
    snap.state.self_state.presence = Presence {
        status: "offline".to_owned(),
        activity: None,
    };
    let store = StateStore::from_snapshot(snap);

    let event = state_event(
        1,
        "presence.updated",
        serde_json::json!({
            "user": UserPresence {
                user_id: Snowflake::new(1).unwrap(),
                nickname: "Owner".to_owned(),
                avatar: None,
                presence: Presence {
                    status: "dnd".to_owned(),
                    activity: None,
                },
            }
        }),
    );
    store.apply_event(event).await.unwrap();

    let state = store.snapshot().await;
    assert_eq!(state.self_user.presence.status, "dnd");
}

/// P2-13: Reconnect attempt counter must reset after reaching Live so that
/// maximum_attempts(Some(1)) allows consecutive isolated disconnects over time.
#[tokio::test]
async fn repro_p2_13_reconnect_attempt_counter_resets_after_live() {
    let card = ServerCard::new("localhost", 18080, TransportScheme::Plain, None, None).unwrap();
    let make_session = |suffix: &str| {
        let (tx, rx) = mpsc::channel(8);
        let (out_tx, out_rx) = mpsc::channel(8);
        tx.try_send(WebSocketMessage::Text(format!(
            r#"{{"type":"connection.ready","data":{{"control_connection_id":"000000000000000000000000000000{suffix}","access_expires_at":4102444800000}}}}"#
        )))
        .unwrap();
        (tx, out_rx, FakeSession { incoming: rx, outgoing: out_tx })
    };
    let (tx1, mut out1, s1) = make_session("11");
    let (tx2, mut out2, s2) = make_session("22");
    let (tx3, mut out3, s3) = make_session("33");

    let connector = Arc::new(FakeConnector {
        sessions: Arc::new(Mutex::new(VecDeque::from([s1, s2, s3]))),
    });
    let policy = ReconnectPolicy::new(
        Duration::from_millis(1),
        Duration::from_millis(1),
        Duration::ZERO,
    )
    .unwrap()
    .with_maximum_attempts(Some(1));
    let config = RealtimeConfig::new().with_reconnect_policy(policy);
    let connection =
        ControlConnection::connect_with_connector(Arc::new(FakeProvider), card, config, connector)
            .await
            .unwrap();

    // Session 1 -> Live
    let _ = out1.recv().await.unwrap();
    tx1.send(WebSocketMessage::Text(
        r#"{"type":"sync.complete","data":{"cursor":"cursor-0"}}"#.to_owned(),
    ))
    .await
    .unwrap();
    connection.wait_until_live().await.unwrap();

    // First disconnect -> Session 2 -> Live
    tx1.send(WebSocketMessage::Close(Some("blip 1".to_owned())))
        .await
        .unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(1), out2.recv())
        .await
        .expect("reconnect 1")
        .unwrap();
    tx2.send(WebSocketMessage::Text(
        r#"{"type":"sync.complete","data":{"cursor":"cursor-0"}}"#.to_owned(),
    ))
    .await
    .unwrap();
    connection.wait_until_live().await.unwrap();
    assert_eq!(
        connection.control_connection_id().await.unwrap().to_hex(),
        "00000000000000000000000000000022"
    );

    // Second isolated disconnect -> MUST still reconnect to Session 3 because attempt reset!
    tx2.send(WebSocketMessage::Close(Some("blip 2".to_owned())))
        .await
        .unwrap();
    let hello3 = tokio::time::timeout(Duration::from_secs(1), out3.recv())
        .await
        .expect("attempt counter never reset after reaching Live; 2nd disconnect permanently closed")
        .expect("hello 3");
    assert!(hello3.contains("sync.hello"));
    tx3.send(WebSocketMessage::Text(
        r#"{"type":"sync.complete","data":{"cursor":"cursor-0"}}"#.to_owned(),
    ))
    .await
    .unwrap();
    connection.wait_until_live().await.unwrap();
    assert_eq!(connection.status(), ConnectionStatus::Live);
    connection.close().await.unwrap();
}

/// P2-14: Server hard caps response lane at MaxWebSocketResponseItems = 16.
#[test]
fn repro_p2_14_pending_command_limit_matches_server_cap() {
    let default_limit = RealtimeConfig::new().maximum_pending_commands();
    assert!(
        default_limit <= 16,
        "default maximum_pending_commands ({default_limit}) exceeds CommunityServer limit of 16"
    );
    assert!(
        RealtimeConfig::new().with_maximum_pending_commands(17).is_err(),
        "configuring >16 pending commands exceeds server cap and triggers 4000/4006 disconnect"
    );
}

/// P2-19: SyncMachine::accept_complete must not overwrite cursor with an older
/// complete.cursor when live events were queued during Syncing.
#[test]
fn repro_p2_19_accept_complete_does_not_regress_cursor() {
    let mut machine = SyncMachine::new(&empty_client_state());
    machine.begin_connecting().unwrap();
    machine.accept_ready(control_id()).unwrap();
    machine.begin_sync().unwrap();

    let live = state_event(2, "server.updated", serde_json::json!({}));
    assert!(machine.accept_live_event(live).unwrap().is_none());
    assert_eq!(machine.cursor().as_str(), "cursor-2");

    let released = machine
        .accept_complete(&SyncComplete {
            cursor: Cursor::new("cursor-1").unwrap(),
        })
        .unwrap();
    assert_eq!(released.len(), 1);
    assert_eq!(
        machine.cursor().as_str(),
        "cursor-2",
        "accept_complete regressed cursor to older complete.cursor"
    );
}

/// P3-20: voice.stats telemetry frames include class="telemetry" and
/// scope={"type":"session","id":"<32hex>"}; parser must decode session_id and metrics.
#[test]
fn repro_p3_20_voice_stats_preserves_scope_and_class() {
    let raw = r#"{"type":"voice.stats","class":"telemetry","scope":{"type":"session","id":"00112233445566778899aabbccddeeff"},"data":{"packets_received":10,"latency_ms":12}}"#;
    let frame = parse_server_frame(raw).unwrap();
    match frame {
        ServerFrame::VoiceStats(stats) => {
            assert_eq!(stats.session_id.to_hex(), "00112233445566778899aabbccddeeff");
            assert_eq!(stats.data.packets_received, 10);
            assert_eq!(stats.data.latency_ms, 12);
        }
        other => panic!("expected ServerFrame::VoiceStats, got {other:?}"),
    }
}

/// Sanity helper reference so EventScope stays imported cleanly if needed.
#[allow(dead_code)]
fn _scope_ref() -> EventScope {
    EventScope {
        kind: "server".to_owned(),
        id: None,
    }
}
