mod support;

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use zephyrvox_realtime::{
    RealtimeConfig, RealtimeError, StateStore, SyncComplete, SyncMachine,
    TokioTungsteniteConnector, WebSocketConnector,
};
use zephyrvox_types::{Cursor, Presence, Snowflake, UserPresence};
use zephyrvox_wire::{ServerCard, TransportScheme};

use support::{control_id, empty_client_state, snapshot, state_event};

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
