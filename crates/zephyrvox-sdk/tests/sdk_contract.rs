use std::{
    sync::{Arc, Mutex as StdMutex},
    time::Duration,
};

use tokio::{
    net::UdpSocket,
    sync::{Mutex, mpsc},
    time::timeout,
};
use url::Url;
use zephyrvox_sdk::{
    AccessToken, AuthRevokedReason, Client, ClientConfig, ClientEvent, CloseReason,
    ConnectionStatus, ServerCard, Snowflake, VoiceAuthorityReason, VoiceEvent, VoiceJoinOptions,
    VoiceStatus, WsCloseCode,
    transport::{
        http::{BoxFuture as HttpFuture, HttpError, HttpRequest, HttpResponse, HttpTransport},
        realtime::{
            BoxFuture as RtFuture, RealtimeError, WebSocketConnector, WebSocketMessage,
            WebSocketSession,
        },
        voice::{DecodedC2S, PacketCodec},
    },
};
use zephyrvox_wire::{UDP_MAX_PACKET_SIZE, UdpControlOp};

struct StaticHttp {
    voice_port: u16,
    logged_out: Arc<StdMutex<bool>>,
}

impl HttpTransport for StaticHttp {
    fn send(&self, request: HttpRequest) -> HttpFuture<'_, Result<HttpResponse, HttpError>> {
        let port = self.voice_port;
        let logged_out = Arc::clone(&self.logged_out);
        Box::pin(async move {
            let path = request.url.path();
            if path.ends_with("/metadata") {
                let body = format!(
                    r#"{{"code":"ok","message":"","data":{{"protocol_version":1,"server":{{"name":"ZephyrVox","version":"0.1.0"}},"auth":{{"registration_mode":"open","activation_required":false}},"avatar_base_path":"/api/v1/avatars","realtime":{{"ws_path":"/api/v1/ws","ping_interval_ms":20000,"liveness_timeout_ms":60000,"hello_timeout_ms":10000,"resync_round_timeout_ms":15000,"max_resync_rounds":3,"max_pending_commands":64,"max_frame_bytes":262144,"presence_grace_ms":10000}},"voice":{{"endpoint":{{"host":"127.0.0.1","port":{port}}},"session_ttl_ms":60000,"ping_interval_ms":5000,"liveness_timeout_ms":20000,"detach_grace_ms":15000,"replay_window":128,"max_packet_size":1200,"codecs":[{{"name":"opus","clock_rate":48000,"channels":2,"ptime":[20]}}],"stream_types":[{{"id":1,"name":"mic","mute_kind":"voice"}}]}},"features":["voice"]}}}}"#
                );
                return Ok(HttpResponse {
                    status: 200,
                    headers: vec![],
                    body: body.into(),
                });
            }
            if path.ends_with("/auth/login") {
                return Ok(HttpResponse {
                    status: 200,
                    headers: vec![],
                    body: br#"{"code":"ok","message":"","data":{"access_token":"tok-1","refresh_token":"ref-1","access_expires_in_ms":900000,"access_expires_at":2000000,"server_time":1100000,"user":{"id":"1","username":"alice","nickname":"Alice","avatar":null}}}"#.as_slice().into(),
                });
            }
            if path.ends_with("/auth/logout") {
                *logged_out.lock().unwrap() = true;
                return Ok(HttpResponse {
                    status: 204,
                    headers: vec![],
                    body: Default::default(),
                });
            }
            if path.ends_with("/state/snapshot") {
                return Ok(HttpResponse {
                    status: 200,
                    headers: vec![],
                    body: br#"{"code":"ok","message":"","data":{"cursor":"cursor_1","stream_epoch":"11111111111111111111111111111111","geid":"1","state_version":"1","state":{"server":{"name":"ZephyrVox","version":"0.1.0"},"self":{"user_id":"1","username":"alice","server_role_keys":["member"],"server_permissions":[],"scoped_permissions":{},"active_mutes":[],"voice_authority":null},"users":[{"id":"1","nickname":"Alice","avatar":null,"presence":{"status":"online","activity":null}}],"roles":[],"groups":[],"channels":[{"id":"100","group_id":null,"name":"Voice","mode":"voice","temporary":false,"visibility":"public","capacity":8,"position":1,"pinned":false,"version":"1","etag":"\"channel:100:1\""}],"voice_memberships":[]}}}"#.as_slice().into(),
                });
            }
            panic!("unexpected HTTP path: {path}");
        })
    }
}

struct MockWsSession {
    inbound: mpsc::UnboundedReceiver<WebSocketMessage>,
    outbound: mpsc::UnboundedSender<WebSocketMessage>,
}

impl WebSocketSession for MockWsSession {
    fn send(&mut self, message: WebSocketMessage) -> RtFuture<'_, Result<(), RealtimeError>> {
        let res = self
            .outbound
            .send(message)
            .map_err(|_| RealtimeError::Transport("closed".to_owned()));
        Box::pin(async move { res })
    }

    fn next_message(&mut self) -> RtFuture<'_, Result<Option<WebSocketMessage>, RealtimeError>> {
        Box::pin(async move { Ok(self.inbound.recv().await) })
    }

    fn close(&mut self, code: u16, reason: String) -> RtFuture<'_, Result<(), RealtimeError>> {
        let _ = self
            .outbound
            .send(WebSocketMessage::Close(Some((code, reason))));
        Box::pin(async { Ok(()) })
    }
}

struct MockWsConnector {
    sessions: Arc<Mutex<Vec<MockWsSession>>>,
}

impl WebSocketConnector for MockWsConnector {
    fn connect(
        &self,
        _url: Url,
        _token: &AccessToken,
    ) -> RtFuture<'_, Result<Box<dyn WebSocketSession>, RealtimeError>> {
        let sessions = Arc::clone(&self.sessions);
        Box::pin(async move {
            let mut guard = sessions.lock().await;
            if guard.is_empty() {
                return Err(RealtimeError::Transport("no mock session".to_owned()));
            }
            Ok(Box::new(guard.remove(0)) as Box<dyn WebSocketSession>)
        })
    }
}

#[tokio::test]
async fn facade_sync_getters_voice_attach_and_clean_shutdown() {
    let udp_server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let voice_port = udp_server.local_addr().unwrap().port();
    let logged_out = Arc::new(StdMutex::new(false));

    let (ws1_in_tx, ws1_in_rx) = mpsc::unbounded_channel();
    let (ws1_out_tx, mut ws1_out_rx) = mpsc::unbounded_channel();
    let (ws2_in_tx, ws2_in_rx) = mpsc::unbounded_channel();
    let (ws2_out_tx, mut ws2_out_rx) = mpsc::unbounded_channel();

    let card = ServerCard::parse("zephyrvox://127.0.0.1:8745?v=1").unwrap();
    let mut cfg = ClientConfig::new(card)
        .with_runtime(tokio::runtime::Handle::current())
        .with_device_id("desktop-mac")
        .with_http_transport(Arc::new(StaticHttp {
            voice_port,
            logged_out: Arc::clone(&logged_out),
        }))
        .with_ws_connector(Arc::new(MockWsConnector {
            sessions: Arc::new(Mutex::new(vec![
                MockWsSession {
                    inbound: ws1_in_rx,
                    outbound: ws1_out_tx,
                },
                MockWsSession {
                    inbound: ws2_in_rx,
                    outbound: ws2_out_tx,
                },
            ])),
        }));
    let policy = zephyrvox_sdk::ReconnectPolicy {
        initial_delay: Duration::from_millis(10),
        ..Default::default()
    };
    cfg = cfg.with_reconnect_policy(policy);

    let (client, mut events) = Client::new(cfg).unwrap();

    // Long-lived watch receivers work BEFORE connect().
    let state_rx = client.state_rx();
    let conn_rx = client.connection_status_rx();
    let voice_rx = client.voice_status_rx();
    assert_eq!(*conn_rx.borrow(), ConnectionStatus::Disconnected);
    assert_eq!(*voice_rx.borrow(), VoiceStatus::Closed);
    assert!(state_rx.borrow().is_none());

    let meta = client.probe().await.unwrap();
    assert_eq!(meta.voice.endpoint.port, voice_port);
    assert!(client.metadata().is_some());

    client
        .login_with_password("alice", "secret123")
        .await
        .unwrap();
    client.connect().await.unwrap();

    // Complete WS1 handshake.
    ws1_in_tx
        .send(WebSocketMessage::Text(
            r#"{"type":"connection.ready","data":{"control_connection_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","access_expires_in_ms":900000,"server_time":1000}}"#
                .to_owned(),
        ))
        .unwrap();
    let _hello = timeout(Duration::from_secs(2), ws1_out_rx.recv())
        .await
        .unwrap()
        .unwrap();
    ws1_in_tx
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
            ClientEvent::ConnectionStatusChanged(ConnectionStatus::Live)
        ) {
            break;
        }
    }
    assert_eq!(client.connection_status(), ConnectionStatus::Live);
    assert_eq!(
        client.snapshot().unwrap().self_user().unwrap().nickname,
        "Alice"
    );

    // Join voice via WS voice.join (carrying initial self_muted=true) + real loopback UDP PATH_CONFIRMED!
    let ch_id = Snowflake::new(100).unwrap();
    let join_client = client.clone();
    let join_handle = tokio::spawn(async move {
        join_client
            .join_voice(ch_id, VoiceJoinOptions::new().with_self_state(true, false))
            .await
    });

    let join_req_text = match timeout(Duration::from_secs(2), ws1_out_rx.recv())
        .await
        .unwrap()
        .unwrap()
    {
        WebSocketMessage::Text(t) => serde_json::from_str::<serde_json::Value>(&t).unwrap(),
        other => panic!("expected voice.join, got {other:?}"),
    };
    assert_eq!(join_req_text["type"], "voice.join");
    assert_eq!(join_req_text["data"]["self_muted"], true);
    assert_eq!(join_req_text["data"]["self_deafened"], false);
    let req_id = join_req_text["request_id"].as_str().unwrap();
    let sid_hex = "cccccccccccccccccccccccccccccccc";
    ws1_in_tx
        .send(WebSocketMessage::Text(format!(
            r#"{{"type":"command.ok","request_id":"{req_id}","data":{{"command_type":"voice.join","action":"created","voice_session_id":"{sid_hex}","channel_id":"100","encrypted":false,"max_payload":1158,"expires_at":9999999}}}}"#
        )))
        .unwrap();

    // Complete UDP PING -> PATH_CHALLENGE -> PATH_RESPONSE -> PATH_CONFIRMED.
    let sid = zephyrvox_sdk::VoiceSessionId::parse_hex(sid_hex).unwrap();
    let codec = PacketCodec::new(sid, None);
    let mut buf = [0_u8; UDP_MAX_PACKET_SIZE];
    let (n, peer) = timeout(Duration::from_secs(2), udp_server.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        codec.decode_c2s(&buf[..n]).unwrap(),
        DecodedC2S::Ping { .. }
    ));
    let token = [0x55_u8; 16];
    udp_server
        .send_to(
            &codec
                .encode_s2c_control(1, UdpControlOp::PathChallenge, &token)
                .unwrap(),
            peer,
        )
        .await
        .unwrap();
    let (n, _) = timeout(Duration::from_secs(2), udp_server.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        codec.decode_c2s(&buf[..n]).unwrap(),
        DecodedC2S::PathResponse {
            transport_seq: 2,
            token
        }
    );
    udp_server
        .send_to(
            &codec
                .encode_s2c_control(2, UdpControlOp::PathConfirmed, &[])
                .unwrap(),
            peer,
        )
        .await
        .unwrap();

    let voice_session = join_handle.await.unwrap().unwrap();
    assert_eq!(voice_session.channel_id(), ch_id);

    // Wait for Client's sync voice_status() to become Active.
    timeout(Duration::from_secs(2), async {
        let mut rx = client.voice_status_rx();
        while *rx.borrow() != VoiceStatus::Active {
            rx.changed().await.unwrap();
        }
    })
    .await
    .unwrap();
    assert_eq!(client.voice_status(), VoiceStatus::Active);

    // Send WS voice.state.set (deafened=true normalizes self_muted=true).
    let state_client = client.clone();
    let state_handle = tokio::spawn(async move { state_client.set_voice_state(false, true).await });
    let state_req = match timeout(Duration::from_secs(2), ws1_out_rx.recv())
        .await
        .unwrap()
        .unwrap()
    {
        WebSocketMessage::Text(t) => serde_json::from_str::<serde_json::Value>(&t).unwrap(),
        other => panic!("expected voice.state.set, got {other:?}"),
    };
    assert_eq!(state_req["type"], "voice.state.set");
    assert_eq!(state_req["data"]["self_muted"], true);
    assert_eq!(state_req["data"]["self_deafened"], true);
    let state_req_id = state_req["request_id"].as_str().unwrap();
    ws1_in_tx
        .send(WebSocketMessage::Text(format!(
            r#"{{"type":"command.ok","request_id":"{state_req_id}","data":{{"command_type":"voice.state.set","self_muted":true,"self_deafened":true}}}}"#
        )))
        .unwrap();
    let state_ack = state_handle.await.unwrap().unwrap();
    assert!(state_ack.self_muted);
    assert!(state_ack.self_deafened);

    // Abrupt WS1 drop -> WS2 reconnects -> background voice.attach reclaims session seamlessly!
    ws1_in_tx
        .send(WebSocketMessage::Close(Some((
            WsCloseCode::ServerShuttingDown.as_u16(),
            "restart".to_owned(),
        ))))
        .unwrap();

    ws2_in_tx
        .send(WebSocketMessage::Text(
            r#"{"type":"connection.ready","data":{"control_connection_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","access_expires_in_ms":900000,"server_time":2000}}"#
                .to_owned(),
        ))
        .unwrap();
    let _hello2 = timeout(Duration::from_secs(2), ws2_out_rx.recv())
        .await
        .unwrap()
        .unwrap();
    ws2_in_tx
        .send(WebSocketMessage::Text(
            r#"{"type":"sync.complete","data":{"sync_id":1,"cursor":"cursor_1","stream_epoch":"11111111111111111111111111111111","geid":"1","state_version":"1"}}"#
                .to_owned(),
        ))
        .unwrap();

    // Expect background voice.attach command on WS2!
    let attach_req = match timeout(Duration::from_secs(2), ws2_out_rx.recv())
        .await
        .unwrap()
        .unwrap()
    {
        WebSocketMessage::Text(t) => serde_json::from_str::<serde_json::Value>(&t).unwrap(),
        other => panic!("expected voice.attach, got {other:?}"),
    };
    assert_eq!(attach_req["type"], "voice.attach");
    let attach_req_id = attach_req["request_id"].as_str().unwrap();
    ws2_in_tx
        .send(WebSocketMessage::Text(format!(
            r#"{{"type":"command.ok","request_id":"{attach_req_id}","data":{{"command_type":"voice.attach","voice_session_id":"{sid_hex}","channel_id":"100","expires_at":9999999}}}}"#
        )))
        .unwrap();

    let mut saw_attached = false;
    while !saw_attached {
        if matches!(
            timeout(Duration::from_secs(2), events.recv())
                .await
                .unwrap()
                .unwrap(),
            ClientEvent::Voice(VoiceEvent::Attached { .. })
        ) {
            saw_attached = true;
        }
    }
    assert_eq!(client.voice_status(), VoiceStatus::Active);

    // 1. Server kicks user from voice channel -> emits VoiceEvent::Revoked(Kicked)
    //    and stops local UDP voice while keeping the control connection Live!
    ws2_in_tx
        .send(WebSocketMessage::Text(format!(
            r#"{{"type":"state.event","data":{{"geid":"2","cursor":"cursor_2","scope":{{"type":"server"}},"event_type":"voice.authority.updated","server_time":2001,"payload":{{"authority":null,"previous_voice_session_id":"{sid_hex}","reason":"kicked"}}}}}}"#
        )))
        .unwrap();

    let mut saw_voice_kicked = false;
    while !saw_voice_kicked {
        if matches!(
            timeout(Duration::from_secs(2), events.recv())
                .await
                .unwrap()
                .unwrap(),
            ClientEvent::Voice(VoiceEvent::Revoked {
                reason: VoiceAuthorityReason::Kicked,
                ..
            })
        ) {
            saw_voice_kicked = true;
        }
    }
    assert_eq!(client.voice_status(), VoiceStatus::Closed);
    assert!(client.voice_session().is_none());
    assert_eq!(client.connection_status(), ConnectionStatus::Live);

    // 2. Server sends auth.revoked(banned) -> emits typed ClientEvent::AuthRevoked and terminates!
    ws2_in_tx
        .send(WebSocketMessage::Text(
            r#"{"type":"auth.revoked","data":{"reason":"banned"}}"#.to_owned(),
        ))
        .unwrap();
    ws2_in_tx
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
            ClientEvent::AuthRevoked(AuthRevokedReason::Banned) => saw_revoked = true,
            ClientEvent::Closed(CloseReason::AuthRevoked(AuthRevokedReason::Banned)) => {
                saw_closed = true
            }
            _ => {}
        }
    }
    assert!(saw_revoked);
    assert_eq!(client.voice_status(), VoiceStatus::Closed);
    assert!(client.voice_session().is_none());

    // Permanent shutdown drains and closes EventStream cleanly (returns None, never hangs!).
    client.shutdown().await.unwrap();
    while timeout(Duration::from_secs(2), events.recv())
        .await
        .unwrap()
        .is_some()
    {}
}
