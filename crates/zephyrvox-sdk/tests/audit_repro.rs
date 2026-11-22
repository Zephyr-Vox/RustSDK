mod support;

use std::{
    collections::{HashSet, VecDeque},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use tokio::{
    net::UdpSocket,
    sync::{Mutex, mpsc},
};
use zephyrvox_sdk::{
    ApiClient, Client, ClientConfig, ClientEvent, ConnectionStatus, HttpError, HttpRequest,
    HttpResponse, HttpTransport, LoginRequest, PacketCodec, ReconnectPolicy, SessionKey,
    Snowflake, StreamTypeId, VoiceEndpoint, VoiceJoinRequest, VoiceSessionConfig, VoiceSessionId,
    VoiceStatus, WebSocketConnector, WebSocketMessage, WebSocketSession,
};

use support::{
    FakeConnector, QueueHttp, card, envelope, login, metadata, snapshot, voice_join, websocket_pair,
};

async fn send_ready(
    sender: &mpsc::Sender<WebSocketMessage>,
    id_suffix: &str,
    access_expires_at: i64,
) {
    sender
        .send(WebSocketMessage::Text(
            serde_json::json!({
                "type": "connection.ready",
                "data": {
                    "control_connection_id": format!("000000000000000000000000000000{id_suffix}"),
                    "access_expires_at": access_expires_at
                }
            })
            .to_string(),
        ))
        .await
        .unwrap();
}

async fn send_sync_complete(sender: &mpsc::Sender<WebSocketMessage>, cursor: &str) {
    sender
        .send(WebSocketMessage::Text(
            serde_json::json!({
                "type": "sync.complete",
                "data": {"cursor": cursor}
            })
            .to_string(),
        ))
        .await
        .unwrap();
}

/// P0-2: Moving voice channels reuses the same server UDP session (created=false,
/// same session_id & key). SDK MUST NOT reset transport_sequence to 1 (AES-GCM
/// nonce reuse + CommunityServer rxReplay rejection).
#[tokio::test(flavor = "current_thread")]
async fn repro_p0_2_voice_session_reuse_must_not_reuse_gcm_nonce_or_reset_seq() {
    let voice_socket = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let voice_port = voice_socket.local_addr().unwrap().port();

    let mut moved_join = voice_join("20", true);
    moved_join["voice"]["created"] = serde_json::Value::Bool(false);
    moved_join["voice"]["key"] = serde_json::Value::Null;

    let transport = QueueHttp::new([
        envelope(metadata(voice_port)),
        envelope(login()),
        envelope(snapshot()),
        envelope(voice_join("10", true)),
        envelope(moved_join),
        HttpResponse::empty(204),
    ]);
    let card = card();
    let api = ApiClient::with_memory_transport(card.clone(), Arc::new(transport)).unwrap();
    let client = Client::with_api_client(ClientConfig::new(card), api).unwrap();
    client.discover().await.unwrap();
    client
        .login(LoginRequest {
            username: "owner".to_owned(),
            password: "password".to_owned(),
            device_id: "test".to_owned(),
        })
        .await
        .unwrap();

    let (session, server_tx, mut server_rx) = websocket_pair();
    let connector = FakeConnector::default();
    connector.push(session).await;
    let control = client
        .connect_with_connector(Arc::new(connector))
        .await
        .unwrap();
    send_ready(&server_tx, "11", 4_102_444_800_000).await;
    let _ = server_rx.recv().await.unwrap();
    send_sync_complete(&server_tx, "cursor-0").await;
    control.wait_until_live().await.unwrap();

    let server_codec = PacketCodec::from_config(
        &VoiceSessionConfig::new_with_protocol_version(
            VoiceEndpoint {
                host: "127.0.0.1".to_owned(),
                port: voice_port,
            },
            VoiceSessionId::parse_hex("00000000000000000000000000000022").unwrap(),
            1,
            true,
            100,
            4_102_444_800_000,
            Some(SessionKey::from_bytes([7_u8; 32])),
        )
        .unwrap()
        .with_stream_types([StreamTypeId::new(1)])
        .unwrap(),
        None,
    )
    .unwrap();

    let mut seen_seqs = HashSet::new();
    let mut high_water = 0_u64;
    let mut buf = [0_u8; 1200];

    // Join channel 10 and send media -> consumes seq 1 (heartbeat) and seq 2 (media).
    let voice1 = client
        .join_voice(Snowflake::new(10).unwrap(), VoiceJoinRequest::default())
        .await
        .unwrap();
    let (len, _) = tokio::time::timeout(Duration::from_secs(1), voice_socket.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let pkt1 = server_codec.decode_client(&buf[..len]).unwrap();
    assert!(seen_seqs.insert(pkt1.transport_seq));
    high_water = high_water.max(pkt1.transport_seq);

    voice1
        .send_encoded(StreamTypeId::new(1), b"frame-1")
        .await
        .unwrap();
    let (len, _) = tokio::time::timeout(Duration::from_secs(1), voice_socket.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let pkt2 = server_codec.decode_client(&buf[..len]).unwrap();
    assert!(seen_seqs.insert(pkt2.transport_seq));
    high_water = high_water.max(pkt2.transport_seq);

    // Move to channel 20 reusing the exact same server UDP session!
    let voice2 = client
        .join_voice(
            Snowflake::new(20).unwrap(),
            VoiceJoinRequest {
                expected_voice_session_id: Some(voice1.session_id()),
                ..VoiceJoinRequest::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(voice2.channel_id(), Snowflake::new(20).unwrap());
    assert_eq!(voice2.session_id(), voice1.session_id());

    voice2
        .send_encoded(StreamTypeId::new(1), b"frame-2")
        .await
        .unwrap();

    // Drain every packet sent after the move and verify NO sequence/nonce was reused!
    let mut saw_frame_2 = false;
    while let Ok(Ok((len, _))) =
        tokio::time::timeout(Duration::from_millis(100), voice_socket.recv_from(&mut buf)).await
    {
        let pkt = server_codec.decode_client(&buf[..len]).unwrap();
        assert!(
            seen_seqs.insert(pkt.transport_seq),
            "CRITICAL AES-GCM NONCE REUSE: transport_seq={} was already used under the same session key!",
            pkt.transport_seq
        );
        assert!(
            pkt.transport_seq > high_water,
            "CommunityServer replay window drops seq={} <= high_water={}",
            pkt.transport_seq,
            high_water
        );
        high_water = pkt.transport_seq;
        if pkt.payload.as_ref() == b"frame-2" {
            saw_frame_2 = true;
        }
    }
    assert!(saw_frame_2, "frame-2 must be delivered after channel move");

    client.shutdown().await.unwrap();
}

/// P0-4: Client must automatically refresh & send auth.update before access_expires_at,
/// and if WS returns 401/4001 while a refresh token is valid, it must refresh and reconnect.
#[tokio::test(flavor = "current_thread")]
async fn repro_p0_4_ws_auto_renews_access_lease_before_expiry() {
    let refresh_calls = Arc::new(AtomicUsize::new(0));
    let refresh_calls_cb = Arc::clone(&refresh_calls);

    #[derive(Clone)]
    struct RefreshHttp {
        refresh_calls: Arc<AtomicUsize>,
    }
    impl HttpTransport for RefreshHttp {
        fn send(
            &self,
            request: HttpRequest,
        ) -> zephyrvox_sdk::http::BoxFuture<'_, Result<HttpResponse, HttpError>> {
            let path = request.url().path().to_owned();
            let refresh_calls = Arc::clone(&self.refresh_calls);
            Box::pin(async move {
                match path.as_str() {
                    "/api/v0/auth/login" => Ok(envelope(login())),
                    "/api/v0/state/snapshot" => Ok(envelope(snapshot())),
                    "/api/v0/auth/refresh" => {
                        refresh_calls.fetch_add(1, Ordering::SeqCst);
                        Ok(envelope(serde_json::json!({
                            "access_token": "refreshed-access-token",
                            "refresh_token": "refreshed-refresh-token",
                            "expires_in": 900
                        })))
                    }
                    other => panic!("unexpected HTTP path {other}"),
                }
            })
        }
    }

    let card = card();
    let api = ApiClient::with_memory_transport(
        card.clone(),
        Arc::new(RefreshHttp {
            refresh_calls: refresh_calls_cb,
        }),
    )
    .unwrap();
    let client = Client::with_api_client(ClientConfig::new(card), api).unwrap();
    client
        .login(LoginRequest {
            username: "owner".to_owned(),
            password: "password".to_owned(),
            device_id: "test".to_owned(),
        })
        .await
        .unwrap();

    let (session, server_tx, mut server_rx) = websocket_pair();
    let connector = FakeConnector::default();
    connector.push(session).await;
    let control = client
        .connect_with_connector(Arc::new(connector))
        .await
        .unwrap();

    // Advertise an access lease that expires in 100ms!
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    send_ready(&server_tx, "11", now_ms + 100).await;
    let hello = server_rx.recv().await.unwrap();
    assert!(hello.contains("sync.hello"));
    send_sync_complete(&server_tx, "cursor-0").await;
    control.wait_until_live().await.unwrap();

    // SDK must proactively refresh via HTTP and send auth.update over WS!
    let frame = tokio::time::timeout(Duration::from_millis(500), server_rx.recv())
        .await
        .expect("SDK did not automatically send auth.update before access_expires_at")
        .expect("auth.update frame");
    let parsed: serde_json::Value = serde_json::from_str(&frame).unwrap();
    assert_eq!(parsed["type"], "auth.update");
    assert_eq!(parsed["data"]["access_token"], "refreshed-access-token");
    assert_eq!(refresh_calls.load(Ordering::SeqCst), 1);

    client.shutdown().await.unwrap();
}

/// P0-4 (part 2): If WS receives 401 on reconnect or close 4001 while refresh
/// token is valid, SDK should refresh and reconnect instead of permanently dying.
#[tokio::test(flavor = "current_thread")]
async fn repro_p0_4_ws_recovers_from_4001_by_refreshing_access_token() {
    let refresh_calls = Arc::new(AtomicUsize::new(0));
    let refresh_calls_cb = Arc::clone(&refresh_calls);

    #[derive(Clone)]
    struct RefreshHttp {
        refresh_calls: Arc<AtomicUsize>,
    }
    impl HttpTransport for RefreshHttp {
        fn send(
            &self,
            request: HttpRequest,
        ) -> zephyrvox_sdk::http::BoxFuture<'_, Result<HttpResponse, HttpError>> {
            let path = request.url().path().to_owned();
            let refresh_calls = Arc::clone(&self.refresh_calls);
            Box::pin(async move {
                match path.as_str() {
                    "/api/v0/auth/login" => Ok(envelope(login())),
                    "/api/v0/state/snapshot" => Ok(envelope(snapshot())),
                    "/api/v0/auth/refresh" => {
                        refresh_calls.fetch_add(1, Ordering::SeqCst);
                        Ok(envelope(serde_json::json!({
                            "access_token": "refreshed-access-2",
                            "refresh_token": "refreshed-refresh-2",
                            "expires_in": 900
                        })))
                    }
                    other => panic!("unexpected HTTP path {other}"),
                }
            })
        }
    }

    struct CheckingConnector {
        sessions: Arc<Mutex<VecDeque<support::FakeSession>>>,
        seen_tokens: Arc<Mutex<Vec<String>>>,
    }
    impl WebSocketConnector for CheckingConnector {
        fn connect(
            &self,
            _url: url::Url,
            access_token: zephyrvox_sdk::AccessToken,
        ) -> zephyrvox_sdk::BoxFuture<
            'static,
            Result<Box<dyn WebSocketSession>, zephyrvox_sdk::RealtimeError>,
        > {
            let sessions = Arc::clone(&self.sessions);
            let seen_tokens = Arc::clone(&self.seen_tokens);
            Box::pin(async move {
                seen_tokens
                    .lock()
                    .await
                    .push(access_token.as_str().to_owned());
                let session = sessions
                    .lock()
                    .await
                    .pop_front()
                    .ok_or(zephyrvox_sdk::RealtimeError::Closed)?;
                Ok(Box::new(session) as Box<dyn WebSocketSession>)
            })
        }
    }

    let card = card();
    let api = ApiClient::with_memory_transport(
        card.clone(),
        Arc::new(RefreshHttp {
            refresh_calls: refresh_calls_cb,
        }),
    )
    .unwrap();
    let client = Client::with_api_client(
        ClientConfig::new(card).with_reconnect_policy(
            ReconnectPolicy::new(
                Duration::from_millis(1),
                Duration::from_millis(1),
                Duration::ZERO,
            )
            .unwrap()
            .with_maximum_attempts(Some(2)),
        ),
        api,
    )
    .unwrap();
    client
        .login(LoginRequest {
            username: "owner".to_owned(),
            password: "password".to_owned(),
            device_id: "test".to_owned(),
        })
        .await
        .unwrap();

    let (s1, tx1, mut rx1) = websocket_pair();
    let (s2, tx2, mut rx2) = websocket_pair();
    let seen_tokens = Arc::new(Mutex::new(Vec::new()));
    let connector = Arc::new(CheckingConnector {
        sessions: Arc::new(Mutex::new(VecDeque::from([s1, s2]))),
        seen_tokens: Arc::clone(&seen_tokens),
    });
    let control = client.connect_with_connector(connector).await.unwrap();
    send_ready(&tx1, "11", 4_102_444_800_000).await;
    let _ = rx1.recv().await.unwrap();
    send_sync_complete(&tx1, "cursor-0").await;
    control.wait_until_live().await.unwrap();

    // Server closes with 4001 (access token expired).
    tx1.send(WebSocketMessage::CloseFrame {
        code: Some(4001),
        reason: Some("token expired".to_owned()),
    })
    .await
    .unwrap();

    // SDK must refresh via HTTP and reconnect with the fresh access token!
    send_ready(&tx2, "22", 4_102_444_800_000).await;
    let hello2 = tokio::time::timeout(Duration::from_secs(1), rx2.recv())
        .await
        .expect("SDK permanently died on 4001 without refreshing access token")
        .expect("second hello");
    assert!(hello2.contains("sync.hello"));
    send_sync_complete(&tx2, "cursor-0").await;
    control.wait_until_live().await.unwrap();
    assert_eq!(refresh_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        seen_tokens.lock().await.as_slice(),
        &["access-token".to_owned(), "refreshed-access-2".to_owned()]
    );

    client.shutdown().await.unwrap();
}

/// P1-8: When CommunityServer revokes voice authority via WS events
/// (voice.revoked + voice.authority.updated { authority: null }), local UDP
/// session must stop AND voice_intent must be cleared so auto_rejoin_voice
/// does NOT rejoin a kicked/revoked channel after reconnect.
#[tokio::test(flavor = "current_thread")]
async fn repro_p1_8_voice_revoked_event_stops_udp_and_clears_rejoin_intent() {
    let voice_socket = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let voice_port = voice_socket.local_addr().unwrap().port();
    let join_count = Arc::new(AtomicUsize::new(0));
    let join_count_cb = Arc::clone(&join_count);

    #[derive(Clone)]
    struct CountingHttp {
        voice_port: u16,
        join_count: Arc<AtomicUsize>,
    }
    impl HttpTransport for CountingHttp {
        fn send(
            &self,
            request: HttpRequest,
        ) -> zephyrvox_sdk::http::BoxFuture<'_, Result<HttpResponse, HttpError>> {
            let path = request.url().path().to_owned();
            let voice_port = self.voice_port;
            let join_count = Arc::clone(&self.join_count);
            Box::pin(async move {
                match path.as_str() {
                    "/api/v0/metadata" => Ok(envelope(metadata(voice_port))),
                    "/api/v0/auth/login" => Ok(envelope(login())),
                    "/api/v0/state/snapshot" => Ok(envelope(snapshot())),
                    "/api/v0/channels/10/join" => {
                        join_count.fetch_add(1, Ordering::SeqCst);
                        Ok(envelope(voice_join("10", true)))
                    }
                    other => panic!("unexpected path {other}"),
                }
            })
        }
    }

    let card = card();
    let api = ApiClient::with_memory_transport(
        card.clone(),
        Arc::new(CountingHttp {
            voice_port,
            join_count: join_count_cb,
        }),
    )
    .unwrap();
    let client = Client::with_api_client(
        ClientConfig::new(card)
            .with_auto_rejoin_voice(true)
            .with_reconnect_policy(
                ReconnectPolicy::new(
                    Duration::from_millis(1),
                    Duration::from_millis(1),
                    Duration::ZERO,
                )
                .unwrap()
                .with_maximum_attempts(Some(2)),
            ),
        api,
    )
    .unwrap();
    client.discover().await.unwrap();
    client
        .login(LoginRequest {
            username: "owner".to_owned(),
            password: "password".to_owned(),
            device_id: "test".to_owned(),
        })
        .await
        .unwrap();

    let (s1, tx1, mut rx1) = websocket_pair();
    let (s2, tx2, mut rx2) = websocket_pair();
    let connector = FakeConnector::default();
    connector.push(s1).await;
    connector.push(s2).await;
    let control = client
        .connect_with_connector(Arc::new(connector))
        .await
        .unwrap();
    send_ready(&tx1, "11", 4_102_444_800_000).await;
    let _ = rx1.recv().await.unwrap();
    send_sync_complete(&tx1, "cursor-0").await;
    control.wait_until_live().await.unwrap();

    let voice = client
        .join_voice(Snowflake::new(10).unwrap(), VoiceJoinRequest::default())
        .await
        .unwrap();
    assert_eq!(voice.status(), VoiceStatus::Active);

    // Server sends voice.revoked + voice.authority.updated(null) (no UDP revocation packet).
    tx1.send(WebSocketMessage::Text(
        serde_json::json!({
            "type": "state.event",
            "geid": "1",
            "cursor": "cursor-1",
            "class": "state",
            "scope": {"type": "server"},
            "event_type": "voice.revoked",
            "server_time": 1700000000001_i64,
            "data": {
                "voice_session_id": "00000000000000000000000000000022",
                "channel_id": "10",
                "reason": "kicked"
            }
        })
        .to_string(),
    ))
    .await
    .unwrap();
    tx1.send(WebSocketMessage::Text(
        serde_json::json!({
            "type": "state.event",
            "geid": "2",
            "cursor": "cursor-2",
            "class": "state",
            "scope": {"type": "server"},
            "event_type": "voice.authority.updated",
            "server_time": 1700000000002_i64,
            "data": {
                "authority": null,
                "previous_voice_session_id": "00000000000000000000000000000022",
                "reason": "kicked"
            }
        })
        .to_string(),
    ))
    .await
    .unwrap();

    // Local UDP session MUST stop!
    tokio::time::timeout(Duration::from_millis(300), voice.wait_until_stopped())
        .await
        .expect("voice.revoked + voice.authority.updated(null) did NOT stop local UDP voice session!");
    assert!(client.voice_session().await.is_none());

    // Now simulate an ordinary reconnect -> MUST NOT rejoin the kicked channel!
    send_ready(&tx2, "22", 4_102_444_800_000).await;
    tx1.send(WebSocketMessage::Close(Some("network reset".to_owned())))
        .await
        .unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(1), rx2.recv())
        .await
        .unwrap()
        .unwrap();
    send_sync_complete(&tx2, "cursor-2").await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        join_count.load(Ordering::SeqCst),
        1,
        "auto_rejoin_voice rejoined a channel after voice.revoked!"
    );

    client.shutdown().await.unwrap();
}

/// P1-10: After a channel switch that supplied expected_voice_session_id,
/// auto_rejoin_voice must NOT replay the stale expected_voice_session_id after
/// reconnect (CommunityServer rejects stale expected_voice_session_id with 409).
#[tokio::test(flavor = "current_thread")]
async fn repro_p1_10_auto_rejoin_strips_stale_expected_session_id() {
    let voice_socket = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let voice_port = voice_socket.local_addr().unwrap().port();
    let join_bodies = Arc::new(Mutex::new(Vec::<serde_json::Value>::new()));
    let join_bodies_cb = Arc::clone(&join_bodies);

    #[derive(Clone)]
    struct InspectHttp {
        voice_port: u16,
        join_bodies: Arc<Mutex<Vec<serde_json::Value>>>,
    }
    impl HttpTransport for InspectHttp {
        fn send(
            &self,
            request: HttpRequest,
        ) -> zephyrvox_sdk::http::BoxFuture<'_, Result<HttpResponse, HttpError>> {
            let path = request.url().path().to_owned();
            let body = request.body().cloned();
            let voice_port = self.voice_port;
            let join_bodies = Arc::clone(&self.join_bodies);
            Box::pin(async move {
                match path.as_str() {
                    "/api/v0/metadata" => Ok(envelope(metadata(voice_port))),
                    "/api/v0/auth/login" => Ok(envelope(login())),
                    "/api/v0/state/snapshot" => Ok(envelope(snapshot())),
                    "/api/v0/channels/10/join" => {
                        let parsed: serde_json::Value =
                            serde_json::from_slice(body.as_deref().unwrap()).unwrap();
                        join_bodies.lock().await.push(parsed);
                        Ok(envelope(voice_join("10", true)))
                    }
                    "/api/v0/channels/20/join" => {
                        let parsed: serde_json::Value =
                            serde_json::from_slice(body.as_deref().unwrap()).unwrap();
                        let count = {
                            let mut bodies = join_bodies.lock().await;
                            bodies.push(parsed.clone());
                            bodies.len()
                        };
                        if count == 2 {
                            // First move: expected_voice_session_id is present; reuse session.
                            let mut moved = voice_join("20", true);
                            moved["voice"]["created"] = serde_json::Value::Bool(false);
                            moved["voice"]["key"] = serde_json::Value::Null;
                            Ok(envelope(moved))
                        } else {
                            // Rejoin after WS disconnect: CommunityServer rejects any
                            // non-empty expected_voice_session_id with 409 ErrVoiceStale!
                            if parsed.get("expected_voice_session_id").is_some() {
                                return Ok(HttpResponse::new(
                                    409,
                                    [("content-type".to_owned(), "application/json".to_owned())],
                                    br#"{"code":5003,"message":"stale voice session"}"#.to_vec(),
                                ));
                            }
                            Ok(envelope(voice_join("20", true)))
                        }
                    }
                    other => panic!("unexpected path {other}"),
                }
            })
        }
    }

    let card = card();
    let api = ApiClient::with_memory_transport(
        card.clone(),
        Arc::new(InspectHttp {
            voice_port,
            join_bodies: join_bodies_cb,
        }),
    )
    .unwrap();
    let client = Client::with_api_client(
        ClientConfig::new(card)
            .with_auto_rejoin_voice(true)
            .with_reconnect_policy(
                ReconnectPolicy::new(
                    Duration::from_millis(1),
                    Duration::from_millis(1),
                    Duration::ZERO,
                )
                .unwrap()
                .with_maximum_attempts(Some(2)),
            ),
        api,
    )
    .unwrap();
    client.discover().await.unwrap();
    client
        .login(LoginRequest {
            username: "owner".to_owned(),
            password: "password".to_owned(),
            device_id: "test".to_owned(),
        })
        .await
        .unwrap();

    let (s1, tx1, mut rx1) = websocket_pair();
    let (s2, tx2, mut rx2) = websocket_pair();
    let connector = FakeConnector::default();
    connector.push(s1).await;
    connector.push(s2).await;
    let control = client
        .connect_with_connector(Arc::new(connector))
        .await
        .unwrap();
    send_ready(&tx1, "11", 4_102_444_800_000).await;
    let _ = rx1.recv().await.unwrap();
    send_sync_complete(&tx1, "cursor-0").await;
    control.wait_until_live().await.unwrap();

    let v1 = client
        .join_voice(Snowflake::new(10).unwrap(), VoiceJoinRequest::default())
        .await
        .unwrap();
    let _v2 = client
        .join_voice(
            Snowflake::new(20).unwrap(),
            VoiceJoinRequest {
                expected_voice_session_id: Some(v1.session_id()),
                ..VoiceJoinRequest::default()
            },
        )
        .await
        .unwrap();

    let mut events = client.events();
    send_ready(&tx2, "22", 4_102_444_800_000).await;
    tx1.send(WebSocketMessage::Close(Some("network reset".to_owned())))
        .await
        .unwrap();
    let _ = rx2.recv().await.unwrap();
    send_sync_complete(&tx2, "cursor-0").await;

    let mut rejoined = false;
    for _ in 0..32 {
        if let Ok(Ok(event)) = tokio::time::timeout(Duration::from_millis(500), events.recv()).await
        {
            if let ClientEvent::Voice(zephyrvox_sdk::VoiceEvent::Joined { channel_id, .. }) = event
            {
                assert_eq!(channel_id, Snowflake::new(20).unwrap());
                rejoined = true;
                break;
            }
            if let ClientEvent::Error { message } = event {
                panic!("auto_rejoin_voice failed with error: {message}");
            }
        } else {
            break;
        }
    }
    assert!(rejoined, "auto_rejoin_voice did not rejoin channel 20");
    client.shutdown().await.unwrap();
}

/// P1-10 (part 2): If an ordinary reconnect triggers `sync.required` and the
/// replacement snapshot no longer has the previous dead WS's voice_authority,
/// `auto_rejoin_voice` must still preserve intent and rejoin once Live.
#[tokio::test(flavor = "current_thread")]
async fn verify_p1_10_auto_rejoin_survives_reconnect_snapshot_replacement() {
    let voice_socket = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let voice_port = voice_socket.local_addr().unwrap().port();
    let mut initial_snap = snapshot();
    initial_snap["state"]["self"]["voice_authority"] = serde_json::json!({
        "channel_id": "10",
        "control_connection_id": "00000000000000000000000000000011",
        "voice_session_id": "00000000000000000000000000000022",
        "voice_authority_generation": "1"
    });
    let transport = QueueHttp::new([
        envelope(metadata(voice_port)),
        envelope(login()),
        envelope(initial_snap),
        envelope(voice_join("10", true)),
        // Replacement snapshot after reconnect (old WS died -> voice_authority is null)
        envelope(snapshot()),
        // Auto-rejoin HTTP call
        envelope(voice_join("10", true)),
    ]);
    let card = card();
    let api = ApiClient::with_memory_transport(card.clone(), Arc::new(transport)).unwrap();
    let client = Client::with_api_client(
        ClientConfig::new(card)
            .with_auto_rejoin_voice(true)
            .with_reconnect_policy(
                ReconnectPolicy::new(
                    Duration::from_millis(1),
                    Duration::from_millis(1),
                    Duration::ZERO,
                )
                .unwrap()
                .with_maximum_attempts(Some(2)),
            ),
        api,
    )
    .unwrap();
    client.discover().await.unwrap();
    client
        .login(LoginRequest {
            username: "owner".to_owned(),
            password: "password".to_owned(),
            device_id: "test".to_owned(),
        })
        .await
        .unwrap();

    let (s1, tx1, mut rx1) = websocket_pair();
    let (s2, tx2, mut rx2) = websocket_pair();
    let connector = FakeConnector::default();
    connector.push(s1).await;
    connector.push(s2).await;
    let control = client
        .connect_with_connector(Arc::new(connector))
        .await
        .unwrap();
    send_ready(&tx1, "11", 4_102_444_800_000).await;
    let _ = rx1.recv().await.unwrap();
    send_sync_complete(&tx1, "cursor-0").await;
    control.wait_until_live().await.unwrap();

    client
        .join_voice(Snowflake::new(10).unwrap(), VoiceJoinRequest::default())
        .await
        .unwrap();

    let mut events = client.events();
    send_ready(&tx2, "22", 4_102_444_800_000).await;
    tx1.send(WebSocketMessage::Close(Some("server restart".to_owned())))
        .await
        .unwrap();
    // Second WS gets sync.required -> fetches replacement snapshot (voice_authority: null)
    let _hello1 = rx2.recv().await.unwrap();
    tx2.send(WebSocketMessage::Text(
        r#"{"type":"sync.required","data":{"reason":"epoch_changed"}}"#.to_owned(),
    ))
    .await
    .unwrap();
    let _hello2 = rx2.recv().await.unwrap();
    send_sync_complete(&tx2, "cursor-0").await;

    let mut rejoined = false;
    for _ in 0..32 {
        if let Ok(Ok(ClientEvent::Voice(zephyrvox_sdk::VoiceEvent::Joined {
            channel_id, ..
        }))) = tokio::time::timeout(Duration::from_millis(500), events.recv()).await
        {
            assert_eq!(channel_id, Snowflake::new(10).unwrap());
            rejoined = true;
            break;
        }
    }
    assert!(
        rejoined,
        "auto_rejoin_voice cleared intent on post-reconnect snapshot replacement"
    );
    client.shutdown().await.unwrap();
}

/// P3-23: Calling voice_session.leave() directly should clear Client::voice_session().
#[tokio::test(flavor = "current_thread")]
async fn repro_p3_23_direct_voice_session_leave_clears_client_slot() {
    let voice_socket = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let voice_port = voice_socket.local_addr().unwrap().port();
    let transport = QueueHttp::new([
        envelope(metadata(voice_port)),
        envelope(login()),
        envelope(snapshot()),
        envelope(voice_join("10", true)),
        HttpResponse::empty(204),
    ]);
    let card = card();
    let api = ApiClient::with_memory_transport(card.clone(), Arc::new(transport)).unwrap();
    let client = Client::with_api_client(ClientConfig::new(card), api).unwrap();
    client.discover().await.unwrap();
    client
        .login(LoginRequest {
            username: "owner".to_owned(),
            password: "password".to_owned(),
            device_id: "test".to_owned(),
        })
        .await
        .unwrap();

    let (session, server_tx, mut server_rx) = websocket_pair();
    let connector = FakeConnector::default();
    connector.push(session).await;
    let control = client
        .connect_with_connector(Arc::new(connector))
        .await
        .unwrap();
    send_ready(&server_tx, "11", 4_102_444_800_000).await;
    let _ = server_rx.recv().await.unwrap();
    send_sync_complete(&server_tx, "cursor-0").await;
    control.wait_until_live().await.unwrap();

    let voice = client
        .join_voice(Snowflake::new(10).unwrap(), VoiceJoinRequest::default())
        .await
        .unwrap();
    voice.leave().await.unwrap();
    assert!(
        client.voice_session().await.is_none(),
        "Client::voice_session() still returns a left session after voice.leave()"
    );
    client.shutdown().await.unwrap();
}

#[allow(dead_code)]
fn _status_ref() -> ConnectionStatus {
    ConnectionStatus::Live
}
