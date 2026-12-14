use std::{
    future::Future,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
    thread,
    time::Duration,
};

use tokio::{
    net::UdpSocket,
    sync::{Mutex, mpsc},
    time::timeout,
};
use url::Url;
use zephyrvox_sdk::{
    AccessToken, ChangePasswordRequest, Client, ClientConfig, ClientEvent, ConnectionStatus,
    Fingerprint, SdkError, ServerCard, Snowflake, VoiceError, VoiceEvent, VoiceJoinOptions,
    VoiceStatus,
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

struct ThreadWaker(thread::Thread);
impl Wake for ThreadWaker {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.0.unpark();
    }
}

fn block_on_non_tokio<F: Future>(fut: F) -> F::Output {
    let waker = Waker::from(Arc::new(ThreadWaker(thread::current())));
    let mut cx = Context::from_waker(&waker);
    let mut fut = Box::pin(fut);
    loop {
        match Pin::as_mut(&mut fut).poll(&mut cx) {
            Poll::Ready(val) => return val,
            Poll::Pending => thread::park_timeout(Duration::from_millis(5)),
        }
    }
}

struct MockHttp {
    voice_port: u16,
    reject_password_change: bool,
}

impl HttpTransport for MockHttp {
    fn send(&self, request: HttpRequest) -> HttpFuture<'_, Result<HttpResponse, HttpError>> {
        let port = self.voice_port;
        let reject_pw = self.reject_password_change;
        Box::pin(async move {
            let path = request.url.path();
            if path.ends_with("/metadata") {
                let body = format!(
                    r#"{{"code":"ok","message":"","data":{{"protocol_version":1,"server":{{"name":"Z","version":"1"}},"auth":{{"registration_mode":"open","activation_required":false}},"avatar_base_path":"/api/v1/avatars","realtime":{{"ws_path":"/api/v1/ws","ping_interval_ms":20000,"liveness_timeout_ms":60000,"hello_timeout_ms":10000,"resync_round_timeout_ms":15000,"max_resync_rounds":3,"max_pending_commands":64,"max_frame_bytes":262144,"presence_grace_ms":10000}},"voice":{{"endpoint":{{"host":"127.0.0.1","port":{port}}},"session_ttl_ms":60000,"ping_interval_ms":5000,"liveness_timeout_ms":20000,"detach_grace_ms":15000,"replay_window":128,"max_packet_size":1200,"codecs":[{{"name":"opus","clock_rate":48000,"channels":2,"ptime":[20]}}],"stream_types":[{{"id":1,"name":"mic","mute_kind":"voice"}}]}},"features":["voice"]}}}}"#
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
            if path.ends_with("/me/password") && reject_pw {
                return Ok(HttpResponse {
                    status: 400,
                    headers: vec![],
                    body: br#"{"code":"auth.invalid_credentials","message":"wrong old password","retryable":false}"#.as_slice().into(),
                });
            }
            if path.ends_with("/state/snapshot") {
                return Ok(HttpResponse {
                    status: 200,
                    headers: vec![],
                    body: br#"{"code":"ok","message":"","data":{"cursor":"c1","stream_epoch":"11111111111111111111111111111111","geid":"1","state_version":"1","state":{"server":{"name":"Z","version":"1"},"self":{"user_id":"1","username":"alice","server_role_keys":["member"],"server_permissions":[],"scoped_permissions":{},"active_mutes":[],"voice_authority":null},"users":[{"id":"1","nickname":"Alice","avatar":null,"presence":{"status":"online","activity":null}}],"roles":[],"groups":[],"channels":[{"id":"100","group_id":null,"name":"Voice","mode":"voice","temporary":false,"visibility":"public","capacity":8,"position":1,"pinned":false,"version":"1","etag":"\"channel:100:1\""}],"voice_memberships":[]}}}"#.as_slice().into(),
                });
            }
            panic!("unexpected path: {path}");
        })
    }
}

struct MockWs {
    inbound: mpsc::UnboundedReceiver<WebSocketMessage>,
    outbound: mpsc::UnboundedSender<WebSocketMessage>,
    closed_flag: Arc<AtomicBool>,
}

impl Drop for MockWs {
    fn drop(&mut self) {
        self.closed_flag.store(true, Ordering::SeqCst);
    }
}

impl WebSocketSession for MockWs {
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
        self.closed_flag.store(true, Ordering::SeqCst);
        let _ = self
            .outbound
            .send(WebSocketMessage::Close(Some((code, reason))));
        Box::pin(async { Ok(()) })
    }
}

struct QueueWsConnector {
    actions: Arc<Mutex<Vec<Result<MockWs, RealtimeError>>>>,
}

impl WebSocketConnector for QueueWsConnector {
    fn connect(
        &self,
        _url: Url,
        _token: &AccessToken,
    ) -> RtFuture<'_, Result<Box<dyn WebSocketSession>, RealtimeError>> {
        let actions = Arc::clone(&self.actions);
        Box::pin(async move {
            let mut guard = actions.lock().await;
            if guard.is_empty() {
                return Err(RealtimeError::Transport("empty".to_owned()));
            }
            guard
                .remove(0)
                .map(|ws| Box::new(ws) as Box<dyn WebSocketSession>)
        })
    }
}

async fn drive_ws_live(
    in_tx: &mpsc::UnboundedSender<WebSocketMessage>,
    out_rx: &mut mpsc::UnboundedReceiver<WebSocketMessage>,
    client: &Client,
) {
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
    timeout(Duration::from_secs(2), client.wait_until_live())
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn p0_change_password_failure_preserves_live_session_and_state() {
    let (in_tx, in_rx) = mpsc::unbounded_channel();
    let (out_tx, mut out_rx) = mpsc::unbounded_channel();
    let card = ServerCard::parse("zephyrvox://127.0.0.1:8745?v=1").unwrap();
    let (client, _events) = Client::new(
        ClientConfig::new(card)
            .with_runtime(tokio::runtime::Handle::current())
            .with_http_transport(Arc::new(MockHttp {
                voice_port: 8746,
                reject_password_change: true,
            }))
            .with_ws_connector(Arc::new(QueueWsConnector {
                actions: Arc::new(Mutex::new(vec![Ok(MockWs {
                    inbound: in_rx,
                    outbound: out_tx,
                    closed_flag: Arc::new(AtomicBool::new(false)),
                })])),
            })),
    )
    .unwrap();

    client.login_with_password("alice", "pw").await.unwrap();
    client.connect().await.unwrap();
    drive_ws_live(&in_tx, &mut out_rx, &client).await;

    let err = client
        .change_password(ChangePasswordRequest::new("wrong", "NewPass#1234"))
        .await
        .expect_err("wrong password must return error");
    assert!(err.error_code().is_some());
    assert_eq!(
        client.connection_status(),
        ConnectionStatus::Live,
        "failed change_password must NOT disconnect the live session"
    );
    assert!(
        client.snapshot().is_some(),
        "failed change_password must NOT wipe ClientState snapshot"
    );
    client.shutdown().await.unwrap();
}

#[tokio::test]
async fn p0_dropping_client_without_shutdown_stops_background_tasks() {
    let (in_tx, in_rx) = mpsc::unbounded_channel();
    let (out_tx, mut out_rx) = mpsc::unbounded_channel();
    let closed_flag = Arc::new(AtomicBool::new(false));
    let card = ServerCard::parse("zephyrvox://127.0.0.1:8745?v=1").unwrap();
    let (client, events) = Client::new(
        ClientConfig::new(card)
            .with_runtime(tokio::runtime::Handle::current())
            .with_http_transport(Arc::new(MockHttp {
                voice_port: 8746,
                reject_password_change: false,
            }))
            .with_ws_connector(Arc::new(QueueWsConnector {
                actions: Arc::new(Mutex::new(vec![Ok(MockWs {
                    inbound: in_rx,
                    outbound: out_tx,
                    closed_flag: Arc::clone(&closed_flag),
                })])),
            })),
    )
    .unwrap();

    client.login_with_password("alice", "pw").await.unwrap();
    client.connect().await.unwrap();
    drive_ws_live(&in_tx, &mut out_rx, &client).await;

    // Drop Client + EventStream WITHOUT calling shutdown().await (simulating GPUI view Drop).
    drop(client);
    drop(events);

    timeout(Duration::from_secs(1), async {
        while !closed_flag.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("dropping Client without shutdown() leaked WS supervisor forever via Arc cycle!");
}

#[tokio::test]
async fn p0_live_inplace_resync_does_not_send_voice_attach_or_drop_active_voice() {
    let udp_server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let voice_port = udp_server.local_addr().unwrap().port();
    let (in_tx, in_rx) = mpsc::unbounded_channel();
    let (out_tx, mut out_rx) = mpsc::unbounded_channel();
    let card = ServerCard::parse("zephyrvox://127.0.0.1:8745?v=1").unwrap();
    let (client, _events) = Client::new(
        ClientConfig::new(card)
            .with_runtime(tokio::runtime::Handle::current())
            .with_http_transport(Arc::new(MockHttp {
                voice_port,
                reject_password_change: false,
            }))
            .with_ws_connector(Arc::new(QueueWsConnector {
                actions: Arc::new(Mutex::new(vec![Ok(MockWs {
                    inbound: in_rx,
                    outbound: out_tx,
                    closed_flag: Arc::new(AtomicBool::new(false)),
                })])),
            })),
    )
    .unwrap();

    client.login_with_password("alice", "pw").await.unwrap();
    client.connect().await.unwrap();
    drive_ws_live(&in_tx, &mut out_rx, &client).await;

    // Join voice and reach Active.
    let ch_id = Snowflake::new(100).unwrap();
    let join_c = client.clone();
    let join_task = tokio::spawn(async move { join_c.join_voice(ch_id, VoiceJoinOptions::new()).await });
    let join_msg = match timeout(Duration::from_secs(2), out_rx.recv()).await.unwrap().unwrap() {
        WebSocketMessage::Text(t) => serde_json::from_str::<serde_json::Value>(&t).unwrap(),
        other => panic!("unexpected: {other:?}"),
    };
    let req_id = join_msg["request_id"].as_str().unwrap();
    let sid_hex = "dddddddddddddddddddddddddddddddd";
    in_tx
        .send(WebSocketMessage::Text(format!(
            r#"{{"type":"command.ok","request_id":"{req_id}","data":{{"command_type":"voice.join","action":"created","voice_session_id":"{sid_hex}","channel_id":"100","encrypted":false,"max_payload":1158,"expires_at":9999999}}}}"#
        )))
        .unwrap();

    let sid = zephyrvox_sdk::VoiceSessionId::parse_hex(sid_hex).unwrap();
    let codec = PacketCodec::new(sid, None);
    let mut buf = [0_u8; UDP_MAX_PACKET_SIZE];
    let (n, peer) = timeout(Duration::from_secs(2), udp_server.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(codec.decode_c2s(&buf[..n]).unwrap(), DecodedC2S::Ping { .. }));
    udp_server
        .send_to(
            &codec
                .encode_s2c_control(1, UdpControlOp::PathConfirmed, &[])
                .unwrap(),
            peer,
        )
        .await
        .unwrap();

    let voice = join_task.await.unwrap().unwrap();
    timeout(Duration::from_secs(2), voice.wait_until_active())
        .await
        .unwrap()
        .unwrap();

    // Now server triggers a LIVE IN-PLACE RESYNC (same WS connection, e.g., visibility_changed).
    in_tx
        .send(WebSocketMessage::Text(
            r#"{"type":"sync.required","data":{"sync_id":1,"reason":"visibility_changed","jitter_ms":0}}"#
                .to_owned(),
        ))
        .unwrap();
    let hello2 = match timeout(Duration::from_secs(2), out_rx.recv()).await.unwrap().unwrap() {
        WebSocketMessage::Text(t) => serde_json::from_str::<serde_json::Value>(&t).unwrap(),
        other => panic!("unexpected: {other:?}"),
    };
    assert_eq!(hello2["type"], "sync.hello");
    assert_eq!(hello2["data"]["sync_id"], 2);

    in_tx
        .send(WebSocketMessage::Text(
            r#"{"type":"sync.complete","data":{"sync_id":2,"cursor":"c1","stream_epoch":"11111111111111111111111111111111","geid":"1","state_version":"1"}}"#
                .to_owned(),
        ))
        .unwrap();

    // Client MUST NOT send voice.attach on a live in-place resync of the SAME control_connection_id!
    if let Ok(Some(WebSocketMessage::Text(unexpected))) =
        timeout(Duration::from_millis(120), out_rx.recv()).await
    {
        panic!("live in-place resync MUST NOT send voice.attach/join, sent: {unexpected}");
    }
    assert_eq!(client.voice_status(), VoiceStatus::Active);
    client.shutdown().await.unwrap();
}

#[tokio::test]
async fn p0_wait_until_live_preserves_tls_pin_mismatch_error() {
    let expected = Fingerprint::parse(&"11".repeat(32)).unwrap();
    let actual = Fingerprint::parse(&"22".repeat(32)).unwrap();
    let card = ServerCard::parse("zephyrvox://127.0.0.1:8745?v=1").unwrap();
    let (client, _events) = Client::new(
        ClientConfig::new(card)
            .with_runtime(tokio::runtime::Handle::current())
            .with_http_transport(Arc::new(MockHttp {
                voice_port: 8746,
                reject_password_change: false,
            }))
            .with_ws_connector(Arc::new(QueueWsConnector {
                actions: Arc::new(Mutex::new(vec![Err(RealtimeError::TlsPinMismatch {
                    expected,
                    actual,
                })])),
            })),
    )
    .unwrap();

    client.login_with_password("alice", "pw").await.unwrap();
    client.connect().await.unwrap();

    let err = timeout(Duration::from_secs(2), client.wait_until_live())
        .await
        .unwrap()
        .expect_err("TLS pin mismatch must fail wait_until_live");
    assert_eq!(
        err.tls_pin_mismatch(),
        Some((expected, actual)),
        "wait_until_live must preserve typed TlsPinMismatch instead of turning it into {err:?}"
    );
    client.shutdown().await.unwrap();
}

#[test]
fn p0_join_voice_with_runtime_works_from_non_tokio_executor() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let handle = rt.handle().clone();

    let (udp_server, voice_port, in_tx, mut out_rx, client, _events) = rt.block_on(async {
        let udp_server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let voice_port = udp_server.local_addr().unwrap().port();
        let (in_tx, in_rx) = mpsc::unbounded_channel();
        let (out_tx, mut out_rx) = mpsc::unbounded_channel();
        let card = ServerCard::parse("zephyrvox://127.0.0.1:8745?v=1").unwrap();
        let (client, events) = Client::new(
            ClientConfig::new(card)
                .with_runtime(handle.clone())
                .with_http_transport(Arc::new(MockHttp {
                    voice_port,
                    reject_password_change: false,
                }))
                .with_ws_connector(Arc::new(QueueWsConnector {
                    actions: Arc::new(Mutex::new(vec![Ok(MockWs {
                        inbound: in_rx,
                        outbound: out_tx,
                        closed_flag: Arc::new(AtomicBool::new(false)),
                    })])),
                })),
        )
        .unwrap();
        client.login_with_password("alice", "pw").await.unwrap();
        client.connect().await.unwrap();
        drive_ws_live(&in_tx, &mut out_rx, &client).await;
        (udp_server, voice_port, in_tx, out_rx, client, events)
    });
    let _ = voice_port;

    // Drive WS voice.join ack + keep runtime awake asynchronously via oneshot.
    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
    let rt_thread = thread::spawn(move || {
        rt.block_on(async move {
            if let Some(WebSocketMessage::Text(t)) = out_rx.recv().await {
                let v: serde_json::Value = serde_json::from_str(&t).unwrap();
                let req_id = v["request_id"].as_str().unwrap();
                in_tx
                    .send(WebSocketMessage::Text(format!(
                        r#"{{"type":"command.ok","request_id":"{req_id}","data":{{"command_type":"voice.join","action":"created","voice_session_id":"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee","channel_id":"100","encrypted":false,"max_payload":1158,"expires_at":9999999}}}}"#
                    )))
                    .unwrap();
            }
            let _ = udp_server.local_addr();
            let _ = tokio::time::timeout(Duration::from_secs(5), done_rx).await;
        });
    });

    // Call `client.join_voice(...)` from a NON-Tokio thread/executor (simulating GPUI `cx.spawn`).
    let session = block_on_non_tokio(client.join_voice(Snowflake::new(100).unwrap(), VoiceJoinOptions::new()))
        .expect("join_voice must work on non-Tokio executor when runtime Handle is injected");
    assert_eq!(session.channel_id(), Snowflake::new(100).unwrap());

    let _ = block_on_non_tokio(client.shutdown());
    let _ = done_tx.send(());
    rt_thread.join().unwrap();
}

#[tokio::test]
async fn p0_shutdown_does_not_deadlock_when_event_stream_is_full() {
    let (in_tx, in_rx) = mpsc::unbounded_channel();
    let (out_tx, mut out_rx) = mpsc::unbounded_channel();
    let card = ServerCard::parse("zephyrvox://127.0.0.1:8745?v=1").unwrap();
    let (client, _events_never_polled) = Client::new(
        ClientConfig::new(card)
            .with_runtime(tokio::runtime::Handle::current())
            .with_event_capacity(16)
            .with_http_transport(Arc::new(MockHttp {
                voice_port: 8746,
                reject_password_change: false,
            }))
            .with_ws_connector(Arc::new(QueueWsConnector {
                actions: Arc::new(Mutex::new(vec![Ok(MockWs {
                    inbound: in_rx,
                    outbound: out_tx,
                    closed_flag: Arc::new(AtomicBool::new(false)),
                })])),
            })),
    )
    .unwrap();

    client.login_with_password("alice", "pw").await.unwrap();
    client.connect().await.unwrap();
    drive_ws_live(&in_tx, &mut out_rx, &client).await;

    // Flood 32 incremental events to guarantee the 16-slot EventStream buffer is completely full.
    for geid in 2_u64..=33 {
        in_tx
            .send(WebSocketMessage::Text(format!(
                r#"{{"type":"state.event","data":{{"stream_epoch":"11111111111111111111111111111111","geid":"{geid}","state_version":"{geid}","event_type":"presence.updated","timestamp":1000,"scope":{{"kind":"server"}},"data":{{"user_id":"1","presence":{{"status":"online","activity":null}}}}}}}}"#
            )))
            .unwrap();
    }
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Even with EventStream buffer completely full and unpolled, shutdown() must complete promptly.
    timeout(Duration::from_secs(2), client.shutdown())
        .await
        .expect("shutdown() must not deadlock when EventStream buffer is full")
        .unwrap();
}

#[tokio::test]
async fn p0_leave_voice_uses_local_authority_fallback_and_never_sends_empty_payload() {
    let (in_tx, in_rx) = mpsc::unbounded_channel();
    let (out_tx, mut out_rx) = mpsc::unbounded_channel();
    let card = ServerCard::parse("zephyrvox://127.0.0.1:8745?v=1").unwrap();
    let (client, _events) = Client::new(
        ClientConfig::new(card)
            .with_device_id("mac-lan-device")
            .with_runtime(tokio::runtime::Handle::current())
            .with_http_transport(Arc::new(MockHttp {
                voice_port: 8746,
                reject_password_change: false,
            }))
            .with_ws_connector(Arc::new(QueueWsConnector {
                actions: Arc::new(Mutex::new(vec![Ok(MockWs {
                    inbound: in_rx,
                    outbound: out_tx,
                    closed_flag: Arc::new(AtomicBool::new(false)),
                })])),
            })),
    )
    .unwrap();

    client.login_with_password("alice", "pw").await.unwrap();
    client.connect().await.unwrap();
    drive_ws_live(&in_tx, &mut out_rx, &client).await;

    // 1. Not in voice locally or on server -> leave_voice() MUST be a no-op and send zero WS frames.
    client.leave_voice().await.unwrap();
    assert!(
        timeout(Duration::from_millis(80), out_rx.recv())
            .await
            .is_err(),
        "leave_voice() when out of voice must never send a malformed empty voice.leave frame"
    );

    // 2. Server reports another device owns voice -> leave_voice() MUST NOT touch another device's session.
    in_tx
        .send(WebSocketMessage::Text(
            r#"{"type":"state.event","data":{"geid":"2","scope":{"type":"server"},"event_type":"voice.authority.updated","server_time":1001,"payload":{"authority":{"channel_id":"100","voice_session_id":"12121212121212121212121212121212","voice_authority_generation":"1","device_id":"other-pc","state":"attached","control_connection_id":"99999999999999999999999999999999","detach_expires_at":null},"previous_voice_session_id":null,"reason":"joined"}}}"#
                .to_owned(),
        ))
        .unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(
        client
            .snapshot()
            .and_then(|s| s.self_state.voice_authority.as_ref().map(|a| a.device_id.clone()))
            .as_deref(),
        Some("other-pc")
    );
    client.leave_voice().await.unwrap();
    assert!(
        timeout(Duration::from_millis(80), out_rx.recv())
            .await
            .is_err(),
        "leave_voice() must not send voice.leave for another device's voice authority"
    );

    // 3. Server reports a locally-owned authority even with no local UDP VoiceSession (e.g. cold-start orphan).
    let orphan_sid = "34343434343434343434343434343434";
    in_tx
        .send(WebSocketMessage::Text(format!(
            r#"{{"type":"state.event","data":{{"geid":"3","scope":{{"type":"server"}},"event_type":"voice.authority.updated","server_time":1002,"payload":{{"authority":{{"channel_id":"100","voice_session_id":"{orphan_sid}","voice_authority_generation":"2","device_id":"mac-lan-device","state":"detached","control_connection_id":null,"detach_expires_at":9999999}},"previous_voice_session_id":"12121212121212121212121212121212","reason":"detached"}}}}}}"#
        )))
        .unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;

    let leave_client = client.clone();
    let leave_task = tokio::spawn(async move { leave_client.leave_voice().await });

    let leave_frame = match timeout(Duration::from_secs(2), out_rx.recv())
        .await
        .unwrap()
        .unwrap()
    {
        WebSocketMessage::Text(t) => serde_json::from_str::<serde_json::Value>(&t).unwrap(),
        other => panic!("unexpected frame: {other:?}"),
    };
    assert_eq!(leave_frame["type"], "voice.leave");
    assert_eq!(
        leave_frame["data"]["voice_session_id"], orphan_sid,
        "leave_voice() must include the required voice_session_id from local authority fallback"
    );
    let req_id = leave_frame["request_id"].as_str().unwrap();
    in_tx
        .send(WebSocketMessage::Text(format!(
            r#"{{"type":"command.ok","request_id":"{req_id}","data":{{"command_type":"voice.leave"}}}}"#
        )))
        .unwrap();

    timeout(Duration::from_secs(2), leave_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    client.shutdown().await.unwrap();
}

#[tokio::test]
async fn p0_udp_unreachable_emits_error_left_and_releases_server_authority() {
    let blackhole = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let voice_port = blackhole.local_addr().unwrap().port();
    let (in_tx, in_rx) = mpsc::unbounded_channel();
    let (out_tx, mut out_rx) = mpsc::unbounded_channel();
    let card = ServerCard::parse("zephyrvox://127.0.0.1:8745?v=1").unwrap();
    let (client, mut events) = Client::new(
        ClientConfig::new(card)
            .with_runtime(tokio::runtime::Handle::current())
            .with_http_transport(Arc::new(MockHttp {
                voice_port,
                reject_password_change: false,
            }))
            .with_ws_connector(Arc::new(QueueWsConnector {
                actions: Arc::new(Mutex::new(vec![Ok(MockWs {
                    inbound: in_rx,
                    outbound: out_tx,
                    closed_flag: Arc::new(AtomicBool::new(false)),
                })])),
            })),
    )
    .unwrap();

    client.login_with_password("alice", "pw").await.unwrap();
    client.connect().await.unwrap();
    drive_ws_live(&in_tx, &mut out_rx, &client).await;

    let sid = "abababababababababababababababab";
    let join_client = client.clone();
    let join_task = tokio::spawn(async move {
        join_client
            .join_voice(Snowflake::new(100).unwrap(), VoiceJoinOptions::new())
            .await
    });

    let join_cmd = match timeout(Duration::from_secs(2), out_rx.recv())
        .await
        .unwrap()
        .unwrap()
    {
        WebSocketMessage::Text(t) => serde_json::from_str::<serde_json::Value>(&t).unwrap(),
        other => panic!("unexpected frame: {other:?}"),
    };
    assert_eq!(join_cmd["type"], "voice.join");
    let req_id = join_cmd["request_id"].as_str().unwrap();
    in_tx
        .send(WebSocketMessage::Text(format!(
            r#"{{"type":"command.ok","request_id":"{req_id}","data":{{"command_type":"voice.join","action":"created","voice_session_id":"{sid}","channel_id":"100","encrypted":false,"max_payload":1158,"expires_at":9999999}}}}"#
        )))
        .unwrap();

    let session = join_task.await.unwrap().unwrap();
    // Wait for 5s validation_timeout to terminate UDP as Unreachable.
    let wait_err = timeout(Duration::from_secs(7), session.wait_until_active())
        .await
        .expect("UDP path validation must time out cleanly")
        .expect_err("blackholed UDP must fail wait_until_active");
    assert!(
        matches!(wait_err, VoiceError::Unreachable),
        "expected VoiceError::Unreachable, got {wait_err:?}"
    );

    // SDK must emit StatusChanged(Unreachable), Error(Voice(Unreachable)), and VoiceEvent::Left,
    // AND automatically release the server-side authority via a valid WS `voice.leave`.
    let mut saw_unreachable_status = false;
    let mut saw_unreachable_error = false;
    let mut saw_left = false;
    timeout(Duration::from_secs(2), async {
        while !(saw_unreachable_status && saw_unreachable_error && saw_left) {
            match events.recv().await.expect("event stream open") {
                ClientEvent::Voice(VoiceEvent::StatusChanged {
                    status: VoiceStatus::Unreachable,
                    ..
                }) => saw_unreachable_status = true,
                ClientEvent::Error(SdkError::Voice(VoiceError::Unreachable)) => {
                    saw_unreachable_error = true;
                }
                ClientEvent::Voice(VoiceEvent::Left { .. }) => saw_left = true,
                _ => {}
            }
        }
    })
    .await
    .expect("expected Unreachable status, error, and Left events");

    let auto_leave = match timeout(Duration::from_secs(2), out_rx.recv())
        .await
        .unwrap()
        .unwrap()
    {
        WebSocketMessage::Text(t) => serde_json::from_str::<serde_json::Value>(&t).unwrap(),
        other => panic!("unexpected frame: {other:?}"),
    };
    assert_eq!(auto_leave["type"], "voice.leave");
    assert_eq!(
        auto_leave["data"]["voice_session_id"], sid,
        "automatic voice.leave after Unreachable must include the exact voice_session_id"
    );
    let leave_req_id = auto_leave["request_id"].as_str().unwrap();
    in_tx
        .send(WebSocketMessage::Text(format!(
            r#"{{"type":"command.ok","request_id":"{leave_req_id}","data":{{"command_type":"voice.leave"}}}}"#
        )))
        .unwrap();

    assert!(client.voice_session().is_none());
    let _ = blackhole.local_addr();
    client.shutdown().await.unwrap();
}

#[tokio::test]
async fn p0_voice_attach_failure_falls_back_to_force_new_join() {
    let udp_server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let voice_port = udp_server.local_addr().unwrap().port();
    let (ws1_in_tx, ws1_in_rx) = mpsc::unbounded_channel();
    let (ws1_out_tx, mut ws1_out_rx) = mpsc::unbounded_channel();
    let (ws2_in_tx, ws2_in_rx) = mpsc::unbounded_channel();
    let (ws2_out_tx, mut ws2_out_rx) = mpsc::unbounded_channel();

    let card = ServerCard::parse("zephyrvox://127.0.0.1:8745?v=1").unwrap();
    let (client, mut events) = Client::new(
        ClientConfig::new(card)
            .with_auto_rejoin_voice(true)
            .with_runtime(tokio::runtime::Handle::current())
            .with_http_transport(Arc::new(MockHttp {
                voice_port,
                reject_password_change: false,
            }))
            .with_ws_connector(Arc::new(QueueWsConnector {
                actions: Arc::new(Mutex::new(vec![
                    Ok(MockWs {
                        inbound: ws1_in_rx,
                        outbound: ws1_out_tx,
                        closed_flag: Arc::new(AtomicBool::new(false)),
                    }),
                    Ok(MockWs {
                        inbound: ws2_in_rx,
                        outbound: ws2_out_tx,
                        closed_flag: Arc::new(AtomicBool::new(false)),
                    }),
                ])),
            })),
    )
    .unwrap();

    client.login_with_password("alice", "pw").await.unwrap();
    client.connect().await.unwrap();
    drive_ws_live(&ws1_in_tx, &mut ws1_out_rx, &client).await;

    let sid1 = "11111111111111111111111111111111";
    let join_client = client.clone();
    let join_task = tokio::spawn(async move {
        join_client
            .join_voice(Snowflake::new(100).unwrap(), VoiceJoinOptions::new())
            .await
    });
    let join_cmd = match timeout(Duration::from_secs(2), ws1_out_rx.recv())
        .await
        .unwrap()
        .unwrap()
    {
        WebSocketMessage::Text(t) => serde_json::from_str::<serde_json::Value>(&t).unwrap(),
        other => panic!("unexpected frame: {other:?}"),
    };
    let req_id = join_cmd["request_id"].as_str().unwrap();
    ws1_in_tx
        .send(WebSocketMessage::Text(format!(
            r#"{{"type":"command.ok","request_id":"{req_id}","data":{{"command_type":"voice.join","action":"created","voice_session_id":"{sid1}","channel_id":"100","encrypted":false,"max_payload":1158,"expires_at":9999999}}}}"#
        )))
        .unwrap();

    let sid1_id = zephyrvox_types::VoiceSessionId::parse_hex(sid1).unwrap();
    let codec1 = PacketCodec::new(sid1_id, None);
    let mut buf = [0_u8; UDP_MAX_PACKET_SIZE];
    let (n, peer) = timeout(Duration::from_secs(2), udp_server.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        codec1.decode_c2s(&buf[..n]).unwrap(),
        DecodedC2S::Ping { .. }
    ));
    udp_server
        .send_to(
            &codec1
                .encode_s2c_control(1, UdpControlOp::PathConfirmed, &[])
                .unwrap(),
            peer,
        )
        .await
        .unwrap();

    let voice1 = join_task.await.unwrap().unwrap();
    timeout(Duration::from_secs(2), voice1.wait_until_active())
        .await
        .unwrap()
        .unwrap();

    // Force WS1 EOF -> reconnects onto WS2 -> background voice.attach runs.
    drop(ws1_in_tx);

    ws2_in_tx
        .send(WebSocketMessage::Text(
            r#"{"type":"connection.ready","data":{"control_connection_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","access_expires_in_ms":900000,"server_time":2000}}"#
                .to_owned(),
        ))
        .unwrap();
    let _hello2 = timeout(Duration::from_secs(3), ws2_out_rx.recv())
        .await
        .unwrap()
        .unwrap();
    ws2_in_tx
        .send(WebSocketMessage::Text(
            r#"{"type":"sync.complete","data":{"sync_id":1,"cursor":"c1","stream_epoch":"11111111111111111111111111111111","geid":"1","state_version":"1"}}"#
                .to_owned(),
        ))
        .unwrap();

    // Reject voice.attach with expired -> recovery must tear down old UDP and rejoin with force_new=true.
    let attach_cmd = match timeout(Duration::from_secs(2), ws2_out_rx.recv())
        .await
        .unwrap()
        .unwrap()
    {
        WebSocketMessage::Text(t) => serde_json::from_str::<serde_json::Value>(&t).unwrap(),
        other => panic!("unexpected frame: {other:?}"),
    };
    assert_eq!(attach_cmd["type"], "voice.attach");
    let attach_req = attach_cmd["request_id"].as_str().unwrap();
    ws2_in_tx
        .send(WebSocketMessage::Text(format!(
            r#"{{"type":"command.error","request_id":"{attach_req}","data":{{"command_type":"voice.attach","code":"voice.session_expired","message":"expired","retryable":false}}}}"#
        )))
        .unwrap();

    let rejoin_cmd = match timeout(Duration::from_secs(2), ws2_out_rx.recv())
        .await
        .unwrap()
        .unwrap()
    {
        WebSocketMessage::Text(t) => serde_json::from_str::<serde_json::Value>(&t).unwrap(),
        other => panic!("unexpected frame: {other:?}"),
    };
    assert_eq!(rejoin_cmd["type"], "voice.join");
    assert_eq!(
        rejoin_cmd["data"]["force_new"], true,
        "fallback voice.join after failed voice.attach must set force_new=true to avoid keyless reuse"
    );

    let sid2 = "22222222222222222222222222222222";
    let rejoin_req = rejoin_cmd["request_id"].as_str().unwrap();
    ws2_in_tx
        .send(WebSocketMessage::Text(format!(
            r#"{{"type":"command.ok","request_id":"{rejoin_req}","data":{{"command_type":"voice.join","action":"created","voice_session_id":"{sid2}","channel_id":"100","encrypted":false,"max_payload":1158,"expires_at":9999999}}}}"#
        )))
        .unwrap();

    let mut saw_rejoined = false;
    timeout(Duration::from_secs(2), async {
        while !saw_rejoined {
            if let ClientEvent::Voice(VoiceEvent::Joined { session, .. }) =
                events.recv().await.expect("events open")
                && session.session_id().to_hex() == sid2
            {
                saw_rejoined = true;
            }
        }
    })
    .await
    .expect("expected fresh VoiceEvent::Joined after force_new recovery");

    client.shutdown().await.unwrap();
}
