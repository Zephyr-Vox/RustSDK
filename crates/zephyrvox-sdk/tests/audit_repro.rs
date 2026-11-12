mod support;

use std::{
    collections::VecDeque,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use tokio::sync::{Mutex, mpsc};
use zephyrvox_sdk::{
    ApiClient, Client, ClientConfig, HttpError, HttpRequest, HttpResponse, HttpTransport,
    LoginRequest, ReconnectPolicy, WebSocketConnector, WebSocketMessage, WebSocketSession,
};

use support::{FakeConnector, card, envelope, login, snapshot, websocket_pair};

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
