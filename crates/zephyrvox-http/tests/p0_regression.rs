use std::{
    future::Future,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
    thread,
    time::Duration,
};

use bytes::Bytes;
use tokio::sync::{Mutex, Notify};
use zephyrvox_http::{
    ApiClient, BoxFuture, CredentialStore, HttpError, HttpMethod, HttpRequest, HttpResponse,
    HttpTransport, MemoryCredentialStore, ReqwestTransport,
};
use zephyrvox_types::TokenPair;
use zephyrvox_wire::ServerCard;

struct ThreadWaker(thread::Thread);
impl Wake for ThreadWaker {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.0.unpark();
    }
}

/// Minimal non-Tokio executor simulating GPUI's `smol`/`async-task` executor.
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

type HandlerFn =
    Box<dyn Fn(HttpRequest) -> BoxFuture<'static, Result<HttpResponse, HttpError>> + Send + Sync>;

struct FnTransport(HandlerFn);
impl HttpTransport for FnTransport {
    fn send(&self, request: HttpRequest) -> BoxFuture<'_, Result<HttpResponse, HttpError>> {
        (self.0)(request)
    }
}

fn plain_card(port: u16) -> ServerCard {
    ServerCard::parse(&format!("zephyrvox://127.0.0.1:{port}?v=1")).unwrap()
}

#[test]
fn p0_api_client_with_runtime_works_from_non_tokio_executor() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    // Spawn a tiny real HTTP listener on Tokio runtime.
    let (addr, server_handle) = rt.block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0_u8; 1024];
                let _ = sock.read(&mut buf).await;
                let body = r#"{"code":"ok","message":"","data":{"protocol_version":1,"server":{"name":"Z","version":"1"},"auth":{"registration_mode":"open","activation_required":false},"avatar_base_path":"/api/v1/avatars","realtime":{"ws_path":"/api/v1/ws","ping_interval_ms":20000,"liveness_timeout_ms":60000,"hello_timeout_ms":10000,"resync_round_timeout_ms":15000,"max_resync_rounds":3,"max_pending_commands":64,"max_frame_bytes":262144,"presence_grace_ms":10000},"voice":{"endpoint":{"host":"127.0.0.1","port":8746},"session_ttl_ms":60000,"ping_interval_ms":5000,"liveness_timeout_ms":20000,"detach_grace_ms":15000,"replay_window":128,"max_packet_size":1200,"codecs":[],"stream_types":[]},"features":[]}}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });
        (addr, handle)
    });

    let handle = rt.handle().clone();
    // Drive Tokio runtime on a background thread while calling ApiClient from a non-Tokio thread.
    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
    let rt_thread = thread::spawn(move || {
        rt.block_on(async move {
            let _ = done_rx.await;
            let _ = server_handle.await;
        });
    });

    let store = Arc::new(MemoryCredentialStore::new());
    let client = ApiClient::with_credential_store(
        plain_card(addr.port()),
        Duration::from_secs(5),
        store,
        Some(handle),
    )
    .unwrap();

    // Poll `client.metadata()` on a NON-Tokio thread/executor (simulating GPUI `cx.spawn`).
    let meta = block_on_non_tokio(client.metadata()).unwrap();
    assert_eq!(meta.data.protocol_version, 1);

    let _ = done_tx.send(());
    rt_thread.join().unwrap();
}

#[tokio::test]
async fn p0_cross_session_login_does_not_retry_user_a_as_user_b() {
    let saw_tokens = Arc::new(Mutex::new(Vec::<String>::new()));
    let got_401 = Arc::new(Notify::new());
    let release_401 = Arc::new(Notify::new());
    let me_calls = Arc::new(AtomicUsize::new(0));

    let saw = Arc::clone(&saw_tokens);
    let g401 = Arc::clone(&got_401);
    let r401 = Arc::clone(&release_401);
    let me_c = Arc::clone(&me_calls);

    let transport = Arc::new(FnTransport(Box::new(move |req: HttpRequest| {
        let saw = Arc::clone(&saw);
        let g401 = Arc::clone(&g401);
        let r401 = Arc::clone(&r401);
        let me_c = Arc::clone(&me_c);
        Box::pin(async move {
            if let Some((_, auth)) = req
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
            {
                saw.lock().await.push(auth.clone());
            }
            if req.url.path().ends_with("/me") {
                if me_c.fetch_add(1, Ordering::SeqCst) == 0 {
                    g401.notify_one();
                    r401.notified().await;
                    return Ok(HttpResponse {
                        status: 401,
                        headers: vec![],
                        body: Bytes::from_static(
                            br#"{"code":"auth.token_expired","message":"expired","retryable":false}"#,
                        ),
                    });
                }
                return Ok(HttpResponse {
                    status: 200,
                    headers: vec![],
                    body: Bytes::from_static(
                        br#"{"code":"ok","message":"","data":{"id":"2","username":"user_b","nickname":"User B","avatar":null,"permissions":[]}}"#,
                    ),
                });
            }
            Ok(HttpResponse {
                status: 200,
                headers: vec![],
                body: Bytes::from_static(br#"{"code":"ok","message":"","data":{}}"#),
            })
        })
    })));

    let store = Arc::new(MemoryCredentialStore::new());
    let user_a = TokenPair::from_wire("user-a-tok", "user-a-ref", 900_000, 2_000_000, 1_000_000).unwrap();
    store.save(&user_a).await.unwrap();
    let client = ApiClient::with_transport(plain_card(8745), transport, store, None);

    // User A starts an authenticated request.
    let c_a = client.clone();
    let req_a = tokio::spawn(async move { c_a.users().me().await });
    got_401.notified().await;

    // Before User A's 401 returns and triggers refresh_access, User A logs out and User B logs in!
    client.clear_tokens().await.unwrap();
    let user_b = TokenPair::from_wire("user-b-tok", "user-b-ref", 900_000, 2_000_000, 1_000_000).unwrap();
    client.install_tokens(user_b).await.unwrap();

    // Release User A's 401 response.
    release_401.notify_one();
    let res_a = req_a.await.unwrap();
    assert!(
        res_a.is_err(),
        "User A's in-flight request MUST fail instead of retrying under User B's session!"
    );
    let tokens = saw_tokens.lock().await;
    assert!(
        !tokens.iter().any(|t| t.contains("user-b-tok")),
        "User A's request leaked User B's bearer token: {tokens:?}"
    );
}

#[test]
fn p0_missing_runtime_does_not_brick_subsequent_refresh() {
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_ref = Arc::clone(&calls);
    let transport = Arc::new(FnTransport(Box::new(move |_req: HttpRequest| {
        calls_ref.fetch_add(1, Ordering::SeqCst);
        Box::pin(async {
            Ok(HttpResponse {
                status: 200,
                headers: vec![],
                body: Bytes::from_static(
                    br#"{"code":"ok","message":"","data":{"access_token":"a2","refresh_token":"r2","access_expires_in_ms":900000,"access_expires_at":2000000,"server_time":1100000}}"#,
                ),
            })
        })
    })));

    let store = Arc::new(MemoryCredentialStore::new());
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        store
            .save(&TokenPair::from_wire("a1", "r1", 900_000, 2_000_000, 1_000_000).unwrap())
            .await
            .unwrap();
    });

    // No runtime injected -> calling refresh_access outside Tokio fails with InvalidRequest.
    let client = ApiClient::with_transport(plain_card(8745), transport, store, None);
    let first_err = block_on_non_tokio(client.refresh_access(None)).unwrap_err();
    assert!(matches!(first_err, HttpError::InvalidRequest(_)));

    // Calling refresh_access later INSIDE a Tokio runtime MUST succeed (not stay wedged)!
    let (rotated, _) = rt.block_on(client.refresh_access(None)).unwrap();
    assert_eq!(rotated.access_token().as_str(), "a2");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn p0_logout_does_not_swallow_502_non_json_error() {
    let transport = Arc::new(FnTransport(Box::new(|_req: HttpRequest| {
        Box::pin(async {
            Ok(HttpResponse {
                status: 502,
                headers: vec![("Content-Type".to_owned(), "text/html".to_owned())],
                body: Bytes::from_static(b"<html>502 Bad Gateway</html>"),
            })
        })
    })));

    let store = Arc::new(MemoryCredentialStore::new());
    store
        .save(&TokenPair::from_wire("a1", "r1", 900_000, 2_000_000, 1_000_000).unwrap())
        .await
        .unwrap();
    let client = ApiClient::with_transport(plain_card(8745), transport, store, None);

    let err = client
        .auth()
        .logout()
        .await
        .expect_err("502 HTML gateway error must NOT be silently swallowed as Ok(())");
    assert!(matches!(err, HttpError::InvalidResponse(_)));
}

#[tokio::test]
async fn p0_reqwest_transport_rejects_invalid_headers_instead_of_dropping() {
    let transport = ReqwestTransport::new(&plain_card(8745), Duration::from_secs(5)).unwrap();
    let req = HttpRequest {
        method: HttpMethod::Post,
        url: plain_card(8745).http_url("/api/v1/groups").unwrap(),
        headers: vec![("If-Match".to_owned(), "bad\r\nheader".to_owned())],
        body: None,
    };
    let err = transport
        .send(req)
        .await
        .expect_err("invalid header value must return InvalidRequest instead of being dropped");
    assert!(matches!(err, HttpError::InvalidRequest(_)));
}
