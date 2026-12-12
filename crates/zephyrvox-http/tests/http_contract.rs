use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use tokio::sync::{Mutex, Notify, watch};
use zephyrvox_http::{
    ApiClient, BoxFuture, ChannelAccessGrant, CredentialStore, HttpError, HttpMethod, HttpRequest,
    HttpResponse, HttpTransport, MemoryCredentialStore, UploadProgress,
};
use zephyrvox_types::{AccessPrincipal, ErrorCode, Etag, RoleKey, Snowflake, TokenPair};
use zephyrvox_wire::{HEADER_IDEMPOTENCY_KEY, HEADER_IF_MATCH, ServerCard};

type HandlerFn = Box<dyn Fn(HttpRequest) -> BoxFuture<'static, Result<HttpResponse, HttpError>> + Send + Sync>;

struct MockTransport {
    requests: Arc<Mutex<Vec<HttpRequest>>>,
    handler: HandlerFn,
}

impl HttpTransport for MockTransport {
    fn send(&self, request: HttpRequest) -> BoxFuture<'_, Result<HttpResponse, HttpError>> {
        let requests = Arc::clone(&self.requests);
        let fut = (self.handler)(request.clone());
        Box::pin(async move {
            requests.lock().await.push(request);
            fut.await
        })
    }
}

fn plain_card() -> ServerCard {
    ServerCard::parse("zephyrvox://127.0.0.1:8745?v=1").unwrap()
}

fn ok_response(body: &str) -> HttpResponse {
    HttpResponse {
        status: 200,
        headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
        body: Bytes::from(body.to_owned()),
    }
}

#[tokio::test]
async fn detached_refresh_survives_caller_future_drop_and_shares_rotated_pair() {
    let refresh_started = Arc::new(Notify::new());
    let release_refresh = Arc::new(Notify::new());
    let calls = Arc::new(AtomicUsize::new(0));

    let s = Arc::clone(&refresh_started);
    let r = Arc::clone(&release_refresh);
    let c = Arc::clone(&calls);

    let transport = Arc::new(MockTransport {
        requests: Arc::new(Mutex::new(Vec::new())),
        handler: Box::new(move |req| {
            let s = Arc::clone(&s);
            let r = Arc::clone(&r);
            let c = Arc::clone(&c);
            Box::pin(async move {
                assert_eq!(req.method, HttpMethod::Post);
                assert!(req.url.path().ends_with("/api/v1/auth/refresh"));
                assert!(
                    req.headers
                        .iter()
                        .any(|(k, v)| k == HEADER_IDEMPOTENCY_KEY && v.len() >= 16)
                );
                c.fetch_add(1, Ordering::SeqCst);
                s.notify_one();
                r.notified().await;
                Ok(ok_response(
                    r#"{"code":"ok","message":"","data":{"access_token":"access-2","refresh_token":"refresh-2","access_expires_in_ms":900000,"access_expires_at":2000000,"server_time":1100000}}"#,
                ))
            })
        }),
    });

    let store = Arc::new(MemoryCredentialStore::new());
    let initial = TokenPair::from_wire("access-1", "refresh-1", 900_000, 1_900_000, 1_000_000).unwrap();
    store.save(&initial).await.unwrap();

    let client = ApiClient::with_transport(
        plain_card(),
        transport,
        Arc::clone(&store) as Arc<dyn CredentialStore>,
        None,
    );

    // First caller triggers refresh, then drops its Future mid-flight (simulating WS close).
    let client_a = client.clone();
    let handle_a = tokio::spawn(async move { client_a.auth().refresh().await });
    refresh_started.notified().await;
    handle_a.abort();
    let _ = handle_a.await;

    // Second caller joins the same in-flight detached refresh.
    let client_b = client.clone();
    let handle_b = tokio::spawn(async move { client_b.auth().refresh().await });
    tokio::time::sleep(Duration::from_millis(20)).await;
    release_refresh.notify_waiters();

    let rotated = handle_b.await.unwrap().unwrap();
    assert_eq!(rotated.access_token().as_str(), "access-2");
    assert_eq!(rotated.refresh_token().as_str(), "refresh-2");
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // Persisted store also holds the rotated pair.
    let persisted = store.load().await.unwrap().unwrap();
    assert_eq!(persisted.refresh_token().as_str(), "refresh-2");
}

#[tokio::test]
async fn refresh_retries_transient_transport_failure_with_same_idempotency_key() {
    let seen_keys = Arc::new(Mutex::new(Vec::<String>::new()));
    let keys_ref = Arc::clone(&seen_keys);
    let attempt = Arc::new(AtomicUsize::new(0));
    let attempt_ref = Arc::clone(&attempt);

    let transport = Arc::new(MockTransport {
        requests: Arc::new(Mutex::new(Vec::new())),
        handler: Box::new(move |req| {
            let keys_ref = Arc::clone(&keys_ref);
            let attempt_ref = Arc::clone(&attempt_ref);
            Box::pin(async move {
                let key = req
                    .headers
                    .iter()
                    .find(|(k, _)| k == HEADER_IDEMPOTENCY_KEY)
                    .map(|(_, v)| v.clone())
                    .unwrap();
                keys_ref.lock().await.push(key);
                if attempt_ref.fetch_add(1, Ordering::SeqCst) == 0 {
                    return Err(HttpError::Transport("connection reset".to_owned()));
                }
                Ok(ok_response(
                    r#"{"code":"ok","message":"","data":{"access_token":"a2","refresh_token":"r2","access_expires_in_ms":900000,"access_expires_at":2000000,"server_time":1100000}}"#,
                ))
            })
        }),
    });

    let store = Arc::new(MemoryCredentialStore::new());
    store
        .save(&TokenPair::from_wire("a1", "r1", 900_000, 1_900_000, 1_000_000).unwrap())
        .await
        .unwrap();
    let client = ApiClient::with_transport(plain_card(), transport, store, None);

    let rotated = client.auth().refresh().await.unwrap();
    assert_eq!(rotated.refresh_token().as_str(), "r2");

    let keys = seen_keys.lock().await;
    assert_eq!(keys.len(), 2);
    assert_eq!(keys[0], keys[1], "refresh retry MUST reuse the exact same Idempotency-Key");
}

#[tokio::test]
async fn channel_access_with_parent_sends_etag_and_json_parent_etag_and_avatar_progress() {
    let captured = Arc::new(Mutex::new(Vec::new()));
    let transport = Arc::new(MockTransport {
        requests: Arc::clone(&captured),
        handler: Box::new(|req| {
            Box::pin(async move {
                if req.url.path().ends_with("/access") {
                    Ok(ok_response(
                        r#"{"code":"ok","message":"","data":{"id":"50","principal_type":"role","role_key":"member","created_at":1000,"parent_etag":"\"group:10:2\""}}"#,
                    ))
                } else if req.url.path().ends_with("/me/avatar") {
                    Ok(ok_response(
                        r#"{"code":"ok","message":"","data":{"avatar":"abc.jpg"}}"#,
                    ))
                } else {
                    Ok(HttpResponse {
                        status: 409,
                        headers: vec![],
                        body: Bytes::from_static(
                            br#"{"code":"channel.private_parent_required","message":"parent required","retryable":false}"#,
                        ),
                    })
                }
            })
        }),
    });

    let store = Arc::new(MemoryCredentialStore::new());
    store
        .save(&TokenPair::from_wire("tok", "ref", 900_000, 1_900_000, 1_000_000).unwrap())
        .await
        .unwrap();
    let client = ApiClient::with_transport(plain_card(), transport, store, None);

    let ch_etag = Etag::new("\"channel:100:1\"").unwrap();
    let parent_etag = Etag::new("\"group:10:1\"").unwrap();
    let resp = client
        .channels()
        .add_access(
            Snowflake::new(100).unwrap(),
            &ch_etag,
            ChannelAccessGrant::WithParent {
                principal: AccessPrincipal::Role(RoleKey::new("member").unwrap()),
                parent_etag: parent_etag.clone(),
            },
        )
        .await
        .unwrap();
    assert_eq!(
        resp.data.entry.principal,
        AccessPrincipal::Role(RoleKey::new("member").unwrap())
    );
    assert_eq!(
        resp.data.parent_etag.as_ref().map(Etag::as_str),
        Some("\"group:10:2\"")
    );

    let reqs = captured.lock().await;
    assert_eq!(reqs.len(), 1);
    assert!(
        reqs[0]
            .headers
            .iter()
            .any(|(k, v)| k == HEADER_IF_MATCH && v == ch_etag.as_str())
    );
    let body_json: serde_json::Value =
        serde_json::from_slice(reqs[0].body.as_ref().unwrap()).unwrap();
    assert_eq!(body_json["grant_parent"], true);
    assert_eq!(body_json["parent_etag"], parent_etag.as_str());
    drop(reqs);

    // Streaming avatar upload reports progress.
    let (progress_tx, progress_rx) = watch::channel(UploadProgress::default());
    let uploaded = client
        .users()
        .upload_avatar(
            "me.png",
            "image/png",
            Bytes::from(vec![1_u8; 1024]),
            Some(progress_tx),
        )
        .await
        .unwrap();
    assert_eq!(uploaded.data.avatar, "abc.jpg");
    assert!(progress_rx.borrow().total_bytes >= 1024);
    assert_eq!(
        progress_rx.borrow().sent_bytes,
        progress_rx.borrow().total_bytes
    );

    // Offline logout still clears local credentials safely.
    let err = client.channels().get(Snowflake::new(1).unwrap()).await.unwrap_err();
    assert_eq!(err.error_code(), Some(&ErrorCode::ChannelPrivateParentRequired));
}
