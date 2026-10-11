use std::time::Duration;

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use zephyrvox_http::{ApiClient, HttpError};
use zephyrvox_wire::{ServerCard, TransportScheme};

/// P0-5 (HTTP): IPv6 ServerCard host "::1" produces url.host_str() == Some("[::1]"),
/// which ReqwestTransport rejects as InvalidUrl("request URL does not match the server card").
#[tokio::test]
async fn repro_p0_5_ipv6_http_transport_accepts_card_authority() {
    let Ok(listener) = TcpListener::bind("[::1]:0").await else {
        return;
    };
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut req = [0_u8; 4096];
        let _ = socket.read(&mut req).await;
        let body = r#"{"code":0,"message":"","data":{"protocol_version":1,"voice_endpoint":{"host":"::1","port":8746},"codecs":[{"name":"opus","clock_rate":48000,"channels":2,"ptime":[20]}],"voice_stream_types":[{"id":1,"name":"audio","mute_kind":"self"}],"features":[]}}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = socket.write_all(resp.as_bytes()).await;
    });

    let card = ServerCard::new("::1", port, TransportScheme::Plain, None, None).unwrap();
    let client = ApiClient::new(card, Duration::from_secs(5)).unwrap();
    let result = client.metadata().await;
    assert!(
        !matches!(result, Err(HttpError::InvalidUrl(_))),
        "IPv6 HTTP request rejected as InvalidUrl: {result:?}"
    );
    let metadata = result.expect("IPv6 metadata request should succeed");
    assert_eq!(metadata.protocol_version, 1);
    server.await.unwrap();
}
