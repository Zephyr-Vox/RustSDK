use std::{sync::Arc, time::Duration};

use tokio::time::timeout;
use zephyrvox_sdk::{
    Client, ClientConfig, ConnectionStatus, ControlConnectionId, Snowflake, StreamTypeId,
    VoiceJoinOptions, VoiceSessionId, VoiceStatus,
};
use zephyrvox_testkit::{
    MockHttpTransport, MockUdpVoicePeer, MockWsConnector,
    fixtures::{sample_card, sample_metadata, sample_snapshot, sample_token_pair},
};

#[tokio::test]
async fn testkit_drives_full_client_and_udp_voice_flow() {
    let sid = VoiceSessionId::parse_hex("dddddddddddddddddddddddddddddddd").unwrap();
    let mut udp_peer = MockUdpVoicePeer::bind(sid, None).await.unwrap();
    let voice_port = udp_peer.local_addr().port();

    let http = MockHttpTransport::new();
    let ws = MockWsConnector::new();

    let uid = Snowflake::new(1).unwrap();
    let ch_id = Snowflake::new(100).unwrap();
    let speaker = Snowflake::new(2).unwrap();

    http.enqueue_ok(200, &sample_metadata(voice_port));
    http.enqueue_ok(200, &sample_snapshot(uid, ch_id));
    let mut ws_handle = ws.enqueue_session();

    let store = Arc::new(zephyrvox_sdk::MemoryCredentialStore::new());
    use zephyrvox_sdk::CredentialStore;
    store.save(&sample_token_pair()).await.unwrap();

    let (client, _events) = Client::new(
        ClientConfig::new(sample_card())
            .with_runtime(tokio::runtime::Handle::current())
            .with_credential_store(store)
            .with_http_transport(Arc::new(http))
            .with_ws_connector(Arc::new(ws)),
    )
    .unwrap();

    client.connect().await.unwrap();
    let ctrl_id = ControlConnectionId::parse_hex("1234567890abcdef1234567890abcdef").unwrap();
    ws_handle.send_ready(ctrl_id, 900_000);
    let hello = timeout(Duration::from_secs(2), ws_handle.recv_json())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(hello["type"], "sync.hello");

    let snap = client.snapshot().unwrap();
    ws_handle.send_sync_complete(1, &snap.cursor, snap.stream_epoch, snap.geid, snap.state_version);
    timeout(Duration::from_secs(2), client.wait_until_live())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(client.connection_status(), ConnectionStatus::Live);

    let join_client = client.clone();
    let join_task =
        tokio::spawn(async move { join_client.join_voice(ch_id, VoiceJoinOptions::new()).await });

    let join_req = timeout(Duration::from_secs(2), ws_handle.recv_json())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    ws_handle.send_json(&serde_json::json!({
        "type": "command.ok",
        "request_id": join_req["request_id"],
        "data": {
            "command_type": "voice.join",
            "action": "created",
            "voice_session_id": sid,
            "channel_id": ch_id,
            "encrypted": false,
            "max_payload": 1158,
            "expires_at": 9_999_999,
        }
    }));

    timeout(Duration::from_secs(2), udp_peer.complete_handshake())
        .await
        .unwrap()
        .unwrap();
    let voice = join_task.await.unwrap().unwrap();
    timeout(Duration::from_secs(2), voice.wait_until_active())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(client.voice_status(), VoiceStatus::Active);

    let mut media_rx = voice.subscribe_media();
    udp_peer
        .send_media(StreamTypeId::MIC, 1, speaker, b"hi-from-testkit")
        .await
        .unwrap();
    let frame = timeout(Duration::from_secs(2), media_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(frame.speaker_id, speaker);
    assert_eq!(frame.payload.as_ref(), b"hi-from-testkit");
    assert!(client.active_voice_streams().is_speaking(speaker));
    let mut streams_rx = client.active_voice_streams_rx();
    timeout(Duration::from_secs(2), async {
        while !streams_rx.borrow().is_speaking(speaker) {
            streams_rx.changed().await.unwrap();
        }
    })
    .await
    .unwrap();

    client.shutdown().await.unwrap();
}

#[tokio::test]
async fn testkit_helpers_record_tokens_and_return_errors_instead_of_panicking() {
    let sid = VoiceSessionId::parse_hex("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee").unwrap();
    let mut peer = MockUdpVoicePeer::bind(sid, None).await.unwrap();
    let err = peer
        .send_media(StreamTypeId::MIC, 1, Snowflake::new(2).unwrap(), b"x")
        .await
        .expect_err("send_media before handshake must return io::Error instead of panicking");
    assert_eq!(err.kind(), std::io::ErrorKind::NotConnected);

    let ws = MockWsConnector::new();
    ws.enqueue_error(zephyrvox_sdk::RealtimeError::Transport(
        "dial refused".to_owned(),
    ));
    let http = MockHttpTransport::new();
    http.enqueue_ok_with_headers(
        200,
        vec![("X-Request-Id".to_owned(), "req-42".to_owned())],
        &sample_metadata(peer.local_addr().port()),
    );
    let store = Arc::new(zephyrvox_sdk::MemoryCredentialStore::new());
    use zephyrvox_sdk::CredentialStore;
    store.save(&sample_token_pair()).await.unwrap();

    let (client, _events) = Client::new(
        ClientConfig::new(sample_card())
            .with_runtime(tokio::runtime::Handle::current())
            .with_credential_store(store)
            .with_http_transport(Arc::new(http.clone()))
            .with_ws_connector(Arc::new(ws.clone())),
    )
    .unwrap();

    client.connect().await.unwrap();
    let _ = timeout(Duration::from_millis(50), client.wait_until_live()).await;
    assert_eq!(http.recorded_requests().len(), 1);
    assert!(!ws.dialed_connections().is_empty());
    assert_eq!(
        ws.dialed_connections()[0].1.as_str(),
        sample_token_pair().access_token().as_str()
    );
    client.shutdown().await.unwrap();
}
