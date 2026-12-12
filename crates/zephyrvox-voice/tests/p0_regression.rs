use std::time::Duration;

use bytes::Bytes;
use tokio::{net::UdpSocket, time::timeout};
use zephyrvox_types::{OutboundMedia, Snowflake, StreamTypeId, VoiceSessionId, VoiceStatus};
use zephyrvox_voice::{
    DecodedC2S, PacketCodec, PacketError, SessionKey, VoiceError, VoiceSession, VoiceSessionConfig,
};
use zephyrvox_wire::{UDP_MAX_PACKET_SIZE, UdpControlOp};

#[tokio::test]
async fn p0_pong_in_validating_path_does_not_skip_path_confirmed() {
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server.local_addr().unwrap();
    let sid = VoiceSessionId::parse_hex("11111111111111111111111111111111").unwrap();
    let key = SessionKey::from_bytes([0x22; 32]);
    let server_codec = PacketCodec::new(sid, Some(&key));

    let mut cfg =
        VoiceSessionConfig::new(server_addr, sid, Snowflake::new(1).unwrap(), Some(key), 0);
    cfg.validation_timeout = Duration::from_secs(3);
    let session = VoiceSession::start(cfg).await.unwrap();

    let mut buf = [0_u8; UDP_MAX_PACKET_SIZE];
    let (n, peer) = timeout(Duration::from_secs(2), server.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let ts = match server_codec.decode_c2s(&buf[..n]).unwrap() {
        DecodedC2S::Ping { client_ts_ms, .. } => client_ts_ms,
        other => panic!("expected PING, got {other:?}"),
    };

    // Server sends PATH_CHALLENGE followed by a PONG (WITHOUT PATH_CONFIRMED).
    let token = [0xaa; 16];
    let challenge = server_codec
        .encode_s2c_control(1, UdpControlOp::PathChallenge, &token)
        .unwrap();
    server.send_to(&challenge, peer).await.unwrap();

    // Wait for client's PATH_RESPONSE (pretend it was lost before reaching server validation).
    let _ = timeout(Duration::from_secs(2), server.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();

    // Now send a stale PONG echoing the pre-challenge PING; client MUST remain ValidatingPath,
    // NOT transition prematurely to Active before receiving PATH_CONFIRMED!
    let pong = server_codec
        .encode_s2c_control(2, UdpControlOp::Pong, &ts.to_be_bytes())
        .unwrap();
    server.send_to(&pong, peer).await.unwrap();

    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(
        session.status(),
        VoiceStatus::ValidatingPath,
        "PONG alone in ValidatingPath must not skip PATH_CONFIRMED"
    );
    session.close().await;
}

#[tokio::test]
async fn p0_subscribe_status_does_not_fire_spurious_initial_changed() {
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server.local_addr().unwrap();
    let sid = VoiceSessionId::parse_hex("22222222222222222222222222222222").unwrap();
    let codec = PacketCodec::new(sid, None);
    let session = VoiceSession::start(VoiceSessionConfig::new(
        server_addr,
        sid,
        Snowflake::new(1).unwrap(),
        None,
        0,
    ))
    .await
    .unwrap();

    let mut buf = [0_u8; UDP_MAX_PACKET_SIZE];
    let (_, peer) = timeout(Duration::from_secs(2), server.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let confirmed = codec
        .encode_s2c_control(1, UdpControlOp::PathConfirmed, &[])
        .unwrap();
    server.send_to(&confirmed, peer).await.unwrap();

    // Wait until Active.
    let mut initial_rx = session.subscribe_status();
    timeout(Duration::from_secs(2), async {
        while *initial_rx.borrow() != VoiceStatus::Active {
            initial_rx.changed().await.unwrap();
        }
    })
    .await
    .unwrap();

    // New subscriber attaching AFTER status became Active must NOT immediately wake on changed().
    let mut late_rx = session.subscribe_status();
    assert_eq!(*late_rx.borrow(), VoiceStatus::Active);
    assert!(
        timeout(Duration::from_millis(80), late_rx.changed())
            .await
            .is_err(),
        "new watch subscriber should not receive spurious immediate changed() for already-current state"
    );
    session.close().await;
}

#[tokio::test]
async fn p0_try_send_media_validates_stream_and_payload_and_config_rejects_bad_timings() {
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server.local_addr().unwrap();
    let sid = VoiceSessionId::parse_hex("33333333333333333333333333333333").unwrap();

    let mut bad_cfg =
        VoiceSessionConfig::new(server_addr, sid, Snowflake::new(1).unwrap(), None, 0);
    bad_cfg.ping_interval = Duration::from_secs(20);
    bad_cfg.liveness_timeout = Duration::from_secs(10);
    assert!(
        VoiceSession::start(bad_cfg).await.is_err(),
        "ping_interval >= liveness_timeout must fail validation"
    );

    let mut cfg = VoiceSessionConfig::new(server_addr, sid, Snowflake::new(1).unwrap(), None, 0);
    cfg.max_payload = 999_999; // mutated directly
    let session = VoiceSession::start(cfg).await.unwrap();
    assert!(
        session.max_payload() <= PacketCodec::protocol_max_payload(false),
        "VoiceSession::max_payload must never exceed protocol ceiling"
    );

    // Control stream type must be rejected synchronously with VoiceError::Packet.
    let ctrl_err = session
        .try_send_media(OutboundMedia {
            stream_type: StreamTypeId::CONTROL,
            media_seq: 1,
            payload: Bytes::from_static(b"x"),
        })
        .unwrap_err();
    assert!(matches!(
        ctrl_err,
        VoiceError::Packet(PacketError::ReservedStreamType)
    ));

    // Empty payload must be rejected synchronously.
    let empty_err = session
        .try_send_media(OutboundMedia {
            stream_type: StreamTypeId::MIC,
            media_seq: 1,
            payload: Bytes::new(),
        })
        .unwrap_err();
    assert!(matches!(
        empty_err,
        VoiceError::Packet(PacketError::InvalidPayloadLength { .. })
    ));

    session.close().await;
}
