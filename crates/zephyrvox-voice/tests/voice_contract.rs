use std::time::Duration;

use bytes::Bytes;
use tokio::{net::UdpSocket, time::timeout};
use zephyrvox_types::{
    OutboundMedia, Snowflake, StreamTypeId, VoiceRevocationReason, VoiceSessionId, VoiceStatus,
};
use zephyrvox_voice::{
    DecodedC2S, PacketCodec, SessionKey, VoiceSession, VoiceSessionConfig,
};
use zephyrvox_wire::{UDP_MAX_PACKET_SIZE, UdpControlOp};

#[test]
fn zvx1_encrypted_round_trip_control_and_media() {
    let sid = VoiceSessionId::parse_hex("0123456789abcdef0123456789abcdef").unwrap();
    let key = SessionKey::from_bytes([0x42; 32]);
    let codec = PacketCodec::new(sid, Some(&key));
    let mut buf = [0_u8; UDP_MAX_PACKET_SIZE];

    // c2s PING
    let n = codec.encode_ping_into(1, 12345, &mut buf).unwrap();
    assert_eq!(
        codec.decode_c2s(&buf[..n]).unwrap(),
        DecodedC2S::Ping {
            transport_seq: 1,
            client_ts_ms: 12345
        }
    );

    // c2s compact 4B-header media
    let media = OutboundMedia {
        stream_type: StreamTypeId::MIC,
        media_seq: 7,
        payload: Bytes::from_static(b"opus-frame-data"),
    };
    let n = codec.encode_media_into(2, &media, &mut buf).unwrap();
    // 30B outer + 4B c2s media header + 15B payload + 16B tag = 65 bytes
    assert_eq!(n, 65);
    assert_eq!(
        codec.decode_c2s(&buf[..n]).unwrap(),
        DecodedC2S::Media {
            transport_seq: 2,
            media
        }
    );

    // s2c 12B-header media
    let speaker = Snowflake::new(999).unwrap();
    let mut s2c = codec
        .encode_s2c_media(1, StreamTypeId::DESKTOP_AUDIO, 42, speaker, b"desktop-pcm")
        .unwrap();
    let decoded = codec.decode_s2c_in_place(&mut s2c).unwrap();
    match decoded {
        zephyrvox_voice::DecodedS2C::Media(inb) => {
            assert_eq!(inb.stream_type, StreamTypeId::DESKTOP_AUDIO);
            assert_eq!(inb.media_seq, 42);
            assert_eq!(inb.speaker_id, speaker);
            assert_eq!(inb.payload, Bytes::from_static(b"desktop-pcm"));
        }
        other => panic!("unexpected s2c decode: {other:?}"),
    }
}

#[tokio::test]
async fn voice_session_validates_path_relays_media_projects_speakers_and_migrates() {
    let server_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server_sock.local_addr().unwrap();

    let sid = VoiceSessionId::parse_hex("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").unwrap();
    let key = SessionKey::from_bytes([0x11; 32]);
    let channel_id = Snowflake::new(100).unwrap();
    let remote_speaker = Snowflake::new(200).unwrap();
    let server_codec = PacketCodec::new(sid, Some(&key));

    let mut cfg = VoiceSessionConfig::new(server_addr, sid, channel_id, Some(key.clone()), 0);
    cfg.speaker_hangover = Duration::from_millis(180);
    cfg.validation_timeout = Duration::from_secs(2);
    let session = VoiceSession::start(cfg).await.unwrap();
    assert_eq!(session.status(), VoiceStatus::Connecting);

    let mut status_rx = session.subscribe_status();
    let mut media_rx = session.subscribe_media();
    let mut streams_rx = session.subscribe_active_streams();

    let mut recv_buf = [0_u8; UDP_MAX_PACKET_SIZE];
    // 1. Server receives PING -> sends PATH_CHALLENGE.
    let (n, peer1) = timeout(Duration::from_secs(2), server_sock.recv_from(&mut recv_buf))
        .await
        .unwrap()
        .unwrap();
    let ping_ts = match server_codec.decode_c2s(&recv_buf[..n]).unwrap() {
        DecodedC2S::Ping { client_ts_ms, .. } => client_ts_ms,
        other => panic!("expected PING, got {other:?}"),
    };
    let token = [0x99_u8; 16];
    let challenge = server_codec
        .encode_s2c_control(1, UdpControlOp::PathChallenge, &token)
        .unwrap();
    server_sock.send_to(&challenge, peer1).await.unwrap();

    // 2. Client moves to ValidatingPath and sends PATH_RESPONSE.
    let (n, peer1_resp) = timeout(Duration::from_secs(2), server_sock.recv_from(&mut recv_buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(peer1_resp, peer1);
    assert_eq!(
        server_codec.decode_c2s(&recv_buf[..n]).unwrap(),
        DecodedC2S::PathResponse {
            transport_seq: 2,
            token
        }
    );

    // 3. Server sends PATH_CONFIRMED + PONG -> client becomes Active with RTT.
    let confirmed = server_codec
        .encode_s2c_control(2, UdpControlOp::PathConfirmed, &[])
        .unwrap();
    server_sock.send_to(&confirmed, peer1).await.unwrap();
    let pong = server_codec
        .encode_s2c_control(3, UdpControlOp::Pong, &ping_ts.to_be_bytes())
        .unwrap();
    server_sock.send_to(&pong, peer1).await.unwrap();

    timeout(Duration::from_secs(2), async {
        while *status_rx.borrow() != VoiceStatus::Active {
            status_rx.changed().await.unwrap();
        }
    })
    .await
    .unwrap();
    assert!(session.metrics().rtt_ms.is_some());

    // 4. Server sends media -> client receives InboundMedia AND updates ActiveVoiceStreams.
    let s2c_audio = server_codec
        .encode_s2c_media(4, StreamTypeId::MIC, 1, remote_speaker, b"hello")
        .unwrap();
    server_sock.send_to(&s2c_audio, peer1).await.unwrap();
    let inbound = timeout(Duration::from_secs(2), media_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(inbound.speaker_id, remote_speaker);
    assert_eq!(inbound.payload, Bytes::from_static(b"hello"));
    assert!(session.active_streams().is_speaking(remote_speaker));

    // After hangover expires, speaker indicator clears automatically.
    timeout(Duration::from_secs(2), async {
        while streams_rx.borrow().is_speaking(remote_speaker) {
            streams_rx.changed().await.unwrap();
        }
    })
    .await
    .unwrap();

    // 5. Trigger in-worker socket migration -> new local UDP port, strictly increasing seq!
    session.trigger_migration();
    let (n, peer2) = timeout(Duration::from_secs(2), server_sock.recv_from(&mut recv_buf))
        .await
        .unwrap()
        .unwrap();
    assert_ne!(peer2, peer1);
    match server_codec.decode_c2s(&recv_buf[..n]).unwrap() {
        DecodedC2S::Ping { transport_seq, .. } => assert!(transport_seq > 2),
        other => panic!("expected migrated PING, got {other:?}"),
    }
    let confirmed2 = server_codec
        .encode_s2c_control(5, UdpControlOp::PathConfirmed, &[])
        .unwrap();
    server_sock.send_to(&confirmed2, peer2).await.unwrap();
    timeout(Duration::from_secs(2), async {
        while *status_rx.borrow() != VoiceStatus::Active {
            status_rx.changed().await.unwrap();
        }
    })
    .await
    .unwrap();

    // 6. Server sends REVOCATION -> client transitions to Revoked(Kicked).
    let revoked = server_codec
        .encode_s2c_control(
            6,
            UdpControlOp::Revocation,
            &[VoiceRevocationReason::Kicked.to_byte()],
        )
        .unwrap();
    server_sock.send_to(&revoked, peer2).await.unwrap();
    timeout(Duration::from_secs(2), async {
        while *status_rx.borrow() != VoiceStatus::Revoked(VoiceRevocationReason::Kicked) {
            status_rx.changed().await.unwrap();
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn voice_session_reports_unreachable_when_udp_blackholed() {
    let silent_server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_addr = silent_server.local_addr().unwrap();

    let sid = VoiceSessionId::parse_hex("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb").unwrap();
    let mut cfg = VoiceSessionConfig::new(server_addr, sid, Snowflake::new(1).unwrap(), None, 0);
    cfg.validation_timeout = Duration::from_millis(350);

    let session = VoiceSession::start(cfg).await.unwrap();
    let mut status_rx = session.subscribe_status();
    timeout(Duration::from_secs(2), async {
        while *status_rx.borrow() != VoiceStatus::Unreachable {
            status_rx.changed().await.unwrap();
        }
    })
    .await
    .unwrap();
    assert_eq!(session.status(), VoiceStatus::Unreachable);
}
