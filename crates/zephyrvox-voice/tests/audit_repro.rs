mod support;

use std::time::Duration;

use aes_gcm::{Aes256Gcm, KeyInit, aead::AeadInPlace};
use hkdf::Hkdf;
use sha2::Sha256;
use tokio::{net::UdpSocket, time::timeout};
use zephyrvox_types::StreamTypeId;
use zephyrvox_voice::{PacketCodec, PacketError, VoiceSession};
use zephyrvox_wire::{CHANNEL_HEADER_SIZE, MAGIC, OUTER_HEADER_SIZE, PROTOCOL_VERSION};

const PATH_CHALLENGE_FLAG: u8 = 1;
const PATH_RESPONSE_FLAG: u8 = 2;
const PATH_TOKEN_SIZE: usize = 16;

fn build_server_path_challenge(
    session_id: [u8; 16],
    master_key: Option<[u8; 32]>,
    seq: u64,
    token: [u8; PATH_TOKEN_SIZE],
) -> Vec<u8> {
    let mut header = vec![0_u8; OUTER_HEADER_SIZE];
    header[..4].copy_from_slice(&MAGIC);
    header[4] = PROTOCOL_VERSION;
    header[5] = 0;
    header[6..22].copy_from_slice(&session_id);
    header[22..30].copy_from_slice(&seq.to_be_bytes());

    let mut body = vec![0_u8; CHANNEL_HEADER_SIZE + PATH_TOKEN_SIZE];
    body[0] = 0; // HeartbeatChannelType
    body[3] = PATH_CHALLENGE_FLAG;
    body[CHANNEL_HEADER_SIZE..].copy_from_slice(&token);

    if let Some(key) = master_key {
        let hkdf = Hkdf::<Sha256>::new(Some(&session_id), &key);
        let mut s2c_key = [0_u8; 32];
        hkdf.expand(b"zephyrvox-voice-s2c-v1", &mut s2c_key)
            .expect("hkdf");
        let cipher = Aes256Gcm::new_from_slice(&s2c_key).expect("cipher");
        let mut nonce = [0_u8; 12];
        nonce[4..].copy_from_slice(&seq.to_be_bytes());
        let mut buf = body;
        cipher
            .encrypt_in_place((&nonce).into(), &header, &mut buf)
            .expect("encrypt");
        header.extend_from_slice(&buf);
    } else {
        header.extend_from_slice(&body);
    }
    header
}

fn parse_client_path_response(
    datagram: &[u8],
    session_id: [u8; 16],
    master_key: Option<[u8; 32]>,
) -> Option<[u8; PATH_TOKEN_SIZE]> {
    if datagram.len() < OUTER_HEADER_SIZE + CHANNEL_HEADER_SIZE {
        return None;
    }
    let seq = u64::from_be_bytes(datagram[22..30].try_into().ok()?);
    let body = if let Some(key) = master_key {
        let hkdf = Hkdf::<Sha256>::new(Some(&session_id), &key);
        let mut c2s_key = [0_u8; 32];
        hkdf.expand(b"zephyrvox-voice-c2s-v1", &mut c2s_key)
            .expect("hkdf");
        let cipher = Aes256Gcm::new_from_slice(&c2s_key).expect("cipher");
        let mut nonce = [0_u8; 12];
        nonce[4..].copy_from_slice(&seq.to_be_bytes());
        let mut buf = datagram[OUTER_HEADER_SIZE..].to_vec();
        cipher
            .decrypt_in_place((&nonce).into(), &datagram[..OUTER_HEADER_SIZE], &mut buf)
            .ok()?;
        buf
    } else {
        datagram[OUTER_HEADER_SIZE..].to_vec()
    };
    if body.len() != CHANNEL_HEADER_SIZE + PATH_TOKEN_SIZE {
        return None;
    }
    if body[0] != 0 || body[1] != 0 || body[2] != 0 || body[3] != PATH_RESPONSE_FLAG {
        return None;
    }
    if body[4..12] != [0_u8; 8] {
        return None;
    }
    body[CHANNEL_HEADER_SIZE..].try_into().ok()
}

/// P0-1: CommunityServer requires the client to echo a s2c PATH_CHALLENGE
/// (type=0, flags=1, 16-byte token) with a c2s PATH_RESPONSE (type=0, flags=2,
/// same 16-byte token) before marking s.remote validated and delivering s2c media.
#[tokio::test]
async fn repro_p0_1_path_challenge_response_handshake() {
    let server = UdpSocket::bind("127.0.0.1:0").await.expect("server");
    let server_addr = server.local_addr().expect("server addr");
    let config = support::streams(support::encrypted_config(server_addr.port()));
    let session_id = *config.session_id().as_bytes();
    let master_key = [0x11_u8; 32];
    let server_codec = PacketCodec::from_config(&config, None).expect("server codec");

    let client_socket = UdpSocket::bind("127.0.0.1:0").await.expect("client");
    client_socket.connect(server_addr).await.expect("connect");
    let session = VoiceSession::from_connected_socket(config, client_socket)
        .await
        .expect("voice session");

    // 1. Server receives client's initial heartbeat from unvalidated peer addr.
    let mut buf = [0_u8; 1200];
    let (len, peer_addr) = timeout(Duration::from_secs(1), server.recv_from(&mut buf))
        .await
        .expect("initial heartbeat timeout")
        .expect("initial heartbeat");
    let hb = server_codec.decode_client(&buf[..len]).expect("heartbeat");
    assert_eq!(hb.transport_seq, 1);

    // 2. Like CommunityServer acceptPacket(), server sends PATH_CHALLENGE and
    // refuses s2c media until PATH_RESPONSE echoes the exact 16-byte token.
    let token = *b"0123456789abcdef";
    let challenge = build_server_path_challenge(session_id, Some(master_key), 1, token);
    server
        .send_to(&challenge, peer_addr)
        .await
        .expect("send challenge");

    // 3. Client MUST reply with PATH_RESPONSE containing the exact token.
    let (resp_len, resp_addr) = timeout(Duration::from_millis(300), server.recv_from(&mut buf))
        .await
        .expect("client never replied with PATH_RESPONSE to server PATH_CHALLENGE")
        .expect("recv path response");
    assert_eq!(resp_addr, peer_addr);
    let echoed = parse_client_path_response(&buf[..resp_len], session_id, Some(master_key))
        .expect("datagram must be a valid c2s PATH_RESPONSE frame");
    assert_eq!(echoed, token);

    // 4. After validation, server delivers s2c media.
    let media = server_codec
        .encode_server_media(2, 1, StreamTypeId::new(1), support::speaker_id(), b"hello")
        .expect("media");
    server.send_to(&media, peer_addr).await.expect("send media");
    let frame = timeout(Duration::from_secs(1), session.recv())
        .await
        .expect("media recv timeout")
        .expect("media recv");
    assert_eq!(frame.payload.as_ref(), b"hello");

    session.close().await.expect("close");
}

/// P2-16: CommunityServer UDPServer.validInboundChannel rejects empty media
/// payloads (len(payload) == 0) for business streams 1..=255.
#[test]
fn repro_p2_16_empty_media_payload_rejected_on_encode_and_decode() {
    let config = support::streams(support::plain_config(40_100));
    let codec = PacketCodec::from_config(&config, None).expect("codec");

    let encoded = codec.encode_media(1, 0, StreamTypeId::new(1), b"");
    assert!(
        encoded.is_err(),
        "empty media payload must be rejected on encode, got {encoded:?}"
    );

    // Manually build a raw plaintext media packet with 0-byte payload.
    let mut raw = vec![0_u8; OUTER_HEADER_SIZE + CHANNEL_HEADER_SIZE];
    raw[..4].copy_from_slice(&MAGIC);
    raw[4] = PROTOCOL_VERSION;
    raw[6..22].copy_from_slice(support::session_id().as_bytes());
    raw[22..30].copy_from_slice(&1_u64.to_be_bytes());
    raw[30] = 1; // stream_type = 1
    raw[34..42].copy_from_slice(&42_u64.to_be_bytes()); // speaker_id = 42
    let decoded = codec.decode_server(&raw);
    assert!(
        matches!(decoded, Err(PacketError::InvalidControlPacket) | Err(_)),
        "empty media payload must be rejected on decode, got {decoded:?}"
    );
}
