use std::net::SocketAddr;

use tokio::net::UdpSocket;
use zephyrvox_types::{Snowflake, StreamTypeId, VoiceRevocationReason, VoiceSessionId};
use zephyrvox_voice::{DecodedC2S, PacketCodec, SessionKey};
use zephyrvox_wire::{UDP_MAX_PACKET_SIZE, UdpControlOp};

/// Loopback ZVX1 Protocol v1 UDP server peer for deterministic voice tests.
pub struct MockUdpVoicePeer {
    socket: UdpSocket,
    codec: PacketCodec,
    next_s2c_seq: u64,
    peer_addr: Option<SocketAddr>,
}

impl MockUdpVoicePeer {
    /// Binds an ephemeral `127.0.0.1:0` UDP socket configured for `session_id` and `key`.
    pub async fn bind(
        session_id: VoiceSessionId,
        key: Option<&SessionKey>,
    ) -> std::io::Result<Self> {
        let socket = UdpSocket::bind("127.0.0.1:0").await?;
        Ok(Self {
            socket,
            codec: PacketCodec::new(session_id, key),
            next_s2c_seq: 1,
            peer_addr: None,
        })
    }

    /// Returns the bound local UDP address.
    pub fn local_addr(&self) -> SocketAddr {
        self.socket.local_addr().expect("bound udp local_addr")
    }

    /// Receives and decodes one client-to-server ZVX1 packet.
    pub async fn recv_c2s(&mut self) -> std::io::Result<(DecodedC2S, SocketAddr)> {
        let mut buf = [0_u8; UDP_MAX_PACKET_SIZE];
        loop {
            let (n, addr) = self.socket.recv_from(&mut buf).await?;
            if let Ok(decoded) = self.codec.decode_c2s(&buf[..n]) {
                self.peer_addr = Some(addr);
                return Ok((decoded, addr));
            }
        }
    }

    /// Performs the complete server side of the ZVX1 v1 path handshake:
    /// `PING` -> `PATH_CHALLENGE` -> `PATH_RESPONSE` -> `PATH_CONFIRMED` (+ `PONG`).
    pub async fn complete_handshake(&mut self) -> std::io::Result<SocketAddr> {
        let (ping_ts, addr) = loop {
            let (pkt, addr) = self.recv_c2s().await?;
            if let DecodedC2S::Ping { client_ts_ms, .. } = pkt {
                break (client_ts_ms, addr);
            }
        };
        let token = [0xA5_u8; 16];
        let seq = self.alloc_seq();
        let challenge = self
            .codec
            .encode_s2c_control(seq, UdpControlOp::PathChallenge, &token)
            .expect("encode challenge");
        self.socket.send_to(&challenge, addr).await?;

        loop {
            let (pkt, resp_addr) = self.recv_c2s().await?;
            if let DecodedC2S::PathResponse { token: got, .. } = pkt
                && got == token
                && resp_addr == addr
            {
                break;
            }
        }
        let seq = self.alloc_seq();
        let confirmed = self
            .codec
            .encode_s2c_control(seq, UdpControlOp::PathConfirmed, &[])
            .expect("encode confirmed");
        self.socket.send_to(&confirmed, addr).await?;
        let seq = self.alloc_seq();
        let pong = self
            .codec
            .encode_s2c_control(seq, UdpControlOp::Pong, &ping_ts.to_be_bytes())
            .expect("encode pong");
        self.socket.send_to(&pong, addr).await?;
        Ok(addr)
    }

    /// Sends one s2c media packet to the last observed peer address.
    pub async fn send_media(
        &mut self,
        stream_type: StreamTypeId,
        media_seq: u16,
        speaker_id: Snowflake,
        payload: &[u8],
    ) -> std::io::Result<()> {
        let addr = self.peer_addr.expect("peer_addr known after recv/handshake");
        let seq = self.alloc_seq();
        let pkt = self
            .codec
            .encode_s2c_media(seq, stream_type, media_seq, speaker_id, payload)
            .expect("encode s2c media");
        self.socket.send_to(&pkt, addr).await?;
        Ok(())
    }

    /// Sends a `0x05 REVOCATION` control packet to the last observed peer address.
    pub async fn send_revocation(&mut self, reason: VoiceRevocationReason) -> std::io::Result<()> {
        let addr = self.peer_addr.expect("peer_addr known after recv/handshake");
        let seq = self.alloc_seq();
        let pkt = self
            .codec
            .encode_s2c_control(seq, UdpControlOp::Revocation, &[reason.to_byte()])
            .expect("encode revocation");
        self.socket.send_to(&pkt, addr).await?;
        Ok(())
    }

    fn alloc_seq(&mut self) -> u64 {
        let seq = self.next_s2c_seq;
        self.next_s2c_seq += 1;
        seq
    }
}
