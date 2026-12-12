use std::{fmt, io, net::SocketAddr};

use tokio::net::UdpSocket;
use zephyrvox_types::{Snowflake, StreamTypeId, VoiceRevocationReason, VoiceSessionId};
use zephyrvox_voice::{DecodedC2S, PacketCodec, PacketError, SessionKey};
use zephyrvox_wire::UdpControlOp;

/// Generous UDP receive buffer size matching `zephyrvox-voice` so oversized packets
/// are never silently truncated by the OS.
const RECV_BUF_SIZE: usize = 2048;

/// Loopback ZVX1 Protocol v1 UDP server peer for deterministic voice tests.
pub struct MockUdpVoicePeer {
    socket: UdpSocket,
    local_addr: SocketAddr,
    codec: PacketCodec,
    next_s2c_seq: u64,
    peer_addr: Option<SocketAddr>,
}

impl fmt::Debug for MockUdpVoicePeer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MockUdpVoicePeer")
            .field("local_addr", &self.local_addr)
            .field("peer_addr", &self.peer_addr)
            .field("next_s2c_seq", &self.next_s2c_seq)
            .finish()
    }
}

impl MockUdpVoicePeer {
    /// Binds an ephemeral `127.0.0.1:0` UDP socket configured for `session_id` and `key`.
    pub async fn bind(session_id: VoiceSessionId, key: Option<&SessionKey>) -> io::Result<Self> {
        let socket = UdpSocket::bind("127.0.0.1:0").await?;
        let local_addr = socket.local_addr()?;
        Ok(Self {
            socket,
            local_addr,
            codec: PacketCodec::new(session_id, key),
            next_s2c_seq: 1,
            peer_addr: None,
        })
    }

    /// Returns the cached bound local UDP address.
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Explicitly sets or updates the peer address used by outbound helper methods.
    pub fn set_peer_addr(&mut self, addr: SocketAddr) {
        self.peer_addr = Some(addr);
    }

    /// Receives and decodes one client-to-server ZVX1 packet.
    ///
    /// Records the sender address only if no peer address has been established yet.
    pub async fn recv_c2s(&mut self) -> io::Result<(DecodedC2S, SocketAddr)> {
        let (decoded, addr) = self.recv_c2s_raw().await?;
        if self.peer_addr.is_none() {
            self.peer_addr = Some(addr);
        }
        Ok((decoded, addr))
    }

    async fn recv_c2s_raw(&self) -> io::Result<(DecodedC2S, SocketAddr)> {
        let mut buf = [0_u8; RECV_BUF_SIZE];
        loop {
            let (n, addr) = self.socket.recv_from(&mut buf).await?;
            if let Ok(decoded) = self.codec.decode_c2s(&buf[..n]) {
                return Ok((decoded, addr));
            }
        }
    }

    /// Performs the complete server side of the ZVX1 v1 path handshake:
    /// `PING` -> `PATH_CHALLENGE` -> `PATH_RESPONSE` -> `PATH_CONFIRMED` (+ `PONG`).
    ///
    /// Updates the remembered peer address only after the matching `PATH_RESPONSE`
    /// arrives from the challenged source address.
    pub async fn complete_handshake(&mut self) -> io::Result<SocketAddr> {
        let (ping_ts, addr) = loop {
            let (pkt, addr) = self.recv_c2s_raw().await?;
            if let DecodedC2S::Ping { client_ts_ms, .. } = pkt {
                break (client_ts_ms, addr);
            }
        };
        let token = [0xA5_u8; 16];
        let seq = self.alloc_seq();
        let challenge = self
            .codec
            .encode_s2c_control(seq, UdpControlOp::PathChallenge, &token)
            .map_err(packet_to_io_err)?;
        self.socket.send_to(&challenge, addr).await?;

        loop {
            let (pkt, resp_addr) = self.recv_c2s_raw().await?;
            if let DecodedC2S::PathResponse { token: got, .. } = pkt
                && got == token
                && resp_addr == addr
            {
                break;
            }
        }
        self.peer_addr = Some(addr);

        let seq = self.alloc_seq();
        let confirmed = self
            .codec
            .encode_s2c_control(seq, UdpControlOp::PathConfirmed, &[])
            .map_err(packet_to_io_err)?;
        self.socket.send_to(&confirmed, addr).await?;

        let seq = self.alloc_seq();
        let pong = self
            .codec
            .encode_s2c_control(seq, UdpControlOp::Pong, &ping_ts.to_be_bytes())
            .map_err(packet_to_io_err)?;
        self.socket.send_to(&pong, addr).await?;
        Ok(addr)
    }

    /// Sends one s2c media packet to the established peer address.
    pub async fn send_media(
        &mut self,
        stream_type: StreamTypeId,
        media_seq: u16,
        speaker_id: Snowflake,
        payload: &[u8],
    ) -> io::Result<()> {
        let addr = self.require_peer_addr()?;
        let seq = self.alloc_seq();
        let pkt = self
            .codec
            .encode_s2c_media(seq, stream_type, media_seq, speaker_id, payload)
            .map_err(packet_to_io_err)?;
        self.socket.send_to(&pkt, addr).await?;
        Ok(())
    }

    /// Sends a `0x05 REVOCATION` control packet to the established peer address.
    pub async fn send_revocation(&mut self, reason: VoiceRevocationReason) -> io::Result<()> {
        let addr = self.require_peer_addr()?;
        let seq = self.alloc_seq();
        let pkt = self
            .codec
            .encode_s2c_control(seq, UdpControlOp::Revocation, &[reason.to_byte()])
            .map_err(packet_to_io_err)?;
        self.socket.send_to(&pkt, addr).await?;
        Ok(())
    }

    fn require_peer_addr(&self) -> io::Result<SocketAddr> {
        self.peer_addr.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotConnected,
                "MockUdpVoicePeer has no established peer_addr yet (complete handshake or receive a packet first)",
            )
        })
    }

    fn alloc_seq(&mut self) -> u64 {
        let seq = self.next_s2c_seq;
        self.next_s2c_seq += 1;
        seq
    }
}

fn packet_to_io_err(err: PacketError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, err)
}
