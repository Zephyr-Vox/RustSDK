use bytes::Bytes;
use zephyrvox_types::{
    InboundMedia, OutboundMedia, Snowflake, StreamTypeId, VoiceRevocationReason, VoiceSessionId,
};
use zephyrvox_wire::{
    UDP_AEAD_TAG_SIZE, UDP_C2S_MEDIA_HEADER_SIZE, UDP_CONTROL_HEADER_SIZE, UDP_MAGIC,
    UDP_MAX_PACKET_SIZE, UDP_OUTER_HEADER_SIZE, UDP_PATH_TOKEN_SIZE, UDP_PING_PAYLOAD_SIZE,
    UDP_PROTOCOL_VERSION, UDP_S2C_MEDIA_HEADER_SIZE, UdpControlOp,
};

use crate::{
    PacketError, SessionKey,
    crypto::{DirectionKeys, open_in_place, seal_in_place},
};

/// Decoded server-to-client ZVX1 datagram.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodedS2C {
    /// `0x02 PONG` echoing the client's 8-byte timestamp in ms.
    Pong {
        /// Transport sequence number.
        transport_seq: u64,
        /// Echoed client monotonic timestamp in milliseconds.
        client_ts_ms: u64,
    },
    /// `0x03 PATH_CHALLENGE` containing a 16-byte validation token.
    PathChallenge {
        /// Transport sequence number.
        transport_seq: u64,
        /// 16-byte opaque token to echo in `PATH_RESPONSE`.
        token: [u8; UDP_PATH_TOKEN_SIZE],
    },
    /// `0x05 REVOCATION` notifying immediate server-side session teardown.
    Revocation {
        /// Transport sequence number.
        transport_seq: u64,
        /// One-byte server revocation reason.
        reason: VoiceRevocationReason,
    },
    /// `0x07 PATH_CONFIRMED` acknowledging two-way UDP reachability.
    PathConfirmed {
        /// Transport sequence number.
        transport_seq: u64,
    },
    /// Relayed media frame from another participant.
    Media(InboundMedia),
}

/// Decoded client-to-server ZVX1 datagram (available in tests and `test-helpers`).
#[cfg(any(test, feature = "test-helpers"))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodedC2S {
    /// `0x01 PING` with 8-byte client timestamp.
    Ping {
        /// Transport sequence number.
        transport_seq: u64,
        /// Client monotonic timestamp in milliseconds.
        client_ts_ms: u64,
    },
    /// `0x04 PATH_RESPONSE` with 16-byte echoed token.
    PathResponse {
        /// Transport sequence number.
        transport_seq: u64,
        /// Echoed 16-byte token.
        token: [u8; UDP_PATH_TOKEN_SIZE],
    },
    /// `0x06 BYE` graceful leave control frame.
    Bye {
        /// Transport sequence number.
        transport_seq: u64,
    },
    /// Client-to-server media frame.
    Media {
        /// Transport sequence number.
        transport_seq: u64,
        /// Media frame contents.
        media: OutboundMedia,
    },
}

/// Zero-allocation ZVX1 Protocol v1 packet codec bound to one voice session.
pub struct PacketCodec {
    session_id: VoiceSessionId,
    keys: Option<DirectionKeys>,
    max_payload: usize,
}

impl PacketCodec {
    /// Creates a plaintext or AES-256-GCM codec for `session_id`.
    pub fn new(session_id: VoiceSessionId, key: Option<&SessionKey>) -> Self {
        let encrypted = key.is_some();
        let keys = key.map(|master| DirectionKeys::derive(session_id, master));
        Self {
            session_id,
            keys,
            max_payload: Self::protocol_max_payload(encrypted),
        }
    }

    /// Creates a codec with a tighter server-negotiated `max_payload`.
    pub fn with_max_payload(mut self, max_payload: usize) -> Self {
        let ceiling = Self::protocol_max_payload(self.is_encrypted());
        self.max_payload = max_payload.min(ceiling);
        self
    }

    /// Computes the maximum media payload size that fits inside [`UDP_MAX_PACKET_SIZE`].
    pub const fn protocol_max_payload(encrypted: bool) -> usize {
        let tag = if encrypted { UDP_AEAD_TAG_SIZE } else { 0 };
        UDP_MAX_PACKET_SIZE - UDP_OUTER_HEADER_SIZE - UDP_S2C_MEDIA_HEADER_SIZE - tag
    }

    /// Returns the bound voice session ID.
    pub const fn session_id(&self) -> VoiceSessionId {
        self.session_id
    }

    /// Reports whether AES-256-GCM encryption is active.
    pub const fn is_encrypted(&self) -> bool {
        self.keys.is_some()
    }

    /// Returns the active maximum media payload size in bytes.
    pub const fn max_payload(&self) -> usize {
        self.max_payload
    }

    /// Encodes a c2s `0x01 PING` control packet into `out` and returns the written length.
    pub fn encode_ping_into(
        &self,
        seq: u64,
        client_ts_ms: u64,
        out: &mut [u8; UDP_MAX_PACKET_SIZE],
    ) -> Result<usize, PacketError> {
        self.encode_c2s_control_into(
            seq,
            UdpControlOp::Ping,
            &client_ts_ms.to_be_bytes(),
            out,
        )
    }

    /// Encodes a c2s `0x04 PATH_RESPONSE` control packet into `out`.
    pub fn encode_path_response_into(
        &self,
        seq: u64,
        token: &[u8; UDP_PATH_TOKEN_SIZE],
        out: &mut [u8; UDP_MAX_PACKET_SIZE],
    ) -> Result<usize, PacketError> {
        self.encode_c2s_control_into(seq, UdpControlOp::PathResponse, token, out)
    }

    /// Encodes a c2s `0x06 BYE` control packet into `out`.
    pub fn encode_bye_into(
        &self,
        seq: u64,
        out: &mut [u8; UDP_MAX_PACKET_SIZE],
    ) -> Result<usize, PacketError> {
        self.encode_c2s_control_into(seq, UdpControlOp::Bye, &[], out)
    }

    /// Encodes a compact 4-byte-header c2s media packet into `out` with zero heap allocations.
    pub fn encode_media_into(
        &self,
        seq: u64,
        media: &OutboundMedia,
        out: &mut [u8; UDP_MAX_PACKET_SIZE],
    ) -> Result<usize, PacketError> {
        if seq == 0 {
            return Err(PacketError::SequenceZero);
        }
        if media.stream_type.is_control() {
            return Err(PacketError::ReservedStreamType);
        }
        if media.payload.is_empty() || media.payload.len() > self.max_payload {
            return Err(PacketError::InvalidPayloadLength {
                max: self.max_payload,
                actual: media.payload.len(),
            });
        }
        let body_len = UDP_C2S_MEDIA_HEADER_SIZE + media.payload.len();
        let tag_len = if self.is_encrypted() {
            UDP_AEAD_TAG_SIZE
        } else {
            0
        };
        let total = UDP_OUTER_HEADER_SIZE + body_len + tag_len;
        write_outer_header(&mut out[..UDP_OUTER_HEADER_SIZE], self.session_id, seq);
        let body = &mut out[UDP_OUTER_HEADER_SIZE..UDP_OUTER_HEADER_SIZE + body_len];
        body[0] = media.stream_type.get();
        body[1..3].copy_from_slice(&media.media_seq.to_be_bytes());
        body[3] = 0; // media_flags
        body[UDP_C2S_MEDIA_HEADER_SIZE..].copy_from_slice(&media.payload);

        if let Some(keys) = &self.keys {
            seal_in_place(
                &keys.c2s,
                seq,
                UDP_OUTER_HEADER_SIZE,
                body_len,
                &mut out[..total],
            )?;
        }
        Ok(total)
    }

    /// Pre-parses the outer header of an inbound s2c datagram to inspect its
    /// session ID and transport sequence before spending CPU on AEAD decryption.
    pub fn peek_s2c_seq(&self, packet: &[u8]) -> Result<u64, PacketError> {
        let (session_id, seq) = parse_outer_header(packet)?;
        if session_id != self.session_id {
            return Err(PacketError::SessionMismatch);
        }
        Ok(seq)
    }

    /// Decodes and authenticates one inbound s2c datagram in-place inside `buf`.
    ///
    /// Callers may pre-check replay eligibility with [`Self::peek_s2c_seq`]
    /// before decrypting, then advance replay state only after authentication succeeds.
    pub fn decode_s2c_in_place(&self, buf: &mut [u8]) -> Result<DecodedS2C, PacketError> {
        let (session_id, seq) = parse_outer_header(buf)?;
        if session_id != self.session_id {
            return Err(PacketError::SessionMismatch);
        }
        let body_len = if let Some(keys) = &self.keys {
            open_in_place(&keys.s2c, seq, UDP_OUTER_HEADER_SIZE, buf)?
        } else {
            buf.len() - UDP_OUTER_HEADER_SIZE
        };
        let body = &buf[UDP_OUTER_HEADER_SIZE..UDP_OUTER_HEADER_SIZE + body_len];
        if body.len() < UDP_CONTROL_HEADER_SIZE {
            return Err(PacketError::PacketTooShort { actual: buf.len() });
        }

        if body[0] == StreamTypeId::CONTROL.get() {
            let op = UdpControlOp::from_u8(body[1]).ok_or(PacketError::InvalidControlFrame)?;
            let payload = &body[UDP_CONTROL_HEADER_SIZE..];
            return match op {
                UdpControlOp::Pong => {
                    if payload.len() != UDP_PING_PAYLOAD_SIZE {
                        return Err(PacketError::InvalidControlFrame);
                    }
                    let ts = u64::from_be_bytes(payload.try_into().expect("8 bytes"));
                    Ok(DecodedS2C::Pong {
                        transport_seq: seq,
                        client_ts_ms: ts,
                    })
                }
                UdpControlOp::PathChallenge => {
                    if payload.len() != UDP_PATH_TOKEN_SIZE {
                        return Err(PacketError::InvalidControlFrame);
                    }
                    let token: [u8; UDP_PATH_TOKEN_SIZE] = payload.try_into().expect("16 bytes");
                    Ok(DecodedS2C::PathChallenge {
                        transport_seq: seq,
                        token,
                    })
                }
                UdpControlOp::Revocation => {
                    if payload.len() != 1 {
                        return Err(PacketError::InvalidControlFrame);
                    }
                    Ok(DecodedS2C::Revocation {
                        transport_seq: seq,
                        reason: VoiceRevocationReason::from_byte(payload[0]),
                    })
                }
                UdpControlOp::PathConfirmed => {
                    if !payload.is_empty() {
                        return Err(PacketError::InvalidControlFrame);
                    }
                    Ok(DecodedS2C::PathConfirmed { transport_seq: seq })
                }
                UdpControlOp::Ping | UdpControlOp::PathResponse | UdpControlOp::Bye => {
                    Err(PacketError::InvalidControlFrame)
                }
            };
        }

        if body.len() < UDP_S2C_MEDIA_HEADER_SIZE {
            return Err(PacketError::PacketTooShort { actual: buf.len() });
        }
        let stream_type = StreamTypeId::new(body[0]);
        let media_seq = u16::from_be_bytes([body[1], body[2]]);
        let flags = body[3];
        if flags != 0 {
            return Err(PacketError::InvalidMediaFrame);
        }
        let raw_speaker = u64::from_be_bytes(body[4..12].try_into().expect("8 bytes"));
        let speaker_id = Snowflake::new(raw_speaker).map_err(|_| PacketError::InvalidMediaFrame)?;
        let payload = &body[UDP_S2C_MEDIA_HEADER_SIZE..];
        if payload.is_empty() || payload.len() > self.max_payload {
            return Err(PacketError::InvalidPayloadLength {
                max: self.max_payload,
                actual: payload.len(),
            });
        }
        Ok(DecodedS2C::Media(InboundMedia {
            stream_type,
            media_seq,
            speaker_id,
            transport_seq: seq,
            payload: Bytes::copy_from_slice(payload),
        }))
    }

    fn encode_c2s_control_into(
        &self,
        seq: u64,
        op: UdpControlOp,
        payload: &[u8],
        out: &mut [u8; UDP_MAX_PACKET_SIZE],
    ) -> Result<usize, PacketError> {
        if seq == 0 {
            return Err(PacketError::SequenceZero);
        }
        let body_len = UDP_CONTROL_HEADER_SIZE + payload.len();
        let tag_len = if self.is_encrypted() {
            UDP_AEAD_TAG_SIZE
        } else {
            0
        };
        let total = UDP_OUTER_HEADER_SIZE + body_len + tag_len;
        write_outer_header(&mut out[..UDP_OUTER_HEADER_SIZE], self.session_id, seq);
        let body = &mut out[UDP_OUTER_HEADER_SIZE..UDP_OUTER_HEADER_SIZE + body_len];
        body[0] = StreamTypeId::CONTROL.get();
        body[1] = op.as_u8();
        body[UDP_CONTROL_HEADER_SIZE..].copy_from_slice(payload);

        if let Some(keys) = &self.keys {
            seal_in_place(
                &keys.c2s,
                seq,
                UDP_OUTER_HEADER_SIZE,
                body_len,
                &mut out[..total],
            )?;
        }
        Ok(total)
    }

    /// Server-side helper: encodes an s2c control packet for tests and mock servers.
    #[cfg(any(test, feature = "test-helpers"))]
    pub fn encode_s2c_control(
        &self,
        seq: u64,
        op: UdpControlOp,
        payload: &[u8],
    ) -> Result<Vec<u8>, PacketError> {
        if seq == 0 {
            return Err(PacketError::SequenceZero);
        }
        let body_len = UDP_CONTROL_HEADER_SIZE + payload.len();
        let tag_len = if self.is_encrypted() {
            UDP_AEAD_TAG_SIZE
        } else {
            0
        };
        let total = UDP_OUTER_HEADER_SIZE + body_len + tag_len;
        if total > UDP_MAX_PACKET_SIZE {
            return Err(PacketError::PacketTooLarge {
                max: UDP_MAX_PACKET_SIZE,
                actual: total,
            });
        }
        let mut out = vec![0_u8; total];
        write_outer_header(&mut out[..UDP_OUTER_HEADER_SIZE], self.session_id, seq);
        let body = &mut out[UDP_OUTER_HEADER_SIZE..UDP_OUTER_HEADER_SIZE + body_len];
        body[0] = StreamTypeId::CONTROL.get();
        body[1] = op.as_u8();
        body[UDP_CONTROL_HEADER_SIZE..].copy_from_slice(payload);
        if let Some(keys) = &self.keys {
            seal_in_place(&keys.s2c, seq, UDP_OUTER_HEADER_SIZE, body_len, &mut out)?;
        }
        Ok(out)
    }

    /// Server-side helper: encodes an s2c relayed media packet for tests and mock servers.
    #[cfg(any(test, feature = "test-helpers"))]
    pub fn encode_s2c_media(
        &self,
        seq: u64,
        stream_type: StreamTypeId,
        media_seq: u16,
        speaker_id: Snowflake,
        payload: &[u8],
    ) -> Result<Vec<u8>, PacketError> {
        if seq == 0 {
            return Err(PacketError::SequenceZero);
        }
        if stream_type.is_control() {
            return Err(PacketError::ReservedStreamType);
        }
        if payload.is_empty() || payload.len() > self.max_payload {
            return Err(PacketError::InvalidPayloadLength {
                max: self.max_payload,
                actual: payload.len(),
            });
        }
        let body_len = UDP_S2C_MEDIA_HEADER_SIZE + payload.len();
        let tag_len = if self.is_encrypted() {
            UDP_AEAD_TAG_SIZE
        } else {
            0
        };
        let total = UDP_OUTER_HEADER_SIZE + body_len + tag_len;
        if total > UDP_MAX_PACKET_SIZE {
            return Err(PacketError::PacketTooLarge {
                max: UDP_MAX_PACKET_SIZE,
                actual: total,
            });
        }
        let mut out = vec![0_u8; total];
        write_outer_header(&mut out[..UDP_OUTER_HEADER_SIZE], self.session_id, seq);
        let body = &mut out[UDP_OUTER_HEADER_SIZE..UDP_OUTER_HEADER_SIZE + body_len];
        body[0] = stream_type.get();
        body[1..3].copy_from_slice(&media_seq.to_be_bytes());
        body[3] = 0;
        body[4..12].copy_from_slice(&speaker_id.get().to_be_bytes());
        body[UDP_S2C_MEDIA_HEADER_SIZE..].copy_from_slice(payload);
        if let Some(keys) = &self.keys {
            seal_in_place(&keys.s2c, seq, UDP_OUTER_HEADER_SIZE, body_len, &mut out)?;
        }
        Ok(out)
    }

    /// Server-side helper: decodes one c2s datagram for tests and mock servers.
    #[cfg(any(test, feature = "test-helpers"))]
    pub fn decode_c2s(&self, packet: &[u8]) -> Result<DecodedC2S, PacketError> {
        let mut buf = packet.to_vec();
        let (session_id, seq) = parse_outer_header(&buf)?;
        if session_id != self.session_id {
            return Err(PacketError::SessionMismatch);
        }
        let body_len = if let Some(keys) = &self.keys {
            open_in_place(&keys.c2s, seq, UDP_OUTER_HEADER_SIZE, &mut buf)?
        } else {
            buf.len() - UDP_OUTER_HEADER_SIZE
        };
        let body = &buf[UDP_OUTER_HEADER_SIZE..UDP_OUTER_HEADER_SIZE + body_len];
        if body.len() < UDP_CONTROL_HEADER_SIZE {
            return Err(PacketError::PacketTooShort { actual: buf.len() });
        }
        if body[0] == StreamTypeId::CONTROL.get() {
            let op = UdpControlOp::from_u8(body[1]).ok_or(PacketError::InvalidControlFrame)?;
            let payload = &body[UDP_CONTROL_HEADER_SIZE..];
            return match op {
                UdpControlOp::Ping => {
                    if payload.len() != UDP_PING_PAYLOAD_SIZE {
                        return Err(PacketError::InvalidControlFrame);
                    }
                    let ts = u64::from_be_bytes(payload.try_into().expect("8 bytes"));
                    Ok(DecodedC2S::Ping {
                        transport_seq: seq,
                        client_ts_ms: ts,
                    })
                }
                UdpControlOp::PathResponse => {
                    if payload.len() != UDP_PATH_TOKEN_SIZE {
                        return Err(PacketError::InvalidControlFrame);
                    }
                    let token: [u8; UDP_PATH_TOKEN_SIZE] = payload.try_into().expect("16 bytes");
                    Ok(DecodedC2S::PathResponse {
                        transport_seq: seq,
                        token,
                    })
                }
                UdpControlOp::Bye => {
                    if !payload.is_empty() {
                        return Err(PacketError::InvalidControlFrame);
                    }
                    Ok(DecodedC2S::Bye { transport_seq: seq })
                }
                _ => Err(PacketError::InvalidControlFrame),
            };
        }
        if body.len() < UDP_C2S_MEDIA_HEADER_SIZE {
            return Err(PacketError::PacketTooShort { actual: buf.len() });
        }
        if body[3] != 0 {
            return Err(PacketError::InvalidMediaFrame);
        }
        let payload = &body[UDP_C2S_MEDIA_HEADER_SIZE..];
        if payload.is_empty() || payload.len() > self.max_payload {
            return Err(PacketError::InvalidPayloadLength {
                max: self.max_payload,
                actual: payload.len(),
            });
        }
        Ok(DecodedC2S::Media {
            transport_seq: seq,
            media: OutboundMedia {
                stream_type: StreamTypeId::new(body[0]),
                media_seq: u16::from_be_bytes([body[1], body[2]]),
                payload: Bytes::copy_from_slice(payload),
            },
        })
    }
}

fn write_outer_header(dst: &mut [u8], session_id: VoiceSessionId, seq: u64) {
    dst[0..4].copy_from_slice(&UDP_MAGIC);
    dst[4] = UDP_PROTOCOL_VERSION;
    dst[5] = 0; // reserved flags
    dst[6..22].copy_from_slice(session_id.as_bytes());
    dst[22..30].copy_from_slice(&seq.to_be_bytes());
}

fn parse_outer_header(packet: &[u8]) -> Result<(VoiceSessionId, u64), PacketError> {
    if packet.len() < UDP_OUTER_HEADER_SIZE {
        return Err(PacketError::PacketTooShort {
            actual: packet.len(),
        });
    }
    if packet.len() > UDP_MAX_PACKET_SIZE {
        return Err(PacketError::PacketTooLarge {
            max: UDP_MAX_PACKET_SIZE,
            actual: packet.len(),
        });
    }
    if packet[0..4] != UDP_MAGIC {
        return Err(PacketError::InvalidHeader);
    }
    if packet[4] != UDP_PROTOCOL_VERSION || packet[5] != 0 {
        return Err(PacketError::InvalidHeader);
    }
    let raw_id: [u8; 16] = packet[6..22].try_into().expect("16 bytes");
    let session_id = VoiceSessionId::from_bytes(raw_id).map_err(|_| PacketError::InvalidHeader)?;
    let seq = u64::from_be_bytes(packet[22..30].try_into().expect("8 bytes"));
    if seq == 0 {
        return Err(PacketError::SequenceZero);
    }
    Ok((session_id, seq))
}
