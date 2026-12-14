use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use zephyrvox_types::{
    AuthRevokedReason, CommandId, ControlConnectionId, Cursor, ErrorCode, Geid, Presence,
    ProtocolError, SecretString, Snowflake, StateEvent, StateVersion, StreamEpoch,
    VoiceAuthorityGeneration, VoiceJoinAction, VoiceSessionId, VoiceStats,
};

/// Acknowledgement for `presence.set`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresenceSetAck {
    /// Sequenced command ID assigned by the server.
    pub command_id: CommandId,
}

/// Internal acknowledgement for `auth.update`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AuthUpdateAck {
    /// Remaining access token lifetime in milliseconds for monotonic renewal scheduling.
    pub(crate) access_expires_in_ms: i64,
}

/// Acknowledgement for `voice.join` containing negotiated UDP transport credentials.
#[derive(Debug, Clone)]
pub struct VoiceJoinAck {
    /// Whether the server created, reused, or moved the voice session.
    pub action: VoiceJoinAction,
    /// 128-bit UDP voice session identifier.
    pub voice_session_id: VoiceSessionId,
    /// Joined voice channel ID.
    pub channel_id: Snowflake,
    /// Whether AES-256-GCM encryption is enabled.
    pub encrypted: bool,
    /// Base64-encoded 32-byte master session key (zeroized on drop; `None` in plaintext mode or reuse).
    pub key_b64: Option<SecretString>,
    /// Negotiated maximum UDP media payload in bytes.
    pub max_payload: usize,
    /// Session expiry timestamp in Unix milliseconds.
    pub expires_at: i64,
    /// Optional server warning (e.g., `"plaintext_mode"`).
    pub warning: Option<String>,
}

/// Acknowledgement for `voice.attach` confirming ownership transfer of a detached UDP session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VoiceAttachAck {
    /// Reclaimed UDP voice session identifier.
    pub voice_session_id: VoiceSessionId,
    /// Channel ID where the session remains active.
    pub channel_id: Snowflake,
    /// Updated session expiry timestamp in Unix milliseconds, when reported by the server.
    pub expires_at: Option<i64>,
    /// Updated voice authority generation, when reported by the server.
    pub voice_authority_generation: Option<VoiceAuthorityGeneration>,
    /// New owning WebSocket control connection ID, when reported by the server.
    pub control_connection_id: Option<ControlConnectionId>,
}

/// Acknowledgement for `voice.leave`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VoiceLeaveAck {
    /// Session ID that was left, if any.
    pub voice_session_id: Option<VoiceSessionId>,
}

/// Acknowledgement for `voice.state.set` confirming the normalized voluntary mute/deafen flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VoiceStateSetAck {
    /// Normalized voluntary microphone muted state.
    pub self_muted: bool,
    /// Normalized voluntary speaker deafened state.
    pub self_deafened: bool,
}

/// Decoded server-to-client Protocol v1 WebSocket frame.
#[derive(Debug)]
pub(crate) enum InboundFrame {
    ConnectionReady {
        control_connection_id: ControlConnectionId,
        access_expires_in_ms: i64,
    },
    SyncReplay {
        sync_id: u64,
        events: Vec<StateEvent>,
    },
    SyncComplete {
        sync_id: u64,
        cursor: Cursor,
        stream_epoch: StreamEpoch,
        geid: Geid,
        state_version: StateVersion,
    },
    SyncRequired {
        sync_id: u64,
        reason: String,
        jitter_ms: u64,
    },
    StateEvent(StateEvent),
    CommandOk {
        request_id: String,
        command_type: String,
        data: serde_json::Value,
    },
    CommandError {
        request_id: String,
        error: Box<ProtocolError>,
    },
    AuthRevoked {
        reason: AuthRevokedReason,
    },
    VoiceStats(VoiceStats),
    Unknown,
}

pub(crate) fn encode_sync_hello(
    sync_id: u64,
    cursor: &Cursor,
    initial_presence: Option<&Presence>,
) -> String {
    #[derive(Serialize)]
    struct Data<'a> {
        sync_id: u64,
        cursor: &'a Cursor,
        #[serde(skip_serializing_if = "Option::is_none")]
        initial_presence: Option<&'a Presence>,
    }
    #[derive(Serialize)]
    struct Frame<'a> {
        #[serde(rename = "type")]
        kind: &'static str,
        data: Data<'a>,
    }
    serde_json::to_string(&Frame {
        kind: "sync.hello",
        data: Data {
            sync_id,
            cursor,
            initial_presence,
        },
    })
    .expect("sync.hello serialization cannot fail")
}

pub(crate) fn encode_auth_update(request_id: &str, token: &str) -> String {
    serde_json::json!({
        "type": "auth.update",
        "request_id": request_id,
        "data": { "access_token": token }
    })
    .to_string()
}

pub(crate) fn encode_presence_set(request_id: &str, presence: &Presence) -> String {
    serde_json::json!({
        "type": "presence.set",
        "request_id": request_id,
        "data": presence
    })
    .to_string()
}

pub(crate) fn encode_voice_join(
    request_id: &str,
    channel_id: Snowflake,
    force_new: bool,
    self_muted: Option<bool>,
    self_deafened: Option<bool>,
) -> String {
    let mut data = serde_json::Map::new();
    data.insert("channel_id".to_owned(), serde_json::json!(channel_id));
    data.insert("force_new".to_owned(), serde_json::json!(force_new));
    if let Some(muted) = self_muted {
        data.insert("self_muted".to_owned(), serde_json::json!(muted));
    }
    if let Some(deafened) = self_deafened {
        data.insert("self_deafened".to_owned(), serde_json::json!(deafened));
    }
    serde_json::json!({
        "type": "voice.join",
        "request_id": request_id,
        "data": serde_json::Value::Object(data),
    })
    .to_string()
}

pub(crate) fn encode_voice_state_set(
    request_id: &str,
    self_muted: bool,
    self_deafened: bool,
) -> String {
    let normalized_muted = self_muted || self_deafened;
    serde_json::json!({
        "type": "voice.state.set",
        "request_id": request_id,
        "data": {
            "self_muted": normalized_muted,
            "self_deafened": self_deafened,
        }
    })
    .to_string()
}

pub(crate) fn encode_voice_attach(request_id: &str, voice_session_id: VoiceSessionId) -> String {
    serde_json::json!({
        "type": "voice.attach",
        "request_id": request_id,
        "data": {
            "voice_session_id": voice_session_id,
        }
    })
    .to_string()
}

pub(crate) fn encode_voice_leave(request_id: &str, voice_session_id: VoiceSessionId) -> String {
    serde_json::json!({
        "type": "voice.leave",
        "request_id": request_id,
        "data": {
            "voice_session_id": voice_session_id,
        }
    })
    .to_string()
}

pub(crate) fn decode_inbound_frame(text: &str) -> Result<InboundFrame, serde_json::Error> {
    #[derive(Deserialize)]
    struct RawFrame {
        #[serde(rename = "type")]
        kind: String,
        #[serde(default)]
        request_id: Option<String>,
        #[serde(default)]
        data: serde_json::Value,
    }
    let raw: RawFrame = serde_json::from_str(text)?;
    match raw.kind.as_str() {
        "connection.ready" => {
            #[derive(Deserialize)]
            struct Data {
                control_connection_id: ControlConnectionId,
                access_expires_in_ms: i64,
            }
            let d: Data = serde_json::from_value(raw.data)?;
            Ok(InboundFrame::ConnectionReady {
                control_connection_id: d.control_connection_id,
                access_expires_in_ms: d.access_expires_in_ms,
            })
        }
        "sync.replay" => {
            #[derive(Deserialize)]
            struct Data {
                sync_id: u64,
                #[serde(default)]
                events: Vec<StateEvent>,
            }
            let d: Data = serde_json::from_value(raw.data)?;
            Ok(InboundFrame::SyncReplay {
                sync_id: d.sync_id,
                events: d.events,
            })
        }
        "sync.complete" => {
            #[derive(Deserialize)]
            struct Data {
                sync_id: u64,
                cursor: Cursor,
                stream_epoch: StreamEpoch,
                geid: Geid,
                state_version: StateVersion,
            }
            let d: Data = serde_json::from_value(raw.data)?;
            Ok(InboundFrame::SyncComplete {
                sync_id: d.sync_id,
                cursor: d.cursor,
                stream_epoch: d.stream_epoch,
                geid: d.geid,
                state_version: d.state_version,
            })
        }
        "sync.required" => {
            #[derive(Deserialize)]
            struct Data {
                #[serde(default)]
                sync_id: u64,
                reason: String,
                #[serde(default)]
                jitter_ms: u64,
            }
            let d: Data = serde_json::from_value(raw.data)?;
            Ok(InboundFrame::SyncRequired {
                sync_id: d.sync_id,
                reason: d.reason,
                jitter_ms: d.jitter_ms,
            })
        }
        "state.event" => Ok(InboundFrame::StateEvent(serde_json::from_value(raw.data)?)),
        "command.ok" => {
            let request_id = raw.request_id.unwrap_or_default();
            let command_type = raw
                .data
                .get("command_type")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_owned();
            Ok(InboundFrame::CommandOk {
                request_id,
                command_type,
                data: raw.data,
            })
        }
        "command.error" => {
            #[derive(Deserialize)]
            struct Data {
                code: ErrorCode,
                #[serde(default)]
                message: String,
                #[serde(default)]
                retryable: bool,
                #[serde(default)]
                fields: BTreeMap<String, String>,
                #[serde(default)]
                details: serde_json::Value,
            }
            let d: Data = serde_json::from_value(raw.data)?;
            Ok(InboundFrame::CommandError {
                request_id: raw.request_id.unwrap_or_default(),
                error: Box::new(ProtocolError {
                    code: d.code,
                    message: d.message,
                    retryable: d.retryable,
                    fields: d.fields,
                    details: d.details,
                    retry_after: None,
                }),
            })
        }
        "auth.revoked" => {
            #[derive(Deserialize)]
            struct Data {
                reason: AuthRevokedReason,
            }
            let d: Data = serde_json::from_value(raw.data)?;
            Ok(InboundFrame::AuthRevoked { reason: d.reason })
        }
        "voice.stats" => Ok(InboundFrame::VoiceStats(serde_json::from_value(raw.data)?)),
        _ => Ok(InboundFrame::Unknown),
    }
}

pub(crate) fn parse_presence_set_ack(
    data: serde_json::Value,
) -> Result<PresenceSetAck, serde_json::Error> {
    #[derive(Deserialize)]
    struct Wire {
        command_id: CommandId,
    }
    let w: Wire = serde_json::from_value(data)?;
    Ok(PresenceSetAck {
        command_id: w.command_id,
    })
}

pub(crate) fn parse_auth_update_ack(
    data: serde_json::Value,
) -> Result<AuthUpdateAck, serde_json::Error> {
    #[derive(Deserialize)]
    struct Wire {
        access_expires_in_ms: i64,
    }
    let w: Wire = serde_json::from_value(data)?;
    Ok(AuthUpdateAck {
        access_expires_in_ms: w.access_expires_in_ms,
    })
}

pub(crate) fn parse_voice_join_ack(
    data: serde_json::Value,
) -> Result<VoiceJoinAck, serde_json::Error> {
    #[derive(Deserialize)]
    struct Wire {
        action: VoiceJoinAction,
        voice_session_id: VoiceSessionId,
        channel_id: Snowflake,
        encrypted: bool,
        #[serde(default)]
        key: Option<String>,
        max_payload: usize,
        expires_at: i64,
        #[serde(default)]
        warning: Option<String>,
    }
    let w: Wire = serde_json::from_value(data)?;
    Ok(VoiceJoinAck {
        action: w.action,
        voice_session_id: w.voice_session_id,
        channel_id: w.channel_id,
        encrypted: w.encrypted,
        key_b64: w.key.map(SecretString::new),
        max_payload: w.max_payload,
        expires_at: w.expires_at,
        warning: w.warning,
    })
}

pub(crate) fn parse_voice_attach_ack(
    data: serde_json::Value,
) -> Result<VoiceAttachAck, serde_json::Error> {
    #[derive(Deserialize)]
    struct Wire {
        voice_session_id: VoiceSessionId,
        channel_id: Snowflake,
        #[serde(default)]
        expires_at: Option<i64>,
        #[serde(default)]
        voice_authority_generation: Option<VoiceAuthorityGeneration>,
        #[serde(default)]
        control_connection_id: Option<ControlConnectionId>,
    }
    let w: Wire = serde_json::from_value(data)?;
    Ok(VoiceAttachAck {
        voice_session_id: w.voice_session_id,
        channel_id: w.channel_id,
        expires_at: w.expires_at,
        voice_authority_generation: w.voice_authority_generation,
        control_connection_id: w.control_connection_id,
    })
}

pub(crate) fn parse_voice_leave_ack(
    data: serde_json::Value,
) -> Result<VoiceLeaveAck, serde_json::Error> {
    #[derive(Deserialize)]
    struct Wire {
        #[serde(default)]
        voice_session_id: Option<VoiceSessionId>,
    }
    let w: Wire = serde_json::from_value(data)?;
    Ok(VoiceLeaveAck {
        voice_session_id: w.voice_session_id,
    })
}

pub(crate) fn parse_voice_state_set_ack(
    data: serde_json::Value,
) -> Result<VoiceStateSetAck, serde_json::Error> {
    #[derive(Deserialize)]
    struct Wire {
        #[serde(default)]
        self_muted: bool,
        #[serde(default)]
        self_deafened: bool,
    }
    let w: Wire = serde_json::from_value(data)?;
    Ok(VoiceStateSetAck {
        self_muted: w.self_muted || w.self_deafened,
        self_deafened: w.self_deafened,
    })
}
