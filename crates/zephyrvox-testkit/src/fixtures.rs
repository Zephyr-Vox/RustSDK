//! Protocol v1 sample builders for deterministic unit and GUI tests.

use zephyrvox_types::{
    AuthMetadata, Channel, ChannelMode, Cursor, EntityVersion, Etag, Geid, Metadata, MuteKind,
    Permission, Presence, RealtimeMetadata, RegistrationMode, Role, RoleKey, SelfState, ServerInfo,
    SnapshotState, Snowflake, StateSnapshot, StateVersion, StreamEpoch, StreamTypeId, TokenPair,
    UserPresence, Visibility, VoiceCodec, VoiceEndpoint, VoiceMetadata, VoiceStreamType,
};
use zephyrvox_wire::{
    API_PREFIX, PROTOCOL_VERSION, ServerCard, UDP_MAX_PACKET_SIZE, UDP_REPLAY_WINDOW,
};

/// Returns a plaintext local [`ServerCard`] targeting `127.0.0.1:8745`.
pub fn sample_card() -> ServerCard {
    ServerCard::parse("zephyrvox://127.0.0.1:8745?v=1").expect("valid sample card")
}

/// Returns a valid sample [`TokenPair`].
pub fn sample_token_pair() -> TokenPair {
    TokenPair::from_wire("access-sample", "refresh-sample", 900_000, 2_000_000, 1_100_000)
        .expect("valid token pair")
}

/// Builds a complete Protocol v1 [`Metadata`] pointing voice UDP to `voice_port`.
pub fn sample_metadata(voice_port: u16) -> Metadata {
    Metadata {
        protocol_version: PROTOCOL_VERSION,
        server: ServerInfo {
            name: "ZephyrVox".to_owned(),
            version: "0.1.0".to_owned(),
        },
        auth: AuthMetadata {
            registration_mode: RegistrationMode::Open,
            activation_required: false,
        },
        avatar_base_path: format!("{API_PREFIX}/avatars"),
        realtime: RealtimeMetadata {
            ws_path: format!("{API_PREFIX}/ws"),
            ping_interval_ms: 20_000,
            liveness_timeout_ms: 60_000,
            hello_timeout_ms: 10_000,
            resync_round_timeout_ms: 15_000,
            max_resync_rounds: 3,
            max_pending_commands: 64,
            max_frame_bytes: 262_144,
            presence_grace_ms: 10_000,
        },
        voice: VoiceMetadata {
            endpoint: VoiceEndpoint {
                host: "127.0.0.1".to_owned(),
                port: voice_port,
            },
            session_ttl_ms: 60_000,
            ping_interval_ms: 5_000,
            liveness_timeout_ms: 20_000,
            detach_grace_ms: 15_000,
            replay_window: UDP_REPLAY_WINDOW as u32,
            max_packet_size: UDP_MAX_PACKET_SIZE,
            codecs: vec![VoiceCodec {
                name: "opus".to_owned(),
                clock_rate: 48_000,
                channels: 2,
                ptime: vec![10, 20, 40, 60],
            }],
            stream_types: vec![
                VoiceStreamType {
                    id: StreamTypeId::MIC,
                    name: "mic".to_owned(),
                    mute_kind: MuteKind::Voice,
                },
                VoiceStreamType {
                    id: StreamTypeId::DESKTOP_AUDIO,
                    name: "desktop_audio".to_owned(),
                    mute_kind: MuteKind::DesktopAudio,
                },
            ],
        },
        features: vec!["voice".to_owned(), "temporary_channels".to_owned()],
    }
}

/// Builds a valid Protocol v1 [`StateSnapshot`] containing one user and one public voice channel.
pub fn sample_snapshot(user_id: Snowflake, voice_channel_id: Snowflake) -> StateSnapshot {
    StateSnapshot {
        cursor: Cursor::new("sample_cursor_1").expect("valid cursor"),
        stream_epoch: StreamEpoch::parse_hex("11111111111111111111111111111111")
            .expect("valid epoch"),
        geid: Geid::new(1),
        state_version: StateVersion::new(1),
        state: SnapshotState {
            server: ServerInfo {
                name: "ZephyrVox".to_owned(),
                version: "0.1.0".to_owned(),
            },
            self_state: SelfState {
                user_id,
                username: "alice".to_owned(),
                server_role_keys: vec![RoleKey::new("member").expect("valid role key")],
                server_permissions: vec![Permission::ChannelCreateTemporary],
                scoped_permissions: Default::default(),
                active_mutes: Vec::new(),
                voice_authority: None,
            },
            users: vec![UserPresence {
                id: user_id,
                nickname: "Alice".to_owned(),
                avatar: None,
                presence: Presence::online(),
            }],
            roles: vec![Role {
                key: RoleKey::new("member").expect("valid role key"),
                display_name: "Member".to_owned(),
                rank: 100,
                builtin: true,
                immutable: false,
                created_at: None,
                updated_at: None,
                version: EntityVersion::new(1),
                etag: Etag::new("\"role:member:1\"").expect("valid etag"),
            }],
            groups: Vec::new(),
            channels: vec![Channel {
                id: voice_channel_id,
                group_id: None,
                name: "General Voice".to_owned(),
                mode: ChannelMode::Voice,
                temporary: false,
                visibility: Visibility::Public,
                capacity: 8,
                position: 1,
                pinned: false,
                version: EntityVersion::new(1),
                etag: Etag::new(format!("\"channel:{voice_channel_id}:1\"")).expect("valid etag"),
            }],
            voice_memberships: Vec::new(),
        },
    }
}
