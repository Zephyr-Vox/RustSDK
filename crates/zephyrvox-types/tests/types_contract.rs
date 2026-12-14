use std::sync::Arc;

use zephyrvox_types::{
    AccessPrincipal, ActiveMute, ActivityPrivacy, ActivityType, AuthRevokedReason, Channel,
    ChannelMode, ClientState, CongestionLevel, ControlConnectionId, Cursor, EntityVersion,
    ErrorCode, Etag, Geid, Group, Metadata, MuteKind, Permission, Presence, PresenceStatus,
    RegistrationMode, Role, RoleKey, Scope, SelfState, ServerInfo, Snowflake, StateEvent,
    StateEventKind, StateSnapshot, StateVersion, StreamEpoch, StreamTypeId, UserPresence,
    Visibility, VoiceAuthority, VoiceAuthorityGeneration, VoiceAuthorityReason,
    VoiceAuthorityState, VoiceMembership, VoiceSessionId,
};

#[test]
fn ids_serialize_as_canonical_strings_and_reject_invalid_values() {
    let sf = Snowflake::new(11259049541632000).unwrap();
    assert_eq!(serde_json::to_string(&sf).unwrap(), "\"11259049541632000\"");
    assert_eq!(
        serde_json::from_str::<Snowflake>("\"11259049541632000\"").unwrap(),
        sf
    );
    assert!(Snowflake::new(0).is_err());
    assert!(Snowflake::new((i64::MAX as u64) + 1).is_err());

    let geid = Geid::new(42);
    assert_eq!(serde_json::to_string(&geid).unwrap(), "\"42\"");

    let sid = VoiceSessionId::parse_hex("0123456789abcdef0123456789abcdef").unwrap();
    assert_eq!(
        serde_json::to_string(&sid).unwrap(),
        "\"0123456789abcdef0123456789abcdef\""
    );
    assert!(VoiceSessionId::from_bytes([0; 16]).is_err());
}

#[test]
fn unified_scope_and_enums_preserve_unknown_values() {
    let server = Scope::Server;
    assert_eq!(
        serde_json::to_string(&server).unwrap(),
        r#"{"type":"server"}"#
    );

    let ch_scope = Scope::Channel {
        id: Snowflake::new(99).unwrap(),
    };
    assert_eq!(
        serde_json::to_string(&ch_scope).unwrap(),
        r#"{"type":"channel","id":"99"}"#
    );
    assert_eq!(ch_scope.key(), "channel:99");

    assert_eq!(
        serde_json::from_str::<RegistrationMode>("\"invite\"").unwrap(),
        RegistrationMode::InviteOnly
    );
    assert_eq!(
        serde_json::from_str::<RegistrationMode>("\"invite_only\"").unwrap(),
        RegistrationMode::InviteOnly
    );
    assert_eq!(
        serde_json::from_str::<PresenceStatus>("\"streaming\"").unwrap(),
        PresenceStatus::Unknown("streaming".to_owned())
    );
    assert_eq!(
        serde_json::from_str::<AuthRevokedReason>("\"refresh_reused\"").unwrap(),
        AuthRevokedReason::RefreshReused
    );
    assert_eq!(
        serde_json::from_str::<CongestionLevel>("\"overloaded\"").unwrap(),
        CongestionLevel::Overloaded
    );

    let user_principal = AccessPrincipal::User(Snowflake::new(7).unwrap());
    let encoded = serde_json::to_string(&user_principal).unwrap();
    assert_eq!(encoded, r#"{"principal_type":"user","user_id":"7"}"#);
    assert_eq!(
        serde_json::from_str::<AccessPrincipal>(&encoded).unwrap(),
        user_principal
    );
}

#[test]
fn error_code_round_trips_known_and_unknown() {
    let code: ErrorCode = serde_json::from_str("\"channel.private_parent_required\"").unwrap();
    assert_eq!(code, ErrorCode::ChannelPrivateParentRequired);
    assert_eq!(
        serde_json::to_string(&code).unwrap(),
        "\"channel.private_parent_required\""
    );

    let future: ErrorCode = serde_json::from_str("\"billing.quota_exceeded\"").unwrap();
    assert_eq!(
        future,
        ErrorCode::Unknown {
            domain: "billing".to_owned(),
            reason: "quota_exceeded".to_owned(),
        }
    );
    assert_eq!(
        serde_json::to_string(&future).unwrap(),
        "\"billing.quota_exceeded\""
    );
}

#[test]
fn metadata_deserializes_full_v1_document() {
    let raw = r#"{
        "protocol_version": 1,
        "server": {"name": "ZephyrVox", "version": "0.1.0"},
        "auth": {"registration_mode": "invite_only", "activation_required": false},
        "avatar_base_path": "/api/v1/avatars",
        "realtime": {
            "ws_path": "/api/v1/ws",
            "ping_interval_ms": 20000,
            "liveness_timeout_ms": 60000,
            "hello_timeout_ms": 10000,
            "resync_round_timeout_ms": 15000,
            "max_resync_rounds": 3,
            "max_pending_commands": 64,
            "max_frame_bytes": 262144,
            "presence_grace_ms": 10000
        },
        "voice": {
            "endpoint": {"host": "127.0.0.1", "port": 8746},
            "session_ttl_ms": 60000,
            "ping_interval_ms": 5000,
            "liveness_timeout_ms": 20000,
            "detach_grace_ms": 15000,
            "replay_window": 128,
            "max_packet_size": 1200,
            "codecs": [{"name": "opus", "clock_rate": 48000, "channels": 2, "ptime": [10, 20, 40, 60]}],
            "stream_types": [
                {"id": 1, "name": "mic", "mute_kind": "voice"},
                {"id": 2, "name": "desktop_audio", "mute_kind": "desktop_audio"}
            ]
        },
        "features": ["voice", "temporary_channels"]
    }"#;
    let meta: Metadata = serde_json::from_str(raw).unwrap();
    assert_eq!(meta.protocol_version, 1);
    assert_eq!(meta.auth.registration_mode, RegistrationMode::InviteOnly);
    assert_eq!(meta.voice.stream_types[0].id, StreamTypeId::MIC);
    assert_eq!(meta.voice.stream_types[0].mute_kind, MuteKind::Voice);
    assert!(meta.has_feature("voice"));
}

#[test]
fn client_state_structural_sharing_permissions_and_cascades() {
    let uid = Snowflake::new(1).unwrap();
    let other_uid = Snowflake::new(2).unwrap();
    let gid = Snowflake::new(10).unwrap();
    let cid = Snowflake::new(100).unwrap();
    let epoch = StreamEpoch::parse_hex("11111111111111111111111111111111").unwrap();
    let conn_id = ControlConnectionId::parse_hex("22222222222222222222222222222222").unwrap();
    let vsid = VoiceSessionId::parse_hex("33333333333333333333333333333333").unwrap();

    let snapshot = StateSnapshot {
        cursor: Cursor::new("cursor_v1").unwrap(),
        stream_epoch: epoch,
        geid: Geid::new(5),
        state_version: StateVersion::new(5),
        state: zephyrvox_types::SnapshotState {
            server: ServerInfo {
                name: "ZephyrVox".to_owned(),
                version: "0.1.0".to_owned(),
            },
            self_state: SelfState {
                user_id: uid,
                username: "alice".to_owned(),
                server_role_keys: vec![RoleKey::new("member").unwrap()],
                server_permissions: vec![Permission::ChannelCreateTemporary],
                scoped_permissions: [(
                    format!("group:{gid}"),
                    vec![Permission::ChannelManage, Permission::MemberMute],
                )]
                .into_iter()
                .collect(),
                active_mutes: vec![ActiveMute {
                    id: Snowflake::new(700).unwrap(),
                    scope: Scope::Group { id: gid },
                    kind: MuteKind::Voice,
                    reason: "noisy".to_owned(),
                    expires_at: None,
                }],
                voice_authority: Some(VoiceAuthority {
                    channel_id: cid,
                    voice_session_id: vsid,
                    voice_authority_generation: VoiceAuthorityGeneration::new(1),
                    device_id: "mac".to_owned(),
                    state: VoiceAuthorityState::Attached {
                        control_connection_id: conn_id,
                    },
                }),
            },
            users: vec![
                UserPresence {
                    id: uid,
                    nickname: "Alice".to_owned(),
                    avatar: None,
                    presence: Presence::online().with_activity(
                        ActivityType::Playing,
                        "Coding",
                        ActivityPrivacy::Public,
                    ),
                },
                UserPresence {
                    id: other_uid,
                    nickname: "Bob".to_owned(),
                    avatar: None,
                    presence: Presence::online(),
                },
            ],
            roles: vec![Role {
                key: RoleKey::new("member").unwrap(),
                display_name: "Member".to_owned(),
                rank: 100,
                builtin: true,
                immutable: false,
                created_at: None,
                updated_at: None,
                version: EntityVersion::new(1),
                etag: Etag::new("\"role:member:1\"").unwrap(),
            }],
            groups: vec![Group {
                id: gid,
                name: "Lobby".to_owned(),
                position: 1,
                visibility: Visibility::Public,
                version: EntityVersion::new(1),
                etag: Etag::new("\"group:10:1\"").unwrap(),
            }],
            channels: vec![Channel {
                id: cid,
                group_id: Some(gid),
                name: "Voice 1".to_owned(),
                mode: ChannelMode::Voice,
                temporary: false,
                visibility: Visibility::Public,
                capacity: 8,
                position: 1,
                pinned: false,
                version: EntityVersion::new(1),
                etag: Etag::new("\"channel:100:1\"").unwrap(),
            }],
            voice_memberships: vec![
                VoiceMembership {
                    user_id: uid,
                    channel_id: cid,
                    joined_at: 1000,
                    muted: false,
                    deafened: false,
                },
                VoiceMembership {
                    user_id: other_uid,
                    channel_id: cid,
                    joined_at: 1001,
                    muted: true,
                    deafened: false,
                },
            ],
        },
    };

    let mut state = ClientState::from_snapshot(snapshot);
    assert_eq!(state.self_user().unwrap().nickname, "Alice");
    // Channel inherits parent group permissions when channel has no override.
    assert!(state.has_permission(&Scope::Channel { id: cid }, &Permission::ChannelManage));
    assert!(!state.has_permission(&Scope::Server, &Permission::ChannelManage));
    assert!(state.is_muted_in_channel(cid, &MuteKind::Voice));
    assert!(!state.is_muted_in_channel(cid, &MuteKind::DesktopAudio));

    let roles_ptr_before = Arc::as_ptr(&state.roles);
    let users_ptr_before = Arc::as_ptr(&state.users);

    // Channel member mute/deafen update applies in place without touching unrelated collections.
    let member_ev: StateEvent = serde_json::from_str(
        r#"{
            "geid": "6",
            "cursor": "cursor_v1b",
            "scope": {"type": "channel", "id": "100"},
            "event_type": "channel.member.updated",
            "server_time": 1999,
            "payload": {
                "membership": {
                    "user_id": "1",
                    "channel_id": "100",
                    "joined_at": 1000,
                    "muted": true,
                    "deafened": true
                }
            }
        }"#,
    )
    .unwrap();
    let round_trip = serde_json::to_string(&member_ev).unwrap();
    let reparsed: StateEvent = serde_json::from_str(&round_trip).unwrap();
    assert_eq!(reparsed, member_ev);
    state.apply_event(&member_ev);
    let updated_member = state.voice_memberships.get(&uid).unwrap();
    assert!(updated_member.muted);
    assert!(updated_member.deafened);
    assert_eq!(Arc::as_ptr(&state.roles), roles_ptr_before);
    assert_eq!(Arc::as_ptr(&state.users), users_ptr_before);

    // Group deletion cascades to child channels and their voice memberships,
    // without cloning unrelated roles or users collections.
    let del_event = StateEvent {
        geid: Geid::new(7),
        cursor: Some(Cursor::new("cursor_v2").unwrap()),
        scope: Scope::Group { id: gid },
        causation_id: None,
        server_time: 2000,
        kind: StateEventKind::GroupDeleted {
            id: gid,
            version: EntityVersion::new(2),
        },
    };
    state.apply_event(&del_event);
    assert!(state.groups.is_empty());
    assert!(state.channels.is_empty());
    assert!(state.voice_memberships.is_empty());
    assert_eq!(Arc::as_ptr(&state.roles), roles_ptr_before);
    assert_eq!(Arc::as_ptr(&state.users), users_ptr_before);

    // Voice authority update parses detached -> null cleanly.
    let auth_ev: StateEvent = serde_json::from_str(
        r#"{
            "geid": "8",
            "cursor": "cursor_v3",
            "scope": {"type": "server"},
            "event_type": "voice.authority.updated",
            "server_time": 2001,
            "payload": {
                "authority": null,
                "previous_voice_session_id": "33333333333333333333333333333333",
                "reason": "channel_deleted"
            }
        }"#,
    )
    .unwrap();
    assert!(matches!(
        auth_ev.kind,
        StateEventKind::VoiceAuthorityUpdated {
            authority: None,
            reason: VoiceAuthorityReason::ChannelDeleted,
            ..
        }
    ));
    state.apply_event(&auth_ev);
    assert!(state.self_state.voice_authority.is_none());
}

#[test]
fn presence_activity_enum_round_trips_and_preserves_unknown_type() {
    let playing = Presence::online().with_activity(
        ActivityType::Playing,
        "Elden Ring",
        ActivityPrivacy::Public,
    );
    let json = serde_json::to_value(&playing).expect("serialize playing presence");
    assert_eq!(json["activity"]["type"], "playing");
    assert_eq!(json["activity"]["name"], "Elden Ring");
    assert_eq!(json["activity"]["privacy"], "public");

    let decoded: Presence = serde_json::from_value(json).expect("deserialize playing presence");
    assert_eq!(decoded, playing);

    let listening = Presence::online().with_activity(
        ActivityType::Listening,
        "Dreamers",
        ActivityPrivacy::Private,
    );
    let listening_json = serde_json::to_value(&listening).expect("serialize listening presence");
    assert_eq!(listening_json["activity"]["type"], "listening");
    assert_eq!(
        serde_json::from_value::<Presence>(listening_json).expect("deserialize listening"),
        listening
    );

    let unknown_json = serde_json::json!({
        "status": "online",
        "activity": {
            "type": "custom",
            "name": "AFK Soon",
            "privacy": "private"
        }
    });
    let unknown: Presence =
        serde_json::from_value(unknown_json).expect("deserialize unknown activity type");
    assert_eq!(
        unknown,
        Presence::online().with_activity(
            ActivityType::Unknown("custom".to_owned()),
            "AFK Soon",
            ActivityPrivacy::Private
        )
    );
}
