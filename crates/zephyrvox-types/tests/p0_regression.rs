use zephyrvox_types::{
    ClientState, Cursor, ErrorCode, Geid, Presence, SelfState, ServerInfo, SnapshotState,
    Snowflake, StateEvent, StateEventKind, StateSnapshot, StateVersion, StreamEpoch, UserPresence,
};

#[test]
fn p0_snapshot_state_standalone_serde_uses_self_wire_field() {
    let uid = Snowflake::new(1).unwrap();
    let state = SnapshotState {
        server: ServerInfo {
            name: "ZephyrVox".to_owned(),
            version: "1.0.0".to_owned(),
        },
        self_state: SelfState {
            user_id: uid,
            username: "alice".to_owned(),
            server_role_keys: vec![],
            server_permissions: vec![],
            scoped_permissions: Default::default(),
            active_mutes: vec![],
            voice_authority: None,
        },
        users: vec![],
        roles: vec![],
        groups: vec![],
        channels: vec![],
        voice_memberships: vec![],
    };

    let json = serde_json::to_value(&state).unwrap();
    assert!(
        json.get("self").is_some(),
        "SnapshotState must serialize self_state as wire key `self`, got: {json}"
    );
    assert!(json.get("self_state").is_none());
    let decoded: SnapshotState = serde_json::from_value(json).unwrap();
    assert_eq!(decoded, state);
}

#[test]
fn p0_advance_sync_complete_with_new_epoch_resets_geid_waterline() {
    let uid = Snowflake::new(1).unwrap();
    let epoch1 = StreamEpoch::parse_hex("11111111111111111111111111111111").unwrap();
    let epoch2 = StreamEpoch::parse_hex("22222222222222222222222222222222").unwrap();

    let mut state = ClientState::from_snapshot(StateSnapshot {
        cursor: Cursor::new("c1").unwrap(),
        stream_epoch: epoch1,
        geid: Geid::new(50),
        state_version: StateVersion::new(50),
        state: SnapshotState {
            server: ServerInfo {
                name: "Z".to_owned(),
                version: "1".to_owned(),
            },
            self_state: SelfState {
                user_id: uid,
                username: "alice".to_owned(),
                server_role_keys: vec![],
                server_permissions: vec![],
                scoped_permissions: Default::default(),
                active_mutes: vec![],
                voice_authority: None,
            },
            users: vec![UserPresence {
                id: uid,
                nickname: "Alice".to_owned(),
                avatar: None,
                presence: Presence::online(),
            }],
            roles: vec![],
            groups: vec![],
            channels: vec![],
            voice_memberships: vec![],
        },
    });

    // Server restarts into epoch2 with GEID starting at 3 (< old 50).
    state.advance_sync_complete(
        Cursor::new("c2").unwrap(),
        epoch2,
        Geid::new(3),
        StateVersion::new(3),
    );
    assert_eq!(state.stream_epoch, epoch2);
    assert_eq!(state.geid, Geid::new(3));

    // Subsequent event geid=4 in epoch2 MUST be applied, not dropped as stale.
    let ev = StateEvent {
        geid: Geid::new(4),
        cursor: Some(Cursor::new("c3").unwrap()),
        scope: zephyrvox_types::Scope::Server,
        causation_id: None,
        server_time: 1000,
        kind: StateEventKind::PresenceUpdated(UserPresence {
            id: uid,
            nickname: "Alice".to_owned(),
            avatar: None,
            presence: Presence::dnd(),
        }),
    };
    state.apply_event(&ev);
    assert_eq!(state.geid, Geid::new(4));
}

#[test]
fn p0_error_code_dotless_unknown_round_trips_losslessly() {
    let code = ErrorCode::parse("internal");
    assert_eq!(code.as_str(), "internal");
    assert_eq!(serde_json::to_string(&code).unwrap(), "\"internal\"");
}
