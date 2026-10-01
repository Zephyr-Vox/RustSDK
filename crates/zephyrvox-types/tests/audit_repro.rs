use zephyrvox_types::{StateSnapshot, User};

/// P2-12: CommunityServer snapshotStateFor leaves Self.ServerRoleKeys as nil
/// (JSON `null`) when a user has 0 server-scoped role bindings.
#[test]
fn repro_p2_12_snapshot_accepts_null_server_role_keys() {
    let mut value: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/state_snapshot.json")).expect("fixture");
    value["state"]["self"]["server_role_keys"] = serde_json::Value::Null;

    let decoded: Result<StateSnapshot, _> = serde_json::from_value(value);
    assert!(
        decoded.is_ok(),
        "StateSnapshot failed to decode when server_role_keys is null: {decoded:?}"
    );
    assert!(decoded.unwrap().state.self_state.server_role_keys.is_empty());
}

/// P3-23: Optional avatar field should deserialize when omitted as well as null/"".
#[test]
fn repro_p3_23_user_accepts_omitted_avatar_field() {
    let decoded: Result<User, _> = serde_json::from_value(serde_json::json!({
        "id": "123",
        "username": "alice",
        "nickname": "Alice"
    }));
    assert!(
        decoded.is_ok(),
        "User failed to decode when avatar field is omitted: {decoded:?}"
    );
    assert_eq!(decoded.unwrap().avatar, None);
}
