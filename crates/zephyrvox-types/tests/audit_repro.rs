use zephyrvox_types::StateSnapshot;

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
