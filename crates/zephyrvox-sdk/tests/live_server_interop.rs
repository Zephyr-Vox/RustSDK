//! Real cross-process interoperability test suite against a live Go CommunityServer (`zephyrd`).
//!
//! Run with:
//! ```bash
//! GOCACHE=/tmp/gocache-cs go build -C ../CommunityServer -o /tmp/zephyrd-interop ./cmd/zephyrd
//! ZEPHYRVOX_INTEROP_BIN=/tmp/zephyrd-interop cargo test -p zephyrvox-sdk --test live_server_interop --offline -- --ignored --nocapture
//! ```

use std::{
    env, fs,
    io::{BufRead, BufReader},
    net::{TcpListener, UdpSocket},
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use tokio::{sync::watch, time::timeout};
use zephyrvox_sdk::{
    AccessPrincipal, ActivateRequest, ActivityPrivacy, ActivityType, AuthRevokedReason,
    ChangePasswordRequest, ChannelAccessGrant, ChannelMode, Client, ClientConfig, ClientEvent,
    ConnectionStatus, CreateBindingRequest, CreateChannelRequest, CreateGroupRequest,
    CreateInviteRequest, CreateMuteRequest, CreateRoleRequest, ErrorCode, Fingerprint,
    ListBindingsQuery, ListChannelsQuery, ListMutesQuery, MuteKind, OutboundMedia, PageQuery,
    Presence, PresenceActivity, PresenceStatus, RegisterRequest, RegistrationMode, RoleKey, Scope,
    ServerCard, StreamTypeId, UpdateGroupRequest, UpdateMuteRequest, UpdateProfileRequest,
    UpdateRoleRequest, UploadProgress, Visibility, VoiceAuthorityReason, VoiceEvent,
    VoiceJoinOptions, VoiceStatus,
};

const WAIT: Duration = Duration::from_secs(8);

struct LiveServerGuard {
    child: Child,
    dir: PathBuf,
    http_port: u16,
    card: ServerCard,
    activation_code: String,
}

impl Drop for LiveServerGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn pick_free_ports() -> (u16, u16) {
    let tcp = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral tcp port");
    let http_port = tcp.local_addr().unwrap().port();
    let udp = UdpSocket::bind("127.0.0.1:0").expect("bind ephemeral udp port");
    let voice_port = udp.local_addr().unwrap().port();
    drop(tcp);
    drop(udp);
    (http_port, voice_port)
}

fn spawn_live_server(bin: &str) -> LiveServerGuard {
    spawn_live_server_with_access_ttl(bin, "15m")
}

fn spawn_live_server_with_access_ttl(bin: &str, access_token_ttl: &str) -> LiveServerGuard {
    let (http_port, voice_port) = pick_free_ports();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = env::temp_dir().join(format!("zephyrvox-live-interop-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir).expect("create temp server dir");

    let config_path = dir.join("zephyr.toml");
    let db_path = dir.join("zephyr.db");
    let tls_path = dir.join("tls");
    let obj_path = dir.join("objects");
    let log_path = dir.join("logs");

    let toml = format!(
        r#"jwt_secret = "interop-test-secret-0123456789abcdef0123456789abcdef"

[auth]
access_token_ttl = "{access_token_ttl}"
refresh_token_ttl = "720h"
login_rate_limit = 50
registration_mode = "invite"

[server]
host = "127.0.0.1"
advertised_host = "127.0.0.1"
http_port = {http_port}
voice_port = {voice_port}
db_path = "{db}"
tls_mode = "required"
tls_cert = ""
tls_key = ""
tls_cert_path = "{tls}"
tls_cert_valid_years = 1
tls_cert_extra_sans = []

[storage]
base_dir = "{obj}"

[log]
level = "info"
path = "{log}"
archive_keep = 1
"#,
        db = db_path.to_string_lossy().replace('\\', "/"),
        tls = tls_path.to_string_lossy().replace('\\', "/"),
        obj = obj_path.to_string_lossy().replace('\\', "/"),
        log = log_path.to_string_lossy().replace('\\', "/"),
    );
    fs::write(&config_path, toml).expect("write zephyr.toml");

    let mut child = Command::new(bin)
        .arg("-config")
        .arg(&config_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn zephyrd binary");

    let stdout = child.stdout.take().expect("capture zephyrd stdout");
    let (tx, rx) = mpsc::channel::<String>();
    thread::spawn(move || {
        let reader = BufReader::new(stdout);
        for line in reader.lines().map_while(Result::ok) {
            let _ = tx.send(line);
        }
    });

    let mut activation_code = None;
    let mut card = None;
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while activation_code.is_none() || card.is_none() {
        let remaining = deadline
            .checked_duration_since(std::time::Instant::now())
            .expect("timed out waiting for zephyrd activation code and server card");
        let line = rx
            .recv_timeout(remaining)
            .expect("zephyrd exited before printing startup metadata");
        if let Some(idx) = line.find("first owner activation required code: ") {
            let rest = &line[idx + "first owner activation required code: ".len()..];
            activation_code = Some(rest.trim().to_owned());
        }
        if let Some(idx) = line.find("zephyrvoxs://") {
            let rest = &line[idx..];
            let token = rest
                .split_whitespace()
                .next()
                .unwrap_or(rest)
                .trim_matches(|c| c == '"' || c == '\'' || c == ',');
            if let Ok(parsed) = ServerCard::parse(token) {
                card = Some(parsed);
            }
        }
    }

    // Drain remaining stdout in background so child never blocks on a full pipe.
    thread::spawn(move || while rx.recv().is_ok() {});

    LiveServerGuard {
        child,
        dir,
        http_port,
        card: card.unwrap(),
        activation_code: activation_code.unwrap(),
    }
}

#[tokio::test]
#[ignore = "requires ZEPHYRVOX_INTEROP_BIN pointing to compiled CommunityServer zephyrd"]
async fn live_community_server_full_protocol_v1_interoperability() {
    let bin = env::var("ZEPHYRVOX_INTEROP_BIN")
        .expect("set ZEPHYRVOX_INTEROP_BIN to compiled zephyrd path");
    let server = spawn_live_server(&bin);
    let handle = tokio::runtime::Handle::current();

    // 1. TLS SPKI pin mismatch returns typed (expected, actual: Fingerprint),
    //    and card.with_fingerprint(actual) recovers cleanly.
    let wrong_fp = Fingerprint::parse(&"ab".repeat(32)).unwrap();
    let bad_card = server.card.clone().with_fingerprint(wrong_fp);
    let (probe_bad, _) = Client::new(
        ClientConfig::new(bad_card.clone())
            .with_runtime(handle.clone())
            .with_device_id("interop-bad-fp"),
    )
    .unwrap();
    let pin_err = probe_bad
        .probe()
        .await
        .expect_err("wrong SPKI pin must fail TLS handshake");
    let (expected_fp, actual_fp) = pin_err
        .tls_pin_mismatch()
        .expect("error must expose typed tls_pin_mismatch(expected, actual)");
    assert_eq!(expected_fp, wrong_fp);
    assert_eq!(Some(actual_fp), server.card.fingerprint());

    let recovered_card = bad_card.with_fingerprint(actual_fp);
    assert_eq!(recovered_card.fingerprint(), server.card.fingerprint());
    probe_bad.shutdown().await.unwrap();

    // 2. Owner probes uninitialized server -> activation_required == true,
    //    activates + logs in, then probes again -> activation_required == false.
    let (owner, mut owner_events) = Client::new(
        ClientConfig::new(recovered_card.clone())
            .with_runtime(handle.clone())
            .with_device_id("interop-owner"),
    )
    .unwrap();
    let meta_before = owner.probe().await.unwrap();
    assert_eq!(meta_before.protocol_version, 1);
    assert!(meta_before.auth.activation_required);
    assert_eq!(meta_before.auth.registration_mode, RegistrationMode::InviteOnly);
    assert_eq!(meta_before.avatar_base_path, "/api/v1/avatars");

    let owner_login = owner
        .activate_and_login(
            ActivateRequest::new(
                server.activation_code.as_str(),
                "owner",
                "OwnerPass#12345",
            )
            .with_nickname("Server Owner"),
        )
        .await
        .unwrap();
    let owner_id = owner_login.user.id;
    let meta_after = owner.refresh_metadata().await.unwrap();
    assert!(!meta_after.auth.activation_required);

    // 3. Create invite via AdminApi, register + login peer, verify refresh() and Page<T> listing.
    let invite = owner
        .api()
        .admin()
        .create_invite(CreateInviteRequest::default())
        .await
        .unwrap()
        .data;

    let (peer, mut peer_events) = Client::new(
        ClientConfig::new(recovered_card.clone())
            .with_runtime(handle.clone())
            .with_device_id("interop-peer")
            .with_initial_presence(Presence::invisible()),
    )
    .unwrap();
    let peer_login = peer
        .register_and_login(
            RegisterRequest::new("alice", "AlicePass#12345")
                .with_nickname("Alice")
                .with_invite(invite.code),
        )
        .await
        .unwrap();
    let peer_id = peer_login.user.id;

    // Exercise token refresh against live server (single-flight + idempotency key).
    let (refreshed_pair, _gen) = peer.api().refresh_access(None).await.unwrap();
    assert!(!refreshed_pair.access_token().as_str().is_empty());

    // Unified Page<T> listings across domains.
    let users_page = owner
        .api()
        .users()
        .list(PageQuery::new(50, 0))
        .await
        .unwrap()
        .data;
    assert_eq!(users_page.total, 2);
    assert_eq!(users_page.items.len(), 2);

    let roles_page = owner
        .api()
        .rbac()
        .list_roles(PageQuery::new(50, 0))
        .await
        .unwrap()
        .data;
    assert!(!roles_page.items.is_empty());

    // 4. Connect owner first, then peer with initial_presence = Invisible.
    //    Verify peer never leaks Online presence to owner!
    owner.connect().await.unwrap();
    timeout(WAIT, owner.wait_until_live()).await.unwrap().unwrap();
    assert_eq!(owner.connection_status(), ConnectionStatus::Live);

    peer.connect().await.unwrap();
    timeout(WAIT, peer.wait_until_live()).await.unwrap().unwrap();
    assert_eq!(peer.connection_status(), ConnectionStatus::Live);

    // Give any presence event a brief window to arrive, then confirm owner NEVER saw peer Online.
    tokio::time::sleep(Duration::from_millis(120)).await;
    let owner_snap = owner.snapshot().unwrap();
    let peer_seen_by_owner = owner_snap.users.get(&peer_id).expect("owner sees peer user");
    assert_eq!(
        peer_seen_by_owner.presence.status,
        PresenceStatus::Offline,
        "cold-start invisible peer must appear offline to other users (zero online leak)"
    );
    while let Ok(ev) = owner_events.try_recv() {
        if let ClientEvent::State(se) = ev
            && let zephyrvox_sdk::StateEventKind::PresenceUpdated(p) = se.kind
            && p.id == peer_id
        {
            assert_ne!(
                p.presence.status,
                PresenceStatus::Online,
                "owner must never observe transient online presence for invisible peer"
            );
        }
    }

    // 4b. Enum (`playing` / `listening`) `presence.set` round-trip and invalid-type rejection on live CommunityServer!
    owner
        .set_presence(Presence::online().with_activity(
            ActivityType::Playing,
            "Elden Ring",
            ActivityPrivacy::Public,
        ))
        .await
        .unwrap();
    timeout(WAIT, async {
        loop {
            match peer_events.recv().await {
                Some(ClientEvent::State(se)) => {
                    if let zephyrvox_sdk::StateEventKind::PresenceUpdated(p) = se.kind
                        && p.id == owner_id
                    {
                        assert_eq!(p.presence.status, PresenceStatus::Online);
                        assert_eq!(
                            p.presence.activity,
                            Some(PresenceActivity::new(
                                ActivityType::Playing,
                                "Elden Ring",
                                ActivityPrivacy::Public,
                            ))
                        );
                        break;
                    }
                }
                Some(_) => {}
                None => panic!("peer events closed waiting for owner presence"),
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(
        peer.snapshot()
            .unwrap()
            .users
            .get(&owner_id)
            .unwrap()
            .presence
            .activity,
        Some(PresenceActivity::new(
            ActivityType::Playing,
            "Elden Ring",
            ActivityPrivacy::Public,
        ))
    );

    owner
        .set_presence(Presence::online().with_activity(
            ActivityType::Listening,
            "Dreamers",
            ActivityPrivacy::Private,
        ))
        .await
        .unwrap();

    let invalid_type_err = owner
        .set_presence(Presence::online().with_activity(
            ActivityType::Unknown("streaming".to_owned()),
            "ForbiddenType",
            ActivityPrivacy::Public,
        ))
        .await
        .expect_err("server must reject non-enum activity types");
    assert!(
        matches!(invalid_type_err, zephyrvox_sdk::SdkError::Realtime(_)),
        "unexpected error variant: {invalid_type_err:?}"
    );
    owner.set_presence(Presence::online()).await.unwrap();

    // 5. Compile-time ETag CRUD + 412 precondition check + Private parent/channel
    //    atomic WithParent access grant -> triggers Live in-place resync on peer!
    let priv_group = owner
        .api()
        .groups()
        .create(CreateGroupRequest {
            name: "Secret Lounge".to_owned(),
            position: 10,
            visibility: Visibility::Private,
        })
        .await
        .unwrap()
        .data;
    let old_group_etag = priv_group.etag.clone();

    let updated_group = owner
        .api()
        .groups()
        .update(
            priv_group.id,
            &priv_group.etag,
            UpdateGroupRequest {
                name: Some("VIP Lounge".to_owned()),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .data;
    assert_ne!(updated_group.etag, old_group_etag);

    // Stale ETag must produce ErrorCode::RequestPreconditionFailed (HTTP 412).
    let stale_err = owner
        .api()
        .groups()
        .update(
            priv_group.id,
            &old_group_etag,
            UpdateGroupRequest {
                name: Some("Stale Write".to_owned()),
                ..Default::default()
            },
        )
        .await
        .expect_err("stale ETag must fail with 412");
    assert_eq!(stale_err.error_code(), Some(&ErrorCode::RequestPreconditionFailed));

    let voice_ch_1 = owner
        .api()
        .channels()
        .create(CreateChannelRequest {
            group_id: Some(updated_group.id),
            name: "VIP Voice 1".to_owned(),
            mode: ChannelMode::Voice,
            temporary: false,
            visibility: Visibility::Private,
            capacity: 8,
            position: 1,
            pinned: false,
        })
        .await
        .unwrap()
        .data;
    let voice_ch_2 = owner
        .api()
        .channels()
        .create(CreateChannelRequest {
            group_id: None,
            name: "Public Voice 2".to_owned(),
            mode: ChannelMode::Voice,
            temporary: false,
            visibility: Visibility::Public,
            capacity: 8,
            position: 2,
            pinned: false,
        })
        .await
        .unwrap()
        .data;

    // Peer cannot see VIP Voice 1 yet.
    assert!(
        !peer.snapshot().unwrap().channels.contains_key(&voice_ch_1.id),
        "private channel must be hidden before access grant"
    );

    let peer_ctrl_before_grant = peer.control_connection_id().unwrap();
    let mut peer_state_rx = peer.state_rx();

    // Grant access atomically to both private channel and its private parent group.
    let grant_resp = owner
        .api()
        .channels()
        .add_access(
            voice_ch_1.id,
            &voice_ch_1.etag,
            ChannelAccessGrant::WithParent {
                principal: AccessPrincipal::User(peer_id),
                parent_etag: updated_group.etag.clone(),
            },
        )
        .await
        .unwrap()
        .data;
    assert!(
        grant_resp.parent_etag.is_some(),
        "WithParent grant must return updated parent_etag"
    );

    // Peer receives Live in-place resync (SnapshotReplaced) WITHOUT disconnecting WS!
    timeout(WAIT, async {
        while !peer_state_rx
            .borrow()
            .as_ref()
            .is_some_and(|s| s.channels.contains_key(&voice_ch_1.id))
        {
            peer_state_rx.changed().await.unwrap();
        }
    })
    .await
    .unwrap();
    assert_eq!(
        peer.control_connection_id(),
        Some(peer_ctrl_before_grant),
        "visibility grant must resync in-place on the SAME WebSocket connection"
    );
    let mut saw_snapshot_replaced = false;
    while let Ok(ev) = peer_events.try_recv() {
        if matches!(ev, ClientEvent::SnapshotReplaced) {
            saw_snapshot_replaced = true;
        }
    }
    assert!(saw_snapshot_replaced, "peer must emit SnapshotReplaced on visibility change");

    // Verify channels list Page<T> too.
    let ch_page = peer
        .api()
        .channels()
        .list(ListChannelsQuery::default())
        .await
        .unwrap()
        .data;
    assert!(ch_page.items.iter().any(|c| c.id == voice_ch_1.id));

    // 6. Real encrypted ZVX1 UDP voice: join_voice -> PATH_CONFIRMED -> Active,
    //    media relay + debounced ActiveVoiceStreams speaker projection.
    let owner_voice = owner
        .join_voice(voice_ch_1.id, VoiceJoinOptions::new())
        .await
        .unwrap();
    let peer_voice = peer
        .join_voice(voice_ch_1.id, VoiceJoinOptions::new())
        .await
        .unwrap();
    assert!(owner_voice.is_encrypted());
    assert!(peer_voice.is_encrypted());

    let owner_active = timeout(WAIT, owner_voice.wait_until_active())
        .await
        .unwrap();
    if let Err(err) = owner_active {
        let mut drained = Vec::new();
        while let Ok(ev) = owner_events.try_recv() {
            drained.push(format!("{ev:?}"));
        }
        let server_metrics = owner.api().admin().metrics().await.ok().map(|r| r.data);
        panic!(
            "owner_voice.wait_until_active failed: {err:?}; status={:?} client_status={:?} is_current={} metrics={:?} server_metrics={server_metrics:?} events={drained:?}",
            owner_voice.status(),
            owner.voice_status(),
            owner_voice.is_current(),
            owner_voice.metrics(),
        );
    }
    timeout(WAIT, peer_voice.wait_until_active())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(owner.voice_status(), VoiceStatus::Active);
    assert_eq!(peer.voice_status(), VoiceStatus::Active);

    let mut peer_media_rx = peer_voice.subscribe_media();
    let mut peer_streams_rx = peer.active_voice_streams_rx();
    owner_voice
        .try_send_media(OutboundMedia {
            stream_type: StreamTypeId::MIC,
            media_seq: 1,
            payload: b"hello-encrypted-zvx1-v1".as_slice().into(),
        })
        .unwrap();

    let relayed = timeout(WAIT, peer_media_rx.recv()).await.unwrap().unwrap();
    assert_eq!(relayed.speaker_id, owner_id);
    assert_eq!(relayed.stream_type, StreamTypeId::MIC);
    assert_eq!(relayed.payload.as_ref(), b"hello-encrypted-zvx1-v1");

    assert!(peer.active_voice_streams().is_speaking(owner_id));
    timeout(WAIT, async {
        while !peer_streams_rx.borrow().is_speaking(owner_id) {
            peer_streams_rx.changed().await.unwrap();
        }
    })
    .await
    .unwrap();

    // 7. Seamless move_voice reuses the exact same UDP session_id without tearing down UDP!
    let old_sid = owner_voice.session_id();
    let moved_voice = owner.move_voice(voice_ch_2.id).await.unwrap();
    assert_eq!(moved_voice.session_id(), old_sid);
    assert_eq!(moved_voice.channel_id(), voice_ch_2.id);
    assert!(!owner_voice.is_current(), "stale handle must report is_current() == false");
    assert!(moved_voice.is_current());

    owner.leave_voice().await.unwrap();
    assert_eq!(owner.voice_status(), VoiceStatus::Closed);

    // 8. Owner kicks peer from voice channel -> peer stops local UDP voice with
    //    VoiceEvent::Revoked(Kicked), stays Live/signed-in, and can immediately rejoin!
    owner
        .api()
        .channels()
        .kick_member(voice_ch_1.id, peer_id)
        .await
        .unwrap();

    let mut got_voice_kicked = false;
    timeout(WAIT, async {
        while !got_voice_kicked {
            match peer_events.recv().await {
                Some(ClientEvent::Voice(VoiceEvent::Revoked {
                    channel_id,
                    reason: VoiceAuthorityReason::Kicked,
                    ..
                })) if channel_id == voice_ch_1.id => {
                    got_voice_kicked = true;
                }
                Some(ClientEvent::AuthRevoked(_)) | Some(ClientEvent::Closed(_)) => {
                    panic!("channel voice kick must not revoke auth or close WS");
                }
                Some(_) => {}
                None => break,
            }
        }
    })
    .await
    .unwrap();
    assert!(got_voice_kicked, "peer must emit VoiceEvent::Revoked(Kicked)");
    assert_eq!(peer.voice_status(), VoiceStatus::Closed);
    assert_eq!(peer.connection_status(), ConnectionStatus::Live);
    peer.api().users().me().await.unwrap();

    let rejoined_voice = peer
        .join_voice(voice_ch_1.id, VoiceJoinOptions::default())
        .await
        .unwrap();
    assert_eq!(rejoined_voice.channel_id(), voice_ch_1.id);
    timeout(WAIT, rejoined_voice.wait_until_active())
        .await
        .unwrap()
        .unwrap();
    peer.leave_voice().await.unwrap();

    peer.shutdown().await.unwrap();
    owner.shutdown().await.unwrap();
}

const ONE_BY_ONE_PNG: &[u8] = &[
    137, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 13, 73, 72, 68, 82, 0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0,
    0, 0, 144, 119, 83, 222, 0, 0, 0, 12, 73, 68, 65, 84, 120, 156, 99, 248, 207, 192, 0, 0, 3, 1,
    1, 0, 201, 254, 146, 239, 0, 0, 0, 0, 73, 69, 78, 68, 174, 66, 96, 130,
];

#[tokio::test]
#[ignore = "requires ZEPHYRVOX_INTEROP_BIN pointing to compiled CommunityServer zephyrd"]
async fn live_community_server_all_domains_avatar_and_password_revocation() {
    let bin = env::var("ZEPHYRVOX_INTEROP_BIN")
        .expect("set ZEPHYRVOX_INTEROP_BIN to compiled zephyrd path");
    let server = spawn_live_server(&bin);
    let handle = tokio::runtime::Handle::current();

    let (owner, _) = Client::new(
        ClientConfig::new(server.card.clone())
            .with_runtime(handle.clone())
            .with_device_id("interop-domains-owner-1"),
    )
    .unwrap();
    let owner_login = owner
        .activate_and_login(
            ActivateRequest::new(server.activation_code.as_str(), "owner", "OwnerPass#12345")
                .with_nickname("Owner"),
        )
        .await
        .unwrap();
    let invite = owner
        .api()
        .admin()
        .create_invite(CreateInviteRequest::default())
        .await
        .unwrap()
        .data;

    let (bob, _) = Client::new(
        ClientConfig::new(server.card.clone())
            .with_runtime(handle.clone())
            .with_device_id("interop-domains-bob"),
    )
    .unwrap();
    let bob_id = bob
        .register_and_login(
            RegisterRequest::new("bob", "BobPass#12345")
                .with_nickname("Bob")
                .with_invite(invite.code),
        )
        .await
        .unwrap()
        .user
        .id;

    // 1. /api/v1/me profile + avatar upload with streaming UploadProgress + avatar download.
    let meta = owner.probe().await.unwrap();
    let me = owner.api().users().me().await.unwrap().data;
    assert_eq!(me.user.id, owner_login.user.id);
    assert!(!me.permissions.is_empty());

    let updated_me = owner
        .api()
        .users()
        .update_me(UpdateProfileRequest {
            nickname: "Chief Owner".to_owned(),
        })
        .await
        .unwrap()
        .data;
    assert_eq!(updated_me.nickname, "Chief Owner");

    let (progress_tx, progress_rx) = watch::channel(UploadProgress::default());
    let uploaded = owner
        .api()
        .users()
        .upload_avatar(
            "avatar.png",
            "image/png",
            ONE_BY_ONE_PNG.to_vec().into(),
            Some(progress_tx),
        )
        .await
        .unwrap()
        .data;
    assert!(!uploaded.avatar.is_empty());
    let final_progress = *progress_rx.borrow();
    assert!(final_progress.sent_bytes > 0);
    assert_eq!(final_progress.sent_bytes, final_progress.total_bytes);

    let downloaded = owner
        .api()
        .users()
        .fetch_avatar(&meta.avatar_base_path, &uploaded.avatar)
        .await
        .unwrap();
    assert!(downloaded.content_type.starts_with("image/"));
    assert!(!downloaded.bytes.is_empty());

    // 2. RBAC roles (create / update / delete with &Etag), bindings (create / list Page / delete),
    //    and permission config (get / update with &Etag).
    let mod_key = RoleKey::new("interop_mod").unwrap();
    let role = owner
        .api()
        .rbac()
        .create_role(CreateRoleRequest {
            key: mod_key.clone(),
            display_name: "Interop Mod".to_owned(),
            rank: 40,
        })
        .await
        .unwrap()
        .data;
    let role_updated = owner
        .api()
        .rbac()
        .update_role(
            &role.key,
            &role.etag,
            UpdateRoleRequest {
                display_name: Some("Senior Interop Mod".to_owned()),
                rank: Some(45),
            },
        )
        .await
        .unwrap()
        .data;
    assert_eq!(role_updated.display_name, "Senior Interop Mod");

    let binding = owner
        .api()
        .rbac()
        .create_binding(CreateBindingRequest {
            user_id: bob_id,
            role_key: mod_key.clone(),
            scope: Scope::Server,
        })
        .await
        .unwrap()
        .data;
    let bindings_page = owner
        .api()
        .rbac()
        .list_bindings(ListBindingsQuery {
            user_id: Some(bob_id),
            scope: Some(Scope::Server),
            page: PageQuery::new(20, 0),
        })
        .await
        .unwrap()
        .data;
    assert!(bindings_page.items.iter().any(|b| b.id == binding.id));
    owner
        .api()
        .rbac()
        .delete_binding(binding.id)
        .await
        .unwrap();
    owner
        .api()
        .rbac()
        .delete_role(&role_updated.key, &role_updated.etag)
        .await
        .unwrap();

    let perms = owner
        .api()
        .rbac()
        .get_config(Scope::Server)
        .await
        .unwrap()
        .data;
    assert!(!perms.effective.is_empty());

    // 3. Moderation mutes (create / list Page / update / delete with &Etag).
    let future_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
        + 300_000;
    let mute = owner
        .api()
        .moderation()
        .create(CreateMuteRequest {
            scope: Scope::Server,
            user_id: bob_id,
            kind: MuteKind::Voice,
            expires_at: Some(future_ms),
            reason: Some("interop test mute".to_owned()),
        })
        .await
        .unwrap()
        .data;
    assert_eq!(mute.expires_at, Some(future_ms));
    let mut mute_query = ListMutesQuery::new(Scope::Server);
    mute_query.user_id = Some(bob_id);
    mute_query.kind = Some(MuteKind::Voice);
    let mutes_page = owner
        .api()
        .moderation()
        .list(mute_query)
        .await
        .unwrap()
        .data;
    assert!(mutes_page.items.iter().any(|m| m.id == mute.id));
    let mute_updated = owner
        .api()
        .moderation()
        .update(
            mute.id,
            &mute.etag,
            UpdateMuteRequest {
                reason: Some("updated interop mute".to_owned()),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .data;
    assert_eq!(mute_updated.reason, "updated interop mute");
    owner
        .api()
        .moderation()
        .delete(mute_updated.id, &mute_updated.etag)
        .await
        .unwrap();

    // 4. Facade change_password() tears down active session and revokes sibling live device
    //    with strongly typed AuthRevokedReason::PasswordChanged!
    let (owner_dev2, mut owner_dev2_events) = Client::new(
        ClientConfig::new(server.card.clone())
            .with_runtime(handle.clone())
            .with_device_id("interop-domains-owner-2"),
    )
    .unwrap();
    owner_dev2
        .login_with_password("owner", "OwnerPass#12345")
        .await
        .unwrap();
    owner_dev2.connect().await.unwrap();
    timeout(WAIT, owner_dev2.wait_until_live())
        .await
        .unwrap()
        .unwrap();

    owner
        .change_password(ChangePasswordRequest::new(
            "OwnerPass#12345",
            "OwnerNewPass#67890",
        ))
        .await
        .unwrap();
    assert_eq!(owner.connection_status(), ConnectionStatus::Disconnected);
    assert!(owner.snapshot().is_none());

    let mut saw_pw_changed = false;
    timeout(WAIT, async {
        while let Some(ev) = owner_dev2_events.recv().await {
            if matches!(
                ev,
                ClientEvent::AuthRevoked(AuthRevokedReason::PasswordChanged)
            ) {
                saw_pw_changed = true;
                break;
            }
        }
    })
    .await
    .unwrap();
    assert!(saw_pw_changed);

    // 5. Bob clean logout() via Client Facade.
    bob.connect().await.unwrap();
    timeout(WAIT, bob.wait_until_live()).await.unwrap().unwrap();
    bob.logout().await.unwrap();
    assert_eq!(bob.connection_status(), ConnectionStatus::Disconnected);
    assert!(bob.snapshot().is_none());

    owner_dev2.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
    owner.shutdown().await.unwrap();
}

#[tokio::test]
#[ignore = "requires ZEPHYRVOX_INTEROP_BIN pointing to compiled CommunityServer zephyrd"]
async fn live_community_server_auth_update_and_voice_attach_recovery() {
    use std::sync::{Arc, Mutex};
    use tokio::io::copy_bidirectional;
    use tokio::net::{TcpListener as AsyncTcpListener, TcpStream as AsyncTcpStream};
    use tokio::task::JoinHandle;

    let bin = env::var("ZEPHYRVOX_INTEROP_BIN")
        .expect("set ZEPHYRVOX_INTEROP_BIN to compiled zephyrd path");
    // Short 3s access token TTL forces live HTTP refresh + WS `auth.update` around ~2.25s,
    // and guarantees the server would close the WS by 3s if `auth.update` failed.
    let server = spawn_live_server_with_access_ttl(&bin, "3s");
    let handle = tokio::runtime::Handle::current();

    // Transparent TCP pass-through proxy in front of zephyrd TLS port so we can cleanly
    // sever the live WebSocket transport without modifying TLS or UDP.
    let proxy_listener = AsyncTcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = proxy_listener.local_addr().unwrap().port();
    let upstream_port = server.http_port;
    let active_relays: Arc<Mutex<Vec<JoinHandle<()>>>> = Arc::new(Mutex::new(Vec::new()));
    let relays_bg = Arc::clone(&active_relays);
    let proxy_accept_task = tokio::spawn(async move {
        while let Ok((mut inbound, _)) = proxy_listener.accept().await {
            let relays_inner = Arc::clone(&relays_bg);
            let relay = tokio::spawn(async move {
                if let Ok(mut outbound) =
                    AsyncTcpStream::connect(("127.0.0.1", upstream_port)).await
                {
                    let _ = copy_bidirectional(&mut inbound, &mut outbound).await;
                }
            });
            relays_inner.lock().unwrap().push(relay);
        }
    });

    let fp = server
        .card
        .fingerprint()
        .expect("live server card must carry TLS SPKI fingerprint");
    let proxied_card = ServerCard::parse(&format!(
        "zephyrvoxs://127.0.0.1:{proxy_port}?v=1&fp={}",
        fp.to_hex()
    ))
    .unwrap();

    let (owner, mut owner_events) = Client::new(
        ClientConfig::new(proxied_card)
            .with_runtime(handle.clone())
            .with_device_id("interop-renew-owner"),
    )
    .unwrap();
    let owner_login = owner
        .activate_and_login(
            ActivateRequest::new(server.activation_code.as_str(), "owner", "OwnerPass#12345")
                .with_nickname("Owner"),
        )
        .await
        .unwrap();
    let owner_id = owner_login.user.id;

    let invite = owner
        .api()
        .admin()
        .create_invite(CreateInviteRequest::default())
        .await
        .unwrap()
        .data;
    let voice_ch = owner
        .api()
        .channels()
        .create(CreateChannelRequest {
            group_id: None,
            name: "Long Session Voice".to_owned(),
            mode: ChannelMode::Voice,
            temporary: false,
            visibility: Visibility::Public,
            capacity: 8,
            position: 1,
            pinned: false,
        })
        .await
        .unwrap()
        .data;

    let (peer, _) = Client::new(
        ClientConfig::new(server.card.clone())
            .with_runtime(handle.clone())
            .with_device_id("interop-renew-peer"),
    )
    .unwrap();
    peer.register_and_login(
        RegisterRequest::new("bob", "BobPass#12345")
            .with_nickname("Bob")
            .with_invite(invite.code),
    )
    .await
    .unwrap();

    owner.connect().await.unwrap();
    timeout(WAIT, owner.wait_until_live()).await.unwrap().unwrap();
    peer.connect().await.unwrap();
    timeout(WAIT, peer.wait_until_live()).await.unwrap().unwrap();

    let owner_voice = owner
        .join_voice(voice_ch.id, VoiceJoinOptions::new())
        .await
        .unwrap();
    let peer_voice = peer
        .join_voice(voice_ch.id, VoiceJoinOptions::new())
        .await
        .unwrap();
    timeout(WAIT, owner_voice.wait_until_active())
        .await
        .unwrap()
        .unwrap();
    timeout(WAIT, peer_voice.wait_until_active())
        .await
        .unwrap()
        .unwrap();

    let mut peer_media_rx = peer_voice.subscribe_media();
    owner_voice
        .try_send_media(OutboundMedia {
            stream_type: StreamTypeId::MIC,
            media_seq: 1,
            payload: b"before-auth-renewal".as_slice().into(),
        })
        .unwrap();
    let pkt1 = timeout(WAIT, peer_media_rx.recv()).await.unwrap().unwrap();
    assert_eq!(pkt1.speaker_id, owner_id);
    assert_eq!(pkt1.payload.as_ref(), b"before-auth-renewal");

    // Drain initial join/connect events before measuring renewal stability.
    while owner_events.try_recv().is_ok() {}

    let ctrl_before = owner.control_connection_id().unwrap();
    let peer_ctrl_before = peer.control_connection_id().unwrap();
    let sid_before = owner_voice.session_id();

    // 1. Cross the 3s access token TTL: both clients must renew in-place via `auth.update`
    //    using `access_token` without disconnecting WS or dropping UDP voice.
    tokio::time::sleep(Duration::from_millis(3_800)).await;

    assert_eq!(
        owner.control_connection_id(),
        Some(ctrl_before),
        "owner WS must renew access token in-place without reconnecting"
    );
    assert_eq!(
        peer.control_connection_id(),
        Some(peer_ctrl_before),
        "peer WS must renew access token in-place without reconnecting"
    );
    assert_eq!(owner.voice_status(), VoiceStatus::Active);
    assert_eq!(peer.voice_status(), VoiceStatus::Active);
    assert_eq!(owner_voice.session_id(), sid_before);
    assert!(owner_voice.is_current());

    while let Ok(ev) = owner_events.try_recv() {
        assert!(
            !matches!(
                ev,
                ClientEvent::Error(_)
                    | ClientEvent::ConnectionStatusChanged(ConnectionStatus::Reconnecting)
            ),
            "unexpected reconnect/error during live in-place auth.update renewal: {ev:?}"
        );
    }

    owner_voice
        .try_send_media(OutboundMedia {
            stream_type: StreamTypeId::MIC,
            media_seq: 2,
            payload: b"after-auth-renewal".as_slice().into(),
        })
        .unwrap();
    let pkt2 = timeout(WAIT, peer_media_rx.recv()).await.unwrap().unwrap();
    assert_eq!(pkt2.speaker_id, owner_id);
    assert_eq!(pkt2.payload.as_ref(), b"after-auth-renewal");

    // 2. Sever owner's live WS TCP stream via the proxy: owner must reconnect with a new
    //    control_connection_id, send `voice.attach`, parse CommunityServer's real
    //    `{command_type, voice_session_id, channel_id, expires_at}` ACK, and keep the
    //    exact same UDP session active without dropping out of voice.
    let mut owner_state_rx = owner.state_rx();
    {
        let mut relays = active_relays.lock().unwrap();
        for relay in relays.drain(..) {
            relay.abort();
        }
    }

    timeout(WAIT, async {
        loop {
            let reattached = {
                let current_ctrl = owner.control_connection_id();
                let snap = owner_state_rx.borrow();
                let authority_attached = snap
                    .as_ref()
                    .and_then(|s| s.self_state.voice_authority.as_ref())
                    .is_some_and(|a| {
                        a.voice_session_id == sid_before
                            && a.control_connection_id().is_some()
                            && a.control_connection_id() != Some(ctrl_before)
                            && current_ctrl == a.control_connection_id()
                    });
                authority_attached && owner.connection_status() == ConnectionStatus::Live
            };
            if reattached {
                break;
            }
            owner_state_rx.changed().await.unwrap();
        }
    })
    .await
    .expect("owner must reconnect WS and reattach existing voice session via voice.attach");

    assert_ne!(owner.control_connection_id(), Some(ctrl_before));
    assert_eq!(owner.voice_status(), VoiceStatus::Active);
    assert_eq!(owner_voice.session_id(), sid_before);
    assert!(
        owner_voice.is_current(),
        "voice.attach must preserve the existing UDP voice session handle"
    );

    owner_voice
        .try_send_media(OutboundMedia {
            stream_type: StreamTypeId::MIC,
            media_seq: 3,
            payload: b"after-voice-attach".as_slice().into(),
        })
        .unwrap();
    let pkt3 = timeout(WAIT, peer_media_rx.recv()).await.unwrap().unwrap();
    assert_eq!(pkt3.speaker_id, owner_id);
    assert_eq!(pkt3.payload.as_ref(), b"after-voice-attach");

    proxy_accept_task.abort();
    for relay in active_relays.lock().unwrap().drain(..) {
        relay.abort();
    }
    peer.shutdown().await.unwrap();
    owner.shutdown().await.unwrap();
}
