//! Runs a two-client Protocol v1 interoperability check against a live CommunityServer.

use std::{env, error::Error, io, str::FromStr, sync::Arc, time::Duration};

use tokio::sync::watch;
use zephyrvox_sdk::{
    ChannelMode, Client, ClientConfig, ClientEvent, ClientState, CreateChannelRequest, EventStream,
    OutboundMedia, Presence, PresenceStatus, RegisterRequest, ServerCard, Snowflake, Visibility,
    VoiceJoinOptions,
};

const WAIT_TIMEOUT: Duration = Duration::from_secs(5);
const MEDIA_PAYLOAD: &[u8] = b"rust-sdk-real-server-interop";

/// Connects two clients to CommunityServer and verifies discovery, auth,
/// realtime state sync, WS voice signaling, UDP path confirmation, audio relay,
/// active speaker indicators, and clean teardown.
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn Error>> {
    let card = ServerCard::parse(&required("ZEPHYRVOX_SERVER_CARD")?)?;
    let owner_username = required("ZEPHYRVOX_USERNAME")?;
    let owner_password = required("ZEPHYRVOX_PASSWORD")?;
    let peer_username = required("ZEPHYRVOX_PEER_USERNAME")?;
    let peer_password = required("ZEPHYRVOX_PEER_PASSWORD")?;

    let handle = tokio::runtime::Handle::current();
    let (owner, mut owner_events) = Client::new(
        ClientConfig::new(card.clone())
            .with_device_id("rust-sdk-interop-owner")
            .with_runtime(handle.clone()),
    )?;
    let (peer, mut peer_events) = Client::new(
        ClientConfig::new(card)
            .with_device_id("rust-sdk-interop-peer")
            .with_runtime(handle),
    )?;

    let result = run_interoperability(
        &owner,
        &mut owner_events,
        &peer,
        &mut peer_events,
        owner_username,
        owner_password,
        peer_username,
        peer_password,
    )
    .await;

    let peer_shutdown = peer.shutdown().await;
    let owner_shutdown = owner.shutdown().await;
    result?;
    peer_shutdown?;
    owner_shutdown?;
    println!("interoperability check passed");
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_interoperability(
    owner: &Client,
    owner_events: &mut EventStream,
    peer: &Client,
    peer_events: &mut EventStream,
    owner_username: String,
    owner_password: String,
    peer_username: String,
    peer_password: String,
) -> Result<(), Box<dyn Error>> {
    let owner_metadata = owner.probe().await?;
    let peer_metadata = peer.probe().await?;
    if owner_metadata.protocol_version != peer_metadata.protocol_version {
        return Err(io::Error::other("clients received different protocol versions").into());
    }
    let codec = owner_metadata
        .voice
        .codecs
        .first()
        .ok_or_else(|| io::Error::other("server advertised no voice codec"))?;
    let stream_type = owner_metadata
        .voice
        .stream_types
        .first()
        .map(|stream| stream.id)
        .ok_or_else(|| io::Error::other("server advertised no voice stream type"))?;
    println!(
        "metadata protocol={} codec={} {}Hz/{}ch stream={} voice={}:{}",
        owner_metadata.protocol_version,
        codec.name,
        codec.clock_rate,
        codec.channels,
        stream_type.get(),
        owner_metadata.voice.endpoint.host,
        owner_metadata.voice.endpoint.port
    );

    let owner_login = owner
        .login_with_password(owner_username, owner_password)
        .await?;
    if env::var("ZEPHYRVOX_REGISTER_PEER").is_ok_and(|value| value == "1") {
        owner
            .register(
                RegisterRequest::new(peer_username.clone(), peer_password.clone())
                    .with_nickname("Rust SDK Interop Peer"),
            )
            .await?;
        println!("registered peer account {peer_username}");
    }
    peer.login_with_password(peer_username, peer_password)
        .await?;

    let channel_id = match env::var("ZEPHYRVOX_CHANNEL_ID") {
        Ok(value) => Snowflake::from_str(&value)?,
        Err(_) => {
            owner
                .api()
                .channels()
                .create(CreateChannelRequest {
                    group_id: None,
                    name: "rust-sdk-interop".to_owned(),
                    mode: ChannelMode::Voice,
                    temporary: true,
                    visibility: Visibility::Public,
                    capacity: 8,
                    position: 0,
                    pinned: false,
                })
                .await?
                .data
                .id
        }
    };
    println!("using voice channel {channel_id}");

    owner.connect().await?;
    peer.connect().await?;
    owner.wait_until_live().await?;
    peer.wait_until_live().await?;
    println!(
        "both control connections are live owner={:?} peer={:?}",
        owner.connection_status(),
        peer.connection_status()
    );

    let peer_state = peer.state_rx();
    owner.set_presence(Presence::dnd()).await?;
    wait_for_user_presence(peer_state, owner_login.user.id, PresenceStatus::Dnd).await?;
    println!("presence.set propagated to the peer state projection");

    let owner_voice = owner
        .join_voice(channel_id, VoiceJoinOptions::new())
        .await?;
    let peer_voice = peer.join_voice(channel_id, VoiceJoinOptions::new()).await?;
    if owner_voice.max_payload() != peer_voice.max_payload()
        || owner_voice.is_encrypted() != peer_voice.is_encrypted()
    {
        return Err(io::Error::other("voice negotiations disagree").into());
    }
    tokio::time::timeout(WAIT_TIMEOUT, owner_voice.wait_until_active()).await??;
    tokio::time::timeout(WAIT_TIMEOUT, peer_voice.wait_until_active()).await??;
    println!(
        "voice path confirmed encrypted={} max_payload={}",
        owner_voice.is_encrypted(),
        owner_voice.max_payload()
    );

    let mut peer_media_rx = peer_voice.subscribe_media();
    owner_voice
        .send_media(OutboundMedia {
            stream_type,
            media_seq: 1,
            payload: MEDIA_PAYLOAD.into(),
        })
        .await?;
    let received = tokio::time::timeout(WAIT_TIMEOUT, peer_media_rx.recv()).await??;
    if received.speaker_id != owner_login.user.id {
        return Err(io::Error::other("forwarded frame has the wrong speaker").into());
    }
    if received.stream_type != stream_type || received.payload.as_ref() != MEDIA_PAYLOAD {
        return Err(io::Error::other("forwarded frame payload or stream type changed").into());
    }
    println!(
        "media forwarded speaker={} stream={} bytes={} media_seq={} transport_seq={}",
        received.speaker_id,
        received.stream_type.get(),
        received.payload.len(),
        received.media_seq,
        received.transport_seq
    );

    print_diagnostics("owner", owner_events);
    print_diagnostics("peer", peer_events);

    peer.leave_voice().await?;
    owner.leave_voice().await?;
    Ok(())
}

async fn wait_for_user_presence(
    mut state: watch::Receiver<Option<Arc<ClientState>>>,
    user_id: Snowflake,
    expected_status: PresenceStatus,
) -> Result<(), Box<dyn Error>> {
    tokio::time::timeout(WAIT_TIMEOUT, async {
        loop {
            if let Some(snap) = state.borrow().as_ref()
                && snap
                    .users
                    .get(&user_id)
                    .is_some_and(|u| u.presence.status == expected_status)
            {
                return Ok::<(), watch::error::RecvError>(());
            }
            state.changed().await?;
        }
    })
    .await??;
    Ok(())
}

fn required(name: &str) -> Result<String, io::Error> {
    env::var(name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, format!("missing {name}")))
}

fn print_diagnostics(label: &str, events: &mut EventStream) {
    while let Ok(event) = events.try_recv() {
        if let ClientEvent::Error(err) = event {
            println!("{label} facade diagnostic: {err}");
        }
    }
}
