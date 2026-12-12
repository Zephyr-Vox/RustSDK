use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};

use tokio::{
    net::UdpSocket,
    sync::{broadcast, mpsc, oneshot, watch},
    time::{Instant, Interval, MissedTickBehavior},
};
use zephyrvox_types::{
    ActiveVoiceStreams, InboundMedia, OutboundMedia, Snowflake, StreamTypeId, VoiceStatus,
    VoiceTransportMetrics,
};
use zephyrvox_wire::UDP_MAX_PACKET_SIZE;

use crate::{DecodedS2C, PacketCodec, VoiceSessionConfig, replay::ReplayWindow};

pub(crate) enum WorkerControl {
    /// Gracefully send BYE and stop the worker.
    Close(Option<oneshot::Sender<()>>),
    /// Force immediate path rebind/migration (e.g., OS network change).
    Migrate,
}

pub(crate) struct WorkerChannels {
    pub(crate) outbound_rx: mpsc::Receiver<OutboundMedia>,
    pub(crate) control_rx: mpsc::Receiver<WorkerControl>,
    pub(crate) inbound_tx: broadcast::Sender<InboundMedia>,
    pub(crate) status_tx: watch::Sender<VoiceStatus>,
    pub(crate) metrics_tx: watch::Sender<VoiceTransportMetrics>,
    pub(crate) active_streams_tx: watch::Sender<ActiveVoiceStreams>,
}

/// Runs the single-owner UDP voice transport worker.
///
/// All socket I/O, sequence allocation, path validation, in-worker socket
/// migration, anti-replay tracking, and debounced speaker projection stay on
/// this single task — zero mutexes and strictly monotonic c2s nonces across
/// network migrations.
pub(crate) async fn run_worker(
    config: VoiceSessionConfig,
    mut socket: UdpSocket,
    mut ch: WorkerChannels,
) {
    let codec = PacketCodec::new(config.session_id, config.key.as_ref())
        .with_max_payload(config.max_payload);

    let start_epoch = Instant::now();
    let mut next_send_seq: u64 = 1;
    let mut replay = ReplayWindow::default();
    let mut metrics = VoiceTransportMetrics {
        status: VoiceStatus::Connecting,
        ..Default::default()
    };
    let mut send_buf = [0_u8; UDP_MAX_PACKET_SIZE];
    let mut recv_buf = [0_u8; UDP_MAX_PACKET_SIZE + 1];

    // Validation phase tracking (Connecting / ValidatingPath / Migrating).
    let mut phase_started = Instant::now();
    let mut fast_ping_attempts: u8 = 0;
    let mut last_downlink = Instant::now();

    // Debounced speaker tracking: (StreamTypeId, Snowflake) -> last seen Instant.
    let mut speaker_seen: BTreeMap<(StreamTypeId, Snowflake), Instant> = BTreeMap::new();
    let mut published_streams = ActiveVoiceStreams::default();

    // Send initial PING immediately (t = 0ms).
    if let Err(err) = send_ping(
        &socket,
        &codec,
        &mut next_send_seq,
        elapsed_ms(start_epoch),
        &mut send_buf,
        &mut metrics,
    )
    .await
    {
        let _ = err;
    }
    publish_metrics(&ch, metrics);

    let mut tick: Interval = tokio::time::interval(Duration::from_millis(100));
    tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut last_ping_sent = Instant::now();

    loop {
        tokio::select! {
            biased;

            ctrl = ch.control_rx.recv() => {
                match ctrl {
                    Some(WorkerControl::Close(_)) | None => {
                        // Best-effort graceful BYE control datagram.
                        if let Ok(len) = codec.encode_bye_into(next_send_seq, &mut send_buf) {
                            let _ = socket.send(&send_buf[..len]).await;
                            metrics.packets_sent = metrics.packets_sent.saturating_add(1);
                        }
                        set_status(&ch, &mut metrics, VoiceStatus::Closed);
                        clear_streams(&ch, &mut speaker_seen, &mut published_streams);
                        if let Some(WorkerControl::Close(Some(tx))) = ctrl {
                            let _ = tx.send(());
                        }
                        return;
                    }
                    Some(WorkerControl::Migrate) => {
                        if begin_migration(
                            &config,
                            &mut socket,
                            &codec,
                            &mut next_send_seq,
                            start_epoch,
                            &mut send_buf,
                            &mut metrics,
                            &ch,
                            &mut phase_started,
                            &mut fast_ping_attempts,
                            &mut last_ping_sent,
                        ).await.is_err() {
                            set_status(&ch, &mut metrics, VoiceStatus::Unreachable);
                            clear_streams(&ch, &mut speaker_seen, &mut published_streams);
                            return;
                        }
                    }
                }
            }

            recv = socket.recv(&mut recv_buf) => {
                let len = match recv {
                    Ok(n) => n,
                    Err(err) => {
                        if is_transient_udp_error(&err) {
                            continue;
                        }
                        // Network interface / route error -> attempt in-worker rebind migration!
                        if begin_migration(
                            &config,
                            &mut socket,
                            &codec,
                            &mut next_send_seq,
                            start_epoch,
                            &mut send_buf,
                            &mut metrics,
                            &ch,
                            &mut phase_started,
                            &mut fast_ping_attempts,
                            &mut last_ping_sent,
                        ).await.is_err() {
                            set_status(&ch, &mut metrics, VoiceStatus::Unreachable);
                            clear_streams(&ch, &mut speaker_seen, &mut published_streams);
                            return;
                        }
                        continue;
                    }
                };
                if len == 0 || len > UDP_MAX_PACKET_SIZE {
                    metrics.packets_dropped = metrics.packets_dropped.saturating_add(1);
                    continue;
                }

                let decoded = match codec.decode_s2c_in_place(&mut recv_buf[..len]) {
                    Ok(d) => d,
                    Err(_) => {
                        metrics.packets_dropped = metrics.packets_dropped.saturating_add(1);
                        continue;
                    }
                };
                let seq = match &decoded {
                    DecodedS2C::Pong { transport_seq, .. }
                    | DecodedS2C::PathChallenge { transport_seq, .. }
                    | DecodedS2C::Revocation { transport_seq, .. }
                    | DecodedS2C::PathConfirmed { transport_seq } => *transport_seq,
                    DecodedS2C::Media(m) => m.transport_seq,
                };
                if !replay.accept(seq) {
                    metrics.packets_dropped = metrics.packets_dropped.saturating_add(1);
                    continue;
                }

                last_downlink = Instant::now();
                metrics.packets_received = metrics.packets_received.saturating_add(1);

                match decoded {
                    DecodedS2C::PathChallenge { token, .. } => {
                        if let Ok(n) = codec.encode_path_response_into(next_send_seq, &token, &mut send_buf) {
                            next_send_seq = next_send_seq.saturating_add(1);
                            if socket.send(&send_buf[..n]).await.is_ok() {
                                metrics.packets_sent = metrics.packets_sent.saturating_add(1);
                            }
                        }
                        if metrics.status == VoiceStatus::Connecting {
                            set_status(&ch, &mut metrics, VoiceStatus::ValidatingPath);
                        }
                    }
                    DecodedS2C::PathConfirmed { .. } => {
                        if matches!(
                            metrics.status,
                            VoiceStatus::Connecting | VoiceStatus::ValidatingPath | VoiceStatus::Migrating
                        ) {
                            set_status(&ch, &mut metrics, VoiceStatus::Active);
                        }
                    }
                    DecodedS2C::Pong { client_ts_ms, .. } => {
                        let now_ms = elapsed_ms(start_epoch);
                        if now_ms >= client_ts_ms {
                            metrics.rtt_ms = Some((now_ms - client_ts_ms).min(u64::from(u32::MAX)) as u32);
                        }
                        if matches!(
                            metrics.status,
                            VoiceStatus::ValidatingPath | VoiceStatus::Migrating
                        ) {
                            set_status(&ch, &mut metrics, VoiceStatus::Active);
                        } else {
                            publish_metrics(&ch, metrics);
                        }
                    }
                    DecodedS2C::Revocation { reason, .. } => {
                        set_status(&ch, &mut metrics, VoiceStatus::Revoked(reason));
                        clear_streams(&ch, &mut speaker_seen, &mut published_streams);
                        return;
                    }
                    DecodedS2C::Media(media) => {
                        if matches!(
                            metrics.status,
                            VoiceStatus::ValidatingPath | VoiceStatus::Migrating
                        ) {
                            set_status(&ch, &mut metrics, VoiceStatus::Active);
                        }
                        record_speaker(
                            media.stream_type,
                            media.speaker_id,
                            last_downlink,
                            &mut speaker_seen,
                            &mut published_streams,
                            &ch,
                        );
                        if ch.inbound_tx.receiver_count() > 0 {
                            let _ = ch.inbound_tx.send(media);
                        }
                    }
                }
            }

            outbound = ch.outbound_rx.recv() => {
                let Some(media) = outbound else {
                    // All session handles dropped; shut down cleanly.
                    if let Ok(len) = codec.encode_bye_into(next_send_seq, &mut send_buf) {
                        let _ = socket.send(&send_buf[..len]).await;
                    }
                    set_status(&ch, &mut metrics, VoiceStatus::Closed);
                    clear_streams(&ch, &mut speaker_seen, &mut published_streams);
                    return;
                };
                // Only transmit media once the bidirectional path is validated.
                if metrics.status != VoiceStatus::Active {
                    continue;
                }
                if let Ok(len) = codec.encode_media_into(next_send_seq, &media, &mut send_buf) {
                    next_send_seq = next_send_seq.saturating_add(1);
                    match socket.send(&send_buf[..len]).await {
                        Ok(_) => {
                            metrics.packets_sent = metrics.packets_sent.saturating_add(1);
                            if let Some(self_id) = config.self_user_id {
                                record_speaker(
                                    media.stream_type,
                                    self_id,
                                    Instant::now(),
                                    &mut speaker_seen,
                                    &mut published_streams,
                                    &ch,
                                );
                            }
                        }
                        Err(err) if is_transient_udp_error(&err) => {}
                        Err(_) => {
                            if begin_migration(
                                &config,
                                &mut socket,
                                &codec,
                                &mut next_send_seq,
                                start_epoch,
                                &mut send_buf,
                                &mut metrics,
                                &ch,
                                &mut phase_started,
                                &mut fast_ping_attempts,
                                &mut last_ping_sent,
                            ).await.is_err() {
                                set_status(&ch, &mut metrics, VoiceStatus::Unreachable);
                                clear_streams(&ch, &mut speaker_seen, &mut published_streams);
                                return;
                            }
                        }
                    }
                }
            }

            now = tick.tick() => {
                // 1. Prune expired speakers after hangover window.
                if !speaker_seen.is_empty() {
                    let cutoff = now.checked_sub(config.speaker_hangover).unwrap_or(now);
                    let before_len = speaker_seen.len();
                    speaker_seen.retain(|_, seen| *seen >= cutoff);
                    if speaker_seen.len() != before_len {
                        publish_streams(&ch, &speaker_seen, &mut published_streams);
                    }
                }

                // 2. Drive path validation retries, steady PING, and liveness migration.
                match metrics.status {
                    VoiceStatus::Connecting | VoiceStatus::ValidatingPath | VoiceStatus::Migrating => {
                        if now.duration_since(phase_started) >= config.validation_timeout {
                            set_status(&ch, &mut metrics, VoiceStatus::Unreachable);
                            clear_streams(&ch, &mut speaker_seen, &mut published_streams);
                            return;
                        }
                        let retry_gap = match fast_ping_attempts {
                            0 => Duration::from_millis(250),
                            1 => Duration::from_millis(500),
                            _ => Duration::from_secs(1),
                        };
                        if now.duration_since(last_ping_sent) >= retry_gap {
                            fast_ping_attempts = fast_ping_attempts.saturating_add(1);
                            last_ping_sent = now;
                            let _ = send_ping(
                                &socket,
                                &codec,
                                &mut next_send_seq,
                                elapsed_ms(start_epoch),
                                &mut send_buf,
                                &mut metrics,
                            ).await;
                            publish_metrics(&ch, metrics);
                        }
                    }
                    VoiceStatus::Active => {
                        if now.duration_since(last_downlink) >= config.liveness_timeout {
                            if begin_migration(
                                &config,
                                &mut socket,
                                &codec,
                                &mut next_send_seq,
                                start_epoch,
                                &mut send_buf,
                                &mut metrics,
                                &ch,
                                &mut phase_started,
                                &mut fast_ping_attempts,
                                &mut last_ping_sent,
                            ).await.is_err() {
                                set_status(&ch, &mut metrics, VoiceStatus::Unreachable);
                                clear_streams(&ch, &mut speaker_seen, &mut published_streams);
                                return;
                            }
                        } else if now.duration_since(last_ping_sent) >= config.ping_interval {
                            last_ping_sent = now;
                            let _ = send_ping(
                                &socket,
                                &codec,
                                &mut next_send_seq,
                                elapsed_ms(start_epoch),
                                &mut send_buf,
                                &mut metrics,
                            ).await;
                            publish_metrics(&ch, metrics);
                        }
                    }
                    VoiceStatus::Revoked(_) | VoiceStatus::Unreachable | VoiceStatus::Closed => {
                        return;
                    }
                }
            }
        }
    }
}

pub(crate) async fn bind_connected_udp(remote: SocketAddr) -> Result<UdpSocket, std::io::Error> {
    let bind_addr = match remote.ip() {
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };
    let socket = UdpSocket::bind(bind_addr).await?;
    socket.connect(remote).await?;
    Ok(socket)
}

#[allow(clippy::too_many_arguments)]
async fn begin_migration(
    config: &VoiceSessionConfig,
    socket: &mut UdpSocket,
    codec: &PacketCodec,
    next_send_seq: &mut u64,
    start_epoch: Instant,
    send_buf: &mut [u8; UDP_MAX_PACKET_SIZE],
    metrics: &mut VoiceTransportMetrics,
    ch: &WorkerChannels,
    phase_started: &mut Instant,
    fast_ping_attempts: &mut u8,
    last_ping_sent: &mut Instant,
) -> Result<(), std::io::Error> {
    let fresh = bind_connected_udp(config.remote_addr).await?;
    *socket = fresh;
    *phase_started = Instant::now();
    *fast_ping_attempts = 0;
    *last_ping_sent = *phase_started;
    set_status(ch, metrics, VoiceStatus::Migrating);
    let _ = send_ping(
        socket,
        codec,
        next_send_seq,
        elapsed_ms(start_epoch),
        send_buf,
        metrics,
    )
    .await;
    publish_metrics(ch, *metrics);
    Ok(())
}

async fn send_ping(
    socket: &UdpSocket,
    codec: &PacketCodec,
    next_send_seq: &mut u64,
    ts_ms: u64,
    buf: &mut [u8; UDP_MAX_PACKET_SIZE],
    metrics: &mut VoiceTransportMetrics,
) -> Result<(), std::io::Error> {
    if let Ok(len) = codec.encode_ping_into(*next_send_seq, ts_ms, buf) {
        *next_send_seq = next_send_seq.saturating_add(1);
        socket.send(&buf[..len]).await?;
        metrics.packets_sent = metrics.packets_sent.saturating_add(1);
    }
    Ok(())
}

fn set_status(ch: &WorkerChannels, metrics: &mut VoiceTransportMetrics, status: VoiceStatus) {
    metrics.status = status;
    let _ = ch.status_tx.send_if_modified(|current| {
        if *current == status {
            false
        } else {
            *current = status;
            true
        }
    });
    publish_metrics(ch, *metrics);
}

fn publish_metrics(ch: &WorkerChannels, metrics: VoiceTransportMetrics) {
    ch.metrics_tx.send_replace(metrics);
}

fn record_speaker(
    stream_type: StreamTypeId,
    speaker_id: Snowflake,
    now: Instant,
    speaker_seen: &mut BTreeMap<(StreamTypeId, Snowflake), Instant>,
    published: &mut ActiveVoiceStreams,
    ch: &WorkerChannels,
) {
    let is_new = speaker_seen.insert((stream_type, speaker_id), now).is_none();
    if is_new {
        publish_streams(ch, speaker_seen, published);
    }
}

fn publish_streams(
    ch: &WorkerChannels,
    speaker_seen: &BTreeMap<(StreamTypeId, Snowflake), Instant>,
    published: &mut ActiveVoiceStreams,
) {
    let mut next = ActiveVoiceStreams::default();
    for &(stream_type, speaker_id) in speaker_seen.keys() {
        next.by_stream
            .entry(stream_type)
            .or_insert_with(BTreeSet::new)
            .insert(speaker_id);
    }
    if *published != next {
        *published = next.clone();
        ch.active_streams_tx.send_replace(next);
    }
}

fn clear_streams(
    ch: &WorkerChannels,
    speaker_seen: &mut BTreeMap<(StreamTypeId, Snowflake), Instant>,
    published: &mut ActiveVoiceStreams,
) {
    if !speaker_seen.is_empty() || !published.is_empty() {
        speaker_seen.clear();
        *published = ActiveVoiceStreams::default();
        ch.active_streams_tx
            .send_replace(ActiveVoiceStreams::default());
    }
}

fn elapsed_ms(epoch: Instant) -> u64 {
    epoch.elapsed().as_millis().min(u128::from(u64::MAX)) as u64
}

fn is_transient_udp_error(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::WouldBlock
            | std::io::ErrorKind::Interrupted
            | std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::ConnectionReset
    )
}
