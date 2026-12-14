use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use tokio::{
    net::UdpSocket,
    sync::{Notify, broadcast, mpsc, watch},
    time::{Instant, Interval, MissedTickBehavior},
};
use zephyrvox_types::{
    ActiveVoiceStreams, InboundMedia, OutboundMedia, Snowflake, StreamTypeId, VoiceStatus,
    VoiceTransportMetrics,
};
use zephyrvox_wire::UDP_MAX_PACKET_SIZE;

use crate::{DecodedS2C, PacketCodec, VoiceSessionConfig, replay::ReplayWindow};

/// Oversized receive buffer so datagrams > 1200 bytes read cleanly (avoiding
/// Windows `WSAEMSGSIZE` errors) and are dropped by length check.
const UDP_RECV_BUF_SIZE: usize = 2048;

/// Upper bound on automatic socket migrations triggered by consecutive UDP I/O errors
/// before terminating as [`VoiceStatus::Unreachable`].
const MAX_CONSECUTIVE_MIGRATIONS: u8 = 3;

pub(crate) struct WorkerChannels {
    pub(crate) outbound_rx: mpsc::Receiver<OutboundMedia>,
    pub(crate) migrate_notify: Arc<Notify>,
    pub(crate) close_rx: watch::Receiver<bool>,
    pub(crate) closed_tx: watch::Sender<bool>,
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
    socket: UdpSocket,
    channels: WorkerChannels,
) {
    let mut worker = WorkerState::new(config, socket, channels);
    worker.run().await;
    worker.ch.closed_tx.send_replace(true);
}

struct WorkerState {
    config: VoiceSessionConfig,
    socket: UdpSocket,
    codec: PacketCodec,
    ch: WorkerChannels,
    start_epoch: Instant,
    next_send_seq: u64,
    replay: ReplayWindow,
    metrics: VoiceTransportMetrics,
    metrics_dirty: bool,
    send_buf: [u8; UDP_MAX_PACKET_SIZE],
    phase_started: Instant,
    fast_ping_attempts: u8,
    consecutive_migrations: u8,
    last_ping_sent: Instant,
    last_downlink: Instant,
    path_challenge_answered: bool,
    speaker_seen: BTreeMap<(StreamTypeId, Snowflake), Instant>,
}

impl WorkerState {
    fn new(config: VoiceSessionConfig, socket: UdpSocket, ch: WorkerChannels) -> Self {
        let codec = PacketCodec::new(config.session_id, config.key.as_ref())
            .with_max_payload(config.max_payload);
        let now = Instant::now();
        Self {
            config,
            socket,
            codec,
            ch,
            start_epoch: now,
            next_send_seq: 1,
            replay: ReplayWindow::default(),
            metrics: VoiceTransportMetrics {
                status: VoiceStatus::Connecting,
                ..Default::default()
            },
            metrics_dirty: false,
            send_buf: [0_u8; UDP_MAX_PACKET_SIZE],
            phase_started: now,
            fast_ping_attempts: 0,
            consecutive_migrations: 0,
            last_ping_sent: now,
            last_downlink: now,
            path_challenge_answered: false,
            speaker_seen: BTreeMap::new(),
        }
    }

    async fn run(&mut self) {
        // Send initial PING immediately (t = 0ms).
        if self.send_ping().await.is_err() {
            // Non-fatal on initial probe; fast-ping retry & validation timeout drive recovery.
        }
        self.flush_metrics();

        let mut tick: Interval = tokio::time::interval(Duration::from_millis(100));
        tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut recv_buf = [0_u8; UDP_RECV_BUF_SIZE];

        loop {
            if *self.ch.close_rx.borrow() {
                self.graceful_close().await;
                return;
            }

            tokio::select! {
                biased;

                changed = self.ch.close_rx.changed() => {
                    if changed.is_err() || *self.ch.close_rx.borrow() {
                        self.graceful_close().await;
                        return;
                    }
                }

                _ = self.ch.migrate_notify.notified() => {
                    // Explicit external network change gets a fresh validation window & retry budget.
                    self.consecutive_migrations = 0;
                    self.phase_started = Instant::now();
                    if self.begin_migration().await.is_err() {
                        self.terminate(VoiceStatus::Unreachable);
                        return;
                    }
                }

                recv = self.socket.recv(&mut recv_buf) => {
                    match recv {
                        Ok(len) => {
                            if !self.handle_inbound(&mut recv_buf[..len]).await {
                                return;
                            }
                        }
                        Err(err) if is_oversized_udp_error(&err) => {
                            self.record_drop();
                        }
                        Err(err) if is_transient_udp_error(&err) => {}
                        Err(_) => {
                            if self.begin_migration().await.is_err() {
                                self.terminate(VoiceStatus::Unreachable);
                                return;
                            }
                        }
                    }
                }

                outbound = self.ch.outbound_rx.recv() => {
                    let Some(media) = outbound else {
                        self.graceful_close().await;
                        return;
                    };
                    if !self.handle_outbound(media).await {
                        return;
                    }
                }

                now = tick.tick() => {
                    if !self.handle_tick(now).await {
                        return;
                    }
                }
            }
        }
    }

    /// Allocates the next strictly increasing c2s transport sequence without ever reusing `u64::MAX`.
    fn alloc_seq(&mut self) -> Option<u64> {
        let seq = self.next_send_seq;
        let next = seq.checked_add(1)?;
        self.next_send_seq = next;
        Some(seq)
    }

    async fn graceful_close(&mut self) {
        if let Some(seq) = self.alloc_seq()
            && let Ok(len) = self.codec.encode_bye_into(seq, &mut self.send_buf)
            && self.socket.send(&self.send_buf[..len]).await.is_ok()
        {
            self.metrics.packets_sent = self.metrics.packets_sent.saturating_add(1);
        }
        self.terminate(VoiceStatus::Closed);
    }

    fn terminate(&mut self, terminal: VoiceStatus) {
        self.set_status(terminal);
        self.clear_streams();
    }

    /// Returns `false` when the worker has entered a terminal state and should exit.
    async fn handle_inbound(&mut self, packet: &mut [u8]) -> bool {
        if packet.is_empty() || packet.len() > UDP_MAX_PACKET_SIZE {
            self.record_drop();
            return true;
        }
        // Pre-check outer header & replay window before spending CPU on AEAD open.
        let Ok(outer_seq) = self.codec.peek_s2c_seq(packet) else {
            self.record_drop();
            return true;
        };
        if !self.replay.would_accept(outer_seq) {
            self.record_drop();
            return true;
        }

        let Ok(decoded) = self.codec.decode_s2c_in_place(packet) else {
            self.record_drop();
            return true;
        };
        // Advance anti-replay state only after AEAD authentication succeeded.
        if !self.replay.accept(outer_seq) {
            self.record_drop();
            return true;
        }

        self.last_downlink = Instant::now();
        self.metrics.packets_received = self.metrics.packets_received.saturating_add(1);
        self.metrics_dirty = true;

        match decoded {
            DecodedS2C::PathChallenge { token, .. } => {
                let Some(seq) = self.alloc_seq() else {
                    self.terminate(VoiceStatus::Closed);
                    return false;
                };
                if let Ok(n) = self
                    .codec
                    .encode_path_response_into(seq, &token, &mut self.send_buf)
                    && self.socket.send(&self.send_buf[..n]).await.is_ok()
                {
                    self.metrics.packets_sent = self.metrics.packets_sent.saturating_add(1);
                    self.path_challenge_answered = true;
                }
                if self.metrics.status == VoiceStatus::Connecting {
                    self.set_status(VoiceStatus::ValidatingPath);
                }
            }
            DecodedS2C::PathConfirmed { .. } => {
                if matches!(
                    self.metrics.status,
                    VoiceStatus::Connecting
                        | VoiceStatus::ValidatingPath
                        | VoiceStatus::Migrating
                ) {
                    self.set_status(VoiceStatus::Active);
                }
            }
            DecodedS2C::Pong { client_ts_ms, .. } => {
                let now_ms = elapsed_ms(self.start_epoch);
                if now_ms >= client_ts_ms {
                    self.metrics.rtt_ms =
                        Some((now_ms - client_ts_ms).min(u64::from(u32::MAX)) as u32);
                }
                self.flush_metrics();
            }
            DecodedS2C::Revocation { reason, .. } => {
                self.terminate(VoiceStatus::Revoked(reason));
                return false;
            }
            DecodedS2C::Media(media) => {
                // Fallback if PATH_CONFIRMED was lost after we already answered PATH_CHALLENGE.
                if self.path_challenge_answered
                    && matches!(
                        self.metrics.status,
                        VoiceStatus::ValidatingPath | VoiceStatus::Migrating
                    )
                {
                    self.set_status(VoiceStatus::Active);
                }
                self.record_speaker(media.stream_type, media.speaker_id, self.last_downlink);
                if self.ch.inbound_tx.receiver_count() > 0 {
                    let _ = self.ch.inbound_tx.send(media);
                }
            }
        }
        true
    }

    async fn handle_outbound(&mut self, media: OutboundMedia) -> bool {
        // Only transmit media once the bidirectional path is confirmed.
        if self.metrics.status != VoiceStatus::Active {
            return true;
        }
        let Some(seq) = self.alloc_seq() else {
            self.terminate(VoiceStatus::Closed);
            return false;
        };
        if let Ok(len) = self
            .codec
            .encode_media_into(seq, &media, &mut self.send_buf)
        {
            match self.socket.send(&self.send_buf[..len]).await {
                Ok(_) => {
                    self.metrics.packets_sent = self.metrics.packets_sent.saturating_add(1);
                    self.metrics_dirty = true;
                    if let Some(self_id) = self.config.self_user_id {
                        self.record_speaker(media.stream_type, self_id, Instant::now());
                    }
                }
                Err(err) if is_transient_udp_error(&err) => {}
                Err(_) => {
                    if self.begin_migration().await.is_err() {
                        self.terminate(VoiceStatus::Unreachable);
                        return false;
                    }
                }
            }
        }
        true
    }

    async fn handle_tick(&mut self, now: Instant) -> bool {
        // 1. Prune expired speakers after hangover window (safe when uptime < hangover).
        if !self.speaker_seen.is_empty()
            && let Some(cutoff) = now.checked_sub(self.config.speaker_hangover)
        {
            let before = self.speaker_seen.len();
            self.speaker_seen.retain(|_, seen| *seen >= cutoff);
            if self.speaker_seen.len() != before {
                self.publish_streams();
            }
        }

        // 2. Drive path validation retries, steady PING, and liveness migration.
        match self.metrics.status {
            VoiceStatus::Connecting | VoiceStatus::ValidatingPath | VoiceStatus::Migrating => {
                if now.duration_since(self.phase_started) >= self.config.validation_timeout {
                    self.terminate(VoiceStatus::Unreachable);
                    return false;
                }
                let retry_gap = match self.fast_ping_attempts {
                    0 => Duration::from_millis(250),
                    1 => Duration::from_millis(500),
                    _ => Duration::from_secs(1),
                };
                if now.duration_since(self.last_ping_sent) >= retry_gap {
                    self.fast_ping_attempts = self.fast_ping_attempts.saturating_add(1);
                    self.last_ping_sent = now;
                    match self.send_ping().await {
                        Ok(()) => {}
                        Err(PingFailure::SequenceExhausted) => {
                            self.terminate(VoiceStatus::Closed);
                            return false;
                        }
                        Err(PingFailure::Io(_)) => {}
                    }
                }
            }
            VoiceStatus::Active => {
                if now.duration_since(self.last_downlink) >= self.config.liveness_timeout {
                    if self.begin_migration().await.is_err() {
                        self.terminate(VoiceStatus::Unreachable);
                        return false;
                    }
                } else if now.duration_since(self.last_ping_sent) >= self.config.ping_interval {
                    self.last_ping_sent = now;
                    match self.send_ping().await {
                        Ok(()) => {}
                        Err(PingFailure::SequenceExhausted) => {
                            self.terminate(VoiceStatus::Closed);
                            return false;
                        }
                        Err(PingFailure::Io(err)) if !is_transient_udp_error(&err) => {
                            if self.begin_migration().await.is_err() {
                                self.terminate(VoiceStatus::Unreachable);
                                return false;
                            }
                        }
                        Err(PingFailure::Io(_)) => {}
                    }
                }
            }
            VoiceStatus::Revoked(_) | VoiceStatus::Unreachable | VoiceStatus::Closed => {
                return false;
            }
        }

        if self.metrics_dirty {
            self.flush_metrics();
        }
        true
    }

    async fn begin_migration(&mut self) -> Result<(), std::io::Error> {
        if self.consecutive_migrations >= MAX_CONSECUTIVE_MIGRATIONS {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotConnected,
                "UDP migration retry budget exhausted",
            ));
        }
        let fresh = bind_connected_udp(self.config.remote_addr).await?;
        self.socket = fresh;
        let now = Instant::now();
        self.consecutive_migrations = self.consecutive_migrations.saturating_add(1);
        // Only start a fresh validation window when migrating out of a live `Active` path.
        // Preserving `phase_started` during `Connecting`/`ValidatingPath`/`Migrating` guarantees
        // persistent socket errors (e.g. macOS EPERM/EHOSTUNREACH) cannot loop past `validation_timeout`.
        if self.metrics.status == VoiceStatus::Active {
            self.phase_started = now;
        }
        self.fast_ping_attempts = 0;
        self.last_ping_sent = now;
        self.path_challenge_answered = false;
        self.set_status(VoiceStatus::Migrating);
        let _ = self.send_ping().await;
        self.flush_metrics();
        Ok(())
    }

    async fn send_ping(&mut self) -> Result<(), PingFailure> {
        let seq = self.alloc_seq().ok_or(PingFailure::SequenceExhausted)?;
        let ts_ms = elapsed_ms(self.start_epoch);
        if let Ok(len) = self.codec.encode_ping_into(seq, ts_ms, &mut self.send_buf) {
            self.socket
                .send(&self.send_buf[..len])
                .await
                .map_err(PingFailure::Io)?;
            self.metrics.packets_sent = self.metrics.packets_sent.saturating_add(1);
            self.metrics_dirty = true;
        }
        Ok(())
    }

    fn record_drop(&mut self) {
        self.metrics.packets_dropped = self.metrics.packets_dropped.saturating_add(1);
        self.metrics_dirty = true;
    }

    fn set_status(&mut self, status: VoiceStatus) {
        if status == VoiceStatus::Active {
            self.consecutive_migrations = 0;
        }
        self.metrics.status = status;
        let _ = self.ch.status_tx.send_if_modified(|current| {
            if *current == status {
                false
            } else {
                *current = status;
                true
            }
        });
        self.flush_metrics();
    }

    fn flush_metrics(&mut self) {
        self.metrics_dirty = false;
        self.ch.metrics_tx.send_replace(self.metrics);
    }

    fn record_speaker(&mut self, stream_type: StreamTypeId, speaker_id: Snowflake, now: Instant) {
        if self
            .speaker_seen
            .insert((stream_type, speaker_id), now)
            .is_none()
        {
            self.publish_streams();
        }
    }

    fn publish_streams(&self) {
        let mut next = ActiveVoiceStreams::default();
        for &(stream_type, speaker_id) in self.speaker_seen.keys() {
            next.by_stream
                .entry(stream_type)
                .or_insert_with(BTreeSet::new)
                .insert(speaker_id);
        }
        let _ = self.ch.active_streams_tx.send_if_modified(|current| {
            if *current == next {
                false
            } else {
                *current = next;
                true
            }
        });
    }

    fn clear_streams(&mut self) {
        self.speaker_seen.clear();
        let _ = self.ch.active_streams_tx.send_if_modified(|current| {
            if current.is_empty() {
                false
            } else {
                *current = ActiveVoiceStreams::default();
                true
            }
        });
    }
}

enum PingFailure {
    SequenceExhausted,
    Io(std::io::Error),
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

fn is_oversized_udp_error(err: &std::io::Error) -> bool {
    #[cfg(windows)]
    {
        // WSAEMSGSIZE (10040): datagram larger than receive buffer.
        if err.raw_os_error() == Some(10040) {
            return true;
        }
    }
    #[cfg(not(windows))]
    {
        let _ = err;
    }
    false
}

#[cfg(test)]
mod migration_budget_tests {
    use super::*;
    use zephyrvox_types::VoiceSessionId;

    #[tokio::test]
    async fn consecutive_error_migrations_are_bounded_and_preserve_initial_phase_start() {
        let sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let remote = sink.local_addr().unwrap();
        let socket = bind_connected_udp(remote).await.unwrap();
        let sid = VoiceSessionId::parse_hex("cccccccccccccccccccccccccccccccc").unwrap();
        let cfg = VoiceSessionConfig::new(remote, sid, Snowflake::new(1).unwrap(), None, 0);
        let (_outbound_tx, outbound_rx) = mpsc::channel(4);
        let (_close_tx, close_rx) = watch::channel(false);
        let (closed_tx, _closed_rx) = watch::channel(false);
        let (inbound_tx, _) = broadcast::channel(4);
        let (status_tx, _status_rx) = watch::channel(VoiceStatus::Connecting);
        let (metrics_tx, _metrics_rx) = watch::channel(VoiceTransportMetrics::default());
        let (active_streams_tx, _active_streams_rx) = watch::channel(ActiveVoiceStreams::default());
        let ch = WorkerChannels {
            outbound_rx,
            migrate_notify: Arc::new(Notify::new()),
            close_rx,
            closed_tx,
            inbound_tx,
            status_tx,
            metrics_tx,
            active_streams_tx,
        };
        let mut state = WorkerState::new(cfg, socket, ch);
        let initial_phase_started = state.phase_started;
        tokio::time::sleep(Duration::from_millis(15)).await;

        for _ in 0..MAX_CONSECUTIVE_MIGRATIONS {
            state
                .begin_migration()
                .await
                .expect("migration within retry budget should succeed");
            assert_eq!(
                state.phase_started, initial_phase_started,
                "migration while not Active must not reset validation_timeout deadline"
            );
        }
        assert!(
            state.begin_migration().await.is_err(),
            "exceeding MAX_CONSECUTIVE_MIGRATIONS must fail and terminate as Unreachable"
        );

        // Reaching Active resets the consecutive migration budget and allows a fresh Active -> Migrating window.
        state.set_status(VoiceStatus::Active);
        assert_eq!(state.consecutive_migrations, 0);
        state
            .begin_migration()
            .await
            .expect("Active -> Migrating must succeed with reset budget");
        assert!(state.phase_started > initial_phase_started);
    }
}
