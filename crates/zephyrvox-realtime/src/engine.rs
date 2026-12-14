use std::{
    collections::HashMap,
    sync::{Arc, RwLock},
    time::Duration,
};

use tokio::{
    sync::{Notify, mpsc, oneshot, watch},
    task::JoinHandle,
    time::{Instant, sleep, timeout},
};
use zephyrvox_types::{
    AccessToken, AuthRevokedReason, ConnectionStatus, ControlConnectionId, ErrorCode, Presence,
    Snowflake, StateEvent, StateSnapshot, VoiceSessionId, VoiceStats,
};
use zephyrvox_wire::{ServerCard, WsCloseCode};

use crate::{
    CloseReason, RealtimeConfig, RealtimeError, RealtimeProvider, StateStore, WebSocketConnector,
    WebSocketMessage, WebSocketSession,
    frame::{
        InboundFrame, decode_inbound_frame, encode_auth_update, encode_presence_set,
        encode_sync_hello, encode_voice_attach, encode_voice_join, encode_voice_leave,
        encode_voice_state_set, parse_auth_update_ack,
    },
};

const MAX_CONSECUTIVE_AUTH_RETRIES: u8 = 2;
const RECONNECT_PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// Events emitted by the realtime WebSocket engine to the SDK facade or direct callers.
#[derive(Debug, Clone)]
pub enum RealtimeEvent {
    /// Control connection lifecycle status changed.
    StatusChanged(ConnectionStatus),
    /// Server accepted the connection and assigned a `control_connection_id`.
    Ready {
        /// Assigned 128-bit control connection ID.
        control_connection_id: ControlConnectionId,
    },
    /// Synchronization completed and the stream is now `Live`.
    Live {
        /// Active 128-bit control connection ID.
        control_connection_id: ControlConnectionId,
        /// `true` if this was a live in-place resync on the *same* already-established
        /// WebSocket connection (no reconnect occurred, so `voice.attach` is unnecessary).
        is_resync: bool,
    },
    /// Full HTTP replacement snapshot was applied into [`StateStore`].
    SnapshotReplaced,
    /// One strongly typed ordered [`StateEvent`] was applied.
    State(StateEvent),
    /// Periodic voice transport telemetry frame.
    VoiceStats(VoiceStats),
    /// Connection dropped temporarily (or cleanly).
    Disconnected {
        /// WebSocket close status code if received.
        code: Option<WsCloseCode>,
        /// Close reason description.
        reason: String,
        /// Whether the supervisor will automatically reconnect.
        will_reconnect: bool,
    },
    /// Server explicitly revoked credentials (`auth.revoked`).
    AuthRevoked(AuthRevokedReason),
    /// Engine stopped permanently (or disconnected cleanly).
    Closed(CloseReason),
}

pub(crate) enum WsCommand {
    PresenceSet(Presence),
    VoiceJoin {
        channel_id: Snowflake,
        force_new: bool,
        self_muted: Option<bool>,
        self_deafened: Option<bool>,
    },
    VoiceAttach {
        voice_session_id: VoiceSessionId,
    },
    VoiceLeave {
        voice_session_id: Option<VoiceSessionId>,
    },
    VoiceStateSet {
        self_muted: bool,
        self_deafened: bool,
    },
}

impl WsCommand {
    fn encode(&self, req_id: &str) -> String {
        match self {
            Self::PresenceSet(presence) => encode_presence_set(req_id, presence),
            Self::VoiceJoin {
                channel_id,
                force_new,
                self_muted,
                self_deafened,
            } => encode_voice_join(req_id, *channel_id, *force_new, *self_muted, *self_deafened),
            Self::VoiceAttach { voice_session_id } => {
                encode_voice_attach(req_id, *voice_session_id)
            }
            Self::VoiceLeave { voice_session_id } => encode_voice_leave(req_id, *voice_session_id),
            Self::VoiceStateSet {
                self_muted,
                self_deafened,
            } => encode_voice_state_set(req_id, *self_muted, *self_deafened),
        }
    }
}

pub(crate) enum EngineCommand {
    SendCommand {
        command: WsCommand,
        reply: oneshot::Sender<Result<serde_json::Value, RealtimeError>>,
    },
    Disconnect {
        shutdown: bool,
        ack: Option<oneshot::Sender<()>>,
    },
}

pub(crate) struct SharedEngineState {
    pub(crate) status_tx: watch::Sender<ConnectionStatus>,
    pub(crate) control_id: RwLock<Option<ControlConnectionId>>,
    pub(crate) last_terminal: RwLock<Option<CloseReason>>,
    pub(crate) reconnect_notify: Notify,
}

impl SharedEngineState {
    pub(crate) fn set_status(&self, status: ConnectionStatus) -> bool {
        self.status_tx.send_if_modified(|cur| {
            if *cur == status {
                false
            } else {
                *cur = status;
                true
            }
        })
    }

    pub(crate) fn set_control_id(&self, id: Option<ControlConnectionId>) {
        *self.control_id.write().unwrap_or_else(|e| e.into_inner()) = id;
    }

    pub(crate) fn set_terminal(&self, reason: CloseReason) {
        *self
            .last_terminal
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Some(reason);
    }
}

enum SessionExit {
    CleanDisconnect(Option<oneshot::Sender<()>>),
    Shutdown(Option<oneshot::Sender<()>>),
    Reconnect {
        code: Option<WsCloseCode>,
        reason: String,
        refresh_token_gen: Option<u64>,
        retry_after: Option<Duration>,
    },
    Terminal(CloseReason),
}

enum StopSignal {
    Continue,
    Stop(ConnectionStatus, CloseReason, Option<oneshot::Sender<()>>),
}

pub(crate) struct SupervisorArgs {
    pub(crate) card: ServerCard,
    pub(crate) config: RealtimeConfig,
    pub(crate) connector: Arc<dyn WebSocketConnector>,
    pub(crate) provider: Arc<dyn RealtimeProvider>,
    pub(crate) state_store: StateStore,
    pub(crate) shared: Arc<SharedEngineState>,
    pub(crate) cmd_rx: mpsc::Receiver<EngineCommand>,
    pub(crate) event_tx: mpsc::Sender<RealtimeEvent>,
}

/// Top-level reconnect supervisor entry point.
pub(crate) async fn run_supervisor(args: SupervisorArgs) {
    let mut supervisor = Supervisor {
        card: args.card,
        config: args.config,
        connector: args.connector,
        provider: args.provider,
        state_store: args.state_store,
        shared: args.shared,
        cmd_rx: args.cmd_rx,
        event_tx: args.event_tx,
        attempt: 0,
        last_control_id: None,
        force_refresh_gen: None,
        consecutive_auth_retries: 0,
        ever_sent_initial_presence: false,
    };
    supervisor.run().await;
}

struct Supervisor {
    card: ServerCard,
    config: RealtimeConfig,
    connector: Arc<dyn WebSocketConnector>,
    provider: Arc<dyn RealtimeProvider>,
    state_store: StateStore,
    shared: Arc<SharedEngineState>,
    cmd_rx: mpsc::Receiver<EngineCommand>,
    event_tx: mpsc::Sender<RealtimeEvent>,
    attempt: u32,
    last_control_id: Option<ControlConnectionId>,
    force_refresh_gen: Option<u64>,
    consecutive_auth_retries: u8,
    ever_sent_initial_presence: bool,
}

impl Supervisor {
    async fn run(&mut self) {
        loop {
            if let StopSignal::Stop(status, reason, ack) = self.drain_commands_non_live() {
                self.finish(status, reason, ack);
                return;
            }

            let dial_status = if self.attempt == 0 {
                ConnectionStatus::Connecting
            } else {
                ConnectionStatus::Reconnecting
            };
            self.emit_status(dial_status);

            // 1. Obtain or refresh access token while staying responsive to disconnect/shutdown.
            let (token, token_gen) = match self.acquire_token().await {
                TokenAcquire::Ready(tok, gen_id) => (tok, gen_id),
                TokenAcquire::RetryLater { retry_after } => {
                    if !self.sleep_or_interrupt(retry_after).await {
                        return;
                    }
                    continue;
                }
                TokenAcquire::Stop(status, reason, ack) => {
                    self.finish(status, reason, ack);
                    return;
                }
            };

            // 2. Dial WS with ?replaces=<last_control_connection_id> when reconnecting.
            let url = match self.card.ws_url(&self.config.ws_path, self.last_control_id) {
                Ok(u) => u,
                Err(err) => {
                    self.finish(
                        ConnectionStatus::Closed,
                        CloseReason::ProtocolError(err.to_string()),
                        None,
                    );
                    return;
                }
            };

            let dial_res = tokio::select! {
                biased;
                cmd = self.cmd_rx.recv() => {
                    if let StopSignal::Stop(status, reason, ack) = handle_non_live_command(cmd) {
                        self.finish(status, reason, ack);
                        return;
                    }
                    continue;
                }
                res = self.connector.connect(url, &token) => res,
            };

            let mut session = match dial_res {
                Ok(s) => s,
                Err(err) => {
                    if let Some(reason) = classify_terminal_error(&err) {
                        if let CloseReason::AuthRevoked(rev) = &reason {
                            self.emit_event(RealtimeEvent::AuthRevoked(rev.clone()));
                        }
                        self.finish(ConnectionStatus::Closed, reason, None);
                        return;
                    }
                    if let RealtimeError::UpgradeRejected {
                        status,
                        code,
                        retry_after,
                        ..
                    } = &err
                    {
                        if matches!(code, Some(ErrorCode::AuthTokenExpired)) || *status == 401 {
                            if self.consecutive_auth_retries < MAX_CONSECUTIVE_AUTH_RETRIES {
                                let immediate = self.consecutive_auth_retries == 0;
                                self.consecutive_auth_retries += 1;
                                self.force_refresh_gen = Some(token_gen);
                                if immediate || self.sleep_or_interrupt(*retry_after).await {
                                    continue;
                                }
                                return;
                            }
                            self.finish(
                                ConnectionStatus::Closed,
                                CloseReason::AuthExpired(code.clone()),
                                None,
                            );
                            return;
                        }
                        if !self.sleep_or_interrupt(*retry_after).await {
                            return;
                        }
                        continue;
                    }
                    if !self.sleep_or_interrupt(None).await {
                        return;
                    }
                    continue;
                }
            };

            // 3. Run active socket session until disconnect or terminal condition.
            let exit = {
                let mut runner = SessionRunner::new(self, session.as_mut(), token_gen);
                runner.run().await
            };
            self.shared.set_control_id(None);

            match exit {
                SessionExit::CleanDisconnect(ack) => {
                    self.finish(
                        ConnectionStatus::Disconnected,
                        CloseReason::ClientDisconnected,
                        ack,
                    );
                    return;
                }
                SessionExit::Shutdown(ack) => {
                    self.finish(ConnectionStatus::Closed, CloseReason::Shutdown, ack);
                    return;
                }
                SessionExit::Terminal(reason) => {
                    self.finish(ConnectionStatus::Closed, reason, None);
                    return;
                }
                SessionExit::Reconnect {
                    code,
                    reason,
                    refresh_token_gen,
                    retry_after,
                } => {
                    let will_reconnect = self
                        .config
                        .reconnect_policy
                        .max_attempts
                        .is_none_or(|max| self.attempt < max);
                    self.emit_event(RealtimeEvent::Disconnected {
                        code,
                        reason,
                        will_reconnect,
                    });

                    if let Some(failed_gen) = refresh_token_gen {
                        if self.consecutive_auth_retries >= MAX_CONSECUTIVE_AUTH_RETRIES {
                            self.finish(
                                ConnectionStatus::Closed,
                                CloseReason::AuthExpired(Some(ErrorCode::AuthTokenExpired)),
                                None,
                            );
                            return;
                        }
                        let immediate = self.consecutive_auth_retries == 0;
                        self.consecutive_auth_retries += 1;
                        self.force_refresh_gen = Some(failed_gen);
                        if immediate {
                            continue;
                        }
                    }

                    if !self.sleep_or_interrupt(retry_after).await {
                        return;
                    }
                }
            }
        }
    }

    async fn acquire_token(&mut self) -> TokenAcquire {
        if let Some(failed_gen) = self.force_refresh_gen.take() {
            let res = tokio::select! {
                biased;
                cmd = self.cmd_rx.recv() => {
                    return match handle_non_live_command(cmd) {
                        StopSignal::Stop(s, r, ack) => TokenAcquire::Stop(s, r, ack),
                        StopSignal::Continue => {
                            self.force_refresh_gen = Some(failed_gen);
                            TokenAcquire::RetryLater { retry_after: Some(Duration::ZERO) }
                        }
                    };
                }
                r = self.provider.refresh_access(failed_gen) => r,
            };
            match res {
                Ok((tok, new_gen)) => TokenAcquire::Ready(tok, new_gen),
                Err(err) => {
                    if let Some(reason) = classify_terminal_error(&err) {
                        if let CloseReason::AuthRevoked(rev) = &reason {
                            self.emit_event(RealtimeEvent::AuthRevoked(rev.clone()));
                        }
                        TokenAcquire::Stop(ConnectionStatus::Closed, reason, None)
                    } else {
                        self.force_refresh_gen = Some(failed_gen);
                        TokenAcquire::RetryLater {
                            retry_after: extract_retry_after(&err),
                        }
                    }
                }
            }
        } else {
            let res = tokio::select! {
                biased;
                cmd = self.cmd_rx.recv() => {
                    return match handle_non_live_command(cmd) {
                        StopSignal::Stop(s, r, ack) => TokenAcquire::Stop(s, r, ack),
                        StopSignal::Continue => {
                            TokenAcquire::RetryLater { retry_after: Some(Duration::ZERO) }
                        }
                    };
                }
                r = self.provider.access_token() => r,
            };
            match res {
                Ok((tok, gen_id)) => TokenAcquire::Ready(tok, gen_id),
                Err(err) => {
                    let reason = classify_terminal_error(&err)
                        .unwrap_or_else(|| CloseReason::ProtocolError(err.to_string()));
                    TokenAcquire::Stop(ConnectionStatus::Closed, reason, None)
                }
            }
        }
    }

    fn drain_commands_non_live(&mut self) -> StopSignal {
        loop {
            match self.cmd_rx.try_recv() {
                Ok(cmd) => {
                    if let StopSignal::Stop(s, r, ack) = handle_non_live_command(Some(cmd)) {
                        return StopSignal::Stop(s, r, ack);
                    }
                }
                Err(mpsc::error::TryRecvError::Empty) => return StopSignal::Continue,
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    return StopSignal::Stop(
                        ConnectionStatus::Disconnected,
                        CloseReason::ClientDisconnected,
                        None,
                    );
                }
            }
        }
    }

    async fn sleep_or_interrupt(&mut self, retry_after: Option<Duration>) -> bool {
        self.attempt = self.attempt.saturating_add(1);
        if let Some(max) = self.config.reconnect_policy.max_attempts
            && self.attempt > max
        {
            self.finish(
                ConnectionStatus::Closed,
                CloseReason::ReconnectExhausted,
                None,
            );
            return false;
        }
        self.emit_status(ConnectionStatus::Reconnecting);
        let delay = self
            .config
            .reconnect_policy
            .delay_for(self.attempt, retry_after);
        let sleeper = sleep(delay);
        tokio::pin!(sleeper);

        loop {
            tokio::select! {
                biased;
                cmd = self.cmd_rx.recv() => {
                    if let StopSignal::Stop(status, reason, ack) = handle_non_live_command(cmd) {
                        self.finish(status, reason, ack);
                        return false;
                    }
                }
                _ = self.shared.reconnect_notify.notified() => return true,
                _ = &mut sleeper => return true,
            }
        }
    }

    fn emit_status(&self, status: ConnectionStatus) {
        if self.shared.set_status(status) {
            self.emit_event(RealtimeEvent::StatusChanged(status));
        }
    }

    /// Non-blocking event emission: never stalls Ping/Pong, command replies, or `disconnect()`.
    fn emit_event(&self, event: RealtimeEvent) {
        let _ = self.event_tx.try_send(event);
    }

    /// Atomically publishes terminal reason BEFORE terminal status (so `wait_until_live`
    /// never observes `Closed` with `last_terminal == None`) and replies to `ack` immediately.
    fn finish(
        &self,
        status: ConnectionStatus,
        reason: CloseReason,
        ack: Option<oneshot::Sender<()>>,
    ) {
        self.shared.set_control_id(None);
        self.shared.set_terminal(reason.clone());
        self.emit_status(status);
        self.emit_event(RealtimeEvent::Closed(reason));
        if let Some(ack) = ack {
            let _ = ack.send(());
        }
    }
}

enum TokenAcquire {
    Ready(AccessToken, u64),
    RetryLater { retry_after: Option<Duration> },
    Stop(ConnectionStatus, CloseReason, Option<oneshot::Sender<()>>),
}

struct PendingCommand {
    reply: oneshot::Sender<Result<serde_json::Value, RealtimeError>>,
    deadline: Instant,
}

struct SessionRunner<'a> {
    sup: &'a mut Supervisor,
    session: &'a mut dyn WebSocketSession,
    active_token_gen: u64,
    ready_control_id: Option<ControlConnectionId>,
    is_live: bool,
    reached_live_once: bool,
    current_sync_id: u64,
    pending_cmds: HashMap<String, PendingCommand>,
    auth_revoked_reason: Option<AuthRevokedReason>,
    snapshot_task: Option<JoinHandle<Result<StateSnapshot, RealtimeError>>>,
    renewal_task: Option<JoinHandle<Result<(AccessToken, u64), RealtimeError>>>,
    renewal_deadline: Option<Instant>,
    pending_auth_update: Option<(String, Instant)>,
    last_peer_activity: Instant,
    last_ping_sent: Instant,
    probe_pong_deadline: Option<Instant>,
}

impl<'a> SessionRunner<'a> {
    fn new(
        sup: &'a mut Supervisor,
        session: &'a mut dyn WebSocketSession,
        active_token_gen: u64,
    ) -> Self {
        let now = Instant::now();
        Self {
            sup,
            session,
            active_token_gen,
            ready_control_id: None,
            is_live: false,
            reached_live_once: false,
            current_sync_id: 0,
            pending_cmds: HashMap::new(),
            auth_revoked_reason: None,
            snapshot_task: None,
            renewal_task: None,
            renewal_deadline: None,
            pending_auth_update: None,
            last_peer_activity: now,
            last_ping_sent: now,
            probe_pong_deadline: None,
        }
    }

    async fn run(&mut self) -> SessionExit {
        // Consume any stale permit stored by an earlier reconnect_now() before session start.
        {
            let mut drain = std::pin::pin!(self.sup.shared.reconnect_notify.notified());
            let _ = drain.as_mut().enable();
        }

        let mut tick = tokio::time::interval(Duration::from_millis(500));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        let exit = loop {
            tokio::select! {
                biased;

                // 1. Background HTTP snapshot fetch finished -> replace StateStore and send sync.hello!
                snap_res = async {
                    self.snapshot_task.as_mut().expect("guarded").await
                }, if self.snapshot_task.is_some() => {
                    self.snapshot_task = None;
                    if let Some(exit) = self.handle_snapshot_result(snap_res).await {
                        break exit;
                    }
                }

                // 2. Background token refresh finished -> send WS auth.update!
                renew_res = async {
                    self.renewal_task.as_mut().expect("guarded").await
                }, if self.renewal_task.is_some() => {
                    self.renewal_task = None;
                    if let Some(exit) = self.handle_renewal_result(renew_res).await {
                        break exit;
                    }
                }

                // 3. Caller command or disconnect/shutdown.
                cmd = self.sup.cmd_rx.recv() => {
                    if let Some(exit) = self.handle_command(cmd).await {
                        break exit;
                    }
                }

                // 4. Wakeup via reconnect_now() while connected -> send probe Ping with 5s Pong deadline!
                _ = self.sup.shared.reconnect_notify.notified() => {
                    let now = Instant::now();
                    self.last_ping_sent = now;
                    self.probe_pong_deadline = Some(now + RECONNECT_PROBE_TIMEOUT);
                    if let Err(err) = self.send_ws(WebSocketMessage::Ping(b"probe".to_vec())).await {
                        break SessionExit::Reconnect {
                            code: None,
                            reason: format!("reconnect probe failed: {err}"),
                            refresh_token_gen: None,
                            retry_after: None,
                        };
                    }
                }

                // 5. Inbound WebSocket message from server.
                msg = self.session.next_message() => {
                    if let Some(exit) = self.handle_inbound(msg).await {
                        break exit;
                    }
                }

                // 6. Periodic watchdog: command/auth timeouts, liveness, Ping, token renewal.
                now = tick.tick() => {
                    if let Some(exit) = self.handle_tick(now).await {
                        break exit;
                    }
                }
            }
        };

        // Abort any dangling background tasks and fail all in-flight commands cleanly.
        if let Some(handle) = self.snapshot_task.take() {
            handle.abort();
        }
        if let Some(handle) = self.renewal_task.take() {
            handle.abort();
        }
        for (_, pending) in self.pending_cmds.drain() {
            let _ = pending.reply.send(Err(RealtimeError::Disconnected {
                code: None,
                reason: "connection closed before command acknowledged".to_owned(),
            }));
        }
        exit
    }

    async fn send_ws(&mut self, msg: WebSocketMessage) -> Result<(), RealtimeError> {
        timeout(self.sup.config.write_timeout, self.session.send(msg))
            .await
            .map_err(|_| RealtimeError::Timeout("WebSocket frame write timed out".to_owned()))?
    }

    async fn close_ws_bounded(&mut self, reason: &str) {
        let cap = self.sup.config.write_timeout.min(Duration::from_secs(2));
        let _ = timeout(
            cap,
            self.session
                .close(WsCloseCode::Normal.as_u16(), reason.to_owned()),
        )
        .await;
    }

    fn take_cold_start_presence(&mut self) -> Option<&Presence> {
        if !self.sup.ever_sent_initial_presence && self.sup.config.initial_presence.is_some() {
            self.sup.ever_sent_initial_presence = true;
            self.sup.config.initial_presence.as_ref()
        } else {
            None
        }
    }

    async fn handle_snapshot_result(
        &mut self,
        snap_res: Result<Result<StateSnapshot, RealtimeError>, tokio::task::JoinError>,
    ) -> Option<SessionExit> {
        match snap_res {
            Ok(Ok(snapshot)) => {
                let cursor = snapshot.cursor.clone();
                self.sup.state_store.replace(snapshot);
                self.sup.emit_event(RealtimeEvent::SnapshotReplaced);
                self.current_sync_id += 1;
                let init_presence = if self.current_sync_id == 1 {
                    self.take_cold_start_presence().cloned()
                } else {
                    None
                };
                let hello =
                    encode_sync_hello(self.current_sync_id, &cursor, init_presence.as_ref());
                if let Err(err) = self.send_ws(WebSocketMessage::Text(hello)).await {
                    return Some(SessionExit::Reconnect {
                        code: None,
                        reason: err.to_string(),
                        refresh_token_gen: None,
                        retry_after: None,
                    });
                }
                None
            }
            Ok(Err(err)) => {
                if let Some(reason) = classify_terminal_error(&err) {
                    if let CloseReason::AuthRevoked(rev) = &reason {
                        self.sup.emit_event(RealtimeEvent::AuthRevoked(rev.clone()));
                    }
                    return Some(SessionExit::Terminal(reason));
                }
                Some(SessionExit::Reconnect {
                    code: None,
                    reason: format!("snapshot fetch failed: {err}"),
                    refresh_token_gen: None,
                    retry_after: extract_retry_after(&err),
                })
            }
            Err(join_err) => Some(SessionExit::Reconnect {
                code: None,
                reason: format!("snapshot task panicked: {join_err}"),
                refresh_token_gen: None,
                retry_after: None,
            }),
        }
    }

    async fn handle_renewal_result(
        &mut self,
        renew_res: Result<Result<(AccessToken, u64), RealtimeError>, tokio::task::JoinError>,
    ) -> Option<SessionExit> {
        match renew_res {
            Ok(Ok((fresh_token, new_gen))) => {
                self.active_token_gen = new_gen;
                let req_id = generate_request_id();
                let deadline = Instant::now() + self.sup.config.command_timeout;
                self.pending_auth_update = Some((req_id.clone(), deadline));
                let frame = encode_auth_update(&req_id, fresh_token.as_str());
                if let Err(err) = self.send_ws(WebSocketMessage::Text(frame)).await {
                    return Some(SessionExit::Reconnect {
                        code: None,
                        reason: err.to_string(),
                        refresh_token_gen: None,
                        retry_after: None,
                    });
                }
                None
            }
            Ok(Err(err)) => {
                if let Some(reason) = classify_terminal_error(&err) {
                    if let CloseReason::AuthRevoked(rev) = &reason {
                        self.sup.emit_event(RealtimeEvent::AuthRevoked(rev.clone()));
                    }
                    return Some(SessionExit::Terminal(reason));
                }
                // Transient refresh failure: retry after 5s while socket is still alive.
                self.renewal_deadline = Some(Instant::now() + Duration::from_secs(5));
                None
            }
            Err(_) => {
                self.renewal_deadline = Some(Instant::now() + Duration::from_secs(5));
                None
            }
        }
    }

    async fn handle_command(&mut self, cmd: Option<EngineCommand>) -> Option<SessionExit> {
        match cmd {
            None => {
                self.close_ws_bounded("client closed").await;
                Some(SessionExit::CleanDisconnect(None))
            }
            Some(EngineCommand::Disconnect { shutdown, ack }) => {
                let reason = if shutdown {
                    "shutdown"
                } else {
                    "client disconnect"
                };
                self.close_ws_bounded(reason).await;
                Some(if shutdown {
                    SessionExit::Shutdown(ack)
                } else {
                    SessionExit::CleanDisconnect(ack)
                })
            }
            Some(EngineCommand::SendCommand { command, reply }) => {
                if !self.is_live {
                    let _ = reply.send(Err(RealtimeError::Disconnected {
                        code: None,
                        reason: "connection is not live".to_owned(),
                    }));
                    return None;
                }
                let req_id = generate_request_id();
                let text = command.encode(&req_id);
                if let Err(err) = self.send_ws(WebSocketMessage::Text(text)).await {
                    let _ = reply.send(Err(RealtimeError::Transport(err.to_string())));
                    return Some(SessionExit::Reconnect {
                        code: None,
                        reason: err.to_string(),
                        refresh_token_gen: None,
                        retry_after: None,
                    });
                }
                self.pending_cmds.insert(
                    req_id,
                    PendingCommand {
                        reply,
                        deadline: Instant::now() + self.sup.config.command_timeout,
                    },
                );
                None
            }
        }
    }

    async fn handle_inbound(
        &mut self,
        msg: Result<Option<WebSocketMessage>, RealtimeError>,
    ) -> Option<SessionExit> {
        let msg = match msg {
            Ok(Some(m)) => m,
            Ok(None) => {
                if let Some(reason) = self.auth_revoked_reason.take() {
                    return Some(SessionExit::Terminal(CloseReason::AuthRevoked(reason)));
                }
                return Some(SessionExit::Reconnect {
                    code: None,
                    reason: "websocket EOF".to_owned(),
                    refresh_token_gen: None,
                    retry_after: None,
                });
            }
            Err(err) => {
                if let Some(reason) = self.auth_revoked_reason.take() {
                    return Some(SessionExit::Terminal(CloseReason::AuthRevoked(reason)));
                }
                return Some(SessionExit::Reconnect {
                    code: None,
                    reason: err.to_string(),
                    refresh_token_gen: None,
                    retry_after: None,
                });
            }
        };
        self.last_peer_activity = Instant::now();
        self.probe_pong_deadline = None;

        match msg {
            WebSocketMessage::Ping(payload) => {
                if let Err(err) = self.send_ws(WebSocketMessage::Pong(payload)).await {
                    return Some(SessionExit::Reconnect {
                        code: None,
                        reason: err.to_string(),
                        refresh_token_gen: None,
                        retry_after: None,
                    });
                }
                None
            }
            WebSocketMessage::Pong(_) => None,
            WebSocketMessage::Close(frame) => {
                let (code, reason) = match frame {
                    Some((c, r)) => (Some(WsCloseCode::from_u16(c)), r),
                    None => (None, "closed without frame".to_owned()),
                };
                if let Some(rev) = self.auth_revoked_reason.take() {
                    return Some(SessionExit::Terminal(CloseReason::AuthRevoked(rev)));
                }
                match code {
                    Some(WsCloseCode::Normal) => {
                        Some(SessionExit::Terminal(CloseReason::ServerClosed(reason)))
                    }
                    Some(WsCloseCode::AuthRevoked) => {
                        let rev = AuthRevokedReason::parse(&reason);
                        self.sup.emit_event(RealtimeEvent::AuthRevoked(rev.clone()));
                        Some(SessionExit::Terminal(CloseReason::AuthRevoked(rev)))
                    }
                    Some(WsCloseCode::TokenExpired) => Some(SessionExit::Reconnect {
                        code,
                        reason,
                        refresh_token_gen: Some(self.active_token_gen),
                        retry_after: None,
                    }),
                    Some(WsCloseCode::Replaced) => {
                        Some(SessionExit::Terminal(CloseReason::Replaced))
                    }
                    Some(WsCloseCode::SessionLimitExceeded) => {
                        Some(SessionExit::Terminal(CloseReason::SessionLimitExceeded))
                    }
                    Some(WsCloseCode::ProtocolError) => {
                        Some(SessionExit::Terminal(CloseReason::ProtocolError(reason)))
                    }
                    Some(other) if !other.is_reconnectable() => {
                        Some(SessionExit::Terminal(CloseReason::ProtocolError(format!(
                            "non-reconnectable close {}: {reason}",
                            other.as_u16()
                        ))))
                    }
                    _ => Some(SessionExit::Reconnect {
                        code,
                        reason,
                        refresh_token_gen: None,
                        retry_after: None,
                    }),
                }
            }
            WebSocketMessage::Text(text) => self.handle_text_frame(&text).await,
        }
    }

    async fn handle_text_frame(&mut self, text: &str) -> Option<SessionExit> {
        let frame = match decode_inbound_frame(text) {
            Ok(f) => f,
            Err(err) => {
                return Some(SessionExit::Terminal(CloseReason::ProtocolError(format!(
                    "malformed server WS frame: {err}"
                ))));
            }
        };

        match frame {
            InboundFrame::ConnectionReady {
                control_connection_id,
                access_expires_in_ms,
            } => {
                if let Some(prev) = self.snapshot_task.take() {
                    prev.abort();
                }
                self.sup.consecutive_auth_retries = 0;
                self.ready_control_id = Some(control_connection_id);
                self.sup.last_control_id = Some(control_connection_id);
                self.sup.shared.set_control_id(Some(control_connection_id));
                self.renewal_deadline = Some(compute_renewal_deadline(access_expires_in_ms));
                self.is_live = false;
                self.sup.emit_status(ConnectionStatus::Syncing);
                self.sup.emit_event(RealtimeEvent::Ready {
                    control_connection_id,
                });

                if let Some(cursor) = self.sup.state_store.cursor() {
                    self.current_sync_id = 1;
                    let init_presence = self.take_cold_start_presence().cloned();
                    let hello =
                        encode_sync_hello(self.current_sync_id, &cursor, init_presence.as_ref());
                    if let Err(err) = self.send_ws(WebSocketMessage::Text(hello)).await {
                        return Some(SessionExit::Reconnect {
                            code: None,
                            reason: err.to_string(),
                            refresh_token_gen: None,
                            retry_after: None,
                        });
                    }
                } else {
                    let p = Arc::clone(&self.sup.provider);
                    self.snapshot_task =
                        Some(tokio::spawn(async move { p.fetch_snapshot().await }));
                }
                None
            }
            InboundFrame::SyncReplay { sync_id, events } => {
                if self.snapshot_task.is_some() || sync_id != self.current_sync_id {
                    return None;
                }
                for ev in events {
                    if self.sup.state_store.apply_event(&ev) {
                        self.sup.emit_event(RealtimeEvent::State(ev));
                    }
                }
                None
            }
            InboundFrame::SyncComplete {
                sync_id,
                cursor,
                stream_epoch,
                geid,
                state_version,
            } => {
                if self.snapshot_task.is_some() || sync_id != self.current_sync_id {
                    return None;
                }
                self.sup.state_store.advance_sync_complete(
                    cursor,
                    stream_epoch,
                    geid,
                    state_version,
                );
                let is_resync = self.reached_live_once;
                self.is_live = true;
                self.reached_live_once = true;
                self.sup.attempt = 0;
                self.sup.emit_status(ConnectionStatus::Live);
                if let Some(cid) = self.ready_control_id {
                    self.sup.emit_event(RealtimeEvent::Live {
                        control_connection_id: cid,
                        is_resync,
                    });
                }
                None
            }
            InboundFrame::SyncRequired {
                sync_id,
                reason,
                jitter_ms,
            } => {
                if sync_id != 0 && sync_id < self.current_sync_id {
                    return None;
                }
                if let Some(prev) = self.snapshot_task.take() {
                    prev.abort();
                }
                self.is_live = false;
                self.sup.emit_status(ConnectionStatus::Syncing);
                let p = Arc::clone(&self.sup.provider);
                let is_epoch_changed = reason == "epoch_changed";
                self.snapshot_task = Some(tokio::spawn(async move {
                    if jitter_ms > 0 {
                        sleep(Duration::from_millis(jitter_ms)).await;
                    }
                    if is_epoch_changed {
                        p.on_epoch_changed().await;
                    }
                    p.fetch_snapshot().await
                }));
                None
            }
            InboundFrame::StateEvent(ev) => {
                // Drop live events while a snapshot resync is underway; they will be
                // reflected cleanly in the incoming snapshot/replay.
                if self.is_live && self.sup.state_store.apply_event(&ev) {
                    self.sup.emit_event(RealtimeEvent::State(ev));
                }
                None
            }
            InboundFrame::CommandOk {
                request_id,
                command_type,
                data,
            } => {
                let matches_auth = self
                    .pending_auth_update
                    .as_ref()
                    .is_some_and(|(id, _)| id == &request_id)
                    || command_type == "auth.update";
                if matches_auth {
                    self.pending_auth_update = None;
                    match parse_auth_update_ack(data) {
                        Ok(ack) => {
                            self.renewal_deadline =
                                Some(compute_renewal_deadline(ack.access_expires_in_ms));
                        }
                        Err(_) => {
                            // Never stall renewal on unexpected ack payload.
                            self.renewal_deadline = Some(Instant::now() + Duration::from_secs(30));
                        }
                    }
                    return None;
                }
                if let Some(pending) = self.pending_cmds.remove(&request_id) {
                    let _ = pending.reply.send(Ok(data));
                }
                None
            }
            InboundFrame::CommandError { request_id, error } => {
                let matches_auth = self
                    .pending_auth_update
                    .as_ref()
                    .is_some_and(|(id, _)| id == &request_id);
                if matches_auth {
                    self.pending_auth_update = None;
                    if error.retryable {
                        self.renewal_deadline = Some(Instant::now() + Duration::from_secs(2));
                        return None;
                    }
                    return Some(SessionExit::Reconnect {
                        code: Some(WsCloseCode::TokenExpired),
                        reason: error.message,
                        refresh_token_gen: Some(self.active_token_gen),
                        retry_after: None,
                    });
                }
                if let Some(pending) = self.pending_cmds.remove(&request_id) {
                    let _ = pending.reply.send(Err(RealtimeError::Command(error)));
                }
                None
            }
            InboundFrame::AuthRevoked { reason } => {
                self.auth_revoked_reason = Some(reason.clone());
                self.sup.emit_event(RealtimeEvent::AuthRevoked(reason));
                None
            }
            InboundFrame::VoiceStats(stats) => {
                self.sup.emit_event(RealtimeEvent::VoiceStats(stats));
                None
            }
            InboundFrame::Unknown => None,
        }
    }

    async fn handle_tick(&mut self, now: Instant) -> Option<SessionExit> {
        // 1. Expire timed-out pending WS commands with explicit Timeout errors.
        let expired_keys: Vec<String> = self
            .pending_cmds
            .iter()
            .filter(|(_, p)| now >= p.deadline)
            .map(|(k, _)| k.clone())
            .collect();
        for key in expired_keys {
            if let Some(pending) = self.pending_cmds.remove(&key) {
                let _ = pending.reply.send(Err(RealtimeError::Timeout(
                    "WebSocket command timed out".to_owned(),
                )));
            }
        }

        // 2. Expire lost auth.update ack so proactive renewal never stalls permanently.
        if let Some((_, deadline)) = &self.pending_auth_update
            && now >= *deadline
        {
            self.pending_auth_update = None;
            self.renewal_deadline = Some(now + Duration::from_secs(5));
        }

        // 3. Fast fail-over if an explicit reconnect_now() Ping probe got no reply within 5s.
        if let Some(probe_deadline) = self.probe_pong_deadline
            && now >= probe_deadline
        {
            return Some(SessionExit::Reconnect {
                code: None,
                reason: "WebSocket reconnect probe timed out".to_owned(),
                refresh_token_gen: None,
                retry_after: None,
            });
        }

        // 4. Standard liveness watchdog -> tear down dead half-open socket and reconnect.
        if now.duration_since(self.last_peer_activity) >= self.sup.config.liveness_timeout {
            return Some(SessionExit::Reconnect {
                code: None,
                reason: "WebSocket liveness timeout".to_owned(),
                refresh_token_gen: None,
                retry_after: None,
            });
        }

        // 5. Proactive client-initiated Ping.
        if now.duration_since(self.last_ping_sent) >= self.sup.config.client_ping_interval {
            self.last_ping_sent = now;
            if let Err(err) = self.send_ws(WebSocketMessage::Ping(Vec::new())).await {
                return Some(SessionExit::Reconnect {
                    code: None,
                    reason: err.to_string(),
                    refresh_token_gen: None,
                    retry_after: None,
                });
            }
        }

        // 6. Proactive access token lease renewal via monotonic clock.
        if self.renewal_task.is_none()
            && self.pending_auth_update.is_none()
            && let Some(deadline) = self.renewal_deadline
            && now >= deadline
        {
            self.renewal_deadline = None;
            let p = Arc::clone(&self.sup.provider);
            let current_gen = self.active_token_gen;
            self.renewal_task = Some(tokio::spawn(
                async move { p.refresh_access(current_gen).await },
            ));
        }

        None
    }
}

fn handle_non_live_command(cmd: Option<EngineCommand>) -> StopSignal {
    match cmd {
        None => StopSignal::Stop(
            ConnectionStatus::Disconnected,
            CloseReason::ClientDisconnected,
            None,
        ),
        Some(EngineCommand::Disconnect { shutdown, ack }) => {
            let (status, reason) = if shutdown {
                (ConnectionStatus::Closed, CloseReason::Shutdown)
            } else {
                (
                    ConnectionStatus::Disconnected,
                    CloseReason::ClientDisconnected,
                )
            };
            StopSignal::Stop(status, reason, ack)
        }
        Some(EngineCommand::SendCommand { reply, .. }) => {
            let _ = reply.send(Err(RealtimeError::Disconnected {
                code: None,
                reason: "connection is not live".to_owned(),
            }));
            StopSignal::Continue
        }
    }
}

/// Unified terminal error classifier shared across dial, snapshot, and token renewal paths.
fn classify_terminal_error(err: &RealtimeError) -> Option<CloseReason> {
    match err {
        RealtimeError::AuthRequired => Some(CloseReason::AuthExpired(None)),
        RealtimeError::AuthExpired(code) => Some(CloseReason::AuthExpired(code.clone())),
        RealtimeError::AuthRevoked(reason) => Some(CloseReason::AuthRevoked(reason.clone())),
        RealtimeError::TlsPinMismatch { expected, actual } => Some(CloseReason::TlsPinMismatch {
            expected: *expected,
            actual: *actual,
        }),
        RealtimeError::TlsInvalidCertificate => Some(CloseReason::TlsInvalidCertificate),
        RealtimeError::UpgradeRejected { status, code, .. }
        | RealtimeError::HttpApi { status, code, .. } => {
            if matches!(code, Some(ErrorCode::AuthAccountBanned)) {
                return Some(CloseReason::AuthRevoked(AuthRevokedReason::Banned));
            }
            if *status == 403 {
                return Some(CloseReason::AuthExpired(code.clone()));
            }
            None
        }
        _ => None,
    }
}

fn extract_retry_after(err: &RealtimeError) -> Option<Duration> {
    match err {
        RealtimeError::UpgradeRejected { retry_after, .. }
        | RealtimeError::HttpApi { retry_after, .. } => *retry_after,
        _ => None,
    }
}

fn compute_renewal_deadline(access_expires_in_ms: i64) -> Instant {
    let ttl_ms = access_expires_in_ms.max(2_000) as u64;
    // Renew at 75% of TTL, leaving at least 60s headroom for long-lived tokens (> 90s)
    // so HTTP refresh retries complete well before the server lease expires.
    let target_ms = if ttl_ms > 90_000 {
        (ttl_ms * 3 / 4).min(ttl_ms.saturating_sub(60_000))
    } else {
        ttl_ms * 3 / 4
    }
    .max(1_000);
    Instant::now() + Duration::from_millis(target_ms)
}

fn generate_request_id() -> String {
    let mut bytes = [0_u8; 12];
    getrandom::fill(&mut bytes).expect("OS CSPRNG unavailable");
    let mut hex_buf = [0_u8; 24];
    let hex = zephyrvox_types::hex::encode_lower_into(&bytes, &mut hex_buf);
    let mut out = String::with_capacity(28);
    out.push_str("req-");
    out.push_str(hex);
    out
}
