use std::{
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Mutex as StdMutex, RwLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use tokio::{
    net::lookup_host,
    sync::{Mutex as AsyncMutex, mpsc, watch},
    task::JoinHandle,
    time::{sleep, timeout},
};
use zephyrvox_http::{
    ActivateRequest, ApiClient, ChangePasswordRequest, LoginRequest, LoginResult, RegisterRequest,
    UserSummary,
};
use zephyrvox_realtime::{
    CloseReason, ControlConnection, PresenceSetAck, RealtimeConfig, RealtimeError, RealtimeEvent,
    StateStore, VoiceStateSetAck,
};
use zephyrvox_types::{
    ActiveVoiceStreams, ClientState, ConnectionStatus, ControlConnectionId, ErrorCode, Metadata,
    Presence, Snowflake, StateEventKind, VoiceAuthorityReason, VoiceJoinAction,
    VoiceRevocationReason, VoiceSessionId, VoiceStatus,
};
use zephyrvox_voice::{SessionKey, VoiceError, VoiceSession as RawVoiceSession, VoiceSessionConfig};
use zephyrvox_wire::{ServerCard, WsCloseCode};

use crate::{
    ClientConfig, ClientEvent, EventStream, SdkError, VoiceEvent, VoiceJoinOptions, VoiceSession,
    provider::HttpRealtimeProvider,
};

const UNREACHABLE_LEAVE_TIMEOUT: Duration = Duration::from_secs(3);

enum UdpTerminalKind {
    Revoked(VoiceRevocationReason),
    Unreachable,
    Closed,
}

struct ActiveConnection {
    generation: u64,
    conn: ControlConnection,
}

struct ActiveVoice {
    session: VoiceSession,
    owner_control_id: Option<ControlConnectionId>,
}

struct ClientInner {
    config: ClientConfig,
    api: ApiClient,
    state_store: StateStore,
    metadata: Arc<RwLock<Option<Arc<Metadata>>>>,
    /// Serializes top-level lifecycle transitions (`login`, `connect`, `disconnect`,
    /// `logout`, `change_password`, `shutdown`).
    lifecycle_lock: AsyncMutex<()>,
    connection_gen: AtomicU64,
    connection: RwLock<Option<ActiveConnection>>,
    connection_status_tx: watch::Sender<ConnectionStatus>,
    last_terminal: RwLock<Option<CloseReason>>,
    /// Broadcast generation token for [`VoiceSession`] isolation (`watch::Sender` wakes
    /// `VoiceSession::wait_until_active` immediately when superseded).
    voice_generation_tx: watch::Sender<u64>,
    voice_slot: RwLock<Option<ActiveVoice>>,
    voice_intent: RwLock<Option<Snowflake>>,
    voice_self_state: RwLock<Option<(bool, bool)>>,
    voice_status_tx: watch::Sender<VoiceStatus>,
    active_streams_tx: watch::Sender<ActiveVoiceStreams>,
    voice_op_lock: AsyncMutex<()>,
    voice_monitor_task: StdMutex<Option<JoinHandle<()>>>,
    recovery_gen_tx: watch::Sender<u64>,
    recovery_task: AsyncMutex<Option<JoinHandle<()>>>,
    event_tx: RwLock<Option<mpsc::Sender<ClientEvent>>>,
    is_shutdown: AtomicBool,
    bridge_task: AsyncMutex<Option<JoinHandle<()>>>,
}

/// Drop guard held ONLY by external [`Client`] handles.
///
/// Background tasks (`run_event_bridge`, `spawn_voice_monitor`, `run_voice_recovery`)
/// hold `Arc<ClientInner>` directly (never `ClientHandle`), breaking any strong
/// `Arc` cycle so dropping the last `Client` without calling `shutdown().await`
/// immediately terminates the WebSocket supervisor, UDP worker, and monitor tasks.
struct ClientHandle {
    inner: Arc<ClientInner>,
}

impl Drop for ClientHandle {
    fn drop(&mut self) {
        self.inner.trigger_sync_teardown();
    }
}

/// High-level Protocol v1 client facade coordinating discovery, authentication,
/// realtime WebSocket state synchronization, and ZVX1 UDP voice sessions.
///
/// Cloning `Client` is cheap (`Arc`). Every read-only getter is synchronous and
/// non-blocking, safe to invoke directly from native GUI render loops (e.g. GPUI).
/// Dropping the last `Client` handle automatically tears down background tasks.
#[derive(Clone)]
pub struct Client {
    handle: Arc<ClientHandle>,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("server_card", &self.inner().config.server_card)
            .field("connection_status", &self.connection_status())
            .field("voice_status", &self.voice_status())
            .finish()
    }
}

impl ClientInner {
    fn read_metadata(&self) -> Option<Arc<Metadata>> {
        self.metadata
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn current_voice_generation(&self) -> u64 {
        *self.voice_generation_tx.borrow()
    }

    fn bump_voice_generation(&self) -> u64 {
        let mut next = 0;
        self.voice_generation_tx.send_modify(|cur| {
            *cur = cur.wrapping_add(1).max(1);
            next = *cur;
        });
        next
    }

    fn current_voice_session(&self) -> Option<VoiceSession> {
        self.voice_slot
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|v| v.session.clone())
    }

    fn set_connection_status(&self, status: ConnectionStatus) {
        let _ = self.connection_status_tx.send_if_modified(|cur| {
            if *cur == status {
                false
            } else {
                *cur = status;
                true
            }
        });
    }

    fn set_voice_status(&self, status: VoiceStatus) {
        let _ = self.voice_status_tx.send_if_modified(|cur| {
            if *cur == status {
                false
            } else {
                *cur = status;
                true
            }
        });
    }

    fn set_active_streams(&self, streams: ActiveVoiceStreams) {
        let _ = self.active_streams_tx.send_if_modified(|cur| {
            if *cur == streams {
                false
            } else {
                *cur = streams;
                true
            }
        });
    }

    /// Non-blocking event emission: never stalls `disconnect()`, `shutdown()`, or WS bridges.
    fn emit_event(&self, event: ClientEvent) {
        let tx = self
            .event_tx
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(tx) = tx {
            let _ = tx.try_send(event);
        }
    }

    fn abort_voice_monitor(&self) {
        if let Some(handle) = self
            .voice_monitor_task
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            handle.abort();
        }
    }

    fn bump_recovery_cancel(&self) -> u64 {
        let mut next = 0;
        self.recovery_gen_tx.send_modify(|cur| {
            *cur = cur.wrapping_add(1);
            next = *cur;
        });
        next
    }

    /// Synchronous non-blocking teardown triggered when the last external [`Client`] drops.
    fn trigger_sync_teardown(&self) {
        self.is_shutdown.store(true, Ordering::Release);
        self.bump_recovery_cancel();
        self.abort_voice_monitor();
        self.bump_voice_generation();
        *self.voice_intent.write().unwrap_or_else(|e| e.into_inner()) = None;
        if let Some(active) = self
            .voice_slot
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            active.session.raw().close_now();
        }
        self.set_voice_status(VoiceStatus::Closed);
        self.set_active_streams(ActiveVoiceStreams::default());
        if let Some(active_conn) = self
            .connection
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            active_conn.conn.shutdown_now();
        }
        *self.event_tx.write().unwrap_or_else(|e| e.into_inner()) = None;
        self.set_connection_status(ConnectionStatus::Closed);
    }

    fn runtime_handle(&self) -> Result<tokio::runtime::Handle, SdkError> {
        if let Some(handle) = &self.config.runtime {
            return Ok(handle.clone());
        }
        tokio::runtime::Handle::try_current().map_err(|_| {
            SdkError::InvalidConfig(
                "no active Tokio runtime; pass ClientConfig::with_runtime(...)".to_owned(),
            )
        })
    }

    fn ensure_not_shutdown(&self) -> Result<(), SdkError> {
        if self.is_shutdown.load(Ordering::Acquire) {
            return Err(SdkError::Shutdown);
        }
        Ok(())
    }

    fn require_connection(&self) -> Result<ControlConnection, SdkError> {
        self.connection
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|c| c.conn.clone())
            .ok_or(SdkError::NotConnected)
    }

    async fn cancel_recovery_task(&self) {
        self.bump_recovery_cancel();
        if let Some(handle) = self.recovery_task.lock().await.take() {
            let _ = handle.await;
        }
    }

    async fn stop_local_voice_session(&self) -> Option<VoiceSession> {
        self.bump_voice_generation();
        self.abort_voice_monitor();
        let prev = self
            .voice_slot
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .take()
            .map(|v| v.session);
        if let Some(session) = &prev {
            session.raw().close().await;
        }
        self.set_voice_status(VoiceStatus::Closed);
        self.set_active_streams(ActiveVoiceStreams::default());
        prev
    }

    async fn clear_voice_and_intent(&self) -> Option<VoiceSession> {
        self.cancel_recovery_task().await;
        let _lock = self.voice_op_lock.lock().await;
        *self.voice_intent.write().unwrap_or_else(|e| e.into_inner()) = None;
        self.stop_local_voice_session().await
    }

    async fn disconnect_locked(&self) {
        let _ = self.clear_voice_and_intent().await;
        let conn = self
            .connection
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .take()
            .map(|c| c.conn);
        if let Some(conn) = conn {
            conn.disconnect().await;
        }
        if let Some(bridge) = self.bridge_task.lock().await.take() {
            let _ = bridge.await;
        }
        let target = if self.is_shutdown.load(Ordering::Acquire) {
            ConnectionStatus::Closed
        } else {
            ConnectionStatus::Disconnected
        };
        self.set_connection_status(target);
    }

    fn spawn_voice_monitor(self: &Arc<Self>, session: VoiceSession) {
        self.abort_voice_monitor();
        let Ok(runtime) = self.runtime_handle() else {
            return;
        };
        let inner = Arc::clone(self);
        let handle = runtime.spawn(async move {
            let my_gen = session.generation();
            let sid = session.session_id();
            let channel_id = session.channel_id();
            let mut status_rx = session.subscribe_status();
            let mut streams_rx = session.subscribe_active_streams();

            if inner.current_voice_generation() != my_gen {
                return;
            }
            let initial_status = *status_rx.borrow_and_update();
            inner.set_voice_status(initial_status);
            // Always synchronize active streams on monitor start (even when empty, e.g. after move_voice).
            let initial_streams = streams_rx.borrow_and_update().clone();
            inner.set_active_streams(initial_streams);

            if initial_status != VoiceStatus::Connecting {
                inner.emit_event(ClientEvent::Voice(VoiceEvent::StatusChanged {
                    session_id: sid,
                    status: initial_status,
                }));
            }
            match initial_status {
                VoiceStatus::Revoked(reason) => {
                    inner
                        .handle_udp_terminal(
                            my_gen,
                            channel_id,
                            sid,
                            UdpTerminalKind::Revoked(reason),
                        )
                        .await;
                    return;
                }
                VoiceStatus::Unreachable => {
                    inner
                        .handle_udp_terminal(my_gen, channel_id, sid, UdpTerminalKind::Unreachable)
                        .await;
                    return;
                }
                VoiceStatus::Closed => {
                    inner
                        .handle_udp_terminal(my_gen, channel_id, sid, UdpTerminalKind::Closed)
                        .await;
                    return;
                }
                _ => {}
            }

            let mut streams_open = true;
            loop {
                tokio::select! {
                    biased;
                    res = status_rx.changed() => {
                        if res.is_err() || inner.current_voice_generation() != my_gen {
                            return;
                        }
                        let status = *status_rx.borrow_and_update();
                        inner.set_voice_status(status);
                        inner.emit_event(ClientEvent::Voice(VoiceEvent::StatusChanged {
                            session_id: sid,
                            status,
                        }));

                        match status {
                            VoiceStatus::Revoked(reason) => {
                                inner
                                    .handle_udp_terminal(
                                        my_gen,
                                        channel_id,
                                        sid,
                                        UdpTerminalKind::Revoked(reason),
                                    )
                                    .await;
                                return;
                            }
                            VoiceStatus::Unreachable => {
                                inner
                                    .handle_udp_terminal(
                                        my_gen,
                                        channel_id,
                                        sid,
                                        UdpTerminalKind::Unreachable,
                                    )
                                    .await;
                                return;
                            }
                            VoiceStatus::Closed => {
                                inner
                                    .handle_udp_terminal(
                                        my_gen,
                                        channel_id,
                                        sid,
                                        UdpTerminalKind::Closed,
                                    )
                                    .await;
                                return;
                            }
                            _ => {}
                        }
                    }
                    res = streams_rx.changed(), if streams_open => {
                        if inner.current_voice_generation() != my_gen {
                            return;
                        }
                        if res.is_err() {
                            // Keep looping so `status_rx` always drains the worker's final
                            // terminal status (`Unreachable` / `Revoked` / `Closed`) even when
                            // both watch senders drop together on worker exit.
                            streams_open = false;
                            continue;
                        }
                        let streams = streams_rx.borrow_and_update().clone();
                        inner.set_active_streams(streams);
                    }
                }
            }
        });
        *self
            .voice_monitor_task
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(handle);
    }

    async fn handle_udp_terminal(
        self: &Arc<Self>,
        my_gen: u64,
        channel_id: Snowflake,
        session_id: VoiceSessionId,
        kind: UdpTerminalKind,
    ) {
        let cleared = {
            let mut slot = self.voice_slot.write().unwrap_or_else(|e| e.into_inner());
            if slot
                .as_ref()
                .is_some_and(|active| active.session.generation() == my_gen)
            {
                slot.take();
                true
            } else {
                false
            }
        };
        if !cleared {
            return;
        }
        self.set_active_streams(ActiveVoiceStreams::default());
        match kind {
            UdpTerminalKind::Revoked(reason) => {
                let authority_reason = map_udp_revocation_reason(reason);
                let hard_revoke = !matches!(reason, VoiceRevocationReason::Expired);
                if hard_revoke {
                    *self.voice_intent.write().unwrap_or_else(|e| e.into_inner()) = None;
                }
                self.emit_event(ClientEvent::Voice(VoiceEvent::Revoked {
                    channel_id,
                    session_id,
                    reason: authority_reason,
                }));
            }
            UdpTerminalKind::Unreachable => {
                {
                    let mut intent = self.voice_intent.write().unwrap_or_else(|e| e.into_inner());
                    if *intent == Some(channel_id) {
                        *intent = None;
                    }
                }
                self.emit_event(ClientEvent::Error(SdkError::Voice(VoiceError::Unreachable)));
                self.emit_event(ClientEvent::Voice(VoiceEvent::Left {
                    channel_id,
                    session_id,
                }));
                if let Ok(conn) = self.require_connection() {
                    let _ = timeout(UNREACHABLE_LEAVE_TIMEOUT, conn.voice_leave(session_id)).await;
                }
            }
            UdpTerminalKind::Closed => {}
        }
    }

    async fn join_voice_locked(
        self: &Arc<Self>,
        channel_id: Snowflake,
        options: VoiceJoinOptions,
    ) -> Result<(VoiceSession, VoiceEvent), SdkError> {
        let conn = self.require_connection()?;
        let meta = match self.read_metadata() {
            Some(m) => m,
            None => {
                let resp = self.api.metadata().await?;
                let arc = Arc::new(resp.data);
                *self.metadata.write().unwrap_or_else(|e| e.into_inner()) = Some(Arc::clone(&arc));
                arc
            }
        };
        let runtime = self.runtime_handle()?;

        let previous_session = self.current_voice_session();
        let previous_channel = previous_session.as_ref().map(VoiceSession::channel_id);
        let owner_control_id = conn.control_connection_id();

        let ack = conn
            .voice_join(
                channel_id,
                options.force_new,
                options.self_muted,
                options.self_deafened,
            )
            .await?;
        if options.self_muted.is_some() || options.self_deafened.is_some() {
            let deafened = options.self_deafened.unwrap_or(false);
            let muted = options.self_muted.unwrap_or(false) || deafened;
            *self
                .voice_self_state
                .write()
                .unwrap_or_else(|e| e.into_inner()) = Some((muted, deafened));
        }

        // Reuse existing UDP worker seamlessly when server reused or moved our session
        // (preserving strictly monotonic AEAD nonces and zero audio interruption).
        if matches!(ack.action, VoiceJoinAction::Reused | VoiceJoinAction::Moved)
            && let Some(existing) = &previous_session
            && existing.session_id() == ack.voice_session_id
            && !matches!(
                existing.raw().status(),
                VoiceStatus::Closed | VoiceStatus::Unreachable | VoiceStatus::Revoked(_)
            )
        {
            let new_gen = self.bump_voice_generation();
            let updated = existing.with_channel(ack.channel_id, new_gen);
            *self.voice_slot.write().unwrap_or_else(|e| e.into_inner()) = Some(ActiveVoice {
                session: updated.clone(),
                owner_control_id,
            });
            *self.voice_intent.write().unwrap_or_else(|e| e.into_inner()) = Some(ack.channel_id);
            self.spawn_voice_monitor(updated.clone());
            let ev = build_voice_join_event(previous_channel, ack.channel_id, updated.clone());
            return Ok((updated, ev));
        }

        // Validate key and resolve UDP endpoint BEFORE stopping any existing working session!
        let prep_result = async {
            let key = decode_voice_key(ack.encrypted, ack.key_b64.as_ref())?;
            let endpoint_host = effective_voice_endpoint_host(
                &meta.voice.endpoint.host,
                self.config.server_card.host(),
            );
            let remote_addr =
                resolve_udp_endpoint(&runtime, endpoint_host, meta.voice.endpoint.port).await?;
            let mut voice_cfg = VoiceSessionConfig::new(
                remote_addr,
                ack.voice_session_id,
                ack.channel_id,
                key,
                ack.max_payload,
            )
            .with_metadata_timings(&meta.voice)
            .with_runtime(runtime.clone());
            if let Some(snap) = self.state_store.snapshot() {
                voice_cfg = voice_cfg.with_self_user_id(snap.self_state.user_id);
            }
            Ok::<VoiceSessionConfig, SdkError>(voice_cfg)
        }
        .await;

        let voice_cfg = match prep_result {
            Ok(cfg) => cfg,
            Err(err) => {
                // Best-effort cleanup of the newly created server-side voice session.
                let _ = conn.voice_leave(ack.voice_session_id).await;
                return Err(err);
            }
        };

        let raw = match RawVoiceSession::start(voice_cfg).await {
            Ok(raw) => raw,
            Err(err) => {
                let _ = conn.voice_leave(ack.voice_session_id).await;
                return Err(SdkError::Voice(err));
            }
        };

        // Stop old UDP worker only after new worker has bound cleanly.
        self.stop_local_voice_session().await;

        let new_gen = self.bump_voice_generation();
        let session = VoiceSession::new(
            raw,
            ack.channel_id,
            new_gen,
            self.voice_generation_tx.subscribe(),
        );
        *self.voice_slot.write().unwrap_or_else(|e| e.into_inner()) = Some(ActiveVoice {
            session: session.clone(),
            owner_control_id,
        });
        *self.voice_intent.write().unwrap_or_else(|e| e.into_inner()) = Some(ack.channel_id);
        self.set_voice_status(session.raw().status());
        self.spawn_voice_monitor(session.clone());

        let ev = build_voice_join_event(previous_channel, ack.channel_id, session.clone());
        Ok((session, ev))
    }

    async fn spawn_voice_recovery(self: &Arc<Self>, new_control_id: ControlConnectionId) {
        // Skip recovery if local voice session is ALREADY owned by this exact control connection.
        let already_attached_here = self
            .voice_slot
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .is_some_and(|v| v.owner_control_id == Some(new_control_id));
        if already_attached_here {
            return;
        }

        let my_recovery_gen = self.bump_recovery_cancel();
        let Ok(runtime) = self.runtime_handle() else {
            return;
        };
        let inner = Arc::clone(self);
        let handle = runtime.spawn(async move {
            inner
                .run_voice_recovery(new_control_id, my_recovery_gen)
                .await;
        });
        let prev = self.recovery_task.lock().await.replace(handle);
        if let Some(prev) = prev {
            prev.abort();
        }
    }

    async fn run_voice_recovery(
        self: &Arc<Self>,
        new_control_id: ControlConnectionId,
        my_recovery_gen: u64,
    ) {
        let is_cancelled = || *self.recovery_gen_tx.borrow() != my_recovery_gen;
        let Some(target_channel) = *self.voice_intent.read().unwrap_or_else(|e| e.into_inner())
        else {
            return;
        };

        // Step 1: Attempt zero-audio-interruption `voice.attach` if local UDP is still alive.
        let existing_sid = {
            let _lock = self.voice_op_lock.lock().await;
            if is_cancelled() {
                return;
            }
            self.current_voice_session().and_then(|s| {
                if !matches!(
                    s.raw().status(),
                    VoiceStatus::Closed | VoiceStatus::Unreachable | VoiceStatus::Revoked(_)
                ) {
                    Some(s.session_id())
                } else {
                    None
                }
            })
        };

        let mut force_new_rejoin = false;
        if let Some(sid) = existing_sid {
            let attach_res = {
                let _lock = self.voice_op_lock.lock().await;
                if is_cancelled() {
                    return;
                }
                let Ok(conn) = self.require_connection() else {
                    return;
                };
                conn.voice_attach(sid).await
            };
            if is_cancelled() {
                return;
            }
            match attach_res {
                Ok(ack) => {
                    let attached_session = {
                        let mut slot = self.voice_slot.write().unwrap_or_else(|e| e.into_inner());
                        if let Some(active) = slot.as_mut()
                            && active.session.session_id() == ack.voice_session_id
                        {
                            active.owner_control_id = Some(new_control_id);
                            Some(active.session.clone())
                        } else {
                            None
                        }
                    };
                    if let Some(session) = attached_session {
                        self.emit_event(ClientEvent::Voice(VoiceEvent::Attached {
                            channel_id: ack.channel_id,
                            session,
                        }));
                    }
                    return;
                }
                Err(err) => {
                    if matches!(err.error_code(), Some(ErrorCode::VoiceSessionRevoked)) {
                        let _lock = self.voice_op_lock.lock().await;
                        if is_cancelled() {
                            return;
                        }
                        *self.voice_intent.write().unwrap_or_else(|e| e.into_inner()) = None;
                        self.stop_local_voice_session().await;
                        drop(_lock);
                        self.emit_event(ClientEvent::Voice(VoiceEvent::Revoked {
                            channel_id: target_channel,
                            session_id: sid,
                            reason: VoiceAuthorityReason::Revoked,
                        }));
                        return;
                    }
                    // Expired/stale -> close old UDP and fall through to bounded rejoin if enabled.
                    {
                        let _lock = self.voice_op_lock.lock().await;
                        if is_cancelled() {
                            return;
                        }
                        self.stop_local_voice_session().await;
                    }
                    // Local UDP session was torn down after attach failed, so force the server to
                    // allocate a fresh session + AEAD key rather than returning a keyless `reused` ack.
                    force_new_rejoin = true;
                    if !self.config.auto_rejoin_voice {
                        self.emit_event(ClientEvent::Error(SdkError::Realtime(err)));
                        return;
                    }
                }
            }
        } else if !self.config.auto_rejoin_voice {
            return;
        }

        // Step 2: Bounded auto-rejoin (up to 3 attempts; never hold voice_op_lock across sleeps!).
        let backoffs = [
            Duration::from_millis(0),
            Duration::from_millis(500),
            Duration::from_millis(1500),
        ];
        let mut cancel_rx = self.recovery_gen_tx.subscribe();
        let mut last_err: Option<SdkError> = None;

        for delay in backoffs {
            if !delay.is_zero() {
                tokio::select! {
                    biased;
                    _ = cancel_rx.changed() => return,
                    _ = sleep(delay) => {}
                }
            }
            if is_cancelled() {
                return;
            }
            let attempt_res = {
                let _lock = self.voice_op_lock.lock().await;
                if is_cancelled()
                    || *self.voice_intent.read().unwrap_or_else(|e| e.into_inner())
                        != Some(target_channel)
                {
                    return;
                }
                let mut opts = VoiceJoinOptions::new().with_force_new(force_new_rejoin);
                if let Some((muted, deafened)) = *self
                    .voice_self_state
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                {
                    opts = opts.with_self_state(muted, deafened);
                }
                self.join_voice_locked(target_channel, opts).await
            };
            match attempt_res {
                Ok((_, ev)) => {
                    self.emit_event(ClientEvent::Voice(ev));
                    return;
                }
                Err(err) => {
                    let permanent = matches!(
                        err.error_code(),
                        Some(
                            ErrorCode::ChannelNotFound
                                | ErrorCode::ChannelFull
                                | ErrorCode::ChannelNotVoice
                                | ErrorCode::RbacForbidden
                                | ErrorCode::VoiceTakeoverRequired
                        )
                    );
                    if permanent {
                        *self.voice_intent.write().unwrap_or_else(|e| e.into_inner()) = None;
                        self.emit_event(ClientEvent::Error(err));
                        return;
                    }
                    last_err = Some(err);
                }
            }
        }

        // All bounded attempts exhausted -> clear stale intent and report final error.
        if !is_cancelled() {
            *self.voice_intent.write().unwrap_or_else(|e| e.into_inner()) = None;
            if let Some(err) = last_err {
                self.emit_event(ClientEvent::Error(err));
            }
        }
    }
}

impl Client {
    fn inner(&self) -> &Arc<ClientInner> {
        &self.handle.inner
    }

    /// Creates a new `Client` and its single long-lived [`EventStream`].
    ///
    /// Does not perform any network I/O; call [`Self::probe`], [`Self::login`],
    /// and [`Self::connect`] to establish a session.
    pub fn new(config: ClientConfig) -> Result<(Self, EventStream), SdkError> {
        let api = match &config.http_transport {
            Some(transport) => ApiClient::with_transport(
                config.server_card.clone(),
                Arc::clone(transport),
                Arc::clone(&config.credential_store),
                config.runtime.clone(),
            ),
            None => ApiClient::with_credential_store(
                config.server_card.clone(),
                config.request_timeout,
                Arc::clone(&config.credential_store),
                config.runtime.clone(),
            )?,
        };

        let (event_tx, event_rx) = mpsc::channel(config.event_capacity);
        let (connection_status_tx, _) = watch::channel(ConnectionStatus::Disconnected);
        let (voice_generation_tx, _) = watch::channel(0_u64);
        let (voice_status_tx, _) = watch::channel(VoiceStatus::Closed);
        let (active_streams_tx, _) = watch::channel(ActiveVoiceStreams::default());
        let (recovery_gen_tx, _) = watch::channel(0_u64);

        let inner = Arc::new(ClientInner {
            config,
            api,
            state_store: StateStore::new(),
            metadata: Arc::new(RwLock::new(None)),
            lifecycle_lock: AsyncMutex::new(()),
            connection_gen: AtomicU64::new(0),
            connection: RwLock::new(None),
            connection_status_tx,
            last_terminal: RwLock::new(None),
            voice_generation_tx,
            voice_slot: RwLock::new(None),
            voice_intent: RwLock::new(None),
            voice_self_state: RwLock::new(None),
            voice_status_tx,
            active_streams_tx,
            voice_op_lock: AsyncMutex::new(()),
            voice_monitor_task: StdMutex::new(None),
            recovery_gen_tx,
            recovery_task: AsyncMutex::new(None),
            event_tx: RwLock::new(Some(event_tx)),
            is_shutdown: AtomicBool::new(false),
            bridge_task: AsyncMutex::new(None),
        });
        let client = Self {
            handle: Arc::new(ClientHandle { inner }),
        };
        Ok((client, EventStream::new(event_rx)))
    }

    // -----------------------------------------------------------------------
    // Synchronous zero-.await getters (GPUI render-thread friendly)
    // -----------------------------------------------------------------------

    /// Returns the configured [`ServerCard`].
    pub fn server_card(&self) -> &ServerCard {
        &self.inner().config.server_card
    }

    /// Returns the configured device identifier.
    pub fn device_id(&self) -> &str {
        &self.inner().config.device_id
    }

    /// Returns the underlying typed Protocol v1 [`ApiClient`] for direct REST operations.
    pub fn api(&self) -> &ApiClient {
        &self.inner().api
    }

    /// Returns the long-lived [`StateStore`] shared across all reconnects.
    pub fn state_store(&self) -> &StateStore {
        &self.inner().state_store
    }

    /// Synchronously returns the cached server [`Metadata`], if [`Self::probe`] has succeeded.
    pub fn metadata(&self) -> Option<Arc<Metadata>> {
        self.inner().read_metadata()
    }

    /// Returns a long-lived `watch::Receiver` for reactive [`ClientState`] updates.
    ///
    /// Valid from `Client::new` across reconnects and explicit `disconnect()`/`connect()` cycles.
    pub fn state_rx(&self) -> watch::Receiver<Option<Arc<ClientState>>> {
        self.inner().state_store.subscribe()
    }

    /// Synchronously returns the current immutable [`ClientState`] snapshot, if synced.
    pub fn snapshot(&self) -> Option<Arc<ClientState>> {
        self.inner().state_store.snapshot()
    }

    /// Synchronously returns the current realtime [`ConnectionStatus`].
    pub fn connection_status(&self) -> ConnectionStatus {
        *self.inner().connection_status_tx.borrow()
    }

    /// Returns a long-lived `watch::Receiver` for [`ConnectionStatus`] changes.
    pub fn connection_status_rx(&self) -> watch::Receiver<ConnectionStatus> {
        self.inner().connection_status_tx.subscribe()
    }

    /// Synchronously returns the server-assigned `control_connection_id`, if connected.
    pub fn control_connection_id(&self) -> Option<ControlConnectionId> {
        self.inner()
            .connection
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .and_then(|c| c.conn.control_connection_id())
    }

    /// Synchronously returns the last terminal [`CloseReason`], if the connection stopped.
    pub fn last_terminal_error(&self) -> Option<CloseReason> {
        self.inner()
            .last_terminal
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Synchronously returns the current active [`VoiceSession`] handle, if joined.
    pub fn voice_session(&self) -> Option<VoiceSession> {
        self.inner().current_voice_session()
    }

    /// Synchronously returns the current UDP [`VoiceStatus`].
    pub fn voice_status(&self) -> VoiceStatus {
        *self.inner().voice_status_tx.borrow()
    }

    /// Returns a long-lived `watch::Receiver` for UDP [`VoiceStatus`] transitions.
    pub fn voice_status_rx(&self) -> watch::Receiver<VoiceStatus> {
        self.inner().voice_status_tx.subscribe()
    }

    /// Synchronously returns the debounced snapshot of currently active speakers.
    pub fn active_voice_streams(&self) -> ActiveVoiceStreams {
        if let Some(session) = self.voice_session() {
            return session.active_streams();
        }
        ActiveVoiceStreams::default()
    }

    /// Returns a long-lived `watch::Receiver` for debounced speaker indicators (UI green rings / Desktop Audio badges).
    pub fn active_voice_streams_rx(&self) -> watch::Receiver<ActiveVoiceStreams> {
        self.inner().active_streams_tx.subscribe()
    }

    /// Immediately wakes reconnect backoff or sends a proactive Ping probe on the active WS.
    pub fn reconnect_now(&self) {
        if let Some(active) = self
            .inner()
            .connection
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            active.conn.reconnect_now();
        }
    }

    /// Awaits until the control connection reaches [`ConnectionStatus::Live`].
    ///
    /// Preserves the exact typed terminal error (`TlsPinMismatch`, `AuthRevoked`,
    /// `AuthExpired`, `ReconnectExhausted`, etc.) if the connection stops permanently.
    pub async fn wait_until_live(&self) -> Result<(), SdkError> {
        let mut rx = self.connection_status_rx();
        loop {
            match *rx.borrow() {
                ConnectionStatus::Live => return Ok(()),
                ConnectionStatus::Closed => {
                    return Err(map_close_reason_to_sdk_error(self.last_terminal_error()));
                }
                ConnectionStatus::Disconnected => return Err(SdkError::NotConnected),
                ConnectionStatus::Connecting
                | ConnectionStatus::Syncing
                | ConnectionStatus::Reconnecting => {}
            }
            if rx.changed().await.is_err() {
                return Err(SdkError::Shutdown);
            }
        }
    }

    // -----------------------------------------------------------------------
    // Discovery & Onboarding Lifecycle
    // -----------------------------------------------------------------------

    /// Fetches and caches public server [`Metadata`] (`GET /api/v1/metadata`) in a single RTT.
    pub async fn probe(&self) -> Result<Arc<Metadata>, SdkError> {
        self.inner().ensure_not_shutdown()?;
        let resp = self.inner().api.metadata().await?;
        let arc = Arc::new(resp.data);
        *self
            .inner()
            .metadata
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Some(Arc::clone(&arc));
        Ok(arc)
    }

    /// Refreshes cached server [`Metadata`].
    pub async fn refresh_metadata(&self) -> Result<Arc<Metadata>, SdkError> {
        self.probe().await
    }

    /// Activates an uninitialized server and creates the initial owner account.
    pub async fn activate(&self, request: ActivateRequest) -> Result<UserSummary, SdkError> {
        self.inner().ensure_not_shutdown()?;
        Ok(self.inner().api.auth().activate(request).await?.data)
    }

    /// Convenience helper: activates the server and immediately logs in as the new owner.
    pub async fn activate_and_login(
        &self,
        request: ActivateRequest,
    ) -> Result<LoginResult, SdkError> {
        let username = request.username.clone();
        let password = request.password.clone();
        self.activate(request).await?;
        self.login(LoginRequest::new(
            username,
            password,
            self.inner().config.device_id.clone(),
        ))
        .await
    }

    /// Registers a new user account.
    pub async fn register(&self, request: RegisterRequest) -> Result<UserSummary, SdkError> {
        self.inner().ensure_not_shutdown()?;
        Ok(self.inner().api.auth().register(request).await?.data)
    }

    /// Convenience helper: registers a new user account and immediately logs in.
    pub async fn register_and_login(
        &self,
        request: RegisterRequest,
    ) -> Result<LoginResult, SdkError> {
        let username = request.username.clone();
        let password = request.password.clone();
        self.register(request).await?;
        self.login(LoginRequest::new(
            username,
            password,
            self.inner().config.device_id.clone(),
        ))
        .await
    }

    /// Authenticates and persists the issued token pair, disconnecting any prior session first.
    pub async fn login(&self, request: LoginRequest) -> Result<LoginResult, SdkError> {
        let _lifecycle = self.inner().lifecycle_lock.lock().await;
        self.inner().ensure_not_shutdown()?;
        self.inner().disconnect_locked().await;
        self.inner().state_store.clear();
        let res = self.inner().api.auth().login(request).await?.data;
        Ok(res)
    }

    /// Convenience login using the `device_id` configured in [`ClientConfig`].
    pub async fn login_with_password(
        &self,
        username: impl Into<String>,
        password: impl Into<zephyrvox_types::SecretString>,
    ) -> Result<LoginResult, SdkError> {
        self.login(LoginRequest::new(
            username,
            password,
            self.inner().config.device_id.clone(),
        ))
        .await
    }

    // -----------------------------------------------------------------------
    // Connection & Session Lifecycle
    // -----------------------------------------------------------------------

    /// Establishes (or re-establishes after [`Self::disconnect`]) the WebSocket control connection.
    ///
    /// Automatically calls [`Self::probe`] first if server metadata has not been fetched yet.
    pub async fn connect(&self) -> Result<(), SdkError> {
        let _lifecycle = self.inner().lifecycle_lock.lock().await;
        self.inner().ensure_not_shutdown()?;

        if self
            .inner()
            .connection
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
        {
            self.inner().disconnect_locked().await;
        }

        let meta = match self.inner().read_metadata() {
            Some(m) => m,
            None => {
                let resp = self.inner().api.metadata().await?;
                let arc = Arc::new(resp.data);
                *self
                    .inner()
                    .metadata
                    .write()
                    .unwrap_or_else(|e| e.into_inner()) = Some(Arc::clone(&arc));
                arc
            }
        };
        // Re-check after awaiting metadata in case shutdown raced synchronously on drop.
        self.inner().ensure_not_shutdown()?;

        let runtime = self.inner().runtime_handle()?;
        let mut rt_cfg = RealtimeConfig::default()
            .with_metadata_timings(&meta.realtime)
            .with_reconnect_policy(self.inner().config.reconnect_policy.clone())
            .with_initial_presence(self.inner().config.initial_presence.clone())
            .with_runtime(runtime.clone());
        rt_cfg.event_capacity = self.inner().config.event_capacity;

        let provider = Arc::new(HttpRealtimeProvider::new(
            self.inner().api.clone(),
            Arc::clone(&self.inner().metadata),
        ));
        let (conn, rt_events) = match &self.inner().config.ws_connector {
            Some(connector) => ControlConnection::connect_with_connector(
                self.inner().config.server_card.clone(),
                rt_cfg,
                Arc::clone(connector),
                provider,
                self.inner().state_store.clone(),
            )?,
            None => ControlConnection::connect(
                self.inner().config.server_card.clone(),
                rt_cfg,
                provider,
                self.inner().state_store.clone(),
            )?,
        };

        let conn_gen = self.inner().connection_gen.fetch_add(1, Ordering::AcqRel) + 1;
        *self
            .inner()
            .last_terminal
            .write()
            .unwrap_or_else(|e| e.into_inner()) = None;
        *self
            .inner()
            .connection
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Some(ActiveConnection {
            generation: conn_gen,
            conn: conn.clone(),
        });
        self.inner()
            .set_connection_status(ConnectionStatus::Connecting);

        let inner_clone = Arc::clone(self.inner());
        let bridge = runtime.spawn(run_event_bridge(inner_clone, conn_gen, conn, rt_events));
        *self.inner().bridge_task.lock().await = Some(bridge);
        Ok(())
    }

    /// Cleanly stops UDP voice, closes the WebSocket with `1000 Normal`, and returns to
    /// [`ConnectionStatus::Disconnected`] while keeping `Client` reusable for a later [`Self::connect`].
    pub async fn disconnect(&self) -> Result<(), SdkError> {
        let _lifecycle = self.inner().lifecycle_lock.lock().await;
        self.inner().disconnect_locked().await;
        Ok(())
    }

    /// Ordered session termination: stops UDP -> clears voice intent -> closes WS ->
    /// calls `POST /api/v1/auth/logout` -> clears local credentials and [`StateStore`].
    pub async fn logout(&self) -> Result<(), SdkError> {
        let _lifecycle = self.inner().lifecycle_lock.lock().await;
        self.inner().ensure_not_shutdown()?;
        self.inner().disconnect_locked().await;
        let res = self.inner().api.auth().logout().await;
        self.inner().state_store.clear();
        res?;
        Ok(())
    }

    /// Ordered password change: submits `POST /api/v1/me/password` first so a rejected
    /// password never disconnects the user or wipes UI state; on success tears down
    /// UDP voice, closes WS, and clears local credentials and [`StateStore`].
    pub async fn change_password(&self, request: ChangePasswordRequest) -> Result<(), SdkError> {
        let _lifecycle = self.inner().lifecycle_lock.lock().await;
        self.inner().ensure_not_shutdown()?;
        self.inner().api.users().change_password(request).await?;
        self.inner().disconnect_locked().await;
        self.inner().state_store.clear();
        Ok(())
    }

    /// Permanently shuts down UDP voice, WebSocket control connection, and closes [`EventStream`].
    pub async fn shutdown(&self) -> Result<(), SdkError> {
        let _lifecycle = self.inner().lifecycle_lock.lock().await;
        if self.inner().is_shutdown.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        let _ = self.inner().clear_voice_and_intent().await;
        let conn = self
            .inner()
            .connection
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .take()
            .map(|c| c.conn);
        if let Some(conn) = conn {
            conn.shutdown().await;
        }
        if let Some(bridge) = self.inner().bridge_task.lock().await.take() {
            let _ = bridge.await;
        }
        self.inner().set_connection_status(ConnectionStatus::Closed);
        *self
            .inner()
            .event_tx
            .write()
            .unwrap_or_else(|e| e.into_inner()) = None;
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Presence & Voice Lifecycle
    // -----------------------------------------------------------------------

    /// Updates presence on the active WebSocket connection (`presence.set`).
    pub async fn set_presence(&self, presence: Presence) -> Result<PresenceSetAck, SdkError> {
        self.inner().ensure_not_shutdown()?;
        let conn = self.inner().require_connection()?;
        Ok(conn.set_presence(presence).await?)
    }

    /// Joins a voice channel via WS `voice.join` and starts (or seamlessly reuses) the UDP transport.
    pub async fn join_voice(
        &self,
        channel_id: Snowflake,
        options: VoiceJoinOptions,
    ) -> Result<VoiceSession, SdkError> {
        self.inner().ensure_not_shutdown()?;
        self.inner().cancel_recovery_task().await;
        let (session, ev) = {
            let _lock = self.inner().voice_op_lock.lock().await;
            self.inner().join_voice_locked(channel_id, options).await?
        };
        self.inner().emit_event(ClientEvent::Voice(ev));
        Ok(session)
    }

    /// Moves the active voice session into another voice channel without dropping UDP audio.
    pub async fn move_voice(&self, channel_id: Snowflake) -> Result<VoiceSession, SdkError> {
        self.join_voice(channel_id, VoiceJoinOptions::new()).await
    }

    /// Updates the active voice session's voluntary microphone mute and speaker deafen flags
    /// (`voice.state.set`). `self_deafened == true` automatically implies `self_muted == true`.
    pub async fn set_voice_state(
        &self,
        self_muted: bool,
        self_deafened: bool,
    ) -> Result<VoiceStateSetAck, SdkError> {
        self.inner().ensure_not_shutdown()?;
        let normalized_muted = self_muted || self_deafened;
        let conn = self.inner().require_connection()?;
        let ack = conn
            .voice_state_set(normalized_muted, self_deafened)
            .await?;
        *self
            .inner()
            .voice_self_state
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Some((ack.self_muted, ack.self_deafened));
        Ok(ack)
    }

    /// Gracefully leaves the active voice channel (stops UDP `BYE`, sends WS `voice.leave`, clears intent).
    pub async fn leave_voice(&self) -> Result<(), SdkError> {
        self.inner().ensure_not_shutdown()?;
        let prev = self.inner().clear_voice_and_intent().await;

        let local_control_id = self.control_connection_id();
        let local_device_id = self.inner().config.device_id.as_str();
        let authority_fallback = self.inner().state_store.snapshot().and_then(|snap| {
            let auth = snap.self_state.voice_authority.as_ref()?;
            let owned_locally = if auth.is_detached() {
                !local_device_id.is_empty() && auth.device_id == local_device_id
            } else {
                local_control_id.is_some_and(|cid| auth.control_connection_id() == Some(cid))
                    || (!local_device_id.is_empty() && auth.device_id == local_device_id)
            };
            owned_locally.then_some((auth.channel_id, auth.voice_session_id))
        });

        let target = prev
            .as_ref()
            .map(|session| (session.channel_id(), session.session_id()))
            .or(authority_fallback);

        let Some((channel_id, session_id)) = target else {
            return Ok(());
        };

        let mut leave_err: Option<SdkError> = None;
        if let Ok(conn) = self.inner().require_connection()
            && let Err(err) = conn.voice_leave(session_id).await
        {
            let benign = matches!(
                err,
                RealtimeError::Disconnected { .. } | RealtimeError::Closed
            ) || matches!(
                err.error_code(),
                Some(ErrorCode::VoiceSessionStale | ErrorCode::VoiceSessionRevoked)
            );
            if !benign {
                leave_err = Some(SdkError::Realtime(err));
            }
        }

        if prev.is_some() || leave_err.is_none() {
            self.inner()
                .emit_event(ClientEvent::Voice(VoiceEvent::Left {
                    channel_id,
                    session_id,
                }));
        }

        if let Some(err) = leave_err {
            return Err(err);
        }
        Ok(())
    }
}

async fn run_event_bridge(
    inner: Arc<ClientInner>,
    conn_gen: u64,
    conn: ControlConnection,
    mut rt_events: mpsc::Receiver<RealtimeEvent>,
) {
    while let Some(ev) = rt_events.recv().await {
        match ev {
            RealtimeEvent::StatusChanged(status) => {
                if status == ConnectionStatus::Closed
                    && let Some(terminal) = conn.last_terminal_error()
                {
                    *inner
                        .last_terminal
                        .write()
                        .unwrap_or_else(|e| e.into_inner()) = Some(terminal);
                }
                inner.set_connection_status(status);
                inner.emit_event(ClientEvent::ConnectionStatusChanged(status));
            }
            RealtimeEvent::Ready {
                control_connection_id,
            } => {
                inner.emit_event(ClientEvent::Ready {
                    control_connection_id,
                });
            }
            RealtimeEvent::Live {
                control_connection_id,
                is_resync,
            } => {
                // Only run background voice.attach/rejoin on a NEW/RECONNECTED WS,
                // never on a live in-place resync of the same already-attached WS!
                if !is_resync
                    && inner
                        .voice_intent
                        .read()
                        .unwrap_or_else(|e| e.into_inner())
                        .is_some()
                {
                    inner.spawn_voice_recovery(control_connection_id).await;
                }
            }
            RealtimeEvent::SnapshotReplaced => {
                inner.emit_event(ClientEvent::SnapshotReplaced);
            }
            RealtimeEvent::State(state_ev) => {
                if let StateEventKind::VoiceAuthorityUpdated {
                    authority: None,
                    previous_voice_session_id,
                    reason,
                } = &state_ev.kind
                {
                    handle_server_voice_authority_cleared(
                        &inner,
                        *previous_voice_session_id,
                        reason.clone(),
                    )
                    .await;
                }
                inner.emit_event(ClientEvent::State(state_ev));
            }
            RealtimeEvent::VoiceStats(stats) => {
                inner.emit_event(ClientEvent::VoiceStats(stats));
            }
            RealtimeEvent::Disconnected {
                code,
                reason,
                will_reconnect,
            } => {
                inner.emit_event(ClientEvent::Disconnected {
                    code,
                    reason,
                    will_reconnect,
                });
            }
            RealtimeEvent::AuthRevoked(reason) => {
                let _ = inner.clear_voice_and_intent().await;
                // Best-effort wipe of revoked credentials so restart doesn't reload dead tokens.
                if let Ok((_, tok_gen)) = inner.api.current_access_token().await {
                    inner.api.clear_tokens_if_same_session(tok_gen).await;
                }
                inner.emit_event(ClientEvent::AuthRevoked(reason));
            }
            RealtimeEvent::Closed(reason) => {
                *inner
                    .last_terminal
                    .write()
                    .unwrap_or_else(|e| e.into_inner()) = Some(reason.clone());
                inner.set_connection_status(if matches!(reason, CloseReason::ClientDisconnected) {
                    ConnectionStatus::Disconnected
                } else {
                    ConnectionStatus::Closed
                });
                // Clear connection slot ONLY if it still points to this exact connection generation.
                {
                    let mut guard = inner.connection.write().unwrap_or_else(|e| e.into_inner());
                    if guard.as_ref().is_some_and(|c| c.generation == conn_gen) {
                        guard.take();
                    }
                }
                if !matches!(reason, CloseReason::ClientDisconnected) {
                    let _ = inner.clear_voice_and_intent().await;
                }
                inner.emit_event(ClientEvent::Closed(reason));
            }
        }
    }
}

async fn handle_server_voice_authority_cleared(
    inner: &Arc<ClientInner>,
    previous_session_id: Option<VoiceSessionId>,
    reason: VoiceAuthorityReason,
) {
    let hard_revoke = matches!(
        reason,
        VoiceAuthorityReason::Kicked
            | VoiceAuthorityReason::Banned
            | VoiceAuthorityReason::ChannelDeleted
            | VoiceAuthorityReason::ChannelAccessLost
            | VoiceAuthorityReason::LoggedOut
            | VoiceAuthorityReason::SessionReplaced
            | VoiceAuthorityReason::Left
            | VoiceAuthorityReason::Revoked
    );
    inner.cancel_recovery_task().await;
    let prev = {
        let _lock = inner.voice_op_lock.lock().await;
        let matches_local = inner
            .current_voice_session()
            .is_some_and(|s| previous_session_id.is_none_or(|prev| prev == s.session_id()));
        if !matches_local {
            return;
        }
        if hard_revoke {
            *inner
                .voice_intent
                .write()
                .unwrap_or_else(|e| e.into_inner()) = None;
        }
        inner.stop_local_voice_session().await
    };
    if let Some(prev) = prev
        && reason != VoiceAuthorityReason::Left
    {
        inner.emit_event(ClientEvent::Voice(VoiceEvent::Revoked {
            channel_id: prev.channel_id(),
            session_id: prev.session_id(),
            reason,
        }));
    }
}

fn build_voice_join_event(
    previous_channel: Option<Snowflake>,
    to_channel_id: Snowflake,
    session: VoiceSession,
) -> VoiceEvent {
    match previous_channel {
        Some(from) if from != to_channel_id => VoiceEvent::Moved {
            from_channel_id: from,
            to_channel_id,
            session,
        },
        _ => VoiceEvent::Joined {
            channel_id: to_channel_id,
            session,
        },
    }
}

fn decode_voice_key(
    encrypted: bool,
    key_b64: Option<&zephyrvox_types::SecretString>,
) -> Result<Option<SessionKey>, SdkError> {
    if !encrypted {
        return Ok(None);
    }
    let b64 = key_b64.ok_or_else(|| {
        SdkError::InvalidVoiceNegotiation("encrypted voice.join ack omitted session key".to_owned())
    })?;
    let decoded = STANDARD.decode(b64.as_str()).map_err(|err| {
        SdkError::InvalidVoiceNegotiation(format!("invalid base64 voice key: {err}"))
    })?;
    let raw_key: [u8; 32] = decoded.try_into().map_err(|_| {
        SdkError::InvalidVoiceNegotiation("voice session key must be 32 bytes".to_owned())
    })?;
    Ok(Some(SessionKey::from_bytes(raw_key)))
}

fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    trimmed.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Selects the UDP voice host to dial from server metadata and the authenticated [`ServerCard`].
///
/// When a remote server advertises a loopback endpoint (e.g. default `advertised_host = "localhost"`
/// on a LAN host) while the client reached the server via a non-loopback `ServerCard` host,
/// falls back to the authenticated `ServerCard` host because loopback can never reach a remote peer.
fn effective_voice_endpoint_host<'a>(advertised_host: &'a str, card_host: &'a str) -> &'a str {
    let advertised = advertised_host.trim();
    let card = card_host.trim();
    if is_loopback_host(advertised) && !card.is_empty() && !is_loopback_host(card) {
        card
    } else {
        advertised
    }
}

async fn resolve_udp_endpoint(
    runtime: &tokio::runtime::Handle,
    host: &str,
    port: u16,
) -> Result<SocketAddr, SdkError> {
    let host_owned = host.to_owned();
    let addr = runtime
        .spawn(async move {
            let addrs: Vec<SocketAddr> = lookup_host((host_owned.as_str(), port)).await?.collect();
            // Prefer IPv4 when a hostname (such as `localhost` on macOS) resolves to both
            // IPv6 and IPv4, matching typical IPv4 wildcard (`0.0.0.0`) UDP listeners.
            let picked = addrs
                .iter()
                .copied()
                .find(SocketAddr::is_ipv4)
                .or_else(|| addrs.into_iter().next());
            Ok::<Option<SocketAddr>, std::io::Error>(picked)
        })
        .await
        .map_err(|err| {
            SdkError::InvalidVoiceNegotiation(format!("UDP DNS lookup task failed: {err}"))
        })?
        .map_err(|err| {
            SdkError::InvalidVoiceNegotiation(format!(
                "failed to resolve voice UDP endpoint {host}:{port}: {err}"
            ))
        })?;
    addr.ok_or_else(|| {
        SdkError::InvalidVoiceNegotiation(format!(
            "voice UDP endpoint {host}:{port} resolved to zero addresses"
        ))
    })
}

fn map_close_reason_to_sdk_error(reason: Option<CloseReason>) -> SdkError {
    match reason {
        Some(CloseReason::AuthRevoked(r)) => SdkError::Realtime(RealtimeError::AuthRevoked(r)),
        Some(CloseReason::AuthExpired(c)) => SdkError::Realtime(RealtimeError::AuthExpired(c)),
        Some(CloseReason::TlsPinMismatch { expected, actual }) => {
            SdkError::Realtime(RealtimeError::TlsPinMismatch { expected, actual })
        }
        Some(CloseReason::TlsInvalidCertificate) => {
            SdkError::Realtime(RealtimeError::TlsInvalidCertificate)
        }
        Some(CloseReason::ReconnectExhausted) => {
            SdkError::Realtime(RealtimeError::ReconnectExhausted)
        }
        Some(CloseReason::ProtocolError(msg)) => SdkError::Realtime(RealtimeError::Protocol(msg)),
        Some(CloseReason::SessionLimitExceeded) => {
            SdkError::Realtime(RealtimeError::Disconnected {
                code: Some(WsCloseCode::SessionLimitExceeded),
                reason: "session limit exceeded".to_owned(),
            })
        }
        Some(CloseReason::Replaced) => SdkError::Realtime(RealtimeError::Disconnected {
            code: Some(WsCloseCode::Replaced),
            reason: "replaced by newer connection".to_owned(),
        }),
        Some(CloseReason::ServerClosed(msg)) => SdkError::Realtime(RealtimeError::Disconnected {
            code: Some(WsCloseCode::Normal),
            reason: msg,
        }),
        Some(CloseReason::Shutdown) => SdkError::Shutdown,
        Some(CloseReason::ClientDisconnected) | None => SdkError::NotConnected,
    }
}

fn map_udp_revocation_reason(reason: VoiceRevocationReason) -> VoiceAuthorityReason {
    match reason {
        VoiceRevocationReason::Left => VoiceAuthorityReason::Left,
        VoiceRevocationReason::Replaced => VoiceAuthorityReason::SessionReplaced,
        VoiceRevocationReason::Kicked => VoiceAuthorityReason::Kicked,
        VoiceRevocationReason::Banned => VoiceAuthorityReason::Banned,
        VoiceRevocationReason::Expired => VoiceAuthorityReason::UdpTimeout,
        VoiceRevocationReason::ChannelDeleted => VoiceAuthorityReason::ChannelDeleted,
        VoiceRevocationReason::AccessLost => VoiceAuthorityReason::ChannelAccessLost,
        VoiceRevocationReason::Unknown(b) => VoiceAuthorityReason::Unknown(format!("udp_{b}")),
    }
}

#[cfg(test)]
mod endpoint_tests {
    use super::*;

    #[test]
    fn loopback_advertised_host_falls_back_to_remote_server_card_host() {
        assert_eq!(
            effective_voice_endpoint_host("localhost", "192.168.1.50"),
            "192.168.1.50"
        );
        assert_eq!(
            effective_voice_endpoint_host("LOCALHOST", "voice.lan.example"),
            "voice.lan.example"
        );
        assert_eq!(
            effective_voice_endpoint_host("127.0.0.1", "192.168.1.50"),
            "192.168.1.50"
        );
        assert_eq!(
            effective_voice_endpoint_host("::1", "192.168.1.50"),
            "192.168.1.50"
        );
        assert_eq!(
            effective_voice_endpoint_host("[::1]", "192.168.1.50"),
            "192.168.1.50"
        );
    }

    #[test]
    fn explicit_non_loopback_or_local_endpoints_are_preserved() {
        assert_eq!(
            effective_voice_endpoint_host("media.example.com", "api.example.com"),
            "media.example.com"
        );
        assert_eq!(
            effective_voice_endpoint_host("10.0.0.20", "192.168.1.50"),
            "10.0.0.20"
        );
        assert_eq!(
            effective_voice_endpoint_host("localhost", "127.0.0.1"),
            "localhost"
        );
        assert_eq!(
            effective_voice_endpoint_host("127.0.0.1", "localhost"),
            "127.0.0.1"
        );
    }

    #[tokio::test]
    async fn resolve_udp_endpoint_prefers_ipv4_for_localhost() {
        let handle = tokio::runtime::Handle::current();
        let addr = resolve_udp_endpoint(&handle, "localhost", 8746)
            .await
            .expect("localhost must resolve");
        assert!(addr.is_ipv4(), "expected IPv4 for localhost, got {addr}");
        assert_eq!(addr.port(), 8746);
    }
}
