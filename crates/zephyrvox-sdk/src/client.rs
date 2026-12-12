use std::{
    net::SocketAddr,
    sync::{
        Arc, RwLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use tokio::{
    net::lookup_host,
    sync::{Mutex as AsyncMutex, mpsc, watch},
    task::JoinHandle,
    time::sleep,
};
use zephyrvox_http::{
    ActivateRequest, ApiClient, ChangePasswordRequest, LoginRequest, LoginResult, RegisterRequest,
    UserSummary,
};
use zephyrvox_realtime::{
    CloseReason, ControlConnection, PresenceSetAck, RealtimeConfig, RealtimeEvent, StateStore,
};
use zephyrvox_types::{
    ActiveVoiceStreams, ClientState, ConnectionStatus, ControlConnectionId, ErrorCode, Metadata,
    Presence, Snowflake, StateEventKind, VoiceAuthorityReason, VoiceJoinAction,
    VoiceRevocationReason, VoiceSessionId, VoiceStatus,
};
use zephyrvox_voice::{SessionKey, VoiceSession as RawVoiceSession, VoiceSessionConfig};
use zephyrvox_wire::ServerCard;

use crate::{
    ClientConfig, ClientEvent, EventStream, SdkError, VoiceEvent, VoiceJoinOptions, VoiceSession,
    provider::HttpRealtimeProvider,
};

struct ClientInner {
    config: ClientConfig,
    api: ApiClient,
    state_store: StateStore,
    metadata: Arc<RwLock<Option<Arc<Metadata>>>>,
    connection: RwLock<Option<ControlConnection>>,
    connection_status_tx: watch::Sender<ConnectionStatus>,
    last_terminal: RwLock<Option<CloseReason>>,
    voice_generation: Arc<AtomicU64>,
    voice_slot: RwLock<Option<VoiceSession>>,
    voice_intent: RwLock<Option<Snowflake>>,
    voice_status_tx: watch::Sender<VoiceStatus>,
    active_streams_tx: watch::Sender<ActiveVoiceStreams>,
    voice_op_lock: AsyncMutex<()>,
    event_tx: RwLock<Option<mpsc::Sender<ClientEvent>>>,
    is_shutdown: AtomicBool,
    bridge_task: AsyncMutex<Option<JoinHandle<()>>>,
    recovery_task: AsyncMutex<Option<JoinHandle<()>>>,
}

/// Unified high-level client facade coordinating HTTP, WebSocket realtime sync,
/// and ZVX1 UDP voice transport.
///
/// Cloning `Client` is cheap (`Arc`). Every read-only getter is synchronous and
/// lock-free / short-critical-section, safe to invoke directly from GPUI render loops.
#[derive(Clone)]
pub struct Client {
    inner: Arc<ClientInner>,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("server_card", &self.inner.config.server_card)
            .field("connection_status", &self.connection_status())
            .field("voice_status", &self.voice_status())
            .finish()
    }
}

impl Client {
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
        let (voice_status_tx, _) = watch::channel(VoiceStatus::Closed);
        let (active_streams_tx, _) = watch::channel(ActiveVoiceStreams::default());

        let client = Self {
            inner: Arc::new(ClientInner {
                config,
                api,
                state_store: StateStore::new(),
                metadata: Arc::new(RwLock::new(None)),
                connection: RwLock::new(None),
                connection_status_tx,
                last_terminal: RwLock::new(None),
                voice_generation: Arc::new(AtomicU64::new(0)),
                voice_slot: RwLock::new(None),
                voice_intent: RwLock::new(None),
                voice_status_tx,
                active_streams_tx,
                voice_op_lock: AsyncMutex::new(()),
                event_tx: RwLock::new(Some(event_tx)),
                is_shutdown: AtomicBool::new(false),
                bridge_task: AsyncMutex::new(None),
                recovery_task: AsyncMutex::new(None),
            }),
        };
        Ok((client, EventStream::new(event_rx)))
    }

    // -----------------------------------------------------------------------
    // Synchronous zero-.await getters (GPUI render-thread friendly)
    // -----------------------------------------------------------------------

    /// Returns the configured [`ServerCard`].
    pub fn server_card(&self) -> &ServerCard {
        &self.inner.config.server_card
    }

    /// Returns the configured device identifier.
    pub fn device_id(&self) -> &str {
        &self.inner.config.device_id
    }

    /// Returns the underlying typed Protocol v1 [`ApiClient`] for direct REST operations.
    pub fn api(&self) -> &ApiClient {
        &self.inner.api
    }

    /// Returns the long-lived [`StateStore`] shared across all reconnects.
    pub fn state_store(&self) -> &StateStore {
        &self.inner.state_store
    }

    /// Synchronously returns the cached server [`Metadata`], if [`Self::probe`] has succeeded.
    pub fn metadata(&self) -> Option<Arc<Metadata>> {
        self.inner
            .metadata
            .read()
            .expect("metadata lock poisoned")
            .clone()
    }

    /// Returns a long-lived `watch::Receiver` for reactive [`ClientState`] updates.
    ///
    /// Valid from `Client::new` across reconnects and explicit `disconnect()`/`connect()` cycles.
    pub fn state_rx(&self) -> watch::Receiver<Option<Arc<ClientState>>> {
        self.inner.state_store.subscribe()
    }

    /// Synchronously returns the current immutable [`ClientState`] snapshot, if synced.
    pub fn snapshot(&self) -> Option<Arc<ClientState>> {
        self.inner.state_store.snapshot()
    }

    /// Synchronously returns the current realtime [`ConnectionStatus`].
    pub fn connection_status(&self) -> ConnectionStatus {
        *self.inner.connection_status_tx.borrow()
    }

    /// Returns a long-lived `watch::Receiver` for [`ConnectionStatus`] changes.
    pub fn connection_status_rx(&self) -> watch::Receiver<ConnectionStatus> {
        self.inner.connection_status_tx.subscribe()
    }

    /// Synchronously returns the server-assigned `control_connection_id`, if connected.
    pub fn control_connection_id(&self) -> Option<ControlConnectionId> {
        self.inner
            .connection
            .read()
            .expect("connection lock poisoned")
            .as_ref()
            .and_then(ControlConnection::control_connection_id)
    }

    /// Synchronously returns the last terminal [`CloseReason`], if the connection stopped.
    pub fn last_terminal_error(&self) -> Option<CloseReason> {
        self.inner
            .last_terminal
            .read()
            .expect("last_terminal lock poisoned")
            .clone()
    }

    /// Synchronously returns the active [`VoiceSession`] handle, if currently in voice.
    pub fn voice_session(&self) -> Option<VoiceSession> {
        self.inner
            .voice_slot
            .read()
            .expect("voice_slot lock poisoned")
            .clone()
    }

    /// Synchronously returns the current UDP [`VoiceStatus`].
    pub fn voice_status(&self) -> VoiceStatus {
        *self.inner.voice_status_tx.borrow()
    }

    /// Returns a long-lived `watch::Receiver` for [`VoiceStatus`] transitions.
    pub fn voice_status_rx(&self) -> watch::Receiver<VoiceStatus> {
        self.inner.voice_status_tx.subscribe()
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
        self.inner.active_streams_tx.subscribe()
    }

    /// Immediately wakes reconnect backoff or sends a proactive Ping probe on the active WS.
    pub fn reconnect_now(&self) {
        if let Some(conn) = self
            .inner
            .connection
            .read()
            .expect("connection lock poisoned")
            .clone()
        {
            conn.reconnect_now();
        }
    }

    /// Awaits until the control connection reaches [`ConnectionStatus::Live`].
    ///
    /// Returns an error immediately if the connection stops permanently before reaching `Live`.
    pub async fn wait_until_live(&self) -> Result<(), SdkError> {
        let mut rx = self.connection_status_rx();
        loop {
            match *rx.borrow() {
                ConnectionStatus::Live => return Ok(()),
                ConnectionStatus::Closed => {
                    if let Some(CloseReason::AuthRevoked(reason)) = self.last_terminal_error() {
                        return Err(SdkError::Realtime(
                            zephyrvox_realtime::RealtimeError::AuthRevoked(reason),
                        ));
                    }
                    return Err(SdkError::NotConnected);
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
        self.ensure_not_shutdown()?;
        let resp = self.inner.api.metadata().await?;
        let arc = Arc::new(resp.data);
        *self
            .inner
            .metadata
            .write()
            .expect("metadata lock poisoned") = Some(Arc::clone(&arc));
        Ok(arc)
    }

    /// Refreshes cached server [`Metadata`].
    pub async fn refresh_metadata(&self) -> Result<Arc<Metadata>, SdkError> {
        self.probe().await
    }

    /// Activates an uninitialized server and creates the initial owner account.
    pub async fn activate(&self, request: ActivateRequest) -> Result<UserSummary, SdkError> {
        self.ensure_not_shutdown()?;
        Ok(self.inner.api.auth().activate(request).await?.data)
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
            self.inner.config.device_id.clone(),
        ))
        .await
    }

    /// Registers a new user account.
    pub async fn register(&self, request: RegisterRequest) -> Result<UserSummary, SdkError> {
        self.ensure_not_shutdown()?;
        Ok(self.inner.api.auth().register(request).await?.data)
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
            self.inner.config.device_id.clone(),
        ))
        .await
    }

    /// Authenticates and persists the issued token pair, disconnecting any prior session first.
    pub async fn login(&self, request: LoginRequest) -> Result<LoginResult, SdkError> {
        self.ensure_not_shutdown()?;
        self.disconnect().await?;
        self.inner.state_store.clear();
        let res = self.inner.api.auth().login(request).await?.data;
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
            self.inner.config.device_id.clone(),
        ))
        .await
    }

    // -----------------------------------------------------------------------
    // Realtime Connection & Session Termination Lifecycle
    // -----------------------------------------------------------------------

    /// Establishes (or re-establishes after [`Self::disconnect`]) the WebSocket control connection.
    ///
    /// Automatically calls [`Self::probe`] first if server metadata has not been fetched yet.
    pub async fn connect(&self) -> Result<(), SdkError> {
        self.ensure_not_shutdown()?;

        // Already connecting/live? Disconnect previous handle cleanly first.
        if self
            .inner
            .connection
            .read()
            .expect("connection lock poisoned")
            .is_some()
        {
            self.disconnect().await?;
        }

        let meta = match self.metadata() {
            Some(m) => m,
            None => self.probe().await?,
        };

        let runtime = self.runtime_handle()?;
        let mut rt_cfg = RealtimeConfig::default()
            .with_metadata_timings(&meta.realtime)
            .with_reconnect_policy(self.inner.config.reconnect_policy.clone())
            .with_initial_presence(self.inner.config.initial_presence.clone())
            .with_runtime(runtime.clone());
        rt_cfg.event_capacity = self.inner.config.event_capacity;

        let provider = Arc::new(HttpRealtimeProvider::new(
            self.inner.api.clone(),
            Arc::clone(&self.inner.metadata),
        ));
        let (conn, rt_events) = match &self.inner.config.ws_connector {
            Some(connector) => ControlConnection::connect_with_connector(
                self.inner.config.server_card.clone(),
                rt_cfg,
                Arc::clone(connector),
                provider,
                self.inner.state_store.clone(),
            )?,
            None => ControlConnection::connect(
                self.inner.config.server_card.clone(),
                rt_cfg,
                provider,
                self.inner.state_store.clone(),
            )?,
        };

        *self
            .inner
            .last_terminal
            .write()
            .expect("last_terminal lock poisoned") = None;
        *self
            .inner
            .connection
            .write()
            .expect("connection lock poisoned") = Some(conn.clone());
        self.set_connection_status(ConnectionStatus::Connecting);

        let client_clone = self.clone();
        let bridge = runtime.spawn(run_event_bridge(client_clone, conn, rt_events));
        *self.inner.bridge_task.lock().await = Some(bridge);
        Ok(())
    }

    /// Cleanly stops UDP voice, closes the WebSocket with `1000 Normal`, and returns to
    /// [`ConnectionStatus::Disconnected`] while keeping `Client` reusable for a later [`Self::connect`].
    pub async fn disconnect(&self) -> Result<(), SdkError> {
        self.cancel_recovery_task().await;
        {
            let _lock = self.inner.voice_op_lock.lock().await;
            *self
                .inner
                .voice_intent
                .write()
                .expect("voice_intent lock poisoned") = None;
            self.stop_local_voice_session().await;
        }
        let conn = self
            .inner
            .connection
            .write()
            .expect("connection lock poisoned")
            .take();
        if let Some(conn) = conn {
            conn.disconnect().await;
        }
        if let Some(bridge) = self.inner.bridge_task.lock().await.take() {
            let _ = bridge.await;
        }
        self.set_connection_status(ConnectionStatus::Disconnected);
        Ok(())
    }

    /// Ordered session termination: stops UDP -> clears voice intent -> closes WS ->
    /// calls `POST /api/v1/auth/logout` -> clears local credentials and [`StateStore`].
    pub async fn logout(&self) -> Result<(), SdkError> {
        self.disconnect().await?;
        let res = self.inner.api.auth().logout().await;
        self.inner.state_store.clear();
        res?;
        Ok(())
    }

    /// Ordered password change: stops UDP -> clears voice intent -> closes WS ->
    /// calls `POST /api/v1/me/password` -> clears local credentials and [`StateStore`].
    pub async fn change_password(&self, request: ChangePasswordRequest) -> Result<(), SdkError> {
        self.ensure_not_shutdown()?;
        self.disconnect().await?;
        let res = self.inner.api.users().change_password(request).await;
        self.inner.state_store.clear();
        res?;
        Ok(())
    }

    /// Permanently shuts down UDP voice, WebSocket control connection, and closes [`EventStream`].
    pub async fn shutdown(&self) -> Result<(), SdkError> {
        if self.inner.is_shutdown.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        self.cancel_recovery_task().await;
        {
            let _lock = self.inner.voice_op_lock.lock().await;
            *self
                .inner
                .voice_intent
                .write()
                .expect("voice_intent lock poisoned") = None;
            self.stop_local_voice_session().await;
        }
        let conn = self
            .inner
            .connection
            .write()
            .expect("connection lock poisoned")
            .take();
        if let Some(conn) = conn {
            conn.shutdown().await;
        }
        if let Some(bridge) = self.inner.bridge_task.lock().await.take() {
            let _ = bridge.await;
        }
        self.set_connection_status(ConnectionStatus::Closed);
        // Drop the master event_tx so EventStream::recv() drains queued events and returns None.
        let _ = self
            .inner
            .event_tx
            .write()
            .expect("event_tx lock poisoned")
            .take();
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Presence & Voice Facade Commands
    // -----------------------------------------------------------------------

    /// Updates presence on the active WebSocket connection (`presence.set`).
    pub async fn set_presence(&self, presence: Presence) -> Result<PresenceSetAck, SdkError> {
        self.ensure_not_shutdown()?;
        let conn = self.require_connection()?;
        Ok(conn.set_presence(presence).await?)
    }

    /// Joins (or moves into) a voice channel via WS `voice.join` and starts the UDP ZVX1 worker.
    pub async fn join_voice(
        &self,
        channel_id: Snowflake,
        options: VoiceJoinOptions,
    ) -> Result<VoiceSession, SdkError> {
        self.ensure_not_shutdown()?;
        self.cancel_recovery_task().await;
        let _lock = self.inner.voice_op_lock.lock().await;
        self.join_voice_locked(channel_id, options.force_new).await
    }

    /// Moves the active voice session to another voice channel (reusing UDP session seamlessly when possible).
    pub async fn move_voice(&self, channel_id: Snowflake) -> Result<VoiceSession, SdkError> {
        self.join_voice(channel_id, VoiceJoinOptions::new()).await
    }

    /// Voluntarily leaves the active voice channel: clears intent, stops UDP (`BYE`), and sends WS `voice.leave`.
    pub async fn leave_voice(&self) -> Result<(), SdkError> {
        self.ensure_not_shutdown()?;
        self.cancel_recovery_task().await;
        let _lock = self.inner.voice_op_lock.lock().await;

        *self
            .inner
            .voice_intent
            .write()
            .expect("voice_intent lock poisoned") = None;
        let previous = self.stop_local_voice_session().await;
        let session_id = previous.as_ref().map(VoiceSession::session_id);

        if let Ok(conn) = self.require_connection() {
            let _ = conn.voice_leave(session_id).await;
        }
        if let Some(prev) = previous {
            self.emit_event(ClientEvent::Voice(VoiceEvent::Left {
                channel_id: prev.channel_id(),
                session_id: prev.session_id(),
            }))
            .await;
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Internal voice & lifecycle helpers
    // -----------------------------------------------------------------------

    async fn join_voice_locked(
        &self,
        channel_id: Snowflake,
        force_new: bool,
    ) -> Result<VoiceSession, SdkError> {
        let conn = self.require_connection()?;
        let meta = match self.metadata() {
            Some(m) => m,
            None => self.probe().await?,
        };

        let previous_session = self.voice_session();
        let previous_channel = previous_session.as_ref().map(VoiceSession::channel_id);

        let ack = conn.voice_join(channel_id, force_new).await?;
        *self
            .inner
            .voice_intent
            .write()
            .expect("voice_intent lock poisoned") = Some(ack.channel_id);

        // If the server reused or moved our already-running UDP session, keep the exact
        // same UDP worker (monotonic nonces, zero audio interruption!) and rotate generation token.
        if matches!(ack.action, VoiceJoinAction::Reused | VoiceJoinAction::Moved)
            && let Some(existing) = &previous_session
            && existing.session_id() == ack.voice_session_id
            && !matches!(
                existing.raw().status(),
                VoiceStatus::Closed | VoiceStatus::Unreachable | VoiceStatus::Revoked(_)
            )
        {
            let new_gen = self.inner.voice_generation.fetch_add(1, Ordering::AcqRel) + 1;
            let updated = existing.with_channel(ack.channel_id, new_gen);
            *self
                .inner
                .voice_slot
                .write()
                .expect("voice_slot lock poisoned") = Some(updated.clone());
            self.spawn_voice_monitor(updated.clone());

            let ev = match previous_channel {
                Some(from) if from != ack.channel_id => VoiceEvent::Moved {
                    from_channel_id: from,
                    to_channel_id: ack.channel_id,
                    session: updated.clone(),
                },
                _ => VoiceEvent::Joined {
                    channel_id: ack.channel_id,
                    session: updated.clone(),
                },
            };
            self.emit_event(ClientEvent::Voice(ev)).await;
            return Ok(updated);
        }

        // Start a fresh ZVX1 UDP session.
        let key = if ack.encrypted {
            let b64 = ack.key_b64.as_ref().ok_or_else(|| {
                SdkError::InvalidVoiceNegotiation(
                    "encrypted voice.join ack omitted session key".to_owned(),
                )
            })?;
            let decoded = STANDARD.decode(b64.as_str()).map_err(|err| {
                SdkError::InvalidVoiceNegotiation(format!("invalid base64 voice key: {err}"))
            })?;
            let raw_key: [u8; 32] = decoded.try_into().map_err(|_| {
                SdkError::InvalidVoiceNegotiation("voice session key must be 32 bytes".to_owned())
            })?;
            Some(SessionKey::from_bytes(raw_key))
        } else {
            None
        };

        let remote_addr = resolve_udp_endpoint(&meta.voice.endpoint.host, meta.voice.endpoint.port).await?;
        let runtime = self.runtime_handle()?;

        let mut voice_cfg = VoiceSessionConfig::new(
            remote_addr,
            ack.voice_session_id,
            ack.channel_id,
            key,
            ack.max_payload,
        )
        .with_metadata_timings(&meta.voice)
        .with_runtime(runtime);
        if let Some(snap) = self.snapshot() {
            voice_cfg = voice_cfg.with_self_user_id(snap.self_state.user_id);
        }

        // Stop old UDP worker before replacing slot.
        self.stop_local_voice_session().await;

        let raw = RawVoiceSession::start(voice_cfg).await?;
        let new_gen = self.inner.voice_generation.fetch_add(1, Ordering::AcqRel) + 1;
        let session = VoiceSession::new(
            raw,
            ack.channel_id,
            new_gen,
            Arc::clone(&self.inner.voice_generation),
        );
        *self
            .inner
            .voice_slot
            .write()
            .expect("voice_slot lock poisoned") = Some(session.clone());
        self.set_voice_status(session.raw().status());
        self.spawn_voice_monitor(session.clone());

        let ev = match previous_channel {
            Some(from) if from != ack.channel_id => VoiceEvent::Moved {
                from_channel_id: from,
                to_channel_id: ack.channel_id,
                session: session.clone(),
            },
            _ => VoiceEvent::Joined {
                channel_id: ack.channel_id,
                session: session.clone(),
            },
        };
        self.emit_event(ClientEvent::Voice(ev)).await;
        Ok(session)
    }

    async fn stop_local_voice_session(&self) -> Option<VoiceSession> {
        // Bump generation immediately so stale handles cannot interact with future sessions.
        self.inner.voice_generation.fetch_add(1, Ordering::AcqRel);
        let prev = self
            .inner
            .voice_slot
            .write()
            .expect("voice_slot lock poisoned")
            .take();
        if let Some(session) = &prev {
            session.raw().close().await;
        }
        self.set_voice_status(VoiceStatus::Closed);
        self.inner
            .active_streams_tx
            .send_replace(ActiveVoiceStreams::default());
        prev
    }

    fn spawn_voice_monitor(&self, session: VoiceSession) {
        let Ok(runtime) = self.runtime_handle() else {
            return;
        };
        let client = self.clone();
        runtime.spawn(async move {
            let my_gen = session.generation();
            let sid = session.session_id();
            let channel_id = session.channel_id();
            let mut status_rx = session.subscribe_status();
            let mut streams_rx = session.subscribe_active_streams();

            // Synchronize any transition that occurred between RawVoiceSession::start
            // and this monitor task's first poll (watch::subscribe marks current value seen).
            if client.inner.voice_generation.load(Ordering::Acquire) != my_gen {
                return;
            }
            let initial_status = *status_rx.borrow_and_update();
            client.set_voice_status(initial_status);
            let initial_streams = streams_rx.borrow_and_update().clone();
            if !initial_streams.is_empty() {
                client.inner.active_streams_tx.send_replace(initial_streams);
            }
            match initial_status {
                VoiceStatus::Revoked(reason) => {
                    client.handle_udp_terminal(my_gen, channel_id, sid, Some(reason)).await;
                    return;
                }
                VoiceStatus::Unreachable | VoiceStatus::Closed => {
                    client.handle_udp_terminal(my_gen, channel_id, sid, None).await;
                    return;
                }
                _ => {}
            }

            loop {
                tokio::select! {
                    res = status_rx.changed() => {
                        if res.is_err() || client.inner.voice_generation.load(Ordering::Acquire) != my_gen {
                            return;
                        }
                        let status = *status_rx.borrow_and_update();
                        client.set_voice_status(status);
                        client.emit_event(ClientEvent::Voice(VoiceEvent::StatusChanged {
                            session_id: sid,
                            status,
                        })).await;

                        match status {
                            VoiceStatus::Revoked(reason) => {
                                client.handle_udp_terminal(my_gen, channel_id, sid, Some(reason)).await;
                                return;
                            }
                            VoiceStatus::Unreachable | VoiceStatus::Closed => {
                                client.handle_udp_terminal(my_gen, channel_id, sid, None).await;
                                return;
                            }
                            _ => {}
                        }
                    }
                    res = streams_rx.changed() => {
                        if res.is_err() || client.inner.voice_generation.load(Ordering::Acquire) != my_gen {
                            return;
                        }
                        let streams = streams_rx.borrow_and_update().clone();
                        client.inner.active_streams_tx.send_replace(streams);
                    }
                }
            }
        });
    }

    async fn handle_udp_terminal(
        &self,
        my_gen: u64,
        channel_id: Snowflake,
        session_id: VoiceSessionId,
        revoked: Option<VoiceRevocationReason>,
    ) {
        let cleared = {
            let mut slot = self
                .inner
                .voice_slot
                .write()
                .expect("voice_slot lock poisoned");
            if slot.as_ref().is_some_and(|s| s.generation() == my_gen) {
                slot.take();
                true
            } else {
                false
            }
        };
        if !cleared {
            return;
        }
        self.inner
            .active_streams_tx
            .send_replace(ActiveVoiceStreams::default());
        if let Some(udp_reason) = revoked {
            let auth_reason = map_udp_revocation_reason(udp_reason);
            if !matches!(udp_reason, VoiceRevocationReason::Expired) {
                *self
                    .inner
                    .voice_intent
                    .write()
                    .expect("voice_intent lock poisoned") = None;
            }
            self.emit_event(ClientEvent::Voice(VoiceEvent::Revoked {
                channel_id,
                session_id,
                reason: auth_reason,
            }))
            .await;
        }
    }

    async fn spawn_voice_recovery(&self) {
        self.cancel_recovery_task().await;
        let Ok(runtime) = self.runtime_handle() else {
            return;
        };
        let client = self.clone();
        let handle = runtime.spawn(async move {
            client.run_voice_recovery().await;
        });
        *self.inner.recovery_task.lock().await = Some(handle);
    }

    async fn cancel_recovery_task(&self) {
        if let Some(handle) = self.inner.recovery_task.lock().await.take() {
            handle.abort();
        }
    }

    async fn run_voice_recovery(&self) {
        let _lock = self.inner.voice_op_lock.lock().await;
        let desired_channel = *self
            .inner
            .voice_intent
            .read()
            .expect("voice_intent lock poisoned");
        let Some(target_channel) = desired_channel else {
            return;
        };
        let Ok(conn) = self.require_connection() else {
            return;
        };

        // Step 1: If local UDP session is still alive, try seamless WS voice.attach first!
        if let Some(existing) = self.voice_session()
            && !matches!(
                existing.raw().status(),
                VoiceStatus::Closed | VoiceStatus::Unreachable | VoiceStatus::Revoked(_)
            )
        {
            match conn.voice_attach(existing.session_id()).await {
                Ok(ack) => {
                    self.emit_event(ClientEvent::Voice(VoiceEvent::Attached {
                        channel_id: ack.channel_id,
                        session: existing,
                    }))
                    .await;
                    return;
                }
                Err(err) => {
                    if matches!(err.error_code(), Some(ErrorCode::VoiceSessionRevoked)) {
                        *self
                            .inner
                            .voice_intent
                            .write()
                            .expect("voice_intent lock poisoned") = None;
                        let channel = existing.channel_id();
                        let sid = existing.session_id();
                        self.stop_local_voice_session().await;
                        self.emit_event(ClientEvent::Voice(VoiceEvent::Revoked {
                            channel_id: channel,
                            session_id: sid,
                            reason: VoiceAuthorityReason::Revoked,
                        }))
                        .await;
                        return;
                    }
                    // Expired/stale -> close old UDP and fall through to bounded rejoin if enabled.
                    self.stop_local_voice_session().await;
                    if !self.inner.config.auto_rejoin_voice {
                        self.emit_event(ClientEvent::Error(SdkError::Realtime(err)))
                            .await;
                        return;
                    }
                }
            }
        } else if !self.inner.config.auto_rejoin_voice {
            return;
        }

        // Step 2: Bounded auto-rejoin (up to 3 attempts with backoff).
        let backoffs = [
            Duration::from_millis(0),
            Duration::from_millis(500),
            Duration::from_millis(1500),
        ];
        for delay in backoffs {
            if !delay.is_zero() {
                sleep(delay).await;
            }
            if *self
                .inner
                .voice_intent
                .read()
                .expect("voice_intent lock poisoned")
                != Some(target_channel)
            {
                return;
            }
            match self.join_voice_locked(target_channel, false).await {
                Ok(_) => return,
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
                        *self
                            .inner
                            .voice_intent
                            .write()
                            .expect("voice_intent lock poisoned") = None;
                        self.emit_event(ClientEvent::Error(err)).await;
                        return;
                    }
                }
            }
        }
    }

    fn require_connection(&self) -> Result<ControlConnection, SdkError> {
        self.inner
            .connection
            .read()
            .expect("connection lock poisoned")
            .clone()
            .ok_or(SdkError::NotConnected)
    }

    fn runtime_handle(&self) -> Result<tokio::runtime::Handle, SdkError> {
        if let Some(handle) = &self.inner.config.runtime {
            return Ok(handle.clone());
        }
        tokio::runtime::Handle::try_current().map_err(|_| {
            SdkError::InvalidConfig(
                "no active Tokio runtime; pass ClientConfig::with_runtime(...)".to_owned(),
            )
        })
    }

    fn ensure_not_shutdown(&self) -> Result<(), SdkError> {
        if self.inner.is_shutdown.load(Ordering::Acquire) {
            return Err(SdkError::Shutdown);
        }
        Ok(())
    }

    fn set_connection_status(&self, status: ConnectionStatus) {
        let _ = self.inner.connection_status_tx.send_if_modified(|cur| {
            if *cur == status {
                false
            } else {
                *cur = status;
                true
            }
        });
    }

    fn set_voice_status(&self, status: VoiceStatus) {
        let _ = self.inner.voice_status_tx.send_if_modified(|cur| {
            if *cur == status {
                false
            } else {
                *cur = status;
                true
            }
        });
    }

    async fn emit_event(&self, event: ClientEvent) {
        let tx = self
            .inner
            .event_tx
            .read()
            .expect("event_tx lock poisoned")
            .clone();
        if let Some(tx) = tx {
            let _ = tx.send(event).await;
        }
    }
}

async fn run_event_bridge(
    client: Client,
    conn: ControlConnection,
    mut rt_events: mpsc::Receiver<RealtimeEvent>,
) {
    while let Some(ev) = rt_events.recv().await {
        match ev {
            RealtimeEvent::StatusChanged(status) => {
                client.set_connection_status(status);
                client
                    .emit_event(ClientEvent::ConnectionStatusChanged(status))
                    .await;
            }
            RealtimeEvent::Ready {
                control_connection_id,
            } => {
                client
                    .emit_event(ClientEvent::Ready {
                        control_connection_id,
                    })
                    .await;
            }
            RealtimeEvent::Live { .. } => {
                // Non-blocking background voice attach / bounded rejoin!
                if client
                    .inner
                    .voice_intent
                    .read()
                    .expect("voice_intent lock poisoned")
                    .is_some()
                {
                    client.spawn_voice_recovery().await;
                }
            }
            RealtimeEvent::SnapshotReplaced => {
                client.emit_event(ClientEvent::SnapshotReplaced).await;
            }
            RealtimeEvent::State(state_ev) => {
                if let StateEventKind::VoiceAuthorityUpdated {
                    authority: None,
                    previous_voice_session_id,
                    reason,
                } = &state_ev.kind
                {
                    handle_server_voice_authority_cleared(
                        &client,
                        *previous_voice_session_id,
                        reason.clone(),
                    )
                    .await;
                }
                client.emit_event(ClientEvent::State(state_ev)).await;
            }
            RealtimeEvent::VoiceStats(stats) => {
                client.emit_event(ClientEvent::VoiceStats(stats)).await;
            }
            RealtimeEvent::Disconnected {
                code,
                reason,
                will_reconnect,
            } => {
                client
                    .emit_event(ClientEvent::Disconnected {
                        code,
                        reason,
                        will_reconnect,
                    })
                    .await;
            }
            RealtimeEvent::AuthRevoked(reason) => {
                client.cancel_recovery_task().await;
                {
                    let _lock = client.inner.voice_op_lock.lock().await;
                    *client
                        .inner
                        .voice_intent
                        .write()
                        .expect("voice_intent lock poisoned") = None;
                    client.stop_local_voice_session().await;
                }
                client.emit_event(ClientEvent::AuthRevoked(reason)).await;
            }
            RealtimeEvent::Closed(reason) => {
                *client
                    .inner
                    .last_terminal
                    .write()
                    .expect("last_terminal lock poisoned") = Some(reason.clone());
                // Clear connection slot if it still points to this ended connection.
                {
                    let mut guard = client
                        .inner
                        .connection
                        .write()
                        .expect("connection lock poisoned");
                    if guard.as_ref().is_some_and(|c| c.status() == conn.status()) {
                        guard.take();
                    }
                }
                if !matches!(reason, CloseReason::ClientDisconnected) {
                    let _lock = client.inner.voice_op_lock.lock().await;
                    *client
                        .inner
                        .voice_intent
                        .write()
                        .expect("voice_intent lock poisoned") = None;
                    client.stop_local_voice_session().await;
                }
                client.emit_event(ClientEvent::Closed(reason)).await;
            }
        }
    }
}

async fn handle_server_voice_authority_cleared(
    client: &Client,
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
    let _lock = client.inner.voice_op_lock.lock().await;
    let matches_local = client.voice_session().is_some_and(|s| {
        previous_session_id.is_none_or(|prev| prev == s.session_id())
    });
    if !matches_local {
        return;
    }
    if hard_revoke {
        *client
            .inner
            .voice_intent
            .write()
            .expect("voice_intent lock poisoned") = None;
    }
    if let Some(prev) = client.stop_local_voice_session().await
        && reason != VoiceAuthorityReason::Left
    {
        client
            .emit_event(ClientEvent::Voice(VoiceEvent::Revoked {
                channel_id: prev.channel_id(),
                session_id: prev.session_id(),
                reason,
            }))
            .await;
    }
}

async fn resolve_udp_endpoint(host: &str, port: u16) -> Result<SocketAddr, SdkError> {
    let mut addrs = lookup_host((host, port)).await.map_err(|err| {
        SdkError::InvalidVoiceNegotiation(format!(
            "failed to resolve voice UDP endpoint {host}:{port}: {err}"
        ))
    })?;
    addrs.next().ok_or_else(|| {
        SdkError::InvalidVoiceNegotiation(format!(
            "voice UDP endpoint {host}:{port} resolved to zero addresses"
        ))
    })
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
