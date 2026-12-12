use std::sync::{Arc, RwLock};

use tokio::sync::{Notify, mpsc, oneshot, watch};
use zephyrvox_types::{
    ConnectionStatus, ControlConnectionId, Presence, Snowflake, VoiceSessionId,
};
use zephyrvox_wire::ServerCard;

use crate::{
    CloseReason, PresenceSetAck, RealtimeConfig, RealtimeError, RealtimeEvent, RealtimeProvider,
    StateStore, TokioTungsteniteConnector, VoiceAttachAck, VoiceJoinAck, VoiceLeaveAck,
    WebSocketConnector,
    engine::{
        EngineCommand, SharedEngineState, build_presence_cmd, build_voice_attach_cmd,
        build_voice_join_cmd, build_voice_leave_cmd, decode_presence_ack, decode_voice_attach_ack,
        decode_voice_join_ack, decode_voice_leave_ack, run_supervisor,
    },
};

/// Cloneable handle to one running Protocol v1 WebSocket control connection supervisor.
///
/// All read-only status/ID queries are synchronous and non-blocking so native
/// GUI render threads (e.g., GPUI) can read them directly without `.await`.
#[derive(Clone)]
pub struct ControlConnection {
    cmd_tx: mpsc::Sender<EngineCommand>,
    shared: Arc<SharedEngineState>,
    state_store: StateStore,
}

impl std::fmt::Debug for ControlConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ControlConnection")
            .field("status", &self.status())
            .field("control_connection_id", &self.control_connection_id())
            .finish()
    }
}

impl ControlConnection {
    /// Connects using the production [`TokioTungsteniteConnector`] with shared SPKI TLS pinning.
    pub fn connect(
        card: ServerCard,
        config: RealtimeConfig,
        provider: Arc<dyn RealtimeProvider>,
        state_store: StateStore,
    ) -> Result<(Self, mpsc::Receiver<RealtimeEvent>), RealtimeError> {
        let connector = Arc::new(TokioTungsteniteConnector::new(&card, config.connect_timeout)?);
        Self::connect_with_connector(card, config, connector, provider, state_store)
    }

    /// Connects using an injected [`WebSocketConnector`] (for unit tests and `zephyrvox-testkit`).
    pub fn connect_with_connector(
        card: ServerCard,
        config: RealtimeConfig,
        connector: Arc<dyn WebSocketConnector>,
        provider: Arc<dyn RealtimeProvider>,
        state_store: StateStore,
    ) -> Result<(Self, mpsc::Receiver<RealtimeEvent>), RealtimeError> {
        let runtime = match &config.runtime {
            Some(handle) => handle.clone(),
            None => tokio::runtime::Handle::try_current().map_err(|_| {
                RealtimeError::Protocol(
                    "no active Tokio runtime; pass RealtimeConfig::with_runtime(...)".to_owned(),
                )
            })?,
        };

        let (cmd_tx, cmd_rx) = mpsc::channel(64);
        let (event_tx, event_rx) = mpsc::channel(config.event_capacity.max(16));
        let (status_tx, _) = watch::channel(ConnectionStatus::Connecting);
        let shared = Arc::new(SharedEngineState {
            status_tx,
            control_id: RwLock::new(None),
            last_terminal: RwLock::new(None),
            reconnect_notify: Notify::new(),
        });

        runtime.spawn(run_supervisor(
            card,
            config,
            connector,
            provider,
            state_store.clone(),
            Arc::clone(&shared),
            cmd_rx,
            event_tx,
        ));

        Ok((
            Self {
                cmd_tx,
                shared,
                state_store,
            },
            event_rx,
        ))
    }

    /// Synchronously returns the current connection lifecycle status.
    pub fn status(&self) -> ConnectionStatus {
        *self.shared.status_tx.borrow()
    }

    /// Subscribes to connection status transitions.
    pub fn subscribe_status(&self) -> watch::Receiver<ConnectionStatus> {
        self.shared.status_tx.subscribe()
    }

    /// Synchronously returns the server-assigned `control_connection_id`, if connected.
    pub fn control_connection_id(&self) -> Option<ControlConnectionId> {
        *self
            .shared
            .control_id
            .read()
            .expect("control_id lock poisoned")
    }

    /// Synchronously returns the last terminal [`CloseReason`], if the connection has stopped.
    pub fn last_terminal_error(&self) -> Option<CloseReason> {
        self.shared
            .last_terminal
            .read()
            .expect("last_terminal lock poisoned")
            .clone()
    }

    /// Returns a clone of the shared [`StateStore`].
    pub fn state_store(&self) -> &StateStore {
        &self.state_store
    }

    /// Immediately wakes up a reconnect backoff sleep or sends a proactive Ping probe if connected.
    pub fn reconnect_now(&self) {
        self.shared.reconnect_notify.notify_one();
    }

    /// Updates the authenticated user's presence (`presence.set`).
    pub async fn set_presence(&self, presence: Presence) -> Result<PresenceSetAck, RealtimeError> {
        let data = self.send_command(build_presence_cmd(presence)).await?;
        decode_presence_ack(data)
    }

    /// Joins or moves into a voice channel via WS `voice.join`.
    pub async fn voice_join(
        &self,
        channel_id: Snowflake,
        force_new: bool,
    ) -> Result<VoiceJoinAck, RealtimeError> {
        let data = self
            .send_command(build_voice_join_cmd(channel_id, force_new))
            .await?;
        decode_voice_join_ack(data)
    }

    /// Reclaims a detached UDP voice session after WS reconnect via WS `voice.attach`.
    pub async fn voice_attach(
        &self,
        voice_session_id: VoiceSessionId,
    ) -> Result<VoiceAttachAck, RealtimeError> {
        let data = self
            .send_command(build_voice_attach_cmd(voice_session_id))
            .await?;
        decode_voice_attach_ack(data)
    }

    /// Leaves the active voice session via WS `voice.leave`.
    pub async fn voice_leave(
        &self,
        voice_session_id: Option<VoiceSessionId>,
    ) -> Result<VoiceLeaveAck, RealtimeError> {
        let data = self
            .send_command(build_voice_leave_cmd(voice_session_id))
            .await?;
        decode_voice_leave_ack(data)
    }

    /// Sends a clean `1000 Normal` close and stops the supervisor (status -> `Disconnected`).
    pub async fn disconnect(&self) {
        let (tx, rx) = oneshot::channel();
        if self
            .cmd_tx
            .send(EngineCommand::Disconnect {
                shutdown: false,
                ack: Some(tx),
            })
            .await
            .is_ok()
        {
            let _ = rx.await;
        }
    }

    /// Permanently shuts down the supervisor with a clean `1000 Normal` close (status -> `Closed`).
    pub async fn shutdown(&self) {
        let (tx, rx) = oneshot::channel();
        if self
            .cmd_tx
            .send(EngineCommand::Disconnect {
                shutdown: true,
                ack: Some(tx),
            })
            .await
            .is_ok()
        {
            let _ = rx.await;
        }
    }

    async fn send_command(
        &self,
        payload_fn: Box<dyn FnOnce(&str) -> String + Send>,
    ) -> Result<serde_json::Value, RealtimeError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(EngineCommand::SendCommand {
                payload_fn,
                reply: tx,
            })
            .await
            .map_err(|_| RealtimeError::Closed)?;
        rx.await.map_err(|_| RealtimeError::Closed)?
    }
}
