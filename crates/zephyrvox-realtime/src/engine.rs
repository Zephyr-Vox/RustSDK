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
    AuthUpdateAck, CloseReason, PresenceSetAck, RealtimeConfig, RealtimeError, RealtimeProvider,
    StateStore, VoiceAttachAck, VoiceJoinAck, VoiceLeaveAck, WebSocketConnector, WebSocketMessage,
    WebSocketSession,
    frame::{
        InboundFrame, decode_inbound_frame, encode_auth_update, encode_presence_set,
        encode_sync_hello, encode_voice_attach, encode_voice_join, encode_voice_leave,
        parse_auth_update_ack, parse_presence_set_ack, parse_voice_attach_ack,
        parse_voice_join_ack, parse_voice_leave_ack,
    },
};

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
    /// Initial or reconnected synchronization finished; stream is now `Live`.
    Live {
        /// Active 128-bit control connection ID.
        control_connection_id: ControlConnectionId,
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

pub(crate) enum EngineCommand {
    SendCommand {
        payload_fn: Box<dyn FnOnce(&str) -> String + Send>,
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
    pub(crate) fn set_status(&self, status: ConnectionStatus) {
        let _ = self.status_tx.send_if_modified(|cur| {
            if *cur == status {
                false
            } else {
                *cur = status;
                true
            }
        });
    }

    pub(crate) fn set_control_id(&self, id: Option<ControlConnectionId>) {
        *self.control_id.write().expect("control_id lock poisoned") = id;
    }

    pub(crate) fn set_terminal(&self, reason: CloseReason) {
        *self
            .last_terminal
            .write()
            .expect("last_terminal lock poisoned") = Some(reason);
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

/// Top-level reconnect supervisor task driving Protocol v1 WebSocket sessions.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_supervisor(
    card: ServerCard,
    config: RealtimeConfig,
    connector: Arc<dyn WebSocketConnector>,
    provider: Arc<dyn RealtimeProvider>,
    state_store: StateStore,
    shared: Arc<SharedEngineState>,
    mut cmd_rx: mpsc::Receiver<EngineCommand>,
    event_tx: mpsc::Sender<RealtimeEvent>,
) {
    let mut attempt: u32 = 0;
    let mut last_control_id: Option<ControlConnectionId> = None;
    let mut force_refresh_gen: Option<u64> = None;
    let mut last_refreshed_failed_gen: Option<u64> = None;

    loop {
        // Check if caller requested disconnect/shutdown before dialing.
        if let Ok(cmd) = cmd_rx.try_recv() {
            match cmd {
                EngineCommand::Disconnect { shutdown, ack } => {
                    let (status, reason) = if shutdown {
                        (ConnectionStatus::Closed, CloseReason::Shutdown)
                    } else {
                        (ConnectionStatus::Disconnected, CloseReason::ClientDisconnected)
                    };
                    finish_supervisor(&shared, &event_tx, status, reason, ack).await;
                    return;
                }
                EngineCommand::SendCommand { reply, .. } => {
                    let _ = reply.send(Err(RealtimeError::Disconnected {
                        code: None,
                        reason: "connection is not live".to_owned(),
                    }));
                }
            }
        }

        let dial_status = if attempt == 0 {
            ConnectionStatus::Connecting
        } else {
            ConnectionStatus::Reconnecting
        };
        emit_status(&shared, &event_tx, dial_status).await;

        // 1. Obtain or refresh access token (generation-based dedup).
        let (token, token_gen) = if let Some(failed_gen) = force_refresh_gen.take() {
            if last_refreshed_failed_gen == Some(failed_gen) {
                match provider.access_token().await {
                    Ok(pair) => pair,
                    Err(err) => {
                        let reason = map_provider_terminal(&err);
                        finish_supervisor(&shared, &event_tx, ConnectionStatus::Closed, reason, None)
                            .await;
                        return;
                    }
                }
            } else {
                match provider.refresh_access(failed_gen).await {
                    Ok((tok, new_gen)) => {
                        last_refreshed_failed_gen = Some(failed_gen);
                        (tok, new_gen)
                    }
                    Err(RealtimeError::AuthExpired(code)) => {
                        finish_supervisor(
                            &shared,
                            &event_tx,
                            ConnectionStatus::Closed,
                            CloseReason::AuthExpired(code),
                            None,
                        )
                        .await;
                        return;
                    }
                    Err(RealtimeError::AuthRequired) => {
                        finish_supervisor(
                            &shared,
                            &event_tx,
                            ConnectionStatus::Closed,
                            CloseReason::AuthExpired(None),
                            None,
                        )
                        .await;
                        return;
                    }
                    Err(RealtimeError::TlsPinMismatch { expected, actual }) => {
                        finish_supervisor(
                            &shared,
                            &event_tx,
                            ConnectionStatus::Closed,
                            CloseReason::TlsPinMismatch { expected, actual },
                            None,
                        )
                        .await;
                        return;
                    }
                    Err(RealtimeError::TlsInvalidCertificate) => {
                        finish_supervisor(
                            &shared,
                            &event_tx,
                            ConnectionStatus::Closed,
                            CloseReason::TlsInvalidCertificate,
                            None,
                        )
                        .await;
                        return;
                    }
                    Err(err) => {
                        // Transient network error during refresh: keep failed_gen retryable next round!
                        force_refresh_gen = Some(failed_gen);
                        if !sleep_or_interrupt(
                            &config,
                            &mut attempt,
                            None,
                            &shared,
                            &mut cmd_rx,
                            &event_tx,
                            err.to_string(),
                        )
                        .await
                        {
                            return;
                        }
                        continue;
                    }
                }
            }
        } else {
            match provider.access_token().await {
                Ok(pair) => pair,
                Err(err) => {
                    let reason = map_provider_terminal(&err);
                    finish_supervisor(&shared, &event_tx, ConnectionStatus::Closed, reason, None)
                        .await;
                    return;
                }
            }
        };

        // 2. Dial WS with ?replaces=<last_control_connection_id> when reconnecting.
        let url = match card.ws_url(&config.ws_path, last_control_id) {
            Ok(u) => u,
            Err(err) => {
                finish_supervisor(
                    &shared,
                    &event_tx,
                    ConnectionStatus::Closed,
                    CloseReason::ProtocolError(err.to_string()),
                    None,
                )
                .await;
                return;
            }
        };

        let mut session = match connector.connect(url, &token).await {
            Ok(s) => s,
            Err(RealtimeError::TlsPinMismatch { expected, actual }) => {
                finish_supervisor(
                    &shared,
                    &event_tx,
                    ConnectionStatus::Closed,
                    CloseReason::TlsPinMismatch { expected, actual },
                    None,
                )
                .await;
                return;
            }
            Err(RealtimeError::TlsInvalidCertificate) => {
                finish_supervisor(
                    &shared,
                    &event_tx,
                    ConnectionStatus::Closed,
                    CloseReason::TlsInvalidCertificate,
                    None,
                )
                .await;
                return;
            }
            Err(RealtimeError::UpgradeRejected {
                status,
                code,
                retry_after,
                message,
            }) => {
                if matches!(code, Some(ErrorCode::AuthAccountBanned)) {
                    let _ = event_tx
                        .send(RealtimeEvent::AuthRevoked(AuthRevokedReason::Banned))
                        .await;
                    finish_supervisor(
                        &shared,
                        &event_tx,
                        ConnectionStatus::Closed,
                        CloseReason::AuthRevoked(AuthRevokedReason::Banned),
                        None,
                    )
                    .await;
                    return;
                }
                if matches!(code, Some(ErrorCode::AuthTokenExpired)) || status == 401 {
                    if last_refreshed_failed_gen != Some(token_gen) {
                        force_refresh_gen = Some(token_gen);
                        continue;
                    }
                    finish_supervisor(
                        &shared,
                        &event_tx,
                        ConnectionStatus::Closed,
                        CloseReason::AuthExpired(code),
                        None,
                    )
                    .await;
                    return;
                }
                if status == 403 {
                    finish_supervisor(
                        &shared,
                        &event_tx,
                        ConnectionStatus::Closed,
                        CloseReason::AuthExpired(code),
                        None,
                    )
                    .await;
                    return;
                }
                if !sleep_or_interrupt(
                    &config,
                    &mut attempt,
                    retry_after,
                    &shared,
                    &mut cmd_rx,
                    &event_tx,
                    message,
                )
                .await
                {
                    return;
                }
                continue;
            }
            Err(err) => {
                if !sleep_or_interrupt(
                    &config,
                    &mut attempt,
                    None,
                    &shared,
                    &mut cmd_rx,
                    &event_tx,
                    err.to_string(),
                )
                .await
                {
                    return;
                }
                continue;
            }
        };

        // 3. Run active socket session until disconnect or terminal condition.
        let exit = run_socket_session(
            &config,
            session.as_mut(),
            &provider,
            &state_store,
            &shared,
            &mut cmd_rx,
            &event_tx,
            token_gen,
            &mut last_control_id,
            &mut attempt,
        )
        .await;
        shared.set_control_id(None);

        match exit {
            SessionExit::CleanDisconnect(ack) => {
                finish_supervisor(
                    &shared,
                    &event_tx,
                    ConnectionStatus::Disconnected,
                    CloseReason::ClientDisconnected,
                    ack,
                )
                .await;
                return;
            }
            SessionExit::Shutdown(ack) => {
                finish_supervisor(
                    &shared,
                    &event_tx,
                    ConnectionStatus::Closed,
                    CloseReason::Shutdown,
                    ack,
                )
                .await;
                return;
            }
            SessionExit::Terminal(reason) => {
                finish_supervisor(&shared, &event_tx, ConnectionStatus::Closed, reason, None).await;
                return;
            }
            SessionExit::Reconnect {
                code,
                reason,
                refresh_token_gen,
                retry_after,
            } => {
                if let Some(failed_gen) = refresh_token_gen {
                    force_refresh_gen = Some(failed_gen);
                }
                let _ = event_tx
                    .send(RealtimeEvent::Disconnected {
                        code,
                        reason: reason.clone(),
                        will_reconnect: config
                            .reconnect_policy
                            .max_attempts
                            .is_none_or(|max| attempt < max),
                    })
                    .await;
                if refresh_token_gen.is_some() {
                    // Immediate redial after 4001 token expiry without unnecessary backoff.
                    continue;
                }
                if !sleep_or_interrupt(
                    &config,
                    &mut attempt,
                    retry_after,
                    &shared,
                    &mut cmd_rx,
                    &event_tx,
                    reason,
                )
                .await
                {
                    return;
                }
            }
        }
    }
}

struct PendingCommand {
    reply: oneshot::Sender<Result<serde_json::Value, RealtimeError>>,
    deadline: Instant,
}

#[allow(clippy::too_many_arguments)]
async fn run_socket_session(
    config: &RealtimeConfig,
    session: &mut dyn WebSocketSession,
    provider: &Arc<dyn RealtimeProvider>,
    state_store: &StateStore,
    shared: &Arc<SharedEngineState>,
    cmd_rx: &mut mpsc::Receiver<EngineCommand>,
    event_tx: &mpsc::Sender<RealtimeEvent>,
    mut active_token_gen: u64,
    last_control_id: &mut Option<ControlConnectionId>,
    reconnect_attempt: &mut u32,
) -> SessionExit {
    let mut ready_control_id: Option<ControlConnectionId> = None;
    let mut is_live = false;
    let mut current_sync_id: u64 = 0;
    let mut pending_cmds: HashMap<String, PendingCommand> = HashMap::new();
    let mut auth_revoked_reason: Option<AuthRevokedReason> = None;

    // Background async tasks that must never block the WS read/ping loop.
    let mut snapshot_task: Option<(u64, JoinHandle<Result<StateSnapshot, RealtimeError>>)> = None;
    let mut renewal_task: Option<JoinHandle<Result<(AccessToken, u64), RealtimeError>>> = None;
    let mut renewal_deadline: Option<Instant> = None;
    let mut pending_auth_req_id: Option<String> = None;

    let mut last_peer_activity = Instant::now();
    let mut last_ping_sent = Instant::now();
    let mut tick = tokio::time::interval(Duration::from_millis(500));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let exit = loop {
        tokio::select! {
            biased;

            // 1. Background HTTP snapshot fetch finished -> replace StateStore and send sync.hello!
            snap_res = async {
                let (_, handle) = snapshot_task.as_mut().expect("guarded");
                handle.await
            }, if snapshot_task.is_some() => {
                let (_, _) = snapshot_task.take().expect("present");
                match snap_res {
                    Ok(Ok(snapshot)) => {
                        let cursor = snapshot.cursor.clone();
                        state_store.replace(snapshot);
                        let _ = event_tx.send(RealtimeEvent::SnapshotReplaced).await;
                        current_sync_id += 1;
                        let hello = encode_sync_hello(
                            current_sync_id,
                            &cursor,
                            if current_sync_id == 1 { config.initial_presence.as_ref() } else { None },
                        );
                        if let Err(err) = send_with_timeout(session, WebSocketMessage::Text(hello), config.write_timeout).await {
                            break SessionExit::Reconnect {
                                code: None,
                                reason: err.to_string(),
                                refresh_token_gen: None,
                                retry_after: None,
                            };
                        }
                    }
                    Ok(Err(RealtimeError::AuthExpired(code))) => {
                        break SessionExit::Terminal(CloseReason::AuthExpired(code));
                    }
                    Ok(Err(RealtimeError::TlsPinMismatch { expected, actual })) => {
                        break SessionExit::Terminal(CloseReason::TlsPinMismatch { expected, actual });
                    }
                    Ok(Err(RealtimeError::TlsInvalidCertificate)) => {
                        break SessionExit::Terminal(CloseReason::TlsInvalidCertificate);
                    }
                    Ok(Err(err)) => {
                        break SessionExit::Reconnect {
                            code: None,
                            reason: format!("snapshot fetch failed: {err}"),
                            refresh_token_gen: None,
                            retry_after: None,
                        };
                    }
                    Err(join_err) => {
                        break SessionExit::Reconnect {
                            code: None,
                            reason: format!("snapshot task panicked: {join_err}"),
                            refresh_token_gen: None,
                            retry_after: None,
                        };
                    }
                }
            }

            // 2. Background token refresh finished -> send WS auth.update!
            renew_res = async {
                renewal_task.as_mut().expect("guarded").await
            }, if renewal_task.is_some() => {
                let _ = renewal_task.take();
                match renew_res {
                    Ok(Ok((fresh_token, new_gen))) => {
                        active_token_gen = new_gen;
                        let req_id = generate_request_id();
                        pending_auth_req_id = Some(req_id.clone());
                        let frame = encode_auth_update(&req_id, fresh_token.as_str());
                        if let Err(err) = send_with_timeout(session, WebSocketMessage::Text(frame), config.write_timeout).await {
                            break SessionExit::Reconnect {
                                code: None,
                                reason: err.to_string(),
                                refresh_token_gen: None,
                                retry_after: None,
                            };
                        }
                    }
                    Ok(Err(RealtimeError::AuthExpired(code))) => {
                        break SessionExit::Terminal(CloseReason::AuthExpired(code));
                    }
                    Ok(Err(_)) | Err(_) => {
                        // Transient refresh failure: retry after 5s while socket is still alive.
                        renewal_deadline = Some(Instant::now() + Duration::from_secs(5));
                    }
                }
            }

            // 3. Caller command or disconnect/shutdown.
            cmd = cmd_rx.recv() => {
                match cmd {
                    None => {
                        let _ = session.close(WsCloseCode::Normal.as_u16(), "client closed".to_owned()).await;
                        break SessionExit::CleanDisconnect(None);
                    }
                    Some(EngineCommand::Disconnect { shutdown, ack }) => {
                        let reason = if shutdown { "shutdown" } else { "client disconnect" };
                        let _ = session.close(WsCloseCode::Normal.as_u16(), reason.to_owned()).await;
                        break if shutdown {
                            SessionExit::Shutdown(ack)
                        } else {
                            SessionExit::CleanDisconnect(ack)
                        };
                    }
                    Some(EngineCommand::SendCommand { payload_fn, reply }) => {
                        if !is_live {
                            let _ = reply.send(Err(RealtimeError::Disconnected {
                                code: None,
                                reason: "connection is not live".to_owned(),
                            }));
                            continue;
                        }
                        let req_id = generate_request_id();
                        let text = payload_fn(&req_id);
                        if let Err(err) = send_with_timeout(session, WebSocketMessage::Text(text), config.write_timeout).await {
                            let _ = reply.send(Err(RealtimeError::Transport(err.to_string())));
                            break SessionExit::Reconnect {
                                code: None,
                                reason: err.to_string(),
                                refresh_token_gen: None,
                                retry_after: None,
                            };
                        }
                        pending_cmds.insert(req_id, PendingCommand {
                            reply,
                            deadline: Instant::now() + config.command_timeout,
                        });
                    }
                }
            }

            // 4. Wakeup via reconnect_now() while connected -> send proactive Ping probe!
            _ = shared.reconnect_notify.notified() => {
                last_ping_sent = Instant::now();
                if let Err(err) = send_with_timeout(session, WebSocketMessage::Ping(b"probe".to_vec()), config.write_timeout).await {
                    break SessionExit::Reconnect {
                        code: None,
                        reason: format!("reconnect probe failed: {err}"),
                        refresh_token_gen: None,
                        retry_after: None,
                    };
                }
            }

            // 5. Inbound WebSocket message from server.
            msg = session.next_message() => {
                let msg = match msg {
                    Ok(Some(m)) => m,
                    Ok(None) => {
                        if let Some(reason) = auth_revoked_reason.take() {
                            break SessionExit::Terminal(CloseReason::AuthRevoked(reason));
                        }
                        break SessionExit::Reconnect {
                            code: None,
                            reason: "websocket EOF".to_owned(),
                            refresh_token_gen: None,
                            retry_after: None,
                        };
                    }
                    Err(err) => {
                        if let Some(reason) = auth_revoked_reason.take() {
                            break SessionExit::Terminal(CloseReason::AuthRevoked(reason));
                        }
                        break SessionExit::Reconnect {
                            code: None,
                            reason: err.to_string(),
                            refresh_token_gen: None,
                            retry_after: None,
                        };
                    }
                };
                last_peer_activity = Instant::now();

                match msg {
                    WebSocketMessage::Ping(payload) => {
                        if let Err(err) = send_with_timeout(session, WebSocketMessage::Pong(payload), config.write_timeout).await {
                            break SessionExit::Reconnect {
                                code: None,
                                reason: err.to_string(),
                                refresh_token_gen: None,
                                retry_after: None,
                            };
                        }
                    }
                    WebSocketMessage::Pong(_) => {}
                    WebSocketMessage::Close(frame) => {
                        let (code, reason) = match frame {
                            Some((c, r)) => (Some(WsCloseCode::from_u16(c)), r),
                            None => (None, "closed without frame".to_owned()),
                        };
                        if let Some(rev) = auth_revoked_reason.take() {
                            break SessionExit::Terminal(CloseReason::AuthRevoked(rev));
                        }
                        match code {
                            Some(WsCloseCode::Normal) => break SessionExit::CleanDisconnect(None),
                            Some(WsCloseCode::AuthRevoked) => {
                                let rev = AuthRevokedReason::parse(&reason);
                                let _ = event_tx.send(RealtimeEvent::AuthRevoked(rev.clone())).await;
                                break SessionExit::Terminal(CloseReason::AuthRevoked(rev));
                            }
                            Some(WsCloseCode::TokenExpired) => {
                                break SessionExit::Reconnect {
                                    code,
                                    reason,
                                    refresh_token_gen: Some(active_token_gen),
                                    retry_after: None,
                                };
                            }
                            Some(WsCloseCode::Replaced) => {
                                break SessionExit::CleanDisconnect(None);
                            }
                            Some(WsCloseCode::SessionLimitExceeded) => {
                                break SessionExit::Terminal(CloseReason::SessionLimitExceeded);
                            }
                            Some(WsCloseCode::ProtocolError) => {
                                break SessionExit::Terminal(CloseReason::ProtocolError(reason));
                            }
                            _ => {
                                break SessionExit::Reconnect {
                                    code,
                                    reason,
                                    refresh_token_gen: None,
                                    retry_after: None,
                                };
                            }
                        }
                    }
                    WebSocketMessage::Text(text) => {
                        let frame = match decode_inbound_frame(&text) {
                            Ok(f) => f,
                            Err(err) => {
                                break SessionExit::Terminal(CloseReason::ProtocolError(
                                    format!("malformed server WS frame: {err}")
                                ));
                            }
                        };
                        match frame {
                            InboundFrame::ConnectionReady {
                                control_connection_id,
                                access_expires_in_ms,
                                ..
                            } => {
                                ready_control_id = Some(control_connection_id);
                                *last_control_id = Some(control_connection_id);
                                shared.set_control_id(Some(control_connection_id));
                                renewal_deadline = Some(compute_renewal_deadline(access_expires_in_ms));
                                emit_status(shared, event_tx, ConnectionStatus::Syncing).await;
                                let _ = event_tx
                                    .send(RealtimeEvent::Ready {
                                        control_connection_id,
                                    })
                                    .await;

                                if let Some(cursor) = state_store.cursor() {
                                    current_sync_id = 1;
                                    let hello = encode_sync_hello(
                                        current_sync_id,
                                        &cursor,
                                        config.initial_presence.as_ref(),
                                    );
                                    if let Err(err) = send_with_timeout(session, WebSocketMessage::Text(hello), config.write_timeout).await {
                                        break SessionExit::Reconnect {
                                            code: None,
                                            reason: err.to_string(),
                                            refresh_token_gen: None,
                                            retry_after: None,
                                        };
                                    }
                                } else {
                                    // Cold start: fetch HTTP snapshot asynchronously without blocking WS loop.
                                    let p = Arc::clone(provider);
                                    snapshot_task = Some((
                                        0,
                                        tokio::spawn(async move { p.fetch_snapshot().await }),
                                    ));
                                }
                            }
                            InboundFrame::SyncReplay { sync_id, events } => {
                                if sync_id < current_sync_id {
                                    continue;
                                }
                                for ev in events {
                                    if state_store.apply_event(&ev) {
                                        let _ = event_tx.send(RealtimeEvent::State(ev)).await;
                                    }
                                }
                            }
                            InboundFrame::SyncComplete {
                                sync_id,
                                cursor,
                                stream_epoch,
                                geid,
                                state_version,
                            } => {
                                if sync_id < current_sync_id {
                                    continue;
                                }
                                state_store.advance_sync_complete(cursor, stream_epoch, geid, state_version);
                                is_live = true;
                                *reconnect_attempt = 0;
                                emit_status(shared, event_tx, ConnectionStatus::Live).await;
                                if let Some(cid) = ready_control_id {
                                    let _ = event_tx
                                        .send(RealtimeEvent::Live {
                                            control_connection_id: cid,
                                        })
                                        .await;
                                }
                            }
                            InboundFrame::SyncRequired {
                                sync_id,
                                reason,
                                jitter_ms,
                            } => {
                                if sync_id != 0 && sync_id < current_sync_id {
                                    continue;
                                }
                                // Live in-place resync or handshake resync: cancel any older snapshot task
                                // and start a fresh async HTTP snapshot fetch without closing the WS!
                                if let Some((_, prev)) = snapshot_task.take() {
                                    prev.abort();
                                }
                                emit_status(shared, event_tx, ConnectionStatus::Syncing).await;
                                let p = Arc::clone(provider);
                                let is_epoch_changed = reason == "epoch_changed";
                                snapshot_task = Some((
                                    sync_id,
                                    tokio::spawn(async move {
                                        if jitter_ms > 0 {
                                            sleep(Duration::from_millis(jitter_ms)).await;
                                        }
                                        if is_epoch_changed {
                                            p.on_epoch_changed().await;
                                        }
                                        p.fetch_snapshot().await
                                    }),
                                ));
                            }
                            InboundFrame::StateEvent(ev) => {
                                if state_store.apply_event(&ev) {
                                    let _ = event_tx.send(RealtimeEvent::State(ev)).await;
                                }
                            }
                            InboundFrame::CommandOk {
                                request_id,
                                command_type,
                                data,
                            } => {
                                if pending_auth_req_id.as_deref() == Some(request_id.as_str())
                                    || command_type == "auth.update"
                                {
                                    pending_auth_req_id = None;
                                    if let Ok(ack) = parse_auth_update_ack(data) {
                                        renewal_deadline =
                                            Some(compute_renewal_deadline(ack.access_expires_in_ms));
                                    }
                                    continue;
                                }
                                if let Some(pending) = pending_cmds.remove(&request_id) {
                                    let _ = pending.reply.send(Ok(data));
                                }
                            }
                            InboundFrame::CommandError { request_id, error } => {
                                if pending_auth_req_id.as_deref() == Some(request_id.as_str()) {
                                    pending_auth_req_id = None;
                                    if error.retryable {
                                        // Transient auth.update error -> schedule quick retry.
                                        renewal_deadline =
                                            Some(Instant::now() + Duration::from_secs(2));
                                    } else {
                                        break SessionExit::Reconnect {
                                            code: Some(WsCloseCode::TokenExpired),
                                            reason: error.message,
                                            refresh_token_gen: Some(active_token_gen),
                                            retry_after: None,
                                        };
                                    }
                                    continue;
                                }
                                if let Some(pending) = pending_cmds.remove(&request_id) {
                                    let _ = pending.reply.send(Err(RealtimeError::Command(error)));
                                }
                            }
                            InboundFrame::AuthRevoked { reason } => {
                                auth_revoked_reason = Some(reason.clone());
                                let _ = event_tx.send(RealtimeEvent::AuthRevoked(reason)).await;
                            }
                            InboundFrame::VoiceStats(stats) => {
                                let _ = event_tx.send(RealtimeEvent::VoiceStats(stats)).await;
                            }
                            InboundFrame::Unknown => {}
                        }
                    }
                }
            }

            // 6. Periodic timers: liveness watchdog, proactive Ping, token renewal, command timeouts.
            now = tick.tick() => {
                // Expire timed-out pending WS commands with explicit Timeout errors.
                let expired_keys: Vec<String> = pending_cmds
                    .iter()
                    .filter(|(_, p)| now >= p.deadline)
                    .map(|(k, _)| k.clone())
                    .collect();
                for key in expired_keys {
                    if let Some(pending) = pending_cmds.remove(&key) {
                        let _ = pending
                            .reply
                            .send(Err(RealtimeError::Timeout("WebSocket command timed out".to_owned())));
                    }
                }

                // Liveness timeout -> tear down dead half-open socket and reconnect.
                if now.duration_since(last_peer_activity) >= config.liveness_timeout {
                    break SessionExit::Reconnect {
                        code: None,
                        reason: "WebSocket liveness timeout".to_owned(),
                        refresh_token_gen: None,
                        retry_after: None,
                    };
                }

                // Proactive client-initiated Ping.
                if now.duration_since(last_ping_sent) >= config.client_ping_interval {
                    last_ping_sent = now;
                    if let Err(err) = send_with_timeout(session, WebSocketMessage::Ping(Vec::new()), config.write_timeout).await {
                        break SessionExit::Reconnect {
                            code: None,
                            reason: err.to_string(),
                            refresh_token_gen: None,
                            retry_after: None,
                        };
                    }
                }

                // Proactive access token lease renewal via monotonic clock.
                if renewal_task.is_none()
                    && pending_auth_req_id.is_none()
                    && let Some(deadline) = renewal_deadline
                    && now >= deadline
                {
                    renewal_deadline = None;
                    let p = Arc::clone(provider);
                    let current_gen = active_token_gen;
                    renewal_task = Some(tokio::spawn(async move {
                        p.refresh_access(current_gen).await
                    }));
                }
            }
        }
    };

    // Abort any dangling background tasks and fail all in-flight commands cleanly.
    if let Some((_, handle)) = snapshot_task {
        handle.abort();
    }
    if let Some(handle) = renewal_task {
        handle.abort();
    }
    for (_, pending) in pending_cmds {
        let _ = pending.reply.send(Err(RealtimeError::Disconnected {
            code: None,
            reason: "connection closed before command acknowledged".to_owned(),
        }));
    }
    exit
}

async fn send_with_timeout(
    session: &mut dyn WebSocketSession,
    msg: WebSocketMessage,
    write_timeout: Duration,
) -> Result<(), RealtimeError> {
    timeout(write_timeout, session.send(msg))
        .await
        .map_err(|_| RealtimeError::Timeout("WebSocket write timed out".to_owned()))?
}

fn compute_renewal_deadline(access_expires_in_ms: i64) -> Instant {
    let ttl_ms = access_expires_in_ms.max(1_000) as u64;
    let renew_after_ms = if ttl_ms > 60_000 {
        (ttl_ms * 3 / 4).max(ttl_ms - 30_000)
    } else {
        (ttl_ms * 3 / 4).max(1_000)
    };
    Instant::now() + Duration::from_millis(renew_after_ms)
}

async fn sleep_or_interrupt(
    config: &RealtimeConfig,
    attempt: &mut u32,
    retry_after: Option<Duration>,
    shared: &Arc<SharedEngineState>,
    cmd_rx: &mut mpsc::Receiver<EngineCommand>,
    event_tx: &mpsc::Sender<RealtimeEvent>,
    _reason: String,
) -> bool {
    *attempt = attempt.saturating_add(1);
    if let Some(max) = config.reconnect_policy.max_attempts
        && *attempt > max
    {
        finish_supervisor(
            shared,
            event_tx,
            ConnectionStatus::Closed,
            CloseReason::ReconnectExhausted,
            None,
        )
        .await;
        return false;
    }

    emit_status(shared, event_tx, ConnectionStatus::Reconnecting).await;
    let delay = config.reconnect_policy.delay_for(*attempt, retry_after);
    let sleeper = sleep(delay);
    tokio::pin!(sleeper);

    loop {
        tokio::select! {
            _ = &mut sleeper => return true,
            _ = shared.reconnect_notify.notified() => return true,
            cmd = cmd_rx.recv() => {
                match cmd {
                    None => {
                        finish_supervisor(shared, event_tx, ConnectionStatus::Disconnected, CloseReason::ClientDisconnected, None).await;
                        return false;
                    }
                    Some(EngineCommand::Disconnect { shutdown, ack }) => {
                        let (status, reason) = if shutdown {
                            (ConnectionStatus::Closed, CloseReason::Shutdown)
                        } else {
                            (ConnectionStatus::Disconnected, CloseReason::ClientDisconnected)
                        };
                        finish_supervisor(shared, event_tx, status, reason, ack).await;
                        return false;
                    }
                    Some(EngineCommand::SendCommand { reply, .. }) => {
                        let _ = reply.send(Err(RealtimeError::Disconnected {
                            code: None,
                            reason: "reconnecting".to_owned(),
                        }));
                    }
                }
            }
        }
    }
}

async fn emit_status(
    shared: &SharedEngineState,
    event_tx: &mpsc::Sender<RealtimeEvent>,
    status: ConnectionStatus,
) {
    let changed = *shared.status_tx.borrow() != status;
    shared.set_status(status);
    if changed {
        let _ = event_tx.send(RealtimeEvent::StatusChanged(status)).await;
    }
}

async fn finish_supervisor(
    shared: &SharedEngineState,
    event_tx: &mpsc::Sender<RealtimeEvent>,
    status: ConnectionStatus,
    reason: CloseReason,
    ack: Option<oneshot::Sender<()>>,
) {
    shared.set_control_id(None);
    shared.set_terminal(reason.clone());
    emit_status(shared, event_tx, status).await;
    let _ = event_tx.send(RealtimeEvent::Closed(reason)).await;
    if let Some(tx) = ack {
        let _ = tx.send(());
    }
}

fn map_provider_terminal(err: &RealtimeError) -> CloseReason {
    match err {
        RealtimeError::AuthRevoked(reason) => CloseReason::AuthRevoked(reason.clone()),
        RealtimeError::AuthExpired(code) => CloseReason::AuthExpired(code.clone()),
        RealtimeError::AuthRequired => CloseReason::AuthExpired(None),
        RealtimeError::TlsPinMismatch { expected, actual } => CloseReason::TlsPinMismatch {
            expected: *expected,
            actual: *actual,
        },
        RealtimeError::TlsInvalidCertificate => CloseReason::TlsInvalidCertificate,
        other => CloseReason::ProtocolError(other.to_string()),
    }
}

fn generate_request_id() -> String {
    let mut bytes = [0_u8; 12];
    getrandom::getrandom(&mut bytes).expect("OS CSPRNG unavailable");
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(28);
    out.push_str("req-");
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

// Re-export helpers for ControlConnection command builders.
pub(crate) fn build_presence_cmd(presence: Presence) -> Box<dyn FnOnce(&str) -> String + Send> {
    Box::new(move |req_id| encode_presence_set(req_id, &presence))
}

pub(crate) fn build_voice_join_cmd(
    channel_id: Snowflake,
    force_new: bool,
) -> Box<dyn FnOnce(&str) -> String + Send> {
    Box::new(move |req_id| encode_voice_join(req_id, channel_id, force_new))
}

pub(crate) fn build_voice_attach_cmd(
    voice_session_id: VoiceSessionId,
) -> Box<dyn FnOnce(&str) -> String + Send> {
    Box::new(move |req_id| encode_voice_attach(req_id, voice_session_id))
}

pub(crate) fn build_voice_leave_cmd(
    voice_session_id: Option<VoiceSessionId>,
) -> Box<dyn FnOnce(&str) -> String + Send> {
    Box::new(move |req_id| encode_voice_leave(req_id, voice_session_id))
}

pub(crate) fn decode_presence_ack(val: serde_json::Value) -> Result<PresenceSetAck, RealtimeError> {
    parse_presence_set_ack(val).map_err(|err| RealtimeError::Protocol(err.to_string()))
}

pub(crate) fn decode_voice_join_ack(val: serde_json::Value) -> Result<VoiceJoinAck, RealtimeError> {
    parse_voice_join_ack(val).map_err(|err| RealtimeError::Protocol(err.to_string()))
}

pub(crate) fn decode_voice_attach_ack(
    val: serde_json::Value,
) -> Result<VoiceAttachAck, RealtimeError> {
    parse_voice_attach_ack(val).map_err(|err| RealtimeError::Protocol(err.to_string()))
}

pub(crate) fn decode_voice_leave_ack(
    val: serde_json::Value,
) -> Result<VoiceLeaveAck, RealtimeError> {
    parse_voice_leave_ack(val).map_err(|err| RealtimeError::Protocol(err.to_string()))
}

#[allow(dead_code)]
fn _assert_auth_ack_used(_: AuthUpdateAck) {}
