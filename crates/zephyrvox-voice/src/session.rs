use std::sync::Arc;

use tokio::sync::{broadcast, mpsc, oneshot, watch};
use zephyrvox_types::{
    ActiveVoiceStreams, InboundMedia, OutboundMedia, Snowflake, VoiceSessionId, VoiceStatus,
    VoiceTransportMetrics,
};

use crate::{
    VoiceError, VoiceSessionConfig,
    worker::{WorkerChannels, WorkerControl, bind_connected_udp, run_worker},
};

struct VoiceSessionInner {
    session_id: VoiceSessionId,
    channel_id: Snowflake,
    max_payload: usize,
    encrypted: bool,
    outbound_tx: mpsc::Sender<OutboundMedia>,
    control_tx: mpsc::Sender<WorkerControl>,
    inbound_tx: broadcast::Sender<InboundMedia>,
    status_rx: watch::Receiver<VoiceStatus>,
    metrics_rx: watch::Receiver<VoiceTransportMetrics>,
    active_streams_rx: watch::Receiver<ActiveVoiceStreams>,
}

/// Cloneable handle to a live ZVX1 UDP voice transport session.
///
/// Every status, metric, and active-speaker query is synchronous and lock-free
/// (`watch::Receiver::borrow`), making it directly usable inside native GUI
/// render loops (such as GPUI).
#[derive(Clone)]
pub struct VoiceSession {
    inner: Arc<VoiceSessionInner>,
}

impl std::fmt::Debug for VoiceSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VoiceSession")
            .field("session_id", &self.inner.session_id)
            .field("channel_id", &self.inner.channel_id)
            .field("status", &self.status())
            .field("encrypted", &self.inner.encrypted)
            .finish()
    }
}

impl VoiceSession {
    /// Binds a connected UDP socket and spawns the ZVX1 transport worker.
    pub async fn start(config: VoiceSessionConfig) -> Result<Self, VoiceError> {
        config.validate()?;
        let runtime = match &config.runtime {
            Some(handle) => handle.clone(),
            None => tokio::runtime::Handle::try_current().map_err(|_| {
                VoiceError::InvalidConfig(
                    "no active Tokio runtime; pass VoiceSessionConfig::with_runtime(...)".to_owned(),
                )
            })?,
        };

        let remote_addr = config.remote_addr;
        let socket = runtime
            .spawn(bind_connected_udp(remote_addr))
            .await
            .map_err(|err| VoiceError::InvalidConfig(format!("failed to bind UDP socket: {err}")))??;

        let (outbound_tx, outbound_rx) = mpsc::channel(config.outbound_capacity);
        let (control_tx, control_rx) = mpsc::channel(8);
        let (inbound_tx, _) = broadcast::channel(config.inbound_capacity);
        let (status_tx, status_rx) = watch::channel(VoiceStatus::Connecting);
        let (metrics_tx, metrics_rx) = watch::channel(VoiceTransportMetrics {
            status: VoiceStatus::Connecting,
            ..Default::default()
        });
        let (active_streams_tx, active_streams_rx) = watch::channel(ActiveVoiceStreams::default());

        let inner = Arc::new(VoiceSessionInner {
            session_id: config.session_id,
            channel_id: config.channel_id,
            max_payload: config.max_payload,
            encrypted: config.key.is_some(),
            outbound_tx,
            control_tx,
            inbound_tx: inbound_tx.clone(),
            status_rx,
            metrics_rx,
            active_streams_rx,
        });

        let channels = WorkerChannels {
            outbound_rx,
            control_rx,
            inbound_tx,
            status_tx,
            metrics_tx,
            active_streams_tx,
        };
        runtime.spawn(run_worker(config, socket, channels));

        Ok(Self { inner })
    }

    /// Returns the 128-bit UDP voice session identifier.
    pub fn session_id(&self) -> VoiceSessionId {
        self.inner.session_id
    }

    /// Returns the voice channel ID associated with this session.
    pub fn channel_id(&self) -> Snowflake {
        self.inner.channel_id
    }

    /// Returns the negotiated maximum media payload size in bytes.
    pub fn max_payload(&self) -> usize {
        self.inner.max_payload
    }

    /// Reports whether AES-256-GCM transport encryption is active.
    pub fn is_encrypted(&self) -> bool {
        self.inner.encrypted
    }

    /// Synchronously returns the current UDP transport lifecycle state.
    pub fn status(&self) -> VoiceStatus {
        *self.inner.status_rx.borrow()
    }

    /// Subscribes to UDP transport status transitions.
    pub fn subscribe_status(&self) -> watch::Receiver<VoiceStatus> {
        self.inner.status_rx.clone()
    }

    /// Synchronously returns the latest client-side UDP transport metrics.
    pub fn metrics(&self) -> VoiceTransportMetrics {
        *self.inner.metrics_rx.borrow()
    }

    /// Subscribes to client-side UDP transport metrics (including local `rtt_ms`).
    pub fn subscribe_metrics(&self) -> watch::Receiver<VoiceTransportMetrics> {
        self.inner.metrics_rx.clone()
    }

    /// Synchronously returns the debounced snapshot of currently active speakers.
    pub fn active_streams(&self) -> ActiveVoiceStreams {
        self.inner.active_streams_rx.borrow().clone()
    }

    /// Subscribes to low-frequency debounced speaker indicator updates for UI rendering.
    pub fn subscribe_active_streams(&self) -> watch::Receiver<ActiveVoiceStreams> {
        self.inner.active_streams_rx.clone()
    }

    /// Lazily subscribes to the high-frequency inbound encoded media stream (for audio decoding).
    pub fn subscribe_media(&self) -> broadcast::Receiver<InboundMedia> {
        self.inner.inbound_tx.subscribe()
    }

    /// Non-blocking hot-path submission of one outbound audio frame (zero `oneshot` overhead).
    pub fn try_send_media(&self, frame: OutboundMedia) -> Result<(), VoiceError> {
        self.inner.outbound_tx.try_send(frame).map_err(|err| match err {
            mpsc::error::TrySendError::Full(_) => VoiceError::QueueFull,
            mpsc::error::TrySendError::Closed(_) => VoiceError::Closed,
        })
    }

    /// Asynchronous submission of one outbound audio frame.
    pub async fn send_media(&self, frame: OutboundMedia) -> Result<(), VoiceError> {
        self.inner
            .outbound_tx
            .send(frame)
            .await
            .map_err(|_| VoiceError::Closed)
    }

    /// Requests an immediate in-worker UDP socket rebind and path re-validation
    /// (e.g., when the OS reports a network interface change).
    pub fn trigger_migration(&self) {
        let _ = self.inner.control_tx.try_send(WorkerControl::Migrate);
    }

    /// Gracefully sends a ZVX1 `BYE` packet and shuts down the UDP worker.
    pub async fn close(&self) {
        let (tx, rx) = oneshot::channel();
        if self
            .inner
            .control_tx
            .send(WorkerControl::Close(Some(tx)))
            .await
            .is_ok()
        {
            let _ = rx.await;
        }
    }

    /// Fires a non-blocking shutdown request to the worker (useful from synchronous contexts).
    pub fn close_now(&self) {
        let _ = self.inner.control_tx.try_send(WorkerControl::Close(None));
    }
}
