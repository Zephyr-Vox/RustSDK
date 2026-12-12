use std::sync::Arc;

use tokio::sync::{Notify, broadcast, mpsc, watch};
use zephyrvox_types::{
    ActiveVoiceStreams, InboundMedia, OutboundMedia, Snowflake, VoiceSessionId, VoiceStatus,
    VoiceTransportMetrics,
};

use crate::{
    PacketError, VoiceError, VoiceSessionConfig,
    worker::{WorkerChannels, bind_connected_udp, run_worker},
};

struct VoiceSessionInner {
    session_id: VoiceSessionId,
    channel_id: Snowflake,
    max_payload: usize,
    encrypted: bool,
    outbound_tx: mpsc::Sender<OutboundMedia>,
    migrate_notify: Arc<Notify>,
    close_tx: watch::Sender<bool>,
    closed_rx: watch::Receiver<bool>,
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
    pub async fn start(mut config: VoiceSessionConfig) -> Result<Self, VoiceError> {
        config.validate()?;
        let effective_max_payload = config.effective_max_payload();
        config.max_payload = effective_max_payload;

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
            .map_err(|err| VoiceError::Io(std::io::Error::other(err)))??;

        let (outbound_tx, outbound_rx) = mpsc::channel(config.outbound_capacity);
        let migrate_notify = Arc::new(Notify::new());
        let (close_tx, close_rx) = watch::channel(false);
        let (closed_tx, closed_rx) = watch::channel(false);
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
            max_payload: effective_max_payload,
            encrypted: config.key.is_some(),
            outbound_tx,
            migrate_notify: Arc::clone(&migrate_notify),
            close_tx,
            closed_rx,
            inbound_tx: inbound_tx.clone(),
            status_rx,
            metrics_rx,
            active_streams_rx,
        });

        let channels = WorkerChannels {
            outbound_rx,
            migrate_notify,
            close_rx,
            closed_tx,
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

    /// Returns the effective maximum media payload size in bytes.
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

    /// Subscribes to future UDP transport status transitions.
    pub fn subscribe_status(&self) -> watch::Receiver<VoiceStatus> {
        let mut rx = self.inner.status_rx.clone();
        rx.borrow_and_update();
        rx
    }

    /// Synchronously returns the latest client-side UDP transport metrics.
    pub fn metrics(&self) -> VoiceTransportMetrics {
        *self.inner.metrics_rx.borrow()
    }

    /// Subscribes to future client-side UDP transport metrics updates.
    pub fn subscribe_metrics(&self) -> watch::Receiver<VoiceTransportMetrics> {
        let mut rx = self.inner.metrics_rx.clone();
        rx.borrow_and_update();
        rx
    }

    /// Synchronously returns the debounced snapshot of currently active speakers.
    pub fn active_streams(&self) -> ActiveVoiceStreams {
        self.inner.active_streams_rx.borrow().clone()
    }

    /// Subscribes to future low-frequency debounced speaker indicator updates for UI rendering.
    pub fn subscribe_active_streams(&self) -> watch::Receiver<ActiveVoiceStreams> {
        let mut rx = self.inner.active_streams_rx.clone();
        rx.borrow_and_update();
        rx
    }

    /// Lazily subscribes to the high-frequency inbound encoded media stream (for audio decoding).
    pub fn subscribe_media(&self) -> broadcast::Receiver<InboundMedia> {
        self.inner.inbound_tx.subscribe()
    }

    /// Non-blocking hot-path submission of one outbound audio frame (zero `oneshot` overhead).
    ///
    /// Validates stream type and payload length synchronously before enqueueing.
    pub fn try_send_media(&self, frame: OutboundMedia) -> Result<(), VoiceError> {
        self.validate_outbound(&frame)?;
        self.inner.outbound_tx.try_send(frame).map_err(|err| match err {
            mpsc::error::TrySendError::Full(_) => VoiceError::QueueFull,
            mpsc::error::TrySendError::Closed(_) => VoiceError::Closed,
        })
    }

    /// Asynchronous submission of one outbound audio frame.
    ///
    /// Validates stream type and payload length synchronously before enqueueing.
    pub async fn send_media(&self, frame: OutboundMedia) -> Result<(), VoiceError> {
        self.validate_outbound(&frame)?;
        self.inner
            .outbound_tx
            .send(frame)
            .await
            .map_err(|_| VoiceError::Closed)
    }

    /// Requests an immediate in-worker UDP socket rebind and path re-validation
    /// (coalesces rapid duplicate triggers automatically).
    pub fn trigger_migration(&self) {
        self.inner.migrate_notify.notify_one();
    }

    /// Gracefully sends a ZVX1 `BYE` packet and awaits UDP worker termination.
    pub async fn close(&self) {
        self.inner.close_tx.send_replace(true);
        let mut closed_rx = self.inner.closed_rx.clone();
        while !*closed_rx.borrow() {
            if closed_rx.changed().await.is_err() {
                break;
            }
        }
    }

    /// Fires an unfailing non-blocking shutdown request to the worker (safe from sync `Drop`).
    pub fn close_now(&self) {
        self.inner.close_tx.send_replace(true);
    }

    fn validate_outbound(&self, frame: &OutboundMedia) -> Result<(), VoiceError> {
        if frame.stream_type.is_control() {
            return Err(VoiceError::Packet(PacketError::ReservedStreamType));
        }
        if frame.payload.is_empty() || frame.payload.len() > self.inner.max_payload {
            return Err(VoiceError::Packet(PacketError::InvalidPayloadLength {
                max: self.inner.max_payload,
                actual: frame.payload.len(),
            }));
        }
        Ok(())
    }
}
