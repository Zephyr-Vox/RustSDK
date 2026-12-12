use std::time::Duration;

use zephyrvox_types::{Presence, RealtimeMetadata};
use zephyrvox_wire::API_PREFIX;

/// Reconnect backoff policy using Equal Jitter (`[delay/2, delay]`) so even
/// capped retries stay spread out to prevent thundering herds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconnectPolicy {
    /// Initial backoff ceiling (default: 500ms).
    pub initial_delay: Duration,
    /// Maximum backoff ceiling (default: 30s).
    pub max_delay: Duration,
    /// Optional cap on consecutive failed reconnect attempts (`None` = retry indefinitely).
    pub max_attempts: Option<u32>,
    /// Whether to honor server-sent `Retry-After` delays when larger than computed backoff.
    pub respect_retry_after: bool,
}

impl Default for ReconnectPolicy {
    fn default() -> Self {
        Self {
            initial_delay: Duration::from_millis(500),
            max_delay: Duration::from_secs(30),
            max_attempts: None,
            respect_retry_after: true,
        }
    }
}

impl ReconnectPolicy {
    /// Computes the next backoff delay for 1-based `attempt` using Equal Jitter (`[cap/2, cap]`).
    pub fn delay_for(&self, attempt: u32, retry_after: Option<Duration>) -> Duration {
        let shift = attempt.saturating_sub(1).min(16);
        let factor = 1_u32.checked_shl(shift).unwrap_or(u32::MAX);
        let ceiling = self
            .initial_delay
            .saturating_mul(factor)
            .min(self.max_delay);

        let jittered = equal_jitter(ceiling);
        if self.respect_retry_after
            && let Some(server_delay) = retry_after
        {
            return jittered.max(server_delay);
        }
        jittered
    }
}

fn equal_jitter(ceiling: Duration) -> Duration {
    let millis = ceiling.as_millis() as u64;
    if millis <= 1 {
        return ceiling;
    }
    let half = millis / 2;
    let span = millis - half;
    let mut rand_bytes = [0_u8; 8];
    let offset = if getrandom::getrandom(&mut rand_bytes).is_ok() {
        u64::from_le_bytes(rand_bytes) % (span + 1)
    } else {
        span / 2
    };
    Duration::from_millis(half + offset)
}

/// Configuration for [`crate::ControlConnection`].
#[derive(Debug, Clone)]
pub struct RealtimeConfig {
    /// WebSocket upgrade path (default: `"/api/v1/ws"`).
    pub ws_path: String,
    /// Hard timeout for TCP + TLS + WS upgrade handshake (default: 10s).
    pub connect_timeout: Duration,
    /// Hard timeout for individual WebSocket frame writes (default: 10s).
    pub write_timeout: Duration,
    /// Maximum silence from server before declaring the socket dead (default: 60s).
    pub liveness_timeout: Duration,
    /// Interval for proactive client-initiated RFC 6455 Ping frames (default: 25s).
    pub client_ping_interval: Duration,
    /// Timeout for individual WS commands (`presence.set`, `voice.join`, etc.) (default: 15s).
    pub command_timeout: Duration,
    /// Reconnect backoff policy.
    pub reconnect_policy: ReconnectPolicy,
    /// Optional initial presence transmitted in `sync.hello` (e.g., `Presence::invisible()`).
    pub initial_presence: Option<Presence>,
    /// Event stream channel capacity.
    pub event_capacity: usize,
    /// Explicit Tokio runtime handle for spawning from non-Tokio GUI threads (e.g. GPUI).
    pub runtime: Option<tokio::runtime::Handle>,
}

impl Default for RealtimeConfig {
    fn default() -> Self {
        Self {
            ws_path: format!("{API_PREFIX}/ws"),
            connect_timeout: Duration::from_secs(10),
            write_timeout: Duration::from_secs(10),
            liveness_timeout: Duration::from_secs(60),
            client_ping_interval: Duration::from_secs(25),
            command_timeout: Duration::from_secs(15),
            reconnect_policy: ReconnectPolicy::default(),
            initial_presence: None,
            event_capacity: 256,
            runtime: None,
        }
    }
}

impl RealtimeConfig {
    /// Applies server-advertised WebSocket path and timings from [`RealtimeMetadata`].
    pub fn with_metadata_timings(mut self, meta: &RealtimeMetadata) -> Self {
        if !meta.ws_path.is_empty() {
            self.ws_path = meta.ws_path.clone();
        }
        if meta.liveness_timeout_ms > 0 {
            self.liveness_timeout = Duration::from_millis(meta.liveness_timeout_ms);
        }
        if meta.ping_interval_ms > 0 {
            let max_ping = (self.liveness_timeout / 2).max(Duration::from_secs(1));
            let requested = Duration::from_millis(meta.ping_interval_ms).max(Duration::from_secs(1));
            self.client_ping_interval = requested.min(max_ping);
        }
        self
    }

    /// Configures optional cold-start `initial_presence`.
    pub fn with_initial_presence(mut self, presence: Option<Presence>) -> Self {
        self.initial_presence = presence;
        self
    }

    /// Configures reconnect backoff policy.
    pub fn with_reconnect_policy(mut self, policy: ReconnectPolicy) -> Self {
        self.reconnect_policy = policy;
        self
    }

    /// Injects a Tokio runtime handle.
    pub fn with_runtime(mut self, handle: tokio::runtime::Handle) -> Self {
        self.runtime = Some(handle);
        self
    }
}
