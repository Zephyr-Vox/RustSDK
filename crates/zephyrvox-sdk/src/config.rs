use std::{sync::Arc, time::Duration};

use zephyrvox_http::{
    CredentialStore, HttpTransport, MemoryCredentialStore, generate_idempotency_key,
};
use zephyrvox_realtime::{ReconnectPolicy, WebSocketConnector};
use zephyrvox_types::Presence;
use zephyrvox_wire::ServerCard;

/// Options controlling a [`crate::Client::join_voice`] operation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VoiceJoinOptions {
    /// Force-replace an active voice session held by another device.
    pub force_new: bool,
    /// Optional initial voluntary microphone mute flag (`None` preserves existing state on move).
    pub self_muted: Option<bool>,
    /// Optional initial voluntary speaker deafen flag (`None` preserves existing state on move).
    pub self_deafened: Option<bool>,
}

impl VoiceJoinOptions {
    /// Creates default join options (`force_new = false`, preserving existing self state on move).
    pub const fn new() -> Self {
        Self {
            force_new: false,
            self_muted: None,
            self_deafened: None,
        }
    }

    /// Sets `force_new` to take over an active voice session on another device.
    pub const fn with_force_new(mut self, force_new: bool) -> Self {
        self.force_new = force_new;
        self
    }

    /// Sets initial voluntary microphone mute and speaker deafen flags (`deafened => muted`).
    pub const fn with_self_state(mut self, self_muted: bool, self_deafened: bool) -> Self {
        self.self_muted = Some(self_muted || self_deafened);
        self.self_deafened = Some(self_deafened);
        self
    }
}

/// Configuration for building a high-level [`crate::Client`].
#[derive(Clone)]
pub struct ClientConfig {
    pub(crate) server_card: ServerCard,
    pub(crate) device_id: String,
    pub(crate) credential_store: Arc<dyn CredentialStore>,
    pub(crate) request_timeout: Duration,
    pub(crate) reconnect_policy: ReconnectPolicy,
    pub(crate) initial_presence: Option<Presence>,
    pub(crate) auto_rejoin_voice: bool,
    pub(crate) event_capacity: usize,
    pub(crate) runtime: Option<tokio::runtime::Handle>,
    pub(crate) http_transport: Option<Arc<dyn HttpTransport>>,
    pub(crate) ws_connector: Option<Arc<dyn WebSocketConnector>>,
}

impl std::fmt::Debug for ClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientConfig")
            .field("server_card", &self.server_card)
            .field("device_id", &self.device_id)
            .field("request_timeout", &self.request_timeout)
            .field("reconnect_policy", &self.reconnect_policy)
            .field("initial_presence", &self.initial_presence)
            .field("auto_rejoin_voice", &self.auto_rejoin_voice)
            .field("has_runtime", &self.runtime.is_some())
            .finish()
    }
}

impl ClientConfig {
    /// Creates a new client configuration targeting `server_card`.
    pub fn new(server_card: ServerCard) -> Self {
        Self {
            server_card,
            device_id: format!("dev-{}", generate_idempotency_key()),
            credential_store: Arc::new(MemoryCredentialStore::new()),
            request_timeout: Duration::from_secs(15),
            reconnect_policy: ReconnectPolicy::default(),
            initial_presence: None,
            auto_rejoin_voice: true,
            event_capacity: 256,
            runtime: None,
            http_transport: None,
            ws_connector: None,
        }
    }

    /// Explicitly injects a Tokio runtime handle so SDK methods can be called safely
    /// from non-Tokio GUI threads (such as GPUI's main render thread).
    pub fn with_runtime(mut self, handle: tokio::runtime::Handle) -> Self {
        self.runtime = Some(handle);
        self
    }

    /// Sets a stable per-device identifier used by login and voice authority.
    pub fn with_device_id(mut self, device_id: impl Into<String>) -> Self {
        self.device_id = device_id.into();
        self
    }

    /// Configures a persistent host [`CredentialStore`] (e.g., OS keychain).
    pub fn with_credential_store(mut self, store: Arc<dyn CredentialStore>) -> Self {
        self.credential_store = store;
        self
    }

    /// Configures the default HTTP request timeout (default: 15s).
    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    /// Configures the WebSocket reconnect backoff policy.
    pub fn with_reconnect_policy(mut self, policy: ReconnectPolicy) -> Self {
        self.reconnect_policy = policy;
        self
    }

    /// Sets optional cold-start `initial_presence` sent on `sync.hello` (e.g. `Presence::invisible()`).
    pub fn with_initial_presence(mut self, presence: Presence) -> Self {
        self.initial_presence = Some(presence);
        self
    }

    /// Enables or disables automatic bounded voice rejoin after detached grace expiry (default: `true`).
    pub fn with_auto_rejoin_voice(mut self, enabled: bool) -> Self {
        self.auto_rejoin_voice = enabled;
        self
    }

    /// Configures the capacity of [`crate::EventStream`].
    pub fn with_event_capacity(mut self, capacity: usize) -> Self {
        self.event_capacity = capacity.max(16);
        self
    }

    /// Injects a custom [`HttpTransport`] (primarily for tests and `zephyrvox-testkit`).
    pub fn with_http_transport(mut self, transport: Arc<dyn HttpTransport>) -> Self {
        self.http_transport = Some(transport);
        self
    }

    /// Injects a custom [`WebSocketConnector`] (primarily for tests and `zephyrvox-testkit`).
    pub fn with_ws_connector(mut self, connector: Arc<dyn WebSocketConnector>) -> Self {
        self.ws_connector = Some(connector);
        self
    }
}
