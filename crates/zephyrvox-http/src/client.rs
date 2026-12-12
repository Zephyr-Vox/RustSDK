use std::{
    sync::{Arc, Mutex as StdMutex},
    time::Duration,
};

use bytes::Bytes;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tokio::sync::{Mutex as AsyncMutex, watch};
use url::Url;
use zephyrvox_types::{
    AccessToken, ErrorCode, Metadata, RefreshToken, StateSnapshot, TokenPair,
};
use zephyrvox_wire::{
    EnvelopeError, HEADER_IDEMPOTENCY_KEY, HEADER_IF_MATCH, ResponseMeta, ServerCard,
    decode_envelope,
};

use crate::{
    AdminApi, AuthApi, ChannelApi, CredentialStore, GroupApi, HttpError, HttpMethod, HttpRequest,
    HttpResponse, HttpTransport, MemoryCredentialStore, ModerationApi, RbacApi, ReqwestTransport,
    UploadProgress, UserApi,
};

/// Generates a CSPRNG `Idempotency-Key` conforming to Protocol v1 (`35` chars `[A-Za-z0-9_-]`).
pub fn generate_idempotency_key() -> String {
    let mut bytes = [0_u8; 16];
    getrandom::getrandom(&mut bytes).expect("OS CSPRNG unavailable");
    let mut hex_buf = [0_u8; 32];
    let hex = zephyrvox_types::hex::encode_lower_into(&bytes, &mut hex_buf);
    let mut out = String::with_capacity(35);
    out.push_str("zv-");
    out.push_str(hex);
    out
}

/// Shared wire token fields returned by `/auth/login` and `/auth/refresh`.
#[derive(Deserialize)]
pub(crate) struct WireTokens {
    pub(crate) access_token: String,
    pub(crate) refresh_token: String,
    pub(crate) access_expires_in_ms: i64,
    pub(crate) access_expires_at: i64,
    pub(crate) server_time: i64,
}

impl WireTokens {
    pub(crate) fn into_token_pair(self) -> Result<TokenPair, HttpError> {
        TokenPair::from_wire(
            self.access_token,
            self.refresh_token,
            self.access_expires_in_ms,
            self.access_expires_at,
            self.server_time,
        )
        .map_err(|err| HttpError::InvalidResponse(err.to_string()))
    }
}

/// Typed Protocol v1 HTTP response pairing decoded payload with parsed response headers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiResponse<T> {
    /// Decoded payload (`data` field of the Protocol v1 envelope, or `()` for `204 No Content`).
    pub data: T,
    /// Parsed Protocol v1 headers (`ETag`, `X-Zephyr-Command-ID`, checkpoint headers, etc.).
    pub meta: ResponseMeta,
}

#[derive(Clone, Debug)]
enum RefreshError {
    Expired(Option<ErrorCode>),
    Transport(String),
    TlsPinMismatch {
        expected: zephyrvox_wire::Fingerprint,
        actual: zephyrvox_wire::Fingerprint,
    },
    TlsInvalidCertificate,
    InvalidResponse(String),
}

impl RefreshError {
    fn into_http_error(self) -> HttpError {
        match self {
            Self::Expired(code) => HttpError::AuthExpired(code),
            Self::Transport(msg) => HttpError::Transport(msg),
            Self::TlsPinMismatch { expected, actual } => {
                HttpError::TlsPinMismatch { expected, actual }
            }
            Self::TlsInvalidCertificate => HttpError::TlsInvalidCertificate,
            Self::InvalidResponse(msg) => HttpError::InvalidResponse(msg),
        }
    }
}

type RefreshOutcome = Result<(TokenPair, u64), RefreshError>;
type RefreshWaiter = watch::Receiver<Option<RefreshOutcome>>;

struct InFlightRefresh {
    id: u64,
    session_epoch: u32,
    waiter: RefreshWaiter,
}

/// Pure in-memory token state (NEVER held across `.await`).
///
/// Packs `(session_epoch: u32, rotation: u32)` into the public `u64` token generation:
/// - `session_epoch` increments on login, logout/clear, and initial store load.
/// - `rotation` increments on same-session token refresh.
///
/// This cleanly prevents cross-session credential confusion (User A's 401 can never
/// retry with User B's freshly logged-in token) and lets `logout()` clear the session
/// safely even if an in-flight refresh rotated `rotation`.
struct TokenState {
    loaded: bool,
    pair: Option<TokenPair>,
    session_epoch: u32,
    rotation: u32,
    dirty_persist: bool,
    next_refresh_id: u64,
    in_flight: Option<InFlightRefresh>,
}

impl TokenState {
    fn packed_gen(&self) -> u64 {
        pack_generation(self.session_epoch, self.rotation)
    }

    fn bump_session(&mut self, pair: Option<TokenPair>) -> u64 {
        self.loaded = true;
        self.pair = pair;
        self.session_epoch = self.session_epoch.wrapping_add(1).max(1);
        self.rotation = 1;
        self.dirty_persist = true;
        self.in_flight = None;
        self.packed_gen()
    }
}

const fn pack_generation(session_epoch: u32, rotation: u32) -> u64 {
    ((session_epoch as u64) << 32) | (rotation as u64)
}

const fn unpack_session_epoch(packed: u64) -> u32 {
    (packed >> 32) as u32
}

struct ApiClientInner {
    card: ServerCard,
    transport: Arc<dyn HttpTransport>,
    store: Arc<dyn CredentialStore>,
    runtime: Option<tokio::runtime::Handle>,
    /// Short-critical-section synchronous lock over in-memory credentials (never held across `.await`).
    tokens: StdMutex<TokenState>,
    /// Serializes all `CredentialStore` I/O (`load`, `save`, `clear`) so persistence
    /// can never commit out of order (e.g. stale refresh `save` resurrecting cleared tokens).
    persist_lock: AsyncMutex<()>,
}

impl ApiClientInner {
    fn lock_tokens(&self) -> std::sync::MutexGuard<'_, TokenState> {
        self.tokens
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Loads tokens from `CredentialStore` once on first access, serialized behind `persist_lock`.
    async fn ensure_loaded(&self) -> Result<(), HttpError> {
        if self.lock_tokens().loaded {
            return Ok(());
        }
        let _persist_guard = self.persist_lock.lock().await;
        if self.lock_tokens().loaded {
            return Ok(());
        }
        let loaded = self.store.load().await?;
        let mut state = self.lock_tokens();
        if !state.loaded {
            state.loaded = true;
            if let Some(pair) = loaded {
                state.pair = Some(pair);
                state.session_epoch = state.session_epoch.wrapping_add(1).max(1);
                state.rotation = 1;
                state.dirty_persist = false;
            }
        }
        Ok(())
    }

    /// Persists the current in-memory `(pair, packed_gen)` state to `CredentialStore` in strict order.
    ///
    /// Always snapshots the *latest* in-memory state while holding `persist_lock` so
    /// older operations can never overwrite a newer login or resurrect cleared tokens.
    async fn persist_latest(&self) -> Result<(), HttpError> {
        let _persist_guard = self.persist_lock.lock().await;
        let (snapshot_pair, snapshot_gen) = {
            let state = self.lock_tokens();
            if !state.dirty_persist {
                return Ok(());
            }
            (state.pair.clone(), state.packed_gen())
        };
        match snapshot_pair {
            Some(pair) => self.store.save(&pair).await?,
            None => self.store.clear().await?,
        }
        let mut state = self.lock_tokens();
        if state.packed_gen() == snapshot_gen {
            state.dirty_persist = false;
        }
        Ok(())
    }
}

/// High-level Protocol v1 REST API client with uncancellable single-flight token refresh.
///
/// Cloning is cheap (`Arc`). Optional per-call `Idempotency-Key` overrides can
/// be scoped via [`ApiClient::with_idempotency_key`].
#[derive(Clone)]
pub struct ApiClient {
    inner: Arc<ApiClientInner>,
    idempotency_override: Option<String>,
}

impl std::fmt::Debug for ApiClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApiClient")
            .field("card", &self.inner.card)
            .finish()
    }
}

impl ApiClient {
    /// Creates an `ApiClient` backed by [`ReqwestTransport`] and [`MemoryCredentialStore`].
    pub fn new(card: ServerCard, timeout: Duration) -> Result<Self, HttpError> {
        Self::with_credential_store(
            card,
            timeout,
            Arc::new(MemoryCredentialStore::new()),
            None,
        )
    }

    /// One-step constructor backed by [`ReqwestTransport`] and a custom [`CredentialStore`].
    ///
    /// Pass `runtime: Some(handle)` when calling from non-Tokio GUI executors (e.g. GPUI).
    pub fn with_credential_store(
        card: ServerCard,
        timeout: Duration,
        store: Arc<dyn CredentialStore>,
        runtime: Option<tokio::runtime::Handle>,
    ) -> Result<Self, HttpError> {
        let transport = Arc::new(ReqwestTransport::new(&card, timeout)?);
        Ok(Self::with_transport(card, transport, store, runtime))
    }

    /// Creates an `ApiClient` with an injected [`HttpTransport`] (for tests and `zephyrvox-testkit`).
    pub fn with_transport(
        card: ServerCard,
        transport: Arc<dyn HttpTransport>,
        store: Arc<dyn CredentialStore>,
        runtime: Option<tokio::runtime::Handle>,
    ) -> Self {
        Self {
            inner: Arc::new(ApiClientInner {
                card,
                transport,
                store,
                runtime,
                tokens: StdMutex::new(TokenState {
                    loaded: false,
                    pair: None,
                    session_epoch: 0,
                    rotation: 0,
                    dirty_persist: false,
                    next_refresh_id: 0,
                    in_flight: None,
                }),
                persist_lock: AsyncMutex::new(()),
            }),
            idempotency_override: None,
        }
    }

    /// Returns a lightweight scoped handle that applies an explicit `Idempotency-Key`
    /// to the next mutating request instead of auto-generating a fresh CSPRNG key.
    pub fn with_idempotency_key(&self, key: impl Into<String>) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
            idempotency_override: Some(key.into()),
        }
    }

    /// Returns the bound [`ServerCard`].
    pub fn server_card(&self) -> &ServerCard {
        &self.inner.card
    }

    /// Fetches public Protocol v1 discovery metadata (`GET /api/v1/metadata`).
    pub async fn metadata(&self) -> Result<ApiResponse<Metadata>, HttpError> {
        self.send_json_public(HttpMethod::Get, "metadata", None::<&()>, false)
            .await
    }

    /// Fetches the complete authoritative state snapshot (`GET /api/v1/state/snapshot`).
    pub async fn snapshot(&self) -> Result<ApiResponse<StateSnapshot>, HttpError> {
        self.send_json_authed(HttpMethod::Get, "state/snapshot", None::<&()>, None, false)
            .await
    }

    /// Returns the authentication domain API (`activate`, `register`, `login`, `refresh`, `logout`).
    pub fn auth(&self) -> AuthApi<'_> {
        AuthApi::new(self)
    }

    /// Returns the user profile and administration API (`/me`, `/users`).
    pub fn users(&self) -> UserApi<'_> {
        UserApi::new(self)
    }

    /// Returns the channel groups domain API (`/groups`).
    pub fn groups(&self) -> GroupApi<'_> {
        GroupApi::new(self)
    }

    /// Returns the channels domain API (`/channels`).
    pub fn channels(&self) -> ChannelApi<'_> {
        ChannelApi::new(self)
    }

    /// Returns the moderation mutes domain API (`/mutes`).
    pub fn moderation(&self) -> ModerationApi<'_> {
        ModerationApi::new(self)
    }

    /// Returns the RBAC roles, bindings, scope config, and owner transfer API (`/rbac`, `/owner`).
    pub fn rbac(&self) -> RbacApi<'_> {
        RbacApi::new(self)
    }

    /// Returns the admin invites and server metrics API (`/admin`).
    pub fn admin(&self) -> AdminApi<'_> {
        AdminApi::new(self)
    }

    /// Returns the currently loaded `(AccessToken, token_generation)`, loading from the
    /// credential store lazily on first call.
    pub async fn current_access_token(&self) -> Result<(AccessToken, u64), HttpError> {
        self.inner.ensure_loaded().await?;
        let dirty = self.inner.lock_tokens().dirty_persist;
        if dirty {
            // Best-effort retry if a previous post-refresh keychain write failed transiently.
            let _ = self.inner.persist_latest().await;
        }
        let state = self.inner.lock_tokens();
        let pair = state.pair.as_ref().ok_or(HttpError::AuthRequired)?;
        Ok((pair.access_token().clone(), state.packed_gen()))
    }

    /// Returns the current stored [`TokenPair`], if authenticated.
    pub async fn current_token_pair(&self) -> Result<Option<TokenPair>, HttpError> {
        self.inner.ensure_loaded().await?;
        Ok(self.inner.lock_tokens().pair.clone())
    }

    /// Atomically snapshots `(RefreshToken, session_epoch)` under one lock for `logout()`.
    pub(crate) async fn snapshot_refresh_for_logout(
        &self,
    ) -> Result<Option<(RefreshToken, u32)>, HttpError> {
        self.inner.ensure_loaded().await?;
        let state = self.inner.lock_tokens();
        Ok(state
            .pair
            .as_ref()
            .map(|p| (p.refresh_token().clone(), state.session_epoch)))
    }

    /// Installs a new [`TokenPair`] in memory first (bumping `session_epoch`) and persists it.
    pub async fn install_tokens(&self, pair: TokenPair) -> Result<u64, HttpError> {
        let gen_id = self.inner.lock_tokens().bump_session(Some(pair));
        self.inner.persist_latest().await?;
        Ok(gen_id)
    }

    /// Clears local tokens in memory and in the credential store unconditionally.
    pub async fn clear_tokens(&self) -> Result<(), HttpError> {
        let _ = self.inner.lock_tokens().bump_session(None);
        self.inner.persist_latest().await
    }

    /// Conditionally clears local tokens only if `session_epoch` still matches `expected_epoch`.
    ///
    /// Safely clears even if an in-flight refresh rotated the same session's token, while
    /// never clobbering a newer login from another session.
    pub(crate) async fn clear_tokens_if_session(&self, expected_epoch: u32) {
        let changed = {
            let mut state = self.inner.lock_tokens();
            if state.session_epoch != expected_epoch {
                false
            } else {
                state.bump_session(None);
                true
            }
        };
        if changed {
            let _ = self.inner.persist_latest().await;
        }
    }

    /// Conditionally clears local tokens if the current `token_generation` belongs to the
    /// same session as `expected_generation` (e.g. on WS `auth.revoked`).
    pub async fn clear_tokens_if_same_session(&self, expected_generation: u64) {
        self.clear_tokens_if_session(unpack_session_epoch(expected_generation))
            .await;
    }

    /// Performs a detached, uncancellable single-flight access-token refresh.
    ///
    /// - If `expected_generation` belongs to a *different* login session (`session_epoch`
    ///   changed due to logout/re-login), returns [`HttpError::AuthExpired`] immediately so
    ///   User A's in-flight request can NEVER retry under User B's session.
    /// - If `expected_generation` is in the *same* session and another caller already rotated
    ///   past it, returns the freshly rotated token immediately without a duplicate HTTP call.
    pub async fn refresh_access(
        &self,
        expected_generation: Option<u64>,
    ) -> Result<(TokenPair, u64), HttpError> {
        self.inner.ensure_loaded().await?;

        let mut rx = {
            let mut state = self.inner.lock_tokens();
            if let Some(expected) = expected_generation {
                let expected_epoch = unpack_session_epoch(expected);
                if state.session_epoch != expected_epoch {
                    return Err(HttpError::AuthExpired(None));
                }
                if state.packed_gen() != expected
                    && let Some(pair) = state.pair.clone()
                {
                    return Ok((pair, state.packed_gen()));
                }
            }
            if let Some(existing) = &state.in_flight
                && existing.session_epoch == state.session_epoch
            {
                existing.waiter.clone()
            } else {
                let current_pair = state.pair.clone().ok_or(HttpError::AuthRequired)?;
                // Resolve Tokio runtime BEFORE mutating `state.in_flight` so a missing runtime
                // can never leave a dead waiter wedged in `in_flight`.
                let handle = self
                    .inner
                    .runtime
                    .clone()
                    .or_else(|| tokio::runtime::Handle::try_current().ok())
                    .ok_or_else(|| {
                        HttpError::InvalidRequest(
                            "no Tokio runtime available to spawn detached token refresh".to_owned(),
                        )
                    })?;

                let start_gen = state.packed_gen();
                let start_epoch = state.session_epoch;
                state.next_refresh_id = state.next_refresh_id.wrapping_add(1).max(1);
                let refresh_id = state.next_refresh_id;
                let (tx, rx) = watch::channel(None);
                state.in_flight = Some(InFlightRefresh {
                    id: refresh_id,
                    session_epoch: start_epoch,
                    waiter: rx.clone(),
                });

                let inner = Arc::clone(&self.inner);
                handle.spawn(async move {
                    let _cleanup = InFlightCleanupGuard {
                        inner: Arc::clone(&inner),
                        refresh_id,
                    };
                    let result = execute_detached_refresh(
                        Arc::clone(&inner),
                        current_pair.refresh_token().clone(),
                        start_gen,
                    )
                    .await;
                    drop(_cleanup);
                    tx.send_replace(Some(result));
                });
                rx
            }
        };

        loop {
            if let Some(res) = rx.borrow().clone() {
                return res.map_err(RefreshError::into_http_error);
            }
            if rx.changed().await.is_err() {
                return Err(HttpError::Transport(
                    "detached refresh task terminated unexpectedly".to_owned(),
                ));
            }
        }
    }

    // -----------------------------------------------------------------------
    // Internal request builders used by domain APIs
    // -----------------------------------------------------------------------

    pub(crate) fn mutation_idempotency_key(&self) -> String {
        self.idempotency_override
            .clone()
            .unwrap_or_else(generate_idempotency_key)
    }

    pub(crate) fn resolve_url(&self, path: &str) -> Result<Url, HttpError> {
        self.inner
            .card
            .http_url(path)
            .map_err(|err| HttpError::InvalidRequest(err.to_string()))
    }

    fn build_request_parts<B: Serialize>(
        &self,
        path: &str,
        body: Option<&B>,
        if_match: Option<&zephyrvox_types::Etag>,
        idempotent_mutation: bool,
    ) -> Result<RequestParts, HttpError> {
        let url = self.resolve_url(path)?;
        let mut headers = Vec::new();
        if idempotent_mutation {
            headers.push((
                HEADER_IDEMPOTENCY_KEY.to_owned(),
                self.mutation_idempotency_key(),
            ));
        }
        if let Some(etag) = if_match {
            headers.push((HEADER_IF_MATCH.to_owned(), etag.as_str().to_owned()));
        }
        let body = encode_json_body(body, &mut headers)?;
        Ok(RequestParts { url, headers, body })
    }

    pub(crate) async fn send_json_public<B: Serialize, T: DeserializeOwned>(
        &self,
        method: HttpMethod,
        path: &str,
        body: Option<&B>,
        idempotent_mutation: bool,
    ) -> Result<ApiResponse<T>, HttpError> {
        let parts = self.build_request_parts(path, body, None, idempotent_mutation)?;
        let resp = self
            .dispatch_transport(
                HttpRequest {
                    method,
                    url: parts.url,
                    headers: parts.headers,
                    body: parts.body,
                },
                None,
            )
            .await?;
        decode_api_response(resp)
    }

    pub(crate) async fn send_no_content_public<B: Serialize>(
        &self,
        method: HttpMethod,
        path: &str,
        body: Option<&B>,
        idempotent_mutation: bool,
    ) -> Result<ApiResponse<()>, HttpError> {
        let parts = self.build_request_parts(path, body, None, idempotent_mutation)?;
        let resp = self
            .dispatch_transport(
                HttpRequest {
                    method,
                    url: parts.url,
                    headers: parts.headers,
                    body: parts.body,
                },
                None,
            )
            .await?;
        decode_empty_response(resp)
    }

    pub(crate) async fn send_json_authed<B: Serialize, T: DeserializeOwned>(
        &self,
        method: HttpMethod,
        path: &str,
        body: Option<&B>,
        if_match: Option<&zephyrvox_types::Etag>,
        idempotent_mutation: bool,
    ) -> Result<ApiResponse<T>, HttpError> {
        let parts = self.build_request_parts(path, body, if_match, idempotent_mutation)?;
        let resp = self
            .send_authed_raw(method, parts.url, parts.headers, parts.body, None)
            .await?;
        decode_api_response(resp)
    }

    pub(crate) async fn send_no_content_authed<B: Serialize>(
        &self,
        method: HttpMethod,
        path: &str,
        body: Option<&B>,
        if_match: Option<&zephyrvox_types::Etag>,
        idempotent_mutation: bool,
    ) -> Result<ApiResponse<()>, HttpError> {
        let parts = self.build_request_parts(path, body, if_match, idempotent_mutation)?;
        let resp = self
            .send_authed_raw(method, parts.url, parts.headers, parts.body, None)
            .await?;
        decode_empty_response(resp)
    }

    pub(crate) async fn send_authed_raw(
        &self,
        method: HttpMethod,
        url: Url,
        base_headers: Vec<(String, String)>,
        body: Option<Bytes>,
        progress: Option<watch::Sender<UploadProgress>>,
    ) -> Result<HttpResponse, HttpError> {
        let (token, token_gen) = self.current_access_token().await?;
        let resp = self
            .send_with_bearer(
                method,
                url.clone(),
                &base_headers,
                body.clone(),
                &token,
                progress.clone(),
            )
            .await?;

        if resp.status == 401 && is_token_expired_response(&resp) {
            let (rotated, _) = self.refresh_access(Some(token_gen)).await?;
            return self
                .send_with_bearer(
                    method,
                    url,
                    &base_headers,
                    body,
                    rotated.access_token(),
                    progress,
                )
                .await;
        }
        Ok(resp)
    }

    async fn send_with_bearer(
        &self,
        method: HttpMethod,
        url: Url,
        base_headers: &[(String, String)],
        body: Option<Bytes>,
        token: &AccessToken,
        progress: Option<watch::Sender<UploadProgress>>,
    ) -> Result<HttpResponse, HttpError> {
        let mut headers = Vec::with_capacity(base_headers.len() + 1);
        headers.extend_from_slice(base_headers);
        headers.push((
            "Authorization".to_owned(),
            format!("Bearer {}", token.as_str()),
        ));
        self.dispatch_transport(
            HttpRequest {
                method,
                url,
                headers,
                body,
            },
            progress,
        )
        .await
    }

    pub(crate) async fn send_raw_public(
        &self,
        request: HttpRequest,
    ) -> Result<HttpResponse, HttpError> {
        self.dispatch_transport(request, None).await
    }

    /// Executes `transport.send*`, automatically hopping onto the injected Tokio
    /// runtime `Handle` when awaited from a non-Tokio GUI executor (such as GPUI).
    async fn dispatch_transport(
        &self,
        request: HttpRequest,
        progress: Option<watch::Sender<UploadProgress>>,
    ) -> Result<HttpResponse, HttpError> {
        if let Some(handle) = &self.inner.runtime
            && tokio::runtime::Handle::try_current().is_err()
        {
            let transport = Arc::clone(&self.inner.transport);
            return handle
                .spawn(async move {
                    if progress.is_some() {
                        transport.send_with_progress(request, progress).await
                    } else {
                        transport.send(request).await
                    }
                })
                .await
                .map_err(|err| HttpError::Transport(format!("HTTP runtime task failed: {err}")))?;
        }
        if progress.is_some() {
            self.inner
                .transport
                .send_with_progress(request, progress)
                .await
        } else {
            self.inner.transport.send(request).await
        }
    }
}

struct RequestParts {
    url: Url,
    headers: Vec<(String, String)>,
    body: Option<Bytes>,
}

/// Ensures `TokenState::in_flight` is always cleared on normal completion OR panic,
/// and ONLY when it still points to this exact `refresh_id`.
struct InFlightCleanupGuard {
    inner: Arc<ApiClientInner>,
    refresh_id: u64,
}

impl Drop for InFlightCleanupGuard {
    fn drop(&mut self) {
        let mut state = self.inner.lock_tokens();
        if state
            .in_flight
            .as_ref()
            .is_some_and(|cur| cur.id == self.refresh_id)
        {
            state.in_flight = None;
        }
    }
}

async fn execute_detached_refresh(
    inner: Arc<ApiClientInner>,
    refresh_token: RefreshToken,
    start_gen: u64,
) -> Result<(TokenPair, u64), RefreshError> {
    let url = inner
        .card
        .http_url("auth/refresh")
        .map_err(|err| RefreshError::InvalidResponse(err.to_string()))?;
    // Fixed per-round Idempotency-Key lets us safely retry once on network drop
    // within the server's 30s refresh grace window without triggering reuse detection.
    let idem_key = generate_idempotency_key();
    let payload = serde_json::to_vec(&serde_json::json!({
        "refresh_token": refresh_token.as_str(),
    }))
    .map_err(|err| RefreshError::InvalidResponse(err.to_string()))?;
    let body = Bytes::from(payload);

    let mut last_resp = None;
    for attempt in 0..2 {
        let req = HttpRequest {
            method: HttpMethod::Post,
            url: url.clone(),
            headers: vec![
                ("Content-Type".to_owned(), "application/json".to_owned()),
                (HEADER_IDEMPOTENCY_KEY.to_owned(), idem_key.clone()),
            ],
            body: Some(body.clone()),
        };
        match inner.transport.send(req).await {
            Ok(resp) => {
                last_resp = Some(resp);
                break;
            }
            Err(HttpError::TlsPinMismatch { expected, actual }) => {
                return Err(RefreshError::TlsPinMismatch { expected, actual });
            }
            Err(HttpError::TlsInvalidCertificate) => {
                return Err(RefreshError::TlsInvalidCertificate);
            }
            Err(HttpError::Transport(_)) if attempt == 0 => continue,
            Err(err) => return Err(RefreshError::Transport(err.to_string())),
        }
    }

    let resp = last_resp.ok_or_else(|| RefreshError::Transport("no refresh response".to_owned()))?;
    let meta = parse_response_meta(&resp);

    if !(200..300).contains(&resp.status) {
        let err_code = match decode_envelope::<serde_json::Value>(&resp.body, meta.retry_after) {
            Err(EnvelopeError::Protocol(proto)) => Some(proto.code),
            _ => None,
        };
        let is_terminal = matches!(
            err_code,
            Some(
                ErrorCode::AuthRefreshInvalid
                    | ErrorCode::AuthRefreshReused
                    | ErrorCode::AuthAccountBanned
                    | ErrorCode::AuthUnauthorized
            )
        ) || resp.status == 401
            || resp.status == 403;

        if is_terminal {
            // CAS clear only if nobody concurrently replaced the session.
            let cleared = {
                let mut state = inner.lock_tokens();
                if state.packed_gen() == start_gen {
                    state.bump_session(None);
                    true
                } else {
                    false
                }
            };
            if cleared {
                let _ = inner.persist_latest().await;
            }
            return Err(RefreshError::Expired(err_code));
        }
        return Err(RefreshError::Transport(format!(
            "refresh failed with HTTP {}",
            resp.status
        )));
    }

    let wire: WireTokens = decode_envelope(&resp.body, meta.retry_after)
        .map_err(|err| RefreshError::InvalidResponse(err.to_string()))?;
    let pair = wire
        .into_token_pair()
        .map_err(|err| RefreshError::InvalidResponse(err.to_string()))?;

    // CRITICAL: Install rotated token pair into memory FIRST so a transient
    // OS keychain save failure NEVER loses the newly rotated refresh_2!
    let next_gen = {
        let mut state = inner.lock_tokens();
        let start_epoch = unpack_session_epoch(start_gen);
        if state.session_epoch != start_epoch {
            // A concurrent logout/re-login replaced the session while refresh was in flight.
            return Err(RefreshError::Expired(None));
        }
        if state.packed_gen() != start_gen {
            if let Some(newer) = state.pair.clone() {
                return Ok((newer, state.packed_gen()));
            }
            return Err(RefreshError::Expired(None));
        }
        state.loaded = true;
        state.pair = Some(pair.clone());
        state.rotation = state.rotation.wrapping_add(1).max(1);
        state.dirty_persist = true;
        state.packed_gen()
    };

    let _ = inner.persist_latest().await;
    Ok((pair, next_gen))
}

fn encode_json_body<B: Serialize>(
    body: Option<&B>,
    headers: &mut Vec<(String, String)>,
) -> Result<Option<Bytes>, HttpError> {
    let Some(body) = body else {
        return Ok(None);
    };
    let encoded =
        serde_json::to_vec(body).map_err(|err| HttpError::InvalidRequest(err.to_string()))?;
    headers.push(("Content-Type".to_owned(), "application/json".to_owned()));
    Ok(Some(Bytes::from(encoded)))
}

pub(crate) fn parse_response_meta(resp: &HttpResponse) -> ResponseMeta {
    ResponseMeta::from_headers(resp.headers.iter().map(|(k, v)| (k.as_str(), v.as_str())))
}

fn map_envelope_error(status: u16, meta: &ResponseMeta, err: EnvelopeError) -> HttpError {
    match err {
        EnvelopeError::Protocol(error) => HttpError::Api {
            status,
            error,
            meta: Box::new(meta.clone()),
        },
        other => HttpError::InvalidResponse(other.to_string()),
    }
}

pub(crate) fn decode_api_response<T: DeserializeOwned>(
    resp: HttpResponse,
) -> Result<ApiResponse<T>, HttpError> {
    let meta = parse_response_meta(&resp);
    if !(200..300).contains(&resp.status) {
        return Err(decode_error_response(resp.status, &resp.body, meta));
    }
    let data = decode_envelope(&resp.body, meta.retry_after)
        .map_err(|err| map_envelope_error(resp.status, &meta, err))?;
    Ok(ApiResponse { data, meta })
}

pub(crate) fn decode_empty_response(resp: HttpResponse) -> Result<ApiResponse<()>, HttpError> {
    let meta = parse_response_meta(&resp);
    if !(200..300).contains(&resp.status) {
        return Err(decode_error_response(resp.status, &resp.body, meta));
    }
    if resp.status == 204 || resp.body.is_empty() {
        return Ok(ApiResponse { data: (), meta });
    }
    let _: serde_json::Value = decode_envelope(&resp.body, meta.retry_after)
        .map_err(|err| map_envelope_error(resp.status, &meta, err))?;
    Ok(ApiResponse { data: (), meta })
}

pub(crate) fn decode_error_response(
    status: u16,
    body: &[u8],
    meta: ResponseMeta,
) -> HttpError {
    match decode_envelope::<serde_json::Value>(body, meta.retry_after) {
        Err(EnvelopeError::Protocol(error)) => HttpError::Api {
            status,
            error,
            meta: Box::new(meta),
        },
        _ => HttpError::InvalidResponse(format!(
            "HTTP {status} returned non-protocol error body"
        )),
    }
}

fn is_token_expired_response(resp: &HttpResponse) -> bool {
    matches!(
        decode_envelope::<serde_json::Value>(&resp.body, None),
        Err(EnvelopeError::Protocol(err)) if err.code == ErrorCode::AuthTokenExpired
    )
}
