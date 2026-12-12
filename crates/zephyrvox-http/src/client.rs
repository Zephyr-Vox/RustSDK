use std::{sync::Arc, time::Duration};

use bytes::Bytes;
use serde::{Serialize, de::DeserializeOwned};
use tokio::sync::{Mutex, watch};
use url::Url;
use zephyrvox_types::{
    AccessToken, ErrorCode, Metadata, RefreshToken, StateSnapshot, TokenPair,
};
use zephyrvox_wire::{
    EnvelopeError, HEADER_ETAG, HEADER_IDEMPOTENCY_KEY, HEADER_IF_MATCH, ResponseMeta, ServerCard,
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
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(35);
    out.push_str("zv-");
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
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

struct TokenState {
    loaded: bool,
    pair: Option<TokenPair>,
    generation: u64,
    dirty_persist: bool,
    in_flight: Option<RefreshWaiter>,
}

struct ApiClientInner {
    card: ServerCard,
    transport: Arc<dyn HttpTransport>,
    store: Arc<dyn CredentialStore>,
    runtime: Option<tokio::runtime::Handle>,
    tokens: Mutex<TokenState>,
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
    /// Pass `runtime: Some(handle)` when calling from non-Tokio GUI threads (e.g. GPUI).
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
                tokens: Mutex::new(TokenState {
                    loaded: false,
                    pair: None,
                    generation: 0,
                    dirty_persist: false,
                    in_flight: None,
                }),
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
        let mut guard = self.inner.tokens.lock().await;
        if !guard.loaded {
            let loaded = self.inner.store.load().await?;
            guard.pair = loaded;
            guard.loaded = true;
            if guard.pair.is_some() {
                guard.generation = guard.generation.wrapping_add(1).max(1);
            }
        }
        // Best-effort retry if a previous post-refresh keychain write failed transiently.
        if guard.dirty_persist
            && let Some(pair) = guard.pair.clone()
            && self.inner.store.save(&pair).await.is_ok()
        {
            guard.dirty_persist = false;
        }
        let pair = guard.pair.as_ref().ok_or(HttpError::AuthRequired)?;
        Ok((pair.access_token().clone(), guard.generation))
    }

    /// Returns the current stored [`TokenPair`], if authenticated.
    pub async fn current_token_pair(&self) -> Result<Option<TokenPair>, HttpError> {
        let mut guard = self.inner.tokens.lock().await;
        if !guard.loaded {
            guard.pair = self.inner.store.load().await?;
            guard.loaded = true;
            if guard.pair.is_some() {
                guard.generation = guard.generation.wrapping_add(1).max(1);
            }
        }
        Ok(guard.pair.clone())
    }

    /// Installs a new [`TokenPair`] in memory first and persists it to the credential store.
    pub async fn install_tokens(&self, pair: TokenPair) -> Result<u64, HttpError> {
        let mut guard = self.inner.tokens.lock().await;
        guard.loaded = true;
        guard.pair = Some(pair.clone());
        guard.generation = guard.generation.wrapping_add(1).max(1);
        let generation = guard.generation;
        guard.dirty_persist = false;
        if let Err(err) = self.inner.store.save(&pair).await {
            guard.dirty_persist = true;
            return Err(HttpError::CredentialStore(err));
        }
        Ok(generation)
    }

    /// Clears local tokens in memory and in the credential store unconditionally.
    pub async fn clear_tokens(&self) -> Result<(), HttpError> {
        let mut guard = self.inner.tokens.lock().await;
        guard.loaded = true;
        guard.pair = None;
        guard.generation = guard.generation.wrapping_add(1);
        guard.dirty_persist = false;
        guard.in_flight = None;
        drop(guard);
        self.inner.store.clear().await?;
        Ok(())
    }

    /// Conditionally clears local tokens only if `token_generation` still matches `expected_gen`.
    pub(crate) async fn clear_tokens_if_generation(&self, expected_gen: u64) {
        let mut guard = self.inner.tokens.lock().await;
        if guard.generation != expected_gen {
            return;
        }
        guard.loaded = true;
        guard.pair = None;
        guard.generation = guard.generation.wrapping_add(1);
        guard.dirty_persist = false;
        guard.in_flight = None;
        drop(guard);
        let _ = self.inner.store.clear().await;
    }

    /// Performs a detached, uncancellable single-flight access-token refresh.
    ///
    /// - If `expected_generation` is `Some(gen)` and another caller already rotated past `gen`,
    ///   returns the freshly rotated token immediately without issuing a redundant HTTP call.
    /// - The actual `POST /api/v1/auth/refresh` request runs on a detached Tokio task with one
    ///   fixed `Idempotency-Key` so dropping the caller's Future can NEVER abort a mid-flight
    ///   token rotation or lose `refresh_2`.
    pub async fn refresh_access(
        &self,
        expected_generation: Option<u64>,
    ) -> Result<(TokenPair, u64), HttpError> {
        let mut rx = {
            let mut guard = self.inner.tokens.lock().await;
            if !guard.loaded {
                guard.pair = self.inner.store.load().await?;
                guard.loaded = true;
                if guard.pair.is_some() {
                    guard.generation = guard.generation.wrapping_add(1).max(1);
                }
            }
            if let Some(expected) = expected_generation
                && guard.generation != expected
                && let Some(pair) = guard.pair.clone()
            {
                return Ok((pair, guard.generation));
            }
            if let Some(existing) = &guard.in_flight {
                existing.clone()
            } else {
                let current_pair = guard.pair.clone().ok_or(HttpError::AuthRequired)?;
                let start_gen = guard.generation;
                let (tx, rx) = watch::channel(None);
                guard.in_flight = Some(rx.clone());

                let inner = Arc::clone(&self.inner);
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

                handle.spawn(async move {
                    let result = execute_detached_refresh(
                        Arc::clone(&inner),
                        current_pair.refresh_token().clone(),
                        start_gen,
                    )
                    .await;
                    let mut guard = inner.tokens.lock().await;
                    guard.in_flight = None;
                    drop(guard);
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

    pub(crate) async fn send_json_public<B: Serialize, T: DeserializeOwned>(
        &self,
        method: HttpMethod,
        path: &str,
        body: Option<&B>,
        idempotent_mutation: bool,
    ) -> Result<ApiResponse<T>, HttpError> {
        let url = self.resolve_url(path)?;
        let mut headers = Vec::new();
        if idempotent_mutation {
            headers.push((
                HEADER_IDEMPOTENCY_KEY.to_owned(),
                self.mutation_idempotency_key(),
            ));
        }
        let body_bytes = encode_json_body(body, &mut headers)?;
        let resp = self
            .inner
            .transport
            .send(HttpRequest {
                method,
                url,
                headers,
                body: body_bytes,
            })
            .await?;
        decode_api_response(resp)
    }

    pub(crate) async fn send_json_authed<B: Serialize, T: DeserializeOwned>(
        &self,
        method: HttpMethod,
        path: &str,
        body: Option<&B>,
        if_match: Option<&zephyrvox_types::Etag>,
        idempotent_mutation: bool,
    ) -> Result<ApiResponse<T>, HttpError> {
        let url = self.resolve_url(path)?;
        let mut base_headers = Vec::new();
        if idempotent_mutation {
            base_headers.push((
                HEADER_IDEMPOTENCY_KEY.to_owned(),
                self.mutation_idempotency_key(),
            ));
        }
        if let Some(etag) = if_match {
            base_headers.push((HEADER_IF_MATCH.to_owned(), etag.as_str().to_owned()));
        }
        let body_bytes = encode_json_body(body, &mut base_headers)?;
        let resp = self
            .send_authed_raw(method, url, base_headers, body_bytes, None)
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
        let url = self.resolve_url(path)?;
        let mut base_headers = Vec::new();
        if idempotent_mutation {
            base_headers.push((
                HEADER_IDEMPOTENCY_KEY.to_owned(),
                self.mutation_idempotency_key(),
            ));
        }
        if let Some(etag) = if_match {
            base_headers.push((HEADER_IF_MATCH.to_owned(), etag.as_str().to_owned()));
        }
        let body_bytes = encode_json_body(body, &mut base_headers)?;
        let resp = self
            .send_authed_raw(method, url, base_headers, body_bytes, None)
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
        let req = HttpRequest {
            method,
            url,
            headers,
            body,
        };
        if progress.is_some() {
            self.inner.transport.send_with_progress(req, progress).await
        } else {
            self.inner.transport.send(req).await
        }
    }

    pub(crate) async fn send_raw_public(
        &self,
        request: HttpRequest,
    ) -> Result<HttpResponse, HttpError> {
        self.inner.transport.send(request).await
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
            Err(HttpError::Transport(msg)) if attempt == 0 => {
                let _ = msg;
                continue;
            }
            Err(err) => return Err(RefreshError::Transport(err.to_string())),
        }
    }

    let resp = last_resp.ok_or_else(|| RefreshError::Transport("no refresh response".to_owned()))?;
    let meta = parse_response_meta(&resp);

    #[derive(serde::Deserialize)]
    struct WireTokenResponse {
        access_token: String,
        refresh_token: String,
        access_expires_in_ms: i64,
        access_expires_at: i64,
        server_time: i64,
    }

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
            // CAS clear only if nobody concurrently installed a fresh login.
            let mut guard = inner.tokens.lock().await;
            if guard.generation == start_gen {
                guard.pair = None;
                guard.generation = guard.generation.wrapping_add(1);
                guard.dirty_persist = false;
                drop(guard);
                let _ = inner.store.clear().await;
            }
            return Err(RefreshError::Expired(err_code));
        }
        return Err(RefreshError::Transport(format!(
            "refresh failed with HTTP {}",
            resp.status
        )));
    }

    let wire: WireTokenResponse = decode_envelope(&resp.body, meta.retry_after)
        .map_err(|err| RefreshError::InvalidResponse(err.to_string()))?;
    let pair = TokenPair::from_wire(
        wire.access_token,
        wire.refresh_token,
        wire.access_expires_in_ms,
        wire.access_expires_at,
        wire.server_time,
    )
    .map_err(|err| RefreshError::InvalidResponse(err.to_string()))?;

    // CRITICAL: Install rotated token pair into memory FIRST so a transient
    // OS keychain save failure NEVER loses the newly rotated refresh_2!
    let next_gen = {
        let mut guard = inner.tokens.lock().await;
        if guard.generation != start_gen {
            // A concurrent login/logout replaced the session while refresh was in flight.
            if let Some(newer) = guard.pair.clone() {
                return Ok((newer, guard.generation));
            }
            return Err(RefreshError::Expired(None));
        }
        guard.loaded = true;
        guard.pair = Some(pair.clone());
        guard.generation = guard.generation.wrapping_add(1).max(1);
        guard.dirty_persist = true;
        guard.generation
    };

    if inner.store.save(&pair).await.is_ok() {
        let mut guard = inner.tokens.lock().await;
        if guard.generation == next_gen {
            guard.dirty_persist = false;
        }
    }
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

pub(crate) fn decode_api_response<T: DeserializeOwned>(
    resp: HttpResponse,
) -> Result<ApiResponse<T>, HttpError> {
    let meta = parse_response_meta(&resp);
    if !(200..300).contains(&resp.status) {
        return Err(decode_error_response(resp.status, &resp.body, meta));
    }
    let data = decode_envelope(&resp.body, meta.retry_after).map_err(|err| match err {
        EnvelopeError::Protocol(error) => HttpError::Api {
            status: resp.status,
            error,
            meta: Box::new(meta.clone()),
        },
        other => HttpError::InvalidResponse(other.to_string()),
    })?;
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
    let _: serde_json::Value =
        decode_envelope(&resp.body, meta.retry_after).map_err(|err| match err {
            EnvelopeError::Protocol(error) => HttpError::Api {
                status: resp.status,
                error,
                meta: Box::new(meta.clone()),
            },
            other => HttpError::InvalidResponse(other.to_string()),
        })?;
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

/// Helper for checking ETag header vs DTO consistency on tests/debugging.
#[allow(dead_code)]
pub(crate) fn header_etag(resp: &HttpResponse) -> Option<&str> {
    resp.headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(HEADER_ETAG))
        .map(|(_, v)| v.as_str())
}
