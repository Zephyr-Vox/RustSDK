use std::{
    error::Error as StdError,
    fmt,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use bytes::Bytes;
use http_body::{Body as HttpBody, Frame, SizeHint};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use tokio::sync::watch;
use url::Url;
use zephyrvox_wire::{
    HEADER_IDEMPOTENCY_KEY, ServerCard, TransportScheme,
    tls::{
        TlsVerificationFailure, ensure_default_crypto_provider, extract_tls_failure,
        pinned_client_config,
    },
};

use crate::{BoxFuture, HttpError};

const UPLOAD_CHUNK_SIZE: usize = 64 * 1024;

/// Supported HTTP methods for Protocol v1 requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpMethod {
    /// `GET`
    Get,
    /// `POST`
    Post,
    /// `PUT`
    Put,
    /// `PATCH`
    Patch,
    /// `DELETE`
    Delete,
}

impl HttpMethod {
    fn into_reqwest(self) -> reqwest::Method {
        match self {
            Self::Get => reqwest::Method::GET,
            Self::Post => reqwest::Method::POST,
            Self::Put => reqwest::Method::PUT,
            Self::Patch => reqwest::Method::PATCH,
            Self::Delete => reqwest::Method::DELETE,
        }
    }

    /// Reports whether this method is naturally safe to retry on a dead keep-alive socket.
    pub const fn is_safe_read(self) -> bool {
        matches!(self, Self::Get)
    }
}

/// Real-time upload progress snapshot emitted during streaming uploads (such as avatar uploads).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UploadProgress {
    /// Number of bytes handed to the transport so far.
    pub sent_bytes: u64,
    /// Total byte length of the upload body.
    pub total_bytes: u64,
}

impl UploadProgress {
    /// Returns completion fraction in `0.0..=1.0`.
    pub fn fraction(&self) -> f32 {
        if self.total_bytes == 0 {
            1.0
        } else {
            (self.sent_bytes as f64 / self.total_bytes as f64).clamp(0.0, 1.0) as f32
        }
    }
}

/// Low-level HTTP request passed to an [`HttpTransport`].
///
/// [`fmt::Debug`] redacts `Authorization` header values and omits raw body bytes
/// so tokens and passwords never leak into diagnostic logs.
#[derive(Clone)]
pub struct HttpRequest {
    /// HTTP method.
    pub method: HttpMethod,
    /// Fully resolved target URL.
    pub url: Url,
    /// Request headers as `(name, value)` pairs.
    pub headers: Vec<(String, String)>,
    /// Optional request body bytes (`Bytes` clones in O(1)).
    pub body: Option<Bytes>,
}

impl fmt::Debug for HttpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_headers: Vec<(&str, &str)> = self
            .headers
            .iter()
            .map(|(k, v)| {
                if k.eq_ignore_ascii_case("authorization") {
                    (k.as_str(), "<redacted>")
                } else {
                    (k.as_str(), v.as_str())
                }
            })
            .collect();
        f.debug_struct("HttpRequest")
            .field("method", &self.method)
            .field("url", &self.url.as_str())
            .field("headers", &redacted_headers)
            .field("body_len", &self.body.as_ref().map(Bytes::len))
            .finish()
    }
}

impl HttpRequest {
    /// Reports whether retrying once on a stale keep-alive connection error is protocol-safe.
    pub fn is_retryable_on_stale_connection(&self) -> bool {
        self.method.is_safe_read()
            || self
                .headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case(HEADER_IDEMPOTENCY_KEY))
    }
}

/// Low-level HTTP response returned by an [`HttpTransport`].
#[derive(Debug, Clone)]
pub struct HttpResponse {
    /// Numeric HTTP status code.
    pub status: u16,
    /// Response headers as `(name, value)` pairs.
    pub headers: Vec<(String, String)>,
    /// Raw response body bytes.
    pub body: Bytes,
}

/// Object-safe HTTP transport abstraction allowing production `reqwest` or mock test transports.
pub trait HttpTransport: Send + Sync {
    /// Sends one standard request and buffers the full response body.
    fn send(&self, request: HttpRequest) -> BoxFuture<'_, Result<HttpResponse, HttpError>>;

    /// Sends one request while reporting chunked body transmission progress.
    ///
    /// Default implementation reports 100% completion and delegates to [`Self::send`].
    fn send_with_progress(
        &self,
        request: HttpRequest,
        progress: Option<watch::Sender<UploadProgress>>,
    ) -> BoxFuture<'_, Result<HttpResponse, HttpError>> {
        let total = request.body.as_ref().map_or(0, |b| b.len() as u64);
        Box::pin(async move {
            let response = self.send(request).await?;
            if let Some(tx) = progress {
                tx.send_replace(UploadProgress {
                    sent_bytes: total,
                    total_bytes: total,
                });
            }
            Ok(response)
        })
    }
}

/// Production HTTP/1.1 + HTTP/2 transport backed by `reqwest` and shared SPKI TLS pinning.
#[derive(Clone, Debug)]
pub struct ReqwestTransport {
    client: reqwest::Client,
}

impl ReqwestTransport {
    /// Builds a hardened `reqwest` client configured for `card`.
    ///
    /// Applies:
    /// - 10s connect timeout + configurable request timeout
    /// - 30s TCP keepalive + 20s HTTP/2 keepalive while idle
    /// - Strict SPKI pin verification via [`zephyrvox_wire::tls`] when `card` uses `zephyrvoxs://`
    pub fn new(card: &ServerCard, request_timeout: Duration) -> Result<Self, HttpError> {
        let _ = ensure_default_crypto_provider();
        let mut builder = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .timeout(request_timeout)
            .tcp_keepalive(Duration::from_secs(30))
            .http2_keep_alive_interval(Duration::from_secs(20))
            .http2_keep_alive_timeout(Duration::from_secs(10))
            .http2_keep_alive_while_idle(true)
            .redirect(reqwest::redirect::Policy::none());

        if card.scheme() == TransportScheme::Tls {
            let fp = card.fingerprint().ok_or_else(|| {
                HttpError::InvalidRequest("TLS server card missing SPKI fingerprint".to_owned())
            })?;
            let tls_cfg = pinned_client_config(fp)
                .map_err(|err| HttpError::Transport(format!("invalid TLS configuration: {err}")))?;
            builder = builder.tls_backend_preconfigured(tls_cfg);
        }

        let client = builder
            .build()
            .map_err(|err| HttpError::Transport(format!("failed to build HTTP client: {err}")))?;
        Ok(Self { client })
    }

    async fn execute_once(
        &self,
        request: &HttpRequest,
        progress: Option<watch::Sender<UploadProgress>>,
    ) -> Result<HttpResponse, ExecuteError> {
        let mut headers = HeaderMap::with_capacity(request.headers.len());
        for (name, value) in &request.headers {
            let hname = HeaderName::from_bytes(name.as_bytes()).map_err(|err| {
                ExecuteError::InvalidRequest(format!("invalid HTTP header name `{name}`: {err}"))
            })?;
            let hval = HeaderValue::from_str(value).map_err(|err| {
                ExecuteError::InvalidRequest(format!("invalid HTTP header value for `{name}`: {err}"))
            })?;
            headers.append(hname, hval);
        }

        let mut builder = self
            .client
            .request(request.method.into_reqwest(), request.url.clone())
            .headers(headers);

        if let Some(body) = &request.body {
            if let Some(progress_tx) = progress {
                let total = body.len() as u64;
                progress_tx.send_replace(UploadProgress {
                    sent_bytes: 0,
                    total_bytes: total,
                });
                builder = builder
                    .header(reqwest::header::CONTENT_LENGTH, total)
                    .body(reqwest::Body::wrap(ProgressBody {
                        remaining: body.clone(),
                        sent: 0,
                        total,
                        progress: progress_tx,
                    }));
            } else {
                // Bytes::clone is an O(1) atomic reference count increment.
                builder = builder.body(body.clone());
            }
        }

        let response = builder.send().await.map_err(ExecuteError::Reqwest)?;
        let status = response.status().as_u16();
        let resp_headers = response
            .headers()
            .iter()
            .filter_map(|(k, v)| {
                v.to_str()
                    .ok()
                    .map(|val| (k.as_str().to_owned(), val.to_owned()))
            })
            .collect();
        let resp_body = response.bytes().await.map_err(ExecuteError::Reqwest)?;
        Ok(HttpResponse {
            status,
            headers: resp_headers,
            body: resp_body,
        })
    }

    async fn execute_with_stale_retry(
        &self,
        request: &HttpRequest,
        progress: Option<watch::Sender<UploadProgress>>,
    ) -> Result<HttpResponse, HttpError> {
        match self.execute_once(request, progress.clone()).await {
            Ok(resp) => Ok(resp),
            Err(ExecuteError::InvalidRequest(msg)) => Err(HttpError::InvalidRequest(msg)),
            Err(ExecuteError::Reqwest(err)) => {
                if let Some(tls_err) = map_tls_error(&err) {
                    return Err(tls_err);
                }
                if request.is_retryable_on_stale_connection() && is_stale_connection_error(&err) {
                    return self
                        .execute_once(request, progress)
                        .await
                        .map_err(ExecuteError::into_http_error);
                }
                Err(map_reqwest_error(err))
            }
        }
    }
}

enum ExecuteError {
    InvalidRequest(String),
    Reqwest(reqwest::Error),
}

impl ExecuteError {
    fn into_http_error(self) -> HttpError {
        match self {
            Self::InvalidRequest(msg) => HttpError::InvalidRequest(msg),
            Self::Reqwest(err) => map_reqwest_error(err),
        }
    }
}

impl HttpTransport for ReqwestTransport {
    fn send(&self, request: HttpRequest) -> BoxFuture<'_, Result<HttpResponse, HttpError>> {
        Box::pin(async move { self.execute_with_stale_retry(&request, None).await })
    }

    fn send_with_progress(
        &self,
        request: HttpRequest,
        progress: Option<watch::Sender<UploadProgress>>,
    ) -> BoxFuture<'_, Result<HttpResponse, HttpError>> {
        Box::pin(async move { self.execute_with_stale_retry(&request, progress).await })
    }
}

fn map_tls_error(err: &(dyn StdError + 'static)) -> Option<HttpError> {
    extract_tls_failure(err).map(|failure| match failure {
        TlsVerificationFailure::PinMismatch { expected, actual } => {
            HttpError::TlsPinMismatch { expected, actual }
        }
        TlsVerificationFailure::InvalidCertificate => HttpError::TlsInvalidCertificate,
    })
}

fn map_reqwest_error(err: reqwest::Error) -> HttpError {
    if let Some(tls_err) = map_tls_error(&err) {
        return tls_err;
    }
    HttpError::Transport(err.to_string())
}

fn is_stale_connection_error(err: &reqwest::Error) -> bool {
    if err.is_timeout() || err.is_connect() {
        return false;
    }
    let msg = err.to_string().to_ascii_lowercase();
    msg.contains("connection closed before message completed")
        || msg.contains("connection reset")
        || msg.contains("broken pipe")
        || msg.contains("unexpected eof")
        || msg.contains("closed before")
}

struct ProgressBody {
    remaining: Bytes,
    sent: u64,
    total: u64,
    progress: watch::Sender<UploadProgress>,
}

impl HttpBody for ProgressBody {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if self.remaining.is_empty() {
            return Poll::Ready(None);
        }
        let chunk_len = self.remaining.len().min(UPLOAD_CHUNK_SIZE);
        let chunk = self.remaining.split_to(chunk_len);
        self.sent += chunk.len() as u64;
        let _ = self.progress.send(UploadProgress {
            sent_bytes: self.sent,
            total_bytes: self.total,
        });
        Poll::Ready(Some(Ok(Frame::data(chunk))))
    }

    fn is_end_stream(&self) -> bool {
        self.remaining.is_empty()
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.remaining.len() as u64)
    }
}
