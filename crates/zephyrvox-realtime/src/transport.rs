use std::{error::Error as StdError, sync::Arc, time::Duration};

use futures_util::{SinkExt, StreamExt};
use tokio::{net::TcpStream, time::timeout};
use tokio_tungstenite::{
    Connector, MaybeTlsStream, WebSocketStream, connect_async_tls_with_config,
    tungstenite::{
        Error as WsError, Message,
        client::IntoClientRequest,
        http::HeaderValue,
        protocol::{CloseFrame, frame::coding::CloseCode},
    },
};
use url::Url;
use zephyrvox_types::AccessToken;
use zephyrvox_wire::{
    EnvelopeError, HEADER_RETRY_AFTER, ServerCard, TransportScheme, decode_envelope,
    parse_retry_after,
    tls::{TlsVerificationFailure, extract_tls_failure, pinned_client_config},
};

use crate::{BoxFuture, RealtimeError};

/// Protocol-level WebSocket messages exchanged with [`WebSocketSession`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WebSocketMessage {
    /// UTF-8 JSON text frame.
    Text(String),
    /// RFC 6455 Ping frame.
    Ping(Vec<u8>),
    /// RFC 6455 Pong frame.
    Pong(Vec<u8>),
    /// RFC 6455 Close frame with optional `(status_code, reason)`.
    Close(Option<(u16, String)>),
}

/// Active WebSocket session abstraction supporting both production sockets and mock tests.
pub trait WebSocketSession: Send {
    /// Sends one message frame.
    fn send(&mut self, message: WebSocketMessage) -> BoxFuture<'_, Result<(), RealtimeError>>;

    /// Reads the next message frame, returning `Ok(None)` on clean EOF.
    fn next_message(&mut self) -> BoxFuture<'_, Result<Option<WebSocketMessage>, RealtimeError>>;

    /// Sends a graceful Close frame.
    fn close(&mut self, code: u16, reason: String) -> BoxFuture<'_, Result<(), RealtimeError>>;
}

/// Factory dialing authenticated WebSocket connections.
pub trait WebSocketConnector: Send + Sync {
    /// Dials `url` with `Authorization: Bearer <token>`.
    fn connect(
        &self,
        url: Url,
        token: &AccessToken,
    ) -> BoxFuture<'_, Result<Box<dyn WebSocketSession>, RealtimeError>>;
}

/// Production WebSocket connector backed by `tokio-tungstenite` and shared SPKI TLS pinning.
#[derive(Clone)]
pub struct TokioTungsteniteConnector {
    tls_connector: Option<Connector>,
    connect_timeout: Duration,
}

impl std::fmt::Debug for TokioTungsteniteConnector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokioTungsteniteConnector")
            .field("tls", &self.tls_connector.is_some())
            .field("connect_timeout", &self.connect_timeout)
            .finish()
    }
}

impl TokioTungsteniteConnector {
    /// Builds a connector configured for `card` with hard handshake timeout and `TCP_NODELAY`.
    pub fn new(card: &ServerCard, connect_timeout: Duration) -> Result<Self, RealtimeError> {
        let tls_connector = if card.scheme() == TransportScheme::Tls {
            let fp = card.fingerprint().ok_or_else(|| {
                RealtimeError::Protocol("TLS server card missing SPKI fingerprint".to_owned())
            })?;
            let cfg = pinned_client_config(fp)
                .map_err(|err| RealtimeError::Transport(format!("invalid TLS config: {err}")))?;
            Some(Connector::Rustls(Arc::new(cfg)))
        } else {
            None
        };
        Ok(Self {
            tls_connector,
            connect_timeout,
        })
    }
}

impl WebSocketConnector for TokioTungsteniteConnector {
    fn connect(
        &self,
        url: Url,
        token: &AccessToken,
    ) -> BoxFuture<'_, Result<Box<dyn WebSocketSession>, RealtimeError>> {
        let tls_connector = self.tls_connector.clone();
        let connect_timeout = self.connect_timeout;
        let auth_header = format!("Bearer {}", token.as_str());

        Box::pin(async move {
            let mut request = url
                .as_str()
                .into_client_request()
                .map_err(|err| RealtimeError::Protocol(format!("invalid WS URL: {err}")))?;
            let header_val = HeaderValue::from_str(&auth_header).map_err(|_| {
                RealtimeError::Protocol("invalid access token header characters".to_owned())
            })?;
            request.headers_mut().insert("Authorization", header_val);

            // disable_nagle = true enables TCP_NODELAY for low-latency control frames.
            let connected = timeout(
                connect_timeout,
                connect_async_tls_with_config(request, None, true, tls_connector),
            )
            .await
            .map_err(|_| RealtimeError::Timeout("WebSocket connect handshake timed out".to_owned()))?;

            match connected {
                Ok((stream, _response)) => {
                    Ok(Box::new(TungsteniteSession { stream }) as Box<dyn WebSocketSession>)
                }
                Err(err) => Err(map_ws_error(err)),
            }
        })
    }
}

struct TungsteniteSession {
    stream: WebSocketStream<MaybeTlsStream<TcpStream>>,
}

impl WebSocketSession for TungsteniteSession {
    fn send(&mut self, message: WebSocketMessage) -> BoxFuture<'_, Result<(), RealtimeError>> {
        Box::pin(async move {
            let wire = match message {
                WebSocketMessage::Text(text) => Message::Text(text.into()),
                WebSocketMessage::Ping(bytes) => Message::Ping(bytes.into()),
                WebSocketMessage::Pong(bytes) => Message::Pong(bytes.into()),
                WebSocketMessage::Close(frame) => {
                    Message::Close(frame.map(|(code, reason)| CloseFrame {
                        code: CloseCode::from(code),
                        reason: reason.into(),
                    }))
                }
            };
            self.stream.send(wire).await.map_err(map_ws_error)
        })
    }

    fn next_message(&mut self) -> BoxFuture<'_, Result<Option<WebSocketMessage>, RealtimeError>> {
        Box::pin(async move {
            match self.stream.next().await {
                None => Ok(None),
                Some(Ok(Message::Text(text))) => Ok(Some(WebSocketMessage::Text(text.to_string()))),
                Some(Ok(Message::Ping(bytes))) => Ok(Some(WebSocketMessage::Ping(bytes.to_vec()))),
                Some(Ok(Message::Pong(bytes))) => Ok(Some(WebSocketMessage::Pong(bytes.to_vec()))),
                Some(Ok(Message::Close(frame))) => {
                    let parsed = frame.map(|f| (u16::from(f.code), f.reason.to_string()));
                    Ok(Some(WebSocketMessage::Close(parsed)))
                }
                Some(Ok(Message::Binary(_) | Message::Frame(_))) => Err(RealtimeError::Protocol(
                    "unexpected binary WebSocket frame".to_owned(),
                )),
                Some(Err(err)) => Err(map_ws_error(err)),
            }
        })
    }

    fn close(&mut self, code: u16, reason: String) -> BoxFuture<'_, Result<(), RealtimeError>> {
        Box::pin(async move {
            let frame = CloseFrame {
                code: CloseCode::from(code),
                reason: reason.into(),
            };
            let _ = self.stream.send(Message::Close(Some(frame))).await;
            let _ = self.stream.close(None).await;
            Ok(())
        })
    }
}

fn map_ws_error(err: WsError) -> RealtimeError {
    if let Some(failure) = extract_tls_failure(&err as &(dyn StdError + 'static)) {
        return match failure {
            TlsVerificationFailure::PinMismatch { expected, actual } => {
                RealtimeError::TlsPinMismatch { expected, actual }
            }
            TlsVerificationFailure::InvalidCertificate => RealtimeError::TlsInvalidCertificate,
        };
    }

    if let WsError::Http(resp) = err {
        let status = resp.status().as_u16();
        let retry_after = resp
            .headers()
            .get(HEADER_RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(parse_retry_after);
        let body = resp.into_body().unwrap_or_default();
        let (code, message) = match decode_envelope::<serde_json::Value>(&body, retry_after) {
            Err(EnvelopeError::Protocol(proto)) => (Some(proto.code), proto.message),
            _ => (None, format!("HTTP {status} upgrade rejected")),
        };
        return RealtimeError::UpgradeRejected {
            status,
            code,
            retry_after,
            message,
        };
    }

    RealtimeError::Transport(err.to_string())
}
