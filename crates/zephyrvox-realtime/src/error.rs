use std::time::Duration;

use thiserror::Error;
use zephyrvox_types::{AuthRevokedReason, ErrorCode, ProtocolError};
use zephyrvox_wire::{Fingerprint, WsCloseCode};

/// Errors produced by WebSocket connect, sync, and command operations.
#[derive(Debug, Error)]
pub enum RealtimeError {
    /// No credentials are available for dialing or refreshing.
    #[error("authentication required")]
    AuthRequired,
    /// Refresh session expired or became invalid.
    #[error("authentication expired")]
    AuthExpired(Option<ErrorCode>),
    /// Server explicitly revoked the session (`auth.revoked` / close `4002`).
    #[error("authentication revoked: {0}")]
    AuthRevoked(AuthRevokedReason),
    /// Peer TLS certificate SPKI fingerprint did not match the server card.
    #[error("TLS SPKI pin mismatch: expected {expected}, got {actual}")]
    TlsPinMismatch {
        /// Expected fingerprint from server card.
        expected: Fingerprint,
        /// Observed leaf SPKI fingerprint.
        actual: Fingerprint,
    },
    /// Peer TLS certificate failed validation.
    #[error("TLS peer certificate is invalid")]
    TlsInvalidCertificate,
    /// Pre-upgrade HTTP handshake rejected the WebSocket connection.
    #[error("WebSocket upgrade rejected with HTTP {status}: {message}")]
    UpgradeRejected {
        /// HTTP response status code (e.g., 401, 403, 429, 503).
        status: u16,
        /// Parsed semantic error code if present.
        code: Option<ErrorCode>,
        /// Parsed `Retry-After` delay if present.
        retry_after: Option<Duration>,
        /// Diagnostic message.
        message: String,
    },
    /// Supporting HTTP request (e.g. `GET /api/v1/state/snapshot`) returned an API error.
    #[error("supporting HTTP request failed with HTTP {status}: {message}")]
    HttpApi {
        /// HTTP response status code.
        status: u16,
        /// Parsed semantic error code if present.
        code: Option<ErrorCode>,
        /// Parsed `Retry-After` delay if present.
        retry_after: Option<Duration>,
        /// Diagnostic message.
        message: String,
    },
    /// Local credential store failed while loading or persisting tokens.
    #[error("credential store error: {0}")]
    CredentialStore(String),
    /// Server rejected a WebSocket command with `command.error`.
    #[error("{0}")]
    Command(#[from] Box<ProtocolError>),
    /// Server or peer violated Protocol v1 framing rules.
    #[error("realtime protocol error: {0}")]
    Protocol(String),
    /// Connection closed before the operation completed.
    #[error("disconnected: {reason}")]
    Disconnected {
        /// WebSocket close status code if received.
        code: Option<WsCloseCode>,
        /// Close reason string.
        reason: String,
    },
    /// Reconnect budget was exhausted without reaching `Live`.
    #[error("reconnect attempts exhausted")]
    ReconnectExhausted,
    /// Underlying TCP, TLS, or WebSocket transport failure.
    #[error("realtime transport error: {0}")]
    Transport(String),
    /// Dial, write, hello, or command deadline elapsed.
    #[error("realtime timeout: {0}")]
    Timeout(String),
    /// Control connection is already closed.
    #[error("control connection closed")]
    Closed,
}

impl RealtimeError {
    /// Returns the semantic [`ErrorCode`] if this error came from a server error frame or HTTP rejection.
    pub fn error_code(&self) -> Option<&ErrorCode> {
        match self {
            Self::Command(err) => Some(&err.code),
            Self::UpgradeRejected { code, .. } | Self::HttpApi { code, .. } => code.as_ref(),
            Self::AuthExpired(code) => code.as_ref(),
            _ => None,
        }
    }
}

/// Terminal reason explaining why a [`crate::ControlConnection`] stopped running.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CloseReason {
    /// Cleanly closed by caller via `disconnect()`.
    ClientDisconnected,
    /// Permanently shut down by caller.
    Shutdown,
    /// Connection was replaced by a newer WebSocket carrying `?replaces=` (`4005`).
    Replaced,
    /// Server closed the connection cleanly with `1000 Normal`.
    ServerClosed(String),
    /// Server revoked authentication (`auth.revoked` / `4002`).
    AuthRevoked(AuthRevokedReason),
    /// Credentials expired and refresh failed permanently.
    AuthExpired(Option<ErrorCode>),
    /// TLS SPKI pin mismatch (user must confirm new fingerprint before retrying).
    TlsPinMismatch {
        /// Expected fingerprint.
        expected: Fingerprint,
        /// Observed peer fingerprint.
        actual: Fingerprint,
    },
    /// Peer TLS certificate was invalid.
    TlsInvalidCertificate,
    /// Unrecoverable protocol violation.
    ProtocolError(String),
    /// Server rejected connection due to session/device cap (`4008`).
    SessionLimitExceeded,
    /// Reconnect policy reached `max_attempts`.
    ReconnectExhausted,
}
