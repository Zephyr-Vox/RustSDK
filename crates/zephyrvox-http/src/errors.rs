use std::time::Duration;

use thiserror::Error;
use zephyrvox_types::{ErrorCode, ProtocolError};
use zephyrvox_wire::{Fingerprint, ResponseMeta};

use crate::CredentialStoreError;

/// Errors returned by Protocol v1 HTTP operations.
#[derive(Debug, Error)]
pub enum HttpError {
    /// Server returned a structured Protocol v1 error envelope.
    #[error("HTTP {status}: {error}")]
    Api {
        /// HTTP status code.
        status: u16,
        /// Boxed semantic protocol error keeping `Result` small on the stack.
        error: Box<ProtocolError>,
        /// Parsed Protocol v1 response headers.
        meta: Box<ResponseMeta>,
    },
    /// Peer TLS certificate SPKI fingerprint did not match the pinned server card.
    #[error("TLS SPKI pin mismatch: expected {expected}, got {actual}")]
    TlsPinMismatch {
        /// Expected fingerprint from [`zephyrvox_wire::ServerCard`].
        expected: Fingerprint,
        /// Actual leaf certificate SPKI fingerprint observed during handshake.
        actual: Fingerprint,
    },
    /// Peer TLS certificate failed hostname, validity, or DER structure checks.
    #[error("TLS peer certificate is invalid")]
    TlsInvalidCertificate,
    /// Authenticated endpoint was invoked with no stored credentials.
    #[error("authentication required")]
    AuthRequired,
    /// Stored refresh session is no longer valid and the user must re-authenticate.
    #[error("authentication expired")]
    AuthExpired(Option<ErrorCode>),
    /// Host credential store operation failed.
    #[error(transparent)]
    CredentialStore(#[from] CredentialStoreError),
    /// Request parameters failed local validation before sending.
    #[error("invalid request: {0}")]
    InvalidRequest(String),
    /// Server returned a syntactically invalid or unexpected response body.
    #[error("invalid response: {0}")]
    InvalidResponse(String),
    /// Network, timeout, or transport failure.
    #[error("HTTP transport error: {0}")]
    Transport(String),
}

impl HttpError {
    /// Returns the structured [`ErrorCode`] if this error originated from a server API envelope.
    pub fn error_code(&self) -> Option<&ErrorCode> {
        match self {
            Self::Api { error, .. } => Some(&error.code),
            Self::AuthExpired(code) => code.as_ref(),
            _ => None,
        }
    }

    /// Returns the full [`ProtocolError`] if this error originated from a server API envelope.
    pub fn protocol_error(&self) -> Option<&ProtocolError> {
        match self {
            Self::Api { error, .. } => Some(error),
            _ => None,
        }
    }

    /// Reports whether the failure is safe to retry later.
    pub fn is_retryable(&self) -> bool {
        match self {
            Self::Api { error, .. } => error.retryable,
            Self::Transport(_) => true,
            _ => false,
        }
    }

    /// Returns the server-specified `Retry-After` delay if present.
    pub fn retry_after(&self) -> Option<Duration> {
        match self {
            Self::Api { error, meta, .. } => error.retry_after.or(meta.retry_after),
            _ => None,
        }
    }

    /// Reports whether the server rejected a stale `If-Match` precondition (HTTP 412).
    pub fn is_precondition_failed(&self) -> bool {
        matches!(
            self,
            Self::Api {
                status: 412,
                ..
            }
        ) || matches!(self.error_code(), Some(ErrorCode::RequestPreconditionFailed))
    }
}
