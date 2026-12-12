use thiserror::Error;
use zephyrvox_http::{CredentialStoreError, HttpError};
use zephyrvox_realtime::RealtimeError;
use zephyrvox_types::{AuthRevokedReason, ErrorCode, ProtocolError};
use zephyrvox_voice::VoiceError;
use zephyrvox_wire::{Fingerprint, ServerCardError};

/// Unified error type returned by high-level [`crate::Client`] operations.
#[derive(Debug, Error)]
pub enum SdkError {
    /// Server card or endpoint configuration was invalid.
    #[error(transparent)]
    ServerCard(#[from] ServerCardError),
    /// HTTP REST request failed.
    #[error(transparent)]
    Http(#[from] HttpError),
    /// WebSocket control connection or WS command failed.
    #[error(transparent)]
    Realtime(#[from] RealtimeError),
    /// UDP voice transport failed.
    #[error(transparent)]
    Voice(#[from] VoiceError),
    /// Host credential store failed.
    #[error(transparent)]
    CredentialStore(#[from] CredentialStoreError),
    /// Requested operation requires an active `Live` control connection.
    #[error("control connection is not connected")]
    NotConnected,
    /// Client has already been permanently shut down.
    #[error("client has been shut down")]
    Shutdown,
    /// Invalid configuration or runtime environment.
    #[error("invalid client configuration: {0}")]
    InvalidConfig(String),
    /// Failed to resolve the server-advertised UDP voice endpoint or decode key material.
    #[error("invalid voice negotiation: {0}")]
    InvalidVoiceNegotiation(String),
}

impl SdkError {
    /// Extracts the structured Protocol v1 [`ErrorCode`] when available.
    pub fn error_code(&self) -> Option<&ErrorCode> {
        match self {
            Self::Http(err) => err.error_code(),
            Self::Realtime(err) => err.error_code(),
            _ => None,
        }
    }

    /// Extracts the full [`ProtocolError`] when available.
    pub fn protocol_error(&self) -> Option<&ProtocolError> {
        match self {
            Self::Http(err) => err.protocol_error(),
            Self::Realtime(RealtimeError::Command(err)) => Some(err),
            _ => None,
        }
    }

    /// Extracts strong TLS SPKI mismatch fingerprints if TLS pin verification failed.
    pub fn tls_pin_mismatch(&self) -> Option<(Fingerprint, Fingerprint)> {
        match self {
            Self::Http(HttpError::TlsPinMismatch { expected, actual })
            | Self::Realtime(RealtimeError::TlsPinMismatch { expected, actual }) => {
                Some((*expected, *actual))
            }
            _ => None,
        }
    }

    /// Extracts the terminal [`AuthRevokedReason`] if the server revoked authentication.
    pub fn auth_revoked_reason(&self) -> Option<&AuthRevokedReason> {
        match self {
            Self::Realtime(RealtimeError::AuthRevoked(reason)) => Some(reason),
            _ => None,
        }
    }
}
