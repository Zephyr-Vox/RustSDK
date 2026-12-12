use std::{fmt, time::Duration};

use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Errors raised when constructing secret token wrappers.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TokenError {
    /// A token or secret string was empty.
    #[error("token must not be empty")]
    EmptyToken,
    /// Access token lifetime must be strictly positive.
    #[error("token lifetime must be positive")]
    InvalidLifetime,
}

/// A heap string that zeroes its memory on drop and redacts its [`Debug`] output.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct SecretString(String);

impl SecretString {
    /// Wraps a secret string.
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Exposes the raw secret string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Reports whether the secret string is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted-secret>")
    }
}

/// A non-empty bearer access token with zeroize-on-drop and redacted [`Debug`].
#[derive(Clone, PartialEq, Eq, Hash, Zeroize, ZeroizeOnDrop)]
pub struct AccessToken(String);

impl AccessToken {
    /// Creates a validated non-empty access token.
    pub fn new(value: impl Into<String>) -> Result<Self, TokenError> {
        let value = value.into();
        if value.is_empty() {
            return Err(TokenError::EmptyToken);
        }
        Ok(Self(value))
    }

    /// Returns the raw JWT string for `Authorization` headers or WS `auth.update`.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for AccessToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted-access-token>")
    }
}

/// A non-empty refresh token with zeroize-on-drop and redacted [`Debug`].
#[derive(Clone, PartialEq, Eq, Hash, Zeroize, ZeroizeOnDrop)]
pub struct RefreshToken(String);

impl RefreshToken {
    /// Creates a validated non-empty refresh token.
    pub fn new(value: impl Into<String>) -> Result<Self, TokenError> {
        let value = value.into();
        if value.is_empty() {
            return Err(TokenError::EmptyToken);
        }
        Ok(Self(value))
    }

    /// Returns the raw refresh token string for persistence or `/auth/refresh`.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for RefreshToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted-refresh-token>")
    }
}

/// A complete rotated access/refresh token pair issued by login or refresh.
#[derive(Clone, PartialEq, Eq)]
pub struct TokenPair {
    access_token: AccessToken,
    refresh_token: RefreshToken,
    access_expires_in: Duration,
    access_expires_at: i64,
    server_time: i64,
}

impl TokenPair {
    /// Constructs a validated token pair with relative and absolute server timestamps.
    pub fn new(
        access_token: AccessToken,
        refresh_token: RefreshToken,
        access_expires_in: Duration,
        access_expires_at: i64,
        server_time: i64,
    ) -> Result<Self, TokenError> {
        if access_expires_in.is_zero() {
            return Err(TokenError::InvalidLifetime);
        }
        Ok(Self {
            access_token,
            refresh_token,
            access_expires_in,
            access_expires_at,
            server_time,
        })
    }

    /// Constructs a token pair from Protocol v1 millisecond wire fields.
    pub fn from_wire(
        access_token: impl Into<String>,
        refresh_token: impl Into<String>,
        access_expires_in_ms: i64,
        access_expires_at: i64,
        server_time: i64,
    ) -> Result<Self, TokenError> {
        if access_expires_in_ms <= 0 {
            return Err(TokenError::InvalidLifetime);
        }
        Self::new(
            AccessToken::new(access_token)?,
            RefreshToken::new(refresh_token)?,
            Duration::from_millis(access_expires_in_ms as u64),
            access_expires_at,
            server_time,
        )
    }

    /// Returns the current access token.
    pub fn access_token(&self) -> &AccessToken {
        &self.access_token
    }

    /// Returns the current refresh token.
    pub fn refresh_token(&self) -> &RefreshToken {
        &self.refresh_token
    }

    /// Returns the relative server-computed access token TTL for monotonic timers.
    pub fn access_expires_in(&self) -> Duration {
        self.access_expires_in
    }

    /// Returns the Unix millisecond expiry timestamp reported by the server.
    pub fn access_expires_at(&self) -> i64 {
        self.access_expires_at
    }

    /// Returns the server's Unix millisecond clock at issuance time.
    pub fn server_time(&self) -> i64 {
        self.server_time
    }
}

impl fmt::Debug for TokenPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenPair")
            .field("access_token", &self.access_token)
            .field("refresh_token", &self.refresh_token)
            .field("access_expires_in", &self.access_expires_in)
            .field("access_expires_at", &self.access_expires_at)
            .field("server_time", &self.server_time)
            .finish()
    }
}
