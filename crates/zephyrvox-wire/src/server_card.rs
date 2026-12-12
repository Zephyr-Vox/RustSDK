use std::{
    fmt,
    hash::{Hash, Hasher},
    net::IpAddr,
    str::FromStr,
};

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use subtle::ConstantTimeEq;
use thiserror::Error;
use url::{Url, form_urlencoded::Serializer as QuerySerializer};
use zephyrvox_types::ControlConnectionId;

use crate::{API_PREFIX, PROTOCOL_VERSION};

/// The two server-card transport schemes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransportScheme {
    /// Plain HTTP and WebSocket (`zephyrvox://`).
    Plain,
    /// TLS-protected HTTP and WebSocket with mandatory SPKI pinning (`zephyrvoxs://`).
    Tls,
}

impl TransportScheme {
    /// Returns the canonical server-card URL scheme.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Plain => "zephyrvox",
            Self::Tls => "zephyrvoxs",
        }
    }

    /// Reports whether this scheme requires TLS SPKI pinning.
    pub const fn is_tls(self) -> bool {
        matches!(self, Self::Tls)
    }
}

/// A 32-byte SPKI SHA-256 fingerprint compared in constant time.
#[derive(Debug, Clone, Copy)]
pub struct Fingerprint([u8; 32]);

impl Fingerprint {
    /// Wraps raw SHA-256 bytes.
    pub const fn from_bytes(value: [u8; 32]) -> Self {
        Self(value)
    }

    /// Returns the raw 32-byte digest.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Leniently parses a human-pasted SHA-256 fingerprint.
    ///
    /// Accepts optional leading `sha256:` / `SHA256:` prefix, uppercase or
    /// lowercase hex digits, and `:`, `-`, or whitespace separators.
    pub fn parse(input: &str) -> Result<Self, ServerCardError> {
        let trimmed = input.trim();
        let body = trimmed
            .strip_prefix("sha256:")
            .or_else(|| trimmed.strip_prefix("SHA256:"))
            .or_else(|| trimmed.strip_prefix("Sha256:"))
            .unwrap_or(trimmed);

        let mut cleaned = String::with_capacity(64);
        for ch in body.chars() {
            if matches!(ch, ':' | '-' | ' ' | '\t' | '\r' | '\n') {
                continue;
            }
            if !ch.is_ascii_hexdigit() {
                return Err(ServerCardError::InvalidFingerprint {
                    value: input.to_owned(),
                });
            }
            cleaned.push(ch.to_ascii_lowercase());
        }
        Self::parse_canonical(&cleaned).map_err(|_| ServerCardError::InvalidFingerprint {
            value: input.to_owned(),
        })
    }

    /// Strictly parses exactly 64 lowercase hexadecimal characters.
    pub fn parse_canonical(value: &str) -> Result<Self, ServerCardError> {
        if value.len() != 64 {
            return Err(ServerCardError::InvalidFingerprint {
                value: value.to_owned(),
            });
        }
        let mut output = [0_u8; 32];
        for (index, pair) in value.as_bytes().chunks_exact(2).enumerate() {
            let high =
                lower_hex_value(pair[0]).ok_or_else(|| ServerCardError::InvalidFingerprint {
                    value: value.to_owned(),
                })?;
            let low =
                lower_hex_value(pair[1]).ok_or_else(|| ServerCardError::InvalidFingerprint {
                    value: value.to_owned(),
                })?;
            output[index] = (high << 4) | low;
        }
        Ok(Self(output))
    }

    /// Returns canonical 64-character lowercase hexadecimal text.
    pub fn to_hex(self) -> String {
        let mut out = String::with_capacity(64);
        for byte in self.0 {
            out.push(hex_digit(byte >> 4));
            out.push(hex_digit(byte & 0x0f));
        }
        out
    }

    /// Compares two fingerprints in constant time.
    pub fn ct_eq(&self, other: &Self) -> bool {
        bool::from(self.0.ct_eq(&other.0))
    }
}

impl PartialEq for Fingerprint {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other)
    }
}

impl Eq for Fingerprint {}

impl Hash for Fingerprint {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.hash(state);
    }
}

impl fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl FromStr for Fingerprint {
    type Err = ServerCardError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for Fingerprint {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for Fingerprint {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(de::Error::custom)
    }
}

fn lower_hex_value(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        _ => None,
    }
}

fn hex_digit(value: u8) -> char {
    b"0123456789abcdef"[value as usize] as char
}

/// A parsed and validated CommunityServer connection card.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct ServerCard {
    scheme: TransportScheme,
    host: String,
    port: u16,
    fingerprint: Option<Fingerprint>,
    invite: Option<String>,
    protocol_version: u8,
}

impl fmt::Debug for ServerCard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerCard")
            .field("scheme", &self.scheme)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("fingerprint", &self.fingerprint)
            .field("invite", &self.invite.as_ref().map(|_| "<redacted>"))
            .field("protocol_version", &self.protocol_version)
            .finish()
    }
}

impl ServerCard {
    /// Constructs a validated Protocol v1 server card.
    pub fn new(
        host: impl Into<String>,
        port: u16,
        scheme: TransportScheme,
        fingerprint: Option<Fingerprint>,
        invite: Option<String>,
    ) -> Result<Self, ServerCardError> {
        let host = normalize_host(host.into())?;
        if port == 0 {
            return Err(ServerCardError::InvalidPort);
        }
        if scheme.is_tls() && fingerprint.is_none() {
            return Err(ServerCardError::MissingFingerprint);
        }
        if !scheme.is_tls() && fingerprint.is_some() {
            return Err(ServerCardError::UnexpectedFingerprint);
        }
        let invite = invite.and_then(|code| {
            let trimmed = code.trim().to_owned();
            (!trimmed.is_empty()).then_some(trimmed)
        });
        Ok(Self {
            scheme,
            host,
            port,
            fingerprint,
            invite,
            protocol_version: PROTOCOL_VERSION,
        })
    }

    /// Parses a `zephyrvox://` or `zephyrvoxs://` server-card URL.
    ///
    /// Query parameters may appear in any order, unknown future parameters are
    /// ignored for forward compatibility, and `fp` accepts lenient formatting.
    pub fn parse(value: &str) -> Result<Self, ServerCardError> {
        let url = Url::parse(value.trim())
            .map_err(|error| ServerCardError::InvalidUrl(error.to_string()))?;
        let scheme = match url.scheme() {
            "zephyrvox" => TransportScheme::Plain,
            "zephyrvoxs" => TransportScheme::Tls,
            other => return Err(ServerCardError::UnsupportedScheme(other.to_owned())),
        };
        if !url.username().is_empty() || url.password().is_some() {
            return Err(ServerCardError::InvalidUrl(
                "server cards must not contain user information".to_owned(),
            ));
        }
        if url.fragment().is_some() {
            return Err(ServerCardError::InvalidUrl(
                "server cards must not contain a fragment".to_owned(),
            ));
        }
        if !url.path().is_empty() && url.path() != "/" {
            return Err(ServerCardError::InvalidUrl(
                "server cards must not contain a path".to_owned(),
            ));
        }
        let port = url.port().ok_or(ServerCardError::MissingPort)?;
        let host = url
            .host_str()
            .ok_or_else(|| ServerCardError::InvalidHost(String::new()))?;

        let mut version = None;
        let mut fingerprint = None;
        let mut invite = None;
        for (key, val) in url.query_pairs() {
            match key.as_ref() {
                "v" => {
                    if version.is_some() {
                        return Err(ServerCardError::DuplicateQuery("v".to_owned()));
                    }
                    version = Some(
                        val.parse::<u8>()
                            .map_err(|_| ServerCardError::InvalidVersion(val.into_owned()))?,
                    );
                }
                "fp" => {
                    if fingerprint.is_some() {
                        return Err(ServerCardError::DuplicateQuery("fp".to_owned()));
                    }
                    fingerprint = Some(Fingerprint::parse(&val)?);
                }
                "invite" => {
                    if invite.is_some() {
                        return Err(ServerCardError::DuplicateQuery("invite".to_owned()));
                    }
                    invite = Some(val.into_owned());
                }
                // Forward-compatible: ignore unknown query parameters.
                _ => {}
            }
        }

        let version = version.ok_or(ServerCardError::MissingVersion)?;
        if version != PROTOCOL_VERSION {
            return Err(ServerCardError::UnsupportedVersion(version));
        }
        Self::new(host, port, scheme, fingerprint, invite)
    }

    /// Returns a cloned card with a replaced SPKI fingerprint (switching scheme to TLS).
    pub fn with_fingerprint(&self, fingerprint: Fingerprint) -> Self {
        let mut next = self.clone();
        next.scheme = TransportScheme::Tls;
        next.fingerprint = Some(fingerprint);
        next
    }

    /// Returns a cloned card with the given optional invite code.
    pub fn with_invite(&self, invite: Option<String>) -> Self {
        let mut next = self.clone();
        next.invite = invite.and_then(|code| {
            let trimmed = code.trim().to_owned();
            (!trimmed.is_empty()).then_some(trimmed)
        });
        next
    }

    /// Returns a cloned card with any invite code stripped.
    pub fn without_invite(&self) -> Self {
        self.with_invite(None)
    }

    /// Returns the transport scheme.
    pub const fn scheme(&self) -> TransportScheme {
        self.scheme
    }

    /// Returns the normalized host without IPv6 brackets.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Returns the explicit port.
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// Returns the pinned SPKI fingerprint when using TLS.
    pub const fn fingerprint(&self) -> Option<Fingerprint> {
        self.fingerprint
    }

    /// Returns the optional invite code.
    pub fn invite(&self) -> Option<&str> {
        self.invite.as_deref()
    }

    /// Returns the protocol version carried by this card.
    pub const fn protocol_version(&self) -> u8 {
        self.protocol_version
    }

    /// Renders the card in canonical URL form with deterministic query order (`v`, `fp`, `invite`).
    pub fn render(&self) -> String {
        let host = self.formatted_host();
        let mut query = QuerySerializer::new(String::new());
        query.append_pair("v", &self.protocol_version.to_string());
        if let Some(fp) = self.fingerprint {
            query.append_pair("fp", &fp.to_hex());
        }
        if let Some(invite) = &self.invite {
            query.append_pair("invite", invite);
        }
        format!(
            "{}://{}:{}?{}",
            self.scheme.as_str(),
            host,
            self.port,
            query.finish()
        )
    }

    /// Returns the HTTP(S) base URL (`http(s)://<host>:<port>`) with no trailing slash.
    pub fn http_origin(&self) -> String {
        let proto = if self.scheme.is_tls() {
            "https"
        } else {
            "http"
        };
        format!("{proto}://{}:{}", self.formatted_host(), self.port)
    }

    /// Builds a full HTTP(S) URL for a path relative to `/api/v1` (or an absolute path starting with `/`).
    pub fn http_url(&self, path: &str) -> Result<Url, ServerCardError> {
        let full = if path.starts_with('/') {
            format!("{}{}", self.http_origin(), path)
        } else {
            format!("{}{API_PREFIX}/{path}", self.http_origin())
        };
        Url::parse(&full).map_err(|error| ServerCardError::InvalidUrl(error.to_string()))
    }

    /// Builds the WebSocket upgrade URL (`ws(s)://<host>:<port><ws_path>[?replaces=...]`).
    pub fn ws_url(
        &self,
        ws_path: &str,
        replaces: Option<ControlConnectionId>,
    ) -> Result<Url, ServerCardError> {
        let proto = if self.scheme.is_tls() { "wss" } else { "ws" };
        let path = if ws_path.starts_with('/') {
            ws_path.to_owned()
        } else {
            format!("/{ws_path}")
        };
        let mut url = Url::parse(&format!("{proto}://{}:{}{path}", self.formatted_host(), self.port))
            .map_err(|error| ServerCardError::InvalidUrl(error.to_string()))?;
        if let Some(old_id) = replaces {
            url.query_pairs_mut().append_pair("replaces", &old_id.to_hex());
        }
        Ok(url)
    }

    fn formatted_host(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        }
    }
}

impl fmt::Display for ServerCard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.render())
    }
}

impl FromStr for ServerCard {
    type Err = ServerCardError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for ServerCard {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.render())
    }
}

impl<'de> Deserialize<'de> for ServerCard {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(de::Error::custom)
    }
}

fn normalize_host(host: String) -> Result<String, ServerCardError> {
    let host = host.trim();
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    if host.is_empty() || host.len() > 253 || host.chars().any(char::is_whitespace) {
        return Err(ServerCardError::InvalidHost(host.to_owned()));
    }
    if let Ok(address) = IpAddr::from_str(host) {
        return Ok(address.to_string());
    }
    if host.contains(':') || host.contains('/') || host.contains('\\') {
        return Err(ServerCardError::InvalidHost(host.to_owned()));
    }
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || label
                .bytes()
                .any(|b| !(b.is_ascii_alphanumeric() || b == b'-'))
        {
            return Err(ServerCardError::InvalidHost(host.to_owned()));
        }
    }
    Ok(host.to_ascii_lowercase())
}

/// Errors raised when parsing or validating a [`ServerCard`] or [`Fingerprint`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ServerCardError {
    /// URL parser rejected the input or forbidden components were present.
    #[error("invalid server card URL: {0}")]
    InvalidUrl(String),
    /// Scheme was neither `zephyrvox` nor `zephyrvoxs`.
    #[error("unsupported server card scheme: {0}")]
    UnsupportedScheme(String),
    /// Explicit port was omitted.
    #[error("server card must specify an explicit port")]
    MissingPort,
    /// Hostname or IP was invalid.
    #[error("invalid server card host: {0}")]
    InvalidHost(String),
    /// Protocol version query parameter `v` was omitted.
    #[error("server card must specify protocol version parameter `v`")]
    MissingVersion,
    /// Protocol version parameter could not be parsed.
    #[error("invalid protocol version: {0}")]
    InvalidVersion(String),
    /// Protocol version is not supported by this SDK.
    #[error("unsupported protocol version: {0}")]
    UnsupportedVersion(u8),
    /// Duplicate query parameter appeared.
    #[error("duplicate server card query parameter: {0}")]
    DuplicateQuery(String),
    /// `zephyrvoxs://` card omitted the mandatory `fp` SPKI pin.
    #[error("TLS server cards require an SPKI fingerprint (`fp`)")]
    MissingFingerprint,
    /// `zephyrvox://` plaintext card unexpectedly carried an SPKI pin.
    #[error("plain server cards must not carry an SPKI fingerprint")]
    UnexpectedFingerprint,
    /// Fingerprint text did not decode to 32 SHA-256 bytes.
    #[error("invalid SPKI fingerprint: {value}")]
    InvalidFingerprint {
        /// Original caller input.
        value: String,
    },
    /// Port number was zero.
    #[error("server card port must be non-zero")]
    InvalidPort,
}
