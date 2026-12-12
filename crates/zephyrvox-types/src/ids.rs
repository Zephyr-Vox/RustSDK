use std::{fmt, str::FromStr};

use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{self, Visitor},
};
use thiserror::Error;

const MAX_SNOWFLAKE: u64 = i64::MAX as u64;
const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

/// Errors raised when constructing or parsing validated protocol identifiers.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum IdError {
    /// Positive 63-bit IDs must not be zero.
    #[error("identifier must be positive")]
    ZeroSnowflake,
    /// Positive 63-bit IDs must not be negative.
    #[error("identifier must not be negative")]
    NegativeSnowflake,
    /// Positive 63-bit IDs must fit within signed 64-bit integer range.
    #[error("identifier {0} exceeds signed 63-bit range")]
    SnowflakeOutOfRange(u64),
    /// A decimal string identifier could not be parsed.
    #[error("invalid decimal identifier: {0}")]
    InvalidDecimal(String),
    /// A fixed-length hex identifier had an unexpected length.
    #[error("expected {expected} lowercase hex characters, got {actual}")]
    InvalidHexLength {
        /// Expected character count.
        expected: usize,
        /// Observed character count.
        actual: usize,
    },
    /// A fixed-length hex identifier contained a non-lowercase-hex byte.
    #[error("invalid lowercase hex character at byte offset {index}")]
    InvalidHexCharacter {
        /// Zero-based byte offset.
        index: usize,
    },
    /// Fixed 128-bit identifiers must not be all zeros.
    #[error("128-bit identifier must not be all zeros")]
    ZeroIdentifier,
    /// Opaque state cursors must be non-empty.
    #[error("cursor must not be empty")]
    EmptyCursor,
    /// Opaque state cursors must stay within the v1 length cap.
    #[error("cursor length {actual} exceeds maximum {max}")]
    CursorTooLong {
        /// Maximum allowed byte length.
        max: usize,
        /// Observed byte length.
        actual: usize,
    },
    /// Opaque state cursors use unpadded base64url characters only.
    #[error("invalid cursor character at byte offset {index}")]
    InvalidCursorCharacter {
        /// Zero-based byte offset.
        index: usize,
    },
    /// Strong ETags must be non-empty.
    #[error("ETag must not be empty")]
    EmptyEtag,
    /// Role keys must be non-empty ASCII identifiers.
    #[error("invalid role key: {0}")]
    InvalidRoleKey(String),
}

// ---------------------------------------------------------------------------
// Positive 63-bit decimal-string IDs (Snowflake, CommandId)
// ---------------------------------------------------------------------------

macro_rules! positive_63bit_id {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(u64);

        impl $name {
            /// Creates a validated positive 63-bit identifier.
            pub const fn new(value: u64) -> Result<Self, IdError> {
                if value == 0 {
                    return Err(IdError::ZeroSnowflake);
                }
                if value > MAX_SNOWFLAKE {
                    return Err(IdError::SnowflakeOutOfRange(value));
                }
                Ok(Self(value))
            }

            /// Returns the underlying integer value.
            pub const fn get(self) -> u64 {
                self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.0.fmt(f)
            }
        }

        impl FromStr for $name {
            type Err = IdError;

            fn from_str(value: &str) -> Result<Self, Self::Err> {
                let number = value.parse::<u64>().map_err(|_| {
                    if value.parse::<i64>().is_ok_and(|n| n < 0) {
                        IdError::NegativeSnowflake
                    } else {
                        IdError::InvalidDecimal(value.to_owned())
                    }
                })?;
                Self::new(number)
            }
        }

        impl TryFrom<u64> for $name {
            type Error = IdError;

            fn try_from(value: u64) -> Result<Self, Self::Error> {
                Self::new(value)
            }
        }

        impl TryFrom<i64> for $name {
            type Error = IdError;

            fn try_from(value: i64) -> Result<Self, Self::Error> {
                if value < 0 {
                    return Err(IdError::NegativeSnowflake);
                }
                Self::new(value as u64)
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(&self.0.to_string())
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                struct IdVisitor;
                impl<'de> Visitor<'de> for IdVisitor {
                    type Value = $name;

                    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                        f.write_str("a positive 63-bit decimal string identifier")
                    }

                    fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                        v.parse().map_err(E::custom)
                    }

                    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                        $name::new(v).map_err(E::custom)
                    }

                    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
                        $name::try_from(v).map_err(E::custom)
                    }
                }
                deserializer.deserialize_any(IdVisitor)
            }
        }
    };
}

positive_63bit_id!(
    /// A positive 63-bit Snowflake identifier encoded as a JSON decimal string.
    Snowflake
);

positive_63bit_id!(
    /// A positive 63-bit sequenced command identifier (`X-Zephyr-Command-ID` / `causation_id`).
    CommandId
);

// ---------------------------------------------------------------------------
// Non-negative 64-bit decimal-string counters / versions
// ---------------------------------------------------------------------------

macro_rules! u64_decimal_id {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
        pub struct $name(u64);

        impl $name {
            /// Creates a counter value from its integer representation.
            pub const fn new(value: u64) -> Self {
                Self(value)
            }

            /// Returns the underlying integer value.
            pub const fn get(self) -> u64 {
                self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.0.fmt(f)
            }
        }

        impl From<u64> for $name {
            fn from(value: u64) -> Self {
                Self(value)
            }
        }

        impl FromStr for $name {
            type Err = IdError;

            fn from_str(value: &str) -> Result<Self, Self::Err> {
                value
                    .parse::<u64>()
                    .map(Self)
                    .map_err(|_| IdError::InvalidDecimal(value.to_owned()))
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(&self.0.to_string())
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                struct CounterVisitor;
                impl<'de> Visitor<'de> for CounterVisitor {
                    type Value = $name;

                    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                        f.write_str("a non-negative 64-bit decimal string")
                    }

                    fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                        v.parse().map_err(E::custom)
                    }

                    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                        Ok($name(v))
                    }

                    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
                        if v < 0 {
                            return Err(E::custom("negative counter value is not accepted"));
                        }
                        Ok($name(v as u64))
                    }
                }
                deserializer.deserialize_any(CounterVisitor)
            }
        }
    };
}

u64_decimal_id!(
    /// A globally ordered state event identifier (GEID).
    Geid
);
u64_decimal_id!(
    /// A monotonically increasing server state projection version number.
    StateVersion
);
u64_decimal_id!(
    /// A monotonically increasing per-entity version number.
    EntityVersion
);
u64_decimal_id!(
    /// A per-user voice authority generation counter.
    VoiceAuthorityGeneration
);
u64_decimal_id!(
    /// A server-wide moderation invalidation epoch counter.
    ModerationEpoch
);

// ---------------------------------------------------------------------------
// 128-bit lowercase hex identifiers
// ---------------------------------------------------------------------------

fn decode_hex_16(value: &str) -> Result<[u8; 16], IdError> {
    if value.len() != 32 {
        return Err(IdError::InvalidHexLength {
            expected: 32,
            actual: value.len(),
        });
    }
    let mut output = [0_u8; 16];
    for (index, pair) in value.as_bytes().chunks_exact(2).enumerate() {
        let high = lower_hex_nibble(pair[0]).ok_or(IdError::InvalidHexCharacter {
            index: index * 2,
        })?;
        let low = lower_hex_nibble(pair[1]).ok_or(IdError::InvalidHexCharacter {
            index: index * 2 + 1,
        })?;
        output[index] = (high << 4) | low;
    }
    Ok(output)
}

fn lower_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

fn encode_hex_16(bytes: &[u8; 16]) -> String {
    let mut out = String::with_capacity(32);
    for byte in bytes {
        out.push(HEX_DIGITS[(byte >> 4) as usize] as char);
        out.push(HEX_DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

macro_rules! fixed_hex_128_id {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name([u8; 16]);

        impl $name {
            /// Creates a validated non-zero 128-bit identifier.
            pub fn from_bytes(bytes: [u8; 16]) -> Result<Self, IdError> {
                if bytes == [0_u8; 16] {
                    return Err(IdError::ZeroIdentifier);
                }
                Ok(Self(bytes))
            }

            /// Returns the raw 16 bytes.
            pub const fn as_bytes(&self) -> &[u8; 16] {
                &self.0
            }

            /// Returns canonical 32-character lowercase hex.
            pub fn to_hex(self) -> String {
                encode_hex_16(&self.0)
            }

            /// Parses 32 lowercase hex characters.
            pub fn parse_hex(value: &str) -> Result<Self, IdError> {
                Self::from_bytes(decode_hex_16(value)?)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.to_hex())
            }
        }

        impl FromStr for $name {
            type Err = IdError;

            fn from_str(value: &str) -> Result<Self, Self::Err> {
                Self::parse_hex(value)
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(&self.to_hex())
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let value = String::deserialize(deserializer)?;
                Self::parse_hex(&value).map_err(de::Error::custom)
            }
        }
    };
}

fixed_hex_128_id!(
    /// A 128-bit UDP voice session identifier.
    SessionId
);
fixed_hex_128_id!(
    /// A 128-bit WebSocket control connection identifier.
    ControlConnectionId
);
fixed_hex_128_id!(
    /// A 128-bit server process stream epoch identifier.
    StreamEpoch
);

/// Alias for [`SessionId`] used across voice signaling and media APIs.
pub type VoiceSessionId = SessionId;

// ---------------------------------------------------------------------------
// Opaque strings (Cursor, Etag, RoleKey) & StreamTypeId & Checkpoint
// ---------------------------------------------------------------------------

/// An authenticated opaque state synchronization cursor.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Cursor(String);

impl Cursor {
    /// Maximum wire byte length accepted by Protocol v1.
    pub const MAX_LENGTH: usize = 256;

    /// Validates the outer base64url grammar and length of a cursor token.
    pub fn new(value: impl Into<String>) -> Result<Self, IdError> {
        let value = value.into();
        if value.is_empty() {
            return Err(IdError::EmptyCursor);
        }
        if value.len() > Self::MAX_LENGTH {
            return Err(IdError::CursorTooLong {
                max: Self::MAX_LENGTH,
                actual: value.len(),
            });
        }
        for (index, byte) in value.bytes().enumerate() {
            if !matches!(byte, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_') {
                return Err(IdError::InvalidCursorCharacter { index });
            }
        }
        Ok(Self(value))
    }

    /// Returns the opaque cursor string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for Cursor {
    type Err = IdError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::new(value)
    }
}

impl fmt::Display for Cursor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for Cursor {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Cursor {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        Self::new(value).map_err(de::Error::custom)
    }
}

/// An opaque entity tag used for HTTP optimistic concurrency (`If-Match`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Etag(String);

impl Etag {
    /// Wraps a non-empty server-issued ETag string without interpreting it.
    pub fn new(value: impl Into<String>) -> Result<Self, IdError> {
        let value = value.into();
        if value.is_empty() {
            return Err(IdError::EmptyEtag);
        }
        Ok(Self(value))
    }

    /// Returns the exact ETag string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for Etag {
    type Err = IdError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::new(value)
    }
}

impl fmt::Display for Etag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for Etag {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Etag {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        Self::new(value).map_err(de::Error::custom)
    }
}

/// A validated RBAC role key (e.g. `"owner"`, `"admin"`, `"member"`, or custom).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RoleKey(String);

impl RoleKey {
    /// Creates a validated non-empty role key.
    pub fn new(value: impl Into<String>) -> Result<Self, IdError> {
        let value = value.into();
        if value.is_empty()
            || value.len() > 64
            || value
                .bytes()
                .any(|b| !(b.is_ascii_alphanumeric() || b == b'_' || b == b'-'))
        {
            return Err(IdError::InvalidRoleKey(value));
        }
        Ok(Self(value))
    }

    /// Returns the role key text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for RoleKey {
    type Err = IdError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::new(value)
    }
}

impl fmt::Display for RoleKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for RoleKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for RoleKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        Self::new(value).map_err(de::Error::custom)
    }
}

/// A numeric ZVX1 voice stream type (`0` is reserved for control packets).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct StreamTypeId(u8);

impl StreamTypeId {
    /// Reserved control stream type (`0`).
    pub const CONTROL: Self = Self(0);
    /// Standard microphone audio stream (`1`).
    pub const MIC: Self = Self(1);
    /// Desktop / screen-share audio stream (`2`).
    pub const DESKTOP_AUDIO: Self = Self(2);

    /// Creates a stream type from its wire byte.
    pub const fn new(value: u8) -> Self {
        Self(value)
    }

    /// Returns the wire byte value.
    pub const fn get(self) -> u8 {
        self.0
    }

    /// Reports whether this is the reserved control stream (`0`).
    pub const fn is_control(self) -> bool {
        self.0 == 0
    }
}

/// A state stream checkpoint pairing one server epoch with its applied GEID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checkpoint {
    /// Process stream epoch.
    pub stream_epoch: StreamEpoch,
    /// Highest applied GEID in that epoch.
    pub geid: Geid,
}
