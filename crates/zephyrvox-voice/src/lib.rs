//! ZVX1 Protocol v1 UDP voice transport for ZephyrVox.
//!
//! Provides zero-allocation packet encoding/decoding, HKDF-derived AES-256-GCM
//! encryption, deterministic two-way path confirmation (`PING` ->
//! `PATH_CHALLENGE` -> `PATH_RESPONSE` -> `PATH_CONFIRMED`), seamless
//! in-worker socket migration preserving strictly monotonic nonces, and
//! debounced low-frequency [`zephyrvox_types::ActiveVoiceStreams`] projections
//! for native GUI rendering.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod codec;
mod config;
mod crypto;
mod error;
mod replay;
mod session;
mod worker;

pub use codec::{DecodedS2C, PacketCodec};
#[cfg(any(test, feature = "test-helpers"))]
pub use codec::DecodedC2S;
pub use config::VoiceSessionConfig;
pub use crypto::{SessionKey, nonce_for};
pub use error::{PacketError, VoiceError};
pub use session::VoiceSession;
