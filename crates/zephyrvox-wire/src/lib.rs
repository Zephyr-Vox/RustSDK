//! Wire-format primitives shared across ZephyrVox HTTP, WebSocket, and UDP crates.
//!
//! Includes [`ServerCard`] and lenient [`Fingerprint`] parsing, Protocol v1
//! HTTP envelopes and pagination, custom HTTP header parsing, WebSocket close
//! code classification, UDP ZVX1 framing constants, and the shared TLS SPKI
//! pin verifier ([`tls`]).

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod constants;
mod envelope;
mod headers;
mod server_card;
#[cfg(feature = "tls")]
pub mod tls;

pub use constants::{
    API_PREFIX, PROTOCOL_VERSION, UDP_AEAD_TAG_SIZE, UDP_C2S_MEDIA_HEADER_SIZE,
    UDP_CONTROL_HEADER_SIZE, UDP_MAGIC, UDP_MAX_PACKET_SIZE, UDP_OUTER_HEADER_SIZE,
    UDP_PATH_TOKEN_SIZE, UDP_PING_PAYLOAD_SIZE, UDP_PROTOCOL_VERSION, UDP_REPLAY_WINDOW,
    UDP_S2C_MEDIA_HEADER_SIZE, UdpControlOp, WsCloseCode,
};
pub use envelope::{EnvelopeError, Page, decode_envelope};
pub use headers::{
    HEADER_COMMAND_ID, HEADER_ETAG, HEADER_IDEMPOTENCY_KEY, HEADER_IF_MATCH, HEADER_RETRY_AFTER,
    HEADER_STATE_CURSOR, HEADER_STATE_EPOCH, HEADER_STATE_GEID, HEADER_SYNC_REQUIRED, ResponseMeta,
    parse_retry_after,
};
pub use server_card::{Fingerprint, ServerCard, ServerCardError, TransportScheme};
