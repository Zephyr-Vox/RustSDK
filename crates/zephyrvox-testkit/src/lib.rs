//! Deterministic Protocol v1 test harnesses for ZephyrVox SDK and GUI hosts.
//!
//! Provides in-process mock HTTP, WebSocket, and loopback UDP ZVX1 peers along
//! with valid Protocol v1 fixture builders so downstream clients (such as GPUI
//! desktop apps) can test full lifecycles without external servers.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod fixtures;
mod http;
mod realtime;
mod udp;

pub use http::MockHttpTransport;
pub use realtime::{MockWsConnector, MockWsHandle};
pub use udp::MockUdpVoicePeer;
