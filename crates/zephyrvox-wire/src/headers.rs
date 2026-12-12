use std::time::Duration;

use zephyrvox_types::{CommandId, Cursor, Etag, Geid, StreamEpoch};

/// Client-generated idempotency key header for state-mutating HTTP requests and refresh.
pub const HEADER_IDEMPOTENCY_KEY: &str = "Idempotency-Key";
/// Server-assigned sequenced command ID header.
pub const HEADER_COMMAND_ID: &str = "X-Zephyr-Command-ID";
/// Server-issued state cursor header after a sequenced mutation.
pub const HEADER_STATE_CURSOR: &str = "X-Zephyr-State-Cursor";
/// Server-issued stream epoch header after a sequenced mutation.
pub const HEADER_STATE_EPOCH: &str = "X-Zephyr-State-Epoch";
/// Server-issued GEID header after a sequenced mutation.
pub const HEADER_STATE_GEID: &str = "X-Zephyr-State-GEID";
/// Marker header indicating a durable replay crossed a server restart epoch.
pub const HEADER_SYNC_REQUIRED: &str = "X-Zephyr-Sync-Required";
/// Standard HTTP strong entity tag header.
pub const HEADER_ETAG: &str = "ETag";
/// Standard HTTP optimistic concurrency precondition header.
pub const HEADER_IF_MATCH: &str = "If-Match";
/// Standard HTTP retry delay header returned on 429 and 503 responses.
pub const HEADER_RETRY_AFTER: &str = "Retry-After";

/// Parsed Protocol v1 metadata headers extracted from one HTTP response.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResponseMeta {
    /// Strong entity tag returned in `ETag`.
    pub etag: Option<Etag>,
    /// Sequenced command ID returned in `X-Zephyr-Command-ID`.
    pub command_id: Option<CommandId>,
    /// Updated state cursor returned in `X-Zephyr-State-Cursor`.
    pub state_cursor: Option<Cursor>,
    /// Updated stream epoch returned in `X-Zephyr-State-Epoch`.
    pub state_epoch: Option<StreamEpoch>,
    /// Updated GEID returned in `X-Zephyr-State-GEID`.
    pub state_geid: Option<Geid>,
    /// Whether `X-Zephyr-Sync-Required: true` was set on a cross-epoch replay.
    pub sync_required: bool,
    /// Optional retry delay from `Retry-After`.
    pub retry_after: Option<Duration>,
}

impl ResponseMeta {
    /// Extracts typed Protocol v1 headers from an iterator of `(name, value)` pairs.
    pub fn from_headers<'a, I>(headers: I) -> Self
    where
        I: IntoIterator<Item = (&'a str, &'a str)>,
    {
        let mut meta = Self::default();
        for (name, value) in headers {
            let value = value.trim();
            if value.is_empty() {
                continue;
            }
            if name.eq_ignore_ascii_case(HEADER_ETAG) {
                if let Ok(etag) = Etag::new(value) {
                    meta.etag = Some(etag);
                }
            } else if name.eq_ignore_ascii_case(HEADER_COMMAND_ID) {
                if let Ok(cmd) = value.parse() {
                    meta.command_id = Some(cmd);
                }
            } else if name.eq_ignore_ascii_case(HEADER_STATE_CURSOR) {
                if let Ok(cursor) = Cursor::new(value) {
                    meta.state_cursor = Some(cursor);
                }
            } else if name.eq_ignore_ascii_case(HEADER_STATE_EPOCH) {
                if let Ok(epoch) = StreamEpoch::parse_hex(value) {
                    meta.state_epoch = Some(epoch);
                }
            } else if name.eq_ignore_ascii_case(HEADER_STATE_GEID) {
                if let Ok(geid) = value.parse() {
                    meta.state_geid = Some(geid);
                }
            } else if name.eq_ignore_ascii_case(HEADER_SYNC_REQUIRED) {
                meta.sync_required = value.eq_ignore_ascii_case("true");
            } else if name.eq_ignore_ascii_case(HEADER_RETRY_AFTER) {
                if let Some(delay) = parse_retry_after(value) {
                    meta.retry_after = Some(delay);
                }
            }
        }
        meta
    }
}

/// Parses an integer-seconds `Retry-After` header value into a [`Duration`].
pub fn parse_retry_after(value: &str) -> Option<Duration> {
    value
        .trim()
        .parse::<u64>()
        .ok()
        .map(Duration::from_secs)
}
