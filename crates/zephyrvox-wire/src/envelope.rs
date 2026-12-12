use std::{collections::BTreeMap, time::Duration};

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use thiserror::Error;
use zephyrvox_types::{ErrorCode, ProtocolError};

/// Standard Protocol v1 paginated list payload shared by every list endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Page<T> {
    /// Items on the current page.
    pub items: Vec<T>,
    /// Total matching items across all pages.
    pub total: u64,
    /// Requested page size limit.
    pub limit: u64,
    /// Requested page offset.
    pub offset: u64,
}

/// Errors produced while decoding a Protocol v1 JSON API envelope.
#[derive(Debug, Error)]
pub enum EnvelopeError {
    /// Response body was not valid JSON or did not match the expected schema.
    #[error("malformed response envelope: {0}")]
    Malformed(#[from] serde_json::Error),
    /// Server returned a non-`"ok"` semantic error envelope.
    #[error("{0}")]
    Protocol(#[from] Box<ProtocolError>),
}

#[derive(Deserialize)]
struct RawEnvelope {
    code: String,
    #[serde(default)]
    message: String,
    #[serde(default)]
    retryable: Option<bool>,
    #[serde(default)]
    data: Option<serde_json::Value>,
}

/// Decodes a Protocol v1 HTTP response envelope into `T` or a structured [`ProtocolError`].
pub fn decode_envelope<T: DeserializeOwned>(
    body: &[u8],
    retry_after: Option<Duration>,
) -> Result<T, EnvelopeError> {
    let raw: RawEnvelope = serde_json::from_slice(body)?;
    if raw.code == "ok" {
        let data = raw.data.unwrap_or(serde_json::Value::Null);
        return serde_json::from_value(data).map_err(EnvelopeError::Malformed);
    }

    let code = ErrorCode::parse(&raw.code);
    let mut fields = BTreeMap::new();
    let mut details = serde_json::Value::Null;

    if let Some(data) = raw.data {
        match data {
            serde_json::Value::Object(mut obj) => {
                if matches!(obj.get("fields"), Some(serde_json::Value::Object(_)))
                    && let Some(serde_json::Value::Object(raw_fields)) = obj.remove("fields")
                {
                    for (k, v) in raw_fields {
                        match v {
                            serde_json::Value::String(msg) => {
                                fields.insert(k, msg);
                            }
                            other => {
                                fields.insert(k, other.to_string());
                            }
                        }
                    }
                }
                if let Some(raw_details) = obj.remove("details") {
                    details = raw_details;
                } else if !obj.is_empty() {
                    details = serde_json::Value::Object(obj);
                }
            }
            other if !other.is_null() => {
                details = other;
            }
            _ => {}
        }
    }

    Err(EnvelopeError::Protocol(Box::new(ProtocolError {
        code,
        message: raw.message,
        retryable: raw.retryable.unwrap_or(false),
        fields,
        details,
        retry_after,
    })))
}
