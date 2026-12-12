use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
};

use bytes::Bytes;
use serde::Serialize;
use zephyrvox_http::{BoxFuture, HttpError, HttpRequest, HttpResponse, HttpTransport};
use zephyrvox_types::ErrorCode;

#[derive(Serialize)]
struct OkEnvelope<'a, T: Serialize> {
    code: &'static str,
    message: &'static str,
    data: &'a T,
}

#[derive(Serialize)]
struct ErrorEnvelope<'a> {
    code: &'a ErrorCode,
    message: &'a str,
    retryable: bool,
}

/// Scripted in-memory [`HttpTransport`] recording every request and replying with queued responses.
#[derive(Debug, Clone, Default)]
pub struct MockHttpTransport {
    requests: Arc<Mutex<Vec<HttpRequest>>>,
    responses: Arc<Mutex<VecDeque<Result<HttpResponse, HttpError>>>>,
}

impl MockHttpTransport {
    /// Creates an empty mock HTTP transport.
    pub fn new() -> Self {
        Self::default()
    }

    /// Queues a raw [`HttpResponse`] or transport error.
    pub fn enqueue(&self, response: Result<HttpResponse, HttpError>) {
        self.responses
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push_back(response);
    }

    /// Queues a successful Protocol v1 `{"code":"ok","message":"","data":...}` JSON response.
    pub fn enqueue_ok<T: Serialize>(&self, status: u16, data: &T) {
        self.enqueue_ok_with_headers(status, Vec::new(), data);
    }

    /// Queues a successful Protocol v1 JSON response with additional HTTP headers
    /// (such as `ETag`, `X-Request-Id`, or `X-State-Geid`).
    pub fn enqueue_ok_with_headers<T: Serialize>(
        &self,
        status: u16,
        mut headers: Vec<(String, String)>,
        data: &T,
    ) {
        let body = serde_json::to_vec(&OkEnvelope {
            code: "ok",
            message: "",
            data,
        })
        .expect("serialize ok envelope");
        if !headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        {
            headers.push(("Content-Type".to_owned(), "application/json".to_owned()));
        }
        self.enqueue(Ok(HttpResponse {
            status,
            headers,
            body: Bytes::from(body),
        }));
    }

    /// Queues a Protocol v1 semantic error envelope.
    pub fn enqueue_error(
        &self,
        status: u16,
        code: ErrorCode,
        message: &str,
        retryable: bool,
    ) {
        let body = serde_json::to_vec(&ErrorEnvelope {
            code: &code,
            message,
            retryable,
        })
        .expect("serialize error envelope");
        self.enqueue(Ok(HttpResponse {
            status,
            headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
            body: Bytes::from(body),
        }));
    }

    /// Returns a clone of all recorded [`HttpRequest`] values.
    pub fn recorded_requests(&self) -> Vec<HttpRequest> {
        self.requests
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

impl HttpTransport for MockHttpTransport {
    fn send(&self, request: HttpRequest) -> BoxFuture<'_, Result<HttpResponse, HttpError>> {
        self.requests
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(request);
        let next = self
            .responses
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pop_front()
            .unwrap_or_else(|| Err(HttpError::Transport("no mock HTTP response queued".to_owned())));
        Box::pin(async move { next })
    }
}
