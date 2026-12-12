use std::{collections::VecDeque, sync::Arc};

use bytes::Bytes;
use serde::Serialize;
use tokio::sync::Mutex;
use zephyrvox_http::{BoxFuture, HttpError, HttpRequest, HttpResponse, HttpTransport};
use zephyrvox_types::ErrorCode;

/// Scripted in-memory [`HttpTransport`] recording every request and replying with queued responses.
#[derive(Clone, Default)]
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
    pub async fn enqueue(&self, response: Result<HttpResponse, HttpError>) {
        self.responses.lock().await.push_back(response);
    }

    /// Queues a successful Protocol v1 `{"code":"ok","message":"","data":...}` JSON response.
    pub async fn enqueue_ok<T: Serialize>(&self, status: u16, data: &T) {
        let body = serde_json::to_vec(&serde_json::json!({
            "code": "ok",
            "message": "",
            "data": data,
        }))
        .expect("serialize ok envelope");
        self.enqueue(Ok(HttpResponse {
            status,
            headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
            body: Bytes::from(body),
        }))
        .await;
    }

    /// Queues a Protocol v1 semantic error envelope.
    pub async fn enqueue_error(
        &self,
        status: u16,
        code: ErrorCode,
        message: &str,
        retryable: bool,
    ) {
        let body = serde_json::to_vec(&serde_json::json!({
            "code": code,
            "message": message,
            "retryable": retryable,
        }))
        .expect("serialize error envelope");
        self.enqueue(Ok(HttpResponse {
            status,
            headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
            body: Bytes::from(body),
        }))
        .await;
    }

    /// Returns a clone of all recorded [`HttpRequest`] values.
    pub async fn recorded_requests(&self) -> Vec<HttpRequest> {
        self.requests.lock().await.clone()
    }
}

impl HttpTransport for MockHttpTransport {
    fn send(&self, request: HttpRequest) -> BoxFuture<'_, Result<HttpResponse, HttpError>> {
        let requests = Arc::clone(&self.requests);
        let responses = Arc::clone(&self.responses);
        Box::pin(async move {
            requests.lock().await.push(request);
            responses
                .lock()
                .await
                .pop_front()
                .unwrap_or_else(|| Err(HttpError::Transport("no mock HTTP response queued".to_owned())))
        })
    }
}
