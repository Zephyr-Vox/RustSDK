use std::sync::{Arc, RwLock};

use zephyrvox_http::{ApiClient, HttpError};
use zephyrvox_realtime::{BoxFuture, RealtimeError, RealtimeProvider};
use zephyrvox_types::{AccessToken, Metadata, StateSnapshot};

/// Internal bridge connecting `zephyrvox-http`'s [`ApiClient`] to `zephyrvox-realtime`'s [`RealtimeProvider`].
pub(crate) struct HttpRealtimeProvider {
    api: ApiClient,
    metadata: Arc<RwLock<Option<Arc<Metadata>>>>,
}

impl HttpRealtimeProvider {
    pub(crate) fn new(api: ApiClient, metadata: Arc<RwLock<Option<Arc<Metadata>>>>) -> Self {
        Self { api, metadata }
    }
}

impl RealtimeProvider for HttpRealtimeProvider {
    fn access_token(&self) -> BoxFuture<'_, Result<(AccessToken, u64), RealtimeError>> {
        Box::pin(async move {
            self.api
                .current_access_token()
                .await
                .map_err(map_http_to_realtime)
        })
    }

    fn refresh_access(
        &self,
        failed_generation: u64,
    ) -> BoxFuture<'_, Result<(AccessToken, u64), RealtimeError>> {
        Box::pin(async move {
            let (pair, new_gen) = self
                .api
                .refresh_access(Some(failed_generation))
                .await
                .map_err(map_http_to_realtime)?;
            Ok((pair.access_token().clone(), new_gen))
        })
    }

    fn fetch_snapshot(&self) -> BoxFuture<'_, Result<StateSnapshot, RealtimeError>> {
        Box::pin(async move {
            let resp = self.api.snapshot().await.map_err(map_http_to_realtime)?;
            Ok(resp.data)
        })
    }

    fn on_epoch_changed(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            if let Ok(resp) = self.api.metadata().await {
                *self.metadata.write().unwrap_or_else(|e| e.into_inner()) =
                    Some(Arc::new(resp.data));
            }
        })
    }
}

fn map_http_to_realtime(err: HttpError) -> RealtimeError {
    match err {
        HttpError::AuthRequired => RealtimeError::AuthRequired,
        HttpError::AuthExpired(code) => RealtimeError::AuthExpired(code),
        HttpError::TlsPinMismatch { expected, actual } => {
            RealtimeError::TlsPinMismatch { expected, actual }
        }
        HttpError::TlsInvalidCertificate => RealtimeError::TlsInvalidCertificate,
        HttpError::CredentialStore(store_err) => {
            RealtimeError::CredentialStore(store_err.to_string())
        }
        HttpError::Api {
            status,
            error,
            meta,
        } => RealtimeError::HttpApi {
            status,
            code: Some(error.code),
            retry_after: error.retry_after.or(meta.retry_after),
            message: error.message,
        },
        other => RealtimeError::Transport(other.to_string()),
    }
}
