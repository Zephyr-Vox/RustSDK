use std::{future::Future, pin::Pin, sync::Arc};

use thiserror::Error;
use tokio::sync::RwLock;
use zephyrvox_types::TokenPair;

/// Object-safe boxed async future alias used by [`CredentialStore`] and [`crate::HttpTransport`].
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Errors returned by a host-supplied [`CredentialStore`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CredentialStoreError {
    /// Persistent backend (e.g., OS keychain / file store) failed.
    #[error("credential store backend error: {0}")]
    Storage(String),
}

/// Host-provided persistent credential store (e.g., macOS Keychain, Secret Service, or in-memory).
///
/// Implementations must be thread-safe and must never leak raw tokens in error messages.
pub trait CredentialStore: Send + Sync {
    /// Loads the stored token pair, or `Ok(None)` if unauthenticated.
    fn load(&self) -> BoxFuture<'_, Result<Option<TokenPair>, CredentialStoreError>>;
    /// Atomically persists a rotated token pair.
    fn save(&self, tokens: &TokenPair) -> BoxFuture<'_, Result<(), CredentialStoreError>>;
    /// Clears any persisted token pair.
    fn clear(&self) -> BoxFuture<'_, Result<(), CredentialStoreError>>;
}

/// In-memory [`CredentialStore`] suitable as the default and for tests.
#[derive(Clone, Default)]
pub struct MemoryCredentialStore {
    slot: Arc<RwLock<Option<TokenPair>>>,
}

impl MemoryCredentialStore {
    /// Creates an empty in-memory credential store.
    pub fn new() -> Self {
        Self::default()
    }
}

impl CredentialStore for MemoryCredentialStore {
    fn load(&self) -> BoxFuture<'_, Result<Option<TokenPair>, CredentialStoreError>> {
        Box::pin(async move { Ok(self.slot.read().await.clone()) })
    }

    fn save(&self, tokens: &TokenPair) -> BoxFuture<'_, Result<(), CredentialStoreError>> {
        let tokens = tokens.clone();
        Box::pin(async move {
            *self.slot.write().await = Some(tokens);
            Ok(())
        })
    }

    fn clear(&self) -> BoxFuture<'_, Result<(), CredentialStoreError>> {
        Box::pin(async move {
            *self.slot.write().await = None;
            Ok(())
        })
    }
}
