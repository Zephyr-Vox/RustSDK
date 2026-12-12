use std::{future::Future, pin::Pin};

use zephyrvox_types::{AccessToken, StateSnapshot};

use crate::RealtimeError;

/// Object-safe boxed async future alias.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Single cohesive provider interface supplying tokens, snapshots, and epoch-change hooks
/// to the realtime WebSocket engine.
pub trait RealtimeProvider: Send + Sync {
    /// Returns the currently active `(AccessToken, token_generation)`.
    fn access_token(&self) -> BoxFuture<'_, Result<(AccessToken, u64), RealtimeError>>;

    /// Rotates the expired token belonging to `failed_generation` via single-flight refresh.
    fn refresh_access(
        &self,
        failed_generation: u64,
    ) -> BoxFuture<'_, Result<(AccessToken, u64), RealtimeError>>;

    /// Fetches a full replacement state snapshot (`GET /api/v1/state/snapshot`).
    fn fetch_snapshot(&self) -> BoxFuture<'_, Result<StateSnapshot, RealtimeError>>;

    /// Optional callback invoked when `sync.required` reports `reason == "epoch_changed"`,
    /// allowing the host to refresh `GET /api/v1/metadata`.
    fn on_epoch_changed(&self) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }
}
