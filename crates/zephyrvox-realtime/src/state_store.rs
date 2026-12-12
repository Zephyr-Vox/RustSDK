use std::sync::{Arc, Mutex};

use tokio::sync::watch;
use zephyrvox_types::{ClientState, Cursor, Geid, StateEvent, StateSnapshot, StateVersion, StreamEpoch};

struct StateStoreInner {
    /// Single source of truth for reactive UI reads (`snapshot()` and `subscribe()`).
    tx: watch::Sender<Option<Arc<ClientState>>>,
    /// Serializes read-modify-write updates (`replace`, `apply_event`, `advance_sync_complete`, `clear`)
    /// so `snapshot()` and `subscribe()` can never desync under concurrent mutations.
    write_lock: Mutex<()>,
}

/// Persistent, long-lived state container shared across reconnects and GPUI render loops.
///
/// Every read-only getter (`snapshot`, `cursor`, `stream_epoch`) is strictly synchronous
/// and lock-free (`watch::Sender::borrow`), while incremental updates use `ClientState`'s
/// per-collection copy-on-write structural sharing.
#[derive(Clone)]
pub struct StateStore {
    inner: Arc<StateStoreInner>,
}

impl Default for StateStore {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for StateStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let geid = self.snapshot().map(|s| s.geid);
        f.debug_struct("StateStore").field("geid", &geid).finish()
    }
}

impl StateStore {
    /// Creates an empty state store prior to the first snapshot.
    pub fn new() -> Self {
        let (tx, _) = watch::channel(None);
        Self {
            inner: Arc::new(StateStoreInner {
                tx,
                write_lock: Mutex::new(()),
            }),
        }
    }

    /// Synchronously returns the current immutable [`ClientState`] snapshot, if initialized.
    pub fn snapshot(&self) -> Option<Arc<ClientState>> {
        self.inner.tx.borrow().clone()
    }

    /// Returns a long-lived `watch::Receiver` for reactive GUI updates.
    pub fn subscribe(&self) -> watch::Receiver<Option<Arc<ClientState>>> {
        self.inner.tx.subscribe()
    }

    /// Synchronously returns the latest authenticated cursor, if a snapshot has been applied.
    pub fn cursor(&self) -> Option<Cursor> {
        self.snapshot().map(|s| s.cursor.clone())
    }

    /// Synchronously returns the current server stream epoch, if initialized.
    pub fn stream_epoch(&self) -> Option<StreamEpoch> {
        self.snapshot().map(|s| s.stream_epoch)
    }

    /// Atomically replaces the entire client state from an HTTP [`StateSnapshot`].
    pub fn replace(&self, snapshot: StateSnapshot) -> Arc<ClientState> {
        let _guard = self
            .inner
            .write_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let next = Arc::new(ClientState::from_snapshot(snapshot));
        self.inner.tx.send_replace(Some(Arc::clone(&next)));
        next
    }

    /// Applies one ordered [`StateEvent`] using copy-on-write structural sharing.
    ///
    /// Returns `true` if the event was newer than the current GEID and modified state.
    pub fn apply_event(&self, event: &StateEvent) -> bool {
        let _guard = self
            .inner
            .write_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let current = self.inner.tx.borrow().clone();
        let Some(current) = current else {
            return false;
        };
        if event.geid <= current.geid {
            return false;
        }
        let mut next = (*current).clone();
        next.apply_event(event);
        self.inner.tx.send_replace(Some(Arc::new(next)));
        true
    }

    /// Advances checkpoint metadata upon receiving `sync.complete`.
    pub fn advance_sync_complete(
        &self,
        cursor: Cursor,
        stream_epoch: StreamEpoch,
        geid: Geid,
        state_version: StateVersion,
    ) {
        let _guard = self
            .inner
            .write_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let current = self.inner.tx.borrow().clone();
        let Some(current) = current else {
            return;
        };
        let mut next = (*current).clone();
        next.advance_sync_complete(cursor, stream_epoch, geid, state_version);
        self.inner.tx.send_replace(Some(Arc::new(next)));
    }

    /// Clears all state (e.g., on logout or account switch).
    pub fn clear(&self) {
        let _guard = self
            .inner
            .write_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        self.inner.tx.send_replace(None);
    }
}
