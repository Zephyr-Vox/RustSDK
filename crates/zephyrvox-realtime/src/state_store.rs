use std::sync::{Arc, RwLock};

use tokio::sync::watch;
use zephyrvox_types::{
    ClientState, Cursor, Geid, StateEvent, StateSnapshot, StateVersion, StreamEpoch,
};

/// Long-lived, thread-safe client state store with zero-`.await` synchronous queries.
///
/// Designed to be owned by the top-level `Client` across reconnects and explicit
/// `disconnect()`/`connect()` cycles so GUI subscriptions (`watch::Receiver`)
/// never become orphaned.
#[derive(Clone)]
pub struct StateStore {
    inner: Arc<StateStoreInner>,
}

struct StateStoreInner {
    state: RwLock<Option<Arc<ClientState>>>,
    tx: watch::Sender<Option<Arc<ClientState>>>,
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
                state: RwLock::new(None),
                tx,
            }),
        }
    }

    /// Synchronously returns the current immutable [`ClientState`] snapshot, if initialized.
    pub fn snapshot(&self) -> Option<Arc<ClientState>> {
        self.inner.state.read().expect("state lock poisoned").clone()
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
        let next = Arc::new(ClientState::from_snapshot(snapshot));
        {
            let mut guard = self.inner.state.write().expect("state lock poisoned");
            *guard = Some(Arc::clone(&next));
        }
        self.inner.tx.send_replace(Some(Arc::clone(&next)));
        next
    }

    /// Applies one ordered [`StateEvent`] using copy-on-write structural sharing.
    ///
    /// Returns `true` if the event was newer than the current GEID and modified state.
    pub fn apply_event(&self, event: &StateEvent) -> bool {
        let updated = {
            let mut guard = self.inner.state.write().expect("state lock poisoned");
            let Some(current) = guard.as_ref() else {
                return false;
            };
            if event.geid <= current.geid {
                return false;
            }
            let mut next = (**current).clone();
            next.apply_event(event);
            let arc = Arc::new(next);
            *guard = Some(Arc::clone(&arc));
            arc
        };
        self.inner.tx.send_replace(Some(updated));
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
        let updated = {
            let mut guard = self.inner.state.write().expect("state lock poisoned");
            let Some(current) = guard.as_ref() else {
                return;
            };
            let mut next = (**current).clone();
            next.advance_sync_complete(cursor, stream_epoch, geid, state_version);
            let arc = Arc::new(next);
            *guard = Some(Arc::clone(&arc));
            arc
        };
        self.inner.tx.send_replace(Some(updated));
    }

    /// Clears all state (e.g., on logout or account switch).
    pub fn clear(&self) {
        {
            let mut guard = self.inner.state.write().expect("state lock poisoned");
            *guard = None;
        }
        self.inner.tx.send_replace(None);
    }
}
