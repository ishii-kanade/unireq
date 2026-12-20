use std::sync::Arc;

use tokio::sync::watch;

/// Cooperative cancellation token for in-flight HTTPS requests.
///
/// Designed to bridge Swift `withTaskCancellationHandler` and Kotlin
/// `suspendCancellableCoroutine` / `invokeOnCancellation`. Calling `cancel()`
/// immediately wakes the awaited Tokio future and drops the active HTTP/1.1,
/// HTTP/2 (`RST_STREAM`), or HTTP/3 (`STOP_SENDING`) stream without disturbing
/// sibling multiplexed requests on the same connection.
#[derive(uniffi::Object)]
pub struct CancellationToken {
    tx: watch::Sender<bool>,
}

impl Default for CancellationToken {
    fn default() -> Self {
        let (tx, _rx) = watch::channel(false);
        Self { tx }
    }
}

impl CancellationToken {
    /// Resolves immediately if already cancelled, or as soon as `cancel()` is invoked.
    pub(crate) async fn cancelled(&self) {
        let mut rx = self.tx.subscribe();
        if *rx.borrow_and_update() {
            return;
        }
        while rx.changed().await.is_ok() {
            if *rx.borrow_and_update() {
                return;
            }
        }
    }
}

#[uniffi::export]
impl CancellationToken {
    /// Creates a new uncancelled `CancellationToken`.
    #[uniffi::constructor]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Signals cancellation to any in-flight request bound to this token.
    pub fn cancel(&self) {
        let _ = self.tx.send_replace(true);
    }

    /// Returns `true` if `cancel()` has been called on this token.
    pub fn is_cancelled(&self) -> bool {
        *self.tx.borrow()
    }
}
