use std::future::Future;
use std::sync::{OnceLock, mpsc};

use tokio::runtime::{Builder, Runtime};

static SHARED_RUNTIME: OnceLock<Runtime> = OnceLock::new();

/// Returns the process-wide background Tokio runtime driving HTTP/1.1, HTTP/2,
/// and HTTP/3 (QUIC) multiplexed connections.
///
/// Using a single shared 2-thread runtime avoids multiplying threads when mobile
/// apps construct multiple `Client` instances, and ensures `quinn::Endpoint` and
/// `hyper` tasks always run inside a live Tokio reactor context.
pub(crate) fn shared_runtime() -> &'static Runtime {
    SHARED_RUNTIME.get_or_init(|| {
        Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("unireq-io")
            .enable_all()
            .build()
            .expect("failed to initialize unireq tokio runtime")
    })
}

/// Runs `fut` to completion on the shared background Tokio runtime and blocks the
/// caller thread until the result is ready.
///
/// Unlike `Runtime::block_on`, spawning onto `shared_runtime()` and awaiting via a
/// synchronous channel never panics even if called from inside another Tokio runtime.
pub(crate) fn block_on_runtime<F, T>(fut: F) -> T
where
    F: Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    let (tx, rx) = mpsc::sync_channel(1);
    shared_runtime().spawn(async move {
        let output = fut.await;
        let _ = tx.send(output);
    });
    rx.recv()
        .expect("unireq tokio runtime task terminated unexpectedly")
}
