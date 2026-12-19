use std::cell::RefCell;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};

use ureq::unversioned::transport::{
    Buffers, ConnectionDetails, Connector, NextTimeout, ShutdownHandle, TcpConnector, Transport,
};

thread_local! {
    static ACTIVE_CANCEL_TOKEN: RefCell<Option<Arc<CancellationToken>>> = const { RefCell::new(None) };
}

/// Cooperative cancellation token for synchronous in-flight HTTPS requests.
///
/// Designed to bridge Swift `withTaskCancellationHandler` and Kotlin
/// `suspendCancellableCoroutine` / `invokeOnCancellation` without introducing
/// an async runtime (`tokio`). Calling `cancel()` immediately shuts down any
/// underlying active TCP socket so the blocked worker thread exits promptly.
#[derive(uniffi::Object)]
pub struct CancellationToken {
    cancelled: AtomicBool,
    handles: Mutex<Vec<Weak<dyn ShutdownHandle>>>,
}

impl Default for CancellationToken {
    fn default() -> Self {
        Self {
            cancelled: AtomicBool::new(false),
            handles: Mutex::new(Vec::new()),
        }
    }
}

impl CancellationToken {
    pub(crate) fn register_handle(&self, handle: Weak<dyn ShutdownHandle>) -> Result<(), io::Error> {
        if self.cancelled.load(Ordering::SeqCst) {
            if let Some(h) = handle.upgrade() {
                h.shutdown();
            }
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "request cancelled",
            ));
        }

        let mut guard = self.handles.lock().unwrap_or_else(|e| e.into_inner());
        if self.cancelled.load(Ordering::SeqCst) {
            drop(guard);
            if let Some(h) = handle.upgrade() {
                h.shutdown();
            }
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "request cancelled",
            ));
        }

        // Prune dead handles and avoid storing duplicates of the same socket.
        let new_ptr = handle.as_ptr();
        guard.retain(|w| w.strong_count() > 0 && !std::ptr::eq(w.as_ptr(), new_ptr));
        guard.push(handle);
        Ok(())
    }
}

#[uniffi::export]
impl CancellationToken {
    /// Creates a new uncancelled `CancellationToken`.
    #[uniffi::constructor]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Signals cancellation and shuts down any active socket bound to this token.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        let handles = {
            let mut guard = self.handles.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *guard)
        };
        for weak in handles {
            if let Some(handle) = weak.upgrade() {
                handle.shutdown();
            }
        }
    }

    /// Returns `true` if `cancel()` has been called on this token.
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }
}

/// RAII guard installing a `CancellationToken` on the current thread while a request runs.
pub(crate) struct ActiveTokenGuard {
    prev: Option<Arc<CancellationToken>>,
}

impl ActiveTokenGuard {
    pub(crate) fn enter(token: Arc<CancellationToken>) -> Self {
        let prev = ACTIVE_CANCEL_TOKEN.with(|slot| slot.borrow_mut().replace(token));
        Self { prev }
    }
}

impl Drop for ActiveTokenGuard {
    fn drop(&mut self) {
        ACTIVE_CANCEL_TOKEN.with(|slot| {
            *slot.borrow_mut() = self.prev.take();
        });
    }
}

fn current_active_token() -> Option<Arc<CancellationToken>> {
    ACTIVE_CANCEL_TOKEN.with(|slot| slot.borrow().clone())
}

type RegisterShutdownFn =
    dyn Fn(Weak<dyn ShutdownHandle>) -> Result<(), ureq::Error> + Send + Sync;

/// `TcpConnector` wrapper that binds every socket's `ShutdownHandle` to the active
/// `CancellationToken` (for both freshly connected and pooled Keep-Alive connections).
#[derive(Debug, Default)]
pub(crate) struct CancellableTcpConnector {
    inner: TcpConnector,
}

impl<In: Transport> Connector<In> for CancellableTcpConnector {
    type Out = CancellableTransport<<TcpConnector as Connector<In>>::Out>;

    fn connect(
        &self,
        details: &ConnectionDetails,
        chained: Option<In>,
    ) -> Result<Option<Self::Out>, ureq::Error> {
        if let Some(token) = current_active_token()
            && token.is_cancelled()
        {
            return Err(ureq::Error::Io(io::Error::new(
                io::ErrorKind::Interrupted,
                "request cancelled",
            )));
        }

        let captured: Arc<Mutex<Option<Weak<dyn ShutdownHandle>>>> = Arc::new(Mutex::new(None));
        let captured_clone = Arc::clone(&captured);
        let upstream_register = Arc::clone(&details.register_shutdown);

        let wrapped_register: Arc<RegisterShutdownFn> = Arc::new(move |handle| {
            if let Some(token) = current_active_token() {
                token
                    .register_handle(Weak::clone(&handle))
                    .map_err(ureq::Error::Io)?;
            }
            *captured_clone.lock().unwrap_or_else(|e| e.into_inner()) = Some(Weak::clone(&handle));
            (upstream_register)(handle)
        });

        let wrapped_details = ConnectionDetails {
            uri: details.uri,
            addrs: details.addrs.clone(),
            config: details.config,
            request_level: details.request_level,
            resolver: details.resolver,
            now: details.now,
            timeout: details.timeout,
            current_time: details.current_time.clone(),
            run_connector: details.run_connector.clone(),
            register_shutdown: wrapped_register,
        };

        let Some(transport) = self.inner.connect(&wrapped_details, chained)? else {
            return Ok(None);
        };

        let shutdown_handle = captured.lock().unwrap_or_else(|e| e.into_inner()).take();
        Ok(Some(CancellableTransport {
            inner: transport,
            shutdown_handle,
        }))
    }
}

/// Transport wrapper ensuring pooled Keep-Alive sockets also register with the
/// active `CancellationToken` before writing or reading.
#[derive(Debug)]
pub(crate) struct CancellableTransport<T: Transport> {
    inner: T,
    shutdown_handle: Option<Weak<dyn ShutdownHandle>>,
}

impl<T: Transport> CancellableTransport<T> {
    fn check_and_register(&self) -> Result<(), ureq::Error> {
        let Some(token) = current_active_token() else {
            return Ok(());
        };
        if let Some(handle) = &self.shutdown_handle {
            token
                .register_handle(Weak::clone(handle))
                .map_err(ureq::Error::Io)?;
        } else if token.is_cancelled() {
            return Err(ureq::Error::Io(io::Error::new(
                io::ErrorKind::Interrupted,
                "request cancelled",
            )));
        }
        Ok(())
    }
}

impl<T: Transport> Transport for CancellableTransport<T> {
    fn buffers(&mut self) -> &mut dyn Buffers {
        self.inner.buffers()
    }

    fn transmit_output(&mut self, amount: usize, timeout: NextTimeout) -> Result<(), ureq::Error> {
        self.check_and_register()?;
        self.inner.transmit_output(amount, timeout)
    }

    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, ureq::Error> {
        self.check_and_register()?;
        self.inner.await_input(timeout)
    }

    fn is_open(&mut self) -> bool {
        self.inner.is_open()
    }

    fn is_tls(&self) -> bool {
        self.inner.is_tls()
    }
}
