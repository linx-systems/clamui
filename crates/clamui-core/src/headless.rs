//! Signal-aware context setup for long-running headless operations.
//!
//! Desktop contexts deliberately do not use this guard. It is for standalone
//! command processes that must turn termination signals into cooperative job cancellation.

use std::{
    sync::{
        atomic::{AtomicBool, AtomicI32, Ordering},
        Arc,
    },
    thread::{self, JoinHandle},
};

use signal_hook::{
    consts::signal::{SIGHUP, SIGINT, SIGTERM},
    iterator::{Handle, Signals},
};

use crate::{AppResult, Context};

/// Owns a headless context and its scoped termination signal listener.
///
/// The interrupt latch is installed on the context before signal registration.
/// `Context::job` observes that latch while holding its job registry lock, so a
/// signal delivered before or during job registration cannot be lost.
pub struct HeadlessContext {
    context: Context,
    signal_handle: Handle,
    signal_received: Arc<AtomicI32>,
    signal_worker: Option<JoinHandle<()>>,
}

impl HeadlessContext {
    /// Creates a context that cooperatively cancels all of its jobs on SIGHUP, SIGINT or SIGTERM.
    pub fn new() -> AppResult<Self> {
        let latch = Arc::new(AtomicBool::new(false));
        let context = Context::new()?.with_interrupt_latch(Arc::clone(&latch));
        let signal_received = Arc::new(AtomicI32::new(0));
        let worker_signal = Arc::clone(&signal_received);
        let mut signals = Signals::new([SIGHUP, SIGINT, SIGTERM])
            .map_err(|error| format!("cannot register termination signal handlers: {error}"))?;
        let signal_handle = signals.handle();
        let signal_context = context.clone();
        let signal_worker = thread::Builder::new()
            .name("clamui-headless-signals".to_owned())
            .spawn(move || {
                for signal in signals.forever() {
                    let _ = worker_signal.compare_exchange(
                        0,
                        signal,
                        Ordering::Release,
                        Ordering::Relaxed,
                    );
                    latch.store(true, Ordering::Release);
                    signal_context.cancel_all();
                }
            })
            .map_err(|error| format!("cannot start termination signal listener: {error}"))?;

        Ok(Self {
            context,
            signal_handle,
            signal_received,
            signal_worker: Some(signal_worker),
        })
    }

    /// Returns the shell exit code for the first signal handled by the listener.
    pub(crate) fn signal_exit_code(&self) -> Option<i32> {
        let signal = self.signal_received.load(Ordering::Acquire);
        (signal != 0).then_some(128 + signal)
    }

    /// Returns the guarded context for the duration of this value's lifetime.
    pub fn context(&self) -> &Context {
        &self.context
    }
}

impl Drop for HeadlessContext {
    fn drop(&mut self) {
        self.signal_handle.close();
        if let Some(worker) = self.signal_worker.take() {
            let _ = worker.join();
        }
    }
}
