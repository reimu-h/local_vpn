//! The process-wide tokio runtime used by the FFI layer.

use std::sync::OnceLock;

use tokio::runtime::{Builder, Runtime};

static RUNTIME: OnceLock<Runtime> = OnceLock::new();

/// Descriptors the gateway may want: one per TCP flow and UDP mapping plus a few dozen of its own.
const WANTED_FDS: u64 = 4096;

/// Returns the shared runtime, creating it on first use.
///
/// Two worker threads are plenty for a phone and keep the memory footprint small, which matters
/// inside the iOS packet tunnel extension (50 MB limit).
pub fn runtime() -> &'static Runtime {
    RUNTIME.get_or_init(|| {
        raise_fd_limit();
        Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(32)
            .thread_name("lanvpn")
            .thread_stack_size(512 * 1024)
            .enable_all()
            .build()
            .expect("failed to start the tokio runtime")
    })
}

/// Raises the soft `RLIMIT_NOFILE` (256 by default on Apple platforms) towards the hard limit, so
/// that a busy gateway does not run out of descriptors for its own sockets.
pub fn raise_fd_limit() {
    // SAFETY: getrlimit/setrlimit with a valid, initialized struct.
    unsafe {
        let mut lim: libc::rlimit = std::mem::zeroed();
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) != 0 {
            return;
        }
        let wanted = WANTED_FDS.min(lim.rlim_max as u64) as libc::rlim_t;
        if lim.rlim_cur >= wanted {
            return;
        }
        let old = lim.rlim_cur;
        lim.rlim_cur = wanted;
        if libc::setrlimit(libc::RLIMIT_NOFILE, &lim) == 0 {
            log::debug!("raised the descriptor limit from {old} to {wanted}");
        }
    }
}
