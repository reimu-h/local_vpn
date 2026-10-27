//! Bridging between a smoltcp TCP socket (client side) and a tokio `TcpStream` (internet side).
//!
//! The stack task owns the smoltcp socket and moves bytes between it and [`FlowShared`]; a
//! per-connection task runs `copy_bidirectional` between [`SmolStream`] (an `AsyncRead` /
//! `AsyncWrite` view of [`FlowShared`]) and the OS socket. Buffers are bounded on both sides so
//! back-pressure propagates through TCP windows in both directions.

use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::Notify;

#[derive(Default)]
pub(crate) struct FlowState {
    /// Client → internet bytes, filled by the stack task.
    pub to_remote: VecDeque<u8>,
    /// Internet → client bytes, filled by the bridge task.
    pub to_client: VecDeque<u8>,
    /// The client sent FIN and everything before it is in `to_remote`.
    pub client_eof: bool,
    /// The internet side reached EOF; the stack should FIN the client after draining.
    pub remote_eof: bool,
    /// The client connection died; the bridge must stop with an error.
    pub reset: bool,
    /// The bridge failed; the stack must reset the client connection.
    pub abort: bool,
    /// The bridge task has finished.
    pub bridge_done: bool,
    pub read_waker: Option<Waker>,
    pub write_waker: Option<Waker>,
}

pub(crate) struct FlowShared {
    state: Mutex<FlowState>,
    pub cap: usize,
}

impl FlowShared {
    pub fn new(cap: usize) -> Self {
        Self { state: Mutex::new(FlowState::default()), cap }
    }

    pub fn lock(&self) -> MutexGuard<'_, FlowState> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Marks the client side as gone and wakes the bridge.
    pub fn reset(&self) {
        let mut st = self.lock();
        st.reset = true;
        let r = st.read_waker.take();
        let w = st.write_waker.take();
        drop(st);
        if let Some(r) = r {
            r.wake();
        }
        if let Some(w) = w {
            w.wake();
        }
    }
}

/// The client half of a bridged connection as seen by the bridge task.
pub(crate) struct SmolStream {
    shared: Arc<FlowShared>,
    notify: Arc<Notify>,
}

impl SmolStream {
    pub fn new(shared: Arc<FlowShared>, notify: Arc<Notify>) -> Self {
        Self { shared, notify }
    }

    fn is_reset(&self) -> bool {
        self.shared.lock().reset
    }

    fn request_abort(&self) {
        self.shared.lock().abort = true;
        self.notify.notify_one();
    }
}

impl Drop for SmolStream {
    fn drop(&mut self) {
        self.shared.lock().bridge_done = true;
        self.notify.notify_one();
    }
}

impl AsyncRead for SmolStream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let mut st = self.shared.lock();
        if !st.to_remote.is_empty() {
            let n = buf.remaining().min(st.to_remote.len());
            let (a, b) = st.to_remote.as_slices();
            let from_a = n.min(a.len());
            buf.put_slice(&a[..from_a]);
            if n > from_a {
                buf.put_slice(&b[..n - from_a]);
            }
            st.to_remote.drain(..n);
            drop(st);
            // Space opened up: the stack can pull more from smoltcp and reopen the window.
            self.notify.notify_one();
            return Poll::Ready(Ok(()));
        }
        if st.reset {
            return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
        }
        if st.client_eof {
            return Poll::Ready(Ok(()));
        }
        st.read_waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl AsyncWrite for SmolStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let mut st = self.shared.lock();
        if st.reset {
            return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
        }
        let space = self.shared.cap.saturating_sub(st.to_client.len());
        if space == 0 {
            st.write_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let n = space.min(data.len());
        st.to_client.extend(&data[..n]);
        drop(st);
        self.notify.notify_one();
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.shared.lock().remote_eof = true;
        self.notify.notify_one();
        Poll::Ready(Ok(()))
    }
}

/// Copies data both ways until both directions are closed or one side fails.
pub(crate) async fn bridge(mut remote: TcpStream, mut local: SmolStream) {
    match tokio::io::copy_bidirectional_with_sizes(&mut local, &mut remote, 16 * 1024, 16 * 1024).await {
        Ok((up, down)) => log::trace!("flow closed: {up} bytes up, {down} bytes down"),
        Err(e) => {
            log::trace!("flow aborted: {e}");
            if !local.is_reset() {
                local.request_abort();
            }
            // Propagate the reset to the internet side as well.
            let _ = remote.set_zero_linger();
        }
    }
}
