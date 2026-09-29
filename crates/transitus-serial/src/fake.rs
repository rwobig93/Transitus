//! In-memory [`PortBackend`] for hardware-free tests, here and in downstream
//! crates (terminal-session wiring, UI): ports can be plugged in and yanked
//! out at will, permission errors and enumeration failures can be injected,
//! and every open and control-line call is recorded.
//!
//! Each opened port is a [`tokio::io::duplex`] pair: the [`SerialLink`]
//! handed to the transport, and a peer half the test takes with
//! [`FakeBackend::take_peer`] to play the device on the other end of the
//! cable.

use std::collections::BTreeMap;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};

use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};

use crate::port::{PortBackend, PortKind, SerialConfig, SerialLink, SerialPortInfo};

const DUPLEX_CAPACITY: usize = 8192;

/// A control-line operation performed on a [`FakeBackend`] port.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControlCall {
    Break(bool),
    Dtr(bool),
    Rts(bool),
}

#[derive(Default)]
struct FakeState {
    present: BTreeMap<String, ()>,
    live: BTreeMap<String, Arc<Broken>>,
    peers: BTreeMap<String, DuplexStream>,
    opens: Vec<(String, SerialConfig)>,
    controls: Vec<ControlCall>,
    deny_permission: bool,
    fail_list: bool,
}

fn lock(state: &Mutex<FakeState>) -> MutexGuard<'_, FakeState> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Shared "device was yanked" flag of one open link, with the reader's waker
/// so an unplug wakes a pending read.
#[derive(Default)]
struct Broken {
    flag: AtomicBool,
    waker: Mutex<Option<Waker>>,
}

impl Broken {
    fn trip(&self) {
        self.flag.store(true, Ordering::SeqCst);
        if let Some(waker) = self
            .waker
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            waker.wake();
        }
    }

    fn is_tripped(&self) -> bool {
        self.flag.load(Ordering::SeqCst)
    }
}

/// Cloneable handle to a fake serial "bus"; clones share state.
#[derive(Clone, Default)]
pub struct FakeBackend {
    state: Arc<Mutex<FakeState>>,
}

impl FakeBackend {
    pub fn new() -> Self {
        Self::default()
    }

    /// Makes `path` available to enumerate and open.
    pub fn plug(&self, path: &str) {
        lock(&self.state).present.insert(path.into(), ());
    }

    /// Removes `path` and breaks its live link, as pulling a USB adapter
    /// does: pending and future reads and writes fail with `BrokenPipe`
    /// (which [`is_unplug_error`](crate::port::is_unplug_error) recognises).
    pub fn unplug(&self, path: &str) {
        let mut state = lock(&self.state);
        state.present.remove(path);
        state.peers.remove(path);
        if let Some(broken) = state.live.remove(path) {
            broken.trip();
        }
    }

    /// Makes every subsequent open fail with `PermissionDenied`.
    pub fn deny_permission(&self, deny: bool) {
        lock(&self.state).deny_permission = deny;
    }

    /// Makes enumeration fail.
    pub fn fail_listing(&self, fail: bool) {
        lock(&self.state).fail_list = fail;
    }

    /// Takes the device-side half of the most recent open of `path`.
    pub fn take_peer(&self, path: &str) -> Option<DuplexStream> {
        lock(&self.state).peers.remove(path)
    }

    /// Every `(path, config)` this backend was asked to open, in order.
    pub fn opens(&self) -> Vec<(String, SerialConfig)> {
        lock(&self.state).opens.clone()
    }

    /// Every control-line call made on any port of this backend, in order.
    pub fn control_calls(&self) -> Vec<ControlCall> {
        lock(&self.state).controls.clone()
    }
}

impl PortBackend for FakeBackend {
    type Link = FakeLink;

    fn list(&self) -> io::Result<Vec<SerialPortInfo>> {
        let state = lock(&self.state);
        if state.fail_list {
            return Err(io::Error::other("enumeration failed"));
        }
        Ok(state
            .present
            .keys()
            .map(|path| SerialPortInfo {
                path: path.clone(),
                kind: PortKind::Unknown,
            })
            .collect())
    }

    fn open(&self, path: &str, config: &SerialConfig) -> io::Result<Self::Link> {
        let mut state = lock(&self.state);
        state.opens.push((path.into(), *config));
        if state.deny_permission {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        if !state.present.contains_key(path) {
            return Err(io::ErrorKind::NotFound.into());
        }
        let (ours, theirs) = tokio::io::duplex(DUPLEX_CAPACITY);
        let broken = Arc::new(Broken::default());
        state.live.insert(path.into(), broken.clone());
        state.peers.insert(path.into(), theirs);
        Ok(FakeLink {
            io: ours,
            broken,
            state: self.state.clone(),
        })
    }
}

/// The open-port half of a [`FakeBackend`] connection.
pub struct FakeLink {
    io: DuplexStream,
    broken: Arc<Broken>,
    state: Arc<Mutex<FakeState>>,
}

impl FakeLink {
    fn record(&self, call: ControlCall) -> io::Result<()> {
        if self.broken.is_tripped() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        lock(&self.state).controls.push(call);
        Ok(())
    }
}

impl SerialLink for FakeLink {
    fn set_break(&mut self, asserted: bool) -> io::Result<()> {
        self.record(ControlCall::Break(asserted))
    }

    fn set_dtr(&mut self, level: bool) -> io::Result<()> {
        self.record(ControlCall::Dtr(level))
    }

    fn set_rts(&mut self, level: bool) -> io::Result<()> {
        self.record(ControlCall::Rts(level))
    }
}

impl AsyncRead for FakeLink {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.broken.is_tripped() {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        *this
            .broken
            .waker
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(cx.waker().clone());
        // Re-check after registering, so a trip racing the registration is
        // not missed.
        if this.broken.is_tripped() {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        Pin::new(&mut this.io).poll_read(cx, buf)
    }
}

impl AsyncWrite for FakeLink {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.broken.is_tripped() {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        Pin::new(&mut this.io).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }
}
