//! Windows network changes through `NotifyIpInterfaceChange` (see `network`). `unsafe`: the
//! registration and its callback. The callback gets a pointer to a boxed sender that lives until
//! the registration is cancelled, and `CancelMibChangeNotify2` returns only after a running
//! callback has finished, so the sender is never used after it is freed.
#![allow(unsafe_code)]

use std::ffi::c_void;
use std::ptr;

use tokio::sync::mpsc;
use windows_sys::Win32::Foundation::{HANDLE, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CancelMibChangeNotify2, MIB_IPINTERFACE_ROW, NotifyIpInterfaceChange,
};
use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;

use super::NetworkWatcher;

/// Every IPv4 and IPv6 interface change, watched until the value is stopped or dropped.
#[derive(Default)]
pub struct InterfaceWatcher {
    registration: Option<Registration>,
}

struct Registration {
    handle: HANDLE,
    sender: *mut mpsc::UnboundedSender<()>,
}

// SAFETY: the handle is only passed to `CancelMibChangeNotify2` and the sender, which is
// `Send + Sync`, is only read through a shared reference until it is freed after the cancel.
unsafe impl Send for Registration {}

impl Registration {
    fn cancel(self) {
        // SAFETY: `handle` came from a successful `NotifyIpInterfaceChange` and is cancelled
        // once. The call waits for a callback in progress, after which nothing uses `sender`,
        // which was made by `Box::into_raw` and is freed here once.
        unsafe {
            CancelMibChangeNotify2(self.handle);
            drop(Box::from_raw(self.sender));
        }
    }
}

/// Called by Windows on one of its threads for every interface change.
unsafe extern "system" fn on_change(
    context: *const c_void,
    _row: *const MIB_IPINTERFACE_ROW,
    _kind: i32,
) {
    // SAFETY: `context` is the sender registered with this callback, alive until the
    // registration is cancelled.
    let sender = unsafe { &*context.cast::<mpsc::UnboundedSender<()>>() };
    let _ = sender.send(());
}

impl NetworkWatcher for InterfaceWatcher {
    fn start(&mut self) -> Option<mpsc::UnboundedReceiver<()>> {
        self.stop();
        let (sender, receiver) = mpsc::unbounded_channel();
        let sender = Box::into_raw(Box::new(sender));
        let mut handle: HANDLE = ptr::null_mut();
        // SAFETY: `on_change` matches the callback type; `sender` stays valid until
        // `Registration::cancel`; `handle` is a valid out pointer.
        let status = unsafe {
            NotifyIpInterfaceChange(
                AF_UNSPEC,
                Some(on_change),
                sender.cast(),
                false,
                &mut handle,
            )
        };
        if status != NO_ERROR {
            tracing::debug!(status, "the network change registration was refused");
            // SAFETY: the registration failed, so no callback can use the sender.
            drop(unsafe { Box::from_raw(sender) });
            return None;
        }
        self.registration = Some(Registration { handle, sender });
        Some(receiver)
    }

    fn stop(&mut self) {
        if let Some(registration) = self.registration.take() {
            registration.cancel();
        }
    }
}

impl Drop for InterfaceWatcher {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_registration_can_be_started_and_stopped_repeatedly() {
        let mut watcher = InterfaceWatcher::default();
        for _ in 0..3 {
            assert!(watcher.start().is_some());
            watcher.stop();
        }
        assert!(watcher.registration.is_none());
    }

    #[test]
    fn a_registration_is_released_when_the_watcher_is_dropped() {
        let mut watcher = InterfaceWatcher::default();
        let receiver = watcher.start().expect("registered");
        drop(watcher);
        drop(receiver);
    }
}
