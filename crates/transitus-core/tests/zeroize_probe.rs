//! Acceptance test: dropping a value that holds a `Secret<T>` (`T: Zeroize`) leaves the
//! backing heap memory zeroed.
//!
//! This is its own integration-test binary (rather than a unit test inside `transitus-core`)
//! so that the `#[global_allocator]` it installs only affects this one process, and so the
//! `unsafe` it needs stays out of the library crate entirely - `transitus-core`'s own lints
//! (`unsafe_code = "deny"`, inherited from the workspace) need no suppression.
//!
//! The probe allocator never reads memory *after* it has been deallocated (that would be
//! undefined behavior). Instead, it inspects the bytes about to be freed from inside
//! `dealloc`, before delegating to the real system allocator - at that point the allocation
//! is still live, and `Secret::drop` (which runs before the field's own `Drop`, i.e. before
//! its backing buffer is freed) has already zeroed it in place.
#![allow(unsafe_code)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use transitus_core::logging::Secret;

/// Address of the allocation the current test wants inspected at deallocation time; `0`
/// means "not currently watching anything".
static WATCH_PTR: AtomicUsize = AtomicUsize::new(0);
/// Number of leading bytes of the watched allocation to check for zeroing.
static WATCH_LEN: AtomicUsize = AtomicUsize::new(0);
/// Set once `dealloc` has actually seen the watched pointer, so the test can distinguish
/// "the memory was zeroed" from "the check never ran".
static OBSERVED: AtomicBool = AtomicBool::new(false);
/// Set to whether every watched byte was `0` at the moment of deallocation.
static WAS_ZEROED: AtomicBool = AtomicBool::new(false);

struct ProbeAlloc;

// SAFETY: every method here does exactly what `System`'s corresponding method does, with the
// same pointer/layout arguments it was given, and only adds a read of the still-live
// allocation inside `dealloc` before forwarding to `System::dealloc`. It therefore upholds
// `GlobalAlloc`'s safety contract exactly as `System` does; it never accesses memory once it
// has been handed to `System::dealloc`.
unsafe impl GlobalAlloc for ProbeAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: forwarding `layout` unchanged to `System::alloc`.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        let watched = WATCH_PTR.load(Ordering::SeqCst);
        if watched != 0 && watched == ptr as usize {
            let len = WATCH_LEN.load(Ordering::SeqCst).min(layout.size());
            // SAFETY: `ptr` is valid for reads of `len` bytes here - `dealloc` has not yet
            // forwarded to `System`, so the allocation described by `layout` is still live,
            // and `len <= layout.size()` was established by the test when it recorded this
            // allocation, before this deallocation could happen.
            let bytes = unsafe { std::slice::from_raw_parts(ptr, len) };
            WAS_ZEROED.store(bytes.iter().all(|&byte| byte == 0), Ordering::SeqCst);
            OBSERVED.store(true, Ordering::SeqCst);
            WATCH_PTR.store(0, Ordering::SeqCst);
        }
        // SAFETY: forwarding `ptr`/`layout` unchanged to `System::dealloc`.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: forwarding unchanged to `System::realloc`.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOC: ProbeAlloc = ProbeAlloc;

struct HoldsSecret {
    _label: String,
    secret: Secret<String>,
}

#[test]
fn dropping_a_secret_zeroes_its_backing_memory() {
    let payload = "zeroize-probe-sentinel-0123456789abcdef".to_string();
    let ptr = payload.as_ptr() as usize;
    let len = payload.len();
    let expected = payload.clone();

    let holder = HoldsSecret {
        _label: "probe".to_string(),
        secret: Secret::new(payload),
    };
    assert_eq!(holder.secret.expose_secret(), &expected);

    WATCH_PTR.store(ptr, Ordering::SeqCst);
    WATCH_LEN.store(len, Ordering::SeqCst);

    drop(holder);

    assert!(
        OBSERVED.load(Ordering::SeqCst),
        "the watched allocation was never observed being deallocated"
    );
    assert!(
        WAS_ZEROED.load(Ordering::SeqCst),
        "the secret's backing memory was not zeroed before deallocation"
    );
}
