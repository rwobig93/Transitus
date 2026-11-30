//! Process-wide graphics device loss and renderer rebuild state.
//!
//! The vendored `iced_wgpu` reports a lost device here ([`install_loss_callback`]), the vendored
//! `iced_winit` rebuilds the renderer and reports the [`Outcome`], and the app reads both.
//!
//! - [`DeviceLoss`] counts lost devices and keeps the latest [`LossRecord`].
//! - [`Rebuild`] keeps the latest rebuild [`Outcome`] and takes rebuild requests.
//! - [`policy::RebuildPolicy`] decides when to recover a surface, rebuild, retry or give up.
//!
//! One event loop draws every window, so the state is process-wide. Every lock tolerates
//! poisoning: a panic while a record is written must not stop later reports.

pub mod backend;
pub mod display;
pub mod policy;

use std::panic::{self, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Instant;

pub use policy::{Action, RebuildPolicy, RebuildResult, SurfaceFailure};

/// Log target of the device-lost line.
pub const LOSS_LOG_TARGET: &str = "iced_wgpu::recovery";

/// The current time, injectable so time-based rules can be tested with a fake clock.
pub trait Clock {
    fn now(&self) -> Instant;
}

/// [`Clock`] backed by [`Instant::now`].
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Instant {
        Instant::now()
    }
}

/// One lost device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LossRecord {
    /// The [`DeviceLoss::generation`] this loss produced.
    pub generation: u64,
    pub at: Instant,
    /// wgpu's `DeviceLostReason`, as text.
    pub reason: String,
    pub message: String,
}

/// How a renderer rebuild ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Drawing on a GPU again.
    Rebuilt { backend: String, adapter: String },
    /// Drawing with the software renderer; the GPU is retried.
    Degraded { backend: String },
    /// No renderer could be created; retried with backoff.
    Failed { error: String },
    /// Too many rebuilds in a short time; the renderer stays stopped.
    GaveUp,
}

/// The state behind [`DeviceLoss`] and [`Rebuild`]: one process-wide instance, and separate
/// instances in tests.
#[derive(Debug)]
pub struct RecoveryState {
    generation: AtomicU64,
    last_loss: Mutex<Option<LossRecord>>,
    outcome_version: AtomicU64,
    last_outcome: Mutex<Option<Outcome>>,
    rebuild_requested: AtomicBool,
}

impl Default for RecoveryState {
    fn default() -> Self {
        Self::new()
    }
}

impl RecoveryState {
    pub const fn new() -> Self {
        Self {
            generation: AtomicU64::new(0),
            last_loss: Mutex::new(None),
            outcome_version: AtomicU64::new(0),
            last_outcome: Mutex::new(None),
            rebuild_requested: AtomicBool::new(false),
        }
    }

    /// Records a lost device and returns the new generation.
    pub fn report_loss(&self, reason: &str, message: &str) -> u64 {
        // The record is written under the lock that bumps the generation, so `last_loss` never
        // lags behind a generation a reader has already seen.
        let mut last = lock(&self.last_loss);
        let generation = self.generation.fetch_add(1, Ordering::AcqRel) + 1;
        *last = Some(LossRecord {
            generation,
            at: Instant::now(),
            reason: reason.to_owned(),
            message: message.to_owned(),
        });
        generation
    }

    /// Lost devices so far; it only grows.
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    pub fn last_loss(&self) -> Option<LossRecord> {
        lock(&self.last_loss).clone()
    }

    /// Records how a rebuild ended and returns the new outcome version.
    pub fn report_outcome(&self, outcome: Outcome) -> u64 {
        let mut last = lock(&self.last_outcome);
        *last = Some(outcome);
        self.outcome_version.fetch_add(1, Ordering::AcqRel) + 1
    }

    /// Grows by one per reported outcome, so a reader can tell a repeated outcome from no news.
    pub fn outcome_version(&self) -> u64 {
        self.outcome_version.load(Ordering::Acquire)
    }

    pub fn last_outcome(&self) -> Option<Outcome> {
        lock(&self.last_outcome).clone()
    }

    pub fn request_rebuild(&self) {
        self.rebuild_requested.store(true, Ordering::Release);
    }

    /// True once per request, however many requests arrived before it was taken.
    pub fn take_rebuild_request(&self) -> bool {
        self.rebuild_requested.swap(false, Ordering::AcqRel)
    }
}

static STATE: RecoveryState = RecoveryState::new();

/// The process-wide record of lost graphics devices.
pub struct DeviceLoss;

impl DeviceLoss {
    /// Records a lost device and returns the new [`DeviceLoss::generation`].
    pub fn report(reason: &str, message: &str) -> u64 {
        STATE.report_loss(reason, message)
    }

    /// Lost devices in this process; it only grows.
    pub fn generation() -> u64 {
        STATE.generation()
    }

    pub fn last() -> Option<LossRecord> {
        STATE.last_loss()
    }
}

/// The process-wide record of renderer rebuilds.
pub struct Rebuild;

impl Rebuild {
    pub fn report_outcome(outcome: Outcome) -> u64 {
        STATE.report_outcome(outcome)
    }

    pub fn outcome_version() -> u64 {
        STATE.outcome_version()
    }

    pub fn last_outcome() -> Option<Outcome> {
        STATE.last_outcome()
    }

    /// Asks the event loop to rebuild the renderer at its next iteration.
    pub fn request() {
        STATE.request_rebuild();
    }

    pub fn take_request() -> bool {
        STATE.take_rebuild_request()
    }
}

/// Makes `device` set `lost` and report to [`DeviceLoss`] when it is lost.
///
/// wgpu 27 calls the callback once per device: synchronously from the call that met a lost
/// device, or, after `Device::destroy`, from the next poll that finds the queue empty. It
/// replaces any callback set before.
pub fn install_loss_callback(device: &wgpu::Device, lost: Arc<AtomicBool>) {
    device.set_device_lost_callback(move |reason, message| {
        lost.store(true, Ordering::Release);
        let reason = format!("{reason:?}");
        let _ = DeviceLoss::report(&reason, &message);
        if message.is_empty() {
            log::error!(target: LOSS_LOG_TARGET, "GPU device lost ({reason})");
        } else {
            log::error!(target: LOSS_LOG_TARGET, "GPU device lost ({reason}): {message}");
        }
    });
}

/// Releases a surface frame of a lost device without a panic and without leaking it.
///
/// wgpu 27 `SurfaceTexture::present` and the discard in its `Drop` panic once the device is lost.
/// The swapchain image is freed first with `Texture::destroy`, which wgpu-core accepts on a lost
/// device: otherwise the surface keeps the acquired image, and dropping the surface later panics
/// in wgpu-hal's Vulkan unconfigure (the image still holds its acquire semaphore) or keeps a
/// DXGI back buffer referenced. Then the frame is dropped while unwinding, where the discard is
/// skipped.
pub fn release_dead_frame(frame: wgpu::SurfaceTexture) {
    frame.texture.destroy();
    drop_while_unwinding(frame);
}

/// Drops `value` while the thread unwinds from [`panic::resume_unwind`], which does not run the
/// panic hook, so nothing is reported.
fn drop_while_unwinding<T>(value: T) {
    struct Release;

    let _ = panic::catch_unwind(AssertUnwindSafe(move || {
        let _value = value;
        panic::resume_unwind(Box::new(Release));
    }));
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_report_adds_one_generation() {
        let state = RecoveryState::new();
        assert_eq!(state.generation(), 0);
        assert_eq!(state.last_loss(), None);

        assert_eq!(state.report_loss("Unknown", "first"), 1);
        assert_eq!(state.generation(), 1);
        assert_eq!(state.report_loss("Destroyed", ""), 2);
        assert_eq!(state.generation(), 2);
    }

    #[test]
    fn the_last_record_is_the_latest_loss() {
        let state = RecoveryState::new();
        let _ = state.report_loss("Unknown", "Device lost: DXGI_ERROR_DEVICE_REMOVED");
        let _ = state.report_loss("Destroyed", "");

        let last = state.last_loss().expect("a loss was recorded");
        assert_eq!(last.generation, 2);
        assert_eq!(last.reason, "Destroyed");
        assert_eq!(last.message, "");
    }

    #[test]
    fn a_rebuild_request_is_taken_once() {
        let state = RecoveryState::new();
        assert!(!state.take_rebuild_request());

        state.request_rebuild();
        state.request_rebuild();
        assert!(state.take_rebuild_request());
        assert!(!state.take_rebuild_request());

        state.request_rebuild();
        assert!(state.take_rebuild_request());
    }

    #[test]
    fn concurrent_reports_are_all_counted() {
        let state = Arc::new(RecoveryState::new());
        let threads: Vec<_> = (0..8)
            .map(|index| {
                let state = Arc::clone(&state);
                std::thread::spawn(move || state.report_loss("Unknown", &format!("thread {index}")))
            })
            .collect();
        let mut generations: Vec<u64> = threads
            .into_iter()
            .map(|thread| thread.join().expect("reporter thread"))
            .collect();
        generations.sort_unstable();

        assert_eq!(state.generation(), 8);
        assert_eq!(generations, (1..=8).collect::<Vec<_>>());
        assert_eq!(state.last_loss().map(|record| record.generation), Some(8));
    }

    #[test]
    fn outcomes_keep_the_latest_and_count_versions() {
        let state = RecoveryState::new();
        assert_eq!((state.outcome_version(), state.last_outcome()), (0, None));

        let degraded = Outcome::Degraded {
            backend: "tiny-skia".into(),
        };
        assert_eq!(state.report_outcome(degraded.clone()), 1);
        assert_eq!(state.last_outcome(), Some(degraded.clone()));
        assert_eq!(state.report_outcome(degraded.clone()), 2);
        assert_eq!(state.last_outcome(), Some(degraded));

        let rebuilt = Outcome::Rebuilt {
            backend: "Dx12".into(),
            adapter: "NVIDIA GeForce RTX 5090".into(),
        };
        assert_eq!(state.report_outcome(rebuilt.clone()), 3);
        assert_eq!(state.last_outcome(), Some(rebuilt));
    }

    #[test]
    fn a_poisoned_record_still_takes_reports() {
        let state = Arc::new(RecoveryState::new());
        let poisoner = Arc::clone(&state);
        let _ = std::thread::spawn(move || {
            let _guard = poisoner.last_loss.lock().expect("unpoisoned");
            panic!("poison the loss record");
        })
        .join();
        assert!(state.last_loss.is_poisoned());

        assert_eq!(state.report_loss("Unknown", "after poison"), 1);
        assert_eq!(
            state.last_loss().map(|record| record.message),
            Some("after poison".to_owned())
        );
    }

    #[test]
    fn a_value_is_dropped_while_unwinding() {
        struct Frame(Arc<AtomicBool>);
        impl Drop for Frame {
            fn drop(&mut self) {
                self.0.store(std::thread::panicking(), Ordering::SeqCst);
            }
        }

        let dropped_while_panicking = Arc::new(AtomicBool::new(false));
        drop_while_unwinding(Frame(Arc::clone(&dropped_while_panicking)));

        assert!(dropped_while_panicking.load(Ordering::SeqCst));
        assert!(!std::thread::panicking(), "the unwind ends inside");
    }

    /// Needs a wgpu adapter (a software one such as WARP or llvmpipe is fine); run with
    /// `cargo test -p transitus-gpu-recovery -- --ignored gpu_loss`.
    #[test]
    #[ignore = "needs a GPU adapter"]
    fn gpu_loss_sets_the_flag_and_grows_the_generation() {
        let instance = wgpu::Instance::new(&wgpu::InstanceDescriptor::default());
        let Ok(adapter) =
            block_on(instance.request_adapter(&wgpu::RequestAdapterOptions::default()))
        else {
            eprintln!("no wgpu adapter available; skipped");
            return;
        };
        let (device, queue) =
            block_on(adapter.request_device(&wgpu::DeviceDescriptor::default())).expect("device");
        let lost = Arc::new(AtomicBool::new(false));
        install_loss_callback(&device, Arc::clone(&lost));
        let before = DeviceLoss::generation();

        device.destroy();
        queue.submit(std::iter::empty());
        let _ = device.poll(wgpu::PollType::wait_indefinitely());

        assert!(lost.load(Ordering::Acquire), "the lost callback fired");
        assert!(DeviceLoss::generation() > before);
        let last = DeviceLoss::last().expect("the loss was recorded");
        assert_eq!(last.reason, "Destroyed");
    }

    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        let mut future = std::pin::pin!(future);
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        loop {
            if let std::task::Poll::Ready(value) = future.as_mut().poll(&mut context) {
                return value;
            }
            std::thread::yield_now();
        }
    }
}
