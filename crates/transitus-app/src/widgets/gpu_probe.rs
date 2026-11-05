//! An invisible shader widget that watches the graphics device.
//!
//! iced creates a shader widget's [`Pipeline`] once per device, so [`GpuProbe::snapshot`] tells
//! how many devices this process has used (`device_generation`) and whether frames are still being
//! prepared. The widget is 1x1 logical pixel, takes no event, draws nothing and has no mouse
//! interaction.
//!
//! The dev-only `gpu-fault-injection` feature adds the means to lose the device on purpose, so
//! the device-loss paths can be reproduced without a driver change or admin rights:
//! `TRANSITUS_DEV_GPU_FAULT=present:<secs>` destroys the device inside the first frame prepared
//! after that time (between acquiring the surface texture and presenting it, the panic path of a
//! real loss), and `idle:<secs>` destroys it from a thread between frames (the path where every
//! later present fails). `hang:<secs>` blocks the UI thread for that long once, ten seconds after
//! the start (for the UI watchdog).

use std::sync::Mutex;
use std::sync::PoisonError;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use iced::widget::Shader;
use iced::widget::shader::{self, Viewport};
use iced::{Element, Length, Rectangle, mouse, wgpu};

/// What the probe has seen in this process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub struct ProbeSnapshot {
    /// Devices whose pipeline was created; a new device after a loss makes it grow.
    pub device_generation: u64,
    pub frames_prepared: u64,
    pub last_prepare: Option<Instant>,
}

/// The counters behind [`ProbeSnapshot`].
pub struct ProbeCounters {
    device_generation: AtomicU64,
    frames_prepared: AtomicU64,
    last_prepare: Mutex<Option<Instant>>,
}

impl ProbeCounters {
    pub const fn new() -> Self {
        Self {
            device_generation: AtomicU64::new(0),
            frames_prepared: AtomicU64::new(0),
            last_prepare: Mutex::new(None),
        }
    }

    pub fn device_created(&self) {
        self.device_generation.fetch_add(1, Ordering::Relaxed);
    }

    pub fn frame_prepared(&self) {
        self.frames_prepared.fetch_add(1, Ordering::Relaxed);
        *self
            .last_prepare
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(Instant::now());
    }

    pub fn snapshot(&self) -> ProbeSnapshot {
        ProbeSnapshot {
            device_generation: self.device_generation.load(Ordering::Relaxed),
            frames_prepared: self.frames_prepared.load(Ordering::Relaxed),
            last_prepare: *self
                .last_prepare
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        }
    }
}

static COUNTERS: ProbeCounters = ProbeCounters::new();

/// The invisible widget; put one over every window's content.
pub struct GpuProbe;

impl GpuProbe {
    pub fn element<'a, Message: 'a>() -> Element<'a, Message> {
        Shader::new(Program)
            .width(Length::Fixed(1.0))
            .height(Length::Fixed(1.0))
            .into()
    }

    /// What the probe has seen so far in this process.
    #[allow(dead_code)]
    pub fn snapshot() -> ProbeSnapshot {
        COUNTERS.snapshot()
    }
}

struct Program;

impl<Message> shader::Program<Message> for Program {
    type State = ();
    type Primitive = Primitive;

    fn draw(&self, _state: &(), _cursor: mouse::Cursor, _bounds: Rectangle) -> Primitive {
        Primitive
    }
}

#[derive(Debug)]
struct Primitive;

impl shader::Primitive for Primitive {
    type Pipeline = Pipeline;

    fn prepare(
        &self,
        _pipeline: &mut Pipeline,
        _device: &wgpu::Device,
        _queue: &wgpu::Queue,
        _bounds: &Rectangle,
        _viewport: &Viewport,
    ) {
        COUNTERS.frame_prepared();
        #[cfg(feature = "gpu-fault-injection")]
        fault::FaultInjection::on_prepare(_device);
    }

    /// Nothing to draw; `true` keeps the layer's render pass open for the items after it.
    fn draw(&self, _pipeline: &Pipeline, _pass: &mut wgpu::RenderPass<'_>) -> bool {
        true
    }
}

struct Pipeline;

impl shader::Pipeline for Pipeline {
    fn new(_device: &wgpu::Device, _queue: &wgpu::Queue, _format: wgpu::TextureFormat) -> Self {
        COUNTERS.device_created();
        #[cfg(feature = "gpu-fault-injection")]
        fault::FaultInjection::on_device(_device);
        Self
    }
}

#[cfg(feature = "gpu-fault-injection")]
pub use fault::FaultInjection;

#[cfg(feature = "gpu-fault-injection")]
mod fault {
    use std::sync::{Mutex, OnceLock, PoisonError};
    use std::time::{Duration, Instant};

    use iced::wgpu;

    /// Embedded in every build with this feature, so a scan of a binary tells whether it has the
    /// hook (`tests/update_hooks_release_guard.rs`).
    pub const MARKER: &str = "TRANSITUS-DEV-GPU-FAULT-ENABLED";

    const ENV: &str = "TRANSITUS_DEV_GPU_FAULT";

    /// How long after the start the hang happens.
    const HANG_AFTER: Duration = Duration::from_secs(10);

    /// When and how the device is destroyed.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum FaultPlan {
        /// Inside the first frame prepared after the delay.
        Present(Duration),
        /// From a thread after the delay, between frames.
        Idle(Duration),
        /// One message handler of the UI thread sleeps this long, [`HANG_AFTER`] after the start.
        Hang(Duration),
    }

    impl FaultPlan {
        /// `present:<secs>`, `idle:<secs>` or `hang:<secs>`.
        pub fn parse(text: &str) -> Option<Self> {
            let (mode, seconds) = text.trim().split_once(':')?;
            let delay = Duration::from_secs(seconds.trim().parse().ok()?);
            match mode.trim() {
                "present" => Some(Self::Present(delay)),
                "idle" => Some(Self::Idle(delay)),
                "hang" => Some(Self::Hang(delay)),
                _ => None,
            }
        }
    }

    struct State {
        plan: Option<FaultPlan>,
        started: Instant,
        device: Mutex<Option<wgpu::Device>>,
        fired: std::sync::atomic::AtomicBool,
        idle_thread: std::sync::Once,
        hung: std::sync::atomic::AtomicBool,
    }

    /// Reads the plan once, on the first device.
    fn state() -> &'static State {
        static STATE: OnceLock<State> = OnceLock::new();
        STATE.get_or_init(|| {
            let plan = std::env::var(ENV).ok().and_then(|text| {
                let plan = FaultPlan::parse(&text);
                if plan.is_none() {
                    tracing::warn!(target: "transitus::graphics", "{MARKER}: ignoring {ENV}={text}, expected present:<secs>, idle:<secs> or hang:<secs>");
                }
                plan
            });
            if let Some(plan) = plan {
                tracing::warn!(target: "transitus::graphics", "{MARKER}: this build destroys the graphics device on purpose ({plan:?})");
            }
            State {
                plan,
                started: Instant::now(),
                device: Mutex::new(None),
                fired: std::sync::atomic::AtomicBool::new(false),
                idle_thread: std::sync::Once::new(),
                hung: std::sync::atomic::AtomicBool::new(false),
            }
        })
    }

    impl State {
        /// Destroys the stored device (or `device`), once.
        fn destroy(&self, device: Option<&wgpu::Device>, how: &str) {
            if self.fired.swap(true, std::sync::atomic::Ordering::Relaxed) {
                return;
            }
            let stored = self
                .device
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take();
            if let Some(device) = device.cloned().or(stored) {
                tracing::warn!(target: "transitus::graphics", "{MARKER}: destroying the graphics device ({how})");
                device.destroy();
            }
        }
    }

    pub struct FaultInjection;

    impl FaultInjection {
        /// A pipeline was created for `device`: remember it, and start the idle timer.
        pub fn on_device(device: &wgpu::Device) {
            let state = state();
            *state.device.lock().unwrap_or_else(PoisonError::into_inner) = Some(device.clone());
            if let Some(FaultPlan::Idle(delay)) = state.plan {
                state.idle_thread.call_once(|| {
                    std::thread::spawn(move || {
                        std::thread::sleep(delay);
                        state.destroy(None, "between frames");
                    });
                });
            }
        }

        /// A message reached `App::update`: the hang plan blocks the UI thread, once.
        pub fn on_update() {
            let state = state();
            if let Some(FaultPlan::Hang(length)) = state.plan
                && state.started.elapsed() >= HANG_AFTER
                && !state.hung.swap(true, std::sync::atomic::Ordering::Relaxed)
            {
                tracing::warn!(target: "transitus::graphics", "{MARKER}: blocking the UI thread for {} s", length.as_secs());
                std::thread::sleep(length);
            }
        }

        /// A frame is being prepared, after its surface texture was acquired.
        pub fn on_prepare(device: &wgpu::Device) {
            let state = state();
            if let Some(FaultPlan::Present(delay)) = state.plan
                && state.started.elapsed() >= delay
            {
                state.destroy(Some(device), "while a frame is prepared");
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn the_plan_accepts_both_modes_and_rejects_anything_else() {
            assert_eq!(
                FaultPlan::parse("present:5"),
                Some(FaultPlan::Present(Duration::from_secs(5)))
            );
            assert_eq!(
                FaultPlan::parse("idle:0"),
                Some(FaultPlan::Idle(Duration::ZERO))
            );
            assert_eq!(
                FaultPlan::parse("hang:30"),
                Some(FaultPlan::Hang(Duration::from_secs(30)))
            );
            for bad in [
                "soon",
                "",
                "idle",
                "idle:",
                "idle:-1",
                "later:3",
                "present:x",
            ] {
                assert_eq!(FaultPlan::parse(bad), None, "{bad}");
            }
        }

        #[test]
        fn the_marker_names_the_feature() {
            assert_eq!(MARKER, "TRANSITUS-DEV-GPU-FAULT-ENABLED");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_count_devices_and_frames() {
        let counters = ProbeCounters::new();
        assert_eq!(
            counters.snapshot(),
            ProbeSnapshot {
                device_generation: 0,
                frames_prepared: 0,
                last_prepare: None
            }
        );

        counters.device_created();
        counters.frame_prepared();
        counters.frame_prepared();

        let snapshot = counters.snapshot();
        assert_eq!(snapshot.device_generation, 1);
        assert_eq!(snapshot.frames_prepared, 2);
        assert!(snapshot.last_prepare.is_some());
    }

    /// Needs a wgpu adapter (a software one such as WARP or llvmpipe is fine); run with
    /// `cargo test -p transitus-app -- --ignored gpu_loss`.
    #[test]
    #[ignore = "needs a GPU adapter"]
    fn gpu_loss_is_counted_per_device_and_a_destroyed_device_does_not_panic() {
        use shader::Pipeline as _;
        use std::sync::Arc;
        use std::sync::atomic::AtomicBool;

        let instance = wgpu::Instance::new(&wgpu::InstanceDescriptor::default());
        let Ok(adapter) =
            block_on(instance.request_adapter(&wgpu::RequestAdapterOptions::default()))
        else {
            eprintln!("no wgpu adapter available; skipped");
            return;
        };
        let request = || {
            block_on(adapter.request_device(&wgpu::DeviceDescriptor::default())).expect("device")
        };
        let (first, first_queue) = request();
        let (second, second_queue) = request();
        let format = wgpu::TextureFormat::Rgba8Unorm;

        // The pipeline registers its device with the process-wide counters; the generation
        // is measured as a difference so other users of them do not matter.
        let before = COUNTERS.snapshot().device_generation;
        let _ = Pipeline::new(&first, &first_queue, format);
        let _ = Pipeline::new(&second, &second_queue, format);
        assert_eq!(COUNTERS.snapshot().device_generation, before + 2);

        let lost = Arc::new(AtomicBool::new(false));
        let reason = Arc::new(Mutex::new(None));
        first.set_device_lost_callback({
            let (lost, reason) = (Arc::clone(&lost), Arc::clone(&reason));
            move |why, _message| {
                *reason.lock().expect("reason") = Some(why);
                lost.store(true, Ordering::SeqCst);
            }
        });
        first.destroy();
        first_queue.submit(std::iter::empty());
        let _ = first.poll(wgpu::PollType::wait_indefinitely());

        assert!(lost.load(Ordering::SeqCst), "the lost callback fired");
        assert_eq!(
            *reason.lock().expect("reason"),
            Some(wgpu::DeviceLostReason::Destroyed)
        );
    }

    /// The software plan asks for the fallback adapter: WARP on Windows, a CPU rasterizer such as
    /// llvmpipe elsewhere (skipped when there is none).
    #[test]
    #[ignore = "needs a software adapter"]
    fn gpu_loss_software_plan_returns_a_cpu_adapter() {
        use transitus_gpu_recovery::backend::{BackendChoice, BackendPlan, Platform};

        let plan = BackendPlan::for_choice(BackendChoice::Software, Platform::current(), None);
        let [attempt] = plan.attempts() else {
            panic!("the software plan has one attempt: {plan:?}");
        };
        let instance = wgpu::Instance::new(&wgpu::InstanceDescriptor {
            backends: attempt.backends,
            ..wgpu::InstanceDescriptor::default()
        });
        let options = wgpu::RequestAdapterOptions {
            force_fallback_adapter: attempt.force_fallback_adapter,
            ..wgpu::RequestAdapterOptions::default()
        };
        let Ok(adapter) = block_on(instance.request_adapter(&options)) else {
            if cfg!(windows) {
                panic!("WARP is part of Windows and must be available");
            }
            eprintln!("no software adapter available; skipped");
            return;
        };
        assert_eq!(adapter.get_info().device_type, wgpu::DeviceType::Cpu);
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
