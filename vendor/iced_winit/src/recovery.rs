//! Rebuilds the renderer in place after a lost graphics device (or a window surface that keeps
//! failing), following `transitus_gpu_recovery::RebuildPolicy`, and reports every outcome to
//! `transitus_gpu_recovery::Rebuild`.
use crate::Proxy;
use crate::core::window;
use crate::futures::futures::channel::oneshot;
use crate::graphics::compositor;
use crate::runtime::{self, Action};

use transitus_gpu_recovery::backend::{
    BackendPlan, HardwareProbe, is_software_adapter,
};
use transitus_gpu_recovery::policy::{
    STORM_REBUILDS, STORM_WINDOW, SURFACE_RECOVERY_INTERVAL,
};
use transitus_gpu_recovery::{
    DeviceLoss, Outcome, Rebuild, RebuildPolicy, RebuildResult, SurfaceFailure,
    policy,
};

use std::time::{Duration, Instant};

const LOG_TARGET: &str = "iced_winit::recovery";

/// `compositor::Information::backend` of iced's software renderer.
const SOFTWARE_BACKEND: &str = "tiny-skia";

/// The backend asked for while the software renderer draws, so a retry never settles for it.
const GPU_BACKEND: &str = "wgpu";

/// What to do with a window whose present failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SurfaceStep {
    /// Recreate or reconfigure the surface and redraw.
    Recover,
    /// Redraw next frame.
    Redraw,
    /// Redraw at this time, when another recovery is allowed.
    Wait(Instant),
    /// Leave the window to the rebuild (or to the stopped renderer).
    Stop,
}

/// Rebuild state of one event loop.
#[derive(Debug)]
pub(crate) struct Recovery {
    policy: RebuildPolicy<window::Id>,
    /// Why the next rebuild runs; `Some` while one is due.
    due: Option<String>,
    /// Nothing may be presented: the renderer is dead and no replacement exists yet.
    paused: bool,
    /// The software renderer draws; retries ask for the GPU only.
    degraded: bool,
    /// A software adapter (WARP, llvmpipe) draws through wgpu; the hardware is probed.
    software: bool,
    /// The retry that is due is a hardware probe.
    probe_due: bool,
    /// Alive while a probe rebuilds, so the rebuild asks for hardware adapters only.
    probe: Option<HardwareProbe>,
    attempt: u32,
}

impl Recovery {
    pub(crate) fn new() -> Self {
        Self {
            policy: RebuildPolicy::new(DeviceLoss::generation()),
            due: None,
            paused: false,
            degraded: false,
            software: false,
            probe_due: false,
            probe: None,
            attempt: 0,
        }
    }

    pub(crate) fn is_paused(&self) -> bool {
        self.paused
    }

    /// The backend for the next compositor.
    pub(crate) fn backend(&self) -> Option<&'static str> {
        self.degraded.then_some(GPU_BACKEND)
    }

    /// Reads the process-wide loss generation, rebuild requests and the retry timer; the reason
    /// when a rebuild should run now.
    pub(crate) fn take_due<M: Send + 'static>(
        &mut self,
        proxy: &Proxy<M>,
    ) -> Option<String> {
        self.observe_loss(proxy);

        if Rebuild::take_request() {
            let action = self.policy.rebuild_requested();
            self.apply(action, || "rebuild requested".to_owned(), proxy);
        }

        let action = self.policy.retry_due();
        let probe = self.software
            && action == policy::Action::Rebuild
            && self.due.is_none();
        self.apply(action, || "retrying".to_owned(), proxy);
        self.probe_due = probe;

        self.due.take()
    }

    pub(crate) fn surface_failed<M: Send + 'static>(
        &mut self,
        id: window::Id,
        error: &compositor::SurfaceError,
        proxy: &Proxy<M>,
    ) -> SurfaceStep {
        self.observe_loss(proxy);

        if self.due.is_some() {
            wake(proxy);
            return SurfaceStep::Stop;
        }

        let failure = match error {
            compositor::SurfaceError::Lost => SurfaceFailure::Lost,
            compositor::SurfaceError::Outdated => SurfaceFailure::Outdated,
            compositor::SurfaceError::Timeout => SurfaceFailure::Timeout,
            compositor::SurfaceError::Other
            | compositor::SurfaceError::OutOfMemory => SurfaceFailure::Other,
        };

        match self.policy.surface_failed(id, failure) {
            policy::Action::RecoverSurface(_) => {
                log::warn!(
                    target: LOG_TARGET,
                    "recovering the surface of window {id:?} after {error:?}"
                );
                SurfaceStep::Recover
            }
            policy::Action::None if self.policy.has_given_up() => {
                SurfaceStep::Stop
            }
            policy::Action::None if failure == SurfaceFailure::Timeout => {
                SurfaceStep::Redraw
            }
            policy::Action::None => {
                SurfaceStep::Wait(Instant::now() + SURFACE_RECOVERY_INTERVAL)
            }
            action => {
                self.apply(
                    action,
                    || {
                        format!(
                            "the surface of window {id:?} keeps failing ({error:?})"
                        )
                    },
                    proxy,
                );
                if self.due.is_some() {
                    wake(proxy);
                }
                SurfaceStep::Stop
            }
        }
    }

    pub(crate) fn presented(&mut self, id: window::Id) {
        self.policy.presented(id);
    }

    pub(crate) fn begin(&mut self, reason: &str) {
        self.attempt += 1;
        if std::mem::take(&mut self.probe_due) {
            self.probe = Some(HardwareProbe::begin());
        }
        log::warn!(
            target: LOG_TARGET,
            "rebuilding renderer (attempt {}, backend {}): {reason}",
            self.attempt,
            self.backend().unwrap_or("any"),
        );
    }

    /// The first compositor of the event loop: a software adapter is probed for hardware.
    pub(crate) fn started<M: Send + 'static>(
        &mut self,
        information: &compositor::Information,
        proxy: &Proxy<M>,
    ) {
        if self.drawing_in_software(information) {
            log::warn!(
                target: LOG_TARGET,
                "drawing on the software adapter {}; the hardware is probed",
                information.adapter,
            );
            self.software = true;
            let action = self.policy.rebuild_done(RebuildResult::Software);
            self.apply(action, || "retrying".to_owned(), proxy);
        }
    }

    /// Whether a probe's new renderer is worth the switch; a probe that landed on a software
    /// adapter again is dropped and the working renderer stays.
    pub(crate) fn accepts<M: Send + 'static>(
        &mut self,
        information: &compositor::Information,
        proxy: &Proxy<M>,
    ) -> bool {
        if self.probe.is_none() || !is_software_adapter(&information.adapter) {
            return true;
        }
        self.probe = None;
        log::info!(
            target: LOG_TARGET,
            "no hardware adapter yet ({}); keeping the current renderer",
            information.adapter,
        );
        let action = self.policy.rebuild_done(RebuildResult::Software);
        self.apply(action, || "retrying".to_owned(), proxy);
        false
    }

    fn drawing_in_software(
        &self,
        information: &compositor::Information,
    ) -> bool {
        information.backend != SOFTWARE_BACKEND
            && is_software_adapter(&information.adapter)
            && BackendPlan::global().has_hardware()
    }

    /// No window is open: the next window creates a new compositor.
    pub(crate) fn nothing_to_rebuild(&mut self) {
        log::info!(
            target: LOG_TARGET,
            "no window to rebuild; the next window creates a new renderer"
        );
        self.paused = false;
        let _ = self.policy.rebuild_done(RebuildResult::Rebuilt);
    }

    pub(crate) fn rebuilt<M: Send + 'static>(
        &mut self,
        information: compositor::Information,
        proxy: &Proxy<M>,
    ) {
        self.probe = None;
        let software = self.drawing_in_software(&information);
        let compositor::Information { adapter, backend } = information;
        self.paused = false;

        if backend == SOFTWARE_BACKEND {
            self.software = false;
            self.degraded = true;
            log::warn!(
                target: LOG_TARGET,
                "renderer rebuilt without a GPU ({backend}, attempt {}); the GPU is retried",
                self.attempt,
            );
            let _ = Rebuild::report_outcome(Outcome::Degraded { backend });
            let action = self.policy.rebuild_done(RebuildResult::Degraded);
            self.apply(action, || "retrying".to_owned(), proxy);
        } else if software {
            self.degraded = false;
            self.software = true;
            log::warn!(
                target: LOG_TARGET,
                "renderer rebuilt on the software adapter {adapter} ({backend}, attempt {}); the hardware is probed",
                self.attempt,
            );
            let _ = Rebuild::report_outcome(Outcome::Degraded { backend });
            let action = self.policy.rebuild_done(RebuildResult::Software);
            self.apply(action, || "retrying".to_owned(), proxy);
        } else {
            self.degraded = false;
            self.software = false;
            log::info!(
                target: LOG_TARGET,
                "Rebuilt renderer on {adapter} ({backend}, attempt {})",
                self.attempt,
            );
            self.attempt = 0;
            let _ =
                Rebuild::report_outcome(Outcome::Rebuilt { backend, adapter });
            let _ = self.policy.rebuild_done(RebuildResult::Rebuilt);
        }
    }

    pub(crate) fn failed<M: Send + 'static>(
        &mut self,
        error: &crate::graphics::Error,
        proxy: &Proxy<M>,
    ) {
        log::warn!(
            target: LOG_TARGET,
            "rebuilding renderer failed (attempt {}): {error:?}",
            self.attempt,
        );

        // A failed probe leaves the working software renderer in place.
        if self.probe.take().is_some() {
            let action = self.policy.rebuild_done(RebuildResult::Software);
            self.apply(action, || "retrying".to_owned(), proxy);
            return;
        }

        // While the software renderer draws, a failed GPU retry changes nothing visible.
        if !self.degraded {
            self.paused = true;
            let _ = Rebuild::report_outcome(Outcome::Failed {
                error: format!("{error:?}"),
            });
        }

        let action = self.policy.rebuild_done(RebuildResult::Failed);
        self.apply(action, || "retrying".to_owned(), proxy);
    }

    fn observe_loss<M: Send + 'static>(&mut self, proxy: &Proxy<M>) {
        let action = self.policy.device_lost(DeviceLoss::generation());
        self.apply(
            action,
            || match DeviceLoss::last() {
                Some(loss) if loss.message.is_empty() => {
                    format!("GPU device lost ({})", loss.reason)
                }
                Some(loss) => {
                    format!(
                        "GPU device lost ({}): {}",
                        loss.reason, loss.message
                    )
                }
                None => "GPU device lost".to_owned(),
            },
            proxy,
        );
    }

    fn apply<M: Send + 'static>(
        &mut self,
        action: policy::Action<window::Id>,
        reason: impl FnOnce() -> String,
        proxy: &Proxy<M>,
    ) {
        match action {
            policy::Action::None | policy::Action::RecoverSurface(_) => {}
            policy::Action::Rebuild => {
                if self.due.is_none() {
                    self.due = Some(reason());
                }
            }
            policy::Action::ScheduleRetry(delay) => {
                log::info!(
                    target: LOG_TARGET,
                    "retrying the renderer in {delay:?}"
                );
                wake_after(proxy, delay);
            }
            policy::Action::GiveUp => {
                log::warn!(
                    target: LOG_TARGET,
                    "giving up on rebuilding the renderer: more than {STORM_REBUILDS} rebuilds \
                    within {STORM_WINDOW:?} ({})",
                    reason(),
                );
                self.due = None;
                self.paused = true;
                let _ = Rebuild::report_outcome(Outcome::GaveUp);
            }
        }
    }
}

/// Wakes the event loop, the same way the compositor creation re-polls the runtime.
fn wake<M: Send + 'static>(proxy: &Proxy<M>) {
    let (sender, _receiver) = oneshot::channel();

    proxy.send_action(Action::Window(runtime::window::Action::GetLatest(
        sender,
    )));
}

fn wake_after<M: Send + 'static>(proxy: &Proxy<M>, delay: Duration) {
    let proxy = proxy.clone();

    let spawned = std::thread::Builder::new()
        .name("iced_winit renderer retry".to_owned())
        .spawn(move || {
            std::thread::sleep(delay);
            wake(&proxy);
        });

    if let Err(error) = spawned {
        log::warn!(
            target: LOG_TARGET,
            "cannot schedule the renderer retry: {error}"
        );
    }
}
