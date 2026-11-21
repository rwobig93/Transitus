use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime};

use semver::Version;
use transitus_core::settings::UpdateMode;
use transitus_core::sync::MutexExt;

use super::types::{InstallerHandoff, LastCheck, Refusal, UpdateEvent, UpdateStatus};
use crate::check::{AvailableUpdate, UpdateSettings};
use crate::install::{ApplyTrigger, InstallKind};
use crate::schedule::SessionActivity;

/// What a running operation is doing; only an install that is applying cannot be cancelled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Phase {
    Checking,
    Installing,
    Applying,
}

/// The one operation that may run at a time.
pub(super) struct Operation {
    pub(super) id: u64,
    pub(super) phase: Phase,
    pub(super) cancel: Arc<AtomicBool>,
    /// The status before a check started, shown again when the check is cancelled.
    pub(super) before: UpdateStatus,
}

/// The worker's handle on a claimed operation.
#[derive(Clone, Debug)]
pub(super) struct Ticket {
    pub(super) id: u64,
    pub(super) cancel: Arc<AtomicBool>,
}

impl Ticket {
    pub(super) fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::SeqCst)
    }
}

/// State the commands read and the worker changes, behind one lock.
pub(super) struct Core {
    pub(super) status: UpdateStatus,
    pub(super) enabled: bool,
    pub(super) background: bool,
    /// The update mode is automatic; switched synchronously so an automatic install already
    /// downloading stops before it applies when the user picks notify.
    pub(super) auto_mode: bool,
    pub(super) shut_down: bool,
    pub(super) offered: Option<Arc<AvailableUpdate>>,
    /// The offered version may install without the user present (see
    /// `Worker::may_install_unattended`), so it may wait for the next start.
    pub(super) offered_unattended: bool,
    pub(super) operation: Option<Operation>,
    /// Set once an update is applied (`RestartRequired` or `InstallerLaunched`); kept for the
    /// rest of the run.
    pub(super) applied: Option<UpdateStatus>,
    pub(super) handoff: Option<InstallerHandoff>,
    pub(super) last_check: Option<LastCheck>,
    pub(super) events: Option<Sender<UpdateEvent>>,
    pub(super) next_id: u64,
}

impl Core {
    /// Sets the status and tells the observer, unless nothing changed.
    pub(super) fn emit(&mut self, status: UpdateStatus) {
        if self.status != status {
            self.status = status;
            self.announce();
        }
    }

    /// Tells the observer the current status.
    pub(super) fn announce(&self) {
        self.send(UpdateEvent::StateChanged(self.status.clone()));
    }

    pub(super) fn send(&self, event: UpdateEvent) {
        if let Some(events) = &self.events {
            let _ = events.send(event);
        }
    }

    pub(super) fn refusal(&self) -> Option<Refusal> {
        if self.shut_down {
            Some(Refusal::ShutDown)
        } else if !self.enabled {
            Some(Refusal::Disabled)
        } else {
            None
        }
    }

    pub(super) fn busy(&self) -> bool {
        self.operation.is_some()
    }

    pub(super) fn claim(&mut self, phase: Phase) -> Option<Ticket> {
        if self.busy() {
            return None;
        }
        self.next_id += 1;
        let cancel = Arc::new(AtomicBool::new(false));
        self.operation = Some(Operation {
            id: self.next_id,
            phase,
            cancel: Arc::clone(&cancel),
            before: self.status.clone(),
        });
        Some(Ticket {
            id: self.next_id,
            cancel,
        })
    }

    pub(super) fn is_current(&self, ticket: &Ticket) -> bool {
        self.operation.as_ref().is_some_and(|op| op.id == ticket.id)
    }

    pub(super) fn set_phase(&mut self, ticket: &Ticket, phase: Phase) {
        if let Some(op) = self.operation.as_mut().filter(|op| op.id == ticket.id) {
            op.phase = phase;
        }
    }

    pub(super) fn release(&mut self, ticket: &Ticket) {
        if self.is_current(ticket) {
            self.operation = None;
        }
    }

    /// Stops the running operation unless it is applying; `None` when nothing was stopped.
    pub(super) fn stop_operation(&mut self) -> Option<Operation> {
        if self
            .operation
            .as_ref()
            .is_none_or(|op| op.phase == Phase::Applying)
        {
            return None;
        }
        let op = self.operation.take()?;
        op.cancel.store(true, Ordering::SeqCst);
        Some(op)
    }

    pub(super) fn idle(&self) -> UpdateStatus {
        UpdateStatus::Idle {
            last_check: self.last_check.as_ref().map(|last| last.at),
        }
    }
}

pub(super) enum Job {
    Check {
        ticket: Ticket,
        origin: CheckOrigin,
    },
    Install {
        ticket: Ticket,
        update: Arc<AvailableUpdate>,
    },
    InstallOnNextStart {
        version: Version,
    },
    RemindLater {
        version: Version,
        delay: Duration,
    },
    Skip {
        version: Version,
    },
    SessionsChanged,
    Settings {
        settings: UpdateSettings,
        mode: UpdateMode,
    },
    Shutdown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CheckOrigin {
    /// The user asked: always reported, skip and reminder do not hide the result.
    Manual,
    Scheduled,
    /// Right after start, for an install deferred or postponed by the previous run.
    Startup,
}

/// Why an install runs without the user starting it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Unattended {
    /// The gate said `InstallNow`.
    Gate,
    /// The user asked for it at this start.
    NextStart,
}

pub(super) struct InstallPlan {
    pub(super) update: Arc<AvailableUpdate>,
    pub(super) trigger: ApplyTrigger,
    pub(super) unattended: Option<Unattended>,
}

pub(super) struct Shared {
    pub(super) core: Mutex<Core>,
    pub(super) jobs: Sender<Job>,
    pub(super) sessions: Arc<dyn SessionActivity>,
    pub(super) kind: InstallKind,
    pub(super) running: Version,
    /// Signalled by the worker when it has stopped.
    pub(super) stopped: Mutex<Option<Receiver<()>>>,
}

impl Shared {
    pub(super) fn lock(&self) -> MutexGuard<'_, Core> {
        self.core.lock_recover()
    }

    pub(super) fn send(&self, job: Job) {
        let _ = self.jobs.send(job);
    }

    /// A scheduled check is due: start one unless anything else runs or checks are off.
    pub(super) fn scheduled_tick(&self) {
        let mut core = self.lock();
        if core.refusal().is_some() || !core.background {
            return;
        }
        match core.claim(Phase::Checking) {
            Some(ticket) => self.send(Job::Check {
                ticket,
                origin: CheckOrigin::Scheduled,
            }),
            None => tracing::debug!("a scheduled update check waits for a running operation"),
        }
    }

    pub(super) fn last_check_at(&self) -> Option<SystemTime> {
        self.lock().last_check.as_ref().map(|last| last.at)
    }

    /// Stops the service; `wait` bounds how long to wait for the worker.
    pub(super) fn shut_down(&self, wait: Duration) {
        {
            let mut core = self.lock();
            if !core.shut_down {
                core.shut_down = true;
                if core.stop_operation().is_some() {
                    tracing::info!("update operation cancelled for shutdown");
                }
                core.events = None;
                self.send(Job::Shutdown);
            }
        }
        let stopped = self.stopped.lock_recover().take();
        if let Some(stopped) = stopped
            && !wait.is_zero()
            && stopped.recv_timeout(wait) == Err(mpsc::RecvTimeoutError::Timeout)
        {
            tracing::warn!("the update worker is still busy; not waiting for it");
        }
    }
}
