//! Whether a due run may start: the one rule for the administrator's policy, the user's pause,
//! built-in scripts, scripts that are gone and runs that would overlap.
//!
//! The switches are shared flags read on every call, as the button bars' built-in gate reads
//! its own, so a policy reload or a changed setting applies to the next due run without a
//! restart.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use transitus_core::model::ScriptIdentity;
use transitus_script::host::BuiltinRunGate;

use super::planner::DueRun;
use super::power::{PowerSource, SystemPower};
use super::skip::SkipReason;

/// What a due run may do now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admission {
    Start,
    Skip(SkipReason),
}

/// Where a script stands for a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScriptPresence {
    Ready,
    Missing,
    /// No engine runs it.
    NoEngine,
}

/// What the gate needs to know of the scripts.
pub trait TriggerScripts {
    fn presence(&self, identity: &ScriptIdentity) -> ScriptPresence;
    /// Whether a run of `identity` is under way, whoever started it.
    fn is_running(&self, identity: &ScriptIdentity) -> bool;
}

/// The switches a due run must pass.
#[derive(Clone, Debug)]
pub struct TriggerGate {
    /// The administrator's policy turns triggers off; it wins over the user's pause.
    forbidden: Arc<AtomicBool>,
    /// The user paused every trigger.
    paused: Arc<AtomicBool>,
    /// Built-in scripts may run through a gated entry point.
    builtin_runs: Arc<AtomicBool>,
    /// Where AC-only runs learn whether the computer is on battery.
    power: Arc<dyn PowerSource>,
}

impl TriggerGate {
    pub fn new(
        forbidden: Arc<AtomicBool>,
        paused: Arc<AtomicBool>,
        builtin_runs: Arc<AtomicBool>,
    ) -> Self {
        Self {
            forbidden,
            paused,
            builtin_runs,
            power: Arc::new(SystemPower),
        }
    }

    /// The gate reading `power` instead of the operating system's power source.
    #[cfg(test)]
    pub fn with_power(mut self, power: Arc<dyn PowerSource>) -> Self {
        self.power = power;
        self
    }

    /// Pauses (`true`) or resumes every trigger from the next due run on; returns whether they
    /// were paused before.
    pub fn set_paused(&self, paused: bool) -> bool {
        self.paused.swap(paused, Ordering::Relaxed)
    }

    /// Whether the user's pause is on.
    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::Relaxed)
    }

    /// Whether `due` may start now, the switches read now. A built-in script is held to the
    /// same rule as a button bar's hook.
    pub fn admit(&self, due: &DueRun, scripts: &dyn TriggerScripts) -> Admission {
        let identity = &due.identity;
        let skip = if self.forbidden.load(Ordering::Relaxed) {
            SkipReason::PolicyOff
        } else if self.paused.load(Ordering::Relaxed) {
            SkipReason::PausedByUser
        } else if BuiltinRunGate::new(self.builtin_runs.load(Ordering::Relaxed))
            .check(identity.as_str())
            .is_err()
        {
            SkipReason::BuiltinNotAllowed
        } else {
            match scripts.presence(identity) {
                ScriptPresence::Missing => SkipReason::ScriptMissing,
                ScriptPresence::NoEngine => SkipReason::EngineUnavailable,
                ScriptPresence::Ready if scripts.is_running(identity) => SkipReason::AlreadyRunning,
                ScriptPresence::Ready if due.ac_power_only && !self.power.on_ac() => {
                    SkipReason::OnBattery
                }
                ScriptPresence::Ready => return Admission::Start,
            }
        };
        Admission::Skip(skip)
    }
}

#[cfg(test)]
mod trigger_gate {
    use std::collections::BTreeSet;
    use std::time::Duration;

    use transitus_core::model::TriggerKind;

    use super::*;

    #[derive(Default)]
    struct Scripts {
        missing: BTreeSet<String>,
        no_engine: BTreeSet<String>,
        running: BTreeSet<String>,
    }

    impl TriggerScripts for Scripts {
        fn presence(&self, identity: &ScriptIdentity) -> ScriptPresence {
            if self.missing.contains(identity.as_str()) {
                ScriptPresence::Missing
            } else if self.no_engine.contains(identity.as_str()) {
                ScriptPresence::NoEngine
            } else {
                ScriptPresence::Ready
            }
        }

        fn is_running(&self, identity: &ScriptIdentity) -> bool {
            self.running.contains(identity.as_str())
        }
    }

    struct Switches {
        forbidden: Arc<AtomicBool>,
        paused: Arc<AtomicBool>,
        builtin_runs: Arc<AtomicBool>,
    }

    impl Switches {
        fn open() -> Self {
            Self {
                forbidden: Arc::new(AtomicBool::new(false)),
                paused: Arc::new(AtomicBool::new(false)),
                builtin_runs: Arc::new(AtomicBool::new(true)),
            }
        }

        fn gate(&self) -> TriggerGate {
            TriggerGate::new(
                self.forbidden.clone(),
                self.paused.clone(),
                self.builtin_runs.clone(),
            )
        }
    }

    fn due(script: &str) -> DueRun {
        DueRun {
            identity: ScriptIdentity::parse(script).expect("identity"),
            trigger: TriggerKind::EveryUnlock.id(),
            cause: TriggerKind::EveryUnlock,
            needs_vault: false,
            not_before: Duration::ZERO,
            ac_power_only: false,
            scope: Default::default(),
        }
    }

    fn set(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    #[test]
    fn each_reason_is_given_for_its_own_cause_and_a_ready_script_starts() {
        let switches = Switches::open();
        let gate = switches.gate();
        let scripts = Scripts {
            missing: set(&["gone.lua"]),
            no_engine: set(&["odd.lua"]),
            running: set(&["busy.lua"]),
        };

        assert_eq!(gate.admit(&due("ok.lua"), &scripts), Admission::Start);
        assert_eq!(
            gate.admit(&due("gone.lua"), &scripts),
            Admission::Skip(SkipReason::ScriptMissing)
        );
        assert_eq!(
            gate.admit(&due("odd.lua"), &scripts),
            Admission::Skip(SkipReason::EngineUnavailable)
        );
        assert_eq!(
            gate.admit(&due("busy.lua"), &scripts),
            Admission::Skip(SkipReason::AlreadyRunning),
            "a script that is running already is not started twice"
        );
        assert_eq!(
            gate.admit(&due("builtin:linux/a.lua"), &scripts),
            Admission::Start
        );
        switches.builtin_runs.store(false, Ordering::Relaxed);
        assert_eq!(
            gate.admit(&due("builtin:linux/a.lua"), &scripts),
            Admission::Skip(SkipReason::BuiltinNotAllowed)
        );
        assert_eq!(
            gate.admit(&due("ok.lua"), &scripts),
            Admission::Start,
            "the built-in switch leaves library scripts alone"
        );
    }

    #[derive(Debug)]
    struct FakePower(AtomicBool);

    impl PowerSource for FakePower {
        fn on_ac(&self) -> bool {
            self.0.load(Ordering::Relaxed)
        }
    }

    #[test]
    fn an_ac_only_run_is_refused_on_battery_and_other_runs_are_not() {
        let power = Arc::new(FakePower(AtomicBool::new(false)));
        let gate = Switches::open().gate().with_power(power.clone());
        let scripts = Scripts::default();
        let ac_only = DueRun {
            ac_power_only: true,
            ..due("ok.lua")
        };

        assert_eq!(
            gate.admit(&ac_only, &scripts),
            Admission::Skip(SkipReason::OnBattery)
        );
        assert_eq!(
            gate.admit(&due("ok.lua"), &scripts),
            Admission::Start,
            "a trigger without the choice runs on battery"
        );
        power.0.store(true, Ordering::Relaxed);
        assert_eq!(gate.admit(&ac_only, &scripts), Admission::Start);
    }

    #[test]
    fn a_switch_flipped_between_two_calls_changes_the_answer_and_the_policy_wins_over_the_pause() {
        let switches = Switches::open();
        let gate = switches.gate();
        let scripts = Scripts::default();

        assert_eq!(gate.admit(&due("ok.lua"), &scripts), Admission::Start);
        switches.paused.store(true, Ordering::Relaxed);
        assert_eq!(
            gate.admit(&due("ok.lua"), &scripts),
            Admission::Skip(SkipReason::PausedByUser)
        );
        switches.forbidden.store(true, Ordering::Relaxed);
        assert_eq!(
            gate.admit(&due("ok.lua"), &scripts),
            Admission::Skip(SkipReason::PolicyOff),
            "paused and forbidden reads as the policy"
        );
        switches.paused.store(false, Ordering::Relaxed);
        assert_eq!(
            gate.admit(&due("ok.lua"), &scripts),
            Admission::Skip(SkipReason::PolicyOff)
        );
        switches.forbidden.store(false, Ordering::Relaxed);
        assert_eq!(gate.admit(&due("ok.lua"), &scripts), Admission::Start);
    }
}
