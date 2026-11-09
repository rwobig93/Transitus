//! The short text that tells a user a script runs by itself.

use transitus_core::model::ScriptTriggers;

use crate::strings;

/// Why a script's triggers do not run now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Suppressed {
    /// The administrator's policy turns every trigger off.
    Policy,
    /// The user paused every trigger.
    Paused,
}

impl Suppressed {
    /// What holds the triggers back; the policy wins over the user's pause.
    pub fn of(policy: bool, paused: bool) -> Option<Self> {
        if policy {
            Some(Self::Policy)
        } else if paused {
            Some(Self::Paused)
        } else {
            None
        }
    }
}

/// The triggers of a script in words.
pub struct TriggerSummary;

impl TriggerSummary {
    /// The tooltip of a script with a switched-on trigger, listing them in the order they are
    /// saved; `None` when none is on. `suppressed` says why they do not run now.
    pub fn of(
        triggers: &ScriptTriggers,
        suppressed: Option<Suppressed>,
        next: Option<&str>,
    ) -> Option<String> {
        let phrases: Vec<String> = triggers
            .enabled()
            .map(strings::trigger_spec_phrase)
            .collect();
        if phrases.is_empty() {
            return None;
        }
        Some(strings::scripts_trigger_tip(
            &phrases.join(", "),
            suppressed,
            next,
        ))
    }
}

#[cfg(test)]
mod trigger_summary {
    use transitus_core::model::{TriggerKind, TriggerSpec};

    use super::*;

    fn triggers(specs: Vec<TriggerSpec>) -> ScriptTriggers {
        ScriptTriggers::new(specs)
    }

    #[test]
    fn a_script_without_an_enabled_trigger_has_no_summary() {
        assert_eq!(
            TriggerSummary::of(&ScriptTriggers::default(), None, None),
            None
        );
        let off = triggers(vec![TriggerSpec {
            enabled: false,
            ..TriggerSpec::new(TriggerKind::EveryUnlock)
        }]);
        assert_eq!(TriggerSummary::of(&off, None, None), None);
    }

    #[test]
    fn several_triggers_are_listed_in_their_saved_order_and_a_switched_off_one_is_left_out() {
        let several = triggers(vec![
            TriggerSpec::new(TriggerKind::FirstUnlockOfDay),
            TriggerSpec {
                enabled: false,
                ..TriggerSpec::new(TriggerKind::AppStart)
            },
            TriggerSpec::new(TriggerKind::DailyAt {
                hour: 8,
                minute: 30,
            }),
            TriggerSpec::new(TriggerKind::Every { minutes: 15 }),
        ]);
        assert_eq!(
            TriggerSummary::of(&several, None, Some("2026-03-05 08:30")).as_deref(),
            Some(
                "Runs: first unlock of the day, daily 08:30, every 15 min. Next automatic run: 2026-03-05 08:30"
            )
        );
    }

    #[test]
    fn weekdays_and_the_ac_power_choice_show_in_the_summary() {
        use transitus_core::settings::{Weekday, Weekdays};

        let triggers = triggers(vec![
            TriggerSpec {
                days: Weekdays::try_from_days([Weekday::Monday, Weekday::Friday]).expect("days"),
                ac_power_only: true,
                ..TriggerSpec::new(TriggerKind::DailyAt { hour: 7, minute: 0 })
            },
            TriggerSpec::new(TriggerKind::EveryUnlock),
        ]);
        assert_eq!(
            TriggerSummary::of(&triggers, None, None).as_deref(),
            Some(
                "Runs: daily 07:00 (Mon, Fri), AC power only, every unlock. Next automatic run: -"
            )
        );
    }

    #[test]
    fn session_triggers_name_their_event_and_how_far_they_are_limited() {
        use transitus_core::model::{FolderId, SessionId, SessionScope};

        let triggers = triggers(vec![
            TriggerSpec::new(TriggerKind::SessionConnected),
            TriggerSpec {
                scope: SessionScope::Sessions(vec![SessionId::random(), SessionId::random()]),
                ..TriggerSpec::new(TriggerKind::SessionDisconnected)
            },
            TriggerSpec {
                scope: SessionScope::Folder(FolderId::random()),
                ..TriggerSpec::new(TriggerKind::SessionConnected)
            },
        ]);
        assert_eq!(
            TriggerSummary::of(&triggers, None, None).as_deref(),
            Some(
                "Runs: session connects, session disconnects (2 sessions), session connects (one folder). Next automatic run: -"
            )
        );
    }

    #[test]
    fn a_suppressed_summary_names_the_reason_and_the_policy_wins() {
        let one = triggers(vec![TriggerSpec::new(TriggerKind::OnVaultLock)]);
        let policy =
            TriggerSummary::of(&one, Some(Suppressed::Policy), Some("x")).expect("summary");
        let paused =
            TriggerSummary::of(&one, Some(Suppressed::Paused), Some("x")).expect("summary");
        let running = TriggerSummary::of(&one, None, None).expect("summary");

        assert!(policy.contains("administrator"), "{policy}");
        assert!(paused.contains("Pause automatic runs"), "{paused}");
        assert!(running.starts_with("Runs: vault lock"), "{running}");
        assert!(running.ends_with("Next automatic run: -"), "{running}");
        assert!(
            !policy.contains("Next") && !paused.contains("Next"),
            "{policy} {paused}"
        );
        assert_ne!(policy, paused);
        assert_ne!(policy, running);
        assert_eq!(Suppressed::of(true, true), Some(Suppressed::Policy));
        assert_eq!(Suppressed::of(false, true), Some(Suppressed::Paused));
        assert_eq!(Suppressed::of(false, false), None);
    }
}
