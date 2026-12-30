//! The triggers that run a script at a time, as the Settings list shows, switches and removes
//! them: one entry per trigger of a library or built-in script whose kind is scheduled
//! ([`TriggerKind::is_scheduled`]), whether it is switched on or off.
//!
//! A change goes through [`ScriptSettings::update`], the lock and atomic write the Properties
//! window uses, so no other script's choices are touched. An entry names its trigger by position
//! and carries the trigger as it was listed; a change finding another trigger there (it was
//! edited elsewhere since) is dropped, and the list is read again.

use transitus_core::model::{
    LoadedSettings, ScriptIdentity, ScriptSettings, SettingsStamp, TriggerSpec,
};

/// One scheduled trigger of one script.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScheduledTrigger {
    pub identity: ScriptIdentity,
    /// The position among all the triggers of the script, scheduled or not.
    pub index: usize,
    pub spec: TriggerSpec,
}

impl ScheduledTrigger {
    /// Every scheduled trigger in the settings: scripts in identity order, then the order the
    /// script saved them in. Fails when the settings file is invalid.
    pub fn list(settings: &LoadedSettings) -> Result<Vec<Self>, String> {
        let entries = settings.entries().map_err(str::to_owned)?;
        Ok(entries
            .iter()
            .filter(|(identity, _)| !identity.is_file())
            .flat_map(|(identity, entry)| {
                entry
                    .triggers
                    .specs()
                    .iter()
                    .enumerate()
                    .filter(|(_, spec)| spec.kind.is_scheduled())
                    .map(|(index, spec)| Self {
                        identity: identity.clone(),
                        index,
                        spec: spec.clone(),
                    })
            })
            .collect())
    }
}

/// Reads, switches and removes the scheduled triggers of the settings file.
#[derive(Clone, Debug)]
pub struct ScheduledTriggers {
    settings: ScriptSettings,
}

impl ScheduledTriggers {
    pub fn new(settings: ScriptSettings) -> Self {
        Self { settings }
    }

    /// The state of the settings file now; a metadata read only.
    pub fn stamp(&self) -> SettingsStamp {
        self.settings.stamp()
    }

    /// Every scheduled trigger now.
    pub fn read(&self) -> Result<Vec<ScheduledTrigger>, String> {
        ScheduledTrigger::list(&self.settings.load())
    }

    /// [`Self::read`] off the UI thread.
    pub async fn read_off_thread(self) -> Result<Vec<ScheduledTrigger>, String> {
        tokio::task::spawn_blocking(move || self.read())
            .await
            .unwrap_or_else(|err| Err(err.to_string()))
    }

    /// Switches `trigger` on or off. Blocks while another writer holds the config folder's lock.
    pub fn set_enabled(&self, trigger: &ScheduledTrigger, enabled: bool) -> Result<(), String> {
        self.change(trigger, |specs| specs[trigger.index].enabled = enabled)
    }

    /// Deletes `trigger`, keeping the script's other triggers and choices. Blocks while another
    /// writer holds the config folder's lock.
    pub fn remove(&self, trigger: &ScheduledTrigger) -> Result<(), String> {
        self.change(trigger, |specs| {
            specs.remove(trigger.index);
        })
    }

    /// [`Self::set_enabled`] off the UI thread.
    pub async fn set_enabled_off_thread(
        self,
        trigger: ScheduledTrigger,
        enabled: bool,
    ) -> Result<(), String> {
        tokio::task::spawn_blocking(move || self.set_enabled(&trigger, enabled))
            .await
            .unwrap_or_else(|err| Err(err.to_string()))
    }

    /// [`Self::remove`] off the UI thread.
    pub async fn remove_off_thread(self, trigger: ScheduledTrigger) -> Result<(), String> {
        tokio::task::spawn_blocking(move || self.remove(&trigger))
            .await
            .unwrap_or_else(|err| Err(err.to_string()))
    }

    fn change(
        &self,
        trigger: &ScheduledTrigger,
        apply: impl FnOnce(&mut Vec<TriggerSpec>),
    ) -> Result<(), String> {
        self.settings
            .update(&trigger.identity, |entry| {
                let mut specs = entry.triggers.specs().to_vec();
                if specs.get(trigger.index) == Some(&trigger.spec) {
                    apply(&mut specs);
                    entry.triggers = entry.triggers.with_specs(specs);
                }
            })
            .map_err(|err| err.to_string())
    }
}

#[cfg(test)]
mod tests {
    use transitus_core::model::{ScriptTriggers, TriggerKind};

    use super::*;

    struct Lab {
        dir: tempfile::TempDir,
    }

    impl Lab {
        fn new() -> Self {
            Self {
                dir: tempfile::tempdir().expect("dir"),
            }
        }

        fn settings(&self) -> ScriptSettings {
            ScriptSettings::in_config_dir(self.dir.path())
        }

        fn triggers(&self) -> ScheduledTriggers {
            ScheduledTriggers::new(self.settings())
        }

        fn save(&self, script: &str, kinds: &[TriggerKind]) {
            let specs = kinds.iter().copied().map(TriggerSpec::new).collect();
            self.settings()
                .set_triggers(
                    &ScriptIdentity::parse(script).expect("identity"),
                    ScriptTriggers::new(specs),
                )
                .expect("save");
        }

        fn specs(&self, script: &str) -> Vec<TriggerSpec> {
            self.settings()
                .load()
                .triggers(&ScriptIdentity::parse(script).expect("identity"))
                .specs()
                .to_vec()
        }
    }

    fn daily(hour: u8) -> TriggerKind {
        TriggerKind::DailyAt { hour, minute: 0 }
    }

    fn cron_spec() -> TriggerSpec {
        TriggerSpec {
            cron: "0 * * * *".to_owned(),
            ..TriggerSpec::new(TriggerKind::Cron)
        }
    }

    #[test]
    fn scheduled_kinds_are_listed_and_event_kinds_are_not() {
        let lab = Lab::new();
        lab.settings()
            .set_triggers(
                &ScriptIdentity::parse("mix.lua").expect("identity"),
                ScriptTriggers::new(vec![
                    TriggerSpec::new(TriggerKind::AppStart),
                    TriggerSpec::new(daily(8)),
                    TriggerSpec::new(TriggerKind::Every { minutes: 30 }),
                    cron_spec(),
                    TriggerSpec::new(TriggerKind::FirstUnlockOfDay),
                    TriggerSpec::new(TriggerKind::EveryUnlock),
                    TriggerSpec::new(TriggerKind::OnVaultLock),
                    TriggerSpec::new(TriggerKind::NetworkChange),
                ]),
            )
            .expect("save");

        let listed = lab.triggers().read().expect("read");
        let positions: Vec<usize> = listed.iter().map(|trigger| trigger.index).collect();
        assert_eq!(positions, [1, 2, 3, 4]);
    }

    #[test]
    fn the_stamp_changes_when_the_settings_are_saved_and_not_otherwise() {
        let lab = Lab::new();
        let before = lab.triggers().stamp();
        assert_eq!(lab.triggers().stamp(), before);

        lab.save("a.lua", &[daily(8)]);

        let saved = lab.triggers().stamp();
        assert_ne!(saved, before);
        assert_eq!(lab.triggers().stamp(), saved);
    }

    #[test]
    fn nothing_scheduled_lists_nothing() {
        let lab = Lab::new();
        assert!(lab.triggers().read().expect("read").is_empty());
        lab.save("events.lua", &[TriggerKind::AppStart, TriggerKind::AppExit]);
        assert!(lab.triggers().read().expect("read").is_empty());
    }

    #[test]
    fn a_built_in_script_is_listed_and_a_script_with_two_triggers_gives_two_entries() {
        let lab = Lab::new();
        lab.save("b.lua", &[daily(6), daily(18)]);
        lab.save("builtin:disk.lua", &[TriggerKind::FirstUnlockOfDay]);

        let listed: Vec<(String, usize)> = lab
            .triggers()
            .read()
            .expect("read")
            .into_iter()
            .map(|trigger| (trigger.identity.as_str().to_owned(), trigger.index))
            .collect();
        assert_eq!(
            listed,
            [
                ("b.lua".to_owned(), 0),
                ("b.lua".to_owned(), 1),
                ("builtin:disk.lua".to_owned(), 0)
            ]
        );
    }

    #[test]
    fn switching_a_trigger_off_flips_enabled_and_leaves_no_enabled_trigger() {
        let lab = Lab::new();
        lab.save("a.lua", &[daily(8)]);
        let listed = lab.triggers().read().expect("read");

        lab.triggers().set_enabled(&listed[0], false).expect("off");
        let specs = lab.specs("a.lua");
        assert_eq!(specs.len(), 1);
        assert!(!specs[0].enabled);
        assert!(
            !lab.settings()
                .load()
                .for_script(&listed[0].identity)
                .triggers
                .has_enabled(),
            "the planner sees no enabled trigger"
        );
        let listed = lab.triggers().read().expect("read");
        assert!(!listed[0].spec.enabled, "an off trigger stays listed");

        lab.triggers().set_enabled(&listed[0], true).expect("on");
        assert!(lab.specs("a.lua")[0].enabled);
    }

    #[test]
    fn removing_deletes_exactly_that_trigger_and_keeps_the_others() {
        let lab = Lab::new();
        lab.save(
            "a.lua",
            &[
                TriggerKind::AppStart,
                daily(8),
                TriggerKind::Every { minutes: 10 },
            ],
        );
        let listed = lab.triggers().read().expect("read");

        lab.triggers().remove(&listed[0]).expect("remove");

        let kinds: Vec<TriggerKind> = lab.specs("a.lua").iter().map(|spec| spec.kind).collect();
        assert_eq!(
            kinds,
            [TriggerKind::AppStart, TriggerKind::Every { minutes: 10 }]
        );
    }

    #[test]
    fn removing_the_last_trigger_drops_the_script_but_keeps_its_other_choices() {
        let lab = Lab::new();
        let identity = ScriptIdentity::parse("a.lua").expect("identity");
        lab.save("a.lua", &[daily(8)]);
        lab.settings()
            .update(&identity, |entry| {
                entry.ask = Some(transitus_core::model::AskSetting::Always)
            })
            .expect("ask");
        let listed = lab.triggers().read().expect("read");

        lab.triggers().remove(&listed[0]).expect("remove");

        assert!(lab.specs("a.lua").is_empty());
        assert_eq!(
            lab.settings().load().for_script(&identity).ask,
            Some(transitus_core::model::AskSetting::Always)
        );
    }

    #[test]
    fn a_cron_trigger_that_cannot_be_read_can_be_switched_off_and_removed() {
        let lab = Lab::new();
        std::fs::write(
            lab.settings().file(),
            "version = 1\n[[script]]\nid = \"a.lua\"\n\
             [[script.trigger]]\nkind = \"cron\"\ncron = \"0 0 5, * *\"\n",
        )
        .expect("write");
        let listed = lab.triggers().read().expect("read");

        lab.triggers().set_enabled(&listed[0], false).expect("off");
        let specs = lab.specs("a.lua");
        assert!(!specs[0].enabled);
        assert_eq!(specs[0].cron, "0 0 5, * *");

        let listed = lab.triggers().read().expect("read");
        lab.triggers().remove(&listed[0]).expect("remove");
        assert!(lab.specs("a.lua").is_empty());
    }

    #[test]
    fn changes_keep_a_trigger_that_cannot_be_read() {
        let lab = Lab::new();
        std::fs::write(
            lab.settings().file(),
            "version = 1\n[[script]]\nid = \"a.lua\"\n\
             [[script.trigger]]\nkind = \"first_unlock_of_day\"\n\
             [[script.trigger]]\nkind = \"on_full_moon\"\nphase = 3\n",
        )
        .expect("write");
        let identity = ScriptIdentity::parse("a.lua").expect("identity");
        let stored = || lab.settings().load().triggers(&identity);
        let kept = stored().with_specs(Vec::new());
        assert_eq!(kept.unread_count(), 1);
        let listed = lab.triggers().read().expect("read");

        lab.triggers().set_enabled(&listed[0], false).expect("off");
        assert_eq!(stored().with_specs(Vec::new()), kept);
        let listed = lab.triggers().read().expect("read");
        lab.triggers().set_enabled(&listed[0], true).expect("on");
        assert_eq!(stored().with_specs(Vec::new()), kept);

        let listed = lab.triggers().read().expect("read");
        lab.triggers().remove(&listed[0]).expect("remove");
        assert_eq!(stored(), kept, "the entry stays for the kept trigger");
    }

    #[test]
    fn a_change_to_a_trigger_edited_since_it_was_listed_is_dropped() {
        let lab = Lab::new();
        lab.save("a.lua", &[daily(8)]);
        let listed = lab.triggers().read().expect("read");
        lab.save("a.lua", &[daily(9)]);

        lab.triggers().remove(&listed[0]).expect("no error");
        lab.triggers()
            .set_enabled(&listed[0], false)
            .expect("no error");

        let specs = lab.specs("a.lua");
        assert_eq!(specs.len(), 1);
        assert!(specs[0].enabled);
    }
}
