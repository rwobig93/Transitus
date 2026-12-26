use super::*;
use crate::automation::allowed_scripts::AllowedScript;
use crate::automation::scheduled::ScheduledTrigger;
use crate::widgets::icon::Icon;
use transitus_core::model::{ScriptIdentity, TriggerKind, TriggerSpec};
use transitus_core::settings::SshHostKeySettings;

/// An absolute PKCS#11 module path on this platform.
const MODULE: &str = if cfg!(windows) {
    r"C:\OpenSC\opensc-pkcs11.dll"
} else {
    "/opt/module.so"
};

/// The schema defaults under no policy.
fn resolve_defaults() -> EffectiveSettings {
    let default = UserSettings::default();
    settings::resolve_settings(&AdminPolicy::default(), None, &default).0
}

fn model_with(locked: LockedFields) -> (SettingsModel, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    let model = SettingsModel::from_resolved(
        dir.path().to_owned(),
        resolve_defaults(),
        locked,
        Vec::new(),
    );
    (model, dir)
}

fn find(model: &SettingsModel, id: RowId) -> Row {
    model.rows().into_iter().find(|r| r.id == id).expect("row")
}

fn idle_info() -> UpdateInfo {
    UpdateInfo::new(
        "1.2.3".to_owned(),
        Some(InstallKind::PortableZip),
        None,
        &UpdateStatus::Idle { last_check: None },
    )
}

/// A model that saves into a fresh directory, with an idle update service.
fn saving_model() -> (SettingsModel, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut model = SettingsModel::load(dir.path());
    model.set_updates(idle_info());
    (model, dir)
}

fn update_ids(model: &SettingsModel) -> Vec<RowId> {
    model
        .rows()
        .into_iter()
        .map(|r| r.id)
        .filter(|id| RowId::UPDATES.contains(id))
        .collect()
}

fn settings_file_exists(dir: &tempfile::TempDir) -> bool {
    dir.path().join(settings::SETTINGS_FILE_NAME).exists()
}

fn at(secs: u64) -> std::time::SystemTime {
    std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs)
}

fn sent_by(ending: LineEnding, threshold: usize) -> SendDefaults {
    SendDefaults { ending, threshold }
}

fn issue() -> PolicyIssue {
    PolicyIssue {
        source: "registry".to_owned(),
        key: "Theme".to_owned(),
        value: "Neon".to_owned(),
        reason: "unknown".to_owned(),
    }
}

/// The section titles of the list, in order.
fn listed(model: &SettingsModel) -> Vec<&'static str> {
    model.sections().iter().map(|s| s.title()).collect()
}

const LISTED_TITLES: [&str; 11] = [
    strings::SECTION_APPEARANCE,
    strings::SECTION_AUTOMATION,
    strings::SECTION_VAULT,
    strings::SECTION_FILE_SYSTEM,
    strings::SECTION_IMPORT_EXPORT,
    strings::SECTION_LOGGING,
    strings::SECTION_NETWORK,
    strings::SECTION_PANELS,
    strings::SECTION_PROTOCOLS,
    strings::SECTION_UPDATES,
    strings::SECTION_ABOUT,
];

fn search(model: &mut SettingsModel, text: &str) {
    model.update(Message::SearchChanged(text.to_owned()));
}

/// Every text `view` shows, in tree order.
fn view_texts(view: Element<'_, Message>) -> Vec<String> {
    use crate::panels::focus_probe::Probe;
    use iced::Rectangle;
    use iced::advanced::widget::Operation;

    #[derive(Default)]
    struct Texts(Vec<String>);

    impl Operation for Texts {
        fn text(&mut self, _: Option<&Id>, _: Rectangle, text: &str) {
            self.0.push(text.to_owned());
        }

        fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
            operate(self);
        }
    }

    let mut shown = Texts::default();
    Probe::new(view).operate(&mut shown);
    shown.0
}

mod descriptions;
mod file_system;
mod keyboard;
mod links;
mod network;
mod panels_and_updates;
mod policy_and_themes;
mod reset;
mod row_edits;
mod sections_and_search;

/// Allowed scripts named `names`, all with their files present.
fn allowed(names: &[&str]) -> Vec<AllowedScript> {
    names
        .iter()
        .map(|name| AllowedScript {
            identity: ScriptIdentity::parse(name).expect("identity"),
            found: true,
        })
        .collect()
}
