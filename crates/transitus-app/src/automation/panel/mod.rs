//! The scripts panel: the library folder's scripts with their Run buttons, and the Script Run
//! History of this session with each run's state and a Cancel button.

use std::path::{Path, PathBuf};
use std::time::Duration;

use iced::widget::tooltip::Position;
use iced::widget::{self, column, container, row, text};
use iced::{Alignment, Element, Length, Task};
use transitus_script::api::{CancelToken, EngineId};
use transitus_script::host::{BuiltinLibrary, LibraryScript};

use self::library::{ScriptFilter, pending};
use self::tree::Folds;
use super::RunEvent;
use super::caps::{CapsDetails, CapsRead, ConsentState, ScriptCaps};
use super::consent_review::ConsentReview;
use super::drops::ImportReport;
use super::history::{RunHistory, RunRecord};
use crate::opener::{Opener, SystemOpener};
use crate::panels::{PanelHost, PanelId, QuickLayout, Slot};
use crate::strings;
use crate::style;
use crate::widgets::key_check::key_check;
use crate::widgets::named_button::{tip, tip_element};
use crate::widgets::ui::ButtonKind;

mod library;
pub(crate) mod runs;
mod tree;

pub use self::tree::FolderPath;

const PANEL_ID: &str = "scripts";
/// The Refresh button in the drawer header.
const REFRESH_ID: widget::Id = widget::Id::new("scripts-refresh");
/// The question before a script's risky grants are allowed without running it.
pub const CONSENT_POPUP: &str = "scripts-consent-review";
/// The name filter, the control that takes keyboard focus when the panel is focused (F6).
const FILTER_ID: widget::Id = widget::Id::new("scripts-filter");
/// The search box in the drawer bar; the drawer filter keeps its own id because both are on screen.
const BAR_FILTER_ID: widget::Id = widget::Id::new("scripts-bar-filter");
const TEXT_SIZE: f32 = 12.0;
const SMALL_TEXT_SIZE: f32 = 11.0;
const GAP: f32 = 4.0;
/// The shares of the pane width of the script list and the run history.
const LIST_PORTION: u16 = 2;
const RUNS_PORTION: u16 = 3;
/// The narrowest the bar keeps the search box, the selected name and the buttons; below it the
/// bar scrolls.
const BAR_MIN_WIDTH: f32 = 560.0;
/// The widest the selected script's name grows in the bar.
const NAME_MAX_WIDTH: f32 = 120.0;

/// Identifies a run for the life of the app.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RunId(pub u64);

/// Where a listed script lives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Location {
    Library,
    Builtin,
}

/// What the properties window shows of one script.
#[derive(Clone, Debug, PartialEq)]
pub struct ScriptDetails {
    /// The script's name without the `builtin:` prefix.
    pub display_name: String,
    pub location: Location,
    pub path: PathBuf,
    pub engine: EngineId,
    pub caps: CapsDetails,
}

#[derive(Clone, Debug)]
pub enum Message {
    Refresh,
    /// Run library script `name`; its parameter form opens when it needs values.
    Run(String),
    /// Run library script `name`, always opening its parameter form first.
    RunAsk(String),
    /// Copy built-in script `name` (with its `builtin:` prefix) into the user's library.
    CopyBuiltin(String),
    /// A file was dropped on the window while the panel is visible.
    Dropped(PathBuf),
    /// The dropped files were copied into the library (or refused).
    Imported(ImportReport),
    Cancel(RunId),
    /// Open the properties window of library script `name`.
    Properties(String),
    /// Open the window that edits several scripts at once.
    EditSeveral,
    /// Open the result window of a run.
    OpenRun(RunId),
    /// The filter text changed.
    FilterChanged(String),
    /// Script `name` was chosen in the bar's search box: select it and show its name in the filter.
    PickScript(String),
    /// Script `name` was chosen in the drawer list: select it, leaving the filter alone.
    SelectScript(String),
    DismissNotice,
    /// Show the scripts folder in the file manager.
    OpenFolder,
    /// The manifests of list generation `generation`, in list order, were read, with the
    /// grants file; `grants_problem` is why that file is invalid.
    CapsLoaded {
        generation: u64,
        caps: Vec<ScriptCaps>,
        grants_problem: Option<String>,
    },
    /// Fold or open a folder of the script list.
    ToggleFolder(FolderPath),
    /// The Enable built-in scripts switch in the drawer header was flipped to this value; the app
    /// saves the setting.
    BuiltinScriptsToggled(bool),
    /// The Pause automatic runs check box in the drawer header was flipped to this value; the
    /// app saves the setting.
    TriggersPausedToggled(bool),
    /// The consent marker of script `name` was pressed: ask whether to allow its risky grants
    /// without running it.
    ReviewConsent(String),
    /// The consent question's Allow button; the app records the consent.
    AllowConsent,
    /// The consent question's Cancel button, or Escape while it is open.
    CancelConsent,
    /// The consent the question allowed was recorded, or why not.
    ConsentRecorded(Result<(), String>),
}

#[derive(Default)]
pub struct ScriptsPanel {
    root: Option<PathBuf>,
    library: Vec<(LibraryScript, ScriptCaps)>,
    /// The built-in scripts, shown below the library.
    builtin: Vec<(LibraryScript, ScriptCaps)>,
    /// Counts the lists set, so a late manifest read for an older list is dropped.
    generation: u64,
    filter: ScriptFilter,
    /// The full name of the script whose buttons the bar shows.
    selected: Option<String>,
    history: RunHistory,
    /// The panel is docked or shown, so its clocks are on screen.
    visible: bool,
    notice: Option<String>,
    /// The notice on show came from an invalid grants file.
    grants_notice: bool,
    /// The hint that no tab is open was shown.
    hinted_no_tab: bool,
    opener: PanelOpener,
    /// The folders of the list the user folded away.
    folds: Folds,
    /// The built-in scripts are turned off, so the drawer's switch shows off.
    builtin_hidden: bool,
    /// Every script trigger is paused, so the drawer's check box shows ticked.
    triggers_paused: bool,
    /// An administrator policy turned triggers off: the check box shows ticked and is disabled.
    triggers_locked: bool,
    /// When each script with a schedule trigger starts next, by script name.
    next_runs: std::collections::BTreeMap<String, std::time::SystemTime>,
    /// The consent question on show: the review as it was when the question opened, which is
    /// what Allow records.
    reviewing: Option<ConsentReview>,
}

/// What shows the scripts folder in the file manager; the system's unless a test swaps it.
struct PanelOpener(Box<dyn Opener>);

impl Default for PanelOpener {
    fn default() -> Self {
        Self(Box::new(SystemOpener))
    }
}

impl ScriptsPanel {
    /// A panel that shows the scripts folder with `opener`.
    #[cfg(test)]
    fn with_opener(opener: impl Opener + 'static) -> Self {
        Self {
            opener: PanelOpener(Box::new(opener)),
            ..Self::default()
        }
    }

    pub fn panel_id() -> PanelId {
        PanelId::new(PANEL_ID)
    }

    /// A panel whose runs take their time from `clock`.
    #[cfg(test)]
    pub fn with_clock(clock: std::sync::Arc<dyn super::history::RunClock>) -> Self {
        Self {
            history: RunHistory::new(clock),
            ..Self::default()
        }
    }

    /// What is known of library or built-in script `name`, if it is listed.
    pub fn details(&self, name: &str) -> Option<ScriptDetails> {
        let (location, (script, caps)) = self
            .library
            .iter()
            .map(|listed| (Location::Library, listed))
            .chain(
                self.builtin
                    .iter()
                    .map(|listed| (Location::Builtin, listed)),
            )
            .find(|(_, (script, _))| script.name == name)?;
        Some(ScriptDetails {
            display_name: name
                .strip_prefix(BuiltinLibrary::PREFIX)
                .unwrap_or(name)
                .to_owned(),
            path: script.path.clone(),
            engine: script.engine,
            location,
            caps: caps.details(),
        })
    }

    /// What is known of every listed library and built-in script.
    pub fn all_details(&self) -> Vec<ScriptDetails> {
        self.library
            .iter()
            .chain(&self.builtin)
            .filter_map(|(script, _)| self.details(&script.name))
            .collect()
    }

    /// The record of run `id`, while the list still holds it.
    pub fn run(&self, id: RunId) -> Option<&RunRecord> {
        self.history.get(id)
    }

    /// The panel clock's monotonic reading, which a running record's elapsed time is read at.
    pub fn now(&self) -> std::time::Instant {
        self.history.now()
    }

    /// How many script runs are still running (the update service counts them as activity).
    pub fn running(&self) -> usize {
        self.history.running()
    }

    /// Shows `scripts` with their manifests pending; the returned read fills them in.
    pub fn set_library(&mut self, root: &Path, scripts: Vec<LibraryScript>) -> CapsRead {
        self.root = Some(root.to_owned());
        self.library = pending(scripts);
        self.forget_unlisted_selection();
        self.caps_read()
    }

    /// Shows the built-in `scripts` below the library, manifests pending; an empty list hides
    /// the group. Only the read the latest of this and [`Self::set_library`] returned counts.
    pub fn set_builtin(&mut self, scripts: Vec<LibraryScript>) -> CapsRead {
        self.builtin = pending(scripts);
        self.forget_unlisted_selection();
        self.caps_read()
    }

    /// Sets the state the drawer's built-in scripts switch shows; the app lists or clears the
    /// built-in scripts to match with [`Self::set_builtin`].
    pub fn set_builtin_enabled(&mut self, enabled: bool) {
        self.builtin_hidden = !enabled;
    }

    /// Sets the state the drawer's Pause automatic runs check box shows: the user's choice, and
    /// whether an administrator policy locks it.
    pub fn set_triggers_paused(&mut self, paused: bool, locked: bool) {
        self.triggers_paused = paused;
        self.triggers_locked = locked;
    }

    /// Sets the next automatic start of each script the drawer lists, by script name.
    pub fn set_next_runs(
        &mut self,
        next: std::collections::BTreeMap<String, std::time::SystemTime>,
    ) {
        self.next_runs = next;
    }

    /// Whether the Pause automatic runs check box shows ticked.
    #[cfg(test)]
    pub fn triggers_paused(&self) -> (bool, bool) {
        (self.triggers_paused, self.triggers_locked)
    }

    /// Drops the selection and the folded folders that are no longer listed.
    fn forget_unlisted_selection(&mut self) {
        self.folds
            .retain_existing([self.library.as_slice(), self.builtin.as_slice()]);
        if self
            .selected
            .as_deref()
            .is_some_and(|name| !self.is_listed(name))
        {
            self.selected = None;
        }
    }

    fn is_listed(&self, name: &str) -> bool {
        self.library
            .iter()
            .chain(&self.builtin)
            .any(|(script, _)| script.name == name)
    }

    /// A read of every script on show, the library's first.
    fn caps_read(&mut self) -> CapsRead {
        self.generation += 1;
        CapsRead::new(
            self.generation,
            self.library
                .iter()
                .chain(&self.builtin)
                .map(|(script, _)| script.clone())
                .collect(),
        )
    }

    /// A read of every script on show again; unlike [`Self::set_library`] the rows keep what
    /// they show until it lands.
    pub fn reread(&mut self) -> CapsRead {
        self.caps_read()
    }

    /// Whether a listed script's risky grants wait for the user's consent.
    pub fn awaits_consent(&self) -> bool {
        self.library
            .iter()
            .chain(&self.builtin)
            .any(|(_, caps)| caps.consent() == ConsentState::Needed)
    }

    /// The consent question's review, which closes the question; `None` when none is open.
    pub fn take_consent_review(&mut self) -> Option<ConsentReview> {
        self.reviewing.take()
    }

    /// Whether the consent question is open.
    pub fn is_reviewing_consent(&self) -> bool {
        self.reviewing.is_some()
    }

    /// The notice on show.
    #[cfg(test)]
    pub fn notice(&self) -> Option<&str> {
        self.notice.as_deref()
    }

    /// How many runs the list holds, finished or not.
    #[cfg(test)]
    pub fn run_count(&self) -> usize {
        self.history.len()
    }

    /// The names of the runs the list holds, newest first.
    #[cfg(test)]
    pub fn run_names(&self) -> Vec<String> {
        self.history
            .newest_first()
            .map(|run| run.name.clone())
            .collect()
    }

    pub fn set_notice(&mut self, notice: String) {
        self.grants_notice = false;
        self.notice = Some(notice);
    }

    /// A run started bound to no tab: says so once, as the notice.
    pub fn hint_no_tab(&mut self) {
        if !std::mem::replace(&mut self.hinted_no_tab, true) {
            self.set_notice(strings::SCRIPTS_NO_TAB_HINT.to_owned());
        }
    }

    pub fn started(&mut self, id: RunId, name: String, cancel: CancelToken) {
        self.history.start(id, name, cancel);
    }

    /// Notes that `trigger` started run `id`.
    pub fn set_trigger(&mut self, id: RunId, trigger: transitus_core::model::TriggerKindId) {
        self.history.set_trigger(id, trigger);
    }

    /// How often a clock on show moves.
    pub const TICK: Duration = Duration::from_secs(1);

    /// Whether the elapsed time of a running script is on screen (in the drawer or in a run
    /// window) and so needs a redraw every [`Self::TICK`].
    pub fn wants_tick(&self, run_window_open: bool) -> bool {
        self.history.running() > 0 && (self.visible || run_window_open)
    }

    pub fn on_run_event(&mut self, id: RunId, event: RunEvent) {
        self.history.apply(id, event);
    }

    pub fn set_progress(&mut self, id: RunId, progress: transitus_script::api::RunProgress) {
        self.history.set_progress(id, progress);
    }

    pub fn set_result(&mut self, id: RunId, result: transitus_script::api::RunResult) {
        self.history.set_result(id, result);
    }

    pub fn update(&mut self, message: Message) {
        match message {
            Message::Cancel(id) => self.history.request_cancel(id),
            Message::FilterChanged(text) => {
                self.filter = ScriptFilter::new(text);
                self.selected = None;
            }
            Message::PickScript(name) if self.is_listed(&name) => {
                self.folds.reveal(&name);
                self.filter = ScriptFilter::new(library::displayed(&name).to_owned());
                self.selected = Some(name);
            }
            Message::SelectScript(name) if self.is_listed(&name) => self.selected = Some(name),
            Message::PickScript(_) | Message::SelectScript(_) => {}
            Message::ToggleFolder(path) => self.folds.toggle(path),
            Message::Imported(report) => self.set_notice(report.notice()),
            Message::DismissNotice => {
                self.notice = None;
                self.grants_notice = false;
            }
            Message::CapsLoaded {
                generation,
                caps,
                grants_problem,
            } if generation == self.generation
                && caps.len() == self.library.len() + self.builtin.len() =>
            {
                for ((_, slot), caps) in self.library.iter_mut().chain(&mut self.builtin).zip(caps)
                {
                    *slot = caps;
                }
                match grants_problem {
                    Some(problem) => {
                        self.notice = Some(strings::scripts_grants_notice(&problem));
                        self.grants_notice = true;
                    }
                    // Every other write to `notice` resets the flag, so a set one is still shown.
                    None => {
                        if std::mem::take(&mut self.grants_notice) {
                            self.notice = None;
                        }
                    }
                }
            }
            Message::OpenFolder => {
                let opened = self
                    .root
                    .as_deref()
                    .map(|root| self.opener.0.open_folder(root));
                if let Some(Err(err)) = opened {
                    self.set_notice(strings::scripts_folder_open_error(&err));
                }
            }
            Message::CapsLoaded { .. } => {}
            Message::ReviewConsent(name) => {
                self.reviewing = self
                    .library
                    .iter()
                    .chain(&self.builtin)
                    .find(|(script, _)| script.name == name)
                    .and_then(|(_, caps)| caps.consent_review().cloned());
            }
            Message::CancelConsent => self.reviewing = None,
            Message::ConsentRecorded(Err(err)) => {
                self.set_notice(strings::script_consent_review_failed(&err));
            }
            // The app reads the consents again.
            Message::ConsentRecorded(Ok(())) => {}
            // The app runs, copies, refreshes and records a consent; see `Automation::update`.
            Message::AllowConsent
            | Message::Refresh
            | Message::Run(_)
            | Message::RunAsk(_)
            | Message::CopyBuiltin(_)
            | Message::Dropped(_)
            | Message::Properties(_)
            | Message::EditSeveral
            | Message::OpenRun(_)
            | Message::BuiltinScriptsToggled(_)
            | Message::TriggersPausedToggled(_) => {}
        }
    }

    /// The scripts folder as a link to the file manager, then how to add scripts; only the hint
    /// while no folder is known.
    fn folder_line(&self) -> Element<'_, Message> {
        let hint = |hint: String| {
            text(hint)
                .size(TEXT_SIZE)
                .style(crate::theme::secondary_text)
        };
        let Some(root) = self.root.as_deref() else {
            return hint(strings::SCRIPTS_DROP_HINT.to_owned()).into();
        };
        let link = ButtonKind::link(strings::scripts_folder(root)).on_press(Message::OpenFolder);
        row![
            tip(
                link,
                tip_element(strings::SCRIPTS_OPEN_FOLDER_TIP),
                Position::Bottom
            ),
            hint(strings::scripts_folder_drop_hint()),
        ]
        .spacing(GAP)
        .align_y(Alignment::Center)
        .wrap()
        .into()
    }

    fn content(&self) -> Element<'_, Message> {
        let mut body = column![self.folder_line()].spacing(GAP);
        if let Some(notice) = &self.notice {
            body = body.push(
                container(
                    row![
                        text(notice.as_str()).size(TEXT_SIZE).width(Length::Fill),
                        ButtonKind::Secondary
                            .compact(strings::SCRIPTS_DISMISS)
                            .on_press(Message::DismissNotice),
                    ]
                    .spacing(GAP)
                    .align_y(Alignment::Center),
                )
                .padding(GAP)
                .width(Length::Fill)
                .style(style::card),
            );
        }
        body.push(row![self.library_view(), self.runs_view()].spacing(GAP * 2.0))
            .width(Length::Fill)
            .height(Length::Fill)
            .into()
    }
}

impl PanelHost<crate::app::Message> for ScriptsPanel {
    fn id(&self) -> PanelId {
        Self::panel_id()
    }

    fn title(&self) -> &str {
        strings::SCRIPTS_TITLE
    }

    fn icon(&self) -> &str {
        strings::SCRIPTS_ICON
    }

    fn slots(&self) -> &[Slot] {
        &[Slot::Bottom, Slot::Left]
    }

    fn view(&self) -> Element<'_, crate::app::Message> {
        self.content()
            .map(|message| crate::app::Message::Automation(super::Message::Panel(message)))
    }

    fn popup(&self) -> Option<Element<'_, crate::app::Message>> {
        let review = self.reviewing.as_ref()?;
        Some(
            review
                .popup(CONSENT_POPUP, Message::AllowConsent, Message::CancelConsent)
                .map(|message| crate::app::Message::Automation(super::Message::Panel(message)))
                .view(),
        )
    }

    fn quick_actions(&self) -> Option<Element<'_, crate::app::Message>> {
        Some(
            self.bar()
                .map(|message| crate::app::Message::Automation(super::Message::Panel(message))),
        )
    }

    fn quick_layout(&self) -> QuickLayout {
        QuickLayout::Fill {
            min_width: BAR_MIN_WIDTH,
        }
    }

    fn header_actions(&self) -> Option<Element<'_, crate::app::Message>> {
        let refresh: Element<'_, Message> = ButtonKind::Header
            .compact(strings::SCRIPTS_REFRESH)
            .id(REFRESH_ID)
            .on_press(Message::Refresh)
            .into();
        let builtin: Element<'_, Message> = key_check(!self.builtin_hidden)
            .label(strings::SCRIPTS_ENABLE_BUILTIN)
            .text_size(style::TEXT_SM)
            .on_toggle(Message::BuiltinScriptsToggled)
            .into();
        let paused: Element<'_, Message> = tip(
            key_check(self.triggers_paused || self.triggers_locked)
                .label(strings::SCRIPTS_PAUSE_TRIGGERS)
                .text_size(style::TEXT_SM)
                .on_toggle_maybe((!self.triggers_locked).then_some(Message::TriggersPausedToggled)),
            tip_element(if self.triggers_locked {
                strings::SCRIPTS_TRIGGERS_LOCKED_TIP
            } else {
                strings::SCRIPTS_PAUSE_TRIGGERS_TIP
            }),
            Position::Bottom,
        );
        let several: Element<'_, Message> = tip(
            ButtonKind::Header
                .compact(strings::SCRIPTS_EDIT_SEVERAL)
                .on_press(Message::EditSeveral),
            tip_element(strings::SCRIPTS_EDIT_SEVERAL_TIP),
            Position::Bottom,
        );
        let header = row![refresh, several, builtin, paused]
            .spacing(style::SPACE_SM)
            .align_y(Alignment::Center);
        Some(
            Element::from(header)
                .map(|message| crate::app::Message::Automation(super::Message::Panel(message))),
        )
    }

    fn visibility_changed(&mut self, visible: bool) -> Task<crate::app::Message> {
        self.visible = visible;
        Task::none()
    }

    fn focus_changed(&mut self, focused: bool) -> Task<crate::app::Message> {
        if focused {
            widget::operation::focus(FILTER_ID)
        } else {
            Task::none()
        }
    }

    fn offers_close_on_action(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::credential_origin::probe::texts;
    use crate::panels::focus_probe::{Probe, named};
    use crate::widgets::annotated::probe::collect;
    use crate::widgets::ui::Part;

    /// Every control of the panel, including the run list's select buttons, is reached by Tab
    /// and pressed by Enter or Space.
    #[test]
    fn every_scripts_panel_control_works_from_the_keyboard() {
        use iced::keyboard::key::Named;
        use transitus_script::api::EngineId;

        let mut panel = ScriptsPanel::default();
        let _ = panel.set_library(
            Path::new(transitus_core::paths::SCRIPTS_DIR_NAME),
            vec![LibraryScript {
                name: "backup.lua".to_owned(),
                path: PathBuf::from(transitus_core::paths::SCRIPTS_DIR_NAME).join("backup.lua"),
                engine: EngineId::Lua,
            }],
        );
        panel.set_notice("a notice".to_owned());
        panel.started(RunId(7), "backup.lua".to_owned(), CancelToken::new());

        for key in [Named::Enter, Named::Space] {
            let pressed: Vec<String> = Probe::new(panel.content())
                .activate_each(key)
                .into_iter()
                .map(|messages| format!("{messages:?}"))
                .collect();
            assert_eq!(
                pressed,
                [
                    "[OpenFolder]",
                    "[DismissNotice]",
                    "[]",
                    "[SelectScript(\"backup.lua\")]",
                    "[Run(\"backup.lua\")]",
                    "[Properties(\"backup.lua\")]",
                    "[OpenRun(RunId(7))]",
                    "[Cancel(RunId(7))]",
                ],
                "{key:?}"
            );
        }
    }

    pub(super) fn library_script(dir: &Path, name: &str, source: &str) -> LibraryScript {
        std::fs::write(dir.join(name), source).expect("script");
        LibraryScript {
            name: name.to_owned(),
            path: dir.join(name),
            engine: transitus_script::api::EngineId::Lua,
        }
    }

    #[test]
    fn an_invalid_grants_file_sets_a_notice_when_the_manifests_arrive() {
        use transitus_script::host::ScriptGrants;

        let dir = tempfile::tempdir().expect("dir");
        let library = dir.path().join("library");
        std::fs::create_dir(&library).expect("library");
        let grants = ScriptGrants::in_config_dir(dir.path(), &library);
        let mut panel = ScriptsPanel::default();

        let read = panel
            .set_library(&library, vec![library_script(&library, "a.lua", "")])
            .with_grants(Some(grants.clone()));
        panel.update(read.load());
        assert_eq!(panel.notice, None, "no grants file is no problem");

        std::fs::write(grants.file(), "[[grants]]\n").expect("grants");
        let read = panel
            .set_library(&library, vec![library_script(&library, "a.lua", "")])
            .with_grants(Some(grants.clone()));
        panel.update(read.load());
        let notice = panel.notice.clone().expect("notice");
        assert!(notice.contains("script-grants.toml"), "{notice}");
        assert!(notice.contains("`grants`"), "{notice}");

        std::fs::write(grants.file(), "").expect("fixed grants");
        let read = panel
            .set_library(&library, vec![library_script(&library, "a.lua", "")])
            .with_grants(Some(grants));
        panel.update(read.load());
        assert_eq!(panel.notice, None, "a fixed file clears its notice");
    }

    #[test]
    fn a_fixed_grants_file_keeps_any_other_notice() {
        use transitus_script::host::ScriptGrants;

        let dir = tempfile::tempdir().expect("dir");
        let library = dir.path().join("library");
        std::fs::create_dir(&library).expect("library");
        let grants = ScriptGrants::in_config_dir(dir.path(), &library);
        std::fs::write(grants.file(), "[[grants]]\n").expect("grants");
        let mut panel = ScriptsPanel::default();
        let load = |panel: &mut ScriptsPanel| {
            let read = panel
                .set_library(&library, vec![library_script(&library, "a.lua", "")])
                .with_grants(Some(grants.clone()));
            panel.update(read.load());
        };
        load(&mut panel);
        assert!(panel.notice.is_some());

        panel.hint_no_tab();
        std::fs::write(grants.file(), "").expect("fixed grants");
        load(&mut panel);

        assert_eq!(panel.notice(), Some(strings::SCRIPTS_NO_TAB_HINT));
    }

    #[test]
    fn manifests_read_for_an_older_list_are_ignored() {
        let dir = tempfile::tempdir().expect("dir");
        let old = vec![library_script(dir.path(), "old.lua", "")];
        let new = vec![library_script(dir.path(), "new.lua", "")];
        let mut panel = ScriptsPanel::default();

        let stale = panel.set_library(dir.path(), old);
        let fresh = panel.set_library(dir.path(), new);
        panel.update(stale.load());

        assert!(panel.details("new.lua").expect("listed").caps.pending);
        panel.update(fresh.load());
        assert!(!panel.details("new.lua").expect("listed").caps.pending);
        assert_eq!(panel.details("old.lua"), None);
    }

    #[test]
    fn cancelling_a_run_makes_its_failed_end_read_as_cancelled() {
        use super::super::history::ManualRunClock;
        use crate::strings::ScriptRunState;

        let clock = ManualRunClock::new();
        let mut panel = ScriptsPanel::with_clock(clock.clone());
        let cancel = CancelToken::new();
        panel.started(RunId(1), "a.lua".to_owned(), cancel.clone());
        panel.started(RunId(2), "b.lua".to_owned(), CancelToken::new());
        assert_eq!(panel.running(), 2);

        panel.update(Message::Cancel(RunId(1)));
        clock.advance(std::time::Duration::from_secs(2));
        panel.on_run_event(RunId(1), RunEvent::Finished { succeeded: false });
        panel.on_run_event(RunId(2), RunEvent::Finished { succeeded: false });

        assert!(cancel.is_cancelled());
        assert_eq!(panel.running(), 0);
        let state = |id| panel.history.get(RunId(id)).expect("run").state;
        assert_eq!(state(1), ScriptRunState::Cancelled);
        assert_eq!(state(2), ScriptRunState::Failed);
    }

    #[test]
    fn the_clock_ticks_only_while_a_run_is_running_and_on_screen() {
        let mut panel = ScriptsPanel::default();
        let _ = PanelHost::visibility_changed(&mut panel, true);
        assert!(!panel.wants_tick(true), "no runs");

        panel.started(RunId(1), "a.lua".to_owned(), CancelToken::new());
        assert!(panel.wants_tick(false), "visible with a run");

        let _ = PanelHost::visibility_changed(&mut panel, false);
        assert!(!panel.wants_tick(false), "hidden, no run window");
        assert!(panel.wants_tick(true), "hidden, but a run window shows it");

        let _ = PanelHost::visibility_changed(&mut panel, true);
        panel.on_run_event(RunId(1), RunEvent::Finished { succeeded: true });
        assert!(!panel.wants_tick(true), "only finished runs");
    }

    #[test]
    fn focusing_the_panel_lands_on_the_filter() {
        let mut panel = ScriptsPanel::default();
        let gained = PanelHost::focus_changed(&mut panel, true);
        let lost = PanelHost::focus_changed(&mut panel, false);

        let mut probe = Probe::new(PanelHost::view(&panel));
        assert_eq!(probe.focused(), None, "nothing is focused before the hook");
        assert_eq!(probe.apply(lost), 0, "losing focus does not touch widgets");
        assert_eq!(probe.apply(gained), 1);
        assert_eq!(probe.focused(), Some(named("scripts-filter")));
    }

    /// An opener that records the folders it is asked for and fails on request.
    #[derive(Clone, Default)]
    struct FolderLog {
        opened: std::sync::Arc<std::sync::Mutex<Vec<PathBuf>>>,
        fail: bool,
    }

    impl FolderLog {
        fn opened(&self) -> Vec<PathBuf> {
            self.opened.lock().expect("lock").clone()
        }
    }

    impl Opener for FolderLog {
        fn open_url(&mut self, _: &str) -> std::io::Result<()> {
            Ok(())
        }

        fn open_folder(&mut self, dir: &Path) -> std::io::Result<()> {
            if self.fail {
                return Err(std::io::Error::other("no file manager"));
            }
            self.opened.lock().expect("lock").push(dir.to_path_buf());
            Ok(())
        }
    }

    #[test]
    fn pressing_the_folder_link_opens_the_scripts_folder_once() {
        let log = FolderLog::default();
        let mut panel = ScriptsPanel::with_opener(log.clone());
        let _ = panel.set_library(Path::new("my-scripts"), Vec::new());

        panel.update(Message::OpenFolder);

        assert_eq!(log.opened(), [PathBuf::from("my-scripts")]);
        assert_eq!(panel.notice(), None);
    }

    #[test]
    fn without_a_known_folder_nothing_is_opened() {
        let log = FolderLog::default();
        let mut panel = ScriptsPanel::with_opener(log.clone());

        panel.update(Message::OpenFolder);

        assert!(log.opened().is_empty());
        assert_eq!(panel.notice(), None);
    }

    #[test]
    fn a_folder_that_cannot_be_opened_is_a_notice() {
        let log = FolderLog {
            fail: true,
            ..FolderLog::default()
        };
        let mut panel = ScriptsPanel::with_opener(log);
        let _ = panel.set_library(Path::new("my-scripts"), Vec::new());

        panel.update(Message::OpenFolder);

        let notice = panel.notice().expect("notice");
        assert!(notice.contains("no file manager"), "{notice}");
    }

    #[test]
    fn the_folder_path_and_the_drop_hint_show_and_only_the_path_is_a_link() {
        use iced::keyboard::key::Named;

        let mut panel = ScriptsPanel::default();
        assert_eq!(
            texts(panel.folder_line()),
            [strings::SCRIPTS_DROP_HINT],
            "no folder, no link"
        );
        assert!(
            Probe::new(panel.folder_line())
                .activate_each(Named::Enter)
                .is_empty()
        );

        let _ = panel.set_library(Path::new("my-scripts"), Vec::new());

        assert_eq!(
            texts(panel.folder_line()),
            [strings::scripts_folder_drop_hint()]
        );
        assert_eq!(
            collect::<Part, _>(panel.folder_line()),
            [Part::Link("Folder: my-scripts".to_owned())]
        );
        let pressed = Probe::new(panel.folder_line()).activate_each(Named::Enter);
        assert_eq!(pressed.len(), 1);
        assert!(matches!(pressed[0][..], [Message::OpenFolder]));
    }

    #[test]
    fn refresh_is_a_header_control_and_not_part_of_the_panel_content() {
        use iced::keyboard::key::Named;

        let pressed = |panel: &ScriptsPanel| -> Vec<String> {
            let header = PanelHost::header_actions(panel).expect("header actions");
            Probe::new(header)
                .activate_each(Named::Space)
                .into_iter()
                .map(|messages| format!("{messages:?}"))
                .collect()
        };
        let mut panel = ScriptsPanel::default();

        assert_eq!(
            pressed(&panel),
            [
                "[Automation(Panel(Refresh))]",
                "[Automation(Panel(EditSeveral))]",
                "[Automation(Panel(BuiltinScriptsToggled(false)))]",
                "[Automation(Panel(TriggersPausedToggled(true)))]"
            ]
        );
        let content = texts(panel.content());
        assert!(
            !content.contains(&strings::SCRIPTS_REFRESH.to_owned()),
            "{content:?}"
        );
        assert!(
            !content.contains(&strings::SCRIPTS_ENABLE_BUILTIN.to_owned()),
            "the switch is a header control: {content:?}"
        );

        panel.set_builtin_enabled(false);
        assert_eq!(
            pressed(&panel)[2],
            "[Automation(Panel(BuiltinScriptsToggled(true)))]",
            "the switch follows the state the app sets"
        );
    }

    #[test]
    fn the_pause_check_box_flips_the_setting_and_is_dead_while_a_policy_locks_it() {
        use iced::keyboard::key::Named;

        let pressed = |panel: &ScriptsPanel| -> Vec<String> {
            let header = PanelHost::header_actions(panel).expect("header actions");
            Probe::new(header)
                .activate_each(Named::Space)
                .into_iter()
                .map(|messages| format!("{messages:?}"))
                .collect()
        };
        let mut panel = ScriptsPanel::default();
        panel.set_triggers_paused(true, false);
        assert_eq!(
            pressed(&panel)[3],
            "[Automation(Panel(TriggersPausedToggled(false)))]",
            "a paused box unpauses"
        );

        panel.set_triggers_paused(false, true);
        assert_eq!(
            pressed(&panel).len(),
            3,
            "a locked box takes no key: only Refresh, Edit several and the built-in switch remain"
        );
        let texts = texts(PanelHost::header_actions(&panel).expect("header actions"));
        assert!(
            texts.contains(&strings::SCRIPTS_PAUSE_TRIGGERS.to_owned()),
            "the box is still shown: {texts:?}"
        );
    }
}
