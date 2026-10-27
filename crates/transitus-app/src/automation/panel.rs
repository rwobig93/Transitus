//! The scripts panel: the library folder's scripts with a Run button each, the runs of this
//! session with their state and a Cancel button, and the log of the selected run.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};

use iced::widget::{self, column, container, row, text};
use iced::{Alignment, Element, Length, Task};
use transitus_script::api::CancelToken;
use transitus_script::host::{BuiltinLibrary, LibraryScript, LogStream};

use super::RunEvent;
use super::caps::{CapsRead, ScriptCaps};
use super::drops::ImportReport;
use crate::panels::{PanelHost, PanelId, Slot};
use crate::strings::{self, ScriptRunState};
use crate::style;
use crate::widgets::key_button::{KeyButton, key_button};
use crate::widgets::selection_cue::marked;

const PANEL_ID: &str = "scripts";
/// The Refresh button, the control that takes keyboard focus when the panel is focused (F6).
const REFRESH_ID: widget::Id = widget::Id::new("scripts-refresh");
const TEXT_SIZE: f32 = 12.0;
const GAP: f32 = 4.0;
/// Runs kept in the list; the oldest finished ones go first.
const MAX_RUNS: usize = 20;
/// Log lines kept per run.
const MAX_LOG_LINES: usize = 500;

/// Identifies a run for the life of the app.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RunId(pub u64);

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
    Select(RunId),
    DismissNotice,
    /// The manifests of list generation `generation`, in list order, were read, with the
    /// grants file; `grants_problem` is why that file is invalid.
    CapsLoaded {
        generation: u64,
        caps: Vec<ScriptCaps>,
        grants_problem: Option<String>,
    },
}

struct Run {
    id: RunId,
    name: String,
    state: ScriptRunState,
    cancel: CancelToken,
    log: VecDeque<(LogStream, String)>,
}

#[derive(Default)]
pub struct ScriptsPanel {
    root: Option<PathBuf>,
    library: Vec<(LibraryScript, ScriptCaps)>,
    /// The built-in scripts, shown below the library.
    builtin: Vec<(LibraryScript, ScriptCaps)>,
    /// Counts the lists set, so a late manifest read for an older list is dropped.
    generation: u64,
    runs: Vec<Run>,
    selected: Option<RunId>,
    notice: Option<String>,
    /// The notice on show came from an invalid grants file.
    grants_notice: bool,
    /// The hint that no tab is open was shown.
    hinted_no_tab: bool,
}

impl ScriptsPanel {
    pub fn panel_id() -> PanelId {
        PanelId::new(PANEL_ID)
    }

    /// How many script runs are still running (the update service counts them as activity, 15-6).
    pub fn running(&self) -> usize {
        self.runs
            .iter()
            .filter(|run| run.state == ScriptRunState::Running)
            .count()
    }

    /// Shows `scripts` with their manifests pending; the returned read fills them in.
    pub fn set_library(&mut self, root: &Path, scripts: Vec<LibraryScript>) -> CapsRead {
        self.root = Some(root.to_owned());
        self.library = pending(scripts);
        self.caps_read()
    }

    /// Shows the built-in `scripts` below the library, manifests pending; an empty list hides
    /// the group. Only the read the latest of this and [`Self::set_library`] returned counts.
    pub fn set_builtin(&mut self, scripts: Vec<LibraryScript>) -> CapsRead {
        self.builtin = pending(scripts);
        self.caps_read()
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

    /// The notice on show.
    #[cfg(test)]
    pub fn notice(&self) -> Option<&str> {
        self.notice.as_deref()
    }

    /// How many runs the list holds, finished or not.
    #[cfg(test)]
    pub fn run_count(&self) -> usize {
        self.runs.len()
    }

    /// The first line under each script's name.
    #[cfg(test)]
    pub fn first_lines(&self) -> Vec<String> {
        self.library
            .iter()
            .map(|(_, caps)| caps.lines().remove(0))
            .collect()
    }

    /// The first line under each built-in script's name.
    #[cfg(test)]
    pub fn builtin_lines(&self) -> Vec<String> {
        self.builtin
            .iter()
            .map(|(_, caps)| caps.lines().remove(0))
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

    /// A run started; it is selected so its log shows.
    pub fn started(&mut self, id: RunId, name: String, cancel: CancelToken) {
        if self.runs.len() >= MAX_RUNS
            && let Some(oldest) = self
                .runs
                .iter()
                .position(|run| run.state != ScriptRunState::Running)
        {
            self.runs.remove(oldest);
        }
        self.runs.push(Run {
            id,
            name,
            state: ScriptRunState::Running,
            cancel,
            log: VecDeque::new(),
        });
        self.selected = Some(id);
    }

    pub fn on_run_event(&mut self, id: RunId, event: RunEvent) {
        let Some(run) = self.runs.iter_mut().find(|run| run.id == id) else {
            return;
        };
        match event {
            RunEvent::Line(stream, line) => {
                if run.log.len() == MAX_LOG_LINES {
                    run.log.pop_front();
                }
                run.log.push_back((stream, line));
            }
            RunEvent::Finished { succeeded: true } => run.state = ScriptRunState::Succeeded,
            RunEvent::Finished { succeeded: false } => run.state = ScriptRunState::Failed,
        }
    }

    pub fn update(&mut self, message: Message) {
        match message {
            Message::Cancel(id) => {
                if let Some(run) = self.runs.iter().find(|run| run.id == id) {
                    run.cancel.cancel();
                }
            }
            Message::Select(id) => self.selected = Some(id),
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
            Message::CapsLoaded { .. } => {}
            // The app runs, copies and refreshes; see `Automation::update`.
            Message::Refresh
            | Message::Run(_)
            | Message::RunAsk(_)
            | Message::CopyBuiltin(_)
            | Message::Dropped(_) => {}
        }
    }

    fn content(&self) -> Element<'_, Message> {
        let folder = self
            .root
            .as_deref()
            .map_or_else(String::new, strings::scripts_folder);
        let mut body = column![
            row![
                text(folder).size(TEXT_SIZE).width(Length::Fill),
                key_small(strings::SCRIPTS_REFRESH, Some(Message::Refresh)).id(REFRESH_ID),
            ]
            .spacing(GAP)
            .align_y(Alignment::Center),
            text(strings::SCRIPTS_DROP_HINT).size(TEXT_SIZE - 1.0),
        ]
        .spacing(GAP);
        if let Some(notice) = &self.notice {
            body = body.push(
                container(
                    row![
                        text(notice.as_str()).size(TEXT_SIZE).width(Length::Fill),
                        small_button(strings::SCRIPTS_DISMISS, Some(Message::DismissNotice)),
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

    fn library_view(&self) -> Element<'_, Message> {
        let mut list = column![].spacing(GAP);
        if self.library.is_empty() {
            list = list.push(text(strings::SCRIPTS_EMPTY_LIBRARY).size(TEXT_SIZE));
        }
        for (script, caps) in &self.library {
            list = list.push(script_row(script, caps, false));
        }
        if !self.builtin.is_empty() {
            list = list.push(text(strings::SCRIPTS_BUILTIN_HEADING).size(TEXT_SIZE));
            for (script, caps) in &self.builtin {
                list = list.push(script_row(script, caps, true));
            }
        }
        style::scroll(list)
            .width(Length::FillPortion(1))
            .height(Length::Fill)
            .into()
    }

    /// One button per library script for the drawer strip: a script with parameters opens its
    /// form, any other runs at once. The built-in group stays in the drawer.
    fn quick_buttons(&self) -> Vec<Element<'_, Message>> {
        self.library
            .iter()
            .map(|(script, caps)| {
                let name = script.name.clone();
                small_button(
                    &script.name,
                    Some(if caps.has_parameters() {
                        Message::RunAsk(name)
                    } else {
                        Message::Run(name)
                    }),
                )
            })
            .collect()
    }

    fn runs_view(&self) -> Element<'_, Message> {
        let runs = self.runs.iter().rev().map(|run| {
            let label = strings::scripts_run_label(&run.name, run.state);
            let cancel = (run.state == ScriptRunState::Running).then_some(Message::Cancel(run.id));
            let chosen = self.selected == Some(run.id);
            row![
                key_button(marked(text(label).size(TEXT_SIZE), chosen, TEXT_SIZE))
                    .style(if chosen {
                        style::button_primary
                    } else {
                        style::button_ghost
                    })
                    .padding([2.0, 6.0])
                    .width(Length::Fill)
                    .on_press(Message::Select(run.id)),
                small_button(strings::SCRIPTS_CANCEL, cancel),
            ]
            .spacing(GAP)
            .align_y(Alignment::Center)
            .into()
        });
        let log = self
            .runs
            .iter()
            .find(|run| Some(run.id) == self.selected)
            .map(|run| {
                column(run.log.iter().map(|(stream, line)| {
                    let line = match stream {
                        LogStream::Output => line.clone(),
                        LogStream::Error => strings::scripts_error_line(line),
                    };
                    text(line).size(TEXT_SIZE).into()
                }))
            })
            .unwrap_or_else(|| column![text(strings::SCRIPTS_NO_RUNS).size(TEXT_SIZE)]);
        column![
            style::scroll(column(runs).spacing(GAP)).height(Length::FillPortion(1)),
            style::scroll(log.spacing(1.0).width(Length::Fill)).height(Length::FillPortion(2)),
        ]
        .spacing(GAP)
        .width(Length::FillPortion(2))
        .into()
    }
}

/// The scripts of a list with their manifests still to be read.
fn pending(scripts: Vec<LibraryScript>) -> Vec<(LibraryScript, ScriptCaps)> {
    scripts
        .into_iter()
        .map(|script| (script, ScriptCaps::pending()))
        .collect()
}

/// One script of the library or, with `builtin`, of the built-in group: its name and what it
/// declares, with Run, Run... for one that takes parameters, and for a built-in one a button
/// that copies it into the library (it cannot be edited where it is).
fn script_row<'a>(
    script: &'a LibraryScript,
    caps: &ScriptCaps,
    builtin: bool,
) -> Element<'a, Message> {
    let declared = column(
        caps.lines()
            .into_iter()
            .map(|line| text(line).size(TEXT_SIZE - 1.0).into()),
    );
    let mut buttons = row![small_button(
        strings::SCRIPTS_RUN,
        Some(Message::Run(script.name.clone()))
    )]
    .spacing(GAP);
    if caps.has_parameters() {
        buttons = buttons.push(small_button(
            strings::SCRIPTS_RUN_ASK,
            Some(Message::RunAsk(script.name.clone())),
        ));
    }
    if builtin {
        buttons = buttons.push(small_button(
            strings::SCRIPTS_COPY_BUILTIN,
            Some(Message::CopyBuiltin(script.name.clone())),
        ));
    }
    let shown = script
        .name
        .strip_prefix(BuiltinLibrary::PREFIX)
        .filter(|_| builtin)
        .unwrap_or(&script.name);
    row![
        column![text(shown).size(TEXT_SIZE), declared.spacing(1.0)].width(Length::Fill),
        buttons,
    ]
    .spacing(GAP)
    .align_y(Alignment::Center)
    .into()
}

fn key_small<'a>(label: &str, on_press: Option<Message>) -> KeyButton<'a, Message> {
    key_button(text(label.to_owned()).size(TEXT_SIZE))
        .padding([2.0, 6.0])
        .style(style::button_secondary)
        .on_press_maybe(on_press)
}

fn small_button<'a>(label: &str, on_press: Option<Message>) -> Element<'a, Message> {
    key_small(label, on_press).into()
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

    fn quick_actions(&self) -> Option<Element<'_, crate::app::Message>> {
        let buttons = self.quick_buttons();
        let controls: Element<'_, Message> = if buttons.is_empty() {
            text(strings::SCRIPTS_NO_SCRIPTS).size(TEXT_SIZE).into()
        } else {
            row(buttons).spacing(GAP).align_y(Alignment::Center).into()
        };
        Some(
            controls.map(|message| crate::app::Message::Automation(super::Message::Panel(message))),
        )
    }

    fn focus_changed(&mut self, focused: bool) -> Task<crate::app::Message> {
        if focused {
            widget::operation::focus(REFRESH_ID)
        } else {
            Task::none()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::panels::focus_probe::{Probe, named};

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
                    "[Refresh]",
                    "[DismissNotice]",
                    "[Run(\"backup.lua\")]",
                    "[Select(RunId(7))]",
                    "[Cancel(RunId(7))]",
                ],
                "{key:?}"
            );
        }
    }

    fn library_script(dir: &Path, name: &str, source: &str) -> LibraryScript {
        std::fs::write(dir.join(name), source).expect("script");
        LibraryScript {
            name: name.to_owned(),
            path: dir.join(name),
            engine: transitus_script::api::EngineId::Lua,
        }
    }

    #[test]
    fn rows_show_as_reading_until_their_manifests_arrive() {
        let dir = tempfile::tempdir().expect("dir");
        let scripts = vec![library_script(
            dir.path(),
            "api.lua",
            "-- transitus:capabilities
-- api = [\"sessions:read\"]
",
        )];
        let mut panel = ScriptsPanel::default();

        let read = panel.set_library(dir.path(), scripts);

        assert_eq!(panel.first_lines(), [strings::SCRIPTS_CAPS_READING]);
        panel.update(read.load());
        assert_eq!(panel.first_lines(), ["Asks for: sessions:read"]);
    }

    #[test]
    fn only_a_script_with_parameters_offers_run_with_a_form() {
        use iced::keyboard::key::Named;

        let dir = tempfile::tempdir().expect("dir");
        let scripts = vec![
            library_script(dir.path(), "plain.lua", "print('x')\n"),
            library_script(
                dir.path(),
                "asks.lua",
                "-- transitus:parameters\n-- [[parameter]]\n-- name = \"folder\"\n\
                 -- type = \"string\"\nprint('x')\n",
            ),
        ];
        let mut panel = ScriptsPanel::default();
        let read = panel.set_library(dir.path(), scripts);
        panel.update(read.load());

        let pressed: Vec<String> = Probe::new(panel.content())
            .activate_each(Named::Enter)
            .into_iter()
            .map(|messages| format!("{messages:?}"))
            .collect();

        assert_eq!(
            pressed,
            [
                "[Refresh]",
                "[Run(\"plain.lua\")]",
                "[Run(\"asks.lua\")]",
                "[RunAsk(\"asks.lua\")]"
            ]
        );
    }

    #[test]
    fn the_strip_runs_library_scripts_and_asks_for_the_parameters_of_one_that_has_them() {
        use iced::keyboard::key::Named;

        let dir = tempfile::tempdir().expect("dir");
        let mut panel = ScriptsPanel::default();
        let quick = |panel: &ScriptsPanel| {
            Probe::new(PanelHost::quick_actions(panel).expect("quick actions"))
                .activate_each(Named::Enter)
                .into_iter()
                .flatten()
                .map(|message| format!("{message:?}"))
                .collect::<Vec<_>>()
        };
        let _ = panel.set_library(dir.path(), Vec::new());
        assert!(quick(&panel).is_empty(), "an empty library has no buttons");

        let scripts = vec![
            library_script(dir.path(), "a.lua", "print('x')\n"),
            library_script(
                dir.path(),
                "b.lua",
                "-- transitus:parameters\n-- [[parameter]]\n-- name = \"folder\"\n\
                 -- type = \"string\"\nprint('x')\n",
            ),
        ];
        let read = panel.set_library(dir.path(), scripts);
        panel.update(read.load());
        let mut builtin = library_script(dir.path(), "c.lua", "");
        builtin.name = "builtin:c.lua".to_owned();
        let read = panel.set_builtin(vec![builtin]);
        panel.update(read.load());

        assert_eq!(
            quick(&panel),
            [
                "Automation(Panel(Run(\"a.lua\")))",
                "Automation(Panel(RunAsk(\"b.lua\")))"
            ],
            "built-in scripts are not in the strip"
        );
    }

    #[test]
    fn the_builtin_group_has_run_and_copy_rows_and_is_absent_when_empty() {
        use iced::keyboard::key::Named;

        let dir = tempfile::tempdir().expect("dir");
        let mut panel = ScriptsPanel::default();
        let _ = panel.set_library(dir.path(), vec![library_script(dir.path(), "mine.lua", "")]);
        let pressed = |panel: &ScriptsPanel| -> Vec<String> {
            Probe::new(panel.content())
                .activate_each(Named::Enter)
                .into_iter()
                .map(|messages| format!("{messages:?}"))
                .collect()
        };
        assert_eq!(pressed(&panel), ["[Refresh]", "[Run(\"mine.lua\")]"]);

        let mut script = library_script(
            dir.path(),
            "a.lua",
            "-- transitus:capabilities\n-- api = [\"sessions:read\"]\n",
        );
        script.name = "builtin:a.lua".to_owned();
        let read = panel.set_builtin(vec![script]);
        panel.update(read.load());

        assert_eq!(
            pressed(&panel),
            [
                "[Refresh]",
                "[Run(\"mine.lua\")]",
                "[Run(\"builtin:a.lua\")]",
                "[CopyBuiltin(\"builtin:a.lua\")]",
            ]
        );
        assert_eq!(panel.builtin_lines(), ["Asks for: sessions:read"]);

        let _ = panel.set_builtin(Vec::new());
        assert_eq!(pressed(&panel), ["[Refresh]", "[Run(\"mine.lua\")]"]);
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

        assert_eq!(panel.first_lines(), [strings::SCRIPTS_CAPS_READING]);
        panel.update(fresh.load());
        assert_eq!(panel.first_lines(), ["Asks for no API access"]);
    }

    #[test]
    fn each_library_row_carries_the_capabilities_its_script_declares() {
        use transitus_script::api::EngineId;

        let dir = tempfile::tempdir().expect("dir");
        let script = |name: &str, engine, source: Option<&str>| {
            let path = dir.path().join(name);
            if let Some(source) = source {
                std::fs::write(&path, source).expect("script");
            }
            LibraryScript {
                name: name.to_owned(),
                path,
                engine,
            }
        };
        let mut panel = ScriptsPanel::default();
        let read = panel.set_library(
            dir.path(),
            vec![
                script(
                    "api.lua",
                    EngineId::Lua,
                    Some("-- transitus:capabilities\n-- api = [\"sessions:read\"]\n"),
                ),
                script("plain.py", EngineId::Python, Some("print('x')\n")),
                script(
                    "typo.js",
                    EngineId::JavaScript,
                    Some("// transitus:capabilities\n// apy = []\n"),
                ),
                script("gone.lua", EngineId::Lua, None),
            ],
        );

        panel.update(read.load());

        let first_lines = panel.first_lines();
        assert_eq!(first_lines[0], "Asks for: sessions:read");
        assert_eq!(first_lines[1], "Asks for no API access");
        for error in &first_lines[2..] {
            assert!(error.starts_with("Manifest error: "), "{first_lines:?}");
        }
    }

    #[test]
    fn the_selected_run_has_a_marker_the_others_lack() {
        use crate::widgets::selection_cue::{Shape, probe::flags};

        let mut panel = ScriptsPanel::default();
        panel.started(RunId(1), "one.lua".to_owned(), CancelToken::new());
        panel.started(RunId(2), "two.lua".to_owned(), CancelToken::new());

        // The list shows the newest run first.
        assert_eq!(flags(panel.content(), Shape::Marker), [true, false]);
        panel.update(Message::Select(RunId(1)));
        assert_eq!(flags(panel.content(), Shape::Marker), [false, true]);
    }

    #[test]
    fn focusing_the_panel_lands_on_the_refresh_button() {
        let mut panel = ScriptsPanel::default();
        let gained = PanelHost::focus_changed(&mut panel, true);
        let lost = PanelHost::focus_changed(&mut panel, false);

        let mut probe = Probe::new(PanelHost::view(&panel));
        assert_eq!(probe.focused(), None, "nothing is focused before the hook");
        assert_eq!(probe.apply(lost), 0, "losing focus does not touch widgets");
        assert_eq!(probe.apply(gained), 1);
        assert_eq!(probe.focused(), Some(named("scripts-refresh")));
    }
}
