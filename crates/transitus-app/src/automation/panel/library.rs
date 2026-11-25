//! The library half of the Scripts panel: the name filter, one two-row item per library and
//! built-in script, and the drawer bar's search box with the buttons of the selected script.

use std::fmt;

use iced::widget::tooltip::Position;
use iced::widget::{column, container, row, text};
use iced::{Alignment, Element, Length};
use transitus_core::model::ScriptIdentity;
use transitus_script::host::{BuiltinLibrary, LibraryScript};

use super::tree::{Folder, FolderPath, ScriptTree};
use super::{
    BAR_FILTER_ID, FILTER_ID, GAP, LIST_PORTION, Message, NAME_MAX_WIDTH, SMALL_TEXT_SIZE,
    ScriptsPanel, TEXT_SIZE,
};
use crate::automation::caps::{ConsentState, ScriptCaps};
use crate::automation::triggers::{Suppressed, TriggerSummary};
use crate::local_time::LocalTime;
use crate::strings;
use crate::style;
use crate::widgets::filter_select::filter_select;
use crate::widgets::key_button::key_button;
use crate::widgets::named_button::{tip, tip_element};
use crate::widgets::selection_cue::marked;
use crate::widgets::ui::{ButtonKind, Collapsible};

/// The name filter of the list: a script shows while its displayed name contains the text.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct ScriptFilter {
    text: String,
}

impl ScriptFilter {
    pub(super) fn new(text: String) -> Self {
        Self { text }
    }

    /// The text as typed.
    pub(super) fn text(&self) -> &str {
        &self.text
    }

    /// Whether `script` shows: its name without the `builtin:` prefix contains the text,
    /// ignoring case and surrounding spaces; every script matches an empty filter.
    pub(super) fn matches(&self, script: &LibraryScript) -> bool {
        displayed(&script.name)
            .to_lowercase()
            .contains(&self.text.trim().to_lowercase())
    }
}

/// The name a script is listed under.
pub(super) fn displayed(name: &str) -> &str {
    name.strip_prefix(BuiltinLibrary::PREFIX).unwrap_or(name)
}

/// The name a script is listed under inside its folder: the last part of its path.
fn file_name(name: &str) -> &str {
    displayed(name).rsplit('/').next().unwrap_or_default()
}

/// One script of the list: its name, then its buttons. The name selects the script. A built-in
/// script also offers to copy itself into the library, because it cannot be edited where it is.
struct ScriptRow<'a> {
    script: &'a LibraryScript,
    builtin: bool,
    prompt_all: bool,
    selected: bool,
    /// The script runs by itself.
    auto: Option<AutoMarker>,
    consent: ConsentState,
    /// The consent marker opens the question that allows the risky grants without a run.
    reviewable: bool,
}

/// The text of the consent marker of a script in `state`; none when it needs no consent.
fn consent_marker(state: ConsentState) -> Option<&'static str> {
    match state {
        ConsentState::NotRequired => None,
        ConsentState::Needed => Some(strings::SCRIPTS_CONSENT_MARKER_NEEDED),
        ConsentState::Allowed => Some(strings::SCRIPTS_CONSENT_MARKER_ALLOWED),
    }
}

/// The marker of a script that runs by itself, with the tooltip that lists its triggers.
struct AutoMarker {
    tip: String,
    /// The triggers do not run now: the policy or the user's pause holds them back.
    muted: bool,
}

impl<'a> ScriptRow<'a> {
    fn view(self) -> Element<'a, Message> {
        let name = || self.script.name.clone();
        let pick = if self.selected {
            ButtonKind::Primary
        } else {
            ButtonKind::Ghost
        };
        let title = key_button(marked(
            text(file_name(&self.script.name)).size(TEXT_SIZE),
            self.selected,
            TEXT_SIZE,
        ))
        .padding(style::COMPACT_PADDING)
        .width(Length::Fill)
        .style(pick.style())
        .on_press(Message::SelectScript(name()));
        let title: Element<'a, Message> = match self.auto {
            Some(AutoMarker {
                tip: summary,
                muted,
            }) => {
                let look: fn(&iced::Theme) -> text::Style = if muted {
                    crate::theme::secondary_text
                } else {
                    text::primary
                };
                let marker = text(strings::SCRIPTS_AUTO_MARKER)
                    .size(SMALL_TEXT_SIZE)
                    .style(look);
                row![title, tip(marker, tip_element(&summary), Position::Bottom)]
                    .spacing(GAP)
                    .align_y(Alignment::Center)
                    .into()
            }
            None => title.into(),
        };
        let title: Element<'a, Message> = match consent_marker(self.consent) {
            Some(marker) => {
                // A state, not an error: a run by hand asks first, so the marker stays quiet.
                let label = text(marker)
                    .size(SMALL_TEXT_SIZE)
                    .style(crate::theme::secondary_text);
                let marker: Element<'a, Message> = if self.reviewable {
                    tip(
                        key_button(label)
                            .padding(style::COMPACT_PADDING)
                            .style(ButtonKind::Ghost.style())
                            .on_press(Message::ReviewConsent(name())),
                        tip_element(strings::SCRIPTS_CONSENT_MARKER_REVIEW_TIP),
                        Position::Bottom,
                    )
                } else {
                    tip(
                        label,
                        tip_element(strings::scripts_consent(self.consent)),
                        Position::Bottom,
                    )
                };
                row![title, marker]
                    .spacing(GAP)
                    .align_y(Alignment::Center)
                    .into()
            }
            None => title,
        };
        let mut buttons = row![
            ButtonKind::Secondary
                .compact(strings::SCRIPTS_LIST_RUN_DEFAULTS)
                .focus_on_click(false)
                .on_press(Message::Run(name())),
            ButtonKind::Secondary
                .compact(strings::SCRIPTS_LIST_RUN_PROMPT_ALL)
                .focus_on_click(false)
                .on_press_maybe(self.prompt_all.then(|| Message::RunAsk(name()))),
            ButtonKind::Secondary
                .compact(strings::SCRIPTS_LIST_PROPERTIES)
                .on_press(Message::Properties(name())),
        ]
        .spacing(GAP)
        .align_y(Alignment::Center);
        if self.builtin {
            buttons = buttons.push(
                ButtonKind::Secondary
                    .compact(strings::SCRIPTS_COPY_BUILTIN)
                    .on_press(Message::CopyBuiltin(name())),
            );
        }
        column![title, buttons.wrap()].spacing(GAP).into()
    }
}

impl ScriptsPanel {
    /// Whether Run (Prompt All) works for `name`: only a script whose manifest declares
    /// parameters has a form to open (a manifest still being read declares none yet).
    pub(super) fn can_prompt_all(&self, name: &str) -> bool {
        self.library
            .iter()
            .chain(&self.builtin)
            .any(|(script, caps)| script.name == name && caps.has_parameters())
    }

    /// The marker for a script that has a switched-on trigger.
    fn auto_marker(&self, name: &str, builtin: bool, caps: &ScriptCaps) -> Option<AutoMarker> {
        let suppressed = Suppressed::of(self.triggers_locked, self.triggers_paused);
        let identity = if builtin {
            format!("{}{name}", ScriptIdentity::BUILTIN_PREFIX)
        } else {
            name.to_owned()
        };
        let next = self
            .next_runs
            .get(&identity)
            .map(|at| LocalTime::format(*at));
        TriggerSummary::of(caps.triggers(), suppressed, next.as_deref()).map(|tip| AutoMarker {
            tip,
            muted: suppressed.is_some(),
        })
    }

    /// The contents of `folder` of `scripts`: its subfolders, each folding under its header, then
    /// its scripts.
    fn folder_items<'a>(
        &'a self,
        folder: Folder,
        scripts: &'a [(LibraryScript, ScriptCaps)],
        builtin: bool,
    ) -> Vec<Element<'a, Message>> {
        let filtering = !self.filter.text().trim().is_empty();
        let mut items = Vec::new();
        for sub in folder.folders.into_values() {
            let open = self.folds.is_open(&sub.path, filtering);
            let title = strings::scripts_folder_title(&sub.name, sub.count());
            let path = sub.path.clone();
            items.push(
                Collapsible::new(title, open, Message::ToggleFolder(path))
                    .body(move || {
                        column(self.folder_items(sub, scripts, builtin))
                            .spacing(GAP)
                            .into()
                    })
                    .into(),
            );
        }
        items.extend(folder.scripts.into_iter().map(|at| {
            let script = &scripts[at].0;
            ScriptRow {
                script,
                builtin,
                prompt_all: self.can_prompt_all(&script.name),
                selected: self.selected.as_deref() == Some(script.name.as_str()),
                auto: self.auto_marker(&script.name, builtin, &scripts[at].1),
                consent: scripts[at].1.consent(),
                reviewable: scripts[at].1.consent_review().is_some(),
            }
            .view()
        }));
        items
    }

    /// The Built-in folder holding the built-in scripts of `tree`, folded until opened.
    fn builtin_folder(&self, tree: Folder) -> Element<'_, Message> {
        let filtering = !self.filter.text().trim().is_empty();
        let open = self.folds.is_open(&FolderPath::builtin_root(), filtering);
        let title = strings::scripts_folder_title(strings::SCRIPTS_BUILTIN_HEADING, tree.count());
        Collapsible::new(
            title,
            open,
            Message::ToggleFolder(FolderPath::builtin_root()),
        )
        .body(move || {
            column(self.folder_items(tree, &self.builtin, true))
                .spacing(GAP)
                .into()
        })
        .into()
    }

    pub(super) fn library_view(&self) -> Element<'_, Message> {
        let library = ScriptTree::of(&self.library, |script| self.filter.matches(script));
        let builtin = ScriptTree::of(&self.builtin, |script| self.filter.matches(script));
        let mut list = column![].spacing(GAP * 2.0);
        if self.library.is_empty() {
            list = list.push(text(strings::SCRIPTS_EMPTY_LIBRARY).size(TEXT_SIZE));
        } else if library.is_empty() && builtin.is_empty() {
            list = list
                .push(text(strings::scripts_no_match(self.filter.text().trim())).size(TEXT_SIZE));
        }
        list = list.extend(self.folder_items(library, &self.library, false));
        if !builtin.is_empty() {
            list = list.push(self.builtin_folder(builtin));
        }
        column![self.filter_row(), style::scroll(list).height(Length::Fill)]
            .spacing(GAP)
            .width(Length::FillPortion(LIST_PORTION))
            .into()
    }

    /// The filter field, with a button that clears it while it holds text.
    fn filter_row(&self) -> Element<'_, Message> {
        let mut filter = row![
            style::text_field(strings::SCRIPTS_LIST_FILTER_PLACEHOLDER, self.filter.text())
                .id(FILTER_ID)
                .size(TEXT_SIZE)
                .on_input(Message::FilterChanged)
                .width(Length::Fill)
        ]
        .spacing(GAP)
        .align_y(Alignment::Center);
        if !self.filter.text().is_empty() {
            filter = filter.push(
                ButtonKind::Ghost
                    .compact(strings::SCRIPTS_LIST_FILTER_CLEAR)
                    .on_press(Message::FilterChanged(String::new())),
            );
        }
        filter.into()
    }

    /// The bar: a search box over every script, then the selected script's name when the box
    /// does not already hold it, then that script's buttons.
    pub(super) fn bar(&self) -> Element<'_, Message> {
        let empty = if self.library.is_empty() && self.builtin.is_empty() {
            strings::SCRIPTS_NO_SCRIPTS
        } else {
            strings::SCRIPTS_NO_MATCH
        };
        let search = filter_select(
            self.choices(),
            self.filter.text(),
            Message::FilterChanged,
            |choice| Message::PickScript(choice.name),
        )
        .id(BAR_FILTER_ID)
        .placeholder(strings::SCRIPTS_SEARCH_PLACEHOLDER)
        .empty_text(empty)
        .text_size(TEXT_SIZE)
        .padding([1.0, 4.0])
        .width(Length::Fill);
        let mut bar = row![search].spacing(GAP).align_y(Alignment::Center);
        let Some(name) = self.selected.as_deref() else {
            return bar.into();
        };
        if self.filter.text().trim() != displayed(name) {
            bar = bar.push(
                container(
                    text(displayed(name))
                        .size(SMALL_TEXT_SIZE)
                        .style(crate::theme::secondary_text),
                )
                .max_width(NAME_MAX_WIDTH)
                .clip(true),
            );
        }
        bar.push(
            ButtonKind::Secondary
                .compact(strings::SCRIPTS_LIST_RUN_DEFAULTS)
                .focus_on_click(false)
                .on_press(Message::Run(name.to_owned())),
        )
        .push(
            ButtonKind::Secondary
                .compact(strings::SCRIPTS_LIST_RUN_PROMPT_ALL)
                .focus_on_click(false)
                .on_press_maybe(
                    self.can_prompt_all(name)
                        .then(|| Message::RunAsk(name.to_owned())),
                ),
        )
        .push(
            ButtonKind::Secondary
                .compact(strings::SCRIPTS_LIST_PROPERTIES)
                .on_press(Message::Properties(name.to_owned())),
        )
        .into()
    }

    /// The scripts the bar's search box offers: the library's then the built-in ones, those the
    /// filter lets through.
    fn choices(&self) -> Vec<ScriptChoice> {
        let listed = |scripts: &[(LibraryScript, ScriptCaps)], builtin| {
            scripts
                .iter()
                .filter(|(script, _)| self.filter.matches(script))
                .map(|(script, _)| ScriptChoice::of(script, builtin))
                .collect::<Vec<_>>()
        };
        let mut choices = listed(&self.library, false);
        choices.extend(listed(&self.builtin, true));
        choices
    }
}

/// One entry of the bar's search list: the script's full name and how the list names it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ScriptChoice {
    pub(super) name: String,
    display: String,
}

impl ScriptChoice {
    fn of(script: &LibraryScript, builtin: bool) -> Self {
        let shown = displayed(&script.name);
        Self {
            name: script.name.clone(),
            display: if builtin {
                strings::scripts_builtin_choice(shown)
            } else {
                shown.to_owned()
            },
        }
    }
}

impl fmt::Display for ScriptChoice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.display)
    }
}

/// The scripts of a list with their manifests still to be read.
pub(super) fn pending(scripts: Vec<LibraryScript>) -> Vec<(LibraryScript, ScriptCaps)> {
    scripts
        .into_iter()
        .map(|script| (script, ScriptCaps::pending()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::automation::panel::Location;
    use crate::automation::panel::tests::library_script;
    use crate::credential_origin::probe::texts;
    use crate::panels::PanelHost;
    use crate::panels::focus_probe::Probe;

    const ASKS: &str = "-- transitus:parameters\n-- [[parameter]]\n-- name = \"folder\"\n\
         -- type = \"string\"\nprint('x')\n";

    /// The messages each control of `panel`'s content sends on Enter, in focus order; the
    /// filter field and a disabled button send none.
    fn pressed(panel: &ScriptsPanel) -> Vec<String> {
        use iced::keyboard::key::Named;

        Probe::new(panel.content())
            .activate_each(Named::Enter)
            .into_iter()
            .map(|messages| format!("{messages:?}"))
            .collect()
    }

    fn builtin_script(dir: &std::path::Path, name: &str, source: &str) -> LibraryScript {
        let mut script = library_script(dir, name, source);
        script.name = format!("{}{name}", BuiltinLibrary::PREFIX);
        script
    }

    #[test]
    fn rows_show_as_reading_until_their_manifests_arrive() {
        let dir = tempfile::tempdir().expect("dir");
        let scripts = vec![library_script(
            dir.path(),
            "api.lua",
            "-- transitus:capabilities\n-- api = [\"sessions:read\"]\n",
        )];
        let mut panel = ScriptsPanel::default();

        let read = panel.set_library(dir.path(), scripts);

        assert!(panel.details("api.lua").expect("listed").caps.pending);
        panel.update(read.load());
        let caps = panel.details("api.lua").expect("listed").caps;
        assert!(!caps.pending);
        assert_eq!(caps.permissions[0].name, "sessions:read");
    }

    #[test]
    fn a_script_row_is_its_name_button_over_its_buttons_and_says_nothing_of_its_permissions() {
        let dir = tempfile::tempdir().expect("dir");
        let mut panel = ScriptsPanel::default();
        let read = panel.set_library(
            dir.path(),
            vec![library_script(
                dir.path(),
                "api.lua",
                "-- transitus:capabilities\n-- api = [\"sessions:read\"]\n",
            )],
        );
        panel.update(read.load());

        let shown = texts(panel.library_view());

        assert_eq!(
            shown,
            [
                "",
                "api.lua",
                strings::SCRIPTS_LIST_RUN_DEFAULTS,
                strings::SCRIPTS_LIST_RUN_PROMPT_ALL,
                strings::SCRIPTS_LIST_PROPERTIES,
            ]
        );
    }

    #[test]
    fn a_script_with_a_trigger_shows_a_marker_with_its_triggers_and_one_without_does_not() {
        use transitus_core::model::{ScriptTriggers, TriggerKind, TriggerSpec};

        let dir = tempfile::tempdir().expect("dir");
        let mut panel = ScriptsPanel::default();
        let read = panel.set_library(
            dir.path(),
            vec![
                library_script(dir.path(), "auto.lua", "print('x')\n"),
                library_script(dir.path(), "plain.lua", "print('x')\n"),
            ],
        );
        panel.update(read.load());
        let triggers = ScriptTriggers::new(vec![
            TriggerSpec::new(TriggerKind::FirstUnlockOfDay),
            TriggerSpec::new(TriggerKind::DailyAt {
                hour: 8,
                minute: 30,
            }),
        ]);
        let at = panel
            .library
            .iter()
            .position(|(script, _)| script.name == "auto.lua")
            .expect("listed");
        let caps = std::mem::take(&mut panel.library[at].1);
        panel.library[at].1 = caps.with_triggers(triggers);

        let shown = texts(panel.library_view());
        assert_eq!(
            shown
                .iter()
                .filter(|text| text.as_str() == strings::SCRIPTS_AUTO_MARKER)
                .count(),
            1,
            "only the scheduled script is marked: {shown:?}"
        );
        let marker = panel
            .auto_marker(
                &panel.library[at].0.name.clone(),
                false,
                &panel.library[at].1,
            )
            .expect("marker");
        assert_eq!(
            marker.tip,
            "Runs: first unlock of the day, daily 08:30. Next automatic run: -"
        );
        assert!(!marker.muted);
        let plain = 1 - at;
        assert!(
            panel
                .auto_marker(
                    &panel.library[plain].0.name.clone(),
                    false,
                    &panel.library[plain].1
                )
                .is_none()
        );
    }

    #[test]
    fn a_row_marks_a_script_that_needs_or_has_consent_and_no_other() {
        let dir = tempfile::tempdir().expect("dir");
        let mut panel = ScriptsPanel::default();
        let read = panel.set_library(
            dir.path(),
            ["needs.lua", "has.lua", "plain.lua"]
                .map(|name| library_script(dir.path(), name, "print('x')\n"))
                .to_vec(),
        );
        panel.update(read.load());
        for (at, state) in [
            (0, ConsentState::Needed),
            (1, ConsentState::Allowed),
            (2, ConsentState::NotRequired),
        ] {
            let caps = std::mem::take(&mut panel.library[at].1);
            panel.library[at].1 = caps.with_consent(state);
        }

        let shown = texts(panel.library_view());
        let count = |marker: &str| shown.iter().filter(|text| text.as_str() == marker).count();

        assert_eq!(
            count(strings::SCRIPTS_CONSENT_MARKER_NEEDED),
            1,
            "{shown:?}"
        );
        assert_eq!(
            count(strings::SCRIPTS_CONSENT_MARKER_ALLOWED),
            1,
            "{shown:?}"
        );
    }

    #[test]
    fn the_needed_marker_reads_as_a_state_and_the_others_are_unchanged() {
        assert_eq!(
            consent_marker(ConsentState::Needed),
            Some("Asks on first run")
        );
        assert_eq!(consent_marker(ConsentState::Allowed), Some("Allowed"));
        assert_eq!(consent_marker(ConsentState::NotRequired), None);
        assert!(
            strings::scripts_consent(ConsentState::Needed).contains("asks once before it runs"),
            "the tip explains the question"
        );
    }

    #[test]
    fn the_needed_marker_opens_the_review_and_cancel_records_nothing() {
        use iced::keyboard::key::Named;
        use transitus_script::host::{ScriptConsents, ScriptIdentities};

        let dir = tempfile::tempdir().expect("dir");
        let library = dir.path().join("library");
        std::fs::create_dir(&library).expect("library");
        let consents = ScriptConsents::in_config_dir(&dir.path().join("config"));
        let choices = crate::automation::choices::UserChoices::new(
            transitus_core::model::ScriptSettings::in_config_dir(dir.path()),
            ScriptIdentities::new(&library),
        );
        let mut panel = ScriptsPanel::default();
        let read = panel
            .set_library(
                &library,
                vec![library_script(
                    &library,
                    "risky.lua",
                    "-- transitus:capabilities\n-- exec = [\"ping\"]\n",
                )],
            )
            .with_choices(Some(choices))
            .with_consents(Some(consents.clone()));
        panel.update(read.load());
        assert!(panel.awaits_consent());

        let pressed: Vec<String> = Probe::new(panel.library_view())
            .activate_each(Named::Enter)
            .into_iter()
            .map(|messages| format!("{messages:?}"))
            .collect();
        assert!(
            pressed.contains(&"[ReviewConsent(\"risky.lua\")]".to_owned()),
            "{pressed:?}"
        );

        assert!(panel.popup().is_none());
        panel.update(Message::ReviewConsent("risky.lua".to_owned()));
        assert!(panel.is_reviewing_consent());
        let asked = texts(panel.popup().expect("the question"));
        assert!(
            asked
                .iter()
                .any(|text| text.contains("runs these programs with your rights: ping")),
            "{asked:?}"
        );

        panel.update(Message::CancelConsent);
        assert!(panel.popup().is_none());
        assert!(!consents.file().exists(), "Cancel records nothing");
        assert!(panel.awaits_consent());

        panel.update(Message::ReviewConsent("risky.lua".to_owned()));
        let review = panel.take_consent_review().expect("the review");
        assert!(panel.popup().is_none(), "Allow closes the question");
        review.allow().expect("allowed");
        let read = panel
            .reread()
            .with_choices(Some(crate::automation::choices::UserChoices::new(
                transitus_core::model::ScriptSettings::in_config_dir(dir.path()),
                ScriptIdentities::new(&library),
            )));
        panel.update(read.with_consents(Some(consents)).load());
        assert_eq!(panel.library[0].1.consent(), ConsentState::Allowed);
        assert!(!panel.awaits_consent());
    }

    #[test]
    fn the_marker_is_muted_with_the_reason_while_triggers_are_paused_and_the_policy_wins() {
        use transitus_core::model::{ScriptTriggers, TriggerKind, TriggerSpec};

        let dir = tempfile::tempdir().expect("dir");
        let mut panel = ScriptsPanel::default();
        let read = panel.set_library(
            dir.path(),
            vec![library_script(dir.path(), "auto.lua", "print('x')\n")],
        );
        panel.update(read.load());
        let caps =
            std::mem::take(&mut panel.library[0].1).with_triggers(ScriptTriggers::new(vec![
                TriggerSpec::new(TriggerKind::EveryUnlock),
            ]));
        panel.library[0].1 = caps;

        let running = panel
            .auto_marker(&panel.library[0].0.name.clone(), false, &panel.library[0].1)
            .expect("marker");
        panel.set_triggers_paused(true, false);
        let paused = panel
            .auto_marker(&panel.library[0].0.name.clone(), false, &panel.library[0].1)
            .expect("marker");
        panel.set_triggers_paused(true, true);
        let policy = panel
            .auto_marker(&panel.library[0].0.name.clone(), false, &panel.library[0].1)
            .expect("marker");

        assert!(!running.muted && paused.muted && policy.muted);
        assert!(
            paused.tip.contains("Pause automatic runs"),
            "{}",
            paused.tip
        );
        assert!(policy.tip.contains("administrator"), "{}", policy.tip);
    }

    #[test]
    fn prompt_all_is_enabled_only_for_a_script_with_parameters() {
        let dir = tempfile::tempdir().expect("dir");
        let scripts = vec![
            library_script(dir.path(), "plain.lua", "print('x')\n"),
            library_script(dir.path(), "asks.lua", ASKS),
        ];
        let mut panel = ScriptsPanel::default();
        let read = panel.set_library(dir.path(), scripts);
        assert!(
            !panel.can_prompt_all("asks.lua"),
            "the manifest is not read yet"
        );
        panel.update(read.load());

        assert!(!panel.can_prompt_all("plain.lua"));
        assert!(panel.can_prompt_all("asks.lua"));
        assert!(!panel.can_prompt_all("unlisted.lua"));
        assert_eq!(
            pressed(&panel),
            [
                "[OpenFolder]",
                "[]",
                "[SelectScript(\"plain.lua\")]",
                "[Run(\"plain.lua\")]",
                "[Properties(\"plain.lua\")]",
                "[SelectScript(\"asks.lua\")]",
                "[Run(\"asks.lua\")]",
                "[RunAsk(\"asks.lua\")]",
                "[Properties(\"asks.lua\")]",
            ]
        );
    }

    /// The centre of every keyboard stop of `view`, in focus order.
    fn stop_centres(probe: &mut Probe<'_, Message>) -> Vec<iced::Point> {
        struct Centres(Vec<iced::Point>);

        impl iced::advanced::widget::Operation for Centres {
            fn focusable(
                &mut self,
                _: Option<&iced::advanced::widget::Id>,
                bounds: iced::Rectangle,
                _: &mut dyn iced::advanced::widget::operation::focusable::Focusable,
            ) {
                self.0.push(bounds.center());
            }

            fn traverse(
                &mut self,
                operate: &mut dyn FnMut(&mut dyn iced::advanced::widget::Operation),
            ) {
                operate(self);
            }
        }

        let mut centres = Centres(Vec::new());
        probe.operate(&mut centres);
        centres.0
    }

    #[test]
    fn a_clicked_list_run_button_runs_once_and_space_does_not_run_it_again() {
        use iced::keyboard::key::Named;
        use iced::mouse;

        let dir = tempfile::tempdir().expect("dir");
        let script = library_script(dir.path(), "asks.lua", ASKS);
        let row = || {
            ScriptRow {
                script: &script,
                builtin: false,
                prompt_all: true,
                selected: false,
                auto: None,
                consent: ConsentState::NotRequired,
                reviewable: false,
            }
            .view()
        };
        let click = [
            iced::Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left)),
            iced::Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left)),
        ];
        let size = iced::Size::new(400.0, 120.0);

        // The stops are the name button, Run, Run (Prompt All) and Properties.
        for (stop, expected) in [(1, "[Run(\"asks.lua\")]"), (2, "[RunAsk(\"asks.lua\")]")] {
            let mut probe = Probe::sized(row(), size);
            let at = stop_centres(&mut probe)[stop];
            let clicked = probe.send_at(&click, at);
            assert_eq!(format!("{clicked:?}"), expected);
            assert_eq!(
                probe.focused_position(),
                None,
                "a click leaves no focus ring"
            );
            assert!(
                probe.tap(Named::Space).is_empty(),
                "Space does not repeat it"
            );

            // Tab then Space still runs it.
            for _ in 0..=stop {
                probe.apply(iced::widget::operation::focus_next::<()>());
            }
            assert_eq!(probe.focused_position(), Some(stop));
            assert_eq!(format!("{:?}", probe.tap(Named::Space)), expected);
        }
    }

    /// A panel listing library script `mine.lua` (no parameters) and `asks.lua` (parameters),
    /// manifests read.
    fn library_panel(dir: &std::path::Path) -> ScriptsPanel {
        let mut panel = ScriptsPanel::default();
        let read = panel.set_library(
            dir,
            vec![
                library_script(dir, "mine.lua", "print('x')\n"),
                library_script(dir, "asks.lua", ASKS),
            ],
        );
        panel.update(read.load());
        panel
    }

    fn shown_choices(panel: &ScriptsPanel) -> Vec<String> {
        panel.choices().iter().map(ToString::to_string).collect()
    }

    /// The messages each control of the bar sends on Enter, in focus order, past the search box.
    fn bar_pressed(panel: &ScriptsPanel) -> Vec<String> {
        use iced::keyboard::key::Named;

        Probe::new(panel.bar())
            .activate_each(Named::Enter)
            .into_iter()
            .skip(1)
            .map(|messages| format!("{messages:?}"))
            .collect()
    }

    const BUTTONS: [&str; 3] = [
        strings::SCRIPTS_LIST_RUN_DEFAULTS,
        strings::SCRIPTS_LIST_RUN_PROMPT_ALL,
        strings::SCRIPTS_LIST_PROPERTIES,
    ];

    #[test]
    fn the_bar_searches_builtin_scripts_too_and_never_says_no_scripts_while_one_exists() {
        let dir = tempfile::tempdir().expect("dir");
        let mut panel = ScriptsPanel::default();
        let _ = panel.set_library(dir.path(), Vec::new());
        let _ = panel.set_builtin(vec![
            builtin_script(dir.path(), "disks.py", ""),
            builtin_script(dir.path(), "users.py", ""),
        ]);

        assert_eq!(
            shown_choices(&panel),
            ["disks.py - built-in", "users.py - built-in"]
        );
        panel.update(Message::FilterChanged("DISK".to_owned()));
        assert_eq!(shown_choices(&panel), ["disks.py - built-in"]);
        assert!(!texts(panel.bar()).contains(&strings::SCRIPTS_NO_SCRIPTS.to_owned()));

        panel.update(Message::PickScript("builtin:disks.py".to_owned()));
        assert_eq!(panel.selected.as_deref(), Some("builtin:disks.py"));
        assert_eq!(panel.filter.text(), "disks.py");
        assert_eq!(texts(panel.bar()), BUTTONS);
    }

    #[test]
    fn the_bar_offers_what_the_list_filter_lets_through_and_tells_same_named_scripts_apart() {
        let dir = tempfile::tempdir().expect("dir");
        let mut panel = ScriptsPanel::default();
        let _ = panel.set_library(
            dir.path(),
            vec![
                named(dir.path(), "Backup.lua"),
                named(dir.path(), "sync.lua"),
            ],
        );
        let _ = panel.set_builtin(vec![
            builtin_script(dir.path(), "sync.lua", ""),
            builtin_script(dir.path(), "builtin.py", ""),
        ]);

        panel.update(Message::FilterChanged("  SYNC ".to_owned()));
        assert_eq!(shown_choices(&panel), ["sync.lua", "sync.lua - built-in"]);
        panel.update(Message::FilterChanged("builtin".to_owned()));
        assert_eq!(
            shown_choices(&panel),
            ["builtin.py - built-in"],
            "the prefix is not part of the name"
        );
        for text in ["", "back", "sync", "zzz"] {
            panel.update(Message::FilterChanged(text.to_owned()));
            let listed = |scripts: &[(LibraryScript, ScriptCaps)]| {
                scripts
                    .iter()
                    .filter(|(script, _)| panel.filter.matches(script))
                    .count()
            };
            assert_eq!(
                panel.choices().len(),
                listed(&panel.library) + listed(&panel.builtin),
                "{text:?}"
            );
        }
    }

    #[test]
    fn the_bar_and_the_drawer_share_one_filter_under_two_ids() {
        let dir = tempfile::tempdir().expect("dir");
        let mut panel = library_panel(dir.path());

        panel.update(Message::FilterChanged("asks".to_owned()));
        let drawer = texts(panel.library_view());
        assert!(drawer.contains(&"asks.lua".to_owned()));
        assert!(!drawer.contains(&"mine.lua".to_owned()));
        assert_eq!(shown_choices(&panel), ["asks.lua"]);

        let bar_ids = stops(&panel, 900.0).ids();
        let mut probe = Probe::new(panel.library_view());
        let mut drawer_stops = Stops::default();
        probe.operate(&mut drawer_stops);
        let drawer_ids = drawer_stops.ids();
        assert!(bar_ids.contains(&Some(BAR_FILTER_ID)));
        assert!(drawer_ids.contains(&Some(FILTER_ID)));
        assert!(
            bar_ids
                .iter()
                .all(|id| id.is_none() || !drawer_ids.contains(id)),
            "{bar_ids:?} {drawer_ids:?}"
        );
    }

    #[test]
    fn the_buttons_of_a_script_picked_in_the_bar_replace_the_name_label() {
        let dir = tempfile::tempdir().expect("dir");
        let mut panel = library_panel(dir.path());
        assert_eq!(
            bar_pressed(&panel),
            Vec::<String>::new(),
            "nothing selected"
        );
        assert_eq!(texts(panel.bar()), Vec::<String>::new());

        panel.update(Message::PickScript("asks.lua".to_owned()));

        assert_eq!(panel.filter.text(), "asks.lua");
        assert_eq!(texts(panel.bar()), BUTTONS, "the box holds the name");
        assert_eq!(
            bar_pressed(&panel),
            [
                "[Run(\"asks.lua\")]",
                "[RunAsk(\"asks.lua\")]",
                "[Properties(\"asks.lua\")]",
            ]
        );
        panel.update(Message::PickScript("unlisted.lua".to_owned()));
        assert_eq!(panel.selected.as_deref(), Some("asks.lua"));
    }

    #[test]
    fn prompt_all_in_the_bar_follows_the_drawer_rule() {
        let dir = tempfile::tempdir().expect("dir");
        let mut panel = ScriptsPanel::default();
        let read = panel.set_library(
            dir.path(),
            vec![
                library_script(dir.path(), "mine.lua", "print('x')\n"),
                library_script(dir.path(), "asks.lua", ASKS),
            ],
        );
        panel.update(Message::PickScript("asks.lua".to_owned()));
        assert_eq!(
            bar_pressed(&panel).len(),
            2,
            "pending manifest: no form yet"
        );
        panel.update(read.load());
        assert_eq!(bar_pressed(&panel).len(), 3);

        panel.update(Message::PickScript("mine.lua".to_owned()));
        assert_eq!(
            bar_pressed(&panel).len(),
            2,
            "no parameters, nothing to ask"
        );
    }

    #[test]
    fn editing_the_filter_anywhere_drops_the_selection_and_a_refresh_keeps_a_listed_one() {
        let dir = tempfile::tempdir().expect("dir");
        let mut panel = library_panel(dir.path());
        panel.update(Message::PickScript("mine.lua".to_owned()));

        let _ = panel.set_library(
            dir.path(),
            vec![library_script(dir.path(), "mine.lua", "print('x')\n")],
        );
        assert_eq!(panel.selected.as_deref(), Some("mine.lua"));
        assert_eq!(panel.filter.text(), "mine.lua");

        let _ = panel.set_library(dir.path(), vec![named(dir.path(), "other.lua")]);
        assert_eq!(panel.selected, None, "the script is gone");

        panel.update(Message::SelectScript("other.lua".to_owned()));
        panel.update(Message::FilterChanged("o".to_owned()));
        assert_eq!(panel.selected, None);
        assert!(texts(panel.bar()).is_empty());
    }

    #[test]
    fn a_script_picked_in_the_drawer_shows_its_name_beside_the_box_and_marks_its_row() {
        use crate::widgets::selection_cue::{Shape, probe::flags};

        let dir = tempfile::tempdir().expect("dir");
        let mut panel = library_panel(dir.path());
        let marked = |panel: &ScriptsPanel| flags(panel.library_view(), Shape::Marker);
        assert_eq!(marked(&panel), [false, false]);

        panel.update(Message::SelectScript("asks.lua".to_owned()));

        assert_eq!(panel.filter.text(), "", "the shared filter is left alone");
        assert_eq!(marked(&panel), [false, true]);
        let mut shown = vec!["asks.lua"];
        shown.extend(BUTTONS);
        assert_eq!(texts(panel.bar()), shown);

        panel.update(Message::SelectScript("mine.lua".to_owned()));
        assert_eq!(marked(&panel), [true, false]);
        panel.update(Message::SelectScript("mine.lua".to_owned()));
        assert_eq!(marked(&panel), [true, false], "clicking it again keeps it");

        panel.update(Message::PickScript("asks.lua".to_owned()));
        assert_eq!(
            marked(&panel),
            [true],
            "a bar pick marks its row, the only one left"
        );
        assert_eq!(texts(panel.bar()), BUTTONS, "the box shows the name");
    }

    #[test]
    fn the_drawer_row_name_is_a_tab_stop_before_its_buttons_and_enter_and_space_select_it() {
        use iced::keyboard::key::Named;

        let dir = tempfile::tempdir().expect("dir");
        let panel = library_panel(dir.path());

        for key in [Named::Enter, Named::Space] {
            let first: Vec<String> = Probe::new(panel.library_view())
                .activate_each(key)
                .into_iter()
                .take(5)
                .map(|messages| format!("{messages:?}"))
                .collect();
            assert_eq!(
                first,
                [
                    "[]",
                    "[SelectScript(\"mine.lua\")]",
                    "[Run(\"mine.lua\")]",
                    "[Properties(\"mine.lua\")]",
                    "[SelectScript(\"asks.lua\")]",
                ],
                "{key:?}"
            );
        }
    }

    #[test]
    fn the_box_takes_the_free_width_and_leaves_the_buttons_theirs() {
        let dir = tempfile::tempdir().expect("dir");
        let mut panel = library_panel(dir.path());
        let alone = stops(&panel, 1200.0);
        assert_eq!(alone.0.len(), 1);
        assert!(alone.0[0].1.width > 1100.0, "{:?}", alone.0[0].1);

        panel.update(Message::PickScript("asks.lua".to_owned()));
        let picked = stops(&panel, 1200.0);
        let [search, run, ask, properties] = &picked.0[..] else {
            panic!("the box and three buttons: {:?}", picked.0);
        };
        let buttons = run.1.width + ask.1.width + properties.1.width;
        assert!(search.1.width > buttons, "{:?}", picked.0);
        assert!(search.1.x + search.1.width <= run.1.x);
        assert!(run.1.x < ask.1.x && ask.1.x < properties.1.x);
        for (_, bounds) in &picked.0 {
            assert!(bounds.height <= 22.0, "{bounds:?}");
        }

        let mut named_panel = library_panel(dir.path());
        named_panel.update(Message::SelectScript("asks.lua".to_owned()));
        let named = stops(&named_panel, 1200.0);
        assert_eq!(named.0.len(), 4, "the label is not a stop");
        assert!(
            named.0[0].1.width < picked.0[0].1.width,
            "the label takes room"
        );
        assert_eq!(
            PanelHost::quick_layout(&panel),
            crate::panels::QuickLayout::Fill { min_width: 560.0 }
        );
    }

    /// Every keyboard stop of a laid out view: its id and bounds, in focus order.
    #[derive(Default)]
    struct Stops(Vec<(Option<iced::widget::Id>, iced::Rectangle)>);

    impl Stops {
        fn ids(&self) -> Vec<Option<iced::widget::Id>> {
            self.0.iter().map(|(id, _)| id.clone()).collect()
        }
    }

    impl iced::advanced::widget::Operation for Stops {
        fn focusable(
            &mut self,
            id: Option<&iced::widget::Id>,
            bounds: iced::Rectangle,
            _: &mut dyn iced::advanced::widget::operation::focusable::Focusable,
        ) {
            self.0.push((id.cloned(), bounds));
        }

        fn traverse(
            &mut self,
            operate: &mut dyn FnMut(&mut dyn iced::advanced::widget::Operation),
        ) {
            operate(self);
        }
    }

    /// The stops of `panel`'s bar in a strip `width` wide.
    fn stops(panel: &ScriptsPanel, width: f32) -> Stops {
        let mut probe = Probe::sized(panel.bar(), iced::Size::new(width, 26.0));
        let mut stops = Stops::default();
        probe.operate(&mut stops);
        stops
    }

    #[test]
    fn the_builtin_group_adds_a_copy_button_and_is_absent_when_empty() {
        let dir = tempfile::tempdir().expect("dir");
        let mut panel = ScriptsPanel::default();
        let _ = panel.set_library(dir.path(), vec![library_script(dir.path(), "mine.lua", "")]);
        let mine = [
            "[OpenFolder]",
            "[]",
            "[SelectScript(\"mine.lua\")]",
            "[Run(\"mine.lua\")]",
            "[Properties(\"mine.lua\")]",
        ];
        assert_eq!(pressed(&panel), mine);

        let script = builtin_script(
            dir.path(),
            "a.lua",
            "-- transitus:capabilities\n-- api = [\"sessions:read\"]\n",
        );
        let read = panel.set_builtin(vec![script]);
        panel.update(read.load());

        let toggle = "[ToggleFolder(FolderPath { builtin: true, dir: \"\" })]";
        let folded: Vec<&str> = mine.iter().copied().chain([toggle]).collect();
        assert_eq!(pressed(&panel), folded, "the Built-in folder starts folded");
        let shown = texts(panel.library_view());
        assert!(shown.contains(&strings::scripts_folder_title(
            strings::SCRIPTS_BUILTIN_HEADING,
            1
        )));
        assert!(!shown.contains(&"a.lua".to_owned()), "{shown:?}");

        panel.update(Message::ToggleFolder(FolderPath::builtin_root()));
        let open: Vec<&str> = folded
            .iter()
            .copied()
            .chain([
                "[SelectScript(\"builtin:a.lua\")]",
                "[Run(\"builtin:a.lua\")]",
                "[Properties(\"builtin:a.lua\")]",
                "[CopyBuiltin(\"builtin:a.lua\")]",
            ])
            .collect();
        assert_eq!(pressed(&panel), open);
        let shown = texts(panel.library_view());
        assert!(
            shown.contains(&"a.lua".to_owned()),
            "built-in names are listed without their prefix: {shown:?}"
        );

        let _ = panel.set_builtin(Vec::new());
        assert_eq!(pressed(&panel), mine);
        let shown = texts(panel.library_view());
        assert!(
            !shown
                .iter()
                .any(|text| text.starts_with(strings::SCRIPTS_BUILTIN_HEADING))
        );
    }

    /// A panel listing `a.lua`, `net/b.lua`, `net/deep/c.lua` and the built-in `linux/01-x.py`.
    fn nested_panel(dir: &std::path::Path) -> ScriptsPanel {
        for sub in ["net/deep", "linux"] {
            std::fs::create_dir_all(dir.join(sub)).expect("folder");
        }
        let mut panel = ScriptsPanel::default();
        let _ = panel.set_library(
            dir,
            vec![
                named(dir, "a.lua"),
                named(dir, "net/b.lua"),
                named(dir, "net/deep/c.lua"),
            ],
        );
        let _ = panel.set_builtin(vec![named_builtin(dir, "linux/01-x.py")]);
        panel
    }

    fn named_builtin(dir: &std::path::Path, name: &str) -> LibraryScript {
        let mut script = named(dir, name);
        script.name = format!("{}{name}", BuiltinLibrary::PREFIX);
        script
    }

    fn drawer(panel: &ScriptsPanel) -> Vec<String> {
        let mut shown = texts(panel.library_view());
        shown.retain(|text| text != strings::SCRIPTS_LIST_FILTER_CLEAR);
        shown
    }

    #[test]
    fn scripts_show_under_folders_by_file_name_and_built_ins_under_their_own_folder() {
        let dir = tempfile::tempdir().expect("dir");
        let mut panel = nested_panel(dir.path());

        let shown = drawer(&panel);
        let at = |text: &str| shown.iter().position(|shown| shown == text);
        assert!(
            at("net (2)") < at("a.lua"),
            "folders come before scripts: {shown:?}"
        );
        assert!(at("deep (1)").is_some() && at("b.lua").is_some() && at("c.lua").is_some());
        assert!(
            at("net/b.lua").is_none(),
            "the folder gives the context: {shown:?}"
        );
        assert!(at("Built-in (1)").is_some());
        assert!(at("01-x.py").is_none(), "Built-in starts folded: {shown:?}");

        panel.update(Message::ToggleFolder(FolderPath::builtin_root()));
        let shown = drawer(&panel);
        assert!(shown.contains(&"linux (1)".to_owned()), "{shown:?}");
        assert!(shown.contains(&"01-x.py".to_owned()), "{shown:?}");
    }

    #[test]
    fn a_script_row_keeps_its_full_name_in_its_messages() {
        let dir = tempfile::tempdir().expect("dir");
        let panel = nested_panel(dir.path());

        let pressed = pressed(&panel);

        assert!(
            pressed.contains(&"[SelectScript(\"net/deep/c.lua\")]".to_owned()),
            "{pressed:?}"
        );
        assert!(
            pressed.contains(&"[Run(\"net/b.lua\")]".to_owned()),
            "{pressed:?}"
        );
    }

    #[test]
    fn a_folder_header_folds_its_rows_and_opens_them_again() {
        let dir = tempfile::tempdir().expect("dir");
        let mut panel = nested_panel(dir.path());
        let net = FolderPath::at(false, "net");

        let pressed = pressed(&panel);
        assert!(
            pressed.contains(&format!("[ToggleFolder({net:?})]")),
            "the header toggles its folder: {pressed:?}"
        );

        panel.update(Message::ToggleFolder(net.clone()));
        let shown = drawer(&panel);
        assert!(
            shown.contains(&"net (2)".to_owned()),
            "the header stays: {shown:?}"
        );
        for hidden in ["b.lua", "deep (1)", "c.lua"] {
            assert!(!shown.contains(&hidden.to_owned()), "{hidden}: {shown:?}");
        }
        assert!(shown.contains(&"a.lua".to_owned()));

        panel.update(Message::ToggleFolder(net));
        assert!(drawer(&panel).contains(&"c.lua".to_owned()));
    }

    #[test]
    fn a_typed_filter_opens_the_folders_with_a_match_and_leaves_out_the_rest() {
        let dir = tempfile::tempdir().expect("dir");
        let mut panel = nested_panel(dir.path());
        panel.update(Message::ToggleFolder(FolderPath::at(false, "net")));
        panel.update(Message::ToggleFolder(FolderPath::at(false, "net/deep")));

        panel.update(Message::FilterChanged("c.lua".to_owned()));

        let shown = drawer(&panel);
        assert!(shown.contains(&"net (1)".to_owned()), "{shown:?}");
        assert!(shown.contains(&"deep (1)".to_owned()), "{shown:?}");
        assert!(shown.contains(&"c.lua".to_owned()), "{shown:?}");
        for hidden in ["a.lua", "b.lua"] {
            assert!(!shown.contains(&hidden.to_owned()), "{hidden}: {shown:?}");
        }

        panel.update(Message::FilterChanged("x.py".to_owned()));
        let shown = drawer(&panel);
        assert!(
            shown.contains(&"01-x.py".to_owned()),
            "Built-in opens for a match: {shown:?}"
        );
        assert!(!shown.contains(&"net (1)".to_owned()), "{shown:?}");
    }

    #[test]
    fn picking_a_script_from_the_bar_opens_the_folders_around_it() {
        let dir = tempfile::tempdir().expect("dir");
        let mut panel = nested_panel(dir.path());
        panel.update(Message::ToggleFolder(FolderPath::at(false, "net")));
        panel.update(Message::ToggleFolder(FolderPath::at(false, "net/deep")));

        panel.update(Message::PickScript("net/deep/c.lua".to_owned()));
        panel.update(Message::PickScript("builtin:linux/01-x.py".to_owned()));
        panel.update(Message::FilterChanged(String::new()));

        let shown = drawer(&panel);
        assert!(shown.contains(&"c.lua".to_owned()), "{shown:?}");
        assert!(shown.contains(&"01-x.py".to_owned()), "{shown:?}");
    }

    #[test]
    fn the_bar_search_stays_flat() {
        let dir = tempfile::tempdir().expect("dir");
        let panel = nested_panel(dir.path());

        assert_eq!(
            shown_choices(&panel),
            [
                "a.lua",
                "net/b.lua",
                "net/deep/c.lua",
                "linux/01-x.py - built-in"
            ]
        );
    }

    #[test]
    fn a_refresh_forgets_a_fold_of_a_folder_that_is_gone() {
        let dir = tempfile::tempdir().expect("dir");
        let mut panel = nested_panel(dir.path());
        panel.update(Message::ToggleFolder(FolderPath::at(false, "net/deep")));
        assert!(!drawer(&panel).contains(&"c.lua".to_owned()));

        let _ = panel.set_library(dir.path(), vec![named(dir.path(), "a.lua")]);
        let _ = panel.set_builtin(Vec::new());
        let _ = panel.set_library(
            dir.path(),
            vec![
                named(dir.path(), "a.lua"),
                named(dir.path(), "net/deep/c.lua"),
            ],
        );

        assert!(drawer(&panel).contains(&"c.lua".to_owned()));
    }

    #[test]
    fn details_name_the_script_its_location_and_its_permissions() {
        let dir = tempfile::tempdir().expect("dir");
        let mut panel = ScriptsPanel::default();
        let _ = panel.set_library(dir.path(), vec![library_script(dir.path(), "mine.lua", "")]);
        let builtin = builtin_script(
            dir.path(),
            "a.lua",
            "-- transitus:capabilities\n-- api = [\"sessions:read\"]\n",
        );
        let read = panel.set_builtin(vec![builtin]);
        let pending = panel.details("mine.lua").expect("listed");
        assert!(pending.caps.pending, "the manifest is not read yet");
        panel.update(read.load());

        let mine = panel.details("mine.lua").expect("library script");
        assert_eq!(
            (mine.display_name.as_str(), mine.location),
            ("mine.lua", Location::Library)
        );
        assert_eq!(mine.path, dir.path().join("mine.lua"));
        let builtin = panel.details("builtin:a.lua").expect("built-in script");
        assert_eq!(
            (builtin.display_name.as_str(), builtin.location),
            ("a.lua", Location::Builtin)
        );
        assert_eq!(builtin.caps.permissions[0].name, "sessions:read");
        assert_eq!(
            panel.details("a.lua"),
            None,
            "the built-in is listed by its prefixed name"
        );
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

        let caps = |name: &str| panel.details(name).expect("listed").caps;
        assert_eq!(caps("api.lua").permissions[0].name, "sessions:read");
        assert_eq!(caps("plain.py").permissions, []);
        assert_eq!(caps("plain.py").error, None);
        for broken in ["typo.js", "gone.lua"] {
            assert!(caps(broken).error.is_some(), "{broken}");
        }
    }

    fn named(dir: &std::path::Path, name: &str) -> LibraryScript {
        library_script(dir, name, "")
    }

    #[test]
    fn the_filter_ignores_case_and_spaces_and_the_builtin_prefix() {
        let dir = tempfile::tempdir().expect("dir");
        let backup = named(dir.path(), "Backup.lua");
        let builtin = builtin_script(dir.path(), "cleanup.py", "");

        let matches =
            |text: &str, script: &LibraryScript| ScriptFilter::new(text.to_owned()).matches(script);

        assert!(matches("", &backup), "an empty filter shows everything");
        assert!(matches("  ", &backup), "so does a blank one");
        assert!(matches("back", &backup));
        assert!(matches(" BACKUP.l ", &backup));
        assert!(!matches("restore", &backup));
        assert!(matches("clean", &builtin));
        assert!(!matches("builtin", &builtin), "the prefix is not the name");
        assert!(!matches("in:", &builtin));
    }

    #[test]
    fn the_filter_narrows_both_groups_and_hides_the_builtin_heading_when_none_match() {
        let dir = tempfile::tempdir().expect("dir");
        let mut panel = ScriptsPanel::default();
        let _ = panel.set_library(
            dir.path(),
            vec![
                named(dir.path(), "backup.lua"),
                named(dir.path(), "sync.lua"),
            ],
        );
        let _ = panel.set_builtin(vec![builtin_script(dir.path(), "backup-disk.py", "")]);
        let shown = |panel: &ScriptsPanel| {
            let mut shown = texts(panel.library_view());
            shown.retain(|text| text != strings::SCRIPTS_LIST_FILTER_CLEAR);
            shown
        };

        panel.update(Message::FilterChanged("back".to_owned()));
        let narrowed = shown(&panel);
        assert!(narrowed.contains(&"backup.lua".to_owned()));
        assert!(narrowed.contains(&"backup-disk.py".to_owned()));
        assert!(!narrowed.contains(&"sync.lua".to_owned()));

        panel.update(Message::FilterChanged("sync".to_owned()));
        let library_only = shown(&panel);
        assert!(library_only.contains(&"sync.lua".to_owned()));
        assert!(
            !library_only
                .iter()
                .any(|text| text.starts_with(strings::SCRIPTS_BUILTIN_HEADING))
        );

        panel.update(Message::FilterChanged("nothing".to_owned()));
        assert_eq!(shown(&panel), [strings::scripts_no_match("nothing")]);
    }

    #[test]
    fn a_refresh_keeps_the_filter() {
        let dir = tempfile::tempdir().expect("dir");
        let mut panel = ScriptsPanel::default();
        panel.update(Message::FilterChanged("sync".to_owned()));

        let _ = panel.set_library(dir.path(), vec![named(dir.path(), "sync.lua")]);
        let _ = panel.set_builtin(Vec::new());

        assert_eq!(panel.filter.text(), "sync");
    }
}
