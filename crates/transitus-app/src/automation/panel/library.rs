//! The library half of the Scripts panel: the name filter, one two-row item per library and
//! built-in script, and the drawer strip's quick buttons.

use iced::widget::{column, row, text};
use iced::{Alignment, Element, Length};
use transitus_script::host::{BuiltinLibrary, LibraryScript};

use super::{FILTER_ID, GAP, LIST_PORTION, Message, ScriptsPanel, TEXT_SIZE};
use crate::automation::caps::ScriptCaps;
use crate::strings;
use crate::style;
use crate::widgets::ui::ButtonKind;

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
fn displayed(name: &str) -> &str {
    name.strip_prefix(BuiltinLibrary::PREFIX).unwrap_or(name)
}

/// One script of the list: its name, then its buttons. A built-in script also offers to copy
/// itself into the library, because it cannot be edited where it is.
struct ScriptRow<'a> {
    script: &'a LibraryScript,
    builtin: bool,
    prompt_all: bool,
}

impl<'a> ScriptRow<'a> {
    fn view(self) -> Element<'a, Message> {
        let name = || self.script.name.clone();
        let mut buttons = row![
            ButtonKind::Secondary
                .compact(strings::SCRIPTS_LIST_RUN_DEFAULTS)
                .on_press(Message::Run(name())),
            ButtonKind::Secondary
                .compact(strings::SCRIPTS_LIST_RUN_PROMPT_ALL)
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
        column![
            text(displayed(&self.script.name)).size(TEXT_SIZE),
            buttons.wrap()
        ]
        .spacing(GAP)
        .into()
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

    /// The rows of the scripts `scripts` that pass the filter.
    fn rows<'a>(
        &'a self,
        scripts: &'a [(LibraryScript, ScriptCaps)],
        builtin: bool,
    ) -> Vec<Element<'a, Message>> {
        scripts
            .iter()
            .filter(|(script, _)| self.filter.matches(script))
            .map(|(script, _)| {
                ScriptRow {
                    script,
                    builtin,
                    prompt_all: self.can_prompt_all(&script.name),
                }
                .view()
            })
            .collect()
    }

    pub(super) fn library_view(&self) -> Element<'_, Message> {
        let library = self.rows(&self.library, false);
        let builtin = self.rows(&self.builtin, true);
        let mut list = column![].spacing(GAP * 2.0);
        if self.library.is_empty() {
            list = list.push(text(strings::SCRIPTS_EMPTY_LIBRARY).size(TEXT_SIZE));
        } else if library.is_empty() && builtin.is_empty() {
            list = list
                .push(text(strings::scripts_no_match(self.filter.text().trim())).size(TEXT_SIZE));
        }
        list = list.extend(library);
        if !builtin.is_empty() {
            list = list
                .push(text(strings::SCRIPTS_BUILTIN_HEADING).size(TEXT_SIZE))
                .extend(builtin);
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

    /// One button per library script for the drawer strip: a script with parameters opens its
    /// form, any other runs at once. The built-in group stays in the drawer.
    pub(super) fn quick_buttons(&self) -> Vec<Element<'_, Message>> {
        self.library
            .iter()
            .map(|(script, caps)| {
                let name = script.name.clone();
                ButtonKind::Secondary
                    .compact(script.name.as_str())
                    .on_press(if caps.has_parameters() {
                        Message::RunAsk(name)
                    } else {
                        Message::Run(name)
                    })
                    .into()
            })
            .collect()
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
    fn a_script_row_is_its_name_over_its_buttons_and_says_nothing_of_its_permissions() {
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
                "api.lua",
                strings::SCRIPTS_LIST_RUN_DEFAULTS,
                strings::SCRIPTS_LIST_RUN_PROMPT_ALL,
                strings::SCRIPTS_LIST_PROPERTIES,
            ]
        );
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
                "[]",
                "[Run(\"plain.lua\")]",
                "[Properties(\"plain.lua\")]",
                "[Run(\"asks.lua\")]",
                "[RunAsk(\"asks.lua\")]",
                "[Properties(\"asks.lua\")]",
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
            library_script(dir.path(), "b.lua", ASKS),
        ];
        let read = panel.set_library(dir.path(), scripts);
        panel.update(read.load());
        let read = panel.set_builtin(vec![builtin_script(dir.path(), "c.lua", "")]);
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
    fn the_builtin_group_adds_a_copy_button_and_is_absent_when_empty() {
        let dir = tempfile::tempdir().expect("dir");
        let mut panel = ScriptsPanel::default();
        let _ = panel.set_library(dir.path(), vec![library_script(dir.path(), "mine.lua", "")]);
        let mine = ["[]", "[Run(\"mine.lua\")]", "[Properties(\"mine.lua\")]"];
        assert_eq!(pressed(&panel), mine);

        let script = builtin_script(
            dir.path(),
            "a.lua",
            "-- transitus:capabilities\n-- api = [\"sessions:read\"]\n",
        );
        let read = panel.set_builtin(vec![script]);
        panel.update(read.load());

        assert_eq!(
            pressed(&panel),
            [
                "[]",
                "[Run(\"mine.lua\")]",
                "[Properties(\"mine.lua\")]",
                "[Run(\"builtin:a.lua\")]",
                "[Properties(\"builtin:a.lua\")]",
                "[CopyBuiltin(\"builtin:a.lua\")]",
            ]
        );
        let shown = texts(panel.library_view());
        assert!(shown.contains(&strings::SCRIPTS_BUILTIN_HEADING.to_owned()));
        assert!(
            shown.contains(&"a.lua".to_owned()),
            "built-in names are listed without their prefix: {shown:?}"
        );

        let _ = panel.set_builtin(Vec::new());
        assert_eq!(pressed(&panel), mine);
        let shown = texts(panel.library_view());
        assert!(!shown.contains(&strings::SCRIPTS_BUILTIN_HEADING.to_owned()));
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
        assert!(!library_only.contains(&strings::SCRIPTS_BUILTIN_HEADING.to_owned()));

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
