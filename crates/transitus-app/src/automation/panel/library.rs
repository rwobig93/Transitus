//! The library half of the Scripts panel: one row per library and built-in script with its Run
//! buttons, and the drawer strip's quick buttons.

use iced::widget::{column, row, text};
use iced::{Alignment, Element, Length};
use transitus_script::host::{BuiltinLibrary, LibraryScript};

use super::{GAP, Message, ScriptsPanel, TEXT_SIZE};
use crate::automation::caps::ScriptCaps;
use crate::strings;
use crate::style;
use crate::widgets::key_button::{KeyButton, key_button};

impl ScriptsPanel {
    pub(super) fn library_view(&self) -> Element<'_, Message> {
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
    pub(super) fn quick_buttons(&self) -> Vec<Element<'_, Message>> {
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
}

/// The scripts of a list with their manifests still to be read.
pub(super) fn pending(scripts: Vec<LibraryScript>) -> Vec<(LibraryScript, ScriptCaps)> {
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

pub(super) fn key_small<'a>(label: &str, on_press: Option<Message>) -> KeyButton<'a, Message> {
    key_button(text(label.to_owned()).size(TEXT_SIZE))
        .padding([2.0, 6.0])
        .style(style::button_secondary)
        .on_press_maybe(on_press)
}

pub(super) fn small_button<'a>(label: &str, on_press: Option<Message>) -> Element<'a, Message> {
    key_small(label, on_press).into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::automation::panel::Location;
    use crate::automation::panel::tests::library_script;
    use crate::panels::PanelHost;
    use crate::panels::focus_probe::Probe;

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
    fn details_name_the_script_its_location_and_its_permissions() {
        let dir = tempfile::tempdir().expect("dir");
        let mut panel = ScriptsPanel::default();
        let _ = panel.set_library(dir.path(), vec![library_script(dir.path(), "mine.lua", "")]);
        let mut builtin = library_script(
            dir.path(),
            "a.lua",
            "-- transitus:capabilities
-- api = [\"sessions:read\"]
",
        );
        builtin.name = "builtin:a.lua".to_owned();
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

        let first_lines = panel.first_lines();
        assert_eq!(first_lines[0], "Asks for: sessions:read");
        assert_eq!(first_lines[1], "Asks for no API access");
        for error in &first_lines[2..] {
            assert!(error.starts_with("Manifest error: "), "{first_lines:?}");
        }
    }
}
