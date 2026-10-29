//! Files dropped on the window while the Scripts panel is visible: who listens, who takes the
//! drop, and the off-thread copy of the files into the library.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use iced::{Subscription, event, window};
use transitus_script::host::{ImportError, ScriptHost, ScriptLibrary};

use super::panel::ScriptsPanel;
use crate::panels::Panels;
use crate::strings;
use crate::windows::FromWindow;

/// How long a drop waits for more files of the same drop (the OS sends one event per file).
pub const SETTLE: Duration = Duration::from_millis(100);

/// The outcome of one batch of dropped files: per file its name and the new path or the reason.
#[derive(Clone, Debug, Default)]
pub struct ImportReport(Vec<(String, Result<PathBuf, String>)>);

impl ImportReport {
    /// The one-line notice for the panel.
    pub fn notice(&self) -> String {
        let copied = self.0.iter().filter(|(_, result)| result.is_ok()).count();
        let first_problem = self
            .0
            .iter()
            .find_map(|(_, result)| result.as_ref().err().map(String::as_str));
        match (self.0.as_slice(), first_problem) {
            ([(_, Ok(path))], _) => strings::scripts_imported(path),
            ([_], Some(problem)) => strings::scripts_import_failed(problem),
            _ => strings::scripts_import_summary(copied, self.0.len() - copied, first_problem),
        }
    }
}

/// Copies dropped files into the library; built on the UI thread, run on a blocking one.
pub struct ScriptImport {
    library: ScriptLibrary,
    scripts: Arc<ScriptHost>,
    paths: Vec<PathBuf>,
}

impl ScriptImport {
    pub fn new(library: ScriptLibrary, scripts: Arc<ScriptHost>, paths: Vec<PathBuf>) -> Self {
        Self {
            library,
            scripts,
            paths,
        }
    }

    pub fn run(self) -> ImportReport {
        ImportReport(
            self.paths
                .into_iter()
                .map(|path| {
                    let name = path
                        .file_name()
                        .unwrap_or(path.as_os_str())
                        .to_string_lossy()
                        .into_owned();
                    let result = self
                        .library
                        .import_file(&path, self.scripts.registry())
                        .map_err(|err| match err {
                            ImportError::Io(err) => format!("{name}: {err}"),
                            other => other.to_string(),
                        });
                    (name, result)
                })
                .collect(),
        )
    }
}

/// The window's file drops, for the Scripts panel.
pub struct ScriptDrops;

impl ScriptDrops {
    /// Whether the Scripts panel is visible (its drawer open, or docked), so it is a target for
    /// files dropped on the window.
    pub fn takes_drop(panels: &Panels<crate::app::Message>) -> bool {
        panels
            .dock()
            .visible_panels()
            .contains(&ScriptsPanel::panel_id())
    }

    /// Whether the keyboard focus is on the Scripts panel.
    pub fn focused(panels: &Panels<crate::app::Message>) -> bool {
        panels.dock().focus() == Some(&ScriptsPanel::panel_id())
    }

    /// The dropped files, tagged with their window, while `active`.
    pub fn subscription(active: bool) -> Subscription<FromWindow<PathBuf>> {
        if active {
            event::listen_with(file_dropped)
        } else {
            Subscription::none()
        }
    }
}

fn file_dropped(
    event: iced::Event,
    _status: event::Status,
    window: window::Id,
) -> Option<FromWindow<PathBuf>> {
    match event {
        iced::Event::Window(window::Event::FileDropped(path)) => Some((Some(window), path)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::panels::state::ViewItem;
    use crate::panels::{Message, Slot};

    fn panels_with(slot: Slot) -> Panels<crate::app::Message> {
        let mut panels = Panels::<crate::app::Message>::default();
        panels
            .register(ScriptsPanel::default(), slot)
            .expect("register");
        panels
    }

    #[test]
    fn the_scripts_panel_takes_drops_only_while_it_is_visible() {
        let mut drawer = panels_with(Slot::Bottom);
        assert!(!ScriptDrops::takes_drop(&drawer), "a closed drawer");

        let _ = drawer.update(Message::TabClicked(ScriptsPanel::panel_id()));
        assert!(ScriptDrops::takes_drop(&drawer), "an open drawer");

        let _ = drawer.update(Message::CloseDrawer);
        assert!(!ScriptDrops::takes_drop(&drawer));
        assert!(ScriptDrops::takes_drop(&panels_with(Slot::Left)), "docked");
    }

    #[test]
    fn a_hidden_drawer_takes_no_drops_even_when_asked_to_open() {
        let mut drawer = panels_with(Slot::Bottom);
        let _ = drawer.update(Message::TabClicked(ScriptsPanel::panel_id()));
        assert!(ScriptDrops::takes_drop(&drawer));

        let _ = drawer.update(Message::ToggleView(ViewItem::Drawer));
        assert!(!ScriptDrops::takes_drop(&drawer), "hiding closes it");
        let _ = drawer.update(Message::TabClicked(ScriptsPanel::panel_id()));
        assert!(!ScriptDrops::takes_drop(&drawer), "it cannot be opened");
    }

    #[test]
    fn one_file_reports_its_path_or_its_reason_and_several_summarise() {
        let ok = |name: &str| (name.to_owned(), Ok(PathBuf::from(name)));
        let bad = |name: &str| (name.to_owned(), Err(format!("{name} is refused")));

        let one = ImportReport(vec![ok("a.lua")]).notice();
        let refused = ImportReport(vec![bad("b.txt")]).notice();
        let many = ImportReport(vec![ok("a.lua"), bad("b.txt"), bad("c.txt")]).notice();

        assert_eq!(one, strings::scripts_imported(Path::new("a.lua")));
        assert_eq!(refused, "Not added: b.txt is refused");
        assert_eq!(
            many,
            "Added 1, not added 2. First problem: b.txt is refused"
        );
    }
}
