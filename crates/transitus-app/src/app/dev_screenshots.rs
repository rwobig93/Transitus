//! Reproducible screenshots of the GUI, for the documentation. Only in a build with the
//! `screenshots` feature, which no release package has (the dev-only features check in
//! `xtask lint` keeps it out of every dependency list).
//!
//! `TRANSITUS_DEV_SCREENSHOT=<directory>,<scenario or all>` makes the app, which must run in
//! portable mode, seed a fake profile ([`fixture`]), open the scenarios' windows one after the
//! other at their fixed sizes, write each window to `<directory>/<scenario>.png`, list what
//! happened in `<directory>/results.txt` and exit. `TRANSITUS_DEV_SCREENSHOT_SCALE` sets the
//! pixels per logical pixel (default 1); `cargo xtask screenshots` sets all of it up.
//!
//! The scenarios are the rows of [`scenario::SCENARIOS`] and [`App::screenshot_open`] opens
//! their windows; [`run::Run`] decides when to size and capture them.

mod fixture;
mod run;
mod scenario;
mod update_offer;

use std::time::Instant;

use iced::{Task, window};
use transitus_core::paths::AppPaths;

pub use self::run::Run;
use self::run::{RESULTS_FILE, Step, TICK, WindowProbe, write_png};
use self::scenario::{Request, Scenario, Target};
pub use self::update_offer::update_fixture;
use super::{App, Message as AppMessage};
use crate::panels::command_panel::CommandPanel;
use crate::session_lock::VaultAtStart;
use crate::settings_screen;
use crate::updates;
use crate::widgets::terminal::Terminal;
use crate::windows::WindowRole;

/// Embedded in every build with this feature, so a scan of a binary tells whether it has the
/// hook (`tests/update_hooks_release_guard.rs`).
pub const MARKER: &str = "TRANSITUS-DEV-SCREENSHOTS-ENABLED";

/// The screenshot run's own messages.
#[derive(Clone, Debug)]
pub enum Message {
    /// Look at the windows and do the next thing.
    Tick,
    /// The window just asked for.
    Captured(window::Screenshot),
}

/// A request in the environment starts a run: the fake profile is seeded into the portable
/// profile before the app reads it, and the fake vault replaces the one the app opened. A bad
/// request or a profile that is not portable ends the process, so no run can touch a real
/// profile or hang.
pub fn begin(paths: &AppPaths, vault: VaultAtStart) -> (Option<Run>, VaultAtStart) {
    let Some(request) = Request::from_env() else {
        return (None, vault);
    };
    tracing::warn!("{MARKER}: this build captures screenshots");
    match start(paths, request) {
        Ok((run, vault)) => (Some(run), vault),
        Err(reason) => {
            eprintln!("transitus: screenshots: {reason}");
            std::process::exit(2);
        }
    }
}

fn start(
    paths: &AppPaths,
    request: Result<Request, scenario::RequestError>,
) -> Result<(Run, VaultAtStart), String> {
    let request = request.map_err(|err| err.to_string())?;
    if !paths.is_portable() {
        return Err("only a portable install (a `portable` file next to the exe) may run".into());
    }
    std::fs::create_dir_all(&request.dir)
        .map_err(|err| format!("{}: {err}", request.dir.display()))?;
    fixture::seed(paths)?;
    let vault = VaultAtStart {
        vault: Some(fixture::vault(&paths.vault_dir())?),
        problem: None,
    };
    Ok((Run::new(request, Instant::now()), vault))
}

impl App {
    /// The first step of a run that [`begin`] started.
    pub(super) fn screenshot_start(&self) -> Task<AppMessage> {
        Self::screenshot_tick()
    }

    fn screenshot_tick() -> Task<AppMessage> {
        Task::perform(tokio::time::sleep(TICK), |()| {
            AppMessage::Screenshot(Message::Tick)
        })
    }

    /// The layout scale of `window`: a layout of N logical pixels renders as N times the run's
    /// scale pixels whatever the display's own scale is.
    pub(super) fn screenshot_scale(&self, window: window::Id) -> f32 {
        self.screenshots.as_ref().map_or(1.0, |run| {
            run.scale() / self.windows.registry().scale_factor(window).unwrap_or(1.0)
        })
    }

    pub(super) fn route_screenshot(&mut self, message: Message) -> Task<AppMessage> {
        let Some(mut run) = self.screenshots.take() else {
            return Task::none();
        };
        let task = match message {
            Message::Tick => self.screenshot_step(&mut run),
            Message::Captured(shot) => self.screenshot_saved(&mut run, &shot),
        };
        self.screenshots = Some(run);
        task
    }

    fn screenshot_step(&mut self, run: &mut Run) -> Task<AppMessage> {
        let now = Instant::now();
        let step = {
            let registry = self.windows.registry();
            let main = self.windows.main_window();
            let ready = registry
                .info(main)
                .is_some_and(|info| info.scale_factor.is_some() && info.size.is_some());
            run.step(now, ready, |id| {
                registry.info(id).map(|info| WindowProbe {
                    scale: info.scale_factor,
                    size: info.size,
                })
            })
        };
        let next = match step {
            Step::Wait => Task::none(),
            Step::Open(scenario) => {
                let (opened, task) = match self.screenshot_open(scenario) {
                    Ok((window, task)) => (Ok(window), task),
                    Err(reason) => (Err(reason), Task::none()),
                };
                run.opened(scenario, opened, now);
                task
            }
            Step::Resize(window, size) => Task::batch([
                window::set_min_size(window, None),
                window::resize(window, size),
            ]),
            Step::Capture(window) => window::screenshot(window)
                .map(|shot| AppMessage::Screenshot(Message::Captured(shot))),
            Step::Finished => {
                if let Err(err) = std::fs::write(run.dir().join(RESULTS_FILE), run.results_text()) {
                    tracing::error!(error = %err, "the screenshot results could not be written");
                }
                return iced::exit();
            }
        };
        Task::batch([next, Self::screenshot_tick()])
    }

    /// Writes the PNG of the window just captured and closes the window unless it is the main one.
    fn screenshot_saved(&mut self, run: &mut Run, shot: &window::Screenshot) -> Task<AppMessage> {
        let Some(scenario) = run.current_scenario() else {
            return Task::none();
        };
        let (width, height) = (shot.size.width, shot.size.height);
        let written = write_png(&run.png_path(scenario), &shot.rgba, width, height);
        let finished = match written {
            Ok(()) => run.captured((width, height)),
            Err(reason) => run.failed(&reason),
        };
        match finished {
            Some(window) if self.windows.role(window) != Some(WindowRole::Main) => {
                self.windows.close_window(window).map(AppMessage::Windows)
            }
            _ => Task::none(),
        }
    }

    /// Puts the app in the state `scenario` shows and opens its window; the reason when this
    /// build has no such window.
    fn screenshot_open(
        &mut self,
        scenario: &Scenario,
    ) -> Result<(window::Id, Task<AppMessage>), &'static str> {
        let theme = if self.settings.effective().theme == scenario.theme {
            Task::none()
        } else {
            self.route(AppMessage::Settings(
                settings_screen::Message::ThemeSelected(scenario.theme),
            ))
        };
        let (window, open) = match scenario.target {
            Target::Main => {
                self.screenshot_open_tabs();
                (Some(self.windows.main_window()), Task::none())
            }
            Target::Settings => {
                let open = self.open_settings();
                (self.settings_window(), open)
            }
            Target::ThemeEditor => {
                let open = self.open_theme_editor(None);
                (self.theme_editor_window(), open)
            }
            Target::SessionProperties => {
                let open = self.open_session_properties(fixture::EDITED_SESSION);
                (
                    self.session_editors.window_for(fixture::EDITED_SESSION),
                    open,
                )
            }
            Target::Credentials => {
                let open = self.open_vault_manager();
                (self.credentials_window(), open)
            }
            Target::Update => {
                let offer = updates::Message::Event(transitus_update::UpdateEvent::StateChanged(
                    update_offer::offer(),
                ));
                let offered = self.route(AppMessage::Updates(offer));
                let open = self.route(AppMessage::Updates(updates::Message::Open));
                (self.update_window(), Task::batch([offered, open]))
            }
            Target::ExtensibilityDrawer => {
                self.screenshot_open_tabs();
                let open = self.panels.open_drawer(&CommandPanel::panel_id());
                (Some(self.windows.main_window()), open)
            }
        };
        let window = window.ok_or("the window did not open")?;
        Ok((window, Task::batch([theme, open])))
    }

    /// Opens the fixture's terminal tabs in the main window, once.
    fn screenshot_open_tabs(&mut self) {
        let main = self.windows.main_window();
        let policy = self.escape_policy.clone();
        let Some(workspace) = self.windows.workspace_mut(main) else {
            return;
        };
        if workspace.tabs().count() > 0 {
            return;
        }
        for tab in fixture::TABS {
            let mut terminal = Terminal::interim(policy.clone());
            terminal.feed(tab.text.as_bytes());
            workspace.open_terminal(tab.title, None, terminal);
        }
    }
}

#[cfg(test)]
mod tests {
    use transitus_core::settings::{LockedFields, TitleBarStyle};

    use super::super::tests::app_in;
    use super::scenario::SCENARIOS;
    use super::*;

    /// A capture never shows the operating system's title bar, so every scenario must open its
    /// window with the app's own bar and leave the style at custom.
    #[test]
    fn every_scenario_opens_with_the_custom_title_bar() {
        for scenario in SCENARIOS {
            let dir = tempfile::tempdir().expect("tempdir");
            let mut app = app_in(&dir, LockedFields::default());
            // These windows need the fixture vault and update state of a real run to open.
            if matches!(scenario.target, Target::Credentials | Target::Update) {
                continue;
            }
            let (window, _) = app.screenshot_open(scenario).expect(scenario.name);
            assert_eq!(
                app.windows.registry().title_bar(),
                TitleBarStyle::Custom,
                "{}",
                scenario.name
            );
            let role = app.windows.role(window).expect(scenario.name);
            assert!(
                !role.has_title_bar() || app.windows.registry().draws_title_bar(window),
                "{}: its title bar would not be drawn",
                scenario.name
            );
        }
    }
}
