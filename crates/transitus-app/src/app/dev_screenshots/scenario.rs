//! The scenarios a screenshot run captures and the request that selects them.
//!
//! A scenario is one row of [`SCENARIOS`]: add a row (and a [`Target`] arm in the opener when it
//! is a new window) to capture something new. A target whose window is not part of the build
//! yet reports that, and the run skips the scenario with a warning.

use std::path::PathBuf;

use transitus_core::settings::ThemeChoice;

/// The environment variable that turns a build with the `screenshots` feature into a screenshot
/// run: `<output directory>,<scenario name or all>`.
pub const REQUEST_VAR: &str = "TRANSITUS_DEV_SCREENSHOT";
/// The pixels per logical pixel of the PNGs, a positive number; 1 when unset.
pub const SCALE_VAR: &str = "TRANSITUS_DEV_SCREENSHOT_SCALE";

/// The scenario name that selects every scenario.
const ALL: &str = "all";

/// Which window a scenario captures; the opener in `dev_screenshots` knows how to open each.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    /// The main window with the fixture sessions and open terminal tabs.
    Main,
    Settings,
    ThemeEditor,
    SessionProperties,
    Credentials,
    /// The credential manager on its Script secrets tab.
    ScriptSecrets,
    /// The update window.
    Update,
    UpdateInstalled,
    /// The main window split into two tiles side by side.
    MainTiled,
    /// The main window with an update pill and a script failures pill in the status bar.
    StatusPills,
    /// The main window with session colors on the session tree and the tabs.
    SessionColor,
    /// The main window with the extensibility drawer open.
    ExtensibilityDrawer,
    /// The main window with the SFTP panel of a session open.
    Sftp,
    /// The profile editors on the built-in Network Gear key mapping profile, read-only.
    KeyMappingBuiltin,
    /// The profile editors on an unsaved, editable copy of the Network Gear key mapping profile.
    KeyMappingCopy,
}

/// One screenshot: a named window at a fixed logical size in a fixed theme.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Scenario {
    /// The PNG's file name without extension.
    pub name: &'static str,
    pub target: Target,
    /// The window's logical size; the PNG is this many logical pixels times the run's scale.
    pub width: f32,
    pub height: f32,
    pub theme: ThemeChoice,
}

impl Scenario {
    const fn new(
        name: &'static str,
        target: Target,
        (width, height): (f32, f32),
        theme: ThemeChoice,
    ) -> Self {
        Self {
            name,
            target,
            width,
            height,
            theme,
        }
    }
}

const MAIN_SIZE: (f32, f32) = (1440.0, 900.0);

/// Every scenario, in capture order.
pub const SCENARIOS: &[Scenario] = &[
    Scenario::new("main-dark", Target::Main, MAIN_SIZE, ThemeChoice::Dark),
    Scenario::new("main-light", Target::Main, MAIN_SIZE, ThemeChoice::Light),
    Scenario::new(
        "settings",
        Target::Settings,
        (1200.0, 860.0),
        ThemeChoice::Dark,
    ),
    Scenario::new(
        "theme-editor",
        Target::ThemeEditor,
        (1000.0, 800.0),
        ThemeChoice::Dark,
    ),
    Scenario::new(
        "session-properties",
        Target::SessionProperties,
        (900.0, 760.0),
        ThemeChoice::Dark,
    ),
    Scenario::new(
        "credentials",
        Target::Credentials,
        (760.0, 640.0),
        ThemeChoice::Dark,
    ),
    Scenario::new(
        "script-secrets",
        Target::ScriptSecrets,
        (760.0, 640.0),
        ThemeChoice::Dark,
    ),
    Scenario::new("update", Target::Update, (820.0, 680.0), ThemeChoice::Dark),
    Scenario::new(
        "update-installed",
        Target::UpdateInstalled,
        (820.0, 680.0),
        ThemeChoice::Dark,
    ),
    Scenario::new(
        "extensibility-drawer",
        Target::ExtensibilityDrawer,
        MAIN_SIZE,
        ThemeChoice::Dark,
    ),
    Scenario::new(
        "main-tiled",
        Target::MainTiled,
        MAIN_SIZE,
        ThemeChoice::Dark,
    ),
    Scenario::new(
        "status-pills",
        Target::StatusPills,
        MAIN_SIZE,
        ThemeChoice::Dark,
    ),
    Scenario::new(
        "session-color",
        Target::SessionColor,
        MAIN_SIZE,
        ThemeChoice::Dark,
    ),
    Scenario::new("sftp", Target::Sftp, MAIN_SIZE, ThemeChoice::Dark),
    Scenario::new(
        "key-mapping-network-gear",
        Target::KeyMappingBuiltin,
        (1000.0, 760.0),
        ThemeChoice::Dark,
    ),
    Scenario::new(
        "key-mapping-copy",
        Target::KeyMappingCopy,
        (1000.0, 760.0),
        ThemeChoice::Dark,
    ),
];

/// A request that cannot be carried out.
#[derive(Debug, PartialEq, Eq)]
pub enum RequestError {
    Malformed(String),
    UnknownScenario(String, String),
    BadScale(String),
}

impl std::fmt::Display for RequestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Malformed(value) => write!(
                f,
                "{REQUEST_VAR} must be `<directory>,<scenario>`; got `{value}`"
            ),
            Self::UnknownScenario(name, known) => {
                write!(f, "unknown scenario `{name}`; known: all, {known}")
            }
            Self::BadScale(value) => write!(
                f,
                "{SCALE_VAR} must be a number from 0.5 to 8; got `{value}`"
            ),
        }
    }
}

/// What a screenshot run was asked for.
#[derive(Clone, Debug, PartialEq)]
pub struct Request {
    pub dir: PathBuf,
    pub scenarios: Vec<&'static Scenario>,
    /// Pixels per logical pixel of the PNGs.
    pub scale: f32,
}

impl Request {
    /// Reads the request from the environment; `None` when none was made.
    pub fn from_env() -> Option<Result<Self, RequestError>> {
        let value = std::env::var(REQUEST_VAR).ok()?;
        let scale = std::env::var(SCALE_VAR).ok();
        Some(Self::parse(&value, scale.as_deref()))
    }

    /// `value` is `<directory>,<scenario>`; the scenario is the text after the last comma.
    pub fn parse(value: &str, scale: Option<&str>) -> Result<Self, RequestError> {
        let (dir, name) = value
            .rsplit_once(',')
            .filter(|(dir, name)| !dir.is_empty() && !name.is_empty())
            .ok_or_else(|| RequestError::Malformed(value.to_owned()))?;
        let scenarios: Vec<_> = if name == ALL {
            SCENARIOS.iter().collect()
        } else {
            let found = SCENARIOS.iter().find(|scenario| scenario.name == name);
            vec![found.ok_or_else(|| {
                let known: Vec<_> = SCENARIOS.iter().map(|scenario| scenario.name).collect();
                RequestError::UnknownScenario(name.to_owned(), known.join(", "))
            })?]
        };
        let scale = match scale {
            None => 1.0,
            Some(raw) => raw
                .trim()
                .parse::<f32>()
                .ok()
                .filter(|scale| (0.5..=8.0).contains(scale))
                .ok_or_else(|| RequestError::BadScale(raw.to_owned()))?,
        };
        Ok(Self {
            dir: PathBuf::from(dir),
            scenarios,
            scale,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_selects_every_scenario_in_order() {
        let request = Request::parse("C:/out dir,all", None).unwrap();

        assert_eq!(request.dir, PathBuf::from("C:/out dir"));
        assert_eq!(request.scenarios.len(), SCENARIOS.len());
        assert_eq!(request.scenarios[0].name, SCENARIOS[0].name);
        assert_eq!(request.scale, 1.0);
    }

    #[test]
    fn a_name_selects_one_scenario_and_the_directory_may_hold_commas() {
        let request = Request::parse("/tmp/a,b,settings", Some("2")).unwrap();

        assert_eq!(request.dir, PathBuf::from("/tmp/a,b"));
        assert_eq!(request.scenarios.len(), 1);
        assert_eq!(request.scenarios[0].target, Target::Settings);
        assert_eq!(request.scale, 2.0);
    }

    #[test]
    fn a_bad_request_is_named() {
        assert!(matches!(
            Request::parse("no-comma", None),
            Err(RequestError::Malformed(_))
        ));
        assert!(matches!(
            Request::parse(",all", None),
            Err(RequestError::Malformed(_))
        ));
        assert!(matches!(
            Request::parse("/tmp,nope", None),
            Err(RequestError::UnknownScenario(name, known)) if name == "nope" && known.contains("settings")
        ));
        for scale in ["0", "9", "x", "NaN"] {
            assert!(matches!(
                Request::parse("/tmp,all", Some(scale)),
                Err(RequestError::BadScale(_))
            ));
        }
    }

    #[test]
    fn the_tiled_and_color_scenarios_are_selectable_by_name() {
        for (name, target) in [
            ("main-tiled", Target::MainTiled),
            ("status-pills", Target::StatusPills),
            ("session-color", Target::SessionColor),
            ("sftp", Target::Sftp),
        ] {
            let request = Request::parse(&format!("/tmp,{name}"), None).unwrap();
            assert_eq!(request.scenarios.len(), 1, "{name}");
            assert_eq!(request.scenarios[0].target, target, "{name}");
        }
    }

    #[test]
    fn scenario_names_are_unique_file_names() {
        let mut names: Vec<_> = SCENARIOS.iter().map(|scenario| scenario.name).collect();
        names.sort_unstable();
        names.dedup();

        assert_eq!(names.len(), SCENARIOS.len());
        assert!(names.iter().all(|name| {
            name.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        }));
    }
}
