//! The one-time steps that move an install to protocol profiles, recorded in
//! `profiles/protocol/migrations.toml` (`applied = [..]`) so each runs once.
//!
//! Step 1 copies `sessions/`, `profiles/` and the settings file into
//! `<backups>/pre-protocol-profiles-<UTC time>/` and checks the copy, gives each protocol without
//! a default profile an empty "Default" one, and rewrites every schema 1 session file as schema 2
//! with the units that hold the built-in baseline unset, as long as that leaves every effective
//! value as it was. A step that fails stays unrecorded and runs again at the next start; the
//! files it did not rewrite still load (as schema 2, every value kept set) through the session
//! migrator of the store.
//!
//! Step 2 moves the default color, highlight, keepalive and SSH algorithm profiles of
//! `profiles/defaults.toml` into the protocol profiles: each id goes into the matching unit of
//! every stored profile of the protocols that have it ([`ProfileKind::DEFAULT_IN`]) where that
//! unit is still unset, the default profiles and the named ones alike, so a session inherits the
//! same profile whichever protocol profile it uses. `defaults.toml` stays as it is for older
//! builds.
//!
//! Step 3 moves the Settings values protocol profiles took over into the default profiles: the
//! terminal input options (SSH, Telnet, serial), the tab title (all eight), the remote action bar
//! (RDP, VNC) and the session logging default (SSH, Telnet, serial; only when it is on and no
//! admin policy manages it, since a managed value stays the resolver's policy baseline). Only a
//! value that differs from the built-in baseline is written, and only into a unit the default
//! profile leaves unset; named profiles never had these values and get none. The settings file
//! keeps the keys for older builds; one that cannot be read leaves the step to the next start.
//!
//! Step 4 gives local shells a "Default" profile as their default when they have none that still
//! exists, holding the terminal group (colours, highlight, logging, input options,
//! scrollback) of the stored SSH default profile, so local shell tabs look and behave like the
//! SSH tabs the user set up; nothing else is copied. Step 1 makes none for local shells, so new
//! and older installs alike get it here. An older build drops the `local_shell` key of the
//! protocol defaults on its next save; local shells then use the built-in profile.
//!
//! Step 5 moves the `reconnect_attempts` of stored RDP profiles (retries, 0 for off) into the
//! connect attempts unit (`[connect]`, total attempts held to 1-20, so 0 becomes 1), the unit that
//! also bounds RDP and VNC reconnects. The store keeps each rewritten file as its previous backup,
//! so the step makes no copy of its own. Sessions need no step: their file reader takes the old
//! key.
//!
//! Every run copies the files first, once, before the first step it applies that rewrites them
//! (steps 1-3). Steps 4 and 5 only add a profile and the `local_shell` default key or leave the
//! previous file as the store backup, so a run where they are
//! the only steps left makes no copy.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::kinds::ProtocolKind;
use super::resolve::Layer;
use crate::model::{
    AlgorithmChoice, ColorProfile, ColorProfileId, FtpProtocolProfile, HighlightProfile,
    HighlightProfileId, InheritUnit, KeepaliveProfile, KeepaliveProfileId,
    LocalShellProtocolProfile, ProfileChoice, ProtocolProfile, ProtocolProfileId,
    RdpProtocolProfile, RemoteDesktopUiSettings, ScpProtocolProfile, SerialProtocolProfile,
    Session, SessionLogging, SftpProtocolProfile, SshConfigProfile, SshConfigProfileId,
    SshProtocolProfile, TabTitle, TabTitleMode, TabTitleSettings, TelnetProtocolProfile,
    TerminalGroupSettings, TerminalOverrides, Units, VncProtocolProfile,
    adopt_legacy_reconnect_attempts,
};
use crate::paths::AppPaths;
use crate::profiles::defaults::ProfileDefaults;
use crate::profiles::{
    MAX_BACKUPS, PolicyBaseline, ProfileKind, ProfileStore, Profiles, ProtocolProfileSet,
    check_name,
};
use crate::settings::{SETTINGS_FILE_NAME, UserSettings};
use crate::storage::{
    LoadError, SingletonStore, StoredEntity, TomlProblem, TypedStore, Versioned, ensure_private_dir,
};
use crate::variables::DateTime;

/// Step 1: the snapshot, schema 2 sessions and an empty default profile per protocol.
pub const SESSIONS_TO_SCHEMA_2: u32 = 1;
/// Step 2: the default color, highlight, keepalive and SSH algorithm profiles move into the
/// protocol profiles.
pub const KIND_DEFAULTS_TO_PROFILES: u32 = 2;

/// Step 3: the terminal input options, tab title, remote action bar and logging default of the
/// Settings move into the protocol default profiles.
pub const SETTINGS_TO_PROFILES: u32 = 3;

/// Step 4: a Local shell default profile with the terminal group of the SSH default profile.
pub const LOCAL_SHELL_DEFAULT_PROFILE: u32 = 4;

/// Step 5: the `reconnect_attempts` of stored RDP profiles become their connect attempts.
pub const RDP_RECONNECTS_TO_CONNECT_ATTEMPTS: u32 = 5;

/// Every step, in the order they apply.
const STEPS: [u32; 5] = [
    SESSIONS_TO_SCHEMA_2,
    KIND_DEFAULTS_TO_PROFILES,
    SETTINGS_TO_PROFILES,
    LOCAL_SHELL_DEFAULT_PROFILE,
    RDP_RECONNECTS_TO_CONNECT_ATTEMPTS,
];

/// Whether `step` rewrites files an older build reads, so the run copies them before it.
fn needs_snapshot(step: u32) -> bool {
    !matches!(
        step,
        LOCAL_SHELL_DEFAULT_PROFILE | RDP_RECONNECTS_TO_CONNECT_ATTEMPTS
    )
}

const RECORD_FILE: &str = "migrations.toml";
const SNAPSHOT_PREFIX: &str = "pre-protocol-profiles-";
/// The name of the empty default profile step 1 gives a protocol that has none.
pub const DEFAULT_PROFILE_NAME: &str = "Default";

/// The steps applied so far.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
struct Record {
    applied: Vec<u32>,
    schema_version: u32,
}

impl Record {
    const SCHEMA_VERSION: u32 = 1;
}

impl Default for Record {
    fn default() -> Self {
        Self {
            applied: Vec::new(),
            schema_version: Self::SCHEMA_VERSION,
        }
    }
}

impl Versioned for Record {
    const SCHEMA_VERSION: u32 = Record::SCHEMA_VERSION;

    fn schema_version(&self) -> u32 {
        self.schema_version
    }
}

/// Why a step could not complete.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum StepError {
    #[error("the sessions could not be opened: {0}")]
    SessionsOpen(String),
    #[error("the sessions could not be listed: {0}")]
    SessionsList(String),
    #[error("session {id} could not be saved: {detail}")]
    SessionSave { id: String, detail: String },
    #[error("the default profiles could not be read: {0}")]
    DefaultsRead(String),
    #[error("the settings could not be opened: {0}")]
    SettingsOpen(String),
    #[error("the settings could not be read: {0}")]
    SettingsRead(String),
    #[error("the RDP profiles could not be updated: {0}")]
    RdpUpdate(String),
    #[error("the {protocol} default profile could not be updated: {detail}")]
    DefaultProfileUpdate {
        protocol: &'static str,
        detail: String,
    },
    #[error("the {protocol} profiles could not be updated: {detail}")]
    ProfilesUpdate {
        protocol: &'static str,
        detail: String,
    },
    #[error("the SSH profiles could not be opened: {0}")]
    SshProfilesOpen(String),
    #[error("the {protocol} default profile could not be made: {detail}")]
    DefaultProfileMake {
        protocol: &'static str,
        detail: String,
    },
}

/// A step that did not complete; it runs again at the next start.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StepFailure {
    pub step: u32,
    pub reason: String,
    /// The copy of the files from before the step, when it was made.
    pub snapshot: Option<PathBuf>,
}

/// What one run did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MigrationOutcome {
    /// The steps this run applied and recorded.
    pub applied: Vec<u32>,
    /// The copy of the files from before, when this run made one.
    pub snapshot: Option<PathBuf>,
    /// How many session files this run rewrote as schema 2.
    pub sessions_rewritten: usize,
    /// How many protocol profiles this run gave the default color, highlight, keepalive or SSH
    /// algorithm profile.
    pub profiles_filled: usize,
    /// How many protocol default profiles this run gave the Settings values.
    pub profiles_seeded: usize,
    /// The Local shell default profile this run made.
    pub local_shell_default: Option<ProtocolProfileId>,
    /// How many stored RDP profiles this run gave connect attempts from their reconnect attempts.
    pub rdp_profiles_adopted: usize,
    pub failure: Option<StepFailure>,
}

/// Runs the protocol profile migration steps that are not recorded yet, in order.
pub struct MigrationRunner {
    data_dir: PathBuf,
    config_dir: PathBuf,
    backup_dir: PathBuf,
    logging_managed: bool,
}

impl MigrationRunner {
    pub fn new(data_dir: &Path, config_dir: &Path, backup_dir: &Path) -> Self {
        Self {
            data_dir: data_dir.to_owned(),
            config_dir: config_dir.to_owned(),
            backup_dir: backup_dir.to_owned(),
            logging_managed: false,
        }
    }

    /// Whether an admin policy manages the session logging default: step 3 then leaves it to
    /// the policy and seeds no logging unit.
    pub fn with_managed_logging(mut self, managed: bool) -> Self {
        self.logging_managed = managed;
        self
    }

    /// The runner of the install `paths` describes; the settings file is the one the settings
    /// load reads, in the config directory.
    pub fn for_paths(paths: &AppPaths) -> Self {
        Self::new(paths.data_dir(), paths.config_dir(), paths.backup_dir())
    }

    /// Applies every step not recorded yet, in order, after one copy of the files. A failed step
    /// is logged, left unrecorded and stops the run, since a later step builds on it.
    pub fn run(&self) -> MigrationOutcome {
        let mut outcome = MigrationOutcome::default();
        let record = match self.record_store() {
            Ok(store) => store,
            Err(err) => {
                outcome.failure = Some(self.failed(SESSIONS_TO_SCHEMA_2, err.to_string(), None));
                return outcome;
            }
        };
        // A newer version has run its own steps; running these again could undo its changes.
        let Some(mut applied) = read_record(&record) else {
            return outcome;
        };
        let mut copied = false;
        for step in STEPS {
            if applied.applied.contains(&step) {
                continue;
            }
            // The copy from before the first step this run applies covers the later ones too.
            if !copied && needs_snapshot(step) {
                match self.snapshot() {
                    Ok(snapshot) => outcome.snapshot = snapshot,
                    Err(err) => {
                        let reason = format!("the files could not be copied first: {err}");
                        outcome.failure = Some(self.failed(step, reason, None));
                        return outcome;
                    }
                }
                copied = true;
            }
            if let Err(err) = self.apply(step, &mut outcome) {
                outcome.failure =
                    Some(self.failed(step, err.to_string(), outcome.snapshot.clone()));
                return outcome;
            }
            applied.applied.push(step);
            if let Err(err) = record.save(&applied) {
                // The step is done and safe to repeat; it runs again at the next start.
                tracing::warn!(error = %err, "the protocol profile migration could not be recorded");
            }
            outcome.applied.push(step);
        }
        outcome
    }

    /// Applies `step` and notes what it did in `outcome`.
    fn apply(&self, step: u32, outcome: &mut MigrationOutcome) -> Result<(), StepError> {
        if step == SESSIONS_TO_SCHEMA_2 {
            self.ensure_default_profiles()?;
            outcome.sessions_rewritten = self.rewrite_sessions()?;
            tracing::info!(
                snapshot = ?outcome.snapshot,
                sessions = outcome.sessions_rewritten,
                "sessions moved to protocol profiles"
            );
        } else if step == KIND_DEFAULTS_TO_PROFILES {
            outcome.profiles_filled = self.fold_kind_defaults()?;
            tracing::info!(
                snapshot = ?outcome.snapshot,
                profiles = outcome.profiles_filled,
                "the default profiles moved into the protocol profiles"
            );
        } else if step == SETTINGS_TO_PROFILES {
            outcome.profiles_seeded = self.seed_settings()?;
            tracing::info!(
                snapshot = ?outcome.snapshot,
                profiles = outcome.profiles_seeded,
                "the Settings values moved into the protocol default profiles"
            );
        } else if step == RDP_RECONNECTS_TO_CONNECT_ATTEMPTS {
            outcome.rdp_profiles_adopted = self.adopt_rdp_reconnect_attempts()?;
            tracing::info!(
                profiles = outcome.rdp_profiles_adopted,
                "the RDP reconnect attempts became connect attempts"
            );
        } else {
            outcome.local_shell_default = self.ensure_local_shell_default()?;
            tracing::info!(
                profile = ?outcome.local_shell_default,
                "local shells have a default profile"
            );
        }
        Ok(())
    }

    fn failed(&self, step: u32, reason: String, snapshot: Option<PathBuf>) -> StepFailure {
        tracing::error!(step, %reason, ?snapshot, "a protocol profile migration step failed");
        StepFailure {
            step,
            reason,
            snapshot,
        }
    }

    fn record_store(&self) -> io::Result<SingletonStore<Record>> {
        SingletonStore::open(
            &self.data_dir.join("profiles").join("protocol"),
            RECORD_FILE,
            MAX_BACKUPS,
        )
    }

    /// What the snapshot copies: each source and where it goes under the snapshot folder.
    fn snapshot_sources(&self) -> [(PathBuf, PathBuf); 3] {
        [
            (
                self.data_dir.join(Session::KIND_DIR),
                PathBuf::from(Session::KIND_DIR),
            ),
            (self.data_dir.join("profiles"), PathBuf::from("profiles")),
            (
                self.config_dir.join(SETTINGS_FILE_NAME),
                PathBuf::from(SETTINGS_FILE_NAME),
            ),
        ]
    }

    /// Copies the files the steps change into a new snapshot folder and checks that every one
    /// arrived unchanged. `None` when there is nothing to copy (a new install).
    fn snapshot(&self) -> io::Result<Option<PathBuf>> {
        let mut files = Vec::new();
        for (source, target) in self.snapshot_sources() {
            collect_files(&source, &target, &mut files)?;
        }
        if files.is_empty() {
            return Ok(None);
        }
        ensure_private_dir(&self.backup_dir)?;
        let folder = self.new_snapshot_folder()?;
        for (source, relative) in &files {
            let copy = folder.join(relative);
            if let Some(parent) = copy.parent() {
                ensure_private_dir(parent)?;
            }
            fs::copy(source, &copy)?;
        }
        let mut copied = Vec::new();
        collect_files(&folder, Path::new(""), &mut copied)?;
        if copied.len() != files.len() {
            return Err(io::Error::other(format!(
                "{} of {} files are in the copy",
                copied.len(),
                files.len()
            )));
        }
        for (source, relative) in &files {
            if fs::read(source)? != fs::read(folder.join(relative))? {
                return Err(io::Error::other(format!(
                    "the copy of {} differs from the file",
                    relative.display()
                )));
            }
        }
        Ok(Some(folder))
    }

    /// A folder of its own for this snapshot, named by the UTC time.
    fn new_snapshot_folder(&self) -> io::Result<PathBuf> {
        let now = DateTime::now();
        let stamp = format!(
            "{SNAPSHOT_PREFIX}{:04}{:02}{:02}T{:02}{:02}{:02}Z",
            now.year, now.month, now.day, now.hour, now.minute, now.second
        );
        for attempt in 1..=100 {
            let name = if attempt == 1 {
                stamp.clone()
            } else {
                format!("{stamp}-{attempt}")
            };
            let folder = self.backup_dir.join(name);
            match fs::create_dir(&folder) {
                Ok(()) => {
                    ensure_private_dir(&folder)?;
                    return Ok(folder);
                }
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
                Err(err) => return Err(err),
            }
        }
        Err(io::Error::other("no free snapshot folder name"))
    }

    /// Gives each protocol whose default is missing an empty "Default" profile as its default.
    fn ensure_default_profiles(&self) -> Result<(), StepError> {
        let root = self.data_dir.as_path();
        ensure_default::<SshProtocolProfile>(root)?;
        ensure_default::<SftpProtocolProfile>(root)?;
        ensure_default::<ScpProtocolProfile>(root)?;
        ensure_default::<TelnetProtocolProfile>(root)?;
        ensure_default::<SerialProtocolProfile>(root)?;
        ensure_default::<RdpProtocolProfile>(root)?;
        ensure_default::<VncProtocolProfile>(root)?;
        ensure_default::<FtpProtocolProfile>(root)
    }

    /// Makes a "Default" Local shell profile with the SSH default's terminal group the default
    /// of local shells, when they have none that still exists; returns its id.
    fn ensure_local_shell_default(&self) -> Result<Option<ProtocolProfileId>, StepError> {
        let root = self.data_dir.as_path();
        let terminal = ssh_default_terminal(root)?;
        ensure_default_with::<LocalShellProtocolProfile>(root, |profile| {
            profile.terminal = terminal;
        })
    }

    /// Saves every stored RDP profile whose file still holds a `reconnect_attempts` with the
    /// value as its connect attempts; returns how many it saved. A file that cannot be read is
    /// left as it is.
    fn adopt_rdp_reconnect_attempts(&self) -> Result<usize, StepError> {
        let failed = |err: &dyn std::fmt::Display| StepError::RdpUpdate(err.to_string());
        let store = TypedStore::<RdpProtocolProfile>::open(&self.data_dir, MAX_BACKUPS)
            .map_err(|err| failed(&err))?;
        let mut adopted = 0;
        for id in store.list().map_err(|err| failed(&err))? {
            let path = store.dir().join(format!("{}.toml", id.0));
            let Ok(text) = fs::read_to_string(&path) else {
                continue;
            };
            let Ok(mut table) = toml::from_str::<toml::Table>(&text) else {
                continue;
            };
            let newer = table
                .get("schema_version")
                .and_then(toml::Value::as_integer)
                .is_some_and(|version| version > i64::from(RdpProtocolProfile::SCHEMA_VERSION));
            if newer || !adopt_legacy_reconnect_attempts(&mut table) {
                continue;
            }
            match table.try_into::<RdpProtocolProfile>() {
                Ok(profile) => {
                    store.save(&profile).map_err(|err| failed(&err))?;
                    adopted += 1;
                }
                Err(err) => {
                    tracing::warn!(?id, error = %err, "a protocol profile file is not readable");
                }
            }
        }
        Ok(adopted)
    }

    /// Rewrites every schema 1 session file as schema 2; returns how many it rewrote. A file
    /// that cannot be read is left as it is (it loads, or falls back to a backup, as before).
    fn rewrite_sessions(&self) -> Result<usize, StepError> {
        let store = TypedStore::<Session>::open(&self.data_dir, MAX_BACKUPS)
            .map_err(|err| StepError::SessionsOpen(err.to_string()))?;
        let profiles = ProtocolProfileSet::load(&self.data_dir, &PolicyBaseline::default());
        let ids = store
            .list()
            .map_err(|err| StepError::SessionsList(err.to_string()))?;
        let mut rewritten = 0;
        for id in ids {
            let path = store.dir().join(format!("{}.toml", id.0));
            let Some(older) = read_schema_1(&path) else {
                continue;
            };
            let upgraded = upgraded(older, &profiles);
            store
                .save(&upgraded)
                .map_err(|err| StepError::SessionSave {
                    id: id.0.to_string(),
                    detail: err.to_string(),
                })?;
            rewritten += 1;
        }
        Ok(rewritten)
    }

    /// Writes the default color, highlight, keepalive and SSH algorithm profiles of
    /// `defaults.toml` into the unset units of every stored profile of the protocols that have
    /// them; returns how many profiles it rewrote. An id whose profile is gone is left out, and
    /// a profile file that cannot be read is left as it is.
    fn fold_kind_defaults(&self) -> Result<usize, StepError> {
        let root = self.data_dir.as_path();
        let read =
            ProfileDefaults::read(root).map_err(|err| StepError::DefaultsRead(err.to_string()))?;
        let defaults = KindDefaults {
            color: existing::<ColorProfile>(root, read.color),
            highlight: existing::<HighlightProfile>(root, read.highlight),
            keepalive: existing::<KeepaliveProfile>(root, read.keepalive),
            algorithms: existing::<SshConfigProfile>(root, read.ssh_config),
        };
        if defaults == KindDefaults::default() {
            return Ok(0);
        }
        Ok(defaults.fill_stored::<SshProtocolProfile>(root)?
            + defaults.fill_stored::<SftpProtocolProfile>(root)?
            + defaults.fill_stored::<ScpProtocolProfile>(root)?
            + defaults.fill_stored::<TelnetProtocolProfile>(root)?
            + defaults.fill_stored::<SerialProtocolProfile>(root)?)
    }
}

impl MigrationRunner {
    /// Writes the Settings values that differ from the built-in baseline into the unset units of
    /// the default profiles; returns how many default profiles it rewrote. Without a settings
    /// file there is nothing to move.
    fn seed_settings(&self) -> Result<usize, StepError> {
        let store = crate::settings::open_store(&self.config_dir)
            .map_err(|err| StepError::SettingsOpen(err.to_string()))?;
        let user = match store.load() {
            Ok(loaded) => loaded.into_value(),
            Err(LoadError::NotFound(_)) => return Ok(0),
            Err(err) => return Err(StepError::SettingsRead(err.to_string())),
        };
        let seeds = SettingsSeeds::of(&user, self.logging_managed);
        if seeds == SettingsSeeds::default() {
            return Ok(0);
        }
        // A default that went missing or stopped loading since step 1 is made again, so the
        // values have a profile to go to.
        self.ensure_default_profiles()?;
        let root = self.data_dir.as_path();
        Ok(seeds.fill_default::<SshProtocolProfile>(root)?
            + seeds.fill_default::<SftpProtocolProfile>(root)?
            + seeds.fill_default::<ScpProtocolProfile>(root)?
            + seeds.fill_default::<TelnetProtocolProfile>(root)?
            + seeds.fill_default::<SerialProtocolProfile>(root)?
            + seeds.fill_default::<RdpProtocolProfile>(root)?
            + seeds.fill_default::<VncProtocolProfile>(root)?
            + seeds.fill_default::<FtpProtocolProfile>(root)?)
    }
}

/// The Settings values step 3 moves, each unset where the value is the built-in baseline (the
/// logging default also while it is off or an admin policy manages it).
#[derive(Clone, Debug, Default, PartialEq)]
struct SettingsSeeds {
    copy_on_select: Option<bool>,
    confirm_multiline_paste: Option<bool>,
    alternate_scroll: Option<bool>,
    logging: SessionLogging,
    tab_title: TabTitle,
    action_bar: Option<bool>,
}

impl SettingsSeeds {
    fn of(user: &UserSettings, logging_managed: bool) -> Self {
        let terminal = TerminalGroupSettings::builtin();
        let differs = |value: bool, baseline: bool| (value != baseline).then_some(value);
        let input = &user.terminal_input;
        let baseline = TabTitleSettings::builtin().tab_title;
        let title = user.tab_title.resolve(&baseline);
        let titled_alike = title.mode == baseline.mode
            && (title.mode != TabTitleMode::Template || title.template == baseline.template);
        Self {
            copy_on_select: differs(input.copy_on_select, terminal.copy_on_select),
            confirm_multiline_paste: differs(
                input.confirm_multiline_paste,
                terminal.confirm_multiline_paste,
            ),
            alternate_scroll: differs(input.alternate_scroll, terminal.alternate_scroll),
            logging: if user.session_logging_default && !logging_managed {
                SessionLogging::On
            } else {
                SessionLogging::Inherit
            },
            // Seeded as stored: an unparsable template stays one and titles as before.
            tab_title: if titled_alike {
                TabTitle::default()
            } else {
                user.tab_title.clone()
            },
            action_bar: differs(
                user.remote_action_bar,
                RemoteDesktopUiSettings::builtin().action_bar,
            ),
        }
    }

    /// Sets each unit of `profile` that is unset and that this has a value for; returns whether
    /// it changed.
    fn fill(&self, profile: &mut dyn ProtocolProfile) -> bool {
        let mut changed = false;
        if let Some(terminal) = profile.terminal_mut() {
            changed |= fill(&mut terminal.copy_on_select, self.copy_on_select);
            changed |= fill(
                &mut terminal.confirm_multiline_paste,
                self.confirm_multiline_paste,
            );
            changed |= fill(&mut terminal.alternate_scroll, self.alternate_scroll);
            changed |= fill_sentinel(&mut terminal.logging, &self.logging);
        }
        if let Some(title) = profile.tab_title_mut() {
            changed |= fill_sentinel(&mut title.tab_title, &self.tab_title);
        }
        if let Some(remote) = profile.remote_desktop_mut() {
            changed |= fill(&mut remote.action_bar, self.action_bar);
        }
        changed
    }

    /// [`Self::fill`] over the default profile of the protocol of `P`, saved when it changed;
    /// returns 1 when it was.
    fn fill_default<P: ProtocolKind + ProtocolProfile>(
        &self,
        data_root: &Path,
    ) -> Result<usize, StepError> {
        let failed = |err: &dyn std::fmt::Display| StepError::DefaultProfileUpdate {
            protocol: P::PROTOCOL.label(),
            detail: err.to_string(),
        };
        let profiles = Profiles::<P>::open(data_root).map_err(|err| failed(&err))?;
        let Some(id) = profiles.default_id() else {
            return Ok(0);
        };
        let mut profile = profiles.store.load(id).map_err(|err| failed(&err))?;
        if !self.fill(&mut profile) {
            return Ok(0);
        }
        profiles.store.save(&profile).map_err(|err| failed(&err))?;
        Ok(1)
    }
}

/// A sentinel `unit` takes `value` when it is unset and `value` is not; returns whether it
/// changed.
fn fill_sentinel<T: InheritUnit + Clone>(unit: &mut T, value: &T) -> bool {
    if !unit.is_unset() || value.is_unset() {
        return false;
    }
    unit.clone_from(value);
    true
}

/// `id` when the profile of kind `P` it names still exists (stored, or built in).
fn existing<P: ProfileKind>(data_root: &Path, id: Option<P::Id>) -> Option<P::Id> {
    let id = id?;
    let store = ProfileStore::<P>::open(data_root).ok()?;
    match store.load(id) {
        Err(LoadError::NotFound(_)) => {
            tracing::warn!(?id, "a default profile that no longer exists is left out");
            None
        }
        _ => Some(id),
    }
}

/// The default profiles of the older kinds, as the units of a protocol profile name them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct KindDefaults {
    color: Option<ColorProfileId>,
    highlight: Option<HighlightProfileId>,
    keepalive: Option<KeepaliveProfileId>,
    algorithms: Option<SshConfigProfileId>,
}

impl KindDefaults {
    /// Sets each unset unit of `profile` this has a default for; returns whether it changed.
    fn fill(&self, profile: &mut dyn ProtocolProfile) -> bool {
        let mut changed = false;
        if let Some(terminal) = profile.terminal_mut() {
            changed |= fill(
                &mut terminal.color_profile,
                self.color.map(ProfileChoice::Use),
            );
            changed |= fill(
                &mut terminal.highlight_profile,
                self.highlight.map(ProfileChoice::Use),
            );
        }
        if let Some(keepalive) = profile.keepalive_mut() {
            changed |= fill(
                &mut keepalive.keepalive,
                self.keepalive.map(ProfileChoice::Use),
            );
        }
        if let Some(ssh) = profile.ssh_mut() {
            changed |= fill(
                &mut ssh.algorithms,
                self.algorithms.map(AlgorithmChoice::Profile),
            );
        }
        changed
    }

    /// [`Self::fill`] over every readable stored profile of kind `P`, saving the ones it
    /// changed; returns how many.
    fn fill_stored<P: ProtocolKind + ProtocolProfile>(
        &self,
        data_root: &Path,
    ) -> Result<usize, StepError> {
        let failed = |err: &dyn std::fmt::Display| StepError::ProfilesUpdate {
            protocol: P::PROTOCOL.label(),
            detail: err.to_string(),
        };
        let store = TypedStore::<P>::open(data_root, MAX_BACKUPS).map_err(|err| failed(&err))?;
        let mut filled = 0;
        for id in store.list().map_err(|err| failed(&err))? {
            let mut profile = match store.load(id) {
                Ok(loaded) => loaded.into_value(),
                Err(err) => {
                    tracing::warn!(?id, error = %err, "a protocol profile file is not readable");
                    continue;
                }
            };
            if self.fill(&mut profile) {
                store.save(&profile).map_err(|err| failed(&err))?;
                filled += 1;
            }
        }
        Ok(filled)
    }
}

/// `unit` takes `value` when it is unset; returns whether it changed.
fn fill<T>(unit: &mut Option<T>, value: Option<T>) -> bool {
    if unit.is_some() || value.is_none() {
        return false;
    }
    *unit = value;
    true
}

/// The steps applied so far; an unreadable record counts as none, since every step is safe to
/// repeat. `None` when a newer version wrote the record: then no step runs.
fn read_record(store: &SingletonStore<Record>) -> Option<Record> {
    match store.load() {
        Ok(loaded) => Some(loaded.into_value()),
        Err(LoadError::NotFound(_)) => Some(Record::default()),
        Err(err @ LoadError::NewerVersion { .. }) => {
            tracing::info!(reason = %err, "no protocol profile migration step runs");
            None
        }
        Err(err) => {
            tracing::warn!(error = %err, "the protocol profile migration record could not be read");
            Some(Record::default())
        }
    }
}

/// Adds every file under `source` (or `source` itself when it is a file) to `found`, with its
/// path under `target`. A missing source adds nothing; lock files are left out.
fn collect_files(
    source: &Path,
    target: &Path,
    found: &mut Vec<(PathBuf, PathBuf)>,
) -> io::Result<()> {
    let metadata = match fs::metadata(source) {
        Ok(metadata) => metadata,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err),
    };
    if metadata.is_file() {
        found.push((source.to_owned(), target.to_owned()));
        return Ok(());
    }
    if !metadata.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let name = entry.file_name();
        if name == ".lock" {
            continue;
        }
        collect_files(&entry.path(), &target.join(&name), found)?;
    }
    Ok(())
}

/// The session in `path` when the file is schema 1 and reads; `None` otherwise.
fn read_schema_1(path: &Path) -> Option<Session> {
    let parsed = fs::read_to_string(path)
        .map_err(|err| err.to_string())
        .and_then(|text| {
            toml::from_str::<toml::Value>(&text)
                .map_err(|err| TomlProblem::syntax(&err, &text).to_string())
        });
    let value = match parsed {
        Ok(value) => value,
        Err(err) => {
            tracing::warn!(path = %path.display(), error = %err, "a session file is not readable");
            return None;
        }
    };
    if value
        .get("schema_version")
        .and_then(toml::Value::as_integer)
        != Some(1)
    {
        return None;
    }
    value
        .try_into()
        .map_err(|err: toml::de::Error| {
            let err = TomlProblem::mismatch(&err);
            tracing::warn!(path = %path.display(), error = %err, "a session file is not readable");
        })
        .ok()
}

/// `older` as schema 2: the units that hold the built-in baseline unset, unless that changes an
/// effective value (a profile the session names, or a default profile that already exists,
/// sets the unit), in which case every value stays set.
fn upgraded(mut older: Session, profiles: &ProtocolProfileSet) -> Session {
    older.upgrade();
    let mut inheriting = older.clone();
    inheriting.clear_baseline_equal(Units::All);
    if resolves_alike(profiles, &inheriting, &older) {
        inheriting
    } else {
        tracing::info!(
            session = %older.id.0,
            "a session keeps its values: its profile sets some of them differently"
        );
        older
    }
}

/// Whether `a` and `b` connect and behave alike: the same host or device, the same parent
/// profile and the same effective value of every unit their protocol uses, wherever each value
/// comes from.
fn resolves_alike(profiles: &ProtocolProfileSet, a: &Session, b: &Session) -> bool {
    let (left, right) = (profiles.resolve(a), profiles.resolve(b));
    left.parent == right.parent
        && left.host == right.host
        && left.device == right.device
        && Layer::complete(&left) == Layer::complete(&right)
}

/// The terminal group of the stored SSH default profile. Unset when there is none, when it is the
/// built-in profile (whose units are the baseline the Local shell inherits anyway) or when it
/// does not load.
fn ssh_default_terminal(data_root: &Path) -> Result<TerminalOverrides, StepError> {
    let profiles = Profiles::<SshProtocolProfile>::open(data_root)
        .map_err(|err| StepError::SshProfilesOpen(err.to_string()))?;
    let Some(id) = profiles
        .default_id()
        .filter(|id| !SshProtocolProfile::is_builtin(*id))
    else {
        return Ok(TerminalOverrides::default());
    };
    match profiles.store.load(id) {
        Ok(profile) => Ok(profile.terminal),
        Err(err) => {
            tracing::warn!(?id, error = %err, "the SSH default profile could not be read");
            Ok(TerminalOverrides::default())
        }
    }
}

/// Makes an empty profile named "Default" (or "Default 2", ... when the name is taken) the
/// default of `P`'s protocol when it has none that still exists.
fn ensure_default<P: ProtocolKind>(data_root: &Path) -> Result<(), StepError> {
    ensure_default_with::<P>(data_root, |_| {}).map(drop)
}

/// [`ensure_default`] with `seed` applied to the new profile before it is saved; returns the id
/// of the profile it made.
fn ensure_default_with<P: ProtocolKind>(
    data_root: &Path,
    seed: impl FnOnce(&mut P),
) -> Result<Option<ProtocolProfileId>, StepError> {
    let failed = |err: &dyn std::fmt::Display| StepError::DefaultProfileMake {
        protocol: P::PROTOCOL.label(),
        detail: err.to_string(),
    };
    let mut profiles = Profiles::<P>::open(data_root).map_err(|err| failed(&err))?;
    if profiles.default_id().is_some_and(|id| {
        // A newer version's profile stays the default.
        matches!(
            profiles.store.load(id),
            Ok(_) | Err(LoadError::NewerVersion { .. })
        )
    }) {
        return Ok(None);
    }
    let entries = profiles.store.list().map_err(|err| failed(&err))?;
    let mut profile = P::blank(DEFAULT_PROFILE_NAME.to_owned());
    let mut number = 1;
    while check_name(profile.name(), profile.id(), &entries).is_err() {
        number += 1;
        profile.set_name(format!("{DEFAULT_PROFILE_NAME} {number}"));
    }
    seed(&mut profile);
    profiles.store.save(&profile).map_err(|err| failed(&err))?;
    if let Err(err) = profiles.set_default(Some(profile.id())) {
        // Unreferenced, the profile would stay behind and a retry would name another "Default".
        if let Err(undo) = profiles.store.delete(profile.id(), None) {
            tracing::warn!(error = ?undo, "the unreferenced default profile could not be removed");
        }
        return Err(failed(&err.0));
    }
    Ok(Some(profile.id()))
}

#[cfg(test)]
mod tests;
