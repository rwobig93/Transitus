//! The Import mode's state machine: Source -> Preview -> Applying -> Done | Failed.
//!
//! [`ImportWizard::update`] is pure: it changes the state and answers with at most one
//! [`Effect`] (a file dialog, background work, a focus move, the vault unlock), which
//! [`Effect::run`] turns into a task. Tests drive the wizard by running the effects' work
//! themselves.
//!
//! - Source: the program an import comes from ([`SourceKind`]), where in its data
//!   ([`Origin`]), the path (prefilled from [`Locations`]) and what the source needs besides
//!   (the passphrase of a Transitus export, the `remmina.pref` that decrypts Remmina's saved
//!   passwords), and whether SSH user names are imported. Preview reads the source and checks it against the stores in the background;
//!   a source that cannot be read stays on this step with the reason.
//! - Preview: every item as new, identical or a conflict; one resolution per conflict or one
//!   for all; the fields that were not imported and PuTTY's host keys, which never are.
//!   Credentials wait while the vault is not unlocked: Unlock checks them again once it is,
//!   or the import goes ahead without them. Import is offered once every conflict has a
//!   resolution and no credentials wait.
//! - Applying: the background write, all or nothing; the window asks before it closes.
//! - Done shows the counts; Failed the reason. Back returns to the source.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::path::{Path, PathBuf};

use iced::Task;
use iced::advanced::widget::Id;
use transitus_import::{
    ConflictResolution, ImportReport, ImportRisks, ItemKind, ItemRef, ItemStatus, Passphrase,
    PreviewItem, Resolutions,
};
use zeroize::Zeroize;

use super::export_view::{Env, Request};
use super::picker::{FileFilter, FileRequest, PickKind};
use super::service::{ApplyJob, Cancel, ImportOutcome, ImportSource, Loaded, Prepared};
use crate::dialogs::secret_field::{Reveal, SecretField};
use crate::session_lock::VaultState;
use crate::strings;
use crate::sync::Slot;

/// The widget id of the source list, focused when the mode opens.
pub const FIRST_ID: &str = "import-first";
pub(super) const ORIGIN_ID: &str = "import-origin";
pub(super) const PATH_ID: &str = "import-path";
pub(super) const PASSPHRASE_ID: &str = "import-passphrase";
pub(super) const PREF_ID: &str = "import-pref";
pub(super) const ALL_ID: &str = "import-all";
pub(super) const DEFAULTS_ID: &str = "import-defaults";
pub(super) const SETTINGS_ID: &str = "import-settings";
pub(super) const SCRIPTS_ID: &str = "import-scripts";
pub(super) const HOST_KEYS_ID: &str = "import-host-keys";
pub(super) const IMPORT_ID: &str = "import-start";
pub(super) const BACK_ID: &str = "import-back";
pub(super) const CLOSE_ID: &str = "import-close";

/// Names listed per group, and conflicts listed with their own resolution; the rest are
/// counted.
pub(super) const MAX_LISTED: usize = 200;

/// The program an import comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceKind {
    Transitus,
    SecureCrt,
    Putty,
    Remmina,
    SshConfig,
}

impl SourceKind {
    pub const ALL: [Self; 5] = [
        Self::Transitus,
        Self::SecureCrt,
        Self::Putty,
        Self::Remmina,
        Self::SshConfig,
    ];

    /// Whether the source holds SSH login names that can be imported on request.
    pub fn has_usernames(self) -> bool {
        !matches!(self, Self::Transitus)
    }

    /// Where this program's data can be read from, the default first.
    pub fn origins(self) -> &'static [Origin] {
        match self {
            Self::Transitus | Self::SshConfig => &[Origin::File],
            Self::SecureCrt | Self::Remmina => &[Origin::Folder, Origin::File],
            Self::Putty if cfg!(windows) => &[Origin::Registry, Origin::File, Origin::Folder],
            Self::Putty => &[Origin::Folder, Origin::File],
        }
    }

    /// The files the open dialog offers.
    fn filter(self) -> Option<FileFilter> {
        let (name, extensions): (_, &'static [&'static str]) = match self {
            Self::Transitus => (strings::EXPORT_FILE_FILTER, &["txexport"]),
            Self::SecureCrt => (strings::IMPORT_FILTER_SECURECRT, &["xml", "ini"]),
            Self::Putty => (strings::IMPORT_FILTER_PUTTY, &["reg"]),
            Self::Remmina => (strings::IMPORT_FILTER_REMMINA, &["remmina"]),
            // The file has no extension.
            Self::SshConfig => return None,
        };
        Some(FileFilter { name, extensions })
    }
}

impl fmt::Display for SourceKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(strings::import_source(*self))
    }
}

/// Where in a program's data an import reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    File,
    Folder,
    /// The Windows registry (PuTTY).
    Registry,
}

/// An [`Origin`] as the origin list shows it for a source.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OriginChoice {
    pub kind: SourceKind,
    pub origin: Origin,
}

impl fmt::Display for OriginChoice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(strings::import_origin(self.kind, self.origin))
    }
}

/// A conflict resolution as the resolution lists show it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Choice(pub ConflictResolution);

impl Choice {
    pub const ALL: [Self; 3] = [
        Self(ConflictResolution::Skip),
        Self(ConflictResolution::Rename),
        Self(ConflictResolution::Overwrite),
    ];
    /// Credentials cannot be renamed: button strings refer to their id.
    pub const CREDENTIAL: [Self; 2] = [
        Self(ConflictResolution::Skip),
        Self(ConflictResolution::Overwrite),
    ];

    pub fn options(kind: ItemKind) -> &'static [Self] {
        if kind == ItemKind::Credential {
            &Self::CREDENTIAL
        } else {
            &Self::ALL
        }
    }

    fn allowed(self, kind: ItemKind) -> bool {
        Self::options(kind).contains(&self)
    }
}

impl fmt::Display for Choice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(strings::import_resolution(self.0))
    }
}

/// The default places of each program's data that exist on this computer.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Locations {
    pub securecrt: Option<PathBuf>,
    pub putty: Option<PathBuf>,
    pub remmina: Option<PathBuf>,
    pub remmina_pref: Option<PathBuf>,
    pub ssh_config: Option<PathBuf>,
}

impl Locations {
    /// The usual places on this platform, each kept only when it exists.
    pub fn detect() -> Self {
        let home = std::env::home_dir();
        let under_home = |parts: &[&str]| {
            home.as_ref().map(|home| {
                parts
                    .iter()
                    .fold(home.clone(), |path, part| path.join(part))
            })
        };
        let xdg = |variable: &str, fallback: &[&str]| {
            std::env::var_os(variable)
                .filter(|dir| !dir.is_empty())
                .map(PathBuf::from)
                .or_else(|| under_home(fallback))
        };
        let securecrt = if cfg!(windows) {
            std::env::var_os("APPDATA").map(|dir| Path::new(&dir).join("VanDyke").join("Config"))
        } else {
            under_home(&[".vandyke", "SecureCRT", "Config"])
        };
        // PuTTY keeps its sessions in the registry on Windows, and Remmina is Linux only.
        let (putty, remmina, remmina_pref) = if cfg!(windows) {
            (None, None, None)
        } else {
            (
                under_home(&[".putty"]),
                xdg("XDG_DATA_HOME", &[".local", "share"]).map(|dir| dir.join("remmina")),
                xdg("XDG_CONFIG_HOME", &[".config"])
                    .map(|dir| dir.join("remmina").join("remmina.pref")),
            )
        };
        let existing = |path: Option<PathBuf>| path.filter(|path| path.exists());
        Self {
            securecrt: existing(securecrt),
            putty: existing(putty),
            remmina: existing(remmina),
            remmina_pref: existing(remmina_pref),
            ssh_config: existing(under_home(&[".ssh", "config"])),
        }
    }

    /// The default path of `origin` in `kind`'s data, if there is one here.
    fn default_for(&self, kind: SourceKind, origin: Origin) -> Option<&Path> {
        match (kind, origin) {
            (SourceKind::SecureCrt, Origin::Folder) => self.securecrt.as_deref(),
            (SourceKind::Putty, Origin::Folder) => self.putty.as_deref(),
            (SourceKind::Remmina, Origin::Folder) => self.remmina.as_deref(),
            (SourceKind::SshConfig, Origin::File) => self.ssh_config.as_deref(),
            _ => None,
        }
    }
}

/// Which path field a file dialog fills.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Field {
    Source,
    /// Remmina's `remmina.pref`.
    Pref,
}

/// A part of the preview whose names can be shown or hidden.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Group {
    New,
    Identical,
    Unmapped,
    HostKeys,
}

/// Messages of the Import mode.
#[derive(Clone)]
pub enum Message {
    Kind(SourceKind),
    Origin(OriginChoice),
    Path(String),
    /// The Browse button next to a path field.
    Browse(Field),
    /// A file dialog closed with a path, or `None` when cancelled.
    Picked(Field, Option<PathBuf>),
    /// The passphrase field changed (a secret: never printed, see `Debug`).
    Passphrase(String),
    RevealToggled(bool),
    /// The showing that began as this generation timed out.
    RevealExpired(u64),
    /// "Import saved passwords" (Remmina).
    Passwords(bool),
    /// "Import user names" (SecureCRT, PuTTY, Remmina and OpenSSH config).
    Usernames(bool),
    /// "Make the imported default profiles the defaults on this computer".
    MakeDefaults(bool),
    /// "Apply imported settings".
    ApplySettings(bool),
    /// "Apply script settings and triggers".
    ApplyScripts(bool),
    /// "Trust these host keys" (PuTTY).
    TrustHostKeys(bool),
    Pref(String),
    /// Reads and checks the source.
    Preview,
    /// The source asked for as this generation was read and checked.
    Prepared(u64, Result<Slot<Prepared>, String>),
    GroupToggled(Group),
    /// The Apply to all list.
    ResolveAll(Choice),
    Resolve(ItemRef, Choice),
    /// Unlock, offered while credentials wait for a locked vault.
    Unlock,
    WithoutCredentials,
    Import,
    /// The import ended.
    Applied(Result<Box<ImportOutcome>, String>),
    /// Back to the source.
    Back,
    /// The Close button; the window handles it.
    Close,
}

impl fmt::Debug for Message {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Kind(kind) => write!(f, "Kind({kind:?})"),
            Self::Origin(choice) => write!(f, "Origin({choice:?})"),
            Self::Path(path) => write!(f, "Path({path:?})"),
            Self::Browse(field) => write!(f, "Browse({field:?})"),
            Self::Picked(field, path) => write!(f, "Picked({field:?}, {path:?})"),
            Self::Passphrase(_) => f.write_str("Passphrase(<redacted>)"),
            Self::RevealToggled(on) => write!(f, "RevealToggled({on})"),
            Self::RevealExpired(generation) => write!(f, "RevealExpired({generation})"),
            Self::Passwords(on) => write!(f, "Passwords({on})"),
            Self::Usernames(on) => write!(f, "Usernames({on})"),
            Self::MakeDefaults(on) => write!(f, "MakeDefaults({on})"),
            Self::ApplySettings(on) => write!(f, "ApplySettings({on})"),
            Self::ApplyScripts(on) => write!(f, "ApplyScripts({on})"),
            Self::TrustHostKeys(on) => write!(f, "TrustHostKeys({on})"),
            Self::Pref(path) => write!(f, "Pref({path:?})"),
            Self::Preview => f.write_str("Preview"),
            Self::Prepared(generation, result) => write!(f, "Prepared({generation}, {result:?})"),
            Self::GroupToggled(group) => write!(f, "GroupToggled({group:?})"),
            Self::ResolveAll(choice) => write!(f, "ResolveAll({choice:?})"),
            Self::Resolve(item, choice) => write!(f, "Resolve({item}, {choice:?})"),
            Self::Unlock => f.write_str("Unlock"),
            Self::WithoutCredentials => f.write_str("WithoutCredentials"),
            Self::Import => f.write_str("Import"),
            Self::Applied(result) => write!(f, "Applied({result:?})"),
            Self::Back => f.write_str("Back"),
            Self::Close => f.write_str("Close"),
        }
    }
}

impl Message {
    /// Wipes typed text the message carries, for a message nobody takes.
    pub fn wipe(self) {
        if let Self::Passphrase(mut typed) = self {
            typed.zeroize();
        }
    }
}

/// What the wizard asks its window to do.
pub enum Effect {
    /// Show a file dialog for a path field.
    Pick(Field, FileRequest),
    /// Read and check a source, answering with [`Message::Prepared`].
    Read(u64, ImportSource),
    /// Check a source again (the vault was unlocked), answering likewise.
    Prepare(u64, Loaded),
    /// Write the import, answering with [`Message::Applied`].
    Apply(ApplyJob),
    Focus(&'static str),
    /// The import changed the settings file or wrote profiles: the app follows. Focuses Close
    /// like the other endings of an import.
    Applied {
        settings: bool,
        profiles: bool,
    },
    /// Show the vault unlock dialog.
    Unlock,
    /// A timer (the passphrase's Show).
    Task(Task<Message>),
}

impl fmt::Debug for Effect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pick(field, request) => write!(f, "Pick({field:?}, {request:?})"),
            Self::Read(generation, _) => write!(f, "Read({generation})"),
            Self::Prepare(generation, _) => write!(f, "Prepare({generation})"),
            Self::Apply(_) => f.write_str("Apply"),
            Self::Focus(id) => write!(f, "Focus({id})"),
            Self::Applied { settings, profiles } => {
                write!(f, "Applied(settings: {settings}, profiles: {profiles})")
            }
            Self::Unlock => f.write_str("Unlock"),
            Self::Task(_) => f.write_str("Task"),
        }
    }
}

impl Effect {
    /// The task that carries the effect out, and what the app is asked for.
    pub fn run(effect: Option<Self>, env: &Env<'_>) -> (Task<Message>, Option<Request>) {
        let task = match effect {
            None => Task::none(),
            Some(Self::Pick(field, request)) => env
                .picker
                .pick(env.window, request)
                .map(move |path| Message::Picked(field, path)),
            Some(Self::Read(generation, source)) => {
                env.service.read_task(source).map(move |result| {
                    Message::Prepared(
                        generation,
                        result.map_err(|error| error.text(strings::IMPORT_INTERRUPTED)),
                    )
                })
            }
            Some(Self::Prepare(generation, loaded)) => {
                env.service.prepare_task(loaded).map(move |result| {
                    Message::Prepared(
                        generation,
                        result.map_err(|error| error.text(strings::IMPORT_INTERRUPTED)),
                    )
                })
            }
            Some(Self::Apply(job)) => env.service.apply_task(job).map(|result| {
                let result = result.map_err(|error| error.text(strings::IMPORT_INTERRUPTED));
                Message::Applied(result.map(Box::new))
            }),
            Some(Self::Focus(id)) => iced::widget::operation::focus(Id::new(id)),
            Some(Self::Applied { settings, profiles }) => {
                let focus = iced::widget::operation::focus(Id::new(CLOSE_ID));
                return (focus, Some(Request::ImportApplied { settings, profiles }));
            }
            Some(Self::Unlock) => return (Task::none(), Some(Request::UnlockVault)),
            Some(Self::Task(task)) => task,
        };
        (task, None)
    }
}

/// Whether the import wrote a profile that open tabs resolve (a new one, an overwritten one or
/// a renamed copy).
pub(super) fn wrote_profiles(report: &ImportReport) -> bool {
    let tab_profile = |item: &ItemRef| {
        matches!(
            item.kind,
            ItemKind::ColorProfile
                | ItemKind::HighlightProfile
                | ItemKind::KeepaliveProfile
                | ItemKind::ProtocolProfile
        )
    };
    report.added.iter().any(tab_profile)
        || report.overwritten.iter().any(tab_profile)
        || report
            .renamed
            .iter()
            .any(|renamed| tab_profile(&renamed.to))
}

/// A conflict as the preview lists it.
#[derive(Debug)]
pub(super) struct Conflict {
    pub item: ItemRef,
    pub name: String,
}

/// A checked source the user reviews, with the resolutions chosen so far.
#[derive(Debug)]
pub(super) struct Review {
    prepared: Prepared,
    choices: HashMap<ItemRef, ConflictResolution>,
    pub all: Option<Choice>,
    pub new: Vec<String>,
    pub identical: Vec<String>,
    pub conflicts: Vec<Conflict>,
    /// Field names that were not imported, with how often each occurs.
    pub unmapped: Vec<(String, usize)>,
    pub host_keys: Vec<String>,
    /// The PuTTY host keys are added to the keys Transitus trusts; off until ticked.
    pub trust_host_keys: bool,
    /// The source names default profiles, which the user may adopt.
    pub has_defaults: bool,
    /// The imported default profiles become the defaults on this computer; off until ticked.
    pub make_defaults: bool,
    /// What the source's settings would change, one line each; empty without settings.
    pub settings: Vec<String>,
    /// The source holds settings, which stay as they are unless the user opts in.
    pub has_settings: bool,
    /// Apply the imported settings (those no administrator manages); off until ticked.
    pub apply_settings: bool,
    /// What the source's script settings would change, one line per script.
    pub scripts: Vec<String>,
    /// The source holds script settings and triggers, which stay as they are unless the user
    /// opts in.
    pub has_scripts: bool,
    /// Apply the imported script settings and triggers; off until ticked.
    pub apply_scripts: bool,
    /// What the items the import can write send, run, forward, route or share.
    pub risks: ImportRisks,
}

impl Review {
    fn new(prepared: Prepared, vault_unopened: bool) -> Self {
        let mut new = Vec::new();
        let mut identical = Vec::new();
        let mut conflicts = Vec::new();
        for item in prepared.items() {
            let mut name = strings::import_item(item.item.kind, &clean(&item.name));
            if let Some(note) = item.note {
                name = format!("{name} ({note})");
            }
            match item.status {
                ItemStatus::New => new.push(name),
                ItemStatus::Identical => identical.push(name),
                ItemStatus::Conflict => conflicts.push(Conflict {
                    item: item.item,
                    name,
                }),
            }
        }
        let unmapped = Self::count_unmapped(&prepared);
        let host_keys = prepared
            .host_keys()
            .iter()
            .map(|key| {
                clean(&strings::import_host_key(
                    &key.host,
                    key.port,
                    &key.algorithm,
                ))
            })
            .collect();
        let settings = prepared
            .settings_changes()
            .iter()
            .map(|change| {
                clean(&strings::import_setting_change(
                    change.key,
                    &change.old,
                    &change.new,
                    change.locked,
                ))
            })
            .collect();
        let scripts = prepared
            .script_changes()
            .iter()
            .map(|change| clean(&strings::import_script_change(change, vault_unopened)))
            .collect();
        Self {
            has_defaults: prepared.has_default_profiles(),
            make_defaults: false,
            settings,
            has_settings: prepared.has_settings(),
            apply_settings: false,
            scripts,
            has_scripts: prepared.has_script_settings(),
            apply_scripts: false,
            risks: prepared.risks(false),
            prepared,
            choices: HashMap::new(),
            all: None,
            new,
            identical,
            conflicts,
            unmapped,
            host_keys,
            trust_host_keys: false,
        }
    }

    /// The field names that were not imported, with how often each occurs.
    fn count_unmapped(prepared: &Prepared) -> Vec<(String, usize)> {
        let mut unmapped = BTreeMap::new();
        for field in prepared.unmapped() {
            *unmapped.entry(clean(&field.field)).or_insert(0) += 1;
        }
        unmapped.into_iter().collect()
    }

    /// The resolution `item` gets: its own, or else Apply to all where that applies to it.
    pub fn resolution(&self, item: ItemRef) -> Option<Choice> {
        self.choices
            .get(&item)
            .copied()
            .map(Choice)
            .or(self.all.filter(|all| all.allowed(item.kind)))
    }

    /// Conflicts without a resolution.
    pub fn unresolved(&self) -> usize {
        self.conflicts
            .iter()
            .filter(|conflict| self.resolution(conflict.item).is_none())
            .count()
    }

    pub fn waiting_credentials(&self) -> usize {
        self.prepared.waiting_credentials()
    }

    pub fn items(&self) -> &[PreviewItem] {
        self.prepared.items()
    }

    /// Every conflict resolved, no credentials waiting, and something to import.
    pub fn can_import(&self) -> bool {
        !self.items().is_empty() && self.unresolved() == 0 && self.waiting_credentials() == 0
    }

    fn resolutions(&self) -> Resolutions {
        let mut resolutions = Resolutions::new();
        for conflict in &self.conflicts {
            if let Some(choice) = self.resolution(conflict.item) {
                resolutions.set(conflict.item, choice.0);
            }
        }
        resolutions
    }

    /// The control to focus when the preview shows.
    fn first_focus(&self) -> &'static str {
        if !self.conflicts.is_empty() {
            ALL_ID
        } else if self.can_import() {
            IMPORT_ID
        } else {
            BACK_ID
        }
    }
}

/// Where the import is.
#[derive(Debug)]
pub(super) enum Step {
    Source,
    /// The source is being read and checked.
    Reading,
    Preview(Box<Review>),
    /// The import is being written; the window asks before it closes.
    Applying(Cancel),
    Done(Box<ImportOutcome>),
    Failed(String),
}

/// The Import mode's state.
#[derive(Debug)]
pub struct ImportWizard {
    pub(super) kind: SourceKind,
    pub(super) origin: Origin,
    pub(super) path: String,
    pub(super) passphrase: SecretField,
    pub(super) reveal: Reveal,
    /// Remmina's saved passwords are decrypted and imported.
    pub(super) passwords: bool,
    /// The SSH login names of the source become the sessions' user names.
    pub(super) usernames: bool,
    pub(super) pref: String,
    locations: Locations,
    pub(super) vault: VaultState,
    pub(super) step: Step,
    /// A file dialog is open.
    pub(super) picking: bool,
    /// Why the source could not be read.
    pub(super) error: Option<String>,
    pub(super) expanded: HashSet<Group>,
    /// Counts reads, so an answer to an older one is dropped.
    generation: u64,
}

impl ImportWizard {
    /// The source step with the first source and its default location.
    pub fn new(vault: VaultState, locations: Locations) -> Self {
        let kind = SourceKind::ALL[0];
        let mut wizard = Self {
            kind,
            origin: kind.origins()[0],
            path: String::new(),
            passphrase: SecretField::default(),
            reveal: Reveal::default(),
            passwords: false,
            usernames: false,
            pref: path_text(locations.remmina_pref.as_deref()),
            locations,
            vault,
            step: Step::Source,
            picking: false,
            error: None,
            expanded: HashSet::new(),
            generation: 0,
        };
        wizard.select(kind, kind.origins()[0]);
        wizard
    }

    /// Whether an import is being written.
    pub fn is_busy(&self) -> bool {
        matches!(self.step, Step::Applying(_))
    }

    /// Stops an import before it writes; the window is closing.
    pub fn cancel(&self) {
        if let Step::Applying(cancel) = &self.step {
            cancel.cancel();
        }
    }

    pub(super) fn can_edit(&self) -> bool {
        matches!(self.step, Step::Source) && !self.picking
    }

    pub(super) fn review(&self) -> Option<&Review> {
        match &self.step {
            Step::Preview(review) => Some(review),
            _ => None,
        }
    }

    /// Takes the vault's state; credentials waiting for it are checked again once it unlocks.
    pub fn set_vault(&mut self, vault: VaultState) -> Option<Effect> {
        self.vault = vault;
        if vault != VaultState::Unlocked {
            return None;
        }
        let Step::Preview(review) = &mut self.step else {
            return None;
        };
        let loaded = review.prepared.recheck()?;
        Some(self.read(|generation| Effect::Prepare(generation, loaded)))
    }

    fn read(&mut self, effect: impl FnOnce(u64) -> Effect) -> Effect {
        self.generation += 1;
        self.step = Step::Reading;
        effect(self.generation)
    }

    /// Switches to `kind` read from `origin`, with that place's default path.
    fn select(&mut self, kind: SourceKind, origin: Origin) {
        self.kind = kind;
        self.origin = origin;
        self.path = path_text(self.locations.default_for(kind, origin));
        self.error = None;
    }

    pub fn update(&mut self, message: Message) -> Option<Effect> {
        match message {
            Message::Kind(kind) if self.can_edit() && kind != self.kind => {
                self.select(kind, kind.origins()[0]);
            }
            Message::Origin(choice)
                if self.can_edit()
                    && choice.kind == self.kind
                    && choice.origin != self.origin
                    && self.kind.origins().contains(&choice.origin) =>
            {
                self.select(self.kind, choice.origin);
            }
            Message::Path(path) if self.can_edit() => {
                self.path = path;
                self.error = None;
            }
            Message::Browse(field) if self.can_edit() => {
                self.picking = true;
                return Some(Effect::Pick(field, self.file_request(field)));
            }
            Message::Picked(field, path) => {
                self.picking = false;
                if let Some(path) = path.filter(|_| matches!(self.step, Step::Source)) {
                    let text = path.to_string_lossy().into_owned();
                    match field {
                        Field::Source => self.path = text,
                        Field::Pref => self.pref = text,
                    }
                    self.error = None;
                }
            }
            Message::Passphrase(typed) => {
                if self.can_edit() {
                    self.passphrase.set(typed);
                    self.error = None;
                } else {
                    Message::Passphrase(typed).wipe();
                }
            }
            Message::RevealToggled(show) => {
                return Some(Effect::Task(
                    self.reveal.toggle(show, Message::RevealExpired),
                ));
            }
            Message::RevealExpired(generation) => self.reveal.expire(generation),
            Message::Passwords(on) if self.can_edit() => {
                self.passwords = on;
                self.error = None;
            }
            Message::Usernames(on) if self.can_edit() => {
                self.usernames = on;
                self.error = None;
            }
            Message::MakeDefaults(on) => {
                if let Step::Preview(review) = &mut self.step
                    && review.has_defaults
                {
                    review.make_defaults = on;
                }
            }
            Message::ApplySettings(on) => {
                if let Step::Preview(review) = &mut self.step
                    && review.has_settings
                {
                    review.apply_settings = on;
                    review.risks = review.prepared.risks(on);
                }
            }
            Message::ApplyScripts(on) => {
                if let Step::Preview(review) = &mut self.step
                    && review.has_scripts
                {
                    review.apply_scripts = on;
                }
            }
            Message::TrustHostKeys(on) => {
                if let Step::Preview(review) = &mut self.step
                    && !review.host_keys.is_empty()
                {
                    review.trust_host_keys = on;
                }
            }
            Message::Pref(path) if self.can_edit() => {
                self.pref = path;
                self.error = None;
            }
            Message::Preview if self.can_edit() => {
                return match self.source() {
                    Ok(source) => {
                        self.error = None;
                        self.reveal.hide();
                        Some(self.read(|generation| Effect::Read(generation, source)))
                    }
                    Err(problem) => {
                        self.error = Some(problem.to_owned());
                        None
                    }
                };
            }
            Message::Prepared(generation, result) => return self.prepared(generation, result),
            Message::GroupToggled(group) => {
                if !self.expanded.remove(&group) {
                    self.expanded.insert(group);
                }
            }
            Message::ResolveAll(choice) => {
                if let Step::Preview(review) = &mut self.step {
                    review.all = Some(choice);
                    review.choices.clear();
                }
            }
            Message::Resolve(item, choice) => {
                if let Step::Preview(review) = &mut self.step
                    && choice.allowed(item.kind)
                    && review
                        .conflicts
                        .iter()
                        .any(|conflict| conflict.item == item)
                {
                    review.choices.insert(item, choice.0);
                }
            }
            Message::Unlock => {
                let waiting = self
                    .review()
                    .is_some_and(|review| review.waiting_credentials() > 0);
                return (waiting && self.vault == VaultState::Locked).then_some(Effect::Unlock);
            }
            Message::WithoutCredentials => {
                if let Step::Preview(review) = &mut self.step {
                    review.prepared.drop_credentials();
                    review.unmapped = Review::count_unmapped(&review.prepared);
                    return Some(Effect::Focus(review.first_focus()));
                }
            }
            Message::Import => return self.apply(),
            Message::Applied(result) => {
                if self.is_busy() {
                    let settings = result
                        .as_ref()
                        .is_ok_and(|outcome| !outcome.report.settings_applied.is_empty());
                    let profiles = result
                        .as_ref()
                        .is_ok_and(|outcome| wrote_profiles(&outcome.report));
                    self.step = match result {
                        Ok(outcome) => Step::Done(outcome),
                        Err(error) => Step::Failed(error),
                    };
                    return Some(if settings || profiles {
                        Effect::Applied { settings, profiles }
                    } else {
                        Effect::Focus(CLOSE_ID)
                    });
                }
            }
            Message::Back => {
                if matches!(
                    self.step,
                    Step::Preview(_) | Step::Done(_) | Step::Failed(_)
                ) {
                    self.step = Step::Source;
                    self.expanded.clear();
                    return Some(Effect::Focus(FIRST_ID));
                }
            }
            Message::Kind(_)
            | Message::Origin(_)
            | Message::Path(_)
            | Message::Browse(_)
            | Message::Passwords(_)
            | Message::Usernames(_)
            | Message::Pref(_)
            | Message::Preview
            | Message::Close => {}
        }
        None
    }

    /// Takes the answer to read `generation`: the preview, or back to the source with the
    /// reason. An answer nobody waits for any more is dropped.
    fn prepared(
        &mut self,
        generation: u64,
        result: Result<Slot<Prepared>, String>,
    ) -> Option<Effect> {
        if generation != self.generation || !matches!(self.step, Step::Reading) {
            return None;
        }
        let prepared = result.and_then(|handoff| {
            handoff
                .take()
                .ok_or_else(|| strings::IMPORT_INTERRUPTED.to_owned())
        });
        match prepared {
            Ok(prepared) => {
                self.passphrase.clear();
                let review = Review::new(prepared, self.vault == VaultState::Unopened);
                let focus = review.first_focus();
                self.step = Step::Preview(Box::new(review));
                Some(Effect::Focus(focus))
            }
            Err(error) => {
                self.step = Step::Source;
                self.error = Some(error);
                Some(Effect::Focus(FIRST_ID))
            }
        }
    }

    /// Starts writing a reviewed import whose conflicts all have a resolution.
    fn apply(&mut self) -> Option<Effect> {
        if !self.review().is_some_and(Review::can_import) {
            return None;
        }
        let cancel = Cancel::default();
        let Step::Preview(review) =
            std::mem::replace(&mut self.step, Step::Applying(cancel.clone()))
        else {
            return None;
        };
        let resolutions = review.resolutions();
        let trust_host_keys = if review.trust_host_keys {
            review.prepared.host_keys().to_vec()
        } else {
            Vec::new()
        };
        let mut preview = review.prepared.into_preview();
        preview.make_imported_defaults(review.make_defaults);
        preview.apply_imported_settings(review.apply_settings);
        preview.apply_imported_scripts(review.apply_scripts);
        Some(Effect::Apply(ApplyJob {
            preview,
            resolutions,
            cancel,
            trust_host_keys,
        }))
    }

    /// What the source fields describe, or why they do not describe a source yet.
    fn source(&self) -> Result<ImportSource, &'static str> {
        let path = PathBuf::from(self.path.trim());
        if self.origin != Origin::Registry && path.as_os_str().is_empty() {
            return Err(match self.origin {
                Origin::Folder => strings::IMPORT_FOLDER_EMPTY,
                Origin::File | Origin::Registry => strings::IMPORT_FILE_EMPTY,
            });
        }
        let usernames = self.usernames;
        Ok(match (self.kind, self.origin) {
            (SourceKind::Transitus, _) => ImportSource::Native {
                path,
                passphrase: Passphrase::new(self.passphrase.to_secret())
                    .map_err(|_| strings::EXPORT_PASSPHRASE_EMPTY)?,
            },
            (SourceKind::SecureCrt, _) => ImportSource::SecureCrt { path, usernames },
            (SourceKind::Putty, Origin::Registry) => ImportSource::PuttyRegistry { usernames },
            (SourceKind::Putty, Origin::File) => ImportSource::PuttyRegFile { path, usernames },
            (SourceKind::Putty, Origin::Folder) => ImportSource::PuttyFolder { path, usernames },
            (SourceKind::Remmina, _) => {
                let pref = self.pref.trim();
                if self.passwords && pref.is_empty() {
                    return Err(strings::IMPORT_PREF_EMPTY);
                }
                ImportSource::Remmina {
                    path,
                    secret: self.passwords.then(|| PathBuf::from(pref)),
                    usernames,
                }
            }
            (SourceKind::SshConfig, _) => ImportSource::SshConfig { path, usernames },
        })
    }

    /// The dialog for a path field, starting where its current or default path is.
    fn file_request(&self, field: Field) -> FileRequest {
        let (kind, filter, current) = match field {
            Field::Source => {
                let kind = if self.origin == Origin::Folder {
                    PickKind::Folder
                } else {
                    PickKind::OpenFile
                };
                (kind, self.kind.filter(), self.path.trim())
            }
            Field::Pref => (
                PickKind::OpenFile,
                Some(FileFilter {
                    name: strings::IMPORT_FILTER_PREF,
                    extensions: &["pref"],
                }),
                self.pref.trim(),
            ),
        };
        let title = match kind {
            PickKind::Folder => strings::IMPORT_PICK_FOLDER,
            PickKind::OpenFile | PickKind::SaveFile => strings::IMPORT_PICK_FILE,
        };
        let mut request = FileRequest::new(kind, title);
        if let Some(filter) = filter {
            request = request.filter(filter);
        }
        let current = Path::new(current);
        let start = if current.is_dir() {
            Some(current)
        } else {
            current.parent().filter(|parent| parent.is_dir())
        };
        if let Some(start) = start {
            request = request.directory(start);
        }
        request
    }

    #[cfg(test)]
    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }

    #[cfg(test)]
    pub fn path(&self) -> &str {
        &self.path
    }

    #[cfg(test)]
    pub fn is_reading(&self) -> bool {
        matches!(self.step, Step::Reading)
    }

    /// The preview's items, while it shows.
    #[cfg(test)]
    pub fn preview_items(&self) -> Option<&[PreviewItem]> {
        self.review().map(Review::items)
    }

    /// Whether the preview offers to adopt the default profiles the source names.
    #[cfg(test)]
    pub fn offers_defaults(&self) -> bool {
        self.review().is_some_and(|review| review.has_defaults)
    }

    /// Whether the preview offers to apply the settings the source holds.
    #[cfg(test)]
    pub fn offers_settings(&self) -> bool {
        self.review().is_some_and(|review| review.has_settings)
    }

    /// The lines of the preview's "Check before importing" card.
    #[cfg(test)]
    pub fn risk_lines(&self) -> Vec<String> {
        self.review()
            .map_or_else(Vec::new, |review| review.risks.lines().collect())
    }

    /// The lines of the preview's settings card.
    #[cfg(test)]
    pub fn settings_lines(&self) -> Vec<String> {
        self.review()
            .map_or_else(Vec::new, |review| review.settings.clone())
    }

    #[cfg(test)]
    pub fn can_import(&self) -> bool {
        self.review().is_some_and(Review::can_import)
    }

    #[cfg(test)]
    pub fn waiting_credentials(&self) -> usize {
        self.review().map_or(0, Review::waiting_credentials)
    }

    #[cfg(test)]
    pub fn host_keys(&self) -> usize {
        self.review().map_or(0, |review| review.host_keys.len())
    }

    #[cfg(test)]
    pub fn unmapped(&self) -> usize {
        self.review().map_or(0, |review| review.unmapped.len())
    }

    #[cfg(test)]
    pub fn report(&self) -> Option<&ImportReport> {
        match &self.step {
            Step::Done(outcome) => Some(&outcome.report),
            _ => None,
        }
    }

    /// What trusting the PuTTY host keys did, when it was asked for.
    #[cfg(test)]
    pub fn host_key_outcome(&self) -> Option<&super::service::HostKeyOutcome> {
        match &self.step {
            Step::Done(outcome) => outcome.host_keys.as_ref(),
            _ => None,
        }
    }

    /// Whether the preview has "Trust these host keys" ticked.
    #[cfg(test)]
    pub fn trusts_host_keys(&self) -> bool {
        self.review().is_some_and(|review| review.trust_host_keys)
    }

    #[cfg(test)]
    pub fn failure(&self) -> Option<&str> {
        match &self.step {
            Step::Failed(error) => Some(error),
            _ => None,
        }
    }
}

/// `path` as a path field shows it; empty for none.
fn path_text(path: Option<&Path>) -> String {
    path.map(|path| path.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// `text` without control characters, which could disturb a list.
fn clean(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).collect()
}
