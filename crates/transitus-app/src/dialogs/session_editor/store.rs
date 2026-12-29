//! What the editor reads from and writes to storage, through the typed stores.
//!
//! [`EditorStore`] loads the folders, sessions and profiles the pickers offer and saves the
//! session. A save is a read-modify-write of the *stored* session (the form edits only the
//! fields it owns), and it re-checks the references the form points at against the store as it
//! is now, not as it was when the dialog opened: a jump host another process just deleted, or
//! one that now chains back to this session, is refused instead of saved. The chain is followed
//! as the sessions resolve it, through what they inherit from their protocol profiles
//! (`check_connect_through`), so a loop through a profile is refused too.
//!
//! Nothing here reads a credential: a session holds only a `CredentialRef`, and the vault is
//! asked for its entries' ids and labels by the caller.

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use transitus_core::model::{
    ColorProfile, ColorProfileId, Folder, FolderId, HighlightProfile, HighlightProfileId,
    InlineAlgorithms, KeepaliveProfile, KeepaliveProfileId, KeyMappingProfile, KeyMappingProfileId,
    ProfileProtocol, ProtocolProfileId, ProxyChoice, ProxyRef, Session, SessionId,
    SshConfigProfile, SshConfigProfileId, Tags,
};
use transitus_core::profiles::{
    ConnectChange, ConnectLoop, PolicyBaseline, ProtocolProfileSet, SessionSnapshot,
    check_connect_through_in,
};
use transitus_core::settings::{LockedSessionField, ProvidedProfiles};
use transitus_core::storage::{LoadError, StoreError, TypedStore};
use transitus_ssh::profile::AlgorithmProfile;

use super::form::{FormError, SessionForm};
use super::inherit::ParentProfiles;
use super::profiles::ProfileInfo;
use super::protocol_tabs::ProtocolKind;
use super::script_params::ScriptOffer;
use super::ssh_algorithms::AlgorithmsForm;
use super::ssh_smartcard::KeyListing;
use crate::dialogs::profile_editors::kind::{ProfileKind, ProfileStore};
use crate::panels::session_tree::host_of;
use crate::session_lock::CredentialName;
use crate::strings;
use crate::widgets::terminal::Fonts;

/// Rotating backups kept per entity, the same as the other stores.
const MAX_BACKUPS: usize = 5;

/// A folder as the folder picker shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FolderInfo {
    pub id: FolderId,
    /// The path from the root, for example `/Lab/Core`.
    pub path: String,
}

/// Where a network session connects: its protocol, host, port and own user name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Destination {
    kind: ProtocolKind,
    /// Lower-cased: host names do not differ by case.
    host: String,
    port: u16,
    user: Option<String>,
}

impl Destination {
    /// Where `session` connects; `None` for a serial or local shell session.
    pub fn of(session: &Session) -> Option<Self> {
        let (host, port) = session.protocol.endpoint()?;
        Some(Self {
            kind: ProtocolKind::of(&session.protocol),
            host: host.to_lowercase(),
            port,
            user: session.protocol.login_overrides().user_name,
        })
    }
}

/// A saved session as the jump host picker needs it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionInfo {
    pub id: SessionId,
    pub name: String,
    pub host: String,
    pub folder: Option<FolderId>,
    /// The session's tags, which the tag inputs suggest.
    pub tags: Vec<String>,
    name_lc: String,
    host_lc: String,
    /// Where the session connects, when it is a network session.
    destination: Option<Destination>,
}

impl SessionInfo {
    pub fn new(
        id: SessionId,
        name: impl Into<String>,
        host: impl Into<String>,
        folder: Option<FolderId>,
    ) -> Self {
        let (name, host) = (name.into(), host.into());
        Self {
            id,
            name_lc: name.to_lowercase(),
            host_lc: host.to_lowercase(),
            name,
            host,
            folder,
            tags: Vec::new(),
            destination: None,
        }
    }

    pub fn with_tags(mut self, tags: Vec<String>) -> Self {
        self.tags = tags;
        self
    }

    pub fn of(session: &Session) -> Self {
        let mut info = Self::new(
            session.id,
            session.name.as_str(),
            host_of(session),
            session.folder,
        )
        .with_tags(session.tags.clone());
        info.destination = Destination::of(session);
        info
    }

    /// Whether the session connects to `destination`.
    pub fn connects_to(&self, destination: &Destination) -> bool {
        self.destination.as_ref() == Some(destination)
    }

    /// Whether the name or host contains `needle`, which the caller has lower-cased.
    pub fn matches(&self, needle: &str) -> bool {
        self.name_lc.contains(needle) || self.host_lc.contains(needle)
    }
}

/// What the form's references are checked against: the store, or a snapshot of it.
pub trait References {
    fn has_folder(&self, id: FolderId) -> bool;
    fn has_session(&self, id: SessionId) -> bool;
    /// Whether a session other than `except` in `folder` already has `name`, ignoring case as
    /// the session tree orders names.
    fn sibling_name_taken(
        &self,
        _folder: Option<FolderId>,
        _name: &str,
        _except: SessionId,
    ) -> bool {
        false
    }
}

/// A protocol profile as the protocol profile picker needs it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtocolProfileInfo {
    pub protocol: ProfileProtocol,
    pub profile: ProfileInfo<ProtocolProfileId>,
}

/// The protocols whose profiles the picker offers, in the order it lists them.
const PICKER_PROTOCOLS: [ProfileProtocol; 8] = [
    ProfileProtocol::Ssh,
    ProfileProtocol::Sftp,
    ProfileProtocol::Scp,
    ProfileProtocol::Telnet,
    ProfileProtocol::Serial,
    ProfileProtocol::Rdp,
    ProfileProtocol::Vnc,
    ProfileProtocol::Ftp,
];

impl ProtocolProfileInfo {
    /// Every protocol profile under `data_root`, as the picker lists them.
    pub fn read(data_root: &Path) -> Vec<Self> {
        let provided = ProvidedProfiles::installed();
        let set =
            ProtocolProfileSet::load_providing(data_root, &PolicyBaseline::default(), &provided);
        Self::all_in(&set, &provided)
    }

    /// The picker's entries for the profiles in `set`, `provided` being the admin policy's: by
    /// protocol, then by name ignoring case, as each protocol's profile store lists them.
    fn all_in(set: &ProtocolProfileSet, provided: &ProvidedProfiles) -> Vec<Self> {
        let mut infos = Vec::new();
        for protocol in PICKER_PROTOCOLS {
            let mut profiles: Vec<ProfileInfo<ProtocolProfileId>> = set
                .profiles_of(protocol)
                .map(|profile| ProfileInfo {
                    id: profile.id(),
                    name: profile.name().to_owned(),
                    builtin: profile.id() == protocol.builtin_id(),
                    managed: provided.contains(profile.id()),
                })
                .collect();
            // The id only orders equal names the same way on every read.
            profiles.sort_by_cached_key(|info| (info.name.to_lowercase(), info.id.0));
            infos.extend(
                profiles
                    .into_iter()
                    .map(|profile| Self { protocol, profile }),
            );
        }
        infos
    }

    /// The session tags the profiles in `set` are applied by, with repeats.
    fn tags_in(set: &ProtocolProfileSet) -> Vec<String> {
        ProfileProtocol::ALL
            .into_iter()
            .flat_map(|protocol| set.profiles_of(protocol))
            .flat_map(|profile| profile.tags())
            .cloned()
            .collect()
    }
}

/// Everything the dialog's pickers offer, read once when the dialog opens.
#[derive(Clone, Default)]
pub struct EditorContext {
    pub folders: Vec<FolderInfo>,
    pub sessions: Vec<SessionInfo>,
    /// Every protocol profile of every protocol, built-ins included.
    pub protocol_profiles: Vec<ProtocolProfileInfo>,
    /// The protocol profiles a session inherits from, over the built-in baseline; the form adds
    /// the admin policy baseline.
    pub parents: ParentProfiles,
    pub ssh_profiles: Vec<ProfileInfo<SshConfigProfileId>>,
    /// The algorithm set of each readable SSH profile, which a session's custom set starts from.
    pub ssh_algorithms: Vec<(SshConfigProfileId, InlineAlgorithms)>,
    pub color_profiles: Vec<ProfileInfo<ColorProfileId>>,
    pub highlight_profiles: Vec<ProfileInfo<HighlightProfileId>>,
    pub keepalive_profiles: Vec<ProfileInfo<KeepaliveProfileId>>,
    pub key_mapping_profiles: Vec<ProfileInfo<KeyMappingProfileId>>,
    /// The vault's credentials (with their labels while the vault is unlocked), set by the
    /// caller; the vault is not read from here.
    pub credentials: Vec<CredentialName>,
    /// `credentials` is empty because the vault could not be opened, set by the caller too.
    pub vault_unopened: bool,
    /// The tags of the sessions, the protocol profiles and the credentials, each once, in the
    /// order tags are listed; what the tag inputs suggest.
    pub known_tags: Vec<String>,
    /// The tags of the sessions and the protocol profiles, which `known_tags` adds those of the
    /// credentials to.
    pub(super) stored_tags: Vec<String>,
    /// The local smart card readers an RDP session may redirect. Not read by
    /// [`EditorStore::load_data`]: the PC/SC service can take seconds to answer, so a dialog
    /// lists them on its own once an RDP form shows.
    pub smartcard_readers: Vec<String>,
    /// The smart card keys an SSH session may sign in with, read when the user asks.
    pub smartcard_keys: KeyListing,
    /// The local monitors an RDP session may use, listed when the dialog opens.
    pub monitors: Vec<transitus_display::Monitor>,
    /// The monitors and readers are still being listed; the RDP rows say so until
    /// [`Self::set_host`] answers.
    pub listing_hosts: bool,
    /// The name of the shell a local shell session starts on this computer, detected when the
    /// dialog opens.
    pub shell: String,
    /// The installed monospace font families the typography rows offer; empty while the system
    /// fonts are still being scanned.
    pub font_families: Vec<String>,
    /// The scripts whose parameters the Script parameters section offers, set by the caller
    /// (the script library is not read from here).
    pub scripts: Option<ScriptOffer>,
}

/// Counts only: a debug print must not list every session's name and host.
impl fmt::Debug for EditorContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EditorContext")
            .field("folders", &self.folders.len())
            .field("sessions", &self.sessions.len())
            .field("ssh_profiles", &self.ssh_profiles.len())
            .field("credentials", &self.credentials.len())
            .finish()
    }
}

impl EditorContext {
    /// Sets the tags of the sessions and the protocol profiles, `known_tags` again.
    fn set_stored_tags(&mut self, tags: Vec<String>) {
        self.stored_tags = tags;
        self.refresh_known_tags();
    }

    /// Replaces the monitors and smart card readers the RDP rows offer.
    pub fn set_host(&mut self, choices: &super::HostChoices) {
        self.monitors.clone_from(&choices.monitors);
        self.smartcard_readers.clone_from(&choices.readers);
        self.listing_hosts = false;
    }

    /// Replaces the vault credentials, which also changes the tags the inputs suggest.
    pub fn set_credentials(&mut self, credentials: Vec<CredentialName>) {
        self.credentials = credentials;
        self.refresh_known_tags();
    }

    fn refresh_known_tags(&mut self) {
        let credential_tags = self.credentials.iter().flat_map(CredentialName::tags);
        let mut tags: Vec<String> = self
            .stored_tags
            .iter()
            .chain(credential_tags)
            .cloned()
            .collect();
        tags.sort_by(|a, b| Tags::order(a, b));
        tags.dedup();
        self.known_tags = tags;
    }

    /// The profiles of `protocol` the protocol profile picker offers.
    pub fn protocol_profiles_of(
        &self,
        protocol: ProfileProtocol,
    ) -> Vec<ProfileInfo<ProtocolProfileId>> {
        self.protocol_profiles
            .iter()
            .filter(|info| info.protocol == protocol)
            .map(|info| info.profile.clone())
            .collect()
    }

    /// The set a session's custom algorithms start from: the SSH profile `from`'s (the one it
    /// selects or inherits), else the built-in Modern set.
    pub fn start_algorithms(&self, from: Option<SshConfigProfileId>) -> InlineAlgorithms {
        from.and_then(|id| self.ssh_algorithms.iter().find(|(known, _)| *known == id))
            .map(|(_, algorithms)| algorithms.clone())
            .unwrap_or_else(|| AlgorithmsForm::preset(&AlgorithmProfile::modern().to_core()))
    }
}

impl References for EditorContext {
    fn has_folder(&self, id: FolderId) -> bool {
        self.folders.iter().any(|folder| folder.id == id)
    }

    fn has_session(&self, id: SessionId) -> bool {
        self.sessions.iter().any(|session| session.id == id)
    }

    fn sibling_name_taken(&self, folder: Option<FolderId>, name: &str, except: SessionId) -> bool {
        let name = name.to_lowercase();
        self.sessions.iter().any(|session| {
            session.id != except && session.folder == folder && session.name.to_lowercase() == name
        })
    }
}

/// What opening the dialog loads: the pickers' choices, and for an edit the stored session.
#[derive(Clone)]
pub struct EditorData {
    pub context: EditorContext,
    pub session: Option<Session>,
}

impl fmt::Debug for EditorData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EditorData")
            .field("context", &self.context)
            .field("has_session", &self.session.is_some())
            .finish()
    }
}

/// What opening the bulk window loads: the pickers' choices and the selected sessions as stored
/// now.
#[derive(Clone)]
pub struct BulkData {
    pub context: EditorContext,
    pub sessions: Vec<Session>,
}

impl fmt::Debug for BulkData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BulkData")
            .field("context", &self.context)
            .field("sessions", &self.sessions.len())
            .finish()
    }
}

/// Why loading or saving failed.
#[derive(Debug)]
pub enum EditorError {
    /// The session being edited was removed (by another process).
    Gone,
    /// The stored session now uses another protocol than the one being edited.
    ProtocolChanged,
    /// A value the form holds is not acceptable against the store as it is now.
    Invalid(FormError),
    /// Saving would make sessions connect through each other, also through what they inherit.
    Loop(ConnectLoop),
    /// Saving would change a feature the administrator policy locks.
    Locked(LockedSessionField),
    Failed(String),
}

impl From<io::Error> for EditorError {
    fn from(err: io::Error) -> Self {
        Self::Failed(err.to_string())
    }
}

impl From<StoreError> for EditorError {
    fn from(err: StoreError) -> Self {
        Self::Failed(err.to_string())
    }
}

impl From<LoadError> for EditorError {
    fn from(err: LoadError) -> Self {
        match err {
            LoadError::NotFound(_) => Self::Gone,
            other @ (LoadError::CorruptNoBackup { .. } | LoadError::NewerVersion { .. }) => {
                Self::Failed(other.to_string())
            }
        }
    }
}

/// The SSH profiles for the picker with the algorithm preset of each.
type SshProfiles = (
    Vec<ProfileInfo<SshConfigProfileId>>,
    Vec<(SshConfigProfileId, InlineAlgorithms)>,
);

/// The folder, session and SSH profile stores under one data directory.
pub struct EditorStore {
    data_root: PathBuf,
    folders: TypedStore<Folder>,
    sessions: TypedStore<Session>,
    ssh_profiles: TypedStore<SshConfigProfile>,
}

impl EditorStore {
    /// Opens (creating if needed) the stores under `data_root`.
    pub fn open(data_root: &Path) -> io::Result<Self> {
        Ok(Self {
            data_root: data_root.to_owned(),
            folders: TypedStore::open(data_root, MAX_BACKUPS)?,
            sessions: TypedStore::open(data_root, MAX_BACKUPS)?,
            ssh_profiles: TypedStore::open(data_root, MAX_BACKUPS)?,
        })
    }

    /// The protocol profiles and their defaults, as a session inherits them.
    fn parent_profiles(&self) -> ParentProfiles {
        ParentProfiles::new(ProtocolProfileSet::load(
            &self.data_root,
            &PolicyBaseline::default(),
        ))
    }

    /// The protocol profile picker's entries and the profiles a session inherits from, from one
    /// read of the protocol profile files, with the profiles the admin policy `provided`.
    fn protocol_profiles(
        &self,
        provided: &ProvidedProfiles,
    ) -> (Vec<ProtocolProfileInfo>, Vec<String>, ParentProfiles) {
        let set = ProtocolProfileSet::load_providing(
            &self.data_root,
            &PolicyBaseline::default(),
            provided,
        );
        let infos = ProtocolProfileInfo::all_in(&set, provided);
        let tags = ProtocolProfileInfo::tags_in(&set);
        (infos, tags, ParentProfiles::new(set))
    }

    /// Reads what the pickers offer and, when `edit` names a session, that session. A file that
    /// cannot be read is left out of the pickers; the session being edited must be readable.
    /// `index` is the saved sessions the caller already holds: with it no session file is read
    /// for the jump host picker, without it every session file is.
    pub fn load_data(
        &self,
        edit: Option<SessionId>,
        index: Option<Vec<SessionInfo>>,
    ) -> Result<EditorData, EditorError> {
        let started = Instant::now();
        // The reads do not depend on each other. Each keeps its own duration for the log line,
        // and a failure is raised in the order the reads were once made one after the other.
        let (session, folders, sessions, ssh, protocol_profiles, terminal, shell) =
            std::thread::scope(|scope| {
                let session = scope.spawn(|| {
                    Timed::run("session", || match edit {
                        Some(id) => {
                            Ok::<_, EditorError>(Some(self.sessions.load(id)?.into_value()))
                        }
                        None => Ok(None),
                    })
                });
                let folders = scope.spawn(|| Timed::run("folders", || self.read_folders()));
                let sessions = scope.spawn(|| {
                    Timed::run("sessions", || {
                        let mut sessions = match index {
                            Some(index) => index,
                            None => self.read_session_infos()?,
                        };
                        sessions.sort_by_cached_key(|info| info.name.to_lowercase());
                        Ok::<_, EditorError>(sessions)
                    })
                });
                let ssh = scope.spawn(|| Timed::run("ssh profiles", || self.read_ssh_profiles()));
                let protocol_profiles = scope.spawn(|| {
                    Timed::run("protocol profiles", || {
                        self.protocol_profiles(&ProvidedProfiles::installed())
                    })
                });
                let terminal = scope.spawn(|| {
                    Timed::run("terminal profiles", || {
                        Ok::<_, EditorError>((
                            self.profile_infos::<ColorProfile>()?,
                            self.profile_infos::<HighlightProfile>()?,
                            self.profile_infos::<KeepaliveProfile>()?,
                            self.profile_infos::<KeyMappingProfile>()?,
                        ))
                    })
                });
                let shell = Timed::run("shell", local_shell_label);
                (
                    Timed::join(session),
                    Timed::join(folders),
                    Timed::join(sessions),
                    Timed::join(ssh),
                    Timed::join(protocol_profiles),
                    Timed::join(terminal),
                    shell,
                )
            });
        let mut times = PhaseTimes::start();
        let session = times.take(session)?;
        let folders = times.take(folders)?;
        let sessions = times.take(sessions)?;
        let (ssh_profiles, ssh_algorithms) = times.take(ssh)?;
        let (protocol_profiles, profile_tags, parents) = times.take(protocol_profiles);
        let (color_profiles, highlight_profiles, keepalive_profiles, key_mapping_profiles) =
            times.take(terminal)?;
        let shell = times.take(shell);
        times.record("total", started.elapsed());
        tracing::debug!(phases = %times, "session editor data read");

        let stored_tags = sessions
            .iter()
            .flat_map(|info| &info.tags)
            .cloned()
            .chain(profile_tags)
            .collect();
        let mut context = EditorContext {
            folders,
            sessions,
            protocol_profiles,
            parents,
            ssh_profiles,
            ssh_algorithms,
            color_profiles,
            highlight_profiles,
            keepalive_profiles,
            key_mapping_profiles,
            credentials: Vec::new(),
            vault_unopened: false,
            known_tags: Vec::new(),
            stored_tags: Vec::new(),
            smartcard_readers: Vec::new(),
            smartcard_keys: KeyListing::default(),
            monitors: Vec::new(),
            listing_hosts: true,
            shell,
            font_families: Fonts::shared().installed_families(true).unwrap_or_default(),
            scripts: None,
        };
        context.set_stored_tags(stored_tags);
        Ok(EditorData { context, session })
    }

    /// The readable folders with their paths; a file that cannot be read is left out.
    fn read_folders(&self) -> Result<Vec<FolderInfo>, EditorError> {
        let mut folders: HashMap<FolderId, Folder> = HashMap::new();
        for id in self.folders.list()? {
            match self.folders.load(id) {
                Ok(loaded) => {
                    folders.insert(id, loaded.into_value());
                }
                Err(err) => tracing::warn!(error = %err, "a folder file could not be read"),
            }
        }
        Ok(folder_infos(&folders))
    }

    /// The readable SSH profiles by name with their algorithm presets; a file that cannot be
    /// read is left out.
    fn read_ssh_profiles(&self) -> Result<SshProfiles, EditorError> {
        let mut ssh_profiles = Vec::new();
        let mut ssh_algorithms = Vec::new();
        for id in self.ssh_profiles.list()? {
            match self.ssh_profiles.load(id) {
                Ok(loaded) => {
                    let profile = loaded.into_value();
                    ssh_algorithms.push((id, AlgorithmsForm::preset(&profile)));
                    ssh_profiles.push(ProfileInfo {
                        id,
                        name: profile.name,
                        builtin: false,
                        managed: false,
                    });
                }
                Err(err) => tracing::warn!(error = %err, "an SSH profile file could not be read"),
            }
        }
        ssh_profiles.sort_by_cached_key(|info| info.name.to_lowercase());
        Ok((ssh_profiles, ssh_algorithms))
    }

    /// Reads what the pickers offer and the sessions `ids` as stored now. A session that cannot
    /// be read is left out; with none left the selection is gone.
    pub fn load_bulk(
        &self,
        ids: &[SessionId],
        index: Option<Vec<SessionInfo>>,
    ) -> Result<BulkData, EditorError> {
        let mut sessions = Vec::with_capacity(ids.len());
        for &id in ids {
            match self.sessions.load(id) {
                Ok(loaded) => sessions.push(loaded.into_value()),
                Err(err) => tracing::warn!(error = %err, "a selected session could not be read"),
            }
        }
        if sessions.is_empty() {
            return Err(EditorError::Gone);
        }
        Ok(BulkData {
            context: self.load_data(None, index)?.context,
            sessions,
        })
    }

    /// Every readable session as the jump host picker needs it; a file that cannot be read is
    /// left out.
    fn read_session_infos(&self) -> Result<Vec<SessionInfo>, EditorError> {
        let mut infos = Vec::new();
        for id in self.sessions.list()? {
            match self.sessions.load(id) {
                Ok(loaded) => infos.push(SessionInfo::of(loaded.value())),
                Err(err) => tracing::warn!(error = %err, "a session file could not be read"),
            }
        }
        Ok(infos)
    }

    /// The readable profiles of type `P` by name; a file that cannot be read is left out.
    fn profile_infos<P: ProfileKind>(&self) -> io::Result<Vec<ProfileInfo<P::Id>>> {
        Ok(ProfileStore::<P>::open(&self.data_root)?
            .list()?
            .into_iter()
            .map(|entry| ProfileInfo {
                id: entry.id,
                name: entry.name,
                builtin: entry.builtin,
                managed: entry.managed,
            })
            .collect())
    }

    /// Saves the form: a new session is created, an existing one is updated in place. Returns
    /// what was written. A session whose connect through changes is refused when it would then
    /// connect through itself, also through what it inherits ([`EditorError::Loop`]).
    pub fn save(&self, form: &SessionForm) -> Result<Session, EditorError> {
        if let Some(error) = form.validate(self).into_iter().next() {
            return Err(EditorError::Invalid(error));
        }
        let (before, session) = if form.is_new() {
            (None, form.new_session_record())
        } else {
            let mut stored = self.sessions.load(form.id())?.into_value();
            if Some(ProtocolKind::of(&stored.protocol)) != form.opened_kind() {
                return Err(EditorError::ProtocolChanged);
            }
            let before = stored.clone();
            form.apply_to_stored(&mut stored);
            (Some(before), stored)
        };
        if leads_elsewhere(before.as_ref(), &session) {
            self.check_loops(&self.loop_check_profiles(), &mut None, &session)?;
        }
        self.sessions.save(&session)?;
        Ok(session)
    }

    /// The profiles a save resolves connect through against, read as they are now.
    fn loop_check_profiles(&self) -> ParentProfiles {
        self.parent_profiles()
    }

    /// Refuses `session` when, saved, it would take part in a loop or an overlong chain of
    /// sessions connecting through each other, also through what they inherit. Only a session
    /// that then connects through another session can close one, so the others are not checked
    /// (the check needs every session file). The files are read into `snapshot` the first time a
    /// check needs them, so a caller that checks several sessions reads them once and records
    /// what it writes in the snapshot.
    fn check_loops(
        &self,
        parents: &ParentProfiles,
        snapshot: &mut Option<SessionSnapshot>,
        session: &Session,
    ) -> Result<(), EditorError> {
        let jumps = matches!(
            parents.set().resolve(session).connect_through(),
            Some((ProxyChoice::Via(ProxyRef::Session(_)), _))
        );
        if !jumps {
            return Ok(());
        }
        let snapshot = snapshot.get_or_insert_with(|| SessionSnapshot::read(&self.sessions));
        check_connect_through_in(parents.set(), snapshot, ConnectChange::Session(session))
            .map_err(EditorError::Loop)
    }

    /// Saves a bulk edit into every session of `form` as stored now. Every session is checked
    /// before any is written, so an invalid value writes nothing (`Err` holds the problems).
    /// Then each session that changed is written on its own (atomic, with a backup); a session
    /// that is gone, changed protocol, would connect through itself or failed to write is
    /// reported in the result's `failed`, and the others stay saved: nothing is rolled back.
    pub fn save_bulk(
        &self,
        form: &super::bulk::BulkForm,
    ) -> Result<super::bulk::BulkResult, Vec<super::bulk::BulkProblem>> {
        let mut result = super::bulk::BulkResult::default();
        let mut stored = Vec::new();
        for (id, kind) in form.targets() {
            match self.sessions.load(id) {
                Ok(loaded) if ProtocolKind::of(&loaded.value().protocol) == kind => {
                    stored.push(loaded.into_value());
                }
                Ok(_) => result.failed.push((id, EditorError::ProtocolChanged)),
                Err(err) => result.failed.push((id, err.into())),
            }
        }
        let edited = form.prepare_all(&stored, self)?;
        let mut parents = None;
        // Read when the first jumping session is checked, then kept in step with the writes.
        let mut snapshot = None;
        for (before, session) in stored.iter().zip(edited) {
            if session == *before {
                result.unchanged.push(session.id);
                continue;
            }
            let parents = parents.get_or_insert_with(|| self.loop_check_profiles());
            if let Some(field) = form.locked_change(parents.set(), before, &session) {
                result.failed.push((session.id, EditorError::Locked(field)));
                continue;
            }
            if leads_elsewhere(Some(before), &session)
                && let Err(error) = self.check_loops(parents, &mut snapshot, &session)
            {
                result.failed.push((session.id, error));
                continue;
            }
            match self.sessions.save(&session) {
                Ok(()) => {
                    if let Some(snapshot) = &mut snapshot {
                        snapshot.record(&session);
                    }
                    result.saved.push(session.id);
                }
                Err(err) => result.failed.push((session.id, err.into())),
            }
        }
        Ok(result)
    }
}

/// Whether `session` may connect through something other than what `before` (none for a new
/// session) did: its own connect-through unit or its protocol profile changed.
fn leads_elsewhere(before: Option<&Session>, session: &Session) -> bool {
    before.is_none_or(|before| {
        before.protocol.proxy_unit() != session.protocol.proxy_unit()
            || before.protocol_profile != session.protocol_profile
    })
}

/// The live store, for the checks a save repeats.
impl References for EditorStore {
    fn has_folder(&self, id: FolderId) -> bool {
        self.folders.load(id).is_ok()
    }

    fn has_session(&self, id: SessionId) -> bool {
        self.sessions.load(id).is_ok()
    }

    fn sibling_name_taken(&self, folder: Option<FolderId>, name: &str, except: SessionId) -> bool {
        let name = name.to_lowercase();
        let Ok(ids) = self.sessions.list() else {
            return false;
        };
        ids.into_iter().filter(|id| *id != except).any(|id| {
            self.sessions.load(id).is_ok_and(|loaded| {
                let session = loaded.value();
                session.folder == folder && session.name.to_lowercase() == name
            })
        })
    }
}

/// The name of the shell a local shell session starts on this computer. Detected once per
/// process: it probes the `PATH`, which the process does not change.
fn local_shell_label() -> String {
    static LABEL: OnceLock<String> = OnceLock::new();
    LABEL
        .get_or_init(|| transitus_local::ShellChoice::detect(&transitus_local::SystemEnv).label)
        .clone()
}

/// How long each step of a load took, for a debug line once the load is done.
pub(super) struct PhaseTimes {
    last: Instant,
    phases: Vec<(&'static str, Duration)>,
}

impl PhaseTimes {
    pub(super) fn start() -> Self {
        Self {
            last: Instant::now(),
            phases: Vec::new(),
        }
    }

    /// Ends step `phase`, which ran since the previous lap (or the start).
    pub(super) fn lap(&mut self, phase: &'static str) {
        let now = Instant::now();
        self.phases.push((phase, now - self.last));
        self.last = now;
    }
    /// Adds a step that took `took`, measured apart from the laps.
    pub(super) fn record(&mut self, phase: &'static str, took: Duration) {
        self.phases.push((phase, took));
    }

    /// Records the duration of a read made by [`Timed::run`] and hands over its result.
    fn take<T>(&mut self, timed: Timed<T>) -> T {
        self.record(timed.phase, timed.took);
        timed.value
    }
}

/// The result of a read together with how long the read took.
struct Timed<T> {
    value: T,
    phase: &'static str,
    took: Duration,
}

impl<T> Timed<T> {
    fn run(phase: &'static str, read: impl FnOnce() -> T) -> Self {
        let start = Instant::now();
        let value = read();
        Self {
            value,
            phase,
            took: start.elapsed(),
        }
    }

    /// Waits for a read on another thread; a panic there goes on panicking here.
    fn join(handle: std::thread::ScopedJoinHandle<'_, Self>) -> Self {
        handle
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    }
}

impl fmt::Display for PhaseTimes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (n, (phase, took)) in self.phases.iter().enumerate() {
            if n > 0 {
                f.write_str(", ")?;
            }
            write!(f, "{phase} {took:.1?}")?;
        }
        Ok(())
    }
}

/// The folders with their paths, sorted by name segments so a folder comes before its subtree.
fn folder_infos(folders: &HashMap<FolderId, Folder>) -> Vec<FolderInfo> {
    let mut keyed: Vec<(Vec<String>, FolderInfo)> = folders
        .values()
        .map(|folder| {
            let mut names = vec![folder.name.as_str()];
            let mut parent = folder.parent;
            // The bound stops a parent cycle in damaged data.
            for _ in 0..folders.len() {
                match parent.and_then(|id| folders.get(&id)) {
                    Some(above) => {
                        names.push(above.name.as_str());
                        parent = above.parent;
                    }
                    None => break,
                }
            }
            names.reverse();
            let key: Vec<String> = names.iter().map(|name| name.to_lowercase()).collect();
            let info = FolderInfo {
                id: folder.id,
                path: strings::folder_path(names),
            };
            (key, info)
        })
        .collect();
    keyed.sort_by(|(a_key, a), (b_key, b)| a_key.cmp(b_key).then(a.id.0.cmp(&b.id.0)));
    keyed.into_iter().map(|(_, info)| info).collect()
}

#[cfg(test)]
pub mod test_support;

#[cfg(test)]
mod tests;

#[cfg(test)]
mod sibling_name_tests;
