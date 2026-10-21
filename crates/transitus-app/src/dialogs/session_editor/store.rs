//! What the editor reads from and writes to storage, through 2-2's typed stores.
//!
//! [`EditorStore`] loads the folders, sessions and profiles the pickers offer and saves the
//! session. A save is a read-modify-write of the *stored* session (the form edits only the
//! fields it owns), and it re-checks the references the form points at against the store as it
//! is now, not as it was when the dialog opened: a jump host another process just deleted, or
//! one that now chains back to this session, is refused instead of saved.
//!
//! Nothing here reads a credential: a session holds only a `CredentialRef`, and the vault is
//! asked for its entries' ids and labels by the caller.

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

use transitus_core::model::{
    ColorProfile, ColorProfileId, Folder, FolderId, FtpProtocolProfile, HighlightProfile,
    HighlightProfileId, InlineAlgorithms, KeepaliveProfile, KeepaliveProfileId, ProfileProtocol,
    ProtocolProfileId, ProxyRef, RdpProtocolProfile, ScpProtocolProfile, SerialProtocolProfile,
    Session, SessionId, SftpProtocolProfile, SshConfigProfile, SshConfigProfileId,
    SshProtocolProfile, TabTitle, TelnetProtocolProfile, VncProtocolProfile,
};
use transitus_core::profiles::protocol::ProtocolKind as ProfileKindOf;
use transitus_core::profiles::{LegacyTier, PolicyBaseline, ProtocolProfileSet};
use transitus_core::settings::TerminalInputSettings;
use transitus_core::storage::{LoadError, StoreError, TypedStore};
use transitus_ssh::profile::AlgorithmProfile;

use super::form::{FormError, SessionForm};
use super::inherit::ParentProfiles;
use super::profiles::{DefaultIds, ProfileInfo};
use super::protocol_tabs::ProtocolKind;
use super::ssh_algorithms::AlgorithmsForm;
use super::ssh_smartcard::KeyListing;
use crate::dialogs::profile_editors::defaults::FileDefaults;
use crate::dialogs::profile_editors::kind::{ProfileKind, ProfileStore};
use crate::panels::session_tree::host_of;
use crate::session_lock::CredentialName;
use crate::strings;

/// Rotating backups kept per entity, the same as the other 2-2 stores.
const MAX_BACKUPS: usize = 5;

/// A folder as the folder picker shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FolderInfo {
    pub id: FolderId,
    /// The path from the root, for example `/Lab/Core`.
    pub path: String,
}

/// A saved session as the jump host picker needs it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionInfo {
    pub id: SessionId,
    pub name: String,
    pub host: String,
    /// The session this one jumps through, if it uses a session as its proxy.
    pub jump: Option<SessionId>,
    pub folder: Option<FolderId>,
}

impl SessionInfo {
    pub fn of(session: &Session) -> Self {
        Self {
            id: session.id,
            name: session.name.clone(),
            host: host_of(session).to_owned(),
            jump: jump_target(session),
            folder: session.folder,
        }
    }

    /// Whether the name or host contains `needle`, which the caller has lower-cased.
    pub fn matches(&self, needle: &str) -> bool {
        self.name.to_lowercase().contains(needle) || self.host.to_lowercase().contains(needle)
    }
}

/// Where a session's jump host, if it has one, points.
fn jump_target(session: &Session) -> Option<SessionId> {
    match session.protocol.proxy() {
        Some(ProxyRef::Session(id)) => Some(*id),
        Some(ProxyRef::Http { .. } | ProxyRef::Socks { .. }) | None => None,
    }
}

/// What the form's references are checked against: the store, or a snapshot of it.
pub trait References {
    fn has_folder(&self, id: FolderId) -> bool;
    fn has_session(&self, id: SessionId) -> bool;
    /// The session `id` jumps through, if it exists and has one.
    fn jump_of(&self, id: SessionId) -> Option<SessionId>;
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

/// Whether choosing `jump` as the jump host of `start` would make a loop: `start` reachable
/// from `jump` by following jump hosts, or a loop among the other sessions that the chain
/// would run into.
pub fn jump_loops(start: SessionId, jump: SessionId, refs: &dyn References) -> bool {
    let mut seen = Vec::new();
    let mut current = jump;
    loop {
        if current == start || seen.contains(&current) {
            return true;
        }
        seen.push(current);
        match refs.jump_of(current) {
            Some(next) => current = next,
            None => return false,
        }
    }
}

/// A protocol profile as the protocol profile picker needs it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtocolProfileInfo {
    pub protocol: ProfileProtocol,
    pub profile: ProfileInfo<ProtocolProfileId>,
}

/// Everything the dialog's pickers offer, read once when the dialog opens.
#[derive(Clone, Default)]
pub struct EditorContext {
    pub folders: Vec<FolderInfo>,
    pub sessions: Vec<SessionInfo>,
    /// Every protocol profile of every protocol, built-ins included.
    pub protocol_profiles: Vec<ProtocolProfileInfo>,
    /// The protocol profiles a session inherits from, resolved with the legacy defaults.
    pub parents: ParentProfiles,
    pub ssh_profiles: Vec<ProfileInfo<SshConfigProfileId>>,
    /// The algorithm set of each readable SSH profile, which a session's custom set starts from.
    pub ssh_algorithms: Vec<(SshConfigProfileId, InlineAlgorithms)>,
    pub color_profiles: Vec<ProfileInfo<ColorProfileId>>,
    pub highlight_profiles: Vec<ProfileInfo<HighlightProfileId>>,
    pub keepalive_profiles: Vec<ProfileInfo<KeepaliveProfileId>>,
    /// The default profile of each type, which the "Use default" entries name.
    pub defaults: DefaultIds,
    /// The vault's credentials (with their labels while the vault is unlocked), set by the
    /// caller; the vault is not read from here.
    pub credentials: Vec<CredentialName>,
    /// The local smart card readers an RDP session may redirect (7-11), listed at open.
    pub smartcard_readers: Vec<String>,
    /// The smart card keys an SSH session may sign in with, read when the user asks.
    pub smartcard_keys: KeyListing,
    /// The local monitors an RDP session may use, listed when the dialog opens.
    pub monitors: Vec<transitus_display::Monitor>,
    /// The app-wide tab text choice, set by the caller.
    pub app_tab_title: TabTitle,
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

    /// The set a session's custom algorithms start from: the selected SSH profile's, else the
    /// default profile's, else the built-in Modern set.
    pub fn start_algorithms(&self, selected: Option<SshConfigProfileId>) -> InlineAlgorithms {
        selected
            .or(self.defaults.ssh_config)
            .and_then(|id| self.ssh_algorithms.iter().find(|(known, _)| *known == id))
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

    fn jump_of(&self, id: SessionId) -> Option<SessionId> {
        self.sessions
            .iter()
            .find(|session| session.id == id)
            .and_then(|session| session.jump)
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
            other @ LoadError::CorruptNoBackup { .. } => Self::Failed(other.to_string()),
        }
    }
}

/// The folder, session and SSH profile stores under one data directory.
pub struct EditorStore {
    data_root: PathBuf,
    folders: TypedStore<Folder>,
    sessions: TypedStore<Session>,
    ssh_profiles: TypedStore<SshConfigProfile>,
    /// The app-wide tab text choice, which a session without one inherits.
    app_tab_title: TabTitle,
}

impl EditorStore {
    /// Opens (creating if needed) the stores under `data_root`.
    pub fn open(data_root: &Path) -> io::Result<Self> {
        Ok(Self {
            data_root: data_root.to_owned(),
            folders: TypedStore::open(data_root, MAX_BACKUPS)?,
            sessions: TypedStore::open(data_root, MAX_BACKUPS)?,
            ssh_profiles: TypedStore::open(data_root, MAX_BACKUPS)?,
            app_tab_title: TabTitle::default(),
        })
    }

    /// Resolves what sessions inherit with `tab_title` as the app-wide tab text choice.
    pub fn with_app_tab_title(mut self, tab_title: TabTitle) -> Self {
        self.app_tab_title = tab_title;
        self
    }

    /// The protocol profiles, their defaults and the values that predate them, as a session
    /// inherits them.
    fn parent_profiles(&self, defaults: &DefaultIds) -> ParentProfiles {
        let legacy = LegacyTier {
            color: defaults.color,
            highlight: defaults.highlight,
            keepalive: defaults.keepalive,
            ssh_config: defaults.ssh_config,
            terminal_input: TerminalInputSettings::default(),
            tab_title: self.app_tab_title.clone(),
            remote_action_bar: true,
            session_logging_default: false,
        };
        ParentProfiles::new(ProtocolProfileSet::load(
            &self.data_root,
            &PolicyBaseline::default(),
            Some(&legacy),
        ))
    }

    /// The readable protocol profiles of every protocol.
    fn protocol_profile_infos(&self) -> io::Result<Vec<ProtocolProfileInfo>> {
        let mut infos = Vec::new();
        self.collect_protocol_profiles::<SshProtocolProfile>(&mut infos)?;
        self.collect_protocol_profiles::<SftpProtocolProfile>(&mut infos)?;
        self.collect_protocol_profiles::<ScpProtocolProfile>(&mut infos)?;
        self.collect_protocol_profiles::<TelnetProtocolProfile>(&mut infos)?;
        self.collect_protocol_profiles::<SerialProtocolProfile>(&mut infos)?;
        self.collect_protocol_profiles::<RdpProtocolProfile>(&mut infos)?;
        self.collect_protocol_profiles::<VncProtocolProfile>(&mut infos)?;
        self.collect_protocol_profiles::<FtpProtocolProfile>(&mut infos)?;
        Ok(infos)
    }

    fn collect_protocol_profiles<P: ProfileKindOf>(
        &self,
        infos: &mut Vec<ProtocolProfileInfo>,
    ) -> io::Result<()> {
        infos.extend(
            self.profile_infos::<P>()?
                .into_iter()
                .map(|profile| ProtocolProfileInfo {
                    protocol: P::PROTOCOL,
                    profile,
                }),
        );
        Ok(())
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
        let session = match edit {
            Some(id) => Some(self.sessions.load(id)?.into_value()),
            None => None,
        };
        let mut folders: HashMap<FolderId, Folder> = HashMap::new();
        for id in self.folders.list()? {
            match self.folders.load(id) {
                Ok(loaded) => {
                    folders.insert(id, loaded.into_value());
                }
                Err(err) => tracing::warn!(error = %err, "a folder file could not be read"),
            }
        }
        let mut sessions = match index {
            Some(index) => index,
            None => self.read_session_infos()?,
        };
        sessions.sort_by_cached_key(|info| info.name.to_lowercase());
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
                    });
                }
                Err(err) => tracing::warn!(error = %err, "an SSH profile file could not be read"),
            }
        }
        ssh_profiles.sort_by_cached_key(|info| info.name.to_lowercase());
        let defaults = match FileDefaults::open(&self.data_root) {
            Ok(defaults) => DefaultIds::read(&defaults),
            Err(err) => {
                tracing::warn!(error = %err, "the default profiles could not be read");
                DefaultIds::default()
            }
        };

        Ok(EditorData {
            context: EditorContext {
                folders: folder_infos(&folders),
                sessions,
                protocol_profiles: self.protocol_profile_infos()?,
                parents: self.parent_profiles(&defaults),
                ssh_profiles,
                ssh_algorithms,
                color_profiles: self.profile_infos::<ColorProfile>()?,
                highlight_profiles: self.profile_infos::<HighlightProfile>()?,
                keepalive_profiles: self.profile_infos::<KeepaliveProfile>()?,
                defaults,
                credentials: Vec::new(),
                smartcard_readers: transitus_rdp::SmartCardShare::local_readers(),
                smartcard_keys: KeyListing::default(),
                monitors: Vec::new(),
                app_tab_title: TabTitle::default(),
            },
            session,
        })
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
            })
            .collect())
    }

    /// Saves the form: a new session is created, an existing one is updated in place. Returns
    /// what was written.
    pub fn save(&self, form: &SessionForm) -> Result<Session, EditorError> {
        if let Some(error) = form.validate(self).into_iter().next() {
            return Err(EditorError::Invalid(error));
        }
        let session = if form.is_new() {
            form.new_session_record()
        } else {
            let mut stored = self.sessions.load(form.id())?.into_value();
            if ProtocolKind::of(&stored.protocol) != form.kind() {
                return Err(EditorError::ProtocolChanged);
            }
            form.apply_to(&mut stored);
            stored
        };
        self.sessions.save(&session)?;
        Ok(session)
    }

    /// Saves a bulk edit into every session of `form` as stored now. Every session is checked
    /// before any is written, so an invalid value writes nothing (`Err` holds the problems).
    /// Then each session that changed is written on its own (atomic, with a backup); a session
    /// that is gone, changed protocol or failed to write is reported in the result's `failed`,
    /// and the others stay saved: nothing is rolled back.
    pub fn save_bulk(
        &self,
        form: &super::bulk::BulkForm,
    ) -> Result<super::bulk::BulkResult, Vec<FormError>> {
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
        for (before, session) in stored.iter().zip(edited) {
            if session == *before {
                result.unchanged.push(session.id);
            } else {
                match self.sessions.save(&session) {
                    Ok(()) => result.saved.push(session.id),
                    Err(err) => result.failed.push((session.id, err.into())),
                }
            }
        }
        Ok(result)
    }
}

/// The live store, for the checks a save repeats.
impl References for EditorStore {
    fn has_folder(&self, id: FolderId) -> bool {
        self.folders.load(id).is_ok()
    }

    fn has_session(&self, id: SessionId) -> bool {
        self.sessions.load(id).is_ok()
    }

    fn jump_of(&self, id: SessionId) -> Option<SessionId> {
        self.sessions
            .load(id)
            .ok()
            .and_then(|loaded| jump_target(loaded.value()))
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
pub mod test_support {
    use transitus_core::model::{
        ProtocolConfig, SshAuthMethod, SshSessionConfig, TerminalSettings,
    };

    use super::*;

    pub fn folder(name: &str, parent: Option<FolderId>) -> Folder {
        Folder {
            id: FolderId::random(),
            name: name.to_owned(),
            parent,
            schema_version: Folder::SCHEMA_VERSION,
            order: None,
        }
    }

    pub fn ssh_session(name: &str, folder: FolderId, host: &str) -> Session {
        Session {
            id: SessionId::random(),
            name: name.to_owned(),
            folder: Some(folder),
            tags: vec!["keep".to_owned()],
            protocol: ProtocolConfig::Ssh(SshSessionConfig {
                host: host.to_owned(),
                port: Some(22),
                auth_method: Some(SshAuthMethod::Agent),
                algorithm_profile: None,
                credential: None,
                proxy: None,
                transfer_mode: Some(transitus_core::model::TransferMode::default()),
                ..Default::default()
            }),
            schema_version: Session::SCHEMA_VERSION,
            description: String::new(),
            notes: String::new(),
            protocol_profile: None,
            terminal: TerminalSettings::default(),
            order: None,
        }
    }

    /// A store in a fresh temp dir, with `folders` and `sessions` saved.
    pub fn store_with(
        folders: &[Folder],
        sessions: &[Session],
    ) -> (tempfile::TempDir, EditorStore) {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = EditorStore::open(dir.path()).expect("open");
        for folder in folders {
            store.folders.save(folder).expect("save folder");
        }
        for session in sessions {
            store.sessions.save(session).expect("save session");
        }
        (dir, store)
    }

    pub fn save_session(store: &EditorStore, session: &Session) {
        store.sessions.save(session).expect("save");
    }

    pub fn delete_session(store: &EditorStore, id: SessionId) {
        store.sessions.delete(id).expect("delete");
    }

    pub fn save_ssh_profile(store: &EditorStore, profile: &SshConfigProfile) {
        store.ssh_profiles.save(profile).expect("save profile");
    }
}

#[cfg(test)]
mod tests {
    use transitus_core::model::{InlineCompression, SshConfigProfile};

    use super::test_support::*;
    use super::*;

    #[test]
    fn folder_paths_run_from_the_root_down_and_sort() {
        let lab = folder("Lab", None);
        let core = folder("Core", Some(lab.id));
        let cloud = folder("Cloud", None);
        let (_dir, store) = store_with(&[lab.clone(), core.clone(), cloud.clone()], &[]);

        let data = store.load_data(None, None).expect("load");

        let paths: Vec<&str> = data
            .context
            .folders
            .iter()
            .map(|f| f.path.as_str())
            .collect();
        assert_eq!(paths, ["/Cloud", "/Lab", "/Lab/Core"]);
    }

    #[test]
    fn a_subtree_stays_directly_after_its_parent() {
        let lab = folder("Lab", None);
        let core = folder("Core", Some(lab.id));
        let lab2 = folder("Lab 2", None);
        let cloud = folder("Cloud", None);
        let (_dir, store) = store_with(&[lab, core, lab2, cloud], &[]);

        let data = store.load_data(None, None).expect("load");

        let paths: Vec<&str> = data
            .context
            .folders
            .iter()
            .map(|f| f.path.as_str())
            .collect();
        assert_eq!(paths, ["/Cloud", "/Lab", "/Lab/Core", "/Lab 2"]);
    }

    #[test]
    fn folder_sort_ignores_case_in_names() {
        let lab = folder("lab", None);
        let core = folder("Core", Some(lab.id));
        let zed = folder("Zed", None);
        let mid = folder("Mid", None);
        let (_dir, store) = store_with(&[zed, core, mid, lab], &[]);

        let data = store.load_data(None, None).expect("load");

        let paths: Vec<&str> = data
            .context
            .folders
            .iter()
            .map(|f| f.path.as_str())
            .collect();
        assert_eq!(paths, ["/lab", "/lab/Core", "/Mid", "/Zed"]);
    }

    #[test]
    fn a_parent_cycle_in_damaged_folders_does_not_hang() {
        let mut a = folder("A", None);
        let b = folder("B", Some(a.id));
        a.parent = Some(b.id);
        let (_dir, store) = store_with(&[a, b], &[]);

        let data = store.load_data(None, None).expect("load");

        assert_eq!(data.context.folders.len(), 2);
    }

    #[test]
    fn loading_an_edit_returns_the_stored_session_and_a_gone_one_is_reported() {
        let lab = folder("Lab", None);
        let sw = ssh_session("sw", lab.id, "10.0.0.1");
        let (_dir, store) = store_with(&[lab], std::slice::from_ref(&sw));

        let data = store.load_data(Some(sw.id), None).expect("load");
        assert_eq!(data.session, Some(sw));

        let gone = store.load_data(Some(SessionId::random()), None);
        assert!(matches!(gone, Err(EditorError::Gone)));
    }

    #[test]
    fn the_pickers_list_sessions_with_their_jump_and_profiles_by_name() {
        let lab = folder("Lab", None);
        let bastion = ssh_session("bastion", lab.id, "b.example");
        let mut inner = ssh_session("inner", lab.id, "10.0.0.5");
        if let transitus_core::model::ProtocolConfig::Ssh(c) = &mut inner.protocol {
            c.proxy = Some(ProxyRef::Session(bastion.id).into());
        }
        let (_dir, store) = store_with(&[lab], &[bastion.clone(), inner.clone()]);
        let profile = SshConfigProfile {
            id: SshConfigProfileId::random(),
            name: "Modern".to_owned(),
            kex: Vec::new(),
            host_key_algorithms: Vec::new(),
            ciphers: Vec::new(),
            macs: Vec::new(),
            compression: SshConfigProfile::compression_for(false),
            allow_legacy: false,
            schema_version: SshConfigProfile::SCHEMA_VERSION,
        };
        save_ssh_profile(&store, &profile);

        let context = store.load_data(None, None).expect("load").context;

        let names: Vec<&str> = context.sessions.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ["bastion", "inner"]);
        assert_eq!(context.sessions[1].jump, Some(bastion.id));
        assert_eq!(context.sessions[1].host, "10.0.0.5");
        assert_eq!(context.ssh_profiles.len(), 1);
        assert_eq!(context.ssh_profiles[0].name, "Modern");
    }

    fn info(name: &str, host: &str, jump: Option<SessionId>) -> SessionInfo {
        SessionInfo {
            id: SessionId::random(),
            name: name.to_owned(),
            host: host.to_owned(),
            jump,
            folder: None,
        }
    }

    #[test]
    fn an_index_replaces_reading_the_session_files() {
        let lab = folder("Lab", None);
        let on_disk = ssh_session("only-on-disk", lab.id, "disk.example");
        let (_dir, store) = store_with(&[lab], std::slice::from_ref(&on_disk));
        let (zulu, alpha) = (
            info("Zulu", "z.example", None),
            info("alpha", "a.example", None),
        );

        let context = store
            .load_data(None, Some(vec![zulu.clone(), alpha.clone()]))
            .expect("load")
            .context;

        assert_eq!(context.sessions, [alpha, zulu], "the index, sorted by name");
        assert!(!context.has_session(on_disk.id), "no session file was read");
    }

    #[test]
    fn an_index_still_reads_the_edited_session_and_the_other_pickers_from_the_store() {
        let lab = folder("Lab", None);
        let sw = ssh_session("sw", lab.id, "10.0.0.1");
        let (_dir, store) = store_with(std::slice::from_ref(&lab), std::slice::from_ref(&sw));

        let data = store
            .load_data(Some(sw.id), Some(Vec::new()))
            .expect("load");

        assert_eq!(data.session, Some(sw));
        assert!(data.context.sessions.is_empty());
        assert_eq!(data.context.folders.len(), 1);
    }

    #[test]
    fn without_an_index_every_session_file_is_read() {
        let lab = folder("Lab", None);
        let sessions: Vec<Session> = (0..5)
            .map(|n| ssh_session(&format!("sw{n}"), lab.id, "h"))
            .collect();
        let (_dir, store) = store_with(std::slice::from_ref(&lab), &sessions);

        let context = store.load_data(None, None).expect("load").context;

        assert_eq!(context.sessions.len(), 5);
        assert!(sessions.iter().all(|s| context.has_session(s.id)));
    }

    #[test]
    fn jump_loops_are_found_through_the_index() {
        let (a, b, c) = (
            info("a", "a", None),
            info("b", "b", None),
            info("c", "c", None),
        );
        // c jumps through b, b through a: choosing c as a's jump host closes the circle.
        let (b, c) = (
            SessionInfo {
                jump: Some(a.id),
                ..b
            },
            SessionInfo {
                jump: Some(b.id),
                ..c
            },
        );
        let (_dir, store) = store_with(&[], &[]);
        let context = store
            .load_data(None, Some(vec![a.clone(), b.clone(), c.clone()]))
            .expect("load")
            .context;

        assert!(jump_loops(a.id, c.id, &context), "through c and b");
        assert!(jump_loops(a.id, b.id, &context), "through b");
        assert!(!jump_loops(c.id, a.id, &context), "a ends the chain");
        assert_eq!(context.jump_of(c.id), Some(b.id));
    }

    #[test]
    fn a_save_checks_the_jump_host_against_the_store_not_the_index() {
        use super::super::form::{Edit, FieldPolicy};
        use super::super::general::JumpDraft;

        let lab = folder("Lab", None);
        let sw = ssh_session("sw", lab.id, "10.0.0.1");
        let (_dir, store) = store_with(std::slice::from_ref(&lab), std::slice::from_ref(&sw));
        let stale = info("removed since", "gone.example", None);
        let mut form = SessionForm::from_session(&sw, FieldPolicy::default());
        form.edit(Edit::Jump(JumpDraft::Session(stale.id)))
            .expect("jump");
        let context = store
            .load_data(None, Some(vec![stale]))
            .expect("load")
            .context;
        assert!(
            form.validate(&context).is_empty(),
            "the index still lists it"
        );

        assert!(matches!(
            store.save(&form),
            Err(EditorError::Invalid(FormError {
                kind: crate::dialogs::session_editor::ErrorKind::JumpMissing,
                ..
            }))
        ));
    }

    #[test]
    fn a_custom_set_starts_from_the_selected_then_the_default_profile_then_modern() {
        use crate::dialogs::profile_editors::defaults::DefaultProfiles;

        let (dir, store) = store_with(&[], &[]);
        let profile = |name: &str, cipher: &str, compression: bool| SshConfigProfile {
            ciphers: vec![cipher.to_owned()],
            compression: SshConfigProfile::compression_for(compression),
            ..SshConfigProfile::blank(name.to_owned())
        };
        let (chosen, default) = (
            profile("Chosen", "aes256-gcm@openssh.com", true),
            profile("Default", "aes128-ctr", false),
        );
        save_ssh_profile(&store, &chosen);
        save_ssh_profile(&store, &default);
        let none = store.load_data(None, None).expect("load").context;
        let modern = AlgorithmsForm::preset(&AlgorithmProfile::modern().to_core());
        assert_eq!(none.start_algorithms(None), modern);
        assert_eq!(
            none.start_algorithms(Some(SshConfigProfileId::random())),
            modern
        );

        FileDefaults::open(dir.path())
            .expect("defaults")
            .set_default::<SshConfigProfile>(Some(default.id))
            .expect("set");
        let context = store.load_data(None, None).expect("load").context;

        let started = context.start_algorithms(Some(chosen.id));
        assert_eq!(started.ciphers, ["aes256-gcm@openssh.com"]);
        assert_eq!(started.compression, InlineCompression::Both);
        let started = context.start_algorithms(None);
        assert_eq!(started.ciphers, ["aes128-ctr"]);
        assert_eq!(started.compression, InlineCompression::None);
    }

    #[test]
    fn the_terminal_profiles_and_the_saved_defaults_reach_the_context() {
        use crate::dialogs::profile_editors::defaults::DefaultProfiles;

        let (dir, store) = store_with(&[], &[]);
        let color = ColorProfile::blank("Solarized".to_owned());
        ProfileStore::<ColorProfile>::open(dir.path())
            .expect("open")
            .save(&color)
            .expect("save");
        let keepalive = KeepaliveProfile::blank("Quiet".to_owned());
        ProfileStore::<KeepaliveProfile>::open(dir.path())
            .expect("open")
            .save(&keepalive)
            .expect("save");
        let mut defaults = FileDefaults::open(dir.path()).expect("defaults");
        defaults
            .set_default::<ColorProfile>(Some(color.id))
            .expect("set");

        let context = store.load_data(None, None).expect("load").context;

        assert_eq!(context.color_profiles.len(), 1);
        assert_eq!(context.color_profiles[0].name, "Solarized");
        assert_eq!(
            context.highlight_profiles.len(),
            HighlightProfile::builtins().len(),
            "only the built-ins"
        );
        assert_eq!(context.keepalive_profiles[0].id, keepalive.id);
        assert_eq!(context.defaults.color, Some(color.id));
        assert_eq!(context.defaults.keepalive, None);
    }

    struct Chain(Vec<(SessionId, SessionId)>);

    impl References for Chain {
        fn has_folder(&self, _: FolderId) -> bool {
            true
        }
        fn has_session(&self, _: SessionId) -> bool {
            true
        }
        fn jump_of(&self, id: SessionId) -> Option<SessionId> {
            self.0
                .iter()
                .find(|(from, _)| *from == id)
                .map(|(_, to)| *to)
        }
    }

    #[test]
    fn a_jump_chain_that_returns_to_the_start_is_a_loop() {
        let (a, b, c) = (
            SessionId::random(),
            SessionId::random(),
            SessionId::random(),
        );
        // b jumps through c, c jumps through a: choosing b as a's jump closes the circle.
        let refs = Chain(vec![(b, c), (c, a)]);

        assert!(jump_loops(a, a, &refs), "itself");
        assert!(jump_loops(a, b, &refs), "through b and c");
        assert!(jump_loops(a, c, &refs), "through c");
    }

    #[test]
    fn a_chain_that_ends_is_not_a_loop() {
        let (a, b, c) = (
            SessionId::random(),
            SessionId::random(),
            SessionId::random(),
        );
        let refs = Chain(vec![(b, c)]);

        assert!(!jump_loops(a, b, &refs));
        assert!(!jump_loops(a, c, &refs));
    }

    #[test]
    fn a_loop_among_other_sessions_is_refused_too() {
        let (a, b, c) = (
            SessionId::random(),
            SessionId::random(),
            SessionId::random(),
        );
        let refs = Chain(vec![(b, c), (c, b)]);

        assert!(jump_loops(a, b, &refs));
    }

    #[test]
    fn saving_an_unrelated_edit_keeps_the_terminal_settings_order_and_ssh_options() {
        use super::super::form::{Edit, FieldPolicy};
        use transitus_core::model::{
            ColorProfileId, ProfileChoice, ProtocolConfig, SessionLogging, TerminalSettings,
        };

        let lab = folder("Lab", None);
        let mut sw = ssh_session("sw", lab.id, "10.0.0.1");
        sw.order = Some(3);
        sw.terminal = TerminalSettings {
            color_profile: Some(ProfileChoice::Use(ColorProfileId::random())),
            logging: SessionLogging::On,
            ..TerminalSettings::default()
        };
        if let ProtocolConfig::Ssh(config) = &mut sw.protocol {
            config.options.agent_forwarding = Some(true);
        }
        let (_dir, store) = store_with(std::slice::from_ref(&lab), std::slice::from_ref(&sw));
        let mut form = SessionForm::from_session(&sw, FieldPolicy::default());
        form.edit(Edit::Name("renamed".to_owned())).expect("name");

        let saved = store.save(&form).expect("save");

        let stored = store.sessions.load(sw.id).expect("load").into_value();
        assert_eq!(stored, saved);
        assert_eq!(stored.name, "renamed");
        assert_eq!(stored.terminal, sw.terminal);
        assert_eq!(stored.order, Some(3));
        assert_eq!(stored.protocol, sw.protocol);
    }

    #[test]
    fn a_template_is_saved_and_a_bad_one_is_refused_without_touching_the_file() {
        use super::super::form::{Edit, ErrorKind, FieldPolicy};
        use super::super::tab_title::TabTitleEdit;
        use transitus_core::model::TabTitleMode;
        use transitus_core::tab_title::TemplateProblem;

        let lab = folder("Lab", None);
        let sw = ssh_session("sw", lab.id, "10.0.0.1");
        let (_dir, store) = store_with(std::slice::from_ref(&lab), std::slice::from_ref(&sw));
        let mut form = SessionForm::from_session(&sw, FieldPolicy::default());
        form.edit(Edit::TabTitle(TabTitleEdit::Mode(TabTitleMode::Template)))
            .expect("mode");
        form.edit(Edit::TabTitle(TabTitleEdit::Template(
            "{prompt:Password}".to_owned(),
        )))
        .expect("template");

        let refused = store.save(&form);

        assert!(matches!(
            refused,
            Err(EditorError::Invalid(FormError {
                kind: ErrorKind::TabTitleTemplate(TemplateProblem::Unknown),
                ..
            }))
        ));
        assert_eq!(store.sessions.load(sw.id).expect("load").into_value(), sw);

        form.edit(Edit::TabTitle(TabTitleEdit::Template(
            "{user}@{host}:{port}".to_owned(),
        )))
        .expect("template");
        let saved = store.save(&form).expect("a valid template saves");

        let stored = store.sessions.load(sw.id).expect("load").into_value();
        assert_eq!(stored, saved);
        assert_eq!(stored.terminal.tab_title.mode, TabTitleMode::Template);
        assert_eq!(stored.terminal.tab_title.template, "{user}@{host}:{port}");
    }

    #[test]
    fn saving_an_edit_of_a_removed_session_reports_it_gone() {
        use super::super::form::FieldPolicy;
        let lab = folder("Lab", None);
        let sw = ssh_session("sw", lab.id, "10.0.0.1");
        let (_dir, store) = store_with(std::slice::from_ref(&lab), std::slice::from_ref(&sw));
        let data = store.load_data(Some(sw.id), None).expect("load");
        let session = data.session.clone().expect("session");
        let form = SessionForm::from_session(&session, FieldPolicy::default());
        delete_session(&store, sw.id);

        assert!(matches!(store.save(&form), Err(EditorError::Gone)));
    }
}

#[cfg(test)]
mod sibling_name_tests {
    use super::super::form::{Edit, ErrorKind, FieldId, FieldPolicy};
    use super::test_support::*;
    use super::*;

    fn invalid(result: Result<Session, EditorError>) -> FormError {
        match result {
            Err(EditorError::Invalid(error)) => error,
            other => panic!("expected a refused save, got {other:?}"),
        }
    }

    fn two_folders() -> (Folder, Folder, Session, Session) {
        let (lab, core) = (folder("Lab", None), folder("Core", None));
        let mine = ssh_session("sw", lab.id, "10.0.0.1");
        let theirs = ssh_session("web", core.id, "10.0.0.2");
        (lab, core, mine, theirs)
    }

    #[test]
    fn moving_a_session_into_a_folder_with_its_name_is_refused_and_writes_nothing() {
        let (lab, core, mine, theirs) = two_folders();
        let mut mine = mine;
        mine.name = "web".to_owned();
        let (_dir, store) = store_with(&[lab, core.clone()], &[mine.clone(), theirs]);
        let mut form = SessionForm::from_session(&mine, FieldPolicy::default());
        form.edit(Edit::Folder(Some(core.id))).expect("folder");

        let error = invalid(store.save(&form));

        assert_eq!(error, FormError::new(FieldId::Folder, ErrorKind::NameTaken));
        assert_eq!(
            store.sessions.load(mine.id).expect("load").into_value(),
            mine
        );
    }

    #[test]
    fn renaming_to_a_taken_name_is_refused_and_a_free_name_saves() {
        let (lab, _core, mine, _theirs) = two_folders();
        let taken = ssh_session("web", lab.id, "10.0.0.3");
        let (_dir, store) = store_with(&[lab], &[mine.clone(), taken]);
        let mut form = SessionForm::from_session(&mine, FieldPolicy::default());
        form.edit(Edit::Name("web".to_owned())).expect("name");

        let error = invalid(store.save(&form));

        assert_eq!(error, FormError::new(FieldId::Name, ErrorKind::NameTaken));
        assert_eq!(
            store.sessions.load(mine.id).expect("load").into_value(),
            mine
        );

        form.edit(Edit::Name("db".to_owned())).expect("name");
        assert_eq!(store.save(&form).expect("a free name saves").name, "db");
    }

    #[test]
    fn names_are_compared_ignoring_case() {
        let (lab, _core, mine, _theirs) = two_folders();
        let taken = ssh_session("Web", lab.id, "10.0.0.3");
        let (_dir, store) = store_with(&[lab], &[mine.clone(), taken]);
        let mut form = SessionForm::from_session(&mine, FieldPolicy::default());
        form.edit(Edit::Name(" web ".to_owned())).expect("name");

        let error = invalid(store.save(&form));

        assert_eq!(error, FormError::new(FieldId::Name, ErrorKind::NameTaken));
    }

    #[test]
    fn a_session_sharing_a_name_stays_editable_while_its_name_and_folder_are_unchanged() {
        let lab = folder("Lab", None);
        let first = ssh_session("dup", lab.id, "10.0.0.1");
        let second = ssh_session("dup", lab.id, "10.0.0.2");
        let (_dir, store) = store_with(&[lab], &[first.clone(), second]);
        let mut form = SessionForm::from_session(&first, FieldPolicy::default());
        form.edit(Edit::Description("rack 4".to_owned()))
            .expect("description");

        let saved = store.save(&form).expect("unrelated edit saves");

        assert_eq!(saved.description, "rack 4");
    }

    #[test]
    fn a_new_session_with_a_taken_name_is_refused() {
        let lab = folder("Lab", None);
        let existing = ssh_session("sw", lab.id, "10.0.0.1");
        let (_dir, store) = store_with(std::slice::from_ref(&lab), &[existing]);
        let mut form = SessionForm::new_session(Some(lab.id), FieldPolicy::default());
        form.edit(Edit::Name("SW".to_owned())).expect("name");
        form.edit(Edit::Host("10.0.0.9".to_owned())).expect("host");

        let error = invalid(store.save(&form));

        assert_eq!(error, FormError::new(FieldId::Name, ErrorKind::NameTaken));
    }

    #[test]
    fn the_dialog_snapshot_sees_the_collision_too() {
        let (lab, core, mine, theirs) = two_folders();
        let mut mine = mine;
        mine.name = "web".to_owned();
        let (_dir, store) = store_with(&[lab, core.clone()], &[mine.clone(), theirs]);
        let context = store.load_data(None, None).expect("load").context;
        let mut form = SessionForm::from_session(&mine, FieldPolicy::default());
        assert_eq!(form.validate(&context), []);
        form.edit(Edit::Folder(Some(core.id))).expect("folder");

        assert_eq!(
            form.validate(&context),
            [FormError::new(FieldId::Folder, ErrorKind::NameTaken)]
        );
    }
}
