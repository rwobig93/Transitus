use std::collections::HashMap;
use std::path::{Path, PathBuf};

use transitus_core::model::{
    self as domain, ButtonBar, ColorProfile, FolderId, HighlightProfile, KeepaliveProfile,
    ProtocolConfig, SessionId, SshConfigProfile, TerminalSettings,
};
use transitus_core::profiles::{
    ConnectChange, PolicyBaseline, ProfileKind as CoreProfileKind, ProfileLayer,
    ProtocolProfileSet, check_connect_through,
};
use transitus_core::storage::{LoadError, StoredEntity, TypedStore};
use uuid::Uuid;

use super::error::ApiError;
use super::events::Events;
use super::model::{ButtonBarSummary, Event, Folder, ProfileKind, ProfileSummary, Session};
use super::policy::SessionPolicy;
use super::request::CreateSessionRequest;
use super::validators::ProfileValidators;

mod profiles;

/// Rotating backups kept per entity, the same as the GUI's stores.
const MAX_BACKUPS: usize = 5;

/// The storage-backed half of the API: reads and writes the same 2-2 stores the GUI's session
/// tree uses (one file per entity, atomic writes, backups, cross-process lock), so there is no
/// state of its own and the GUI's store watcher picks every change up. Each write publishes an
/// [`Event`].
pub struct ApiStore {
    root: PathBuf,
    sessions: TypedStore<domain::Session>,
    folders: TypedStore<domain::Folder>,
    policy: SessionPolicy,
    validators: ProfileValidators,
    events: Events,
}

impl ApiStore {
    /// The store with the profile checks of `transitus-core` only; see
    /// [`with_profile_validators`](Self::with_profile_validators).
    pub fn open(data_root: &Path, policy: SessionPolicy, events: Events) -> Result<Self, ApiError> {
        Ok(Self {
            root: data_root.to_owned(),
            sessions: TypedStore::open(data_root, MAX_BACKUPS)?,
            folders: TypedStore::open(data_root, MAX_BACKUPS)?,
            policy,
            validators: ProfileValidators::default(),
            events,
        })
    }

    /// Makes profile writes pass `validators` before anything is stored.
    #[must_use]
    pub fn with_profile_validators(mut self, validators: ProfileValidators) -> Self {
        self.validators = validators;
        self
    }

    pub fn events(&self) -> &Events {
        &self.events
    }

    pub fn sessions(&self, folder: Option<FolderId>) -> Result<Vec<Session>, ApiError> {
        let mut sessions: Vec<Session> = load_all(&self.sessions)?
            .into_iter()
            .filter(|s| folder.is_none_or(|f| s.folder == Some(f)))
            .map(Session::from)
            .collect();
        sessions.sort_by(|a, b| a.name.cmp(&b.name).then(a.id.0.cmp(&b.id.0)));
        Ok(sessions)
    }

    pub fn session(&self, id: SessionId) -> Result<Session, ApiError> {
        Ok(self.load_session(id)?.into())
    }

    pub fn create_session(&self, request: CreateSessionRequest) -> Result<Session, ApiError> {
        let mut session = domain::Session {
            id: SessionId::random(),
            name: valid_name(request.name)?,
            folder: request.folder,
            tags: request.tags,
            protocol: request.protocol,
            schema_version: domain::Session::SCHEMA_VERSION,
            terminal: TerminalSettings::default(),
            order: None,
            description: String::new(),
            notes: request.notes,
            protocol_profile: None,
        };
        session.set_description(&request.description);
        valid_protocol(&session.protocol)?;
        let profiles = self.profile_set();
        self.policy.check(&profiles, None, &session)?;
        self.check_connect_through(&profiles, ConnectChange::Session(&session))?;
        self.check_folder(session.folder)?;
        self.sessions.save(&session)?;
        self.announce(Event::SessionCreated {
            session: session.id,
        });
        Ok(session.into())
    }

    pub fn update_session(&self, session: Session) -> Result<Session, ApiError> {
        let previous = self.load_session(session.id)?;
        let mut next = session.into_domain();
        // The API does not carry these three, so an update keeps what the GUI stored.
        next.terminal = previous.terminal.clone();
        next.order = previous.order;
        next.protocol_profile = previous.protocol_profile;
        next.name = valid_name(next.name)?;
        valid_protocol(&next.protocol)?;
        let profiles = self.profile_set();
        self.policy.check(&profiles, Some(&previous), &next)?;
        self.check_connect_through(&profiles, ConnectChange::Session(&next))?;
        if next.folder != previous.folder {
            self.check_folder(next.folder)?;
        }
        self.sessions.save(&next)?;
        self.announce(Event::SessionUpdated { session: next.id });
        Ok(next.into())
    }

    pub fn move_session(
        &self,
        id: SessionId,
        folder: Option<FolderId>,
    ) -> Result<Session, ApiError> {
        let mut session = self.load_session(id)?;
        self.check_folder(folder)?;
        session.folder = folder;
        self.sessions.save(&session)?;
        self.announce(Event::SessionUpdated { session: id });
        Ok(session.into())
    }

    pub fn delete_session(&self, id: SessionId) -> Result<(), ApiError> {
        self.load_session(id)?;
        self.sessions.delete(id)?;
        self.announce(Event::SessionDeleted { session: id });
        Ok(())
    }

    pub fn folders(&self) -> Result<Vec<Folder>, ApiError> {
        let mut folders: Vec<Folder> = load_all(&self.folders)?
            .into_iter()
            .map(Folder::from)
            .collect();
        folders.sort_by(|a, b| a.name.cmp(&b.name).then(a.id.0.cmp(&b.id.0)));
        Ok(folders)
    }

    pub fn create_folder(
        &self,
        name: String,
        parent: Option<FolderId>,
    ) -> Result<Folder, ApiError> {
        if let Some(parent) = parent {
            self.load_folder(parent)?;
        }
        let folder = domain::Folder {
            id: FolderId::random(),
            name: valid_name(name)?,
            parent,
            schema_version: domain::Folder::SCHEMA_VERSION,
            order: None,
        };
        self.folders.save(&folder)?;
        self.announce(Event::FolderCreated { folder: folder.id });
        Ok(folder.into())
    }

    pub fn rename_folder(&self, id: FolderId, name: String) -> Result<Folder, ApiError> {
        let mut folder = self.load_folder(id)?;
        folder.name = valid_name(name)?;
        self.folders.save(&folder)?;
        self.announce(Event::FolderUpdated { folder: id });
        Ok(folder.into())
    }

    /// Moves a folder; a parent that is the folder itself or one of its descendants is refused.
    pub fn move_folder(&self, id: FolderId, parent: Option<FolderId>) -> Result<Folder, ApiError> {
        let mut folder = self.load_folder(id)?;
        if let Some(parent) = parent {
            self.load_folder(parent)?;
            let parents: HashMap<FolderId, Option<FolderId>> = load_all(&self.folders)?
                .into_iter()
                .map(|f| (f.id, f.parent))
                .collect();
            let mut cursor = Some(parent);
            // Bounded by the folder count, so a cycle already on disk cannot loop forever.
            for _ in 0..=parents.len() {
                match cursor {
                    Some(current) if current == id => {
                        return Err(ApiError::invalid(
                            "a folder cannot move into itself or a descendant",
                        ));
                    }
                    Some(current) => cursor = parents.get(&current).copied().flatten(),
                    None => break,
                }
            }
        }
        folder.parent = parent;
        self.folders.save(&folder)?;
        self.announce(Event::FolderUpdated { folder: id });
        Ok(folder.into())
    }

    /// Deletes a folder that holds no folders and no sessions.
    pub fn delete_folder(&self, id: FolderId) -> Result<(), ApiError> {
        self.load_folder(id)?;
        let has_folders = load_all(&self.folders)?
            .iter()
            .any(|f| f.parent == Some(id));
        let has_sessions = load_all(&self.sessions)?
            .iter()
            .any(|s| s.folder == Some(id));
        if has_folders || has_sessions {
            return Err(ApiError::invalid("the folder is not empty"));
        }
        self.folders.delete(id)?;
        self.announce(Event::FolderDeleted { folder: id });
        Ok(())
    }

    pub fn profiles(&self, kind: ProfileKind) -> Result<Vec<ProfileSummary>, ApiError> {
        let mut profiles = match kind {
            ProfileKind::Color => self.summaries::<ColorProfile>(|p| (p.id.0, &p.name))?,
            ProfileKind::Highlight => {
                let mut stored = self.summaries::<HighlightProfile>(|p| (p.id.0, &p.name))?;
                stored.extend(
                    HighlightProfile::builtins()
                        .into_iter()
                        .map(|p| ProfileSummary {
                            id: p.id.0,
                            name: p.name,
                        }),
                );
                stored
            }
            ProfileKind::Keepalive => self.summaries::<KeepaliveProfile>(|p| (p.id.0, &p.name))?,
            ProfileKind::SshConfig => self.summaries::<SshConfigProfile>(|p| (p.id.0, &p.name))?,
            ProfileKind::ButtonBar => self.summaries::<ButtonBar>(|p| (p.id.0, &p.name))?,
        };
        profiles.sort_by(|a, b| a.name.cmp(&b.name).then(a.id.cmp(&b.id)));
        Ok(profiles)
    }

    pub fn button_bars(&self) -> Result<Vec<ButtonBarSummary>, ApiError> {
        let store = TypedStore::<ButtonBar>::open(&self.root, MAX_BACKUPS)?;
        let mut bars: Vec<ButtonBarSummary> = load_all(&store)?
            .iter()
            .map(ButtonBarSummary::from)
            .collect();
        bars.sort_by(|a, b| a.name.cmp(&b.name).then(a.id.0.cmp(&b.id.0)));
        Ok(bars)
    }

    fn summaries<T: StoredEntity>(
        &self,
        summary: impl Fn(&T) -> (Uuid, &String),
    ) -> Result<Vec<ProfileSummary>, ApiError> {
        let store = TypedStore::<T>::open(&self.root, MAX_BACKUPS)?;
        Ok(load_all(&store)?
            .iter()
            .map(|profile| {
                let (id, name) = summary(profile);
                ProfileSummary {
                    id,
                    name: name.clone(),
                }
            })
            .collect())
    }

    /// Publishes the event for a write that just landed on disk.
    fn announce(&self, event: Event) {
        self.events.publish_write(&self.root, event);
    }

    fn load_session(&self, id: SessionId) -> Result<domain::Session, ApiError> {
        Ok(self
            .sessions
            .load(id)
            .map_err(|err| missing(err, "session", id.0))?
            .into_value())
    }

    fn load_folder(&self, id: FolderId) -> Result<domain::Folder, ApiError> {
        Ok(self
            .folders
            .load(id)
            .map_err(|err| missing(err, "folder", id.0))?
            .into_value())
    }

    /// The protocol profiles as stored now. The lock and loop checks read units that neither the
    /// legacy tier nor the admin baseline carry, so those layers are left out.
    fn profile_set(&self) -> ProtocolProfileSet {
        ProtocolProfileSet::load(&self.root, &PolicyBaseline::default(), None)
    }

    fn check_connect_through(
        &self,
        profiles: &ProtocolProfileSet,
        change: ConnectChange<'_>,
    ) -> Result<(), ApiError> {
        check_connect_through(profiles, &self.sessions, change)
            .map_err(|err| ApiError::invalid(err.to_string()))
    }

    /// Refuses a protocol profile write that turns a locked feature on or makes some session
    /// connect through itself. Deleting a profile or changing a default is not checked: the
    /// connect path still enforces locks and reports a loop.
    pub fn check_protocol_profile(&self, profile: &ProfileLayer) -> Result<(), ApiError> {
        let profiles = self.profile_set();
        self.policy
            .profiles()
            .check(profiles.profile(profile.id()), profile)?;
        self.check_connect_through(&profiles, ConnectChange::Profile(profile))
    }

    /// A session may only name a folder that exists; `None` is the top level.
    fn check_folder(&self, folder: Option<FolderId>) -> Result<(), ApiError> {
        folder.map_or(Ok(()), |id| self.load_folder(id).map(drop))
    }
}

/// Every readable entity; a file that cannot be read is skipped, as the session tree does, so
/// one corrupt file does not hide the rest.
fn load_all<T: StoredEntity>(store: &TypedStore<T>) -> Result<Vec<T>, ApiError> {
    let mut values = Vec::new();
    for id in store.list()? {
        match store.load(id) {
            Ok(loaded) => values.push(loaded.into_value()),
            Err(LoadError::NotFound(_)) => {}
            Err(err) => tracing::warn!(error = %err, "a stored file could not be read"),
        }
    }
    Ok(values)
}

fn missing(err: LoadError, what: &str, id: Uuid) -> ApiError {
    match err {
        LoadError::NotFound(_) => ApiError::not_found(format!("no {what} `{id}`")),
        other => other.into(),
    }
}

fn valid_name(name: String) -> Result<String, ApiError> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(ApiError::invalid("the name is empty"));
    }
    Ok(trimmed.to_owned())
}

/// Refuses protocol settings the GUI editor would not save (an FTP user name with a line break
/// would smuggle a second command into the sign-in).
fn valid_protocol(protocol: &ProtocolConfig) -> Result<(), ApiError> {
    match protocol {
        ProtocolConfig::Ftp(ftp) => ftp
            .validate()
            .map_err(|err| ApiError::invalid(format!("invalid FTP settings: {err}"))),
        _ => Ok(()),
    }
}
