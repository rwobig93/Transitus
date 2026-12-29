use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use serde::Serialize;
use transitus_core::model::{
    self as domain, ButtonBar, CredentialRef, FolderId, ProfileProtocol, ProtocolConfig, SessionId,
    Tags, TerminalSettings,
};
use transitus_core::profiles::protocol::chain::{
    SessionSnapshot, SessionSnapshotCache, check_connect_through_in,
};
use transitus_core::profiles::protocol::credential_reach::{Added, CredentialReach, ReachChange};
use transitus_core::profiles::protocol::{TagCredentials, TaggedCredential};
use transitus_core::profiles::{ConnectChange, PolicyBaseline, ProfileLayer, ProtocolProfileSet};
use transitus_core::settings::ProvidedProfiles;
use transitus_core::storage::{LoadError, StoredEntity, TypedStore};
use uuid::Uuid;

use super::effective::EffectiveSession;
use super::error::{ApiError, ErrorKind};
use super::events::Events;
use super::model::{ButtonBarSummary, Event, Folder, Session};
use super::policy::{CleartextGuard, SessionPolicy};
use super::request::CreateSessionRequest;
use super::validators::ProfileValidators;

mod profiles;

/// Rotating backups kept per entity, the same as the GUI's stores.
const MAX_BACKUPS: usize = 5;

/// The sessions and protocol profiles as stored when a write was prepared, so every check of the
/// write judges the same state.
#[derive(Clone, Debug)]
pub(super) struct Stored {
    /// Without the admin baseline: the lock and loop checks read units it does not carry.
    pub(super) profiles: ProtocolProfileSet,
    pub(super) sessions: SessionSnapshot,
}

/// A vault entry a new button text of a write types.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ButtonEntry {
    pub(super) button: String,
    pub(super) entry: CredentialRef,
}

/// What a write of a vault entry's tags changes for the logins sessions use.
#[derive(Debug)]
pub(super) struct Retagged {
    /// The entry gets a tag it does not have, or the tags it has are not known.
    pub(super) gains: bool,
    pub(super) added: Added,
}

/// A write that passed the store's own checks and is not saved yet.
pub(super) trait PendingWrite {
    type Saved: Serialize;

    /// The entries the texts the write brings to a button bar type.
    fn button_entries(&self) -> &[ButtonEntry] {
        &[]
    }

    /// What the write changes for the logins sessions use, and what it was checked against;
    /// `None` when it changes nothing they depend on.
    fn reach(&self) -> Option<(ReachChange<'_>, &Stored)>;

    /// Saves the write and publishes its event.
    fn save(self, store: &ApiStore) -> Result<Self::Saved, ApiError>;
}

/// A session about to be created or replaced.
#[derive(Debug)]
pub(super) struct SessionWrite {
    next: domain::Session,
    created: bool,
    stored: Stored,
}

impl PendingWrite for SessionWrite {
    type Saved = Session;

    fn reach(&self) -> Option<(ReachChange<'_>, &Stored)> {
        let change = ReachChange::Connect(ConnectChange::Session(&self.next));
        Some((change, &self.stored))
    }

    fn save(self, store: &ApiStore) -> Result<Session, ApiError> {
        store.sessions.save(&self.next)?;
        let session = self.next.id;
        store.announce(if self.created {
            Event::SessionCreated { session }
        } else {
            Event::SessionUpdated { session }
        });
        Ok(self.next.into())
    }
}

/// The storage-backed half of the API: reads and writes the same stores the GUI's session
/// tree uses (one file per entity, atomic writes, backups, cross-process lock), so it has no
/// state of its own but parsed copies of unchanged session files, and the GUI's store watcher
/// picks every change up. Each write publishes an [`Event`].
pub struct ApiStore {
    root: PathBuf,
    sessions: TypedStore<domain::Session>,
    /// What the checks of a write read `sessions` through.
    pub(super) snapshots: Mutex<SessionSnapshotCache>,
    folders: TypedStore<domain::Folder>,
    policy: SessionPolicy,
    validators: ProfileValidators,
    events: Events,
    /// The protocol profiles the admin policy provides: listed and resolved, never written.
    provided: Arc<ProvidedProfiles>,
    /// The admin-managed defaults `sessions.get_effective` resolves over.
    baseline: PolicyBaseline,
}

impl ApiStore {
    /// The store with the profile checks of `transitus-core` only (see
    /// [`with_profile_validators`](Self::with_profile_validators)) and the provided profiles
    /// installed in this process ([`ProvidedProfiles::installed`]).
    pub fn open(data_root: &Path, policy: SessionPolicy, events: Events) -> Result<Self, ApiError> {
        Ok(Self {
            root: data_root.to_owned(),
            sessions: TypedStore::open(data_root, MAX_BACKUPS)?,
            snapshots: Mutex::default(),
            folders: TypedStore::open(data_root, MAX_BACKUPS)?,
            policy,
            validators: ProfileValidators::default(),
            events,
            provided: ProvidedProfiles::installed(),
            baseline: PolicyBaseline::default(),
        })
    }

    /// Makes `baseline` the admin-managed defaults that [`effective_session`](Self::effective_session)
    /// reports; the lock and loop checks never read it.
    #[must_use]
    pub fn with_baseline(mut self, baseline: PolicyBaseline) -> Self {
        self.baseline = baseline;
        self
    }

    /// Makes `provided` the profiles the admin policy provides, instead of the installed ones.
    #[must_use]
    pub fn with_provided(mut self, provided: ProvidedProfiles) -> Self {
        self.provided = Arc::new(provided);
        self
    }

    /// Makes the effective view report no more terminal history lines than `cap`.
    #[must_use]
    pub fn with_scrollback_cap(mut self, cap: Option<u32>) -> Self {
        self.policy = self.policy.with_scrollback_cap(cap);
        self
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

    /// Whether saved session `id` keeps scripts from reading its tabs, read from its file on
    /// every call; a session that is gone keeps nothing back.
    pub fn scripts_read_blocked(&self, id: SessionId) -> Result<bool, ApiError> {
        match self.sessions.load(id) {
            Ok(session) => Ok(session.into_value().terminal.scripts_read_blocked),
            Err(LoadError::NotFound(_)) => Ok(false),
            Err(err) => Err(err.into()),
        }
    }

    /// Session `id`, when the admin policy lets it be opened.
    pub fn connectable(&self, id: SessionId) -> Result<Session, ApiError> {
        let session = self.session(id)?;
        self.policy.admit_protocol(&session.protocol)?;
        Ok(session)
    }

    /// The session's settings resolved over the vault credentials its tags pick (`tagged`), its
    /// protocol profiles and the built-in baseline.
    pub fn effective_session(
        &self,
        id: SessionId,
        tagged: TagCredentials,
    ) -> Result<EffectiveSession, ApiError> {
        let session = self.load_session(id)?;
        let profiles =
            ProtocolProfileSet::load_providing(&self.root, &self.baseline, &self.provided)
                .with_tag_credentials(tagged);
        Ok(EffectiveSession::new(&session, &profiles.resolve(&session))
            .capped(self.policy.scrollback_cap()))
    }

    /// The uses of vault entries `change` adds to what is `stored`, resolved over the credentials
    /// tags pick (`tagged`) and the admin-managed defaults like a connect.
    pub(super) fn added(
        &self,
        change: &ReachChange<'_>,
        stored: &Stored,
        tagged: TagCredentials,
    ) -> Added {
        let profiles = self.resolving(stored).with_tag_credentials(tagged);
        CredentialReach::added(change, &stored.sessions, &profiles)
    }

    /// What giving the vault entry `id` exactly the tags `tags` changes for the stored sessions.
    pub(super) fn retagged(
        &self,
        id: CredentialRef,
        tags: &[String],
        tagged: TagCredentials,
    ) -> Result<Retagged, ApiError> {
        let now = tagged.iter().find(|entry| entry.id == id).cloned();
        let had = now.as_ref().map_or(&[][..], |entry| &entry.tags);
        let gains = tags.iter().any(|tag| !had.contains(tag));
        let entry = TaggedCredential {
            id,
            // The label of an entry without tags is not known. The empty one comes before every
            // other, so no session the entry may sign in to is missed.
            label: now.map_or_else(|| Some(String::new()), |entry| entry.label),
            tags: tags.to_vec(),
        };
        let stored = self.stored();
        let change = ReachChange::EntryTags(&entry);
        Self::check_unread(&change, &stored)?;
        Ok(Retagged {
            gains,
            added: self.added(&change, &stored, tagged),
        })
    }

    /// Whether [`added`](Self::added) needs the credentials tags pick to judge `change`.
    pub(super) fn depends_on_tags(&self, change: &ReachChange<'_>, stored: &Stored) -> bool {
        CredentialReach::depends_on_tags(change, &stored.sessions, &self.resolving(stored))
    }

    /// Refuses `change` when a profile or defaults file of a newer version decides a login it
    /// touches: that file is not read, so what the change adds is not known.
    pub(super) fn check_unread(change: &ReachChange<'_>, stored: &Stored) -> Result<(), ApiError> {
        match CredentialReach::unread(change, &stored.sessions, &stored.profiles) {
            Some(reason) => Err(ApiError::new(ErrorKind::Storage, reason)),
            None => Ok(()),
        }
    }

    /// The profiles of `stored` over the admin-managed defaults, like a connect.
    fn resolving(&self, stored: &Stored) -> ProtocolProfileSet {
        stored.profiles.clone().with_policy(&self.baseline)
    }

    pub(super) fn new_session(
        &self,
        request: CreateSessionRequest,
    ) -> Result<SessionWrite, ApiError> {
        let mut session = domain::Session {
            id: SessionId::random(),
            name: valid_name(request.name)?,
            folder: request.folder,
            tags: valid_tags(request.tags)?,
            protocol: request.protocol,
            schema_version: domain::Session::SCHEMA_VERSION,
            terminal: TerminalSettings {
                scripts_read_blocked: request.scripts_read_blocked,
                ..TerminalSettings::default()
            },
            order: None,
            description: String::new(),
            notes: request.notes,
            protocol_profile: request.protocol_profile,
            accent: request.accent,
        };
        session.set_description(&request.description);
        valid_protocol(&session.protocol)?;
        self.policy.admit_protocol(&session.protocol)?;
        let stored = self.stored();
        check_profile_choice(&stored.profiles, None, &session)?;
        CleartextGuard.check_session(None, &session)?;
        self.policy.check(&stored.profiles, None, &session)?;
        Self::check_connect_through(&stored, ConnectChange::Session(&session))?;
        self.check_folder(session.folder)?;
        Ok(SessionWrite {
            next: session,
            created: true,
            stored,
        })
    }

    /// Replaces a stored session. Lifting its script read block needs an `attended` caller: an
    /// unattended script cannot undo a protection the user set.
    pub(super) fn changed_session(
        &self,
        session: Session,
        attended: bool,
    ) -> Result<SessionWrite, ApiError> {
        let previous = self.load_session(session.id)?;
        let blocked = session
            .scripts_read_blocked
            .unwrap_or(previous.terminal.scripts_read_blocked);
        if previous.terminal.scripts_read_blocked && !blocked && !attended {
            return Err(ApiError::new(
                ErrorKind::PermissionDenied,
                "only an attended run may let scripts read a session that blocks it",
            ));
        }
        let mut next = session.into_domain();
        // The API does not carry these two, so an update keeps what the GUI stored.
        next.terminal = previous.terminal.clone();
        next.terminal.scripts_read_blocked = blocked;
        next.order = previous.order;
        next.name = valid_name(next.name)?;
        if next.tags != previous.tags {
            next.tags = valid_tags(next.tags)?;
        }
        valid_protocol(&next.protocol)?;
        self.policy.admit_protocol(&next.protocol)?;
        let stored = self.stored();
        check_profile_choice(&stored.profiles, Some(&previous), &next)?;
        CleartextGuard.check_session(Some(&previous), &next)?;
        self.policy
            .check(&stored.profiles, Some(&previous), &next)?;
        Self::check_connect_through(&stored, ConnectChange::Session(&next))?;
        if next.folder != previous.folder {
            self.check_folder(next.folder)?;
        }
        Ok(SessionWrite {
            next,
            created: false,
            stored,
        })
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

    pub fn button_bars(&self) -> Result<Vec<ButtonBarSummary>, ApiError> {
        let store = TypedStore::<ButtonBar>::open(&self.root, MAX_BACKUPS)?;
        let mut bars: Vec<ButtonBarSummary> = load_all(&store)?
            .iter()
            .map(ButtonBarSummary::from)
            .collect();
        bars.sort_by(|a, b| a.name.cmp(&b.name).then(a.id.0.cmp(&b.id.0)));
        Ok(bars)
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

    /// The protocol profiles and sessions as stored now.
    fn stored(&self) -> Stored {
        Stored {
            profiles: ProtocolProfileSet::load_providing(
                &self.root,
                &PolicyBaseline::default(),
                &self.provided,
            ),
            sessions: self
                .snapshots
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .read(&self.sessions),
        }
    }

    fn check_connect_through(stored: &Stored, change: ConnectChange<'_>) -> Result<(), ApiError> {
        check_connect_through_in(&stored.profiles, &stored.sessions, change)
            .map_err(|err| ApiError::invalid(err.to_string()))
    }

    /// Refuses a protocol profile write that turns a locked feature or the cleartext opt-in on
    /// or makes some session connect through itself; returns what it was checked against.
    pub(super) fn check_protocol_profile(
        &self,
        profile: &ProfileLayer,
    ) -> Result<Stored, ApiError> {
        let stored = self.stored();
        let previous = stored.profiles.profile(profile.id());
        CleartextGuard.check_profile(previous, profile)?;
        self.policy.profiles().check(previous, profile)?;
        Self::check_connect_through(&stored, ConnectChange::Profile(profile))?;
        Ok(stored)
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

/// A session may only name a protocol profile of its own protocol that exists. Judged when the
/// choice or the protocol changes, so a session that already names a vanished profile can still
/// be edited.
fn check_profile_choice(
    profiles: &ProtocolProfileSet,
    previous: Option<&domain::Session>,
    next: &domain::Session,
) -> Result<(), ApiError> {
    let Some(id) = next.protocol_profile else {
        return Ok(());
    };
    let protocol = ProfileProtocol::of(&next.protocol);
    let unchanged = previous.is_some_and(|previous| {
        previous.protocol_profile == Some(id) && ProfileProtocol::of(&previous.protocol) == protocol
    });
    if unchanged {
        return Ok(());
    }
    match profiles.profile(id) {
        None => Err(ApiError::invalid(format!(
            "no {} profile `{}`; list them with profiles.list",
            protocol.label(),
            id.0
        ))),
        Some(profile) if profile.protocol() != protocol => Err(ApiError::invalid(format!(
            "the profile `{}` is a {} profile but the session is a {} session",
            profile.name(),
            profile.protocol().label(),
            protocol.label()
        ))),
        Some(_) => Ok(()),
    }
}

/// Refuses tags the GUI editor would not save. Tags a session or protocol profile already stores
/// are not judged again on update.
fn valid_tags(tags: Vec<String>) -> Result<Vec<String>, ApiError> {
    Tags::normalize(tags).map_err(|error| ApiError::invalid(error.to_string()))
}

fn valid_name(name: String) -> Result<String, ApiError> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(ApiError::invalid("the name is empty"));
    }
    Ok(trimmed.to_owned())
}

/// Refuses protocol settings the GUI editor would not save (an FTP user name with a line break
/// would smuggle a second command into the sign-in, a port knock over its limits fails every
/// connect). The knock message names the step and never a port, like the profile write.
fn valid_protocol(protocol: &ProtocolConfig) -> Result<(), ApiError> {
    if let Some(knock) = protocol.ssh().and_then(|ssh| ssh.options.knock.as_ref()) {
        knock
            .validate()
            .map_err(|err| ApiError::invalid(format!("port knock: {err}")))?;
    }
    if let Some(gateway) = protocol.rdp_gateway() {
        gateway
            .validate()
            .map_err(|err| ApiError::invalid(format!("invalid RD Gateway: {err}")))?;
    }
    match protocol {
        ProtocolConfig::Ftp(ftp) => ftp
            .validate()
            .map_err(|err| ApiError::invalid(format!("invalid FTP settings: {err}"))),
        _ => Ok(()),
    }
}
