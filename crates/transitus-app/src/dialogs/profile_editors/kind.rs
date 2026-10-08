//! What the shell needs to know about a profile type ([`ProfileKind`]) and how it reads and
//! writes the stores ([`ProfileStore`]).
//!
//! Every profile type is one `TypedStore` of 2-2 (the terminal and algorithm profiles under
//! `profiles/<kind>`, button bars under `button-bars`). The delete guard lives here, not in the
//! view: [`ProfileStore::delete`] asks the kind's [`Usage`] who uses the profile *now* (the saved
//! sessions that point at it, or for a bar the sessions that have it as their override) and
//! refuses to remove it while someone does, unless the caller names what those sessions use
//! instead. A session file that cannot be read stops the delete too, since it might be the one
//! that points at the profile.

use std::fmt::Debug;
use std::io;
use std::marker::PhantomData;
use std::path::Path;

use transitus_core::button_bar::BarAssignments;
use transitus_core::model::{
    ButtonBar, ButtonBarId, ColorProfile, ColorProfileId, HighlightProfile, HighlightProfileId,
    KeepaliveProfile, KeepaliveProfileId, ProtocolConfig, Rgb, Session, SessionId,
    SshConfigProfile, SshConfigProfileId,
};
use transitus_core::storage::{
    LoadError, Loaded, SingletonStore, StoreError, StoredEntity, TypedStore,
};
use transitus_ssh::profile::AlgorithmProfile;

use super::defaults::{BarDefaults, DefaultFor, FileDefaults, ProfileDefaults};

/// Rotating backups kept per profile, the same as the other 2-2 stores.
const MAX_BACKUPS: usize = 5;

/// A profile type the shell can list, create, rename, delete and make the default.
pub trait ProfileKind: StoredEntity<Id: Debug + Send + Sync> + 'static {
    /// Where the default of this kind is kept.
    type Defaults: DefaultFor<Self>;

    /// Who uses profiles of this kind, which the delete guard follows.
    type Usage: Usage<Self>;

    /// Whether the shell offers "Duplicate" (the kind then implements [`Self::duplicate`]).
    const DUPLICABLE: bool = false;

    /// The name shown in lists.
    fn name(&self) -> &str;

    fn set_name(&mut self, name: String);

    /// A new profile with a fresh id, `name`, and starting values that work as they are.
    fn blank(name: String) -> Self;

    /// The profile of this kind that `session` uses, when it can use one. A kind no session
    /// field points at keeps this default.
    fn referenced_by(session: &Session) -> Option<Self::Id> {
        let _ = session;
        None
    }

    /// Points `session` at `to` (`None` is "use default") instead of the profile it uses now;
    /// returns whether anything changed.
    fn reassign(session: &mut Session, to: Option<Self::Id>) -> bool {
        let _ = (session, to);
        false
    }

    /// A copy of this profile named `name` with fresh ids; only asked of a [`Self::DUPLICABLE`]
    /// kind.
    fn duplicate(&self, name: String) -> Self {
        Self::blank(name)
    }

    /// The default of this kind in `defaults.toml`. A kind whose [`Self::Defaults`] is not
    /// [`FileDefaults`] keeps this answer.
    fn default_of(defaults: &ProfileDefaults) -> Option<Self::Id> {
        let _ = defaults;
        None
    }

    fn set_default_of(defaults: &mut ProfileDefaults, id: Option<Self::Id>) {
        let _ = (defaults, id);
    }
}

impl ProfileKind for ColorProfile {
    type Defaults = FileDefaults;
    type Usage = SessionUsage<Self>;

    fn name(&self) -> &str {
        &self.name
    }

    fn set_name(&mut self, name: String) {
        self.name = name;
    }

    fn blank(name: String) -> Self {
        // Starts from the terminal's own default look (xterm colors, light grey on black).
        const ANSI: [(u8, u8, u8); 16] = [
            (0x00, 0x00, 0x00),
            (0xcd, 0x00, 0x00),
            (0x00, 0xcd, 0x00),
            (0xcd, 0xcd, 0x00),
            (0x00, 0x00, 0xee),
            (0xcd, 0x00, 0xcd),
            (0x00, 0xcd, 0xcd),
            (0xe5, 0xe5, 0xe5),
            (0x7f, 0x7f, 0x7f),
            (0xff, 0x00, 0x00),
            (0x00, 0xff, 0x00),
            (0xff, 0xff, 0x00),
            (0x5c, 0x5c, 0xff),
            (0xff, 0x00, 0xff),
            (0x00, 0xff, 0xff),
            (0xff, 0xff, 0xff),
        ];
        let palette = ANSI.map(|(r, g, b)| Rgb { r, g, b });
        Self {
            id: ColorProfileId::random(),
            name,
            palette,
            background: palette[0],
            foreground: palette[7],
            cursor: palette[7],
            schema_version: Self::SCHEMA_VERSION,
        }
    }

    fn referenced_by(session: &Session) -> Option<Self::Id> {
        session.terminal.color_profile
    }

    fn reassign(session: &mut Session, to: Option<Self::Id>) -> bool {
        let changed = session.terminal.color_profile != to;
        session.terminal.color_profile = to;
        changed
    }

    fn default_of(defaults: &ProfileDefaults) -> Option<Self::Id> {
        defaults.color
    }

    fn set_default_of(defaults: &mut ProfileDefaults, id: Option<Self::Id>) {
        defaults.color = id;
    }
}

impl ProfileKind for HighlightProfile {
    type Defaults = FileDefaults;
    type Usage = SessionUsage<Self>;

    fn name(&self) -> &str {
        &self.name
    }

    fn set_name(&mut self, name: String) {
        self.name = name;
    }

    fn blank(name: String) -> Self {
        Self {
            id: HighlightProfileId::random(),
            name,
            rules: Vec::new(),
            schema_version: Self::SCHEMA_VERSION,
        }
    }

    fn referenced_by(session: &Session) -> Option<Self::Id> {
        session.terminal.highlight_profile
    }

    fn reassign(session: &mut Session, to: Option<Self::Id>) -> bool {
        let changed = session.terminal.highlight_profile != to;
        session.terminal.highlight_profile = to;
        changed
    }

    fn default_of(defaults: &ProfileDefaults) -> Option<Self::Id> {
        defaults.highlight
    }

    fn set_default_of(defaults: &mut ProfileDefaults, id: Option<Self::Id>) {
        defaults.highlight = id;
    }
}

impl ProfileKind for KeepaliveProfile {
    type Defaults = FileDefaults;
    type Usage = SessionUsage<Self>;

    fn name(&self) -> &str {
        &self.name
    }

    fn set_name(&mut self, name: String) {
        self.name = name;
    }

    fn blank(name: String) -> Self {
        Self {
            id: KeepaliveProfileId::random(),
            name,
            protocol_keepalive: None,
            protocol_keepalive_count_max: None,
            tcp_keepalive: None,
            custom: None,
            schema_version: Self::SCHEMA_VERSION,
        }
    }

    fn referenced_by(session: &Session) -> Option<Self::Id> {
        session.terminal.keepalive_profile
    }

    fn reassign(session: &mut Session, to: Option<Self::Id>) -> bool {
        let changed = session.terminal.keepalive_profile != to;
        session.terminal.keepalive_profile = to;
        changed
    }

    fn default_of(defaults: &ProfileDefaults) -> Option<Self::Id> {
        defaults.keepalive
    }

    fn set_default_of(defaults: &mut ProfileDefaults, id: Option<Self::Id>) {
        defaults.keepalive = id;
    }
}

/// The SSH algorithm profile is the one profile a session references today
/// (`SshSessionConfig::algorithm_profile`), which is what the delete guard follows. A new one
/// starts from the built-in "Modern" lists, so it validates as it is.
impl ProfileKind for SshConfigProfile {
    type Defaults = FileDefaults;
    type Usage = SessionUsage<Self>;

    fn name(&self) -> &str {
        &self.name
    }

    fn set_name(&mut self, name: String) {
        self.name = name;
    }

    fn blank(name: String) -> Self {
        let modern = AlgorithmProfile::modern().to_core();
        Self {
            id: SshConfigProfileId::random(),
            name,
            kex: modern.kex,
            host_key_algorithms: modern.host_key_algorithms,
            ciphers: modern.ciphers,
            macs: modern.macs,
            compression: modern.compression,
            allow_legacy: false,
            schema_version: Self::SCHEMA_VERSION,
        }
    }

    fn referenced_by(session: &Session) -> Option<Self::Id> {
        match &session.protocol {
            ProtocolConfig::Ssh(config) => config.algorithm_profile,
            _ => None,
        }
    }

    fn reassign(session: &mut Session, to: Option<Self::Id>) -> bool {
        match &mut session.protocol {
            ProtocolConfig::Ssh(config) if config.algorithm_profile != to => {
                config.algorithm_profile = to;
                true
            }
            _ => false,
        }
    }

    fn default_of(defaults: &ProfileDefaults) -> Option<Self::Id> {
        defaults.ssh_config
    }

    fn set_default_of(defaults: &mut ProfileDefaults, id: Option<Self::Id>) {
        defaults.ssh_config = id;
    }
}

/// A button bar. No session field points at one: the sessions that use a bar are the ones with
/// it as their override in the bar assignments (see [`BarUsage`]), and the default bar is kept
/// there too ([`BarDefaults`]).
impl ProfileKind for ButtonBar {
    type Defaults = BarDefaults;
    type Usage = BarUsage;

    const DUPLICABLE: bool = true;

    fn name(&self) -> &str {
        &self.name
    }

    fn set_name(&mut self, name: String) {
        self.name = name;
    }

    fn blank(name: String) -> Self {
        Self {
            id: ButtonBarId::random(),
            name,
            buttons: Vec::new(),
            schema_version: Self::SCHEMA_VERSION,
        }
    }

    fn duplicate(&self, name: String) -> Self {
        Self {
            id: ButtonBarId::random(),
            name,
            ..self.clone()
        }
    }
}

/// A stored profile as the list shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileEntry<Id> {
    pub id: Id,
    pub name: String,
}

/// A saved session that uses a profile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Referrer {
    pub id: SessionId,
    pub name: String,
}

/// Why a delete did not happen.
#[derive(Debug, PartialEq, Eq)]
pub enum DeleteError {
    /// These sessions use the profile and no replacement was named.
    Referenced(Vec<Referrer>),
    /// The replacement is the profile being deleted, or no longer exists.
    ReplacementInvalid,
    /// A session file could not be read, so whether it uses the profile is unknown.
    SessionsUnreadable,
    Failed(String),
}

impl From<StoreError> for DeleteError {
    fn from(err: StoreError) -> Self {
        Self::Failed(err.to_string())
    }
}

impl From<io::Error> for DeleteError {
    fn from(err: io::Error) -> Self {
        Self::Failed(err.to_string())
    }
}

impl From<LoadError> for DeleteError {
    fn from(err: LoadError) -> Self {
        Self::Failed(err.to_string())
    }
}

/// Who uses the profiles of a kind, and how to point them somewhere else.
pub trait Usage<P: ProfileKind>: Sized {
    fn open(data_root: &Path) -> io::Result<Self>;

    /// The saved sessions that use `id`, by name. `Err` when a file that could say is unreadable.
    fn users(&self, id: P::Id) -> Result<Vec<Referrer>, DeleteError>;

    /// Points everything that uses `id` at `to` (`None` is "use default").
    fn reassign(&self, id: P::Id, to: Option<P::Id>) -> Result<(), DeleteError>;
}

/// Profiles that a field of a saved session points at ([`ProfileKind::referenced_by`]).
pub struct SessionUsage<P> {
    sessions: TypedStore<Session>,
    kind: PhantomData<fn() -> P>,
}

impl<P: ProfileKind> SessionUsage<P> {
    fn referencing(&self, id: P::Id) -> Result<Vec<Session>, DeleteError> {
        let mut found = Vec::new();
        for session_id in self.sessions.list()? {
            let Ok(loaded) = self.sessions.load(session_id) else {
                return Err(DeleteError::SessionsUnreadable);
            };
            let session = loaded.into_value();
            if P::referenced_by(&session) == Some(id) {
                found.push(session);
            }
        }
        found.sort_by_cached_key(|session| session.name.to_lowercase());
        Ok(found)
    }
}

impl<P: ProfileKind> Usage<P> for SessionUsage<P> {
    fn open(data_root: &Path) -> io::Result<Self> {
        Ok(Self {
            sessions: TypedStore::open(data_root, MAX_BACKUPS)?,
            kind: PhantomData,
        })
    }

    fn users(&self, id: P::Id) -> Result<Vec<Referrer>, DeleteError> {
        Ok(self
            .referencing(id)?
            .into_iter()
            .map(|session| Referrer {
                id: session.id,
                name: session.name,
            })
            .collect())
    }

    fn reassign(&self, id: P::Id, to: Option<P::Id>) -> Result<(), DeleteError> {
        for mut session in self.referencing(id)? {
            if P::reassign(&mut session, to) {
                self.sessions.save(&session)?;
            }
        }
        Ok(())
    }
}

/// The sessions that have a bar as their override in the bar assignments. Overrides of sessions
/// that no longer exist are not users, but are reassigned all the same.
pub struct BarUsage {
    sessions: TypedStore<Session>,
    assignments: SingletonStore<BarAssignments>,
}

impl BarUsage {
    fn overrides_of(&self, id: ButtonBarId) -> Result<Vec<SessionId>, DeleteError> {
        let assignments = match self.assignments.load() {
            Ok(loaded) => loaded.into_value(),
            Err(LoadError::NotFound(_)) => return Ok(Vec::new()),
            Err(err) => return Err(err.into()),
        };
        Ok(assignments
            .overrides
            .iter()
            .filter(|entry| entry.bar == id)
            .map(|entry| entry.session)
            .collect())
    }
}

impl Usage<ButtonBar> for BarUsage {
    fn open(data_root: &Path) -> io::Result<Self> {
        Ok(Self {
            sessions: TypedStore::open(data_root, MAX_BACKUPS)?,
            assignments: SingletonStore::open(data_root, BarAssignments::FILE_NAME, MAX_BACKUPS)?,
        })
    }

    fn users(&self, id: ButtonBarId) -> Result<Vec<Referrer>, DeleteError> {
        let mut found = Vec::new();
        for session in self.overrides_of(id)? {
            match self.sessions.load(session) {
                Ok(loaded) => found.push(Referrer {
                    id: session,
                    name: loaded.into_value().name,
                }),
                Err(LoadError::NotFound(_)) => {}
                Err(_) => return Err(DeleteError::SessionsUnreadable),
            }
        }
        found.sort_by_cached_key(|referrer| referrer.name.to_lowercase());
        Ok(found)
    }

    fn reassign(&self, id: ButtonBarId, to: Option<ButtonBarId>) -> Result<(), DeleteError> {
        if self.overrides_of(id)?.is_empty() {
            return Ok(());
        }
        // Re-read under the store's lock, so a change another process made meanwhile is kept.
        self.assignments.update(|stored| {
            let mut next = stored
                .map(Loaded::into_value)
                .unwrap_or_else(BarAssignments::new);
            match to {
                Some(bar) => next
                    .overrides
                    .iter_mut()
                    .filter(|entry| entry.bar == id)
                    .for_each(|entry| entry.bar = bar),
                None => next.overrides.retain(|entry| entry.bar != id),
            }
            Ok::<_, DeleteError>((next, ()))
        })
    }
}

/// The profile store of one kind, and the [`Usage`] the delete guard reads.
pub struct ProfileStore<P: ProfileKind> {
    profiles: TypedStore<P>,
    usage: P::Usage,
}

impl<P: ProfileKind> ProfileStore<P> {
    /// Opens (creating if needed) the stores under `data_root`.
    pub fn open(data_root: &Path) -> io::Result<Self> {
        Ok(Self {
            profiles: TypedStore::open(data_root, MAX_BACKUPS)?,
            usage: <P::Usage as Usage<P>>::open(data_root)?,
        })
    }

    /// Every readable profile, sorted by name. A file that cannot be read is left out.
    pub fn list(&self) -> io::Result<Vec<ProfileEntry<P::Id>>> {
        let mut entries = Vec::new();
        for id in self.profiles.list()? {
            match self.profiles.load(id) {
                Ok(loaded) => entries.push(ProfileEntry {
                    id,
                    name: loaded.value().name().to_owned(),
                }),
                Err(err) => tracing::warn!(error = %err, "a profile file could not be read"),
            }
        }
        entries.sort_by_cached_key(|entry| entry.name.to_lowercase());
        Ok(entries)
    }

    pub fn load(&self, id: P::Id) -> Result<P, LoadError> {
        self.profiles.load(id).map(|loaded| loaded.into_value())
    }

    pub fn save(&self, profile: &P) -> Result<(), StoreError> {
        self.profiles.save(profile)
    }

    /// The saved sessions that use `id`, by name. `Err` when a session file cannot be read.
    pub fn referrers(&self, id: P::Id) -> Result<Vec<Referrer>, DeleteError> {
        self.usage.users(id)
    }

    /// Deletes profile `id`.
    ///
    /// While saved sessions use it this refuses with [`DeleteError::Referenced`], unless
    /// `reassign` says what they use instead (`Some(None)` is "use default"): then each of them
    /// is pointed there first and the profile is removed last, so a failure part way leaves
    /// every session with a profile that exists and the delete can simply be retried.
    pub fn delete(&self, id: P::Id, reassign: Option<Option<P::Id>>) -> Result<(), DeleteError> {
        let users = self.usage.users(id)?;
        let mut to = None;
        if !users.is_empty() {
            let Some(choice) = reassign else {
                return Err(DeleteError::Referenced(users));
            };
            if let Some(target) = choice
                && (target == id || self.profiles.load(target).is_err())
            {
                return Err(DeleteError::ReplacementInvalid);
            }
            to = choice;
        }
        // Also with no users, so a stale reference (a bar override of a deleted session) goes.
        self.usage.reassign(id, to)?;
        self.profiles.delete(id)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use transitus_core::model::{FolderId, SshAuthMethod, SshSessionConfig, TerminalSettings};

    use super::*;

    fn ssh_session(name: &str, profile: Option<SshConfigProfileId>) -> Session {
        Session {
            id: SessionId::random(),
            name: name.to_owned(),
            folder: FolderId::random(),
            tags: Vec::new(),
            protocol: ProtocolConfig::Ssh(SshSessionConfig {
                host: "h".to_owned(),
                port: 22,
                auth_method: SshAuthMethod::Agent,
                algorithm_profile: profile,
                credential: None,
                proxy: None,
                transfer_mode: transitus_core::model::TransferMode::default(),
                ..Default::default()
            }),
            schema_version: Session::SCHEMA_VERSION,
            terminal: TerminalSettings::default(),
            order: None,
        }
    }

    struct Fixture {
        _dir: tempfile::TempDir,
        store: ProfileStore<SshConfigProfile>,
        sessions: TypedStore<Session>,
    }

    fn fixture() -> Fixture {
        let dir = tempfile::tempdir().expect("tempdir");
        Fixture {
            store: ProfileStore::open(dir.path()).expect("open"),
            sessions: TypedStore::open(dir.path(), 1).expect("open sessions"),
            _dir: dir,
        }
    }

    fn profile(store: &ProfileStore<SshConfigProfile>, name: &str) -> SshConfigProfile {
        let profile = SshConfigProfile::blank(name.to_owned());
        store.save(&profile).expect("save");
        profile
    }

    #[test]
    fn the_list_is_sorted_by_name_ignoring_case() {
        let f = fixture();
        profile(&f.store, "beta");
        profile(&f.store, "Alpha");
        profile(&f.store, "gamma");

        let names: Vec<String> = f
            .store
            .list()
            .expect("list")
            .into_iter()
            .map(|entry| entry.name)
            .collect();

        assert_eq!(names, ["Alpha", "beta", "gamma"]);
    }

    #[test]
    fn a_profile_no_session_uses_is_deleted() {
        let f = fixture();
        let doomed = profile(&f.store, "doomed");
        f.sessions
            .save(&ssh_session("unrelated", None))
            .expect("save");

        f.store.delete(doomed.id, None).expect("delete");

        assert!(f.store.list().expect("list").is_empty());
    }

    #[test]
    fn a_profile_a_saved_session_uses_cannot_be_deleted_without_a_replacement() {
        let f = fixture();
        let used = profile(&f.store, "used");
        let session = ssh_session("core-sw", Some(used.id));
        f.sessions.save(&session).expect("save");

        let result = f.store.delete(used.id, None);

        assert_eq!(
            result,
            Err(DeleteError::Referenced(vec![Referrer {
                id: session.id,
                name: "core-sw".to_owned()
            }]))
        );
        assert!(f.store.load(used.id).is_ok(), "the profile is still there");
    }

    #[test]
    fn deleting_with_a_replacement_repoints_the_sessions_first() {
        let f = fixture();
        let used = profile(&f.store, "used");
        let other = profile(&f.store, "other");
        let session = ssh_session("core-sw", Some(used.id));
        f.sessions.save(&session).expect("save");

        f.store
            .delete(used.id, Some(Some(other.id)))
            .expect("delete");

        let stored = f.sessions.load(session.id).expect("load").into_value();
        assert_eq!(SshConfigProfile::referenced_by(&stored), Some(other.id));
        assert!(f.store.load(used.id).is_err());
    }

    #[test]
    fn use_default_is_a_valid_replacement() {
        let f = fixture();
        let used = profile(&f.store, "used");
        let session = ssh_session("core-sw", Some(used.id));
        f.sessions.save(&session).expect("save");

        f.store.delete(used.id, Some(None)).expect("delete");

        let stored = f.sessions.load(session.id).expect("load").into_value();
        assert_eq!(SshConfigProfile::referenced_by(&stored), None);
    }

    #[test]
    fn a_replacement_that_is_missing_or_the_deleted_profile_is_refused() {
        let f = fixture();
        let used = profile(&f.store, "used");
        f.sessions
            .save(&ssh_session("core-sw", Some(used.id)))
            .expect("save");

        for bad in [used.id, SshConfigProfileId::random()] {
            assert_eq!(
                f.store.delete(used.id, Some(Some(bad))),
                Err(DeleteError::ReplacementInvalid)
            );
        }
        assert!(f.store.load(used.id).is_ok());
    }

    #[test]
    fn an_unreadable_session_file_blocks_the_delete() {
        let f = fixture();
        let doomed = profile(&f.store, "doomed");
        let path = f
            .sessions
            .dir()
            .join(format!("{}.toml", SessionId::random().0));
        std::fs::write(path, "not toml at all {{{").expect("write");

        assert_eq!(
            f.store.delete(doomed.id, None),
            Err(DeleteError::SessionsUnreadable)
        );
        assert!(f.store.load(doomed.id).is_ok());
    }

    #[test]
    fn a_color_profile_no_session_uses_is_never_blocked() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store: ProfileStore<ColorProfile> = ProfileStore::open(dir.path()).expect("open");
        let color = ColorProfile::blank("Solarized".to_owned());
        store.save(&color).expect("save");
        TypedStore::<Session>::open(dir.path(), 1)
            .expect("open")
            .save(&ssh_session("s", None))
            .expect("save");

        store.delete(color.id, None).expect("delete");

        assert!(store.list().expect("list").is_empty());
    }

    fn terminal_session(name: &str, terminal: TerminalSettings) -> Session {
        Session {
            terminal,
            ..ssh_session(name, None)
        }
    }

    #[test]
    fn a_terminal_profile_a_session_uses_asks_first_and_is_cleared_on_delete() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store: ProfileStore<ColorProfile> = ProfileStore::open(dir.path()).expect("open");
        let sessions = TypedStore::<Session>::open(dir.path(), 1).expect("open sessions");
        let used = ColorProfile::blank("used".to_owned());
        store.save(&used).expect("save");
        let other = ColorProfile::blank("other".to_owned());
        store.save(&other).expect("save");
        let session = terminal_session(
            "core-sw",
            TerminalSettings {
                color_profile: Some(used.id),
                highlight_profile: Some(HighlightProfileId::random()),
                ..TerminalSettings::default()
            },
        );
        sessions.save(&session).expect("save");

        assert_eq!(
            store.delete(used.id, None),
            Err(DeleteError::Referenced(vec![Referrer {
                id: session.id,
                name: "core-sw".to_owned()
            }]))
        );
        store.delete(used.id, Some(None)).expect("delete");

        let stored = sessions.load(session.id).expect("load").into_value();
        assert_eq!(stored.terminal.color_profile, None);
        assert_eq!(
            stored.terminal.highlight_profile, session.terminal.highlight_profile,
            "the other terminal choices stay"
        );
        assert!(store.load(used.id).is_err());
        assert!(store.load(other.id).is_ok());
    }

    #[test]
    fn highlight_and_keepalive_profiles_are_guarded_over_the_terminal_settings() {
        let dir = tempfile::tempdir().expect("tempdir");
        let highlights: ProfileStore<HighlightProfile> =
            ProfileStore::open(dir.path()).expect("open");
        let keepalives: ProfileStore<KeepaliveProfile> =
            ProfileStore::open(dir.path()).expect("open");
        let sessions = TypedStore::<Session>::open(dir.path(), 1).expect("open sessions");
        let highlight = HighlightProfile::blank("errors".to_owned());
        highlights.save(&highlight).expect("save");
        let keepalive = KeepaliveProfile::blank("quiet".to_owned());
        keepalives.save(&keepalive).expect("save");
        let session = terminal_session(
            "core-sw",
            TerminalSettings {
                highlight_profile: Some(highlight.id),
                keepalive_profile: Some(keepalive.id),
                ..TerminalSettings::default()
            },
        );
        sessions.save(&session).expect("save");

        assert!(matches!(
            highlights.delete(highlight.id, None),
            Err(DeleteError::Referenced(_))
        ));
        assert!(matches!(
            keepalives.delete(keepalive.id, None),
            Err(DeleteError::Referenced(_))
        ));
        highlights.delete(highlight.id, Some(None)).expect("delete");
        keepalives.delete(keepalive.id, Some(None)).expect("delete");

        let stored = sessions.load(session.id).expect("load").into_value();
        assert_eq!(stored.terminal, TerminalSettings::default());
    }

    #[test]
    fn reassigning_a_terminal_profile_reports_whether_it_changed() {
        let mut session = ssh_session("s", None);
        let id = ColorProfileId::random();

        assert!(ColorProfile::reassign(&mut session, Some(id)));
        assert!(!ColorProfile::reassign(&mut session, Some(id)), "no-op");
        assert_eq!(ColorProfile::referenced_by(&session), Some(id));
        assert_eq!(HighlightProfile::referenced_by(&session), None);
    }

    #[test]
    fn reassigning_leaves_other_protocols_alone() {
        let mut session = ssh_session("s", None);
        let id = SshConfigProfileId::random();
        assert!(SshConfigProfile::reassign(&mut session, Some(id)));
        assert!(!SshConfigProfile::reassign(&mut session, Some(id)), "no-op");
        assert_eq!(SshConfigProfile::referenced_by(&session), Some(id));
    }
}
