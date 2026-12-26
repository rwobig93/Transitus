//! Profile writes: create, update and delete of the fifteen profile kinds (the six terminal
//! and button bar kinds and the nine protocol kinds) and the default of the button bar and the
//! protocol kinds (the other kinds have none of their own: the protocol default profiles name
//! theirs), over `transitus_core::profiles` so the name rules, the validators and the delete
//! guard are the ones the profile editors use. The protocol kinds are also held to the admin
//! locks, the connect-through loop check and the cleartext rule.

use transitus_core::button_bar::{ButtonAction, EscapedString};
use transitus_core::model::{
    Button, ButtonBar, ColorProfile, FtpProtocolProfile, HighlightProfile, KeepaliveProfile,
    KeyMappingProfile, LocalShellProtocolProfile, ProfileProtocol, ProtocolProfileId,
    RdpProtocolProfile, ScpProtocolProfile, SerialProtocolProfile, SftpProtocolProfile,
    SshConfigProfile, SshProtocolProfile, TelnetProtocolProfile, VncProtocolProfile,
};
use transitus_core::profiles::protocol::credential_reach::ReachChange;
use transitus_core::profiles::protocol::{ProtocolKind, ProtocolProfileValidator};
use transitus_core::profiles::{
    ConnectChange, DefaultChange, DeleteError, NameProblem, ProfileKind as CoreKind, ProfileLayer,
    ProfileValidator, Profiles, ReadOnly, Referrer, SaveError,
};
use transitus_core::storage::StoredEntity;
use uuid::Uuid;

use super::{ApiStore, ButtonEntry, PendingWrite, Stored, missing, valid_name, valid_tags};
use crate::api::error::{ApiError, ErrorKind};
use crate::api::model::{Event, NewProfile, Profile, ProfileDeleted, ProfileKind, ProfileSummary};
use crate::api::validators::ProfileValidators;

/// How many session names a refused delete lists.
const NAMED_USERS: usize = 5;

/// What the API needs of a core profile type besides `transitus_core::profiles::ProfileKind`.
trait ApiProfile: CoreKind + Sized {
    const KIND: ProfileKind;

    fn wrap(self) -> Profile;

    /// The profile of this type in `profile`, if that is what it holds.
    fn unwrap(profile: Profile) -> Option<Self>;

    /// This profile with the id `id` and the current schema version.
    fn stamped(self, id: Uuid) -> Self;

    fn validator(validators: &ProfileValidators) -> &dyn ProfileValidator<Self>;

    /// The protocol this kind serves; `None` for the kinds that are not protocol profiles.
    fn protocol() -> Option<ProfileProtocol> {
        None
    }

    /// This profile as the resolver reads it, for the protocol kinds the lock, loop and
    /// cleartext checks apply to.
    fn layer(&self) -> Option<ProfileLayer> {
        None
    }

    /// The session tags the profile is applied by; `None` for the kinds without tags.
    fn tags_mut(&mut self) -> Option<&mut Vec<String>> {
        None
    }
}

/// The parts of [`ApiProfile`] every kind writes the same way.
macro_rules! profile_plumbing {
    ($ty:ty, $variant:ident) => {
        const KIND: ProfileKind = ProfileKind::$variant;

        fn wrap(self) -> Profile {
            Profile::$variant(self)
        }

        fn unwrap(profile: Profile) -> Option<Self> {
            let Profile::$variant(inner) = profile else {
                return None;
            };
            Some(inner)
        }

        fn stamped(mut self, id: Uuid) -> Self {
            self.id = <$ty as StoredEntity>::id_from_uuid(id);
            self.schema_version = <$ty>::SCHEMA_VERSION;
            self
        }
    };
}

macro_rules! api_profile {
    ($ty:ty, $variant:ident, protocol) => {
        impl ApiProfile for $ty {
            profile_plumbing!($ty, $variant);

            fn validator(_: &ProfileValidators) -> &dyn ProfileValidator<Self> {
                &ProtocolProfileValidator
            }

            fn protocol() -> Option<ProfileProtocol> {
                Some(<$ty as ProtocolKind>::PROTOCOL)
            }

            fn layer(&self) -> Option<ProfileLayer> {
                Some(ProfileLayer::from(self))
            }

            fn tags_mut(&mut self) -> Option<&mut Vec<String>> {
                Some(&mut self.tags)
            }
        }
    };
    ($ty:ty, $variant:ident, $validator:ident) => {
        impl ApiProfile for $ty {
            profile_plumbing!($ty, $variant);

            fn validator(validators: &ProfileValidators) -> &dyn ProfileValidator<Self> {
                &*validators.$validator
            }
        }
    };
}

api_profile!(ColorProfile, Color, color);
api_profile!(HighlightProfile, Highlight, highlight);
api_profile!(KeepaliveProfile, Keepalive, keepalive);
api_profile!(KeyMappingProfile, KeyMapping, key_mapping);
api_profile!(SshConfigProfile, SshConfig, ssh_config);
api_profile!(ButtonBar, ButtonBar, button_bar);
api_profile!(SshProtocolProfile, ProtocolSsh, protocol);
api_profile!(SftpProtocolProfile, ProtocolSftp, protocol);
api_profile!(ScpProtocolProfile, ProtocolScp, protocol);
api_profile!(TelnetProtocolProfile, ProtocolTelnet, protocol);
api_profile!(SerialProtocolProfile, ProtocolSerial, protocol);
api_profile!(RdpProtocolProfile, ProtocolRdp, protocol);
api_profile!(VncProtocolProfile, ProtocolVnc, protocol);
api_profile!(FtpProtocolProfile, ProtocolFtp, protocol);
api_profile!(LocalShellProtocolProfile, ProtocolLocalShell, protocol);

/// Runs `$body` with `$p` the core type of `$kind`.
macro_rules! by_kind {
    ($kind:expr, $p:ident => $body:expr) => {
        match $kind {
            ProfileKind::Color => {
                type $p = ColorProfile;
                $body
            }
            ProfileKind::Highlight => {
                type $p = HighlightProfile;
                $body
            }
            ProfileKind::Keepalive => {
                type $p = KeepaliveProfile;
                $body
            }
            ProfileKind::KeyMapping => {
                type $p = KeyMappingProfile;
                $body
            }
            ProfileKind::SshConfig => {
                type $p = SshConfigProfile;
                $body
            }
            ProfileKind::ButtonBar => {
                type $p = ButtonBar;
                $body
            }
            ProfileKind::ProtocolSsh => {
                type $p = SshProtocolProfile;
                $body
            }
            ProfileKind::ProtocolSftp => {
                type $p = SftpProtocolProfile;
                $body
            }
            ProfileKind::ProtocolScp => {
                type $p = ScpProtocolProfile;
                $body
            }
            ProfileKind::ProtocolTelnet => {
                type $p = TelnetProtocolProfile;
                $body
            }
            ProfileKind::ProtocolSerial => {
                type $p = SerialProtocolProfile;
                $body
            }
            ProfileKind::ProtocolRdp => {
                type $p = RdpProtocolProfile;
                $body
            }
            ProfileKind::ProtocolVnc => {
                type $p = VncProtocolProfile;
                $body
            }
            ProfileKind::ProtocolFtp => {
                type $p = FtpProtocolProfile;
                $body
            }
            ProfileKind::ProtocolLocalShell => {
                type $p = LocalShellProtocolProfile;
                $body
            }
        }
    };
}

/// A profile about to be created or replaced.
pub(in crate::api) struct ProfileWrite {
    profile: Profile,
    /// Set for the protocol kinds, which can hold logins.
    layer: Option<(ProfileLayer, Stored)>,
    /// Filled for a button bar.
    button_entries: Vec<ButtonEntry>,
}

impl PendingWrite for ProfileWrite {
    type Saved = Profile;

    fn button_entries(&self) -> &[ButtonEntry] {
        &self.button_entries
    }

    fn reach(&self) -> Option<(ReachChange<'_>, &Stored)> {
        let (layer, stored) = self.layer.as_ref()?;
        Some((ReachChange::Connect(ConnectChange::Profile(layer)), stored))
    }

    fn save(self, store: &ApiStore) -> Result<Profile, ApiError> {
        by_kind!(self.profile.kind(), P => {
            store.save_profile::<P>(ApiStore::of_kind(self.profile)?)
        })
    }
}

/// A profile about to be deleted.
pub(in crate::api) struct ProfileRemoval {
    kind: ProfileKind,
    id: Uuid,
    /// What its sessions use instead (`Some(None)`: the default).
    reassign: Option<Option<Uuid>>,
    /// Set for a protocol profile, unless sessions still use it and the delete is refused.
    stored: Option<Stored>,
}

impl PendingWrite for ProfileRemoval {
    type Saved = ProfileDeleted;

    fn reach(&self) -> Option<(ReachChange<'_>, &Stored)> {
        let change = ReachChange::ProfileRemoved {
            profile: ProtocolProfileId(self.id),
            reassign: self.reassign.flatten().map(ProtocolProfileId),
        };
        Some((change, self.stored.as_ref()?))
    }

    fn save(self, store: &ApiStore) -> Result<ProfileDeleted, ApiError> {
        by_kind!(self.kind, P => store.remove::<P>(self.id, self.reassign))
    }
}

/// A default profile about to be set or cleared.
pub(in crate::api) struct DefaultWrite {
    kind: ProfileKind,
    id: Option<Uuid>,
    /// Set for the protocol kinds.
    stored: Option<(ProfileProtocol, Stored)>,
}

impl PendingWrite for DefaultWrite {
    type Saved = ();

    fn reach(&self) -> Option<(ReachChange<'_>, &Stored)> {
        let (protocol, stored) = self.stored.as_ref()?;
        let change = ConnectChange::Default {
            protocol: *protocol,
            profile: self.id.map(ProtocolProfileId),
        };
        Some((ReachChange::Connect(change), stored))
    }

    fn save(self, store: &ApiStore) -> Result<(), ApiError> {
        by_kind!(self.kind, P => store.save_default::<P>(self.id))
    }
}

impl ApiStore {
    /// The profiles of `kind` by id and name, the built-in ones included.
    pub fn profiles(&self, kind: ProfileKind) -> Result<Vec<ProfileSummary>, ApiError> {
        by_kind!(kind, P => self.summaries::<P>())
    }

    pub fn profile(&self, kind: ProfileKind, id: Uuid) -> Result<Profile, ApiError> {
        by_kind!(kind, P => self.get::<P>(id))
    }

    fn summaries<P: ApiProfile>(&self) -> Result<Vec<ProfileSummary>, ApiError> {
        let mut summaries: Vec<ProfileSummary> = self
            .open_profiles::<P>()?
            .store
            .list()?
            .into_iter()
            .map(|entry| ProfileSummary {
                id: P::id_uuid(entry.id),
                name: entry.name,
                builtin: entry.builtin,
                managed: entry.managed,
            })
            .collect();
        summaries.sort_by(|a, b| a.name.cmp(&b.name).then(a.id.cmp(&b.id)));
        Ok(summaries)
    }

    /// `profile` to store under a new id.
    pub(in crate::api) fn new_profile(
        &self,
        kind: ProfileKind,
        profile: NewProfile,
    ) -> Result<ProfileWrite, ApiError> {
        by_kind!(kind, P => self.write::<P>(Self::of_kind::<P>(profile.0)?.stamped(Uuid::new_v4())))
    }

    /// Profile `id` to replace with `profile`.
    pub(in crate::api) fn changed_profile(
        &self,
        kind: ProfileKind,
        id: Uuid,
        profile: Profile,
    ) -> Result<ProfileWrite, ApiError> {
        by_kind!(kind, P => {
            let profile = Self::of_kind::<P>(profile)?;
            self.get::<P>(id)?;
            self.write::<P>(profile.stamped(id))
        })
    }

    /// Profile `id` to delete. Sessions that use it are pointed at `replacement`, or at the
    /// default when `use_default` (for a kind without one of its own, at what they inherit);
    /// with neither, the delete is refused while any use it.
    pub(in crate::api) fn removed_profile(
        &self,
        kind: ProfileKind,
        id: Uuid,
        replacement: Option<Uuid>,
        use_default: bool,
    ) -> Result<ProfileRemoval, ApiError> {
        if replacement.is_some() && use_default {
            return Err(ApiError::invalid(
                "name a replacement or use_default, not both",
            ));
        }
        let reassign = match (replacement, use_default) {
            (Some(to), _) => Some(Some(to)),
            (None, true) => Some(None),
            (None, false) => None,
        };
        by_kind!(kind, P => self.removal::<P>(id, reassign))
    }

    /// Profile `id` to make the default of `kind`; `None` leaves no default. Refused for a kind
    /// whose default is a unit of the protocol default profiles.
    pub(in crate::api) fn changed_default(
        &self,
        kind: ProfileKind,
        id: Option<Uuid>,
    ) -> Result<DefaultWrite, ApiError> {
        by_kind!(kind, P => self.default_to::<P>(id))
    }

    /// The default profile of `kind` by id and name; an id that no longer loads reads as none.
    /// Refused for a kind whose default is a unit of the protocol default profiles.
    pub fn default_profile(&self, kind: ProfileKind) -> Result<Option<ProfileSummary>, ApiError> {
        by_kind!(kind, P => self.default_summary::<P>())
    }

    /// Refuses a kind without a default of its own, naming the protocol profile kinds that hold
    /// it now.
    fn keeps_default<P: ApiProfile>() -> Result<(), ApiError> {
        if Profiles::<P>::KEEPS_DEFAULT {
            return Ok(());
        }
        let protocols: Vec<&str> = P::DEFAULT_IN
            .iter()
            .map(|protocol| ProfileKind::of_protocol(*protocol).as_str())
            .collect();
        Err(ApiError::invalid(format!(
            "`{}` profiles have no default of their own: defaults moved to protocol profiles; \
             set the profile on the default profile of the kinds {}",
            P::KIND.as_str(),
            protocols.join(", ")
        )))
    }

    fn default_summary<P: ApiProfile>(&self) -> Result<Option<ProfileSummary>, ApiError> {
        Self::keeps_default::<P>()?;
        let profiles = self.open_profiles::<P>()?;
        let Some(id) = profiles.default_id() else {
            return Ok(None);
        };
        let read_only = profiles.store.read_only_reason(id);
        Ok(profiles.store.load(id).ok().map(|loaded| ProfileSummary {
            id: P::id_uuid(id),
            name: loaded.name().to_owned(),
            builtin: read_only == Some(ReadOnly::BuiltIn),
            managed: read_only == Some(ReadOnly::Managed),
        }))
    }

    fn open_profiles<P: ApiProfile>(&self) -> Result<Profiles<P>, ApiError> {
        Ok(Profiles::open(&self.root)?.with_provided(&self.provided))
    }

    /// The `P` inside `profile`, or why it is not one.
    fn of_kind<P: ApiProfile>(profile: Profile) -> Result<P, ApiError> {
        let found = profile.kind();
        P::unwrap(profile).ok_or_else(|| {
            ApiError::invalid(format!(
                "the profile is a `{}` profile but the kind is `{}`",
                found.as_str(),
                P::KIND.as_str()
            ))
        })
    }

    fn get<P: ApiProfile>(&self, id: Uuid) -> Result<Profile, ApiError> {
        let profiles = self.open_profiles::<P>()?;
        let loaded = profiles
            .store
            .load(P::id_from_uuid(id))
            .map_err(|err| missing(err, "profile", id))?;
        Ok(loaded.wrap())
    }

    /// `profile` as it would be saved, held to the checks the store does not make itself.
    fn write<P: ApiProfile>(&self, mut profile: P) -> Result<ProfileWrite, ApiError> {
        let profiles = self.open_profiles::<P>()?;
        read_only(profiles.store.read_only_reason(profile.id()))?;
        let name = valid_name(profile.name().to_owned())?;
        profile.set_name(name);
        let stored_tags = profiles
            .store
            .load(profile.id())
            .ok()
            .and_then(|mut stored| stored.tags_mut().map(std::mem::take));
        if let Some(tags) = profile.tags_mut()
            && stored_tags.as_ref() != Some(tags)
        {
            *tags = valid_tags(std::mem::take(tags))?;
        }
        let layer = match profile.layer() {
            Some(layer) => {
                let stored = self.check_protocol_profile(&layer)?;
                Some((layer, stored))
            }
            None => None,
        };
        let profile = profile.wrap();
        let button_entries = match &profile {
            Profile::ButtonBar(bar) => self.new_button_entries(bar)?,
            _ => Vec::new(),
        };
        Ok(ProfileWrite {
            profile,
            layer,
            button_entries,
        })
    }

    /// The vault entries the buttons of `bar` type with a text the stored bar does not have.
    fn new_button_entries(&self, bar: &ButtonBar) -> Result<Vec<ButtonEntry>, ApiError> {
        let stored = self.open_profiles::<ButtonBar>()?.store.load(bar.id).ok();
        let stored: Vec<&EscapedString> = stored
            .iter()
            .flat_map(|stored| &stored.buttons)
            .filter_map(sent_text)
            .collect();
        Ok(bar
            .buttons
            .iter()
            .filter_map(|button| Some((button, sent_text(button)?)))
            .filter(|(_, text)| !stored.contains(text))
            .flat_map(|(button, text)| {
                text.credentials().into_iter().map(|entry| ButtonEntry {
                    button: button.label.clone(),
                    entry,
                })
            })
            .collect())
    }

    /// Saves `profile` as the store's save-time checks allow.
    fn save_profile<P: ApiProfile>(&self, profile: P) -> Result<Profile, ApiError> {
        self.open_profiles::<P>()?
            .store
            .save_validated(&profile, P::validator(&self.validators))
            .map_err(save_error)?;
        self.announce(Event::ProfileChanged {
            kind: P::KIND,
            id: P::id_uuid(profile.id()),
        });
        Ok(profile.wrap())
    }

    fn removal<P: ApiProfile>(
        &self,
        id: Uuid,
        reassign: Option<Option<Uuid>>,
    ) -> Result<ProfileRemoval, ApiError> {
        let profiles = self.open_profiles::<P>()?;
        let profile_id = P::id_from_uuid(id);
        profiles
            .store
            .load(profile_id)
            .map_err(|err| missing(err, "profile", id))?;
        read_only(profiles.store.read_only_reason(profile_id))?;
        let mut stored = None;
        if P::protocol().is_some() {
            let users = profiles.store.referrers(profile_id).map_err(delete_error)?;
            let now = self.stored();
            if let Some(to) = reassign {
                self.check_reassignment(&now, &users, to)?;
            }
            stored = (reassign.is_some() || users.is_empty()).then_some(now);
        }
        Ok(ProfileRemoval {
            kind: P::KIND,
            id,
            reassign,
            stored,
        })
    }

    fn remove<P: ApiProfile>(
        &self,
        id: Uuid,
        reassign: Option<Option<Uuid>>,
    ) -> Result<ProfileDeleted, ApiError> {
        let reassign = reassign.map(|to| to.map(P::id_from_uuid));
        let outcome = self
            .open_profiles::<P>()?
            .delete(P::id_from_uuid(id), reassign)
            .map_err(delete_error)?;
        self.announce(Event::ProfileChanged { kind: P::KIND, id });
        match outcome.default {
            DefaultChange::Kept => {}
            DefaultChange::Cleared => {
                self.announce(Event::ProfileDefaultChanged { kind: P::KIND });
            }
            DefaultChange::Failed(err) => {
                return Err(ApiError::new(
                    ErrorKind::Storage,
                    format!(
                        "the profile was deleted but the default could not be cleared: {}",
                        err.0
                    ),
                ));
            }
        }
        Ok(ProfileDeleted {
            reassigned: u32::try_from(outcome.reassigned).unwrap_or(u32::MAX),
        })
    }

    /// Refuses pointing the sessions `users` at protocol profile `to` (the default profile of
    /// their protocol when `None`) when that turns on a locked feature for one of them or makes
    /// one connect through itself.
    fn check_reassignment(
        &self,
        stored: &Stored,
        users: &[Referrer],
        to: Option<Uuid>,
    ) -> Result<(), ApiError> {
        for user in users {
            let previous = self.load_session(user.id)?;
            let mut next = previous.clone();
            next.protocol_profile = to.map(ProtocolProfileId);
            self.policy
                .check(&stored.profiles, Some(&previous), &next)?;
            Self::check_connect_through(stored, ConnectChange::Session(&next))?;
        }
        Ok(())
    }

    /// Refuses making `profile` the default of `protocol` while it turns on a locked feature or
    /// would make a session connect through itself; returns what it was checked against.
    fn check_default(
        &self,
        protocol: ProfileProtocol,
        profile: Option<ProtocolProfileId>,
    ) -> Result<Stored, ApiError> {
        let stored = self.stored();
        if let Some(layer) = profile.and_then(|id| stored.profiles.profile(id)) {
            self.policy.profiles().check(None, layer)?;
        }
        Self::check_connect_through(&stored, ConnectChange::Default { protocol, profile })?;
        Ok(stored)
    }

    fn default_to<P: ApiProfile>(&self, id: Option<Uuid>) -> Result<DefaultWrite, ApiError> {
        Self::keeps_default::<P>()?;
        if let Some(id) = id {
            self.open_profiles::<P>()?
                .store
                .load(P::id_from_uuid(id))
                .map_err(|err| missing(err, "profile", id))?;
        }
        let stored = match P::protocol() {
            Some(protocol) => {
                let stored = self.check_default(protocol, id.map(ProtocolProfileId))?;
                Some((protocol, stored))
            }
            None => None,
        };
        Ok(DefaultWrite {
            kind: P::KIND,
            id,
            stored,
        })
    }

    fn save_default<P: ApiProfile>(&self, id: Option<Uuid>) -> Result<(), ApiError> {
        self.open_profiles::<P>()?
            .set_default(id.map(P::id_from_uuid))
            .map_err(|err| ApiError::new(ErrorKind::Storage, err.0))?;
        self.announce(Event::ProfileDefaultChanged { kind: P::KIND });
        Ok(())
    }
}

/// The text a button types; the arguments of a script hook are taken as they are written.
fn sent_text(button: &Button) -> Option<&EscapedString> {
    match &button.action {
        ButtonAction::SendString(text) => Some(text),
        ButtonAction::RunScriptHook(_) => None,
    }
}

const BUILTIN_READ_ONLY: &str = "built-in profiles are read-only; duplicate one to change it";
const MANAGED_READ_ONLY: &str =
    "profile is provided by your administrator and is read-only; duplicate it to change it";

/// Refuses a write to a profile that cannot change, saying why.
fn read_only(reason: Option<ReadOnly>) -> Result<(), ApiError> {
    match reason {
        Some(ReadOnly::BuiltIn) => Err(ApiError::invalid(BUILTIN_READ_ONLY)),
        Some(ReadOnly::Managed) => Err(ApiError::invalid(MANAGED_READ_ONLY)),
        None => Ok(()),
    }
}

fn save_error(err: SaveError) -> ApiError {
    match err {
        SaveError::Name(NameProblem::Empty) => ApiError::invalid("the name is empty"),
        SaveError::Name(NameProblem::TooLong) => ApiError::invalid(format!(
            "the name is longer than {} characters",
            transitus_core::profiles::MAX_NAME_CHARS
        )),
        SaveError::Name(NameProblem::Taken) => {
            ApiError::invalid("another profile of this kind already has that name")
        }
        SaveError::BuiltIn => ApiError::invalid(BUILTIN_READ_ONLY),
        SaveError::Managed => ApiError::invalid(MANAGED_READ_ONLY),
        SaveError::Invalid(problems) => ApiError::invalid(problems.join("; ")),
        SaveError::Failed(message) => ApiError::new(ErrorKind::Storage, message),
    }
}

fn delete_error(err: DeleteError) -> ApiError {
    match err {
        DeleteError::BuiltIn => ApiError::invalid(BUILTIN_READ_ONLY),
        DeleteError::Managed => ApiError::invalid(MANAGED_READ_ONLY),
        DeleteError::Referenced(users) => {
            let names: Vec<&str> = users
                .iter()
                .take(NAMED_USERS)
                .map(|user| user.name.as_str())
                .collect();
            let more = users.len().saturating_sub(NAMED_USERS);
            let tail = if more > 0 {
                format!(" and {more} more")
            } else {
                String::new()
            };
            ApiError::invalid(format!(
                "{} saved sessions use this profile ({}{tail}); name a replacement or set use_default",
                users.len(),
                names.join(", ")
            ))
        }
        DeleteError::ReplacementInvalid => {
            ApiError::invalid("the replacement is the profile itself or does not exist")
        }
        DeleteError::SessionsUnreadable => ApiError::new(
            ErrorKind::Storage,
            "a session file could not be read, so whether it uses the profile is unknown",
        ),
        DeleteError::Failed(message) => ApiError::new(ErrorKind::Storage, message),
    }
}
