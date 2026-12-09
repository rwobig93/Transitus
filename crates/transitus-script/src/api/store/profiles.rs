//! Profile writes: create, update and delete of the fifteen profile kinds (the six terminal
//! and button bar kinds and the nine protocol kinds) and the default of the button bar and the
//! protocol kinds (the other kinds have none of their own: the protocol default profiles name
//! theirs), over `transitus_core::profiles` so the name rules, the validators and the delete
//! guard are the ones the profile editors use. The protocol kinds are also held to the admin
//! locks, the connect-through loop check and the cleartext rule.

use transitus_core::model::{
    ButtonBar, ColorProfile, FtpProtocolProfile, HighlightProfile, KeepaliveProfile,
    KeyMappingProfile, LocalShellProtocolProfile, ProfileProtocol, ProtocolProfileId,
    RdpProtocolProfile, ScpProtocolProfile, SerialProtocolProfile, SftpProtocolProfile,
    SshConfigProfile, SshProtocolProfile, TelnetProtocolProfile, VncProtocolProfile,
};
use transitus_core::profiles::protocol::{ProtocolKind, ProtocolProfileValidator};
use transitus_core::profiles::{
    ConnectChange, DefaultChange, DeleteError, NameProblem, ProfileKind as CoreKind, ProfileLayer,
    ProfileValidator, Profiles, ReadOnly, Referrer, SaveError,
};
use transitus_core::storage::StoredEntity;
use uuid::Uuid;

use super::{ApiStore, missing, valid_name, valid_tags};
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

    /// Stores `profile` under a new id.
    pub fn create_profile(
        &self,
        kind: ProfileKind,
        profile: NewProfile,
    ) -> Result<Profile, ApiError> {
        by_kind!(kind, P => self.write::<P>(Self::of_kind::<P>(profile.0)?.stamped(Uuid::new_v4())))
    }

    /// Replaces profile `id` with `profile`.
    pub fn update_profile(
        &self,
        kind: ProfileKind,
        id: Uuid,
        profile: Profile,
    ) -> Result<Profile, ApiError> {
        by_kind!(kind, P => {
            let profile = Self::of_kind::<P>(profile)?;
            self.get::<P>(id)?;
            self.write::<P>(profile.stamped(id))
        })
    }

    /// Deletes profile `id`. Sessions that use it are pointed at `replacement`, or at the
    /// default when `use_default` (for a kind without one of its own, at what they inherit);
    /// with neither, the delete is refused while any use it.
    pub fn delete_profile(
        &self,
        kind: ProfileKind,
        id: Uuid,
        replacement: Option<Uuid>,
        use_default: bool,
    ) -> Result<ProfileDeleted, ApiError> {
        if replacement.is_some() && use_default {
            return Err(ApiError::invalid(
                "name a replacement or use_default, not both",
            ));
        }
        by_kind!(kind, P => self.remove::<P>(id, replacement, use_default))
    }

    /// Makes profile `id` the default of `kind`; `None` leaves no default. Refused for a kind
    /// whose default is a unit of the protocol default profiles.
    pub fn set_default_profile(&self, kind: ProfileKind, id: Option<Uuid>) -> Result<(), ApiError> {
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

    /// Saves `profile` as the store's save-time checks allow.
    fn write<P: ApiProfile>(&self, mut profile: P) -> Result<Profile, ApiError> {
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
        if let Some(layer) = profile.layer() {
            self.check_protocol_profile(&layer)?;
        }
        profiles
            .store
            .save_validated(&profile, P::validator(&self.validators))
            .map_err(save_error)?;
        self.announce(Event::ProfileChanged {
            kind: P::KIND,
            id: P::id_uuid(profile.id()),
        });
        Ok(profile.wrap())
    }

    fn remove<P: ApiProfile>(
        &self,
        id: Uuid,
        replacement: Option<Uuid>,
        use_default: bool,
    ) -> Result<ProfileDeleted, ApiError> {
        let mut profiles = self.open_profiles::<P>()?;
        let profile_id = P::id_from_uuid(id);
        profiles
            .store
            .load(profile_id)
            .map_err(|err| missing(err, "profile", id))?;
        read_only(profiles.store.read_only_reason(profile_id))?;
        let reassign = match (replacement, use_default) {
            (Some(to), _) => Some(Some(P::id_from_uuid(to))),
            (None, true) => Some(None),
            (None, false) => None,
        };
        if let (Some(_), Some(to)) = (P::protocol(), reassign) {
            let users = profiles.store.referrers(profile_id).map_err(delete_error)?;
            self.check_reassignment(&users, to.map(P::id_uuid))?;
        }
        let outcome = profiles
            .delete(profile_id, reassign)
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
    fn check_reassignment(&self, users: &[Referrer], to: Option<Uuid>) -> Result<(), ApiError> {
        let profiles = self.profile_set();
        for user in users {
            let previous = self.load_session(user.id)?;
            let mut next = previous.clone();
            next.protocol_profile = to.map(ProtocolProfileId);
            self.policy.check(&profiles, Some(&previous), &next)?;
            self.check_connect_through(&profiles, ConnectChange::Session(&next))?;
        }
        Ok(())
    }

    /// Refuses making `profile` the default of `protocol` while it turns on a locked feature or
    /// would make a session connect through itself.
    fn check_default(
        &self,
        protocol: ProfileProtocol,
        profile: Option<ProtocolProfileId>,
    ) -> Result<(), ApiError> {
        let profiles = self.profile_set();
        if let Some(layer) = profile.and_then(|id| profiles.profile(id)) {
            self.policy.profiles().check(None, layer)?;
        }
        self.check_connect_through(&profiles, ConnectChange::Default { protocol, profile })
    }

    fn default_to<P: ApiProfile>(&self, id: Option<Uuid>) -> Result<(), ApiError> {
        Self::keeps_default::<P>()?;
        let mut profiles = self.open_profiles::<P>()?;
        if let Some(id) = id {
            profiles
                .store
                .load(P::id_from_uuid(id))
                .map_err(|err| missing(err, "profile", id))?;
        }
        if let Some(protocol) = P::protocol() {
            self.check_default(protocol, id.map(ProtocolProfileId))?;
        }
        profiles
            .set_default(id.map(P::id_from_uuid))
            .map_err(|err| ApiError::new(ErrorKind::Storage, err.0))?;
        self.announce(Event::ProfileDefaultChanged { kind: P::KIND });
        Ok(())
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
