//! Finds what still uses a vault entry before it is deleted: saved sessions (their credential or
//! their proxy's, and those that sign in with it through one of their tags), protocol profiles
//! (their credential, hop or forward login), the app-wide default
//! proxy, the administrator's policy proxy, button bars (`{vault:<id>}` in a send) and library
//! scripts (a `vault = [...]` permission in the manifest). A place that cannot be read is
//! reported as not checked, never as unused.

use std::path::{Path, PathBuf};

use transitus_core::button_bar::ButtonAction;
use transitus_core::model::{ButtonBar, CredentialRef, ProfileProtocol, ProxyRef, Session, Tags};
use transitus_core::profiles::protocol::{
    PolicyBaseline, ProfileHolder, ProtocolProfileSet, ProtocolProfileUses, TagCredentials,
};
use transitus_core::settings::{self, AdminPolicy, PolicyIssue, ProxyMode};
use transitus_core::storage::{LoadError, TypedStore};
use transitus_script::api::EngineId;
use transitus_script::host::{EngineRegistry, Manifest, Script, ScriptLibrary};

use crate::session_lock::STORE_BACKUPS;
use crate::strings;

/// Reads the administrator's policy and the values it rejected.
type PolicyLoader = fn() -> (AdminPolicy, Vec<PolicyIssue>);

/// Where the places that can name a credential are stored.
#[derive(Clone, Debug)]
pub struct Sources {
    config_dir: PathBuf,
    data_dir: PathBuf,
    library_root: PathBuf,
    policy: PolicyLoader,
}

/// What uses a credential, per place; `None` for a place that could not be checked.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Uses {
    pub sessions: Option<usize>,
    /// The sessions that set no credential and sign in with this one through a tag.
    pub tagged_sessions: Option<usize>,
    /// The quoted names of the protocol profiles that hold the entry, a default one marked.
    pub protocol_profiles: Option<Vec<String>>,
    pub default_proxy: Option<bool>,
    pub policy_proxy: Option<bool>,
    pub button_bars: Option<usize>,
    pub scripts: Option<usize>,
}

impl Uses {
    /// Nothing was checked (the folders are not known).
    pub const UNKNOWN: Self = Self {
        sessions: None,
        tagged_sessions: None,
        protocol_profiles: None,
        default_proxy: None,
        policy_proxy: None,
        button_bars: None,
        scripts: None,
    };

    /// The places that use the credential, and the names of the places not checked.
    pub fn report(&self) -> (Vec<String>, Vec<&'static str>) {
        let mut used = Vec::new();
        let mut unchecked = Vec::new();
        match self.sessions {
            Some(0) => {}
            Some(count) => used.push(strings::vault_use_sessions(count)),
            None => unchecked.push(strings::VAULT_USE_SESSIONS_UNCHECKED),
        }
        match self.tagged_sessions {
            Some(0) => {}
            Some(count) => used.push(strings::vault_use_tagged_sessions(count)),
            None => unchecked.push(strings::VAULT_USE_TAGGED_SESSIONS_UNCHECKED),
        }
        match &self.protocol_profiles {
            Some(names) if names.is_empty() => {}
            Some(names) => used.push(strings::vault_use_protocol_profiles(names)),
            None => unchecked.push(strings::VAULT_USE_PROFILES_UNCHECKED),
        }
        match self.default_proxy {
            Some(false) => {}
            Some(true) => used.push(strings::VAULT_USE_DEFAULT_PROXY.to_owned()),
            None => unchecked.push(strings::VAULT_USE_DEFAULT_PROXY_UNCHECKED),
        }
        match self.policy_proxy {
            Some(false) => {}
            Some(true) => used.push(strings::VAULT_USE_POLICY_PROXY.to_owned()),
            None => unchecked.push(strings::VAULT_USE_POLICY_PROXY_UNCHECKED),
        }
        match self.button_bars {
            Some(0) => {}
            Some(count) => used.push(strings::vault_use_button_bars(count)),
            None => unchecked.push(strings::VAULT_USE_BUTTON_BARS_UNCHECKED),
        }
        match self.scripts {
            Some(0) => {}
            Some(count) => used.push(strings::vault_use_scripts(count)),
            None => unchecked.push(strings::VAULT_USE_SCRIPTS_UNCHECKED),
        }
        (used, unchecked)
    }
}

impl Sources {
    pub fn new(config_dir: &Path, data_dir: &Path) -> Self {
        Self::with_policy(config_dir, data_dir, AdminPolicy::load)
    }

    /// The tags of the saved sessions and of the protocol profiles, each once, in tag order; a
    /// file that cannot be read adds none. Reads every session file: run it off the UI thread.
    pub fn known_tags(&self) -> Vec<String> {
        let mut tags: Vec<String> = Vec::new();
        if let Ok(store) = TypedStore::<Session>::open(&self.data_dir, STORE_BACKUPS) {
            for id in store.list().unwrap_or_default() {
                if let Ok(loaded) = store.load(id) {
                    tags.extend(loaded.into_value().tags);
                }
            }
        }
        let profiles = ProtocolProfileSet::load(&self.data_dir, &PolicyBaseline::default());
        for protocol in ProfileProtocol::ALL {
            for profile in profiles.profiles_of(protocol) {
                tags.extend(profile.tags().iter().cloned());
            }
        }
        tags.sort_by(|a, b| Tags::order(a, b));
        tags.dedup();
        tags
    }

    /// Looks for library scripts in `root` instead of `<data dir>/scripts`.
    #[must_use]
    pub fn with_library_root(mut self, root: PathBuf) -> Self {
        self.library_root = root;
        self
    }

    /// Like [`Self::new`], reading the administrator's policy through `policy`.
    pub fn with_policy(config_dir: &Path, data_dir: &Path, policy: PolicyLoader) -> Self {
        Self {
            config_dir: config_dir.to_owned(),
            data_dir: data_dir.to_owned(),
            library_root: data_dir.join(ScriptLibrary::DIR_NAME),
            policy,
        }
    }

    /// What uses entry `id`; `tagged` are the vault's tagged entries, which decide what a
    /// session's tags pick.
    pub fn uses(&self, id: CredentialRef, tagged: &TagCredentials) -> Uses {
        Uses {
            sessions: self.sessions(id),
            tagged_sessions: self.tagged_sessions(id, tagged),
            protocol_profiles: self.protocol_profiles(id),
            default_proxy: self.default_proxy(id),
            policy_proxy: self.policy_proxy(id),
            button_bars: self.button_bars(id),
            scripts: self.scripts(id),
        }
    }

    fn sessions(&self, id: CredentialRef) -> Option<usize> {
        let store = TypedStore::<Session>::open(&self.data_dir, STORE_BACKUPS).ok()?;
        let mut count = 0;
        for session in store.list().ok()? {
            let session = store.load(session).ok()?.into_value();
            let proxy = session.protocol.proxy().and_then(ProxyRef::credential);
            let forward = session.protocol.ssh().is_some_and(|ssh| {
                ssh.options
                    .forwards
                    .iter()
                    .flatten()
                    .any(|forward| forward.socks_credential() == Some(id))
            });
            let gateway = session
                .protocol
                .rdp_gateway()
                .and_then(|gateway| gateway.credential.id());
            if session.protocol.credential() == Some(id)
                || proxy == Some(id)
                || gateway == Some(id)
                || forward
            {
                count += 1;
            }
        }
        Some(count)
    }

    /// The sessions whose resolved credential is `id` through one of their tags. Unknown while
    /// the vault's tags are.
    fn tagged_sessions(&self, id: CredentialRef, tagged: &TagCredentials) -> Option<usize> {
        if !tagged.is_known() {
            return None;
        }
        if !tagged.iter().any(|credential| credential.id == id) {
            return Some(0);
        }
        let store = TypedStore::<Session>::open(&self.data_dir, STORE_BACKUPS).ok()?;
        let profiles = ProtocolProfileSet::load(&self.data_dir, &PolicyBaseline::default())
            .with_tag_credentials(tagged.clone());
        let mut count = 0;
        for session in store.list().ok()? {
            let session = store.load(session).ok()?.into_value();
            let through_tag = profiles
                .resolve(&session)
                .tag_credential
                .is_some_and(|picked| picked.id == id);
            count += usize::from(through_tag);
        }
        Some(count)
    }

    /// The protocol profiles that hold `id`, sorted by name. Stored units only: a session that
    /// inherits the entry is covered by the profile it inherits from.
    fn protocol_profiles(&self, id: CredentialRef) -> Option<Vec<String>> {
        let mut holders = ProtocolProfileUses::scan(&self.data_dir).ok()?;
        holders.retain(|holder| holder.holds(id));
        holders.sort_by_cached_key(|holder| holder.name.to_lowercase());
        Some(holders.iter().map(ProfileHolder::quoted_name).collect())
    }

    fn default_proxy(&self, id: CredentialRef) -> Option<bool> {
        let store = settings::open_store(&self.config_dir).ok()?;
        match store.load() {
            Ok(loaded) => Some(matches!(
                &loaded.value().proxy,
                ProxyMode::Custom(proxy) if proxy.credential == Some(id)
            )),
            Err(LoadError::NotFound(_)) => Some(false),
            Err(_) => None,
        }
    }

    /// The administrator's proxy. A policy value that was rejected may have named the entry, so
    /// any reported issue makes the answer unknown unless the proxy already names it.
    fn policy_proxy(&self, id: CredentialRef) -> Option<bool> {
        let (policy, issues) = (self.policy)();
        let named = matches!(
            &policy.proxy,
            Some(ProxyMode::Custom(proxy)) if proxy.credential == Some(id)
        );
        (named || issues.is_empty()).then_some(named)
    }

    fn button_bars(&self, id: CredentialRef) -> Option<usize> {
        let store = TypedStore::<ButtonBar>::open(&self.data_dir, STORE_BACKUPS).ok()?;
        let mut count = 0;
        for bar in store.list().ok()? {
            let bar = store.load(bar).ok()?.into_value();
            let named = bar.buttons.iter().any(|button| match &button.action {
                ButtonAction::SendString(text) => text.credentials().contains(&id),
                ButtonAction::RunScriptHook(_) => false,
            });
            count += usize::from(named);
        }
        Some(count)
    }

    /// Library scripts whose manifest grants `id`. A script whose manifest cannot be read
    /// makes the count unknown: it may name the entry once fixed. Python manifests have no
    /// vault key, and the built-in registry lists only Lua and JavaScript.
    fn scripts(&self, id: CredentialRef) -> Option<usize> {
        let library = ScriptLibrary::new(self.library_root.clone());
        let mut count = 0;
        for script in library.list(&EngineRegistry::builtin()).ok()? {
            let comment = match script.engine {
                EngineId::Lua => "--",
                EngineId::JavaScript => "//",
                EngineId::Python => continue,
            };
            let loaded = Script::load(&script.path).ok()?;
            let manifest = Manifest::parse(loaded.source(), comment).ok()?;
            count += usize::from(manifest.vault.contains(&id));
        }
        Some(count)
    }
}
