//! OpenSSH client configuration import: the hosts of a `~/.ssh/config` file as sessions,
//! through the shared import pipeline.
//!
//! Each name a `Host` line spells out (no `*`, `?` or `!`) becomes one SSH session in a root
//! folder, named by the alias. Wildcard and negated patterns never make sessions; they are
//! applied to the sessions they match, the way `ssh` does: the blocks that match a host
//! contribute in file order and the first value for a keyword wins, except identity files
//! and forwards, which collect. A `Host *` block at the end of the file therefore supplies
//! defaults and never overrides.
//!
//! Mapped: `HostName` (default: the alias; `%h` and `%%` only), `Port`, the first
//! `IdentityFile` (a key file reference holding the path only, `~/`, `%d`, `%h` and `%%`
//! expanded, the file never opened), `ProxyJump`, `LocalForward`, `RemoteForward`,
//! `DynamicForward`, `ForwardAgent`, `ForwardX11` with `ForwardX11Trusted`, `Ciphers`, `MACs`,
//! `KexAlgorithms`, `HostKeyAlgorithms`, `Compression` and `GSSAPIDelegateCredentials`, and with
//! [`SshConfigImporter::with_usernames`] `User` (a value with a `%` token, or one a session does
//! not accept, is not guessed). Everything else is listed in [`ImportBundle::unmapped`] by keyword,
//! never with its value: most prominently `User` when names are not imported.
//!
//! A host that cannot be expressed without connecting around something the file asked for is
//! left out and reported instead of being imported without it: a `ProxyCommand` (it would
//! run a program, which an import never does), a `ProxyJump` through a host that is not
//! itself an imported alias or whose chain a session cannot express, and a bad `HostName`
//! or `Port`. A `ProxyJump` through imported aliases becomes the session's proxy chain: the
//! session points at the last jump host, and each jump host points at the one before it.
//! A hop after the first must itself be configured to jump through exactly the hop before it.
//!
//! Forwards keep to loopback: a bind address that is missing or `localhost` becomes
//! `127.0.0.1` (a remote forward's `localhost`), and a forward that listens beyond loopback
//! is reported instead of imported, since the opt-in is the user's to make in the editor.
//! Algorithm lists keep only names Transitus offers and are never switched to legacy ones: a
//! legacy name (`ssh-rsa`, CBC ciphers, SHA-1) is dropped and the keyword reported. `+`, `-`
//! and `^` edit the Modern profile's list. `Compression yes` offers both zlib names
//! (`zlib@openssh.com` first) and `no` none.
//!
//! `Match` blocks are not evaluated: they and the directives under them are skipped and
//! reported. [`Importer::parse`] reads one buffer and reports every `Include`;
//! [`SshConfigImporter::import_file`] also follows `Include` to at most 8 levels and 64 files,
//! only to files inside the main file's folder (relative paths start there, as `ssh` starts in
//! `~/.ssh`), once per path on the current chain. No environment variable or `%` token is
//! expanded in an `Include`.
//!
//! The reader is bounded: 1 MiB per file, 16 KiB per line, 50,000 directives, 5,000 hosts,
//! and a work budget for matching patterns against hosts. Input that is not text, has a line
//! that is not a keyword or a quote that never closes is refused.
//!
//! Ids derive from the lower-cased alias (SHA-256), so importing the same file again finds
//! its earlier items as identical instead of adding duplicates.
//!
//! Fuzz entry point (pure `&[u8] -> Result`): [`SshConfigImporter::parse`].

mod algorithms;
mod forward;
mod lexer;
mod pattern;
mod reader;
mod resolve;

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::rc::Rc;

use transitus_core::model::{
    CredentialRef, Folder, FolderId, ProtocolConfig, ProxyRef, Session, SessionId, SshAuthMethod,
    SshSessionConfig, TerminalSettings, TransferMode, Units,
};
use transitus_vault::{EntryKind, EntryLabel, VaultEntry};

use crate::bundle::ImportBundle;
use crate::error::{ImportError, Result};
use crate::ids::IdNamespace;
use crate::importer::{Importer, UnmappedField};
use crate::login::LoginNames;

use pattern::Budget;
use reader::{Config, Context, Reader};
use resolve::{HostSettings, Resolver};

const MAX_ALIASES: usize = 5_000;
const MAX_ALIAS_LEN: usize = 255;
const MAX_UNMAPPED: usize = 100_000;
const MAX_WORK: u64 = 5_000_000;
const MAX_CHAIN_DEPTH: usize = 64;
const DEFAULT_ROOT_NAME: &str = "SSH config";
/// The report item for things that belong to the file rather than to one host.
const FILE_ITEM: &str = "ssh_config";

/// Ids come from the alias, so importing the same file again finds its own earlier items
/// instead of adding duplicates.
const IDS: IdNamespace = IdNamespace::SSH_CONFIG;

/// Imports an OpenSSH client configuration. [`Importer::parse`] reads one buffer and cannot
/// follow `Include`; [`SshConfigImporter::import_file`] reads a file and what it includes.
#[derive(Clone, Debug)]
pub struct SshConfigImporter {
    root_name: String,
    home: Option<PathBuf>,
    usernames: bool,
}

impl Default for SshConfigImporter {
    fn default() -> Self {
        Self::new()
    }
}

impl SshConfigImporter {
    /// No home folder is known, so a key file under `~` is reported instead of imported.
    /// [`Self::import_file`] falls back to the current user's home folder.
    pub fn new() -> Self {
        Self {
            root_name: DEFAULT_ROOT_NAME.to_owned(),
            home: None,
            usernames: false,
        }
    }

    /// Name of the folder that holds everything imported (default `SSH config`).
    pub fn with_root_name(mut self, name: impl Into<String>) -> Self {
        self.root_name = name.into();
        self
    }

    /// Imports each host's `User` as the session's user name (default off); a value with a `%`
    /// token or one a session does not accept stays unmapped and is reported.
    pub fn with_usernames(mut self, usernames: bool) -> Self {
        self.usernames = usernames;
        self
    }

    /// The folder `~` stands for in `IdentityFile` and `Include` paths.
    pub fn with_home_dir(mut self, home: impl Into<PathBuf>) -> Self {
        self.home = Some(home.into());
        self
    }

    /// Reads a configuration file and the files it includes from its own folder.
    pub fn import_file(&self, path: &Path) -> Result<ImportBundle> {
        let home = self.home.clone().or_else(std::env::home_dir);
        let config = Reader::file(home.as_deref(), path)?;
        self.build(&config, home.as_deref())
    }

    fn build(&self, config: &Config, home: Option<&Path>) -> Result<ImportBundle> {
        let mut bundle = ImportBundle::default();
        for note in &config.notes {
            Self::report(&mut bundle, FILE_ITEM, note)?;
        }
        let aliases = Aliases::collect(config, &mut bundle)?;
        let resolver = Resolver::new(config, home, LoginNames::new(self.usernames));
        let mut budget = Budget::new(MAX_WORK);
        let hosts = aliases
            .list
            .iter()
            .map(|alias| resolver.resolve(&alias.name, &mut budget))
            .collect::<Result<Vec<_>>>()?;
        let links = Linker::link_all(&hosts, &aliases.index);

        let folder = FolderId(IDS.id("folder", ""));
        for ((alias, host), link) in aliases.list.iter().zip(hosts).zip(links) {
            let proxy = match (host.skip, link) {
                (Some(field), _) => Err(field),
                (None, Link::Linked { proxy, .. }) => Ok(proxy),
                (None, _) => Err("ProxyJump"),
            };
            if let Err(field) = proxy {
                Self::report(&mut bundle, &alias.name, field)?;
            }
            for field in &host.unmapped {
                Self::report(&mut bundle, &alias.name, field)?;
            }
            let Ok(proxy) = proxy else { continue };
            let (credential, entry) = Self::key_file(alias, &host);
            bundle.credentials.extend(entry);
            let mut session = Session {
                accent: None,
                id: alias.session_id(),
                name: alias.name.clone(),
                folder: Some(folder),
                tags: Vec::new(),
                protocol: ProtocolConfig::Ssh(SshSessionConfig {
                    connect_timeout_secs: None,
                    connect_attempts: None,
                    host: host.host,
                    port: Some(host.port),
                    auth_method: if credential.is_some() {
                        Some(SshAuthMethod::PublicKey)
                    } else {
                        Some(SshAuthMethod::Password)
                    },
                    algorithm_profile: None,
                    credential: credential.map(Into::into),
                    proxy: proxy
                        .map(|jump| ProxyRef::Session(aliases.list[jump].session_id()).into()),
                    username: host.user,
                    transfer_mode: Some(TransferMode::default()),
                    transfer_limit: None,
                    options: host.options,
                }),
                schema_version: Session::SCHEMA_VERSION,
                description: String::new(),
                notes: String::new(),
                protocol_profile: None,
                terminal: TerminalSettings::default(),
                order: None,
            };
            session.clear_baseline_equal(Units::Behaviour);
            bundle.entities.sessions.push(session);
        }
        if !bundle.entities.sessions.is_empty() {
            bundle.entities.folders.push(Folder {
                id: folder,
                name: self.root_name.clone(),
                parent: None,
                schema_version: Folder::SCHEMA_VERSION,
                order: None,
            });
        }
        bundle.validate()?;
        Ok(bundle)
    }

    fn report(bundle: &mut ImportBundle, item: &str, field: &str) -> Result<()> {
        if bundle.unmapped.len() >= MAX_UNMAPPED {
            return Err(ImportError::Invalid(
                "too many settings without a Transitus equivalent".to_owned(),
            ));
        }
        bundle.unmapped.push(UnmappedField {
            item: item.to_owned(),
            field: field.to_owned(),
        });
        Ok(())
    }

    /// The vault entry for a host's key file: the path only, never the key.
    fn key_file(alias: &Alias, host: &HostSettings) -> (Option<CredentialRef>, Option<VaultEntry>) {
        let Some(path) = &host.key_file else {
            return (None, None);
        };
        let id = CredentialRef(IDS.id("key-file", &alias.key));
        let entry = VaultEntry {
            id,
            kind: EntryKind::KeyFileRef(path.clone()),
            label: EntryLabel::lossy(&format!("SSH key {}", alias.name)),
            username: None,
            tags: Vec::new(),
            host: None,
            fields: Vec::new(),
        };
        (Some(id), Some(entry))
    }
}

impl Importer for SshConfigImporter {
    fn parse(&self, bytes: &[u8]) -> Result<ImportBundle> {
        let config = Reader::text(self.home.as_deref(), bytes)?;
        self.build(&config, self.home.as_deref())
    }
}

/// A host name a `Host` line spells out.
struct Alias {
    name: String,
    /// Lower case: host names ignore case, and ids come from this.
    key: String,
}

impl Alias {
    fn session_id(&self) -> SessionId {
        SessionId(IDS.id("session", &self.key))
    }
}

/// The hosts of a configuration in order of first appearance.
struct Aliases {
    list: Vec<Alias>,
    index: HashMap<String, usize>,
}

impl Aliases {
    fn collect(config: &Config, bundle: &mut ImportBundle) -> Result<Self> {
        let mut aliases = Self {
            list: Vec::new(),
            index: HashMap::new(),
        };
        // An `Include` splits a block in two with the same patterns; read each line once.
        let mut scanned = HashSet::new();
        for block in &config.blocks {
            let Context::Hosts(patterns) = &*block.context else {
                continue;
            };
            if !scanned.insert(Rc::as_ptr(&block.context)) {
                continue;
            }
            for name in patterns.aliases() {
                if name.len() > MAX_ALIAS_LEN || name.chars().any(char::is_control) {
                    SshConfigImporter::report(bundle, FILE_ITEM, "Host")?;
                    continue;
                }
                let key = name.to_ascii_lowercase();
                if aliases.index.contains_key(&key) {
                    continue;
                }
                if aliases.list.len() >= MAX_ALIASES {
                    return Err(ImportError::Invalid(format!(
                        "more than {MAX_ALIASES} hosts"
                    )));
                }
                aliases.index.insert(key.clone(), aliases.list.len());
                aliases.list.push(Alias {
                    name: name.to_owned(),
                    key,
                });
            }
        }
        Ok(aliases)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Link {
    Todo,
    Visiting,
    Failed,
    /// `proxy` is the host to jump through last; `hops` how many hosts the file lists.
    Linked {
        proxy: Option<usize>,
        hops: usize,
    },
}

/// Turns each host's `ProxyJump` list into a reference to another imported host.
struct Linker<'a> {
    hosts: &'a [HostSettings],
    index: &'a HashMap<String, usize>,
    state: Vec<Link>,
}

impl<'a> Linker<'a> {
    fn link_all(hosts: &'a [HostSettings], index: &'a HashMap<String, usize>) -> Vec<Link> {
        let mut linker = Self {
            hosts,
            index,
            state: vec![Link::Todo; hosts.len()],
        };
        for host in 0..hosts.len() {
            linker.link(host, 0);
        }
        linker.state
    }

    /// Whether `host` can be imported with its jump chain intact. A chain that comes back to
    /// a host it is still resolving is a loop and fails every host on it.
    fn link(&mut self, host: usize, depth: usize) -> bool {
        match self.state[host] {
            Link::Linked { .. } => return true,
            Link::Todo => {}
            Link::Visiting | Link::Failed => return false,
        }
        if depth > MAX_CHAIN_DEPTH || self.hosts[host].skip.is_some() {
            self.state[host] = Link::Failed;
            return false;
        }
        self.state[host] = Link::Visiting;
        let linked = self.chain(host, depth);
        self.state[host] = linked.unwrap_or(Link::Failed);
        linked.is_some()
    }

    fn chain(&mut self, host: usize, depth: usize) -> Option<Link> {
        let hosts = self.hosts;
        let mut previous: Option<usize> = None;
        for hop in &hosts[host].hops {
            let jump = *self.index.get(&hop.key)?;
            if !self.link(jump, depth + 1) {
                return None;
            }
            if hop.port.is_some_and(|port| port != hosts[jump].port) {
                return None;
            }
            if let Some(before) = previous {
                // `ssh -J a,b` ignores b's own jumps, so b may only be configured to go
                // through a.
                let Link::Linked { proxy, hops } = self.state[jump] else {
                    return None;
                };
                if hops != 1 || proxy != Some(before) {
                    return None;
                }
            }
            previous = Some(jump);
        }
        Some(Link::Linked {
            proxy: previous,
            hops: hosts[host].hops.len(),
        })
    }
}
