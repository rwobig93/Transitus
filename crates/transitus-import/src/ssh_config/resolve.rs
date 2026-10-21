use std::collections::HashSet;
use std::path::{Path, PathBuf};

use transitus_core::model::{PortForwardSpec, SshSessionOptions, X11Mode, X11Settings};

use crate::error::Result;
use crate::login::LoginNames;

use super::algorithms::{AlgorithmChoice, AlgorithmKind, NameList};
use super::forward::{ForwardKind, ForwardParser};
use super::lexer::Directive;
use super::pattern::Budget;
use super::reader::{Config, is_absolute_text};

const MAX_FORWARDS: usize = 256;
const MAX_UNMAPPED_PER_HOST: usize = 256;
const MAX_HOPS: usize = 32;
const MAX_HOST_LEN: usize = 255;
const MAX_PATH_LEN: usize = 4096;

/// One host in a `ProxyJump` list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Hop {
    /// The host name in lower case, which is how aliases are looked up.
    pub(super) key: String,
    /// A port written in the list, which must agree with the host's own.
    pub(super) port: Option<u16>,
}

impl Hop {
    /// `[user@]host[:port]` hops separated by commas, as `ProxyJump` and `ssh -J` take them.
    /// A hop's own user name is ignored: the session's comes from `User`.
    fn parse_list(text: &str) -> Option<Vec<Self>> {
        let hops = text
            .split(',')
            .map(Self::parse)
            .collect::<Option<Vec<_>>>()?;
        (hops.len() <= MAX_HOPS).then_some(hops)
    }

    fn parse(spec: &str) -> Option<Self> {
        let spec = spec.strip_prefix("ssh://").unwrap_or(spec);
        let spec = spec.rsplit_once('@').map_or(spec, |(_, rest)| rest);
        let (host, port) = if let Some(rest) = spec.strip_prefix('[') {
            let (host, tail) = rest.split_once(']')?;
            match tail.strip_prefix(':') {
                Some(port) => (host, Some(port)),
                None if tail.is_empty() => (host, None),
                None => return None,
            }
        } else {
            match spec.rsplit_once(':') {
                Some((host, port)) if !host.contains(':') => (host, Some(port)),
                _ => (spec, None),
            }
        };
        let port = match port {
            Some(port) => Some(Self::port(port)?),
            None => None,
        };
        let valid = !host.is_empty()
            && host.len() <= MAX_HOST_LEN
            && !host.chars().any(|c| c.is_whitespace() || c.is_control());
        valid.then(|| Self {
            key: host.to_ascii_lowercase(),
            port,
        })
    }

    fn port(text: &str) -> Option<u16> {
        Some(text)
            .filter(|text| text.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|text| text.parse().ok())
            .filter(|port| *port != 0)
    }
}

/// What the configuration says about one host name, before references between hosts are
/// resolved.
#[derive(Debug)]
pub(super) struct HostSettings {
    pub(super) host: String,
    pub(super) port: u16,
    pub(super) key_file: Option<PathBuf>,
    /// The first `User` value the importer accepts; always `None` unless names are imported.
    pub(super) user: Option<String>,
    pub(super) hops: Vec<Hop>,
    pub(super) options: SshSessionOptions,
    /// Settings with no Transitus equivalent, by keyword, each once.
    pub(super) unmapped: Vec<String>,
    /// Set when the host cannot be imported faithfully: the field to report.
    pub(super) skip: Option<&'static str>,
}

/// Works out the settings of one host name the way `ssh` does: every block whose `Host` line
/// matches contributes, in file order, and the first value found for a keyword wins. Keywords
/// that accumulate (identity files and forwards) collect across blocks.
pub(super) struct Resolver<'a> {
    config: &'a Config,
    home: Option<&'a Path>,
    names: LoginNames,
}

impl<'a> Resolver<'a> {
    pub(super) fn new(config: &'a Config, home: Option<&'a Path>, names: LoginNames) -> Self {
        Self {
            config,
            home,
            names,
        }
    }

    pub(super) fn resolve(&self, alias: &str, budget: &mut Budget) -> Result<HostSettings> {
        let mut pending = Pending::new(alias, self.names);
        for block in &self.config.blocks {
            budget.charge(1)?;
            if !block.context.applies(alias, budget)? {
                continue;
            }
            for directive in &block.directives {
                budget.charge(1)?;
                pending.apply(directive, budget)?;
            }
        }
        Ok(pending.finish(self.home))
    }
}

/// The settings found so far for one host.
struct Pending<'a> {
    alias: &'a str,
    names: LoginNames,
    seen: HashSet<&'a str>,
    host_name: Option<&'a str>,
    port: u16,
    identity: Option<&'a str>,
    more_identities: bool,
    hops: Vec<Hop>,
    forwards: Vec<PortForwardSpec>,
    /// The forwarding and delegation directives the host has; `None` leaves the setting unset.
    agent: Option<bool>,
    x11: Option<bool>,
    x11_trusted: bool,
    compression: bool,
    user: Option<String>,
    delegate: Option<bool>,
    algorithms: AlgorithmChoice,
    unmapped: Vec<String>,
    skip: Option<&'static str>,
}

impl<'a> Pending<'a> {
    fn new(alias: &'a str, names: LoginNames) -> Self {
        Self {
            alias,
            names,
            seen: HashSet::new(),
            host_name: None,
            port: 22,
            identity: None,
            more_identities: false,
            hops: Vec::new(),
            forwards: Vec::new(),
            agent: None,
            x11: None,
            x11_trusted: false,
            compression: false,
            delegate: None,
            user: None,
            algorithms: AlgorithmChoice::default(),
            unmapped: Vec::new(),
            skip: None,
        }
    }

    fn note(&mut self, field: &str) {
        if self.unmapped.len() < MAX_UNMAPPED_PER_HOST && !self.unmapped.iter().any(|f| f == field)
        {
            self.unmapped.push(field.to_owned());
        }
    }

    /// The host cannot be imported as the file describes it; the first reason is kept.
    fn fail(&mut self, field: &'static str) {
        self.skip.get_or_insert(field);
    }

    fn apply(&mut self, directive: &'a Directive, budget: &mut Budget) -> Result<()> {
        match directive.keyword.as_str() {
            "identityfile" => self.identity(directive),
            "localforward" => self.forward(directive, ForwardKind::Local),
            "remoteforward" => self.forward(directive, ForwardKind::Remote),
            "dynamicforward" => self.forward(directive, ForwardKind::Dynamic),
            keyword => {
                // `ProxyCommand` and `ProxyJump` are alternatives: whichever comes first wins.
                let slot = if keyword == "proxycommand" {
                    "proxyjump"
                } else {
                    keyword
                };
                if self.seen.insert(slot) {
                    self.first(directive, budget)?;
                }
            }
        }
        Ok(())
    }

    fn identity(&mut self, directive: &'a Directive) {
        match directive.single() {
            Some(none) if none.eq_ignore_ascii_case("none") => {}
            Some(path) if self.identity.is_none() => self.identity = Some(path),
            Some(_) => {
                if !self.more_identities {
                    self.more_identities = true;
                    self.note("IdentityFile (more than one)");
                }
            }
            None => self.note(&directive.name),
        }
    }

    fn forward(&mut self, directive: &Directive, kind: ForwardKind) {
        match ForwardParser::parse(kind, &directive.args) {
            Ok(spec) if self.forwards.len() < MAX_FORWARDS => {
                if !self.forwards.contains(&spec) {
                    self.forwards.push(spec);
                }
            }
            _ => self.note(&directive.name),
        }
    }

    fn flag(&mut self, directive: &Directive) -> Option<bool> {
        let flag = directive
            .single()
            .and_then(|value| match value.to_ascii_lowercase().as_str() {
                "yes" | "true" => Some(true),
                "no" | "false" => Some(false),
                _ => None,
            });
        if flag.is_none() {
            self.note(&directive.name);
        }
        flag
    }

    fn list(
        &mut self,
        kind: AlgorithmKind,
        directive: &Directive,
        budget: &mut Budget,
    ) -> Result<()> {
        let Some(value) = directive.single() else {
            self.note(&directive.name);
            return Ok(());
        };
        let list = NameList::parse(kind, value, budget)?;
        if list.reduced {
            self.note(&directive.name);
        }
        if !list.names.is_empty() {
            self.algorithms.set(kind, list.names);
        }
        Ok(())
    }

    /// Applies the first occurrence of a keyword.
    fn first(&mut self, directive: &'a Directive, budget: &mut Budget) -> Result<()> {
        let value = directive.single();
        match (directive.keyword.as_str(), value) {
            ("hostname", Some(value)) => self.host_name = Some(value),
            ("hostname", None) => self.fail("HostName"),
            ("port", value) => match value.and_then(Hop::port) {
                Some(port) => self.port = port,
                None => self.fail("Port"),
            },
            ("proxyjump", Some(none)) if none.eq_ignore_ascii_case("none") => {}
            ("proxyjump", value) => match value.and_then(Hop::parse_list) {
                Some(hops) => self.hops = hops,
                None => self.fail("ProxyJump"),
            },
            // The command would run on this machine; it is never read, let alone run.
            ("proxycommand", Some(none)) if none.eq_ignore_ascii_case("none") => {}
            ("proxycommand", _) => self.fail("ProxyCommand"),
            ("forwardagent", _) => self.agent = Some(self.flag(directive).unwrap_or(false)),
            ("forwardx11", _) => self.x11 = Some(self.flag(directive).unwrap_or(false)),
            ("forwardx11trusted", _) => self.x11_trusted = self.flag(directive).unwrap_or(false),
            ("compression", _) => self.compression = self.flag(directive).unwrap_or(false),
            ("gssapidelegatecredentials", _) => {
                self.delegate = Some(self.flag(directive).unwrap_or(false));
            }
            // A `%` token is not guessed: it would need the connection context of a real run.
            ("user", Some(value)) => {
                match self.names.accept(value).filter(|name| !name.contains('%')) {
                    Some(name) => self.user = Some(name),
                    None => self.note(&directive.name),
                }
            }
            ("kexalgorithms", _) => self.list(AlgorithmKind::Kex, directive, budget)?,
            ("hostkeyalgorithms", _) => self.list(AlgorithmKind::HostKey, directive, budget)?,
            ("ciphers", _) => self.list(AlgorithmKind::Cipher, directive, budget)?,
            ("macs", _) => self.list(AlgorithmKind::Mac, directive, budget)?,
            _ => self.note(&directive.name),
        }
        Ok(())
    }

    fn finish(mut self, home: Option<&Path>) -> HostSettings {
        let host = match self.host_name {
            Some(raw) => HostTokens::expand(raw, self.alias),
            None => Some(self.alias.to_owned()),
        }
        .filter(|host| {
            !host.is_empty()
                && host.len() <= MAX_HOST_LEN
                && !host.chars().any(|c| c.is_whitespace() || c.is_control())
        });
        if host.is_none() {
            self.fail("HostName");
        }
        let host = host.unwrap_or_default();
        let key_file = self
            .identity
            .and_then(|raw| IdentityPath::expand(raw, &host, home));
        if self.identity.is_some() && key_file.is_none() {
            self.note("IdentityFile");
        }
        let x11 = self.x11.map(|forward| X11Settings {
            mode: match (forward, self.x11_trusted) {
                (false, _) => X11Mode::Off,
                (true, false) => X11Mode::Untrusted,
                (true, true) => X11Mode::Trusted,
            },
            ..X11Settings::default()
        });
        HostSettings {
            host,
            port: self.port,
            key_file,
            user: self.user,
            hops: self.hops,
            options: SshSessionOptions {
                forwards: (!self.forwards.is_empty()).then_some(self.forwards),
                agent_forwarding: self.agent,
                x11,
                algorithm_override: self.algorithms.inline(self.compression),
                delegate_credentials: self.delegate,
                smartcard_key: None,
                knock: None,
            },
            unmapped: self.unmapped,
            skip: self.skip,
        }
    }
}

/// The `%` tokens `HostName` understands: `%h` (the name typed on the command line, here the
/// alias) and `%%`. Any other token needs context an import does not have.
struct HostTokens;

impl HostTokens {
    fn expand(raw: &str, alias: &str) -> Option<String> {
        let mut out = String::new();
        let mut chars = raw.chars();
        while let Some(c) = chars.next() {
            if c != '%' {
                out.push(c);
                continue;
            }
            match chars.next()? {
                'h' => out.push_str(alias),
                '%' => out.push('%'),
                _ => return None,
            }
        }
        Some(out)
    }
}

/// An `IdentityFile` turned into a path string. Only `~/` and `%d` (the home folder), `%h`
/// and `%%` are understood, and only an absolute result is kept; the file is never opened.
struct IdentityPath;

impl IdentityPath {
    fn expand(raw: &str, host: &str, home: Option<&Path>) -> Option<PathBuf> {
        let home = home
            .and_then(Path::to_str)
            .map(|home| home.trim_end_matches(['/', '\\']));
        let (mut out, rest) = match raw.strip_prefix("~/") {
            Some(rest) => (format!("{}/", home?), rest),
            None => (String::new(), raw),
        };
        let mut chars = rest.chars();
        while let Some(c) = chars.next() {
            if c != '%' {
                out.push(c);
                continue;
            }
            match chars.next()? {
                'd' => out.push_str(home?),
                'h' => out.push_str(host),
                '%' => out.push('%'),
                _ => return None,
            }
        }
        let usable = is_absolute_text(&out)
            && out.len() <= MAX_PATH_LEN
            && !out.chars().any(char::is_control);
        usable.then(|| PathBuf::from(out))
    }
}
