use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

use serde::Deserialize;
use transitus_core::model::{
    CredentialRef, ProtocolConfig, RdpDriveShare, RdpShare, ScriptSecretName,
};

use super::registry::EngineRegistry;
use crate::api::{ApiError, CallOrigin, ErrorKind, Profile, Request, SecretGrant};
use crate::rpc::Scope;

/// The line that opens a capability manifest, after the language's comment prefix.
pub const MANIFEST_MARKER: &str = "transitus:capabilities";
/// The line that opens a parameter declaration block, after the language's comment prefix.
pub const PARAMETERS_MARKER: &str = "transitus:parameters";

/// Every marker a header block can start with; a block also ends where another one starts.
const BLOCK_MARKERS: [&str; 2] = [MANIFEST_MARKER, PARAMETERS_MARKER];

/// The extensions of the files Python runs or imports.
const PYTHON_EXTENSIONS: [&str; 5] = ["py", "pyw", "pyc", "pyd", "so"];

/// What a script asks for, as written in its manifest: the comment lines right after a
/// `transitus:capabilities` line at the top of the script, before any code, read as TOML.
///
/// ```lua
/// -- transitus:capabilities
/// -- api = ["sessions:read", "tabs:write"]
/// -- filesystem = ["reports"]
/// -- exec = ["/usr/bin/ping"]
/// -- network = ["intranet.example:8080"]
/// -- vault = ["6f1c2d1e-3b7a-4f0e-9c55-2b1d9e7a4c10"]
/// -- secrets = ["netbox"]
/// ```
///
/// A key left out grants nothing; an unknown key or an unknown API scope is an error rather
/// than ignored, so a typo never silently changes what a script may do.
///
/// # API scopes
///
/// `api` lists the automation API scopes of the run, in the vocabulary of the local API's
/// scoped tokens and of Python manifests ([`Scope`]: `sessions:read`, `sessions:write`,
/// `profiles:write`, `tabs:read`, `tabs:write`, `tabs:exec`, `vault:list`, `credentials:write`,
/// `credentials:assign`, `secrets:read`, `secrets:write`, `export:write`, `import:write`,
/// `tabs:forward`, `ui:prompt`, `tabs:any`, `tabs:local`); every method but `api.version`,
/// `run.info`, `run.set_progress` and `run.set_result` needs the scope
/// [`Scope::required_for`] names.
/// No `api` key grants no scope. The decision, and what the scopes do not contain:
/// - The tab scopes reach only the tab the run was started from (the tab binding,
///   [`crate::api::TabAccess`]); `tabs:any` lets them reach every tab, including tabs the run
///   opens itself with `sessions.connect`.
/// - A local shell runs as the user outside the sandbox, so `tabs:local` is needed on top of the
///   other scopes to save, open, type into or run commands in one
///   ([`crate::api::LocalShellAccess`]); reading one needs only `tabs:read`.
/// - Default none, like Python: an API call is reach (`sessions.create` plus `sessions.connect`
///   of a Telnet session is a TCP client; `tabs.send_text` types into the user's SSH tabs), so
///   it must be declared like `network` or `filesystem` is.
/// - An RDP drive share a script saves (`sessions.create`/`sessions.update` and
///   `profiles.create`/`profiles.update` of an RDP profile) must be an absolute folder inside
///   the run's `filesystem` grant, since it hands that folder to a server; this holds on top of
///   `sessions:write`, `profiles:write` and of the admin `SessionPolicy` lock. A share the
///   server may write must also neither lie in nor contain a folder whose scripts the run
///   cannot write.
/// - A saved login goes to the host the session names, so storing one in a session or profile is
///   reach as well: the entry must be in `vault`, or the run holds `credentials:assign`
///   ([`crate::api::CredentialAccess`]).
/// - `sessions.connect` is not matched against `network`: saved sessions are endpoints the
///   user (or a script holding `sessions:write`) chose, and a folder-wide run must reach them.
///   So `sessions:write` with `tabs:write` amounts to network reach through saved sessions
///   (typing into the tab it opens also needs `tabs:any`), and `tabs:write` with `tabs:any`
///   to typing into every open tab; the manifest is where that shows.
///
/// # Script secrets
///
/// `secrets` lists, by exact name, the script secrets the run may read (`secrets:read`) or
/// create and replace (`secrets:write`). A name listed here is one of three conditions: the run
/// also needs the scope, and the secret's own allowed scripts (kept encrypted in the vault with
/// it) must name the run's script, by the identity the host derives from the file
/// ([`super::ScriptIdentities`]). Listing a name grants nothing on its own, so a script cannot
/// grant itself a secret by editing its manifest.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    /// Automation API scopes the script may use (see the type's docs).
    #[serde(default)]
    pub api: Vec<Scope>,
    /// Directories or files the script may read and write, with everything below them;
    /// relative entries are relative to the script's folder.
    #[serde(default)]
    pub filesystem: Vec<String>,
    /// Programs the script may run, exactly as the script names them.
    #[serde(default)]
    pub exec: Vec<String>,
    /// `host:port` endpoints the script may open TCP connections to (`[::1]:22` for IPv6).
    #[serde(default)]
    pub network: Vec<String>,
    /// Vault entries whose secret the script may read.
    #[serde(default)]
    pub vault: Vec<CredentialRef>,
    /// Script secrets the script may name (see the type's docs).
    #[serde(default)]
    pub secrets: Vec<ScriptSecretName>,
}

impl Manifest {
    /// The manifest in `source`, a script whose line comments start with `comment`; an empty
    /// manifest when the script has none.
    pub fn parse(source: &str, comment: &str) -> Result<Self, ApiError> {
        Ok(Self::parse_if_present(source, comment)?.unwrap_or_default())
    }

    /// The manifest in `source`, or `None` when the script has no manifest block (an empty
    /// block is an empty manifest, not `None`).
    pub fn parse_if_present(source: &str, comment: &str) -> Result<Option<Self>, ApiError> {
        manifest_block(source, comment)?
            .map(|toml| toml::from_str(&toml).map_err(|err| invalid(err.message())))
            .transpose()
    }
}

/// The TOML text of the manifest block in `source`, a script whose line comments start with
/// `comment`; see [`marked_block`].
pub(crate) fn manifest_block(source: &str, comment: &str) -> Result<Option<String>, ApiError> {
    marked_block(source, comment, MANIFEST_MARKER).map_err(|err| invalid(err.message))
}

/// The TOML text of the block that starts with `marker` in `source`, a script whose line
/// comments start with `comment`: the comment lines right after the marker line, in the comment
/// header before any code (a shebang and blank lines allowed), up to the first line that is not
/// a comment or that opens another block. `None` when there is no marker; a marker twice is an
/// error.
pub(crate) fn marked_block(
    source: &str,
    comment: &str,
    marker: &str,
) -> Result<Option<String>, ApiError> {
    let mut lines = source.lines().enumerate().peekable();
    let mut body = None;
    while let Some((index, line)) = lines.next() {
        let trimmed = line.trim();
        if trimmed.is_empty() || (index == 0 && trimmed.starts_with("#!")) {
            continue;
        }
        let Some(text) = trimmed.strip_prefix(comment) else {
            break;
        };
        if text.trim() != marker {
            continue;
        }
        if body.is_some() {
            return Err(ApiError::invalid(format!(
                "the script has more than one `{marker}` block"
            )));
        }
        let mut toml = String::new();
        while let Some(text) = lines
            .peek()
            .and_then(|(_, line)| line.trim().strip_prefix(comment))
            .filter(|text| !BLOCK_MARKERS.contains(&text.trim()))
        {
            toml.push_str(text);
            toml.push('\n');
            lines.next();
        }
        body = Some(toml);
    }
    Ok(body)
}

fn invalid(detail: impl std::fmt::Display) -> ApiError {
    ApiError::invalid(format!("invalid capability manifest: {detail}"))
}

/// Fails a manifest listing more script secret names than a caller may carry.
pub(crate) fn check_secret_count(names: &[ScriptSecretName]) -> Result<(), ApiError> {
    if names.len() > CallOrigin::MAX_SCRIPT_SECRETS {
        return Err(invalid(format!(
            "`secrets` lists more than {} names",
            CallOrigin::MAX_SCRIPT_SECRETS
        )));
    }
    Ok(())
}

/// A TCP endpoint a script may connect to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
}

impl Endpoint {
    fn parse(entry: &str) -> Result<Self, ApiError> {
        let (host, port) = entry
            .rsplit_once(':')
            .ok_or_else(|| invalid(format!("network entry `{entry}` is not host:port")))?;
        let host = host
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .unwrap_or(host);
        let port = port
            .parse()
            .map_err(|_| invalid(format!("network entry `{entry}` has no valid port")))?;
        if host.is_empty() {
            return Err(invalid(format!("network entry `{entry}` has no host")));
        }
        Ok(Self {
            host: host.to_ascii_lowercase(),
            port,
        })
    }
}

/// The capabilities granted to one run, built from its [`Manifest`]. Everything is denied
/// unless listed; asking for anything else is a `PermissionDenied` error, never a prompt.
#[derive(Clone, Debug, Default)]
pub struct Capabilities {
    /// Each scope once, in [`Scope::ALL`] order.
    api: Vec<Scope>,
    /// Canonical paths, so `..` and symlinks cannot reach around them.
    filesystem: Vec<PathBuf>,
    exec: Vec<String>,
    network: Vec<Endpoint>,
    vault: Vec<CredentialRef>,
    secrets: Vec<ScriptSecretName>,
    /// Where relative paths of the script start.
    base: PathBuf,
    /// Canonical folders whose script files the run may not write.
    protected: Vec<PathBuf>,
    /// What makes a file a script file, lower case without the dot.
    script_extensions: Vec<&'static str>,
}

impl Capabilities {
    /// Nothing granted.
    pub fn none() -> Self {
        Self::default()
    }

    /// Grants what `manifest` lists to a script in folder `base`. A filesystem entry must exist.
    /// The script files below `base` stay read-only ([`Capabilities::writable_path`]).
    pub fn grant(manifest: &Manifest, base: &Path) -> Result<Self, ApiError> {
        let filesystem = manifest
            .filesystem
            .iter()
            .map(|entry| {
                fs::canonicalize(base.join(entry)).map_err(|err| {
                    invalid(format!("filesystem entry `{entry}` cannot be used: {err}"))
                })
            })
            .collect::<Result<_, _>>()?;
        let network = manifest
            .network
            .iter()
            .map(|entry| Endpoint::parse(entry))
            .collect::<Result<_, _>>()?;
        let api = Scope::ALL
            .into_iter()
            .filter(|scope| manifest.api.contains(scope))
            .collect();
        check_secret_count(&manifest.secrets)?;
        let capabilities = Self {
            api,
            filesystem,
            exec: manifest.exec.clone(),
            network,
            vault: manifest.vault.clone(),
            secrets: manifest.secrets.clone(),
            base: base.to_owned(),
            protected: Vec::new(),
            script_extensions: PYTHON_EXTENSIONS.to_vec(),
        };
        Ok(capabilities.with_protected([base], &EngineRegistry::builtin().extensions()))
    }

    /// The same capabilities with the script files below `roots` read-only too, a script file
    /// being one with an extension in `extensions` (or one of Python's). A root that cannot be
    /// resolved is left out, since nothing can be written below it.
    #[must_use]
    pub fn with_protected(
        mut self,
        roots: impl IntoIterator<Item = impl AsRef<Path>>,
        extensions: &[&'static str],
    ) -> Self {
        self.protected.extend(
            roots
                .into_iter()
                .filter_map(|root| fs::canonicalize(root).ok()),
        );
        self.script_extensions.extend_from_slice(extensions);
        self
    }

    /// The canonical form of `requested` (relative to the script's folder) when it lies inside
    /// a granted path. A path that does not exist yet is checked through its parent folder, so
    /// it can be created; a dangling symlink is refused because writing through it would land
    /// wherever it points.
    pub fn path(&self, requested: &str) -> Result<PathBuf, ApiError> {
        if self.filesystem.is_empty() {
            return Err(ApiError::denied("the script has no filesystem capability"));
        }
        let joined = self.base.join(requested);
        let canonical = match fs::symlink_metadata(&joined) {
            Ok(_) => fs::canonicalize(&joined).map_err(|_| outside(requested))?,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                let name = match joined.components().next_back() {
                    Some(Component::Normal(name)) => name.to_owned(),
                    _ => return Err(outside(requested)),
                };
                let parent = joined.parent().ok_or_else(|| outside(requested))?;
                let parent = fs::canonicalize(parent).map_err(|err| {
                    ApiError::not_found(format!("`{requested}` cannot be reached: {err}"))
                })?;
                parent.join(name)
            }
            Err(err) => return Err(ApiError::from(err)),
        };
        if self.inside_filesystem(&canonical) {
            Ok(canonical)
        } else {
            Err(outside(requested))
        }
    }

    /// [`Capabilities::path`] for a file the run writes. Script files in the protected folders
    /// are refused: a consent holds to a manifest, not to the code below it, so writing one would
    /// hand the writer that script's grants. On Windows a path naming a file stream is refused
    /// everywhere, since `tool.py::$DATA` writes `tool.py`.
    pub fn writable_path(&self, requested: &str) -> Result<PathBuf, ApiError> {
        if cfg!(windows) && names_a_stream(requested) {
            return Err(ApiError::denied(format!(
                "`{requested}` names a file stream, which a script may not write"
            )));
        }
        let canonical = self.path(requested)?;
        if self.is_protected(&canonical) && self.is_script_file(&canonical) {
            return Err(ApiError::denied(format!(
                "`{requested}` is a script file; a script may not write scripts in the script \
                 library or its own folder"
            )));
        }
        Ok(canonical)
    }

    fn is_protected(&self, canonical: &Path) -> bool {
        self.protected
            .iter()
            .any(|root| canonical.starts_with(root))
    }

    /// Windows drops trailing dots and spaces from a file name, so they do not count.
    fn is_script_file(&self, path: &Path) -> bool {
        let Some(name) = path.file_name() else {
            return false;
        };
        let name = name.to_string_lossy().to_lowercase();
        name.trim_end_matches(['.', ' '])
            .rsplit_once('.')
            .is_some_and(|(_, extension)| self.script_extensions.contains(&extension))
    }

    fn inside_filesystem(&self, canonical: &Path) -> bool {
        self.filesystem
            .iter()
            .any(|root| canonical.starts_with(root))
    }

    /// The API scopes the run holds, in [`Scope::ALL`] order.
    pub fn scopes(&self) -> &[Scope] {
        &self.api
    }

    /// The granted folders and files, canonical.
    pub fn filesystem(&self) -> &[PathBuf] {
        &self.filesystem
    }

    /// The vault entries the manifest lists, whose secrets the run may read.
    pub fn vault(&self) -> &[CredentialRef] {
        &self.vault
    }

    /// The script secret names the manifest lists, as written.
    pub fn script_secrets(&self) -> &[ScriptSecretName] {
        &self.secrets
    }

    /// Fails unless the run may make `request`: it needs the API scope
    /// [`Scope::required_for`] names, an RDP drive share it saves must pass
    /// [`Capabilities::check_drive_share`], the file `export.write` writes must be writable
    /// ([`Capabilities::writable_path`]) and the one `import.apply` reads must lie inside the
    /// filesystem grant ([`Capabilities::path`]). Every in-process API
    /// call goes through it ([`super::RunContext::call`]), whether the API is local or forwarded.
    pub fn check_request(&self, request: &Request) -> Result<(), ApiError> {
        if let Some(scope) = Scope::required_for(request)
            && !self.api.contains(&scope)
        {
            return Err(ApiError::denied(format!(
                "`{}` needs the `{scope}` API scope, which the script's manifest does not \
                 grant (add it to `api` under transitus:capabilities)",
                request.method()
            )));
        }
        if let Some(drive) = saved_drive(request) {
            self.check_drive_share(drive)?;
        }
        match request {
            Request::WriteExport(export) => {
                self.writable_path(&export.path)?;
            }
            Request::ImportApply(import) => {
                self.path(&import.path)?;
            }
            _ => {}
        }
        Ok(())
    }

    /// Fails unless the script may share `drive` with an RDP server: it must be an absolute
    /// path (the RDP client resolves a relative one against its own working folder, not the
    /// script's) to an existing folder inside the run's filesystem grant. Unless it is read
    /// only, it may not lie in or contain a protected folder, where the server could write the
    /// scripts [`Capabilities::writable_path`] keeps from the script itself.
    pub fn check_drive_share(&self, drive: &RdpDriveShare) -> Result<(), ApiError> {
        let folder = drive.path.as_path();
        let shown = folder.display().to_string();
        if self.filesystem.is_empty() {
            return Err(ApiError::denied(
                "the script has no filesystem capability, so it cannot share a folder over RDP",
            ));
        }
        if !folder.is_absolute() {
            return Err(ApiError::denied(format!(
                "the RDP drive share `{shown}` is not an absolute path; a script may only share \
                 a folder of its filesystem capability by its absolute path"
            )));
        }
        let canonical = fs::canonicalize(folder).map_err(|err| {
            ApiError::denied(format!(
                "the RDP drive share `{shown}` cannot be used: {err}"
            ))
        })?;
        if !self.inside_filesystem(&canonical) {
            return Err(outside(&shown));
        }
        // A subfolder counts too: the library lists them, and overwriting an allowed script
        // keeps its consent.
        let reaches_scripts = self.is_protected(&canonical)
            || self
                .protected
                .iter()
                .any(|root| root.starts_with(&canonical));
        if !drive.read_only && reaches_scripts {
            return Err(ApiError::denied(format!(
                "the RDP drive share `{shown}` would let the server write into the script \
                 folders; share it read-only or use a folder outside them"
            )));
        }
        Ok(())
    }

    /// Fails unless `program` is one the script may run.
    pub fn check_exec(&self, program: &str) -> Result<(), ApiError> {
        if self.exec.is_empty() {
            return Err(ApiError::denied("the script has no exec capability"));
        }
        if self.exec.iter().any(|allowed| allowed == program) {
            Ok(())
        } else {
            Err(ApiError::denied(format!(
                "`{program}` is not in the script's exec capability"
            )))
        }
    }

    /// Fails unless the script may connect to `host:port`.
    pub fn check_network(&self, host: &str, port: u16) -> Result<(), ApiError> {
        if self.network.is_empty() {
            return Err(ApiError::denied("the script has no network capability"));
        }
        let host = host.to_ascii_lowercase();
        if self
            .network
            .iter()
            .any(|endpoint| endpoint.host == host && endpoint.port == port)
        {
            Ok(())
        } else {
            Err(ApiError::denied(format!(
                "{host}:{port} is not in the script's network capability"
            )))
        }
    }
}

/// The RDP drive share `request` saves, in a session or in an RDP profile. Exhaustive on
/// purpose, like [`Scope::required_for`]: a new method or profile kind does not compile until it
/// is placed here, so one that stores a share cannot skip [`Capabilities::check_request`]'s drive
/// share check.
fn saved_drive(request: &Request) -> Option<&RdpDriveShare> {
    use Request as R;
    match request {
        R::CreateSession(params) => session_drive(&params.protocol),
        R::UpdateSession(params) => session_drive(&params.session.protocol),
        R::CreateProfile(params) => profile_drive(&params.profile.0),
        R::UpdateProfile(params) => profile_drive(&params.profile),
        R::Version(_)
        | R::RunInfo(_)
        | R::SetProgress(_)
        | R::SetResult(_)
        | R::ListSessions(_)
        | R::GetSession(_)
        | R::GetEffectiveSession(_)
        | R::MoveSession(_)
        | R::DeleteSession(_)
        | R::Connect(_)
        | R::ListFolders(_)
        | R::CreateFolder(_)
        | R::RenameFolder(_)
        | R::MoveFolder(_)
        | R::DeleteFolder(_)
        | R::ListProfiles(_)
        | R::GetDefaultProfile(_)
        | R::GetProfile(_)
        | R::DeleteProfile(_)
        | R::SetDefaultProfile(_)
        | R::ListTabs(_)
        | R::Disconnect(_)
        | R::SendText(_)
        | R::SendKeys(_)
        | R::ReadScreen(_)
        | R::ReadScrollback(_)
        | R::ReadText(_)
        | R::WaitFor(_)
        | R::RunCommand(_)
        | R::Broadcast(_)
        | R::ListButtonBars(_)
        | R::InvokeButton(_)
        | R::ListVault(_)
        | R::FindVault(_)
        | R::SetVaultTags(_)
        | R::ClearVaultTags(_)
        | R::GetScriptSecret(_)
        | R::SetScriptSecret(_)
        | R::WriteExport(_)
        | R::ImportApply(_)
        | R::Forwards(_)
        | R::AddForward(_)
        | R::RemoveForward(_)
        | R::Confirm(_)
        | R::Select(_)
        | R::Choose(_)
        | R::Checklist(_)
        | R::Input(_)
        | R::Form(_)
        | R::Secret(_) => None,
    }
}

fn session_drive(protocol: &ProtocolConfig) -> Option<&RdpDriveShare> {
    match protocol {
        ProtocolConfig::Rdp(rdp) => shared(rdp.channels.drive.as_ref()),
        _ => None,
    }
}

fn profile_drive(profile: &Profile) -> Option<&RdpDriveShare> {
    match profile {
        Profile::ProtocolRdp(profile) => shared(profile.rdp.drive.as_ref()),
        Profile::Color(_)
        | Profile::Highlight(_)
        | Profile::Keepalive(_)
        | Profile::KeyMapping(_)
        | Profile::SshConfig(_)
        | Profile::ButtonBar(_)
        | Profile::ProtocolSsh(_)
        | Profile::ProtocolSftp(_)
        | Profile::ProtocolScp(_)
        | Profile::ProtocolTelnet(_)
        | Profile::ProtocolSerial(_)
        | Profile::ProtocolVnc(_)
        | Profile::ProtocolFtp(_)
        | Profile::ProtocolLocalShell(_) => None,
    }
}

fn shared(drive: Option<&RdpShare<RdpDriveShare>>) -> Option<&RdpDriveShare> {
    match drive {
        Some(RdpShare::On(drive)) => Some(drive),
        _ => None,
    }
}

/// Whether a component of `requested` holds a `:`; the drive prefix is not a component.
fn names_a_stream(requested: &str) -> bool {
    Path::new(requested)
        .components()
        .any(|part| matches!(part, Component::Normal(name) if name.to_string_lossy().contains(':')))
}

fn outside(requested: &str) -> ApiError {
    ApiError::new(
        ErrorKind::PermissionDenied,
        format!("`{requested}` is outside the script's filesystem capability"),
    )
}

/// The vault hook: a run reads only the secrets its manifest lists.
impl SecretGrant for Capabilities {
    fn allows(&self, credential: CredentialRef) -> bool {
        self.vault.contains(&credential)
    }
}

#[cfg(test)]
mod tests;
