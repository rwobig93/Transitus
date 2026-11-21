use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

use serde::Deserialize;
use transitus_core::model::{CredentialRef, ProtocolConfig, RdpShare, ScriptSecretName};

use crate::api::{ApiError, CallOrigin, ErrorKind, Request, SecretGrant};
use crate::rpc::Scope;

/// The line that opens a capability manifest, after the language's comment prefix.
pub const MANIFEST_MARKER: &str = "transitus:capabilities";
/// The line that opens a parameter declaration block, after the language's comment prefix.
pub const PARAMETERS_MARKER: &str = "transitus:parameters";

/// Every marker a header block can start with; a block also ends where another one starts.
const BLOCK_MARKERS: [&str; 2] = [MANIFEST_MARKER, PARAMETERS_MARKER];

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
/// `secrets:read`, `secrets:write`, `export:write`, `import:write`, `tabs:forward`, `ui:prompt`,
/// `tabs:any`, `tabs:local`); every method but `api.version`,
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
/// - An RDP drive share a script saves (`sessions.create`/`sessions.update`) must be an
///   absolute folder inside the run's `filesystem` grant, since it hands that folder to a
///   server; this holds on top of `sessions:write` and of the admin `SessionPolicy` lock.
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
}

impl Capabilities {
    /// Nothing granted.
    pub fn none() -> Self {
        Self::default()
    }

    /// Grants what `manifest` lists to a script in folder `base`. A filesystem entry must exist.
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
        Ok(Self {
            api,
            filesystem,
            exec: manifest.exec.clone(),
            network,
            vault: manifest.vault.clone(),
            secrets: manifest.secrets.clone(),
            base: base.to_owned(),
        })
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
    /// [`Capabilities::check_drive_share`] and the file `export.write` writes or `import.apply`
    /// reads must lie inside the filesystem grant ([`Capabilities::path`]). Every in-process API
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
        if let Some(ProtocolConfig::Rdp(rdp)) = saved_protocol(request)
            && let Some(RdpShare::On(drive)) = &rdp.channels.drive
        {
            self.check_drive_share(&drive.path)?;
        }
        match request {
            Request::WriteExport(export) => {
                self.path(&export.path)?;
            }
            Request::ImportApply(import) => {
                self.path(&import.path)?;
            }
            _ => {}
        }
        Ok(())
    }

    /// Fails unless the script may share `folder` with an RDP server: it must be an absolute
    /// path (the RDP client resolves a relative one against its own working folder, not the
    /// script's) to an existing folder inside the run's filesystem grant.
    pub fn check_drive_share(&self, folder: &Path) -> Result<(), ApiError> {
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
        if self.inside_filesystem(&canonical) {
            Ok(())
        } else {
            Err(outside(&shown))
        }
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

/// The protocol settings `request` saves, if it saves a session. Exhaustive on purpose, like
/// [`Scope::required_for`]: a new method does not compile until it is placed here, so one that
/// stores a session cannot skip [`Capabilities::check_request`]'s drive share check.
fn saved_protocol(request: &Request) -> Option<&ProtocolConfig> {
    use Request as R;
    match request {
        R::CreateSession(params) => Some(&params.protocol),
        R::UpdateSession(params) => Some(&params.session.protocol),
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
        | R::CreateProfile(_)
        | R::UpdateProfile(_)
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
mod tests {
    use super::*;

    #[test]
    fn a_script_without_a_manifest_is_granted_nothing() {
        let manifest =
            Manifest::parse("print('hi')\n-- transitus:capabilities\n", "--").expect("parsed");

        assert_eq!(manifest, Manifest::default());
        let caps = Capabilities::grant(&manifest, Path::new(".")).expect("granted");
        assert_eq!(
            caps.path("x").expect_err("denied").kind,
            ErrorKind::PermissionDenied
        );
        assert!(caps.check_exec("ls").is_err());
        assert!(caps.check_network("example.com", 80).is_err());
        assert!(!caps.allows(CredentialRef::random()));
        assert!(caps.scopes().is_empty());
        let version = Request::from_json("api.version", serde_json::Value::Null).expect("req");
        let list = Request::from_json("tabs.list", serde_json::Value::Null).expect("req");
        assert!(caps.check_request(&version).is_ok());
        let err = caps.check_request(&list).expect_err("no scope");
        assert_eq!(err.kind, ErrorKind::PermissionDenied);
        assert!(err.message.contains("tabs:read"), "{err}");
    }

    #[test]
    fn running_a_command_is_denied_with_tabs_write_and_allowed_with_tabs_exec() {
        let run = Request::from_json(
            "tabs.run_command",
            serde_json::json!({ "tab": 1, "command": "uptime", "timeout_ms": 1000 }),
        )
        .expect("request");
        let caps = |api: &str| {
            let source = format!("-- {MANIFEST_MARKER}\n-- api = [{api}]\n");
            let manifest = Manifest::parse(&source, "--").expect("parsed");
            Capabilities::grant(&manifest, Path::new(".")).expect("granted")
        };

        let err = caps("\"tabs:write\", \"tabs:read\"")
            .check_request(&run)
            .expect_err("tabs:write is not enough");
        assert_eq!(err.kind, ErrorKind::PermissionDenied);
        assert!(err.message.contains("tabs:exec"), "{err}");
        assert!(caps("\"tabs:exec\"").check_request(&run).is_ok());
    }

    #[test]
    fn parse_if_present_tells_no_block_from_an_empty_block() {
        assert_eq!(Manifest::parse_if_present("print('hi')\n", "--"), Ok(None));
        assert_eq!(
            Manifest::parse_if_present("-- transitus:capabilities\nprint('hi')\n", "--"),
            Ok(Some(Manifest::default()))
        );
        assert!(
            Manifest::parse_if_present("-- transitus:capabilities\n-- apy = []\n", "--").is_err()
        );
    }

    #[test]
    fn api_scopes_are_read_ordered_and_an_unknown_scope_is_an_error() {
        let source = "-- transitus:capabilities\n\
                      -- api = [\"tabs:local\", \"tabs:write\", \"sessions:read\", \"tabs:write\"]\n";

        let manifest = Manifest::parse(source, "--").expect("parsed");
        let caps = Capabilities::grant(&manifest, Path::new(".")).expect("granted");

        assert_eq!(
            caps.scopes(),
            [Scope::SessionsRead, Scope::TabsWrite, Scope::TabsLocal]
        );
        for entry in [
            "api = [\"vault:read\"]",
            "api = \"sessions:read\"",
            "apis = []",
        ] {
            let source = format!("-- {MANIFEST_MARKER}\n-- {entry}\n");
            let err = Manifest::parse(&source, "--").expect_err(entry);
            assert_eq!(err.kind, ErrorKind::InvalidRequest, "{entry}: {err}");
        }
    }

    #[test]
    fn the_manifest_is_the_comment_block_after_the_marker() {
        let id = CredentialRef::random();
        let source = format!(
            "#!/usr/bin/env transitus\n\n-- deploy helper\n-- {MANIFEST_MARKER}\n\
             -- exec = [\"ping\"]\n-- network = [\"Intranet.Example:8080\", \"[::1]:22\"]\n\
             -- vault = [\"{}\"]\nlocal x = 1\n-- exec = [\"rm\"]\n",
            id.0
        );

        let manifest = Manifest::parse(&source, "--").expect("parsed");

        assert_eq!(manifest.exec, ["ping"]);
        let caps = Capabilities::grant(&manifest, Path::new(".")).expect("granted");
        assert!(caps.check_exec("ping").is_ok());
        assert!(caps.check_exec("rm").is_err());
        assert!(caps.check_network("intranet.example", 8080).is_ok());
        assert!(caps.check_network("::1", 22).is_ok());
        assert!(caps.check_network("intranet.example", 8081).is_err());
        assert!(caps.allows(id));
    }

    #[test]
    fn script_secret_names_are_read_as_written_and_a_bad_name_is_an_error() {
        let source = format!(
            "-- {MANIFEST_MARKER}\n-- api = [\"secrets:read\", \"secrets:write\"]\n\
             -- secrets = [\"netbox\", \"nautobot.v2\"]\n"
        );

        let manifest = Manifest::parse(&source, "--").expect("parsed");
        let caps = Capabilities::grant(&manifest, Path::new(".")).expect("granted");

        assert_eq!(caps.scopes(), [Scope::SecretsRead, Scope::SecretsWrite]);
        let names: Vec<&str> = caps
            .script_secrets()
            .iter()
            .map(ScriptSecretName::as_str)
            .collect();
        assert_eq!(names, ["netbox", "nautobot.v2"]);
        for entry in [
            "secrets = [\"NetBox\"]",
            "secrets = [\"\"]",
            "secrets = [\"-x\"]",
            "secrets = \"netbox\"",
            "secret = [\"netbox\"]",
        ] {
            let source = format!("-- {MANIFEST_MARKER}\n-- {entry}\n");
            let err = Manifest::parse(&source, "--").expect_err(entry);
            assert_eq!(err.kind, ErrorKind::InvalidRequest, "{entry}: {err}");
        }
        let too_many = Manifest {
            secrets: (0..=CallOrigin::MAX_SCRIPT_SECRETS)
                .map(|n| ScriptSecretName::parse(&format!("s{n}")).expect("name"))
                .collect(),
            ..Manifest::default()
        };
        assert!(Capabilities::grant(&too_many, Path::new(".")).is_err());
    }

    #[test]
    fn a_marker_after_code_is_not_a_manifest() {
        let source = "local x = 1\n-- transitus:capabilities\n-- exec = [\"ping\"]\n";

        assert_eq!(Manifest::parse(source, "--"), Ok(Manifest::default()));
    }

    #[test]
    fn unknown_keys_bad_entries_and_two_manifests_are_errors() {
        let typo = "-- transitus:capabilities\n-- filesytem = [\"x\"]\n";
        let twice = "-- transitus:capabilities\n-- exec = []\n\n-- transitus:capabilities\n";
        let bad_port = Manifest {
            network: vec!["example.com:http".into()],
            ..Manifest::default()
        };
        let missing_dir = Manifest {
            filesystem: vec!["does/not/exist".into()],
            ..Manifest::default()
        };
        let dir = tempfile::tempdir().expect("tempdir");

        for err in [
            Manifest::parse(typo, "--").expect_err("typo"),
            Manifest::parse(twice, "--").expect_err("twice"),
            Capabilities::grant(&bad_port, dir.path()).expect_err("port"),
            Capabilities::grant(&missing_dir, dir.path()).expect_err("missing"),
        ] {
            assert_eq!(err.kind, ErrorKind::InvalidRequest, "{err}");
        }
    }

    /// The acceptance case: granted only one folder, a script cannot leave it by `..`, by an
    /// absolute path or through a symlink, but can create files inside it.
    #[test]
    fn a_filesystem_grant_cannot_be_escaped() {
        let dir = tempfile::tempdir().expect("tempdir");
        let allowed = dir.path().join("allowed");
        let secret = dir.path().join("secret");
        fs::create_dir_all(allowed.join("sub")).expect("allowed");
        fs::create_dir_all(&secret).expect("secret");
        fs::write(secret.join("key.txt"), "x").expect("key");
        let manifest = Manifest {
            filesystem: vec!["allowed".into()],
            ..Manifest::default()
        };
        let caps = Capabilities::grant(&manifest, dir.path()).expect("granted");

        let inside = caps.path("allowed/sub/../new.txt").expect("inside");
        assert!(inside.ends_with("new.txt"));
        assert!(caps.path("allowed/sub").is_ok());
        let escapes = [
            "allowed/../secret/key.txt".to_owned(),
            "allowed/sub/../../secret".to_owned(),
            "secret/key.txt".to_owned(),
            secret.join("key.txt").display().to_string(),
            "allowed/..".to_owned(),
        ];
        for path in &escapes {
            let err = caps.path(path).expect_err(path);
            assert_eq!(err.kind, ErrorKind::PermissionDenied, "{path}: {err}");
        }

        link_dir(&secret, &allowed.join("link"));
        for path in ["allowed/link/key.txt", "allowed/link"] {
            let err = caps.path(path).expect_err(path);
            assert_eq!(err.kind, ErrorKind::PermissionDenied, "{path}: {err}");
        }
        if link_file(&secret.join("gone.txt"), &allowed.join("dangling")) {
            let err = caps.path("allowed/dangling").expect_err("dangling");
            assert_eq!(err.kind, ErrorKind::PermissionDenied, "{err}");
        }
    }

    /// An export is written by Transitus to an absolute path, so a script's `filesystem` grant is
    /// checked on top of its scope.
    #[test]
    fn an_export_must_land_inside_the_filesystem_grant() {
        let dir = tempfile::tempdir().expect("tempdir");
        let allowed = dir.path().join("allowed");
        fs::create_dir_all(&allowed).expect("allowed");
        fs::create_dir_all(dir.path().join("other")).expect("other");
        let export = |path: &Path| {
            Request::from_json(
                "export.write",
                serde_json::json!({
                    "path": path,
                    "passphrase": "sec_00000000000000000000000000000000",
                }),
            )
            .expect("request")
        };
        let grant = |api: &[Scope], filesystem: &[&str]| {
            let manifest = Manifest {
                api: api.to_vec(),
                filesystem: filesystem.iter().map(|path| (*path).to_owned()).collect(),
                ..Manifest::default()
            };
            Capabilities::grant(&manifest, dir.path()).expect("granted")
        };
        let full = grant(&[Scope::ExportWrite], &["allowed"]);

        assert!(
            full.check_request(&export(&allowed.join("new.txexport")))
                .is_ok()
        );
        for outside in [
            dir.path().join("other").join("new.txexport"),
            allowed.join("..").join("other").join("new.txexport"),
        ] {
            let err = full.check_request(&export(&outside)).expect_err("outside");
            assert_eq!(err.kind, ErrorKind::PermissionDenied, "{err}");
        }
        let no_scope = grant(&[], &["allowed"]).check_request(&export(&allowed.join("a")));
        assert!(
            no_scope
                .expect_err("no scope")
                .message
                .contains("`export:write`")
        );
        let no_grant = grant(&[Scope::ExportWrite], &[]).check_request(&export(&allowed.join("a")));
        let err = no_grant.expect_err("no filesystem capability");
        assert_eq!(err.kind, ErrorKind::PermissionDenied, "{err}");
    }

    /// An import reads a file of the user's, so its path needs the `filesystem` grant on top of
    /// the scope, in preview mode as well.
    #[test]
    fn an_import_must_read_from_inside_the_filesystem_grant() {
        let dir = tempfile::tempdir().expect("tempdir");
        let allowed = dir.path().join("allowed");
        fs::create_dir_all(&allowed).expect("allowed");
        fs::create_dir_all(dir.path().join("other")).expect("other");
        let import = |path: &Path| {
            Request::from_json(
                "import.apply",
                serde_json::json!({
                    "path": path,
                    "passphrase": "sec_00000000000000000000000000000000",
                }),
            )
            .expect("request")
        };
        let grant = |api: &[Scope], filesystem: &[&str]| {
            let manifest = Manifest {
                api: api.to_vec(),
                filesystem: filesystem.iter().map(|path| (*path).to_owned()).collect(),
                ..Manifest::default()
            };
            Capabilities::grant(&manifest, dir.path()).expect("granted")
        };
        let full = grant(&[Scope::ImportWrite], &["allowed"]);

        assert!(
            full.check_request(&import(&allowed.join("backup.txexport")))
                .is_ok()
        );
        for outside in [
            dir.path().join("other").join("backup.txexport"),
            allowed.join("..").join("other").join("backup.txexport"),
        ] {
            let err = full.check_request(&import(&outside)).expect_err("outside");
            assert_eq!(err.kind, ErrorKind::PermissionDenied, "{err}");
        }
        let export_only = grant(&[Scope::ExportWrite], &["allowed"])
            .check_request(&import(&allowed.join("backup.txexport")));
        assert!(
            export_only
                .expect_err("no scope")
                .message
                .contains("`import:write`")
        );
        let no_grant = grant(&[Scope::ImportWrite], &[]).check_request(&import(&allowed.join("a")));
        let err = no_grant.expect_err("no filesystem capability");
        assert_eq!(err.kind, ErrorKind::PermissionDenied, "{err}");
    }

    /// Tag writes need `credentials:write` itself: neither an empty manifest, `vault:list`, a
    /// `vault` entry nor every other scope grants it.
    #[test]
    fn changing_vault_entry_tags_needs_the_credentials_write_scope() {
        let dir = tempfile::tempdir().expect("tempdir");
        let id = CredentialRef::random();
        let calls = [
            Request::from_json(
                "vault.set_tags",
                serde_json::json!({ "id": id, "tags": ["core"] }),
            )
            .expect("set"),
            Request::from_json("vault.clear_tags", serde_json::json!({ "id": id })).expect("clear"),
        ];
        let grant = |api: Vec<Scope>| {
            let manifest = Manifest {
                api,
                vault: vec![id],
                ..Manifest::default()
            };
            Capabilities::grant(&manifest, dir.path()).expect("granted")
        };
        let others = Scope::ALL
            .into_iter()
            .filter(|scope| *scope != Scope::CredentialsWrite)
            .collect();

        for denied in [
            grant(Vec::new()),
            grant(vec![Scope::VaultList]),
            grant(others),
        ] {
            for call in &calls {
                let err = denied.check_request(call).expect_err(call.method());
                assert_eq!(err.kind, ErrorKind::PermissionDenied, "{err}");
                assert!(err.message.contains("`credentials:write`"), "{err}");
            }
        }
        let granted = grant(vec![Scope::CredentialsWrite]);
        for call in &calls {
            assert!(granted.check_request(call).is_ok(), "{}", call.method());
        }
    }

    #[cfg(unix)]
    fn link_dir(target: &Path, link: &Path) {
        std::os::unix::fs::symlink(target, link).expect("symlink");
    }

    /// A junction: unlike a symlink it needs no privilege on Windows.
    #[cfg(windows)]
    fn link_dir(target: &Path, link: &Path) {
        let status = std::process::Command::new("cmd")
            .arg("/C")
            .arg("mklink")
            .arg("/J")
            .arg(link)
            .arg(target)
            .stdout(std::process::Stdio::null())
            .status()
            .expect("mklink");
        assert!(status.success(), "mklink /J failed");
    }

    #[cfg(unix)]
    fn link_file(target: &Path, link: &Path) -> bool {
        std::os::unix::fs::symlink(target, link).expect("symlink");
        true
    }

    /// False when Windows refuses symlinks (no developer mode or privilege).
    #[cfg(windows)]
    fn link_file(target: &Path, link: &Path) -> bool {
        std::os::windows::fs::symlink_file(target, link).is_ok()
    }
}
