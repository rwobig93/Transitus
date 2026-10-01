use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

use serde::Deserialize;
use transitus_core::model::CredentialRef;

use crate::api::{ApiError, ErrorKind, SecretGrant};

/// The line that opens a capability manifest, after the language's comment prefix.
pub const MANIFEST_MARKER: &str = "transitus:capabilities";

/// What a script asks for, as written in its manifest: the comment lines right after a
/// `transitus:capabilities` line at the top of the script, before any code, read as TOML.
///
/// ```lua
/// -- transitus:capabilities
/// -- filesystem = ["reports"]
/// -- exec = ["/usr/bin/ping"]
/// -- network = ["intranet.example:8080"]
/// -- vault = ["6f1c2d1e-3b7a-4f0e-9c55-2b1d9e7a4c10"]
/// ```
///
/// A key left out grants nothing; an unknown key is an error rather than ignored, so a typo
/// never silently changes what a script may do.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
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
}

impl Manifest {
    /// The manifest in `source`, a script whose line comments start with `comment`; an empty
    /// manifest when the script has none.
    pub fn parse(source: &str, comment: &str) -> Result<Self, ApiError> {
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
            if text.trim() != MANIFEST_MARKER {
                continue;
            }
            if body.is_some() {
                return Err(invalid("the script has more than one capability manifest"));
            }
            let mut toml = String::new();
            while let Some(text) = lines
                .peek()
                .and_then(|(_, line)| line.trim().strip_prefix(comment))
            {
                toml.push_str(text);
                toml.push('\n');
                lines.next();
            }
            body = Some(toml);
        }
        match body {
            Some(toml) => toml::from_str(&toml).map_err(|err| invalid(err.message())),
            None => Ok(Self::default()),
        }
    }
}

fn invalid(detail: impl std::fmt::Display) -> ApiError {
    ApiError::invalid(format!("invalid capability manifest: {detail}"))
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
    /// Canonical paths, so `..` and symlinks cannot reach around them.
    filesystem: Vec<PathBuf>,
    exec: Vec<String>,
    network: Vec<Endpoint>,
    vault: Vec<CredentialRef>,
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
        Ok(Self {
            filesystem,
            exec: manifest.exec.clone(),
            network,
            vault: manifest.vault.clone(),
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
        if self
            .filesystem
            .iter()
            .any(|root| canonical.starts_with(root))
        {
            Ok(canonical)
        } else {
            Err(outside(requested))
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

fn outside(requested: &str) -> ApiError {
    ApiError::new(
        ErrorKind::PermissionDenied,
        format!("`{requested}` is outside the script's filesystem capability"),
    )
}

/// 8-1's vault hook: a run reads only the secrets its manifest lists.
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
