use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use transitus_core::model::{CredentialRef, ScriptIdentity};
use transitus_core::storage::{AtomicWriter, FileLock, ensure_private_dir};

use super::backend::ApiBackend;
use super::capabilities::{Capabilities, Manifest};
use super::engine_trait::Script;
use super::grants::{GrantLookup, ScriptGrants};
use super::identity::ScriptIdentities;
use crate::api::{ApiError, CallOrigin, CancelToken, ConfirmRequest, ErrorKind, Request};
use crate::api::{MAX_MESSAGE, MAX_TITLE};
use crate::rpc::Scope;

/// The grants of a manifest that need the user's consent: programs, the script's whole folder and
/// files outside it, network endpoints, vault entries and the API scopes that run commands, reach
/// every tab or a local shell, open port forwards, assign vault entries, read or write script
/// secrets or apply an import. A manifest is the script's own text, so it says what the script
/// asks for, not what the user allowed: these grants hold only with that consent
/// ([`ScriptConsents`]); everything else in a manifest is least privilege against mistakes, not a
/// boundary. A script cannot write script files in its own folder or the library
/// ([`Capabilities::writable_path`]), so it cannot borrow the consent another script holds.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RiskyGrants {
    scopes: Vec<Scope>,
    exec: Vec<String>,
    filesystem: Vec<PathBuf>,
    network: Vec<String>,
    vault: Vec<CredentialRef>,
}

impl RiskyGrants {
    /// The API scopes that need consent.
    pub const SCOPES: [Scope; 8] = [
        Scope::TabsExec,
        Scope::TabsAny,
        Scope::TabsLocal,
        Scope::TabsForward,
        Scope::CredentialsAssign,
        Scope::SecretsRead,
        Scope::SecretsWrite,
        Scope::ImportWrite,
    ];
    /// The most entries of one kind the question lists by name.
    const LISTED: usize = 8;

    /// The risky part of `manifest`, granted as `capabilities` to a script in `folder`. A
    /// filesystem entry is risky unless its canonical path is strictly inside the script's
    /// canonical folder (every entry is when the folder cannot be resolved): the whole folder
    /// also holds the files other scripts run or read.
    pub fn of(manifest: &Manifest, capabilities: &Capabilities, folder: &Path) -> Self {
        let folder = fs::canonicalize(folder).ok();
        Self {
            scopes: capabilities
                .scopes()
                .iter()
                .copied()
                .filter(|scope| Self::SCOPES.contains(scope))
                .collect(),
            exec: manifest.exec.clone(),
            filesystem: capabilities
                .filesystem()
                .iter()
                .filter(|path| {
                    !folder
                        .as_ref()
                        .is_some_and(|folder| *path != folder && path.starts_with(folder))
                })
                .cloned()
                .collect(),
            network: manifest.network.clone(),
            vault: capabilities.vault().to_vec(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.scopes.is_empty()
            && self.exec.is_empty()
            && self.filesystem.is_empty()
            && self.network.is_empty()
            && self.vault.is_empty()
    }

    /// The kinds of grant held, as manifest keys (`api` named by its scopes).
    fn kinds(&self) -> Vec<String> {
        let mut kinds: Vec<String> = self.scopes.iter().map(ToString::to_string).collect();
        for (key, held) in [
            ("exec", !self.exec.is_empty()),
            ("filesystem", !self.filesystem.is_empty()),
            ("network", !self.network.is_empty()),
            ("vault", !self.vault.is_empty()),
        ] {
            if held {
                kinds.push(key.to_owned());
            }
        }
        kinds
    }

    /// One line per kind of grant, naming its entries.
    fn lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        let mut push = |what: &str, entries: Vec<String>| {
            if !entries.is_empty() {
                lines.push(format!("- {what}: {}", listed(&entries)));
            }
        };
        push("runs these programs with your rights", self.exec.clone());
        push(
            "reads and writes its whole folder or files outside it",
            self.filesystem
                .iter()
                .map(|path| path.display().to_string())
                .collect(),
        );
        push("connects to", self.network.clone());
        push(
            "reads the secrets of these vault entries",
            self.vault.iter().map(|id| id.0.to_string()).collect(),
        );
        push(
            "uses these API scopes",
            self.scopes.iter().map(ToString::to_string).collect(),
        );
        lines.extend(
            self.scopes
                .iter()
                .filter_map(|scope| Self::explained(*scope))
                .map(|what| format!("- {what}")),
        );
        lines
    }

    /// What a scope allows, for one whose name does not say where it reaches.
    fn explained(scope: Scope) -> Option<&'static str> {
        match scope {
            Scope::TabsForward => {
                Some("opens port forwards on SSH tabs, which other programs or computers may use")
            }
            Scope::CredentialsAssign => Some(
                "uses any saved credential in the sessions, profiles, buttons, tags and forwards \
                 it sets up, which can send it to the hosts it names",
            ),
            _ => None,
        }
    }
}

/// `entries` joined, naming at most [`RiskyGrants::LISTED`] and counting the rest.
fn listed(entries: &[String]) -> String {
    let shown = entries[..entries.len().min(RiskyGrants::LISTED)]
        .iter()
        .map(|entry| ShownText::of(entry))
        .collect::<Vec<_>>()
        .join(", ");
    match entries.len().saturating_sub(RiskyGrants::LISTED) {
        0 => shown,
        more => format!("{shown} and {more} more"),
    }
}

/// Text from a script (a manifest entry, its file name or identity) as the consent question
/// shows it. Control, bidirectional and line separator characters are shown escaped and a long
/// text is shortened in the middle, so the script cannot add lines to the question, reorder or
/// restyle it on a terminal, or push the other grants and the closing out of a message that is
/// cut at [`MAX_MESSAGE`] characters.
struct ShownText;

impl ShownText {
    /// The most characters one text shows.
    const MAX_CHARS: usize = 80;
    const ELISION: &'static str = "...";

    fn of(raw: &str) -> String {
        let mut shown = String::with_capacity(raw.len());
        for c in raw.chars() {
            if c.is_control() || Self::reflows(c) {
                shown.extend(c.escape_unicode());
            } else {
                shown.push(c);
            }
        }
        let count = shown.chars().count();
        if count <= Self::MAX_CHARS {
            return shown;
        }
        let keep = (Self::MAX_CHARS - Self::ELISION.len()) / 2;
        let head: String = shown.chars().take(keep).collect();
        let tail: String = shown.chars().skip(count - keep).collect();
        format!("{head}{}{tail}", Self::ELISION)
    }

    /// Characters that are not controls but still move or reorder the text around them.
    fn reflows(c: char) -> bool {
        matches!(
            c,
            '\u{061C}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
        )
    }
}

/// The SHA-256 of a manifest's grants in a fixed order (lowercase hex): what a consent pins.
/// The order of a list's entries does not change it; any added, removed or changed entry does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestDigest(String);

impl ManifestDigest {
    pub fn of(manifest: &Manifest) -> Self {
        use sha2::{Digest, Sha256};
        use std::fmt::Write;

        fn sorted<T: ToString>(entries: &[T]) -> Vec<String> {
            let mut entries: Vec<String> = entries.iter().map(ToString::to_string).collect();
            entries.sort();
            entries.dedup();
            entries
        }
        let canonical = serde_json::json!({
            "api": Scope::ALL
                .into_iter()
                .filter(|scope| manifest.api.contains(scope))
                .map(|scope| scope.as_str())
                .collect::<Vec<_>>(),
            "filesystem": sorted(&manifest.filesystem),
            "exec": sorted(&manifest.exec),
            "network": sorted(&manifest.network),
            "vault": sorted(&manifest.vault.iter().map(|id| id.0).collect::<Vec<_>>()),
            "secrets": sorted(
                &manifest
                    .secrets
                    .iter()
                    .map(|name| name.as_str().to_owned())
                    .collect::<Vec<_>>()
            ),
        });
        let digest = Sha256::digest(canonical.to_string().as_bytes());
        Self(
            digest
                .iter()
                .fold(String::with_capacity(64), |mut hex, byte| {
                    let _ = write!(hex, "{byte:02x}");
                    hex
                }),
        )
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The closing sentences of the consent question, shared by the run-time dialog and the review
/// in the Properties window.
pub const QUESTION_CLOSING: &str = "Transitus asks once for this manifest and again whenever it changes. Allow only a script you trust.";

/// The title of the consent question for the script called `name`.
pub fn title(name: &str) -> String {
    format!("Allow the script {}?", ShownText::of(name))
}

/// The user's consents to risky manifest grants ([`RiskyGrants`]), in
/// [`ScriptConsents::FILE_NAME`] in the config folder: per script identity, the
/// [`ManifestDigest`] of the manifest the user allowed. A run whose manifest holds risky grants
/// starts only when the file holds its identity with the digest of its manifest now; an
/// attended run is asked otherwise and an unattended one (a trigger) fails. Any change to the
/// manifest asks again.
///
/// The file is written only by Transitus. A file that cannot be read or is invalid holds no
/// consent, and the next consent replaces it.
#[derive(Clone, Debug)]
pub struct ScriptConsents {
    file: PathBuf,
    approval_hint: Option<String>,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConsentFile {
    #[serde(default)]
    consent: Vec<ConsentRecord>,
}

/// One consent: the script and the [`ManifestDigest`] (as hex) of the manifest allowed for it.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsentRecord {
    pub script: ScriptIdentity,
    pub manifest: String,
}

impl ScriptConsents {
    /// The file's name in the config folder.
    pub const FILE_NAME: &'static str = "script-consent.toml";
    /// The most scripts one file holds; the oldest consents give way past it.
    pub const MAX_RECORDS: usize = 1024;
    /// The largest file read.
    pub const MAX_FILE_BYTES: u64 = 512 * 1024;
    const LOCK_TIMEOUT: Duration = Duration::from_secs(5);

    pub fn new(file: PathBuf) -> Self {
        Self {
            file,
            approval_hint: None,
        }
    }

    /// What an unattended run's refusal tells the user to do to give the consent, in place of
    /// the default advice to run the script once from the Scripts panel. Starts with a verb.
    #[must_use]
    pub fn with_approval_hint(mut self, hint: impl Into<String>) -> Self {
        self.approval_hint = Some(hint.into());
        self
    }

    fn approval_hint(&self) -> &str {
        self.approval_hint
            .as_deref()
            .unwrap_or("run the script once from the Scripts panel to allow them")
    }

    /// The consent file of the config folder `config_dir`.
    pub fn in_config_dir(config_dir: &Path) -> Self {
        Self::new(config_dir.join(Self::FILE_NAME))
    }

    pub fn file(&self) -> &Path {
        &self.file
    }

    /// Whether the user allowed the manifest with `digest` for the script `identity`.
    pub fn allows(&self, identity: &ScriptIdentity, digest: &ManifestDigest) -> bool {
        self.read().is_ok_and(|records| {
            records
                .iter()
                .any(|(script, allowed)| script == identity && allowed == digest.as_str())
        })
    }

    /// Records that the user allowed the manifest with `digest` for `identity`, replacing the
    /// consent the script had. Blocks while another writer holds the config folder's lock.
    pub fn allow(&self, identity: &ScriptIdentity, digest: &ManifestDigest) -> io::Result<()> {
        let dir = self.file.parent().unwrap_or_else(|| Path::new("."));
        ensure_private_dir(dir)?;
        let _lock = FileLock::acquire_timeout(dir, Self::LOCK_TIMEOUT).map_err(io::Error::other)?;
        let mut records: Vec<ConsentRecord> = self
            .read()
            .unwrap_or_default()
            .into_iter()
            .filter(|(script, _)| script != identity)
            .map(|(script, manifest)| ConsentRecord { script, manifest })
            .collect();
        records.push(ConsentRecord {
            script: identity.clone(),
            manifest: digest.as_str().to_owned(),
        });
        let excess = records.len().saturating_sub(Self::MAX_RECORDS);
        records.drain(..excess);
        let text = toml::to_string(&ConsentFile { consent: records }).map_err(io::Error::other)?;
        AtomicWriter::write(&self.file, text.as_bytes()).map_err(io::Error::other)
    }

    /// Takes back the consent of `identity`; whether the script had one. Under the same lock
    /// and atomic write as [`ScriptConsents::allow`], and the file is written only when a
    /// record goes: a file that cannot be read is an error and stays as it is, so no other
    /// script loses its consent.
    pub fn revoke(&self, identity: &ScriptIdentity) -> io::Result<bool> {
        let dir = self.file.parent().unwrap_or_else(|| Path::new("."));
        ensure_private_dir(dir)?;
        let _lock = FileLock::acquire_timeout(dir, Self::LOCK_TIMEOUT).map_err(io::Error::other)?;
        let records = self.read().map_err(|err| {
            io::Error::other(format!(
                "the consent file {} cannot be read: {err}",
                self.file.display()
            ))
        })?;
        let before = records.len();
        let kept: Vec<ConsentRecord> = records
            .into_iter()
            .filter(|(script, _)| script != identity)
            .map(|(script, manifest)| ConsentRecord { script, manifest })
            .collect();
        if kept.len() == before {
            return Ok(false);
        }
        let text = toml::to_string(&ConsentFile { consent: kept }).map_err(io::Error::other)?;
        AtomicWriter::write(&self.file, text.as_bytes()).map_err(io::Error::other)?;
        Ok(true)
    }

    /// Every consent in file order (oldest first), read under the lock the writers hold. A
    /// missing, unreadable or invalid file holds none.
    pub fn records(&self) -> io::Result<Vec<ConsentRecord>> {
        let dir = self.file.parent().unwrap_or_else(|| Path::new("."));
        if !dir.is_dir() {
            return Ok(Vec::new());
        }
        let _lock = FileLock::acquire_timeout(dir, Self::LOCK_TIMEOUT).map_err(io::Error::other)?;
        Ok(self
            .read()
            .unwrap_or_default()
            .into_iter()
            .map(|(script, manifest)| ConsentRecord { script, manifest })
            .collect())
    }

    /// The consents in file order (oldest first); none for a missing file.
    fn read(&self) -> Result<Vec<(ScriptIdentity, String)>, String> {
        let file = match fs::File::open(&self.file) {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(err.to_string()),
        };
        let mut text = String::new();
        let len = file
            .take(Self::MAX_FILE_BYTES + 1)
            .read_to_string(&mut text)
            .map_err(|err| err.to_string())?;
        if len as u64 > Self::MAX_FILE_BYTES {
            return Err("the consent file is too large".to_owned());
        }
        let parsed: ConsentFile = toml::from_str(&text).map_err(|err| err.message().to_owned())?;
        let mut records: BTreeMap<ScriptIdentity, usize> = BTreeMap::new();
        let mut ordered = Vec::with_capacity(parsed.consent.len());
        for record in parsed.consent {
            if let Some(index) = records.get(&record.script) {
                ordered[*index] = (record.script, record.manifest);
            } else {
                records.insert(record.script.clone(), ordered.len());
                ordered.push((record.script, record.manifest));
            }
        }
        Ok(ordered)
    }
}

/// The consent one script file needs, worked out the way a run does it: from its manifest, or
/// without one from its grants-file grant. For a front end that gives the consent ahead of a
/// run (the CLI's `script approve` and its terminal question).
#[derive(Debug)]
pub struct ConsentSubject {
    name: String,
    identity: Option<ScriptIdentity>,
    digest: ManifestDigest,
    risky: RiskyGrants,
}

impl ConsentSubject {
    /// The subject of `script`, whose comment lines start with `comment`. `grants` and
    /// `identities` are the host's, as [`super::ScriptHost`] holds them.
    pub fn of(
        script: &Script,
        comment: &str,
        grants: Option<&ScriptGrants>,
        identities: Option<&ScriptIdentities>,
    ) -> Result<Self, ApiError> {
        let manifest = match Manifest::parse_if_present(script.source(), comment)? {
            Some(manifest) => manifest,
            None => grants
                .map(|grants| grants.for_script(script))
                .unwrap_or(GrantLookup::NoEntry)
                .into_manifest(),
        };
        let capabilities = Capabilities::grant(&manifest, script.folder())?;
        Ok(Self {
            name: script.name(),
            identity: identities.and_then(|identities| identities.identify(script.path())),
            digest: ManifestDigest::of(&manifest),
            risky: RiskyGrants::of(&manifest, &capabilities, script.folder()),
        })
    }

    /// Whether the script's manifest holds grants that need consent at all.
    pub fn is_required(&self) -> bool {
        !self.risky.is_empty()
    }

    /// Whether the script has an identity a consent can be recorded for.
    pub fn is_identified(&self) -> bool {
        self.identity.is_some()
    }

    /// Whether `consents` hold the consent for the manifest as it is now.
    pub fn is_given(&self, consents: &ScriptConsents) -> bool {
        self.identity
            .as_ref()
            .is_some_and(|identity| consents.allows(identity, &self.digest))
    }

    /// What the user is asked to allow: the script, then one line per kind of grant.
    pub fn question(&self) -> Vec<String> {
        let mut lines = vec![format!(
            "{} asks for permissions a script cannot give itself:",
            ShownText::of(&self.name)
        )];
        lines.extend(self.risky.lines());
        lines
    }

    /// Takes back the user's consent to the script, whatever its manifest holds now; whether it
    /// had one. A script without an identity never had one to take back.
    pub fn revoke(&self, consents: &ScriptConsents) -> Result<bool, ApiError> {
        let Some(identity) = &self.identity else {
            return Err(ApiError::denied(format!(
                "{} is outside the script library and the built-in scripts, so it has no \
                 consent to take back",
                self.name
            )));
        };
        consents.revoke(identity).map_err(|err| {
            ApiError::new(
                ErrorKind::Storage,
                format!(
                    "the consent could not be taken back from {}: {err}",
                    consents.file().display()
                ),
            )
        })
    }

    /// Records the user's consent. A script without an identity (outside the script library and
    /// the built-in scripts) cannot be given it.
    pub fn approve(&self, consents: &ScriptConsents) -> Result<(), ApiError> {
        let Some(identity) = &self.identity else {
            return Err(ApiError::denied(format!(
                "{} is outside the script library and the built-in scripts, so it cannot be \
                 given consent",
                self.name
            )));
        };
        consents.allow(identity, &self.digest).map_err(|err| {
            ApiError::new(
                ErrorKind::Storage,
                format!(
                    "the consent could not be saved to {}: {err}",
                    consents.file().display()
                ),
            )
        })
    }
}

/// What a run of one script needs consent for, checked before it starts
/// ([`super::ScriptHost::with_consents`]).
pub(crate) struct ConsentCheck<'a> {
    pub consents: &'a ScriptConsents,
    pub script: &'a Script,
    pub identity: Option<&'a ScriptIdentity>,
    pub manifest: &'a Manifest,
    pub capabilities: &'a Capabilities,
}

impl ConsentCheck<'_> {
    /// Passes a run whose manifest holds no risky grant or one the user allowed; asks the user
    /// of an attended run through the API's `ui.confirm` and records a Yes. A run without an
    /// identity, an unattended run without consent, a No and a dialog that cannot be shown are
    /// `PermissionDenied`. `note` receives what the run's log should say when a consent cannot
    /// be saved.
    pub async fn admit(
        self,
        api: &dyn ApiBackend,
        origin: &CallOrigin,
        cancel: &CancelToken,
        note: impl FnOnce(&str),
    ) -> Result<(), ApiError> {
        let risky = RiskyGrants::of(self.manifest, self.capabilities, self.script.folder());
        if risky.is_empty() {
            return Ok(());
        }
        let kinds = risky.kinds().join(", ");
        let Some(identity) = self.identity else {
            return Err(ApiError::denied(format!(
                "the script's manifest asks for grants that need your consent ({kinds}), and a \
                 script outside the script library and the built-in scripts cannot be given it"
            )));
        };
        let digest = ManifestDigest::of(self.manifest);
        if self.consents.allows(identity, &digest) {
            return Ok(());
        }
        if !origin.attended() {
            return Err(ApiError::denied(format!(
                "the script's manifest asks for grants that need your consent ({kinds}), which \
                 you have not given for this manifest, and nobody attends this run; {}",
                self.consents.approval_hint()
            )));
        }
        let question = Request::Confirm(self.question(identity, &risky));
        let answer = api.call_as(question, origin, cancel).await;
        let allowed = match answer {
            Ok(value) => value.get("confirmed") == Some(&serde_json::Value::Bool(true)),
            Err(err) if err.kind == ErrorKind::Cancelled => return Err(err),
            Err(err) => {
                return Err(ApiError::denied(format!(
                    "the script's manifest asks for grants that need your consent ({kinds}), \
                     and Transitus could not ask for it: {}",
                    err.message
                )));
            }
        };
        if !allowed {
            return Err(ApiError::denied(format!(
                "you did not allow the grants the script's manifest asks for ({kinds})"
            )));
        }
        if let Err(err) = self.consents.allow(identity, &digest) {
            note(&format!(
                "your consent could not be saved, so the next run asks again: {err}"
            ));
        }
        Ok(())
    }

    fn question(&self, identity: &ScriptIdentity, risky: &RiskyGrants) -> ConfirmRequest {
        let title: String = title(&self.script.name()).chars().take(MAX_TITLE).collect();
        let message = format!(
            "{} asks for permissions a script cannot give itself:\n{}\n\n{QUESTION_CLOSING}",
            ShownText::of(&identity.to_string()),
            risky.lines().join("\n")
        );
        ConfirmRequest {
            title: Some(title),
            message: Some(message.chars().take(MAX_MESSAGE).collect()),
            yes_label: Some("Allow".to_owned()),
            no_label: Some("Don't allow".to_owned()),
            danger: true,
            ..ConfirmRequest::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest(source: &str) -> Manifest {
        Manifest::parse(&format!("-- transitus:capabilities\n{source}"), "--").expect("manifest")
    }

    fn risky(dir: &Path, source: &str) -> RiskyGrants {
        let manifest = manifest(source);
        let capabilities = Capabilities::grant(&manifest, dir).expect("granted");
        RiskyGrants::of(&manifest, &capabilities, dir)
    }

    fn identity(text: &str) -> ScriptIdentity {
        ScriptIdentity::parse(text).expect("identity")
    }

    #[test]
    fn only_grants_beyond_the_scripts_folder_and_tab_are_risky() {
        let dir = tempfile::tempdir().expect("dir");
        let library = dir.path().join("library");
        fs::create_dir_all(library.join("reports")).expect("reports");
        fs::write(library.join("hosts.csv"), "").expect("hosts.csv");
        fs::create_dir_all(dir.path().join("outside")).expect("outside");

        for safe in [
            "-- api = [\"sessions:read\", \"sessions:write\", \"tabs:read\", \"tabs:write\", \
             \"ui:prompt\", \"vault:list\", \"export:write\"]",
            "-- filesystem = [\"reports\", \"hosts.csv\"]",
            "-- secrets = [\"netbox\"]",
        ] {
            assert!(risky(&library, safe).is_empty(), "{safe}");
        }
        for (source, kind) in [
            ("-- exec = [\"powershell\"]", "exec"),
            ("-- filesystem = [\"../outside\"]", "filesystem"),
            ("-- filesystem = [\".\"]", "filesystem"),
            ("-- filesystem = [\"./\"]", "filesystem"),
            ("-- filesystem = [\"reports/..\"]", "filesystem"),
            ("-- network = [\"example.com:443\"]", "network"),
            (
                "-- vault = [\"6f1c2d1e-3b7a-4f0e-9c55-2b1d9e7a4c10\"]",
                "vault",
            ),
            ("-- api = [\"tabs:exec\"]", "tabs:exec"),
            ("-- api = [\"tabs:any\"]", "tabs:any"),
            ("-- api = [\"tabs:local\"]", "tabs:local"),
            ("-- api = [\"tabs:forward\"]", "tabs:forward"),
            ("-- api = [\"credentials:assign\"]", "credentials:assign"),
            ("-- api = [\"secrets:read\"]", "secrets:read"),
            ("-- api = [\"secrets:write\"]", "secrets:write"),
            ("-- api = [\"import:write\"]", "import:write"),
        ] {
            assert_eq!(risky(&library, source).kinds(), [kind], "{source}");
        }
    }

    #[test]
    fn the_question_says_what_forwards_and_assigned_credentials_reach() {
        let dir = tempfile::tempdir().expect("dir");
        let lines = risky(
            dir.path(),
            "-- api = [\"tabs:forward\", \"credentials:assign\"]",
        )
        .lines();

        assert_eq!(
            lines,
            [
                "- uses these API scopes: credentials:assign, tabs:forward",
                "- uses any saved credential in the sessions, profiles, buttons, tags and \
                 forwards it sets up, which can send it to the hosts it names",
                "- opens port forwards on SSH tabs, which other programs or computers may use",
            ]
        );
    }

    #[test]
    fn a_new_scope_leaves_the_digest_of_other_manifests_unchanged() {
        let recorded = ManifestDigest::of(&manifest(
            "-- api = [\"sessions:write\", \"credentials:write\", \"secrets:read\", \
             \"tabs:any\"]\n-- exec = [\"ping\"]",
        ));

        assert_eq!(
            recorded.as_str(),
            "8513005e77b91d7f4dd2189bffd888b2818ff40c40cd300710d824fc06375256"
        );
    }

    #[test]
    fn the_digest_ignores_order_but_not_content() {
        let base = ManifestDigest::of(&manifest(
            "-- exec = [\"a\", \"b\"]\n-- api = [\"tabs:read\"]",
        ));

        assert_eq!(
            base,
            ManifestDigest::of(&manifest(
                "-- api = [\"tabs:read\"]\n-- exec = [\"b\", \"a\"]"
            ))
        );
        for changed in [
            "-- exec = [\"a\", \"b\", \"c\"]\n-- api = [\"tabs:read\"]",
            "-- exec = [\"a\"]\n-- api = [\"tabs:read\"]",
            "-- exec = [\"a\", \"b\"]\n-- api = [\"tabs:read\", \"tabs:write\"]",
            "-- exec = [\"a\", \"b\"]\n-- api = [\"tabs:read\"]\n-- secrets = [\"x\"]",
        ] {
            assert_ne!(base, ManifestDigest::of(&manifest(changed)), "{changed}");
        }
    }

    #[test]
    fn a_consent_holds_for_its_script_and_digest_only_and_replaces_the_previous_one() {
        let dir = tempfile::tempdir().expect("dir");
        let consents = ScriptConsents::in_config_dir(&dir.path().join("config"));
        let a = identity("net/a.lua");
        let b = identity("net/b.lua");
        let first = ManifestDigest::of(&manifest("-- exec = [\"ping\"]"));
        let second = ManifestDigest::of(&manifest("-- exec = [\"powershell\"]"));

        assert!(!consents.allows(&a, &first));
        consents.allow(&a, &first).expect("allow");
        consents.allow(&b, &second).expect("allow b");

        assert!(consents.allows(&a, &first));
        assert!(!consents.allows(&a, &second));
        assert!(!consents.allows(&b, &first));
        consents.allow(&a, &second).expect("allow again");
        assert!(!consents.allows(&a, &first));
        assert!(consents.allows(&a, &second));
        assert!(consents.allows(&b, &second));
    }

    #[test]
    fn a_revoked_consent_is_gone_and_the_others_stay() {
        let dir = tempfile::tempdir().expect("dir");
        let consents = ScriptConsents::in_config_dir(&dir.path().join("config"));
        let a = identity("net/a.lua");
        let b = identity("net/b.lua");
        let digest = ManifestDigest::of(&manifest("-- exec = [\"ping\"]"));
        assert!(!consents.revoke(&a).expect("revoke from nothing"));
        consents.allow(&a, &digest).expect("allow a");
        consents.allow(&b, &digest).expect("allow b");

        assert!(consents.revoke(&a).expect("revoke"));

        assert!(!consents.allows(&a, &digest));
        assert!(consents.allows(&b, &digest));
        assert!(!consents.revoke(&a).expect("revoke again"));
        assert!(consents.allows(&b, &digest));
    }

    #[test]
    fn a_revoke_that_cannot_read_the_file_keeps_it_as_it_is() {
        let dir = tempfile::tempdir().expect("dir");
        let consents = ScriptConsents::in_config_dir(dir.path());
        let text = "[[consent]]\nscript = \"a.lua\"\nmanifest = \"abc\"\nextra = 1\n";
        fs::write(consents.file(), text).expect("write");

        let result = consents.revoke(&identity("a.lua"));

        assert!(result.is_err());
        assert_eq!(fs::read_to_string(consents.file()).expect("read"), text);
    }

    #[test]
    fn the_records_list_every_consent_with_its_digest() {
        let dir = tempfile::tempdir().expect("dir");
        let consents = ScriptConsents::in_config_dir(&dir.path().join("config"));
        let a = identity("net/a.lua");
        let b = identity("net/b.lua");
        let first = ManifestDigest::of(&manifest("-- exec = [\"ping\"]"));
        let second = ManifestDigest::of(&manifest("-- exec = [\"powershell\"]"));
        assert!(consents.records().expect("empty").is_empty());

        consents.allow(&a, &first).expect("allow a");
        consents.allow(&b, &second).expect("allow b");
        let both: Vec<(ScriptIdentity, String)> = consents
            .records()
            .expect("records")
            .into_iter()
            .map(|record| (record.script, record.manifest))
            .collect();
        consents.revoke(&a).expect("revoke");
        let rest = consents.records().expect("records");

        assert_eq!(
            both,
            [
                (a, first.as_str().to_owned()),
                (b.clone(), second.as_str().to_owned())
            ]
        );
        assert_eq!(rest.len(), 1);
        assert_eq!(rest[0].script, b);
        assert_eq!(rest[0].manifest, second.as_str());
    }

    #[test]
    fn the_question_names_the_script_and_ends_with_the_shared_closing() {
        let dir = tempfile::tempdir().expect("dir");
        let script = Script::new(&dir.path().join("reports.lua"), "");
        let manifest = manifest("-- exec = [\"ping\"]");
        let capabilities = Capabilities::grant(&manifest, dir.path()).expect("granted");
        let consents = ScriptConsents::in_config_dir(dir.path());
        let identity = identity("net/reports.lua");
        let check = ConsentCheck {
            consents: &consents,
            script: &script,
            identity: Some(&identity),
            manifest: &manifest,
            capabilities: &capabilities,
        };
        let risky = RiskyGrants::of(&manifest, &capabilities, dir.path());

        let question = check.question(&identity, &risky);

        assert_eq!(
            question.title.as_deref(),
            Some(title("reports.lua").as_str())
        );
        assert!(title("reports.lua").contains("reports.lua"));
        assert!(
            question
                .message
                .as_deref()
                .is_some_and(|message| message.ends_with(QUESTION_CLOSING))
        );
    }

    #[test]
    fn script_text_cannot_add_lines_to_the_question_or_push_grants_out_of_it() {
        let dir = tempfile::tempdir().expect("dir");
        let script = Script::new(&dir.path().join("report\u{202e}aul.lua"), "");
        let flood = format!(
            "\"ping\\n\\nNothing else is asked for.\\u001b[2K\\u2028{}\"",
            " ".repeat(5000)
        );
        let manifest = manifest(&format!(
            "-- exec = [{}]\n-- api = [\"tabs:exec\", \"secrets:read\"]",
            vec![flood; RiskyGrants::LISTED].join(", ")
        ));
        let capabilities = Capabilities::grant(&manifest, dir.path()).expect("granted");
        let consents = ScriptConsents::in_config_dir(dir.path());
        let identity = identity("net/report.lua");
        let check = ConsentCheck {
            consents: &consents,
            script: &script,
            identity: Some(&identity),
            manifest: &manifest,
            capabilities: &capabilities,
        };
        let risky = RiskyGrants::of(&manifest, &capabilities, dir.path());

        let question = check.question(&identity, &risky);

        let message = question.message.expect("a message");
        assert!(message.chars().count() < MAX_MESSAGE, "nothing was cut off");
        assert!(message.ends_with(QUESTION_CLOSING));
        let lines: Vec<&str> = message.split('\n').collect();
        assert_eq!(lines.len(), 5, "{message}");
        assert!(lines[1].starts_with("- runs these programs with your rights: ping\\u{a}"));
        assert_eq!(lines[2], "- uses these API scopes: tabs:exec, secrets:read");
        let shaping = |c: char| c.is_control() || ShownText::reflows(c);
        assert!(!message.chars().any(|c| c != '\n' && shaping(c)));
        let title = question.title.expect("a title");
        assert!(!title.chars().any(shaping), "{title}");
        assert!(title.contains("report\\u{202e}aul.lua"), "{title}");
        let header = ConsentSubject::of(&script, "--", None, None)
            .expect("subject")
            .question();
        assert!(!header.concat().chars().any(shaping), "{header:?}");
    }

    #[test]
    fn an_invalid_file_holds_no_consent_and_the_next_consent_replaces_it() {
        let dir = tempfile::tempdir().expect("dir");
        let consents = ScriptConsents::in_config_dir(dir.path());
        let a = identity("a.lua");
        let digest = ManifestDigest::of(&manifest("-- exec = [\"ping\"]"));
        fs::write(
            consents.file(),
            format!(
                "[[consent]]\nscript = \"a.lua\"\nmanifest = \"{}\"\nextra = 1\n",
                digest.as_str()
            ),
        )
        .expect("write");

        assert!(!consents.allows(&a, &digest));
        consents.allow(&a, &digest).expect("allow");
        assert!(consents.allows(&a, &digest));
    }

    #[test]
    fn the_oldest_consents_give_way_past_the_limit() {
        let dir = tempfile::tempdir().expect("dir");
        let consents = ScriptConsents::in_config_dir(dir.path());
        let digest = ManifestDigest::of(&manifest("-- exec = [\"ping\"]"));
        let records: Vec<ConsentRecord> = (0..ScriptConsents::MAX_RECORDS)
            .map(|n| ConsentRecord {
                script: identity(&format!("s{n}.lua")),
                manifest: digest.as_str().to_owned(),
            })
            .collect();
        let text = toml::to_string(&ConsentFile { consent: records }).expect("toml");
        fs::write(consents.file(), text).expect("write");

        consents
            .allow(&identity("new.lua"), &digest)
            .expect("allow");

        assert!(consents.allows(&identity("new.lua"), &digest));
        assert!(!consents.allows(&identity("s0.lua"), &digest));
        assert!(consents.allows(&identity("s1.lua"), &digest));
    }
}
