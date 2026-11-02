use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use serde::Deserialize;

use super::capabilities::Manifest;
use super::engine_trait::Script;

/// Capabilities the user grants to library scripts that have no manifest, from a file of their
/// own: [`ScriptGrants::FILE_NAME`] in the config folder. Each `[[grant]]` names a script by its
/// path below the script library (`/` separators), pins the SHA-256 of its source and lists
/// capabilities with the [`Manifest`] keys, which mean what they mean in a manifest (relative
/// `filesystem` entries start at the script's folder):
///
/// ```toml
/// [[grant]]
/// script = "network/backup.lua"
/// sha256 = "<the script's SHA-256, 64 lowercase hex digits>"
/// api = ["sessions:read"]
/// filesystem = ["reports"]
/// ```
///
/// The file widens what a script may do, so the rule is strict:
/// - a grant applies only to the file at that path inside the library, both canonicalised, so
///   a symlink leading out of the library never matches;
/// - only while the script's source has the pinned hash: any edit voids the grant;
/// - a manifest in the script always wins, and the file is not consulted for it;
/// - anything wrong with the file (TOML errors, an unknown key, a bad hash, a path that is
///   absolute or holds `..`, a script granted twice, more than [`ScriptGrants::MAX_GRANTS`]
///   grants, more than [`ScriptGrants::MAX_FILE_BYTES`]) makes the whole file grant nothing.
///
/// The file is read when a run starts, so an edit applies to the next run.
#[derive(Clone, Debug)]
pub struct ScriptGrants {
    file: PathBuf,
    library_root: PathBuf,
}

impl ScriptGrants {
    /// The grants file's name in the config folder.
    pub const FILE_NAME: &'static str = "script-grants.toml";
    /// The most grants one file may hold.
    pub const MAX_GRANTS: usize = 256;
    /// The largest grants file read.
    pub const MAX_FILE_BYTES: u64 = 256 * 1024;

    /// The grants in `file` for scripts of the library at `library_root`.
    pub fn new(file: PathBuf, library_root: PathBuf) -> Self {
        Self { file, library_root }
    }

    /// The grants file of the config folder `config_dir`.
    pub fn in_config_dir(config_dir: &Path, library_root: &Path) -> Self {
        Self::new(config_dir.join(Self::FILE_NAME), library_root.to_owned())
    }

    pub fn file(&self) -> &Path {
        &self.file
    }

    /// Reads the file now. A missing file grants nothing and is no problem.
    pub fn load(&self) -> LoadedGrants {
        let root = fs::canonicalize(&self.library_root).ok();
        let grants = read(&self.file).map(|entries| match &root {
            Some(root) => entries
                .into_iter()
                .filter_map(|entry| entry.resolve(root))
                .collect(),
            None => Vec::new(),
        });
        LoadedGrants { grants }
    }

    /// Reads the file and looks `script` up in it.
    pub fn for_script(&self, script: &Script) -> GrantLookup {
        self.load().for_script(script)
    }
}

/// What the grants file says about one script without a manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GrantLookup {
    /// A grant for the script's path whose hash matches its source.
    Granted(Manifest),
    /// No grant for the script (or no file, or the script lies outside the library).
    NoEntry,
    /// A grant for the script's path whose hash does not match: the script changed since.
    Void,
    /// The file is invalid and grants nothing to any script.
    FileInvalid(String),
}

impl GrantLookup {
    /// The capabilities a run gets from it: the granted ones, else none.
    pub fn into_manifest(self) -> Manifest {
        match self {
            Self::Granted(manifest) => manifest,
            _ => Manifest::default(),
        }
    }

    /// For a run's log: why a grant meant for `script` was not used, if one was.
    pub fn note(&self, script: &Script) -> Option<String> {
        let file = ScriptGrants::FILE_NAME;
        match self {
            Self::Void => Some(format!(
                "the grant for this script in {file} is void: the script changed since it was \
                 granted (its SHA-256 is now {}); it runs without capabilities",
                script.sha256()
            )),
            Self::FileInvalid(problem) => Some(format!(
                "{file} is invalid and grants nothing: {problem}; the script runs without \
                 capabilities"
            )),
            Self::Granted(_) | Self::NoEntry => None,
        }
    }
}

/// The grants file as read once, to look up any number of scripts.
#[derive(Debug)]
pub struct LoadedGrants {
    /// The grants whose script exists inside the library, or why the file is invalid.
    grants: Result<Vec<Resolved>, String>,
}

impl Default for LoadedGrants {
    /// No grants file.
    fn default() -> Self {
        Self {
            grants: Ok(Vec::new()),
        }
    }
}

impl LoadedGrants {
    /// Why the file grants nothing, when it is invalid.
    pub fn problem(&self) -> Option<&str> {
        self.grants.as_ref().err().map(String::as_str)
    }

    /// What the file grants `script` (as read for its run: the hash is over its source).
    pub fn for_script(&self, script: &Script) -> GrantLookup {
        let grants = match &self.grants {
            Ok(grants) => grants,
            Err(problem) => return GrantLookup::FileInvalid(problem.clone()),
        };
        // Every resolved grant lies inside the library, so a script matching one does too.
        let path = match fs::canonicalize(script.path()) {
            Ok(path) if !grants.is_empty() => path,
            _ => return GrantLookup::NoEntry,
        };
        match grants.iter().find(|grant| grant.path == path) {
            Some(grant) if grant.sha256 == script.sha256() => {
                GrantLookup::Granted(grant.manifest.clone())
            }
            Some(_) => GrantLookup::Void,
            None => GrantLookup::NoEntry,
        }
    }
}

/// A grant whose script was found inside the library.
#[derive(Debug)]
struct Resolved {
    /// The script's canonical path.
    path: PathBuf,
    sha256: String,
    manifest: Manifest,
}

/// One `[[grant]]` as written.
struct Entry {
    script: String,
    sha256: String,
    manifest: Manifest,
}

impl Entry {
    fn parse(mut table: toml::Table) -> Result<Self, String> {
        let script = take_string(&mut table, "script")?;
        let sha256 = take_string(&mut table, "sha256")?;
        let climbs = script
            .split('/')
            .any(|part| matches!(part, "" | "." | ".."));
        if climbs || script.contains(['\\', ':']) {
            return Err(format!(
                "`script = \"{script}\"` is not a path below the script library: write it \
                 relative to the library with `/` separators and without `.` or `..`"
            ));
        }
        let hex = sha256.len() == 64
            && sha256
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'));
        if !hex {
            return Err(format!(
                "`sha256` of `{script}` is not 64 lowercase hex digits"
            ));
        }
        let manifest = toml::Value::Table(table)
            .try_into()
            .map_err(|err: toml::de::Error| format!("`{script}`: {}", err.message()))?;
        Ok(Self {
            script,
            sha256,
            manifest,
        })
    }

    /// The grant when its script exists inside the canonical library folder `root`.
    fn resolve(self, root: &Path) -> Option<Resolved> {
        let joined = self
            .script
            .split('/')
            .fold(root.to_owned(), |path, part| path.join(part));
        let path = fs::canonicalize(joined).ok()?;
        path.starts_with(root).then_some(Resolved {
            path,
            sha256: self.sha256,
            manifest: self.manifest,
        })
    }
}

fn take_string(table: &mut toml::Table, key: &str) -> Result<String, String> {
    match table.remove(key) {
        Some(toml::Value::String(value)) => Ok(value),
        Some(_) => Err(format!("`{key}` is not a string")),
        None => Err(format!("a grant has no `{key}`")),
    }
}

/// The grants in `path`; none when there is no file.
fn read(path: &Path) -> Result<Vec<Entry>, String> {
    let file = match fs::File::open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(format!("it cannot be read: {err}")),
    };
    let mut text = String::new();
    match file
        .take(ScriptGrants::MAX_FILE_BYTES + 1)
        .read_to_string(&mut text)
    {
        Ok(len) if len as u64 > ScriptGrants::MAX_FILE_BYTES => Err(format!(
            "it is larger than {} KiB",
            ScriptGrants::MAX_FILE_BYTES / 1024
        )),
        Ok(_) => parse(&text),
        Err(err) if err.kind() == io::ErrorKind::InvalidData => {
            Err("it is not UTF-8 text".to_owned())
        }
        Err(err) => Err(format!("it cannot be read: {err}")),
    }
}

fn parse(text: &str) -> Result<Vec<Entry>, String> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct File {
        #[serde(default)]
        grant: Vec<toml::Table>,
    }

    let file: File = toml::from_str(text).map_err(|err| err.message().to_owned())?;
    if file.grant.len() > ScriptGrants::MAX_GRANTS {
        return Err(format!(
            "it has more than {} grants",
            ScriptGrants::MAX_GRANTS
        ));
    }
    let mut entries: Vec<Entry> = Vec::with_capacity(file.grant.len());
    for (index, table) in file.grant.into_iter().enumerate() {
        let entry = Entry::parse(table).map_err(|err| format!("grant {}: {err}", index + 1))?;
        if entries.iter().any(|seen| seen.script == entry.script) {
            return Err(format!(
                "grant {}: `{}` is granted more than once",
                index + 1,
                entry.script
            ));
        }
        entries.push(entry);
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpc::Scope;

    /// A library folder, a config folder and the grants file between them.
    struct Lab {
        dir: tempfile::TempDir,
    }

    impl Lab {
        fn new() -> Self {
            let lab = Self {
                dir: tempfile::tempdir().expect("dir"),
            };
            fs::create_dir_all(lab.library().join("net")).expect("library");
            lab
        }

        fn library(&self) -> PathBuf {
            self.dir.path().join("library")
        }

        fn grants(&self) -> ScriptGrants {
            ScriptGrants::in_config_dir(self.dir.path(), &self.library())
        }

        fn write_grants(&self, text: &str) {
            fs::write(self.grants().file(), text).expect("grants");
        }

        /// Writes `source` at `name` below the library and loads it as a run would.
        fn script(&self, name: &str, source: &str) -> Script {
            let path = self.library().join(name);
            fs::write(&path, source).expect("script");
            Script::load(&path).expect("load")
        }

        fn lookup(&self, script: &Script) -> GrantLookup {
            self.grants().for_script(script)
        }
    }

    fn grant(script: &str, sha256: &str, rest: &str) -> String {
        format!("[[grant]]\nscript = \"{script}\"\nsha256 = \"{sha256}\"\n{rest}\n")
    }

    const SOURCE: &str = "print(#transitus.sessions.list())\n";

    #[test]
    fn the_hash_is_the_sha256_of_the_source_bytes() {
        let script = Script::new(Path::new("x.lua"), "abc");

        assert_eq!(
            script.sha256(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn a_matching_path_and_hash_grant_exactly_the_listed_capabilities() {
        let lab = Lab::new();
        let script = lab.script("net/backup.lua", SOURCE);
        lab.write_grants(&grant(
            "net/backup.lua",
            &script.sha256(),
            "api = [\"sessions:read\"]\nexec = [\"ping\"]",
        ));

        assert_eq!(
            lab.lookup(&script),
            GrantLookup::Granted(Manifest {
                api: vec![Scope::SessionsRead],
                exec: vec!["ping".to_owned()],
                ..Manifest::default()
            })
        );
    }

    #[test]
    fn a_grant_lists_script_secrets_and_a_bad_name_voids_the_whole_file() {
        let lab = Lab::new();
        let script = lab.script("net/backup.lua", SOURCE);
        let keys = |names: &str| format!("api = [\"secrets:read\"]\nsecrets = [{names}]");
        lab.write_grants(&grant(
            "net/backup.lua",
            &script.sha256(),
            &keys("\"netbox\""),
        ));

        let granted = lab.lookup(&script);
        lab.write_grants(&grant(
            "net/backup.lua",
            &script.sha256(),
            &keys("\"NetBox\""),
        ));
        let invalid = lab.lookup(&script);

        let GrantLookup::Granted(manifest) = granted else {
            panic!("granted: {granted:?}");
        };
        assert_eq!(manifest.secrets[0].as_str(), "netbox");
        assert!(
            matches!(&invalid, GrantLookup::FileInvalid(message) if message.contains("a-z")),
            "{invalid:?}"
        );
    }

    #[test]
    fn a_one_byte_edit_voids_the_grant() {
        let lab = Lab::new();
        let script = lab.script("net/backup.lua", SOURCE);
        lab.write_grants(&grant(
            "net/backup.lua",
            &script.sha256(),
            "api = [\"sessions:read\"]",
        ));

        let edited = lab.script("net/backup.lua", &format!("{SOURCE} "));

        assert_eq!(lab.lookup(&edited), GrantLookup::Void);
        assert_eq!(lab.lookup(&edited).into_manifest(), Manifest::default());
        let note = lab.lookup(&edited).note(&edited).expect("note");
        assert!(note.contains(&edited.sha256()), "{note}");
    }

    #[test]
    fn a_grant_for_another_path_or_a_script_outside_the_library_does_not_apply() {
        let lab = Lab::new();
        let script = lab.script("net/backup.lua", SOURCE);
        let sibling = lab.script("other.lua", SOURCE);
        let outside_path = lab.dir.path().join("backup.lua");
        fs::write(&outside_path, SOURCE).expect("outside");
        let outside = Script::load(&outside_path).expect("load");
        lab.write_grants(&grant(
            "net/backup.lua",
            &script.sha256(),
            "api = [\"sessions:read\"]",
        ));

        assert_eq!(lab.lookup(&sibling), GrantLookup::NoEntry);
        assert_eq!(lab.lookup(&outside), GrantLookup::NoEntry);
    }

    #[test]
    fn no_grants_file_grants_nothing_without_a_problem() {
        let lab = Lab::new();
        let script = lab.script("a.lua", SOURCE);

        let loaded = lab.grants().load();

        assert_eq!(loaded.problem(), None);
        assert_eq!(loaded.for_script(&script), GrantLookup::NoEntry);
        assert_eq!(GrantLookup::NoEntry.note(&script), None);
    }

    #[test]
    fn a_script_reached_through_a_symlink_out_of_the_library_is_not_granted() {
        let lab = Lab::new();
        let target = lab.dir.path().join("elsewhere.lua");
        fs::write(&target, SOURCE).expect("target");
        let link = lab.library().join("link.lua");
        if !symlink_file(&target, &link) {
            eprintln!("SKIPPED: symbolic links cannot be created here");
            return;
        }
        let script = Script::load(&link).expect("load");
        lab.write_grants(&grant(
            "link.lua",
            &script.sha256(),
            "api = [\"sessions:read\"]",
        ));

        assert_eq!(lab.lookup(&script), GrantLookup::NoEntry);
    }

    #[cfg(unix)]
    fn symlink_file(target: &Path, link: &Path) -> bool {
        std::os::unix::fs::symlink(target, link).is_ok()
    }

    #[cfg(windows)]
    fn symlink_file(target: &Path, link: &Path) -> bool {
        std::os::windows::fs::symlink_file(target, link).is_ok()
    }

    #[test]
    fn a_bad_entry_anywhere_invalidates_the_whole_file() {
        let lab = Lab::new();
        let script = lab.script("net/backup.lua", SOURCE);
        let good = grant(
            "net/backup.lua",
            &script.sha256(),
            "api = [\"sessions:read\"]",
        );
        let sha = script.sha256();
        let cases = [
            (grant("../x.lua", &sha, ""), "not a path below"),
            (grant("/etc/x.lua", &sha, ""), "not a path below"),
            (grant("C:/x.lua", &sha, ""), "not a path below"),
            (grant("net\\\\x.lua", &sha, ""), "not a path below"),
            (grant("net/./x.lua", &sha, ""), "not a path below"),
            (grant("x.lua", &sha.to_uppercase(), ""), "lowercase hex"),
            (grant("x.lua", &sha[1..], ""), "lowercase hex"),
            (grant("x.lua", &sha, "apy = []"), "apy"),
            (grant("x.lua", &sha, "api = [\"vault:read\"]"), "x.lua"),
            (grant("net/backup.lua", &sha, ""), "more than once"),
            ("[[grant]]\nsha256 = \"x\"\n".to_owned(), "no `script`"),
            ("[[grants]]\n".to_owned(), "grants"),
            ("[[grant]\n".to_owned(), ""),
        ];

        for (bad, expected) in cases {
            lab.write_grants(&format!("{good}{bad}"));

            let loaded = lab.grants().load();
            let problem = loaded.problem().unwrap_or_else(|| panic!("{bad}"));
            assert!(problem.contains(expected), "{bad}: {problem}");
            assert_eq!(
                loaded.for_script(&script),
                GrantLookup::FileInvalid(problem.to_owned()),
                "{bad}"
            );
        }
    }

    #[test]
    fn too_many_grants_or_too_large_a_file_is_invalid() {
        let lab = Lab::new();
        let script = lab.script("a.lua", SOURCE);
        let sha = script.sha256();
        let many: String = (0..=ScriptGrants::MAX_GRANTS)
            .map(|index| grant(&format!("s{index}.lua"), &sha, ""))
            .collect();
        lab.write_grants(&many);
        assert!(
            lab.grants()
                .load()
                .problem()
                .expect("too many")
                .contains("more than 256"),
        );

        let padding = "#".repeat(ScriptGrants::MAX_FILE_BYTES as usize);
        lab.write_grants(&format!("{}{padding}\n", grant("a.lua", &sha, "")));
        assert!(
            matches!(lab.lookup(&script), GrantLookup::FileInvalid(problem) if problem.contains("KiB"))
        );
    }
}
