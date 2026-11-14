//! The fake `bw` in a temp folder of its own, with its script and call log.

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tempfile::TempDir;
use transitus_core::logging::Secret;
use transitus_vault::{SourceId, SourceUnlock};
use transitus_vault_bitwarden::{BitwardenSource, Limits};
use uuid::Uuid;

pub const PASSWORD: &str = "correct horse battery staple";
pub const SESSION: &str = "5PBYGU+5yt3RHcCjoeJKx/wByU34vokGRZjXpSH7Ylo8w==";
pub const GITHUB: &str = "0b6a2a8e-3d0f-4b0e-9a55-1c2d3e4f5a6b";
pub const GITLAB: &str = "1c7b3b9f-4e1a-4c1f-8b66-2d3e4f5a6b7c";
pub const NOTE: &str = "2d8c4ca0-5f2b-4d20-9c77-3e4f5a6b7c8d";
pub const GITHUB_PASSWORD: &str = "gh-secret-password";
pub const GITLAB_PASSWORD: &str = "gl-secret-password";

/// A login item as `bw get item` prints it.
pub fn login(id: &str, name: &str, username: Option<&str>, password: &str) -> Value {
    json!({
        "object": "item",
        "id": id,
        "organizationId": null,
        "folderId": null,
        "type": 1,
        "reprompt": 0,
        "name": name,
        "notes": "notes stay in the CLI",
        "favorite": false,
        "login": {
            "uris": [{ "match": null, "uri": "https://example.com" }],
            "username": username,
            "password": password,
            "totp": null,
            "passwordRevisionDate": null
        },
        "collectionIds": [],
        "revisionDate": "2026-11-01T10:00:00.000Z"
    })
}

/// A locked, signed-in account with two logins and a secure note.
pub fn script() -> Value {
    json!({
        "version": "2026.10.1",
        "status": "locked",
        "password": PASSWORD,
        "session": SESSION,
        "items": [
            login(GITHUB, "GitHub", Some("octo"), GITHUB_PASSWORD),
            login(GITLAB, "GitLab", None, GITLAB_PASSWORD),
            {
                "object": "item",
                "id": NOTE,
                "type": 2,
                "name": "Git notes",
                "notes": "a secure note",
                "secureNote": { "type": 0 }
            }
        ]
    })
}

/// How the source is pointed at a CLI data directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DataDir {
    Isolated,
    UserDefault,
}

/// One logged call of the fake.
#[derive(Debug)]
pub struct Call {
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
}

impl Call {
    pub fn name(&self) -> &str {
        self.args
            .iter()
            .map(String::as_str)
            .find(|arg| !arg.starts_with("--") || *arg == "--version")
            .unwrap_or("")
    }

    pub fn env(&self, name: &str) -> Option<&str> {
        self.env
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

pub struct Fake {
    dir: TempDir,
    pub exe: PathBuf,
    pub data_dir: PathBuf,
}

impl Fake {
    pub fn new(script: Value) -> Self {
        let dir = tempfile::tempdir().expect("temp dir");
        let bin = dir.path().join("bin");
        fs::create_dir(&bin).expect("bin dir");
        let exe = bin.join(format!("bw{}", std::env::consts::EXE_SUFFIX));
        place(Path::new(env!("CARGO_BIN_EXE_transitus-fake-bw")), &exe);
        let fake = Self {
            data_dir: dir.path().join("data"),
            dir,
            exe,
        };
        fake.set_script(&script);
        fake
    }

    pub fn bin_dir(&self) -> PathBuf {
        self.exe.parent().expect("bin dir").to_owned()
    }

    pub fn set_script(&self, script: &Value) {
        fs::write(self.bin_dir().join("script.json"), script.to_string()).expect("script");
    }

    pub fn source(&self, data_dir: DataDir) -> BitwardenSource {
        self.source_for(self.exe.clone(), data_dir)
    }

    pub fn source_for(&self, executable: PathBuf, data_dir: DataDir) -> BitwardenSource {
        let data_dir = match data_dir {
            DataDir::Isolated => Some(self.data_dir.clone()),
            DataDir::UserDefault => None,
        };
        BitwardenSource::new(SourceId(Uuid::new_v4()), executable, data_dir).with_limits(Limits {
            unlock_timeout: Duration::from_secs(30),
            call_timeout: Duration::from_secs(30),
            ..Limits::default()
        })
    }

    pub fn calls(&self) -> Vec<Call> {
        let Ok(text) = fs::read_to_string(self.bin_dir().join("calls.jsonl")) else {
            return Vec::new();
        };
        text.lines()
            .map(|line| {
                let value: Value = serde_json::from_str(line).expect("log line");
                Call {
                    args: serde_json::from_value(value["args"].clone()).expect("args"),
                    env: serde_json::from_value(value["env"].clone()).expect("env"),
                }
            })
            .collect()
    }

    pub fn calls_named(&self, name: &str) -> Vec<Call> {
        self.calls()
            .into_iter()
            .filter(|call| call.name() == name)
            .collect()
    }

    /// Polls the log until a call named `name` shows up.
    pub fn wait_for_call(&self, name: &str, within: Duration) -> Option<Call> {
        let deadline = Instant::now() + within;
        loop {
            if let Some(call) = self.calls_named(name).into_iter().next() {
                return Some(call);
            }
            if Instant::now() >= deadline {
                return None;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    pub fn finished(&self, call: &str) -> bool {
        self.bin_dir().join(format!("{call}.finished")).exists()
    }

    pub fn grandchild_finished(&self, call: &str) -> bool {
        self.bin_dir().join(format!("{call}.grandchild")).exists()
    }

    pub fn root(&self) -> &Path {
        self.dir.path()
    }
}

pub fn password(text: &str) -> SourceUnlock {
    SourceUnlock::Password(Secret::new(text.to_owned()))
}

/// A symlink on Unix (a fresh copy can fail to start with "text file busy" while other test
/// threads fork); a hard link or copy on Windows. The fake finds its script through argv[0],
/// so either way it reads the one in `to`'s folder.
fn place(from: &Path, to: &Path) {
    #[cfg(unix)]
    std::os::unix::fs::symlink(from, to).expect("symlink the fake bw");
    #[cfg(not(unix))]
    if fs::hard_link(from, to).is_err() {
        fs::copy(from, to).expect("copy the fake bw");
    }
}
