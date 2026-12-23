//! `update-e2e-server`: the loopback release server of the end-to-end update test between
//! two real builds (`scripts/update-e2e/`). A test tool only: it exists solely with the
//! `e2e-test-hooks` feature and is never part of a package.
//!
//! ```text
//! update-e2e-server --dist DIR --manifest FILE --version X.Y.Z --key-dir DIR
//!                   [--port 0] [--max-seconds N] [--fault MODE]...
//! ```
//!
//! - `--dist` holds the release assets, `--manifest` is the real `release-manifest.json` that
//!   `xtask release-manifest` wrote for them: its bytes are signed as they are, never rebuilt.
//! - A throwaway minisign key pair is generated at every start. Only the public key is written
//!   (`{key-dir}/e2e-test.pub`, for `TRANSITUS_E2E_UPDATE_PUBKEY`); the secret key lives in this
//!   process only. `--key-dir` must not be inside `packaging/keys`, and no release key is read.
//! - It answers the GitHub shape (`/repos/rwobig93/Transitus/releases/latest`; assets under
//!   `/rwobig93/Transitus/releases/download/v{version}/{name}` redirect to `/storage/{name}`) and
//!   the GitLab shape for the fallback (`/api/v4/projects/applications%2Ftransitus/releases/
//!   permalink/latest`; assets under `/dl/{name}`). It serves `release-manifest.json`, its
//!   `.minisig` and every asset of the manifest with `Range` support, on `127.0.0.1` only.
//! - Faults (repeatable): `tamper-asset` (the last byte of every package differs), `rogue-key`
//!   (the manifest is signed by a key the client does not trust), `older-version` (the release
//!   advertises a tag older than any running build), `drop-mid-download` (the first package
//!   download is cut half way, later ones are served whole), `no-range` (`Range` is ignored
//!   and the whole file answered with 200) and `github-unavailable` (the GitHub release answers
//!   500, which sends a client that has the fallback URL to the GitLab shape).
//! - It prints one line `ready port=<port> url=<github latest> gitlab_url=<gitlab permalink>
//!   pubkey=<file> ...` on stdout once it listens, logs every request on stderr, and exits by
//!   itself after `--max-seconds` (default 3600) so a forgotten run cannot linger.
//!
//! The mock server binds an ephemeral loopback port itself, so `--port` only accepts `0`.
//! The test keys come from [`TestKey`], which takes a one byte seed: they are throwaway keys
//! for a loopback server that only a hooks build (which trusts nothing else) talks to, not
//! secrets worth protecting.

use std::collections::hash_map::RandomState;
use std::fs;
use std::hash::{BuildHasher, Hasher};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use semver::Version;
use serde_json::json;
use transitus_update::test_server::{MockResponse, MockServer, RecordedRequest};
use transitus_update::test_sign::TestKey;

const USAGE: &str = "usage: update-e2e-server --dist DIR --manifest FILE --version X.Y.Z \
--key-dir DIR [--port 0] [--max-seconds N] [--fault MODE]...\n\
modes: tamper-asset rogue-key older-version drop-mid-download no-range github-unavailable";
const GITLAB_LATEST_PATH: &str =
    "/api/v4/projects/applications%2Ftransitus/releases/permalink/latest";
const GITHUB_LATEST_PATH: &str = "/repos/rwobig93/Transitus/releases/latest";
const GITHUB_DOWNLOAD_PREFIX: &str = "/rwobig93/Transitus/releases/download/";
const STORAGE_PREFIX: &str = "/storage/";
const ASSET_PREFIX: &str = "/dl/";
const MANIFEST_NAME: &str = "release-manifest.json";
const SIGNATURE_NAME: &str = "release-manifest.json.minisig";
const PUBKEY_FILE: &str = "e2e-test.pub";
const DEFAULT_MAX_SECONDS: u64 = 3600;
/// The tag `older-version` advertises: older than any build under test.
const OLDER_VERSION: Version = Version::new(0, 0, 1);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fault {
    TamperAsset,
    RogueKey,
    OlderVersion,
    DropMidDownload,
    NoRange,
    GithubUnavailable,
}

impl Fault {
    const ALL: [Fault; 6] = [
        Self::TamperAsset,
        Self::RogueKey,
        Self::OlderVersion,
        Self::DropMidDownload,
        Self::NoRange,
        Self::GithubUnavailable,
    ];

    fn name(self) -> &'static str {
        match self {
            Self::TamperAsset => "tamper-asset",
            Self::RogueKey => "rogue-key",
            Self::OlderVersion => "older-version",
            Self::DropMidDownload => "drop-mid-download",
            Self::NoRange => "no-range",
            Self::GithubUnavailable => "github-unavailable",
        }
    }

    fn parse(text: &str) -> Result<Self, String> {
        Self::ALL
            .into_iter()
            .find(|fault| fault.name() == text)
            .ok_or_else(|| format!("unknown fault `{text}`"))
    }
}

/// The parsed command line.
struct Args {
    dist: PathBuf,
    manifest: PathBuf,
    version: Version,
    key_dir: PathBuf,
    max_seconds: u64,
    faults: Vec<Fault>,
}

impl Args {
    fn need<T>(value: Option<T>, flag: &str) -> Result<T, String> {
        value.ok_or_else(|| format!("{flag} is required"))
    }

    fn parse(args: impl IntoIterator<Item = String>) -> Result<Self, String> {
        let mut dist = None;
        let mut manifest = None;
        let mut version = None;
        let mut key_dir = None;
        let mut max_seconds = DEFAULT_MAX_SECONDS;
        let mut faults = Vec::new();

        let mut args = args.into_iter();
        while let Some(flag) = args.next() {
            let mut value = || args.next().ok_or_else(|| format!("`{flag}` needs a value"));
            match flag.as_str() {
                "--dist" => dist = Some(PathBuf::from(value()?)),
                "--manifest" => manifest = Some(PathBuf::from(value()?)),
                "--key-dir" => key_dir = Some(PathBuf::from(value()?)),
                "--version" => {
                    let text = value()?;
                    version = Some(
                        Version::parse(&text).map_err(|_| format!("`{text}` is not a version"))?,
                    );
                }
                "--port" => {
                    if value()? != "0" {
                        return Err(
                            "the mock server always binds an ephemeral loopback port: only `--port 0`"
                                .into(),
                        );
                    }
                }
                "--max-seconds" => {
                    let text = value()?;
                    max_seconds = text
                        .parse()
                        .map_err(|_| format!("`{text}` is not a number of seconds"))?;
                }
                "--fault" => faults.push(Fault::parse(&value()?)?),
                other => return Err(format!("unknown argument `{other}`")),
            }
        }
        Ok(Self {
            dist: Self::need(dist, "--dist")?,
            manifest: Self::need(manifest, "--manifest")?,
            version: Self::need(version, "--version")?,
            key_dir: Self::need(key_dir, "--key-dir")?,
            max_seconds,
            faults,
        })
    }
}

/// Process-random bytes: `RandomState` is seeded from the OS, mixed with the clock and pid.
struct Entropy;

impl Entropy {
    fn next_u64() -> u64 {
        let mut hasher = RandomState::new().build_hasher();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos());
        hasher.write_u128(nanos);
        hasher.write_u32(std::process::id());
        hasher.finish()
    }
}

/// A fresh test key, and a second one the client does not trust.
struct GeneratedKeys {
    trusted: TestKey,
    rogue: TestKey,
}

impl GeneratedKeys {
    fn generate() -> Self {
        let make = || {
            let seed = Entropy::next_u64().to_le_bytes()[0];
            let key_id = Entropy::next_u64().to_le_bytes();
            (seed, TestKey::with_key_id(seed, key_id))
        };
        let (trusted_seed, trusted) = make();
        let rogue = loop {
            let (seed, key) = make();
            if seed != trusted_seed && key.key_id() != trusted.key_id() {
                break key;
            }
        };
        Self { trusted, rogue }
    }

    /// Writes the public key the client trusts and returns its path.
    fn write_public_key(&self, key_dir: &Path) -> Result<PathBuf, String> {
        refuse_release_key_dir(key_dir)?;
        fs::create_dir_all(key_dir)
            .map_err(|err| format!("cannot create `{}`: {err}", key_dir.display()))?;
        let path = key_dir.join(PUBKEY_FILE);
        fs::write(&path, self.trusted.public_key_file())
            .map_err(|err| format!("cannot write `{}`: {err}", path.display()))?;
        Ok(path)
    }
}

/// The test key never goes anywhere near the repository's release keys.
fn refuse_release_key_dir(key_dir: &Path) -> Result<(), String> {
    let absolute = std::path::absolute(key_dir).unwrap_or_else(|_| key_dir.to_path_buf());
    let parts: Vec<_> = absolute
        .components()
        .map(|part| part.as_os_str().to_ascii_lowercase())
        .collect();
    let inside_release_keys = parts
        .windows(2)
        .any(|pair| pair[0] == "packaging" && pair[1] == "keys");
    if inside_release_keys {
        return Err("--key-dir must not be inside packaging/keys".into());
    }
    Ok(())
}

/// The release served: the real manifest bytes, their signature and the package files.
struct Release {
    dist: PathBuf,
    manifest: Vec<u8>,
    signature: String,
    asset_names: Vec<String>,
    release_notes: Option<String>,
    advertised: Version,
    faults: Vec<Fault>,
    /// `drop-mid-download` acts once.
    dropped: AtomicBool,
}

impl Release {
    fn load(args: &Args, keys: &GeneratedKeys) -> Result<Self, String> {
        let manifest = fs::read(&args.manifest)
            .map_err(|err| format!("cannot read `{}`: {err}", args.manifest.display()))?;
        let document: serde_json::Value = serde_json::from_slice(&manifest)
            .map_err(|err| format!("`{}` is not JSON: {err}", args.manifest.display()))?;
        let manifest_version = document["version"].as_str().unwrap_or_default();
        if manifest_version != args.version.to_string() {
            return Err(format!(
                "the manifest is for {manifest_version:?}, not {}",
                args.version
            ));
        }
        let asset_names = document["assets"]
            .as_array()
            .ok_or("the manifest has no assets")?
            .iter()
            .map(|asset| {
                let name = asset["name"].as_str().ok_or("an asset has no name")?;
                Self::checked_name(name)?;
                if !args.dist.join(name).is_file() {
                    return Err(format!("`{name}` is not in {}", args.dist.display()));
                }
                Ok(name.to_owned())
            })
            .collect::<Result<Vec<_>, String>>()?;

        let faults = args.faults.clone();
        let signer = if faults.contains(&Fault::RogueKey) {
            &keys.rogue
        } else {
            &keys.trusted
        };
        let advertised = if faults.contains(&Fault::OlderVersion) {
            OLDER_VERSION
        } else {
            args.version.clone()
        };
        // The client rejects a signed manifest whose version differs from the release tag, so an
        // older release carries a manifest for the older version.
        let manifest = if advertised == args.version {
            manifest
        } else {
            let mut older = document.clone();
            older["version"] = json!(advertised.to_string());
            serde_json::to_vec(&older).map_err(|err| format!("cannot write the manifest: {err}"))?
        };
        Ok(Self {
            dist: args.dist.clone(),
            signature: signer.sign(&manifest),
            manifest,
            asset_names,
            release_notes: document["release_notes"].as_str().map(str::to_owned),
            advertised,
            faults,
            dropped: AtomicBool::new(false),
        })
    }

    /// Asset names become file names: plain names only.
    fn checked_name(name: &str) -> Result<(), String> {
        let plain = !name.is_empty()
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
            && !name.starts_with('.');
        if plain {
            Ok(())
        } else {
            Err(format!("`{name}` is not a plain asset name"))
        }
    }

    fn has(&self, fault: Fault) -> bool {
        self.faults.contains(&fault)
    }

    /// The GitLab release JSON; links point at the host the client used.
    fn permalink(&self, host: &str) -> MockResponse {
        let link =
            |name: &str| json!({"name": name, "url": format!("http://{host}{ASSET_PREFIX}{name}")});
        let links: Vec<_> = [MANIFEST_NAME, SIGNATURE_NAME]
            .into_iter()
            .chain(self.asset_names.iter().map(String::as_str))
            .map(link)
            .collect();
        MockResponse::json(&json!({
            "tag_name": format!("v{}", self.advertised),
            "name": format!("Transitus {}", self.advertised),
            "description": self.release_notes.as_deref().unwrap_or("End-to-end update test release"),
            "upcoming_release": false,
            "_links": {"self": format!("http://{host}/releases/v{}", self.advertised)},
            "assets": {"links": links},
        }))
    }

    /// The GitHub release JSON; asset links point at the host the client used and redirect to
    /// the storage path, as GitHub redirects to its asset hosts.
    fn github_latest(&self, host: &str) -> MockResponse {
        if self.has(Fault::GithubUnavailable) {
            return MockResponse::status(500);
        }
        let tag = format!("v{}", self.advertised);
        let asset = |name: &str| {
            json!({
                "name": name,
                "browser_download_url": format!("http://{host}{GITHUB_DOWNLOAD_PREFIX}{tag}/{name}"),
            })
        };
        let assets: Vec<_> = [MANIFEST_NAME, SIGNATURE_NAME]
            .into_iter()
            .chain(self.asset_names.iter().map(String::as_str))
            .map(asset)
            .collect();
        MockResponse::json(&json!({
            "tag_name": tag,
            "name": format!("Transitus {}", self.advertised),
            "body": self.release_notes.as_deref().unwrap_or("End-to-end update test release"),
            "draft": false,
            "prerelease": false,
            "html_url": format!("http://{host}/rwobig93/Transitus/releases/tag/{tag}"),
            "assets": assets,
        }))
    }

    /// `/rwobig93/Transitus/releases/download/v{version}/{name}` answers a redirect to the file.
    fn github_download(rest: &str) -> (MockResponse, String) {
        match rest.split_once('/') {
            Some((_, name)) if Self::checked_name(name).is_ok() => (
                MockResponse::status(302)
                    .with_header("Location", &format!("{STORAGE_PREFIX}{name}")),
                String::new(),
            ),
            _ => (MockResponse::status(404), String::new()),
        }
    }

    fn download(&self, request: &RecordedRequest, name: &str) -> (MockResponse, String) {
        match name {
            MANIFEST_NAME => (MockResponse::bytes(self.manifest.clone()), String::new()),
            SIGNATURE_NAME => (
                MockResponse::bytes(self.signature.clone().into_bytes()),
                String::new(),
            ),
            _ if self.asset_names.iter().any(|known| known == name) => self.package(request, name),
            _ => (MockResponse::status(404), String::new()),
        }
    }

    fn package(&self, request: &RecordedRequest, name: &str) -> (MockResponse, String) {
        let Ok(mut content) = fs::read(self.dist.join(name)) else {
            return (MockResponse::status(404), "unreadable".to_owned());
        };
        let mut notes = Vec::new();
        if self.has(Fault::TamperAsset)
            && let Some(last) = content.last_mut()
        {
            *last ^= 0xff;
            notes.push("tampered");
        }
        let mut response = if self.has(Fault::NoRange) {
            notes.push("range-ignored");
            MockResponse::bytes(content)
        } else {
            MockResponse::file(request, &content)
        };
        if self.has(Fault::DropMidDownload)
            && response.status != 416
            && !self.dropped.swap(true, Ordering::SeqCst)
        {
            let half = response.body.len() / 2;
            response = response.cut_after(half);
            notes.push("dropped-mid-body");
        }
        (response, notes.join("+"))
    }

    fn handle(&self, request: &RecordedRequest) -> MockResponse {
        let path = request.target.split('?').next().unwrap_or_default();
        let (response, note) = if request.method != "GET" {
            (MockResponse::status(405), String::new())
        } else if path == GITLAB_LATEST_PATH {
            let host = request.header("host").unwrap_or("127.0.0.1");
            (self.permalink(host), String::new())
        } else if path == GITHUB_LATEST_PATH {
            let host = request.header("host").unwrap_or("127.0.0.1");
            (self.github_latest(host), String::new())
        } else if let Some(rest) = path.strip_prefix(GITHUB_DOWNLOAD_PREFIX) {
            Self::github_download(rest)
        } else if let Some(name) = path
            .strip_prefix(ASSET_PREFIX)
            .or_else(|| path.strip_prefix(STORAGE_PREFIX))
        {
            self.download(request, name)
        } else {
            (MockResponse::status(404), String::new())
        };
        eprintln!(
            "request {} {} range={} -> {} body={}{}{}",
            request.method,
            request.target,
            request.header("range").unwrap_or("-"),
            response.status,
            response.body.len(),
            response
                .cut_after
                .map_or(String::new(), |cut| format!(" sent={cut}")),
            if note.is_empty() {
                String::new()
            } else {
                format!(" fault={note}")
            },
        );
        response
    }
}

fn run() -> Result<(), String> {
    let args = Args::parse(std::env::args().skip(1))?;
    let keys = GeneratedKeys::generate();
    let pubkey = keys.write_public_key(&args.key_dir)?;
    let release = Arc::new(Release::load(&args, &keys)?);

    let server = {
        let release = Arc::clone(&release);
        MockServer::start(move |request| release.handle(request))
    };
    let faults: Vec<_> = args.faults.iter().map(|fault| fault.name()).collect();
    let base = server.base_url();
    println!(
        "ready port={} url={base}{GITHUB_LATEST_PATH} gitlab_url={base}{GITLAB_LATEST_PATH} pubkey={} version={} faults={}",
        server.addr().port(),
        pubkey.display(),
        release.advertised,
        if faults.is_empty() {
            "none".to_owned()
        } else {
            faults.join(",")
        },
    );
    // The line above is what the test script waits for.
    std::io::Write::flush(&mut std::io::stdout()).map_err(|err| err.to_string())?;

    // Serve until the time limit (the mock server runs on its own threads).
    let deadline = Instant::now() + Duration::from_secs(args.max_seconds);
    while let Some(left) = deadline.checked_duration_since(Instant::now()) {
        std::thread::park_timeout(left);
    }
    eprintln!("update-e2e-server: --max-seconds elapsed, exiting");
    drop(server);
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("update-e2e-server: {message}\n{USAGE}");
            ExitCode::from(2)
        }
    }
}
