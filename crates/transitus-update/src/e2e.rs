//! Test-only hooks for the end-to-end update test between two real builds. This module
//! and everything it enables exist only with the `e2e-test-hooks` feature (`transitus-app`'s
//! `e2e-update-hooks`); a release package never contains them.
//!
//! # What a hooks build does differently
//!
//! - The release server is the one named by [`URL_VAR`] ([`crate::ReleaseSource::from_e2e_env`]),
//!   accepted only as plain `http` to `127.0.0.1` or `[::1]`, without credentials or a fragment.
//!   Requests to it never go through a proxy, whatever the settings say.
//! - The one minisign public key in the file named by [`PUBKEY_VAR`] REPLACES the release keys
//!   ([`crate::TrustedKeys::from_e2e_env`]); a file holding a Transitus release key is refused.
//!   A hooks build therefore never trusts a real release and can never install one.
//! - Without usable variables a hooks build fails closed: its release server is an unreachable
//!   loopback address and it trusts no key at all. It never falls back to the official server or
//!   the release keys.
//! - It logs a warning carrying [`MARKER`] at every start and says "TEST BUILD" in its window
//!   title.
//!
//! # Why the hooks cannot reach a release package (defense in depth)
//!
//! 1. Compile time: this module and both `from_e2e_env` constructors only exist with the feature;
//!    without it the symbols are absent (`e2e_gate_tests` checks it on every test run).
//! 2. Loopback only: even a hooks build talks to nothing but the local machine.
//! 3. Replaced, not added, trust: a hooks build cannot verify anything signed with a release key.
//! 4. Package time: `xtask package --e2e-update-hooks` is refused when `CI_COMMIT_TAG` is set
//!    (releases are packaged on protected tags only), and every package built without the flag
//!    is scanned for [`MARKER`]; finding it fails the package
//!    (`xtask/src/commands/package/hooks_guard.rs`). The marker is referenced from code every
//!    hooks build runs ([`HooksBuild::announce`]), so it always survives into the binary.
//! 5. Visible: the startup warning and the window title make a hooks build obvious.

use std::ffi::{OsStr, OsString};
use std::io::Read;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use url::{Host, Url};

/// Present in every hooks build and in no release build; `xtask package` fails a release package
/// whose binaries contain it. Keep it in step with `E2E_HOOKS_MARKER` in
/// `xtask/src/commands/package/hooks_guard.rs` (a test there reads this file).
pub const MARKER: &str = "TRANSITUS-E2E-UPDATE-HOOKS-ENABLED";
/// The release permalink URL of the loopback mock server, for example
/// `http://127.0.0.1:41234/api/v4/projects/applications%2Ftransitus/releases/permalink/latest`.
pub const URL_VAR: &str = "TRANSITUS_E2E_UPDATE_URL";
/// Optional second release URL (same rules as [`URL_VAR`]) asked when the first one is rate
/// limiting, failing or unreachable. A `/repos/...` path is read as the GitHub release shape,
/// anything else as the GitLab one.
pub const FALLBACK_URL_VAR: &str = "TRANSITUS_E2E_UPDATE_FALLBACK_URL";
/// The path of a minisign public key file (`minisign -G` format) that replaces the release keys.
pub const PUBKEY_VAR: &str = "TRANSITUS_E2E_UPDATE_PUBKEY";
/// A public key file is about 100 bytes; anything far larger is not one.
const MAX_PUBKEY_BYTES: u64 = 4096;
/// The release server of a hooks build without a usable [`URL_VAR`]: port 0 on loopback, which no
/// connection reaches, so every check fails as a network error.
pub(crate) const UNCONFIGURED_URL: &str = "http://127.0.0.1:0/transitus-e2e-update-url-not-set";

/// Why the e2e variables cannot be used. Carries no file content.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum E2eHookError {
    #[error("{0} is not set")]
    NotSet(&'static str),
    #[error("{URL_VAR} is not a valid URL")]
    InvalidUrl,
    #[error("{URL_VAR} must be a plain http URL")]
    NotHttp,
    #[error("{URL_VAR} must point at 127.0.0.1 or [::1]")]
    NotLoopback,
    #[error("{URL_VAR} must not carry credentials or a fragment")]
    ExtraParts,
    #[error("cannot read the {PUBKEY_VAR} file: {0}")]
    PubkeyUnreadable(String),
    #[error("the {PUBKEY_VAR} file is not a minisign public key")]
    InvalidPubkey,
    #[error(
        "the {PUBKEY_VAR} file holds a Transitus release key, which a hooks build never trusts"
    )]
    ReleaseKey,
}

/// The e2e variables, read once.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct E2eEnv {
    url: Option<OsString>,
    fallback_url: Option<OsString>,
    pubkey: Option<PathBuf>,
}

impl E2eEnv {
    /// [`URL_VAR`] and [`PUBKEY_VAR`] of this process.
    pub fn from_process() -> Self {
        Self {
            url: std::env::var_os(URL_VAR),
            fallback_url: std::env::var_os(FALLBACK_URL_VAR),
            pubkey: std::env::var_os(PUBKEY_VAR).map(PathBuf::from),
        }
    }

    /// Explicit values, for tests (the process environment cannot be changed safely).
    pub fn new(url: Option<&str>, pubkey: Option<&Path>) -> Self {
        Self {
            url: url.map(OsString::from),
            fallback_url: None,
            pubkey: pubkey.map(Path::to_path_buf),
        }
    }

    /// The release URL, checked by [`LoopbackUrl`].
    pub(crate) fn release_url(&self) -> Result<Url, E2eHookError> {
        let url = self
            .url
            .as_deref()
            .filter(|url| !url.is_empty())
            .ok_or(E2eHookError::NotSet(URL_VAR))?;
        LoopbackUrl::parse(url)
    }

    /// A fallback release server for tests of the fallback path.
    #[cfg(test)]
    pub(crate) fn with_fallback_url(mut self, url: &str) -> Self {
        self.fallback_url = Some(OsString::from(url));
        self
    }

    /// The optional fallback release URL, checked like [`Self::release_url`].
    pub(crate) fn fallback_release_url(&self) -> Result<Option<Url>, E2eHookError> {
        self.fallback_url
            .as_deref()
            .filter(|url| !url.is_empty())
            .map(LoopbackUrl::parse)
            .transpose()
    }

    /// The public key file, read and checked by [`TestPublicKey`].
    pub(crate) fn public_key(&self, release_keys: &[&str]) -> Result<TestPublicKey, E2eHookError> {
        let path = self
            .pubkey
            .as_deref()
            .filter(|path| !path.as_os_str().is_empty())
            .ok_or(E2eHookError::NotSet(PUBKEY_VAR))?;
        TestPublicKey::read(path)?.refuse_release_keys(release_keys)
    }
}

/// The only release URLs a hooks build accepts.
pub(crate) struct LoopbackUrl;

impl LoopbackUrl {
    /// `http://127.0.0.1[:port]/...` or `http://[::1][:port]/...`; nothing else - no other
    /// loopback address, no host name (not even `localhost`, which a hosts file can point
    /// elsewhere), no https, no credentials, no fragment.
    pub(crate) fn parse(text: &OsStr) -> Result<Url, E2eHookError> {
        let text = text.to_str().ok_or(E2eHookError::InvalidUrl)?;
        let url = Url::parse(text).map_err(|_| E2eHookError::InvalidUrl)?;
        if url.scheme() != "http" {
            return Err(E2eHookError::NotHttp);
        }
        let loopback = match url.host() {
            Some(Host::Ipv4(ip)) => ip == Ipv4Addr::LOCALHOST,
            Some(Host::Ipv6(ip)) => ip == Ipv6Addr::LOCALHOST,
            Some(Host::Domain(_)) | None => false,
        };
        if !loopback {
            return Err(E2eHookError::NotLoopback);
        }
        if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
            return Err(E2eHookError::ExtraParts);
        }
        Ok(url)
    }
}

/// The text of a minisign public key file that is not a Transitus release key.
pub(crate) struct TestPublicKey {
    text: String,
}

impl TestPublicKey {
    fn read(path: &Path) -> Result<Self, E2eHookError> {
        let unreadable = |err: std::io::Error| E2eHookError::PubkeyUnreadable(err.to_string());
        let mut bytes = Vec::new();
        std::fs::File::open(path)
            .map_err(unreadable)?
            .take(MAX_PUBKEY_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(unreadable)?;
        if bytes.len() as u64 > MAX_PUBKEY_BYTES {
            return Err(E2eHookError::InvalidPubkey);
        }
        let text = String::from_utf8(bytes).map_err(|_| E2eHookError::InvalidPubkey)?;
        Ok(Self {
            text: text.trim_start_matches('\u{feff}').to_owned(),
        })
    }

    /// Refuses a key whose key ID or Ed25519 key equals one of `release_keys` (public key files),
    /// so pointing [`PUBKEY_VAR`] at `packaging/keys/` cannot make a hooks build trust a release.
    fn refuse_release_keys(self, release_keys: &[&str]) -> Result<Self, E2eHookError> {
        let ours = raw_key(&self.text).ok_or(E2eHookError::InvalidPubkey)?;
        let clashes = release_keys
            .iter()
            .filter_map(|file| raw_key(file))
            .any(|release| release.id == ours.id || release.key == ours.key);
        if clashes {
            Err(E2eHookError::ReleaseKey)
        } else {
            Ok(self)
        }
    }

    pub(crate) fn text(&self) -> &str {
        &self.text
    }
}

/// The key ID and the Ed25519 key of a minisign public key file.
struct RawKey {
    id: [u8; 8],
    key: [u8; 32],
}

/// `Ed` + 8 byte key ID + 32 byte key, base64 on the first line that is not a comment.
fn raw_key(file: &str) -> Option<RawKey> {
    let line = file
        .trim_start_matches('\u{feff}')
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && !line.starts_with("untrusted comment:"))?;
    let raw = STANDARD.decode(line).ok()?;
    if raw.len() != 42 || !raw.starts_with(b"Ed") {
        return None;
    }
    Some(RawKey {
        id: raw[2..10].try_into().ok()?,
        key: raw[10..].try_into().ok()?,
    })
}

/// The visible side of a hooks build.
pub struct HooksBuild;

impl HooksBuild {
    /// [`MARKER`], read through `black_box` so the optimizer keeps the bytes in the binary.
    pub fn marker() -> &'static str {
        std::hint::black_box(MARKER)
    }

    /// Logs the startup warning of a hooks build (call it at every start).
    pub fn announce() {
        tracing::warn!(
            marker = Self::marker(),
            url_var = URL_VAR,
            pubkey_var = PUBKEY_VAR,
            "this is an e2e update TEST BUILD: the updater only talks to a loopback test server \
             and trusts only a test key; it must never be distributed"
        );
    }
}

#[cfg(test)]
mod tests {
    use semver::Version;
    use serde_json::json;

    use super::*;
    use crate::check::{UpdateCheckResult, UpdateChecker, UpdateSettings};
    use crate::manifest::{MANIFEST_ASSET_NAME, SIGNATURE_ASSET_NAME};
    use crate::proxy::ProxyPlan;
    use crate::test_server::{MockResponse, MockServer, RecordedRequest};
    use crate::test_sign::TestKey;
    use crate::verify::{NEXT_KEY_ID, PRIMARY_KEY_ID, TrustedKeys, VerifyError};
    use crate::{ReleaseSource, UpdateCheckError};
    use transitus_core::model::SocksVersion;
    use transitus_core::settings::{ProxyConfig, ProxyKind, ProxyMode};

    const LATEST_PATH: &str = "/api/v4/projects/applications%2Ftransitus/releases/permalink/latest";
    const PRIMARY_PUB: &str = include_str!("../../../packaging/keys/transitus.pub");
    const NEXT_PUB: &str = include_str!("../../../packaging/keys/transitus-next.pub");

    fn url(text: &str) -> Result<Url, E2eHookError> {
        LoopbackUrl::parse(OsStr::new(text))
    }

    /// A key file written to a temp dir; the dir lives as long as the returned guard.
    fn key_file(text: &str) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("test.pub");
        std::fs::write(&path, text).expect("write key");
        (dir, path)
    }

    fn key_id_bytes(id: &str) -> [u8; 8] {
        u64::from_str_radix(id, 16).expect("hex id").to_le_bytes()
    }

    /// A release server signing its manifest with `signer`.
    fn release_server(version: &'static str, signer: TestKey) -> MockServer {
        let manifest = json!({
            "schema_version": 1, "name": "transitus", "version": version,
            "tag": format!("v{version}"),
            "assets": [{"name": format!("transitus-{version}-windows-x86_64.zip"), "kind": "zip",
                        "os": "windows", "arch": "x86_64", "size": 10,
                        "sha256": "a948904f2f0f479b8f8197694b30184b0d2ed1c1cd2a1ec0fb85d299a192a447"}],
        })
        .to_string();
        let signature = signer.sign(manifest.as_bytes());
        MockServer::start(move |request: &RecordedRequest| {
            let host = request.header("host").unwrap_or("missing-host");
            match request.target.as_str() {
                t if t.ends_with("/permalink/latest") => MockResponse::json(&json!({
                    "tag_name": format!("v{version}"),
                    "assets": {"links": [
                        {"name": MANIFEST_ASSET_NAME, "url": format!("http://{host}/dl/{MANIFEST_ASSET_NAME}")},
                        {"name": SIGNATURE_ASSET_NAME, "url": format!("http://{host}/dl/{SIGNATURE_ASSET_NAME}")},
                    ]},
                })),
                t if t.ends_with(MANIFEST_ASSET_NAME) => {
                    MockResponse::bytes(manifest.clone().into_bytes())
                }
                t if t.ends_with(SIGNATURE_ASSET_NAME) => {
                    MockResponse::bytes(signature.clone().into_bytes())
                }
                _ => MockResponse::status(404),
            }
        })
    }

    fn settings(proxy: ProxyPlan) -> UpdateSettings {
        UpdateSettings {
            enabled: true,
            interval: std::time::Duration::from_secs(3600),
            proxy,
            background_checks: true,
        }
    }

    /// A checker wired exactly like a hooks build with `env`.
    fn hooks_checker(env: &E2eEnv, proxy: ProxyPlan) -> UpdateChecker {
        UpdateChecker::new(Version::new(1, 0, 0), settings(proxy))
            .with_source(ReleaseSource::from_e2e(env).expect("e2e source"))
            .with_trusted_keys(TrustedKeys::from_e2e(env).expect("e2e keys"))
    }

    #[test]
    fn only_plain_http_to_the_loopback_address_is_accepted() {
        for accepted in [
            "http://127.0.0.1:41234/api/v4/projects/p/releases/permalink/latest",
            "http://[::1]:8080/latest",
            "http://127.0.0.1/latest",
        ] {
            assert!(url(accepted).is_ok(), "{accepted}");
        }
        assert_eq!(
            url("https://127.0.0.1:443/latest"),
            Err(E2eHookError::NotHttp)
        );
        assert_eq!(
            url(
                "https://gitlab.wobig.tech/api/v4/projects/applications%2Ftransitus/releases/permalink/latest"
            ),
            Err(E2eHookError::NotHttp)
        );
        for not_loopback in [
            "http://gitlab.wobig.tech/latest",
            "http://localhost:8080/latest",
            "http://127.0.0.2:8080/latest",
            "http://10.0.0.1:8080/latest",
            "http://0.0.0.0:8080/latest",
            "http://[::2]:8080/latest",
            "http://127.0.0.1.nip.io:8080/latest",
        ] {
            assert_eq!(
                url(not_loopback),
                Err(E2eHookError::NotLoopback),
                "{not_loopback}"
            );
        }
        assert_eq!(
            url("http://user:pw@127.0.0.1:8080/latest"),
            Err(E2eHookError::ExtraParts)
        );
        assert_eq!(
            url("http://127.0.0.1:8080/latest#x"),
            Err(E2eHookError::ExtraParts)
        );
        assert_eq!(url("ftp://127.0.0.1/x"), Err(E2eHookError::NotHttp));
        assert_eq!(url("not a url"), Err(E2eHookError::InvalidUrl));
    }

    #[test]
    fn an_optional_fallback_url_follows_the_same_loopback_rules() {
        let env = E2eEnv::new(Some("http://127.0.0.1:1/repos/o/r/releases/latest"), None);
        let source = ReleaseSource::from_e2e(&env).expect("source");
        assert_eq!(source.endpoints().len(), 1);

        let with_fallback = env
            .clone()
            .with_fallback_url(&format!("http://127.0.0.1:2{LATEST_PATH}"));
        let source = ReleaseSource::from_e2e(&with_fallback).expect("source");
        assert_eq!(source.endpoints().len(), 2);

        for refused in ["https://127.0.0.1:2/x", "http://example.org/x", "nonsense"] {
            let env = env.clone().with_fallback_url(refused);
            assert!(ReleaseSource::from_e2e(&env).is_err(), "{refused}");
        }
        // An empty value is the same as none.
        let empty = env.with_fallback_url("");
        assert_eq!(
            ReleaseSource::from_e2e(&empty)
                .expect("source")
                .endpoints()
                .len(),
            1
        );
    }

    #[test]
    fn missing_variables_are_refused_and_the_build_fails_closed() {
        let env = E2eEnv::new(None, None);
        assert_eq!(
            ReleaseSource::from_e2e(&env).map(|_| ()),
            Err(E2eHookError::NotSet(URL_VAR))
        );
        assert_eq!(
            TrustedKeys::from_e2e(&env).map(|_| ()),
            Err(E2eHookError::NotSet(PUBKEY_VAR))
        );
        assert_eq!(
            ReleaseSource::from_e2e(&E2eEnv::new(Some(""), None)).map(|_| ()),
            Err(E2eHookError::NotSet(URL_VAR))
        );

        // The fallback a hooks build uses without the variables is unreachable loopback, never
        // the official server.
        let fallback = Url::parse(UNCONFIGURED_URL).expect("valid");
        assert_eq!(fallback.port(), Some(0));
        assert_eq!(url(UNCONFIGURED_URL), Ok(fallback));
    }

    #[test]
    fn a_hooks_build_checks_against_the_loopback_server_with_the_test_key() {
        let server = release_server("1.2.0", TestKey::new(1));
        let (_dir, key) = key_file(&TestKey::new(1).public_key_file());
        let env = E2eEnv::new(
            Some(&format!("{}{LATEST_PATH}", server.base_url())),
            Some(&key),
        );

        let result = hooks_checker(&env, ProxyPlan::default()).check_now();

        let UpdateCheckResult::Available(update) = result else {
            panic!("{result:?}");
        };
        assert_eq!(update.version, Version::new(1, 2, 0));
        assert_eq!(server.request_count(), 3);
    }

    #[test]
    fn a_hooks_build_never_uses_a_proxy() {
        let server = release_server("1.2.0", TestKey::new(1));
        let (_dir, key) = key_file(&TestKey::new(1).public_key_file());
        let env = E2eEnv::new(
            Some(&format!("{}{LATEST_PATH}", server.base_url())),
            Some(&key),
        );
        // A proxy the settings ask for but that cannot be used: an ordinary source fails the
        // check on it, the e2e source does not even look at it.
        let unusable = ProxyPlan::from_settings(
            &ProxyMode::Custom(ProxyConfig {
                kind: ProxyKind::Http,
                host: String::new(),
                port: 3128,
                credential: None,
                username: None,
                socks_version: SocksVersion::V5,
            }),
            true,
        );

        let result = hooks_checker(&env, unusable).check_now();

        assert!(
            matches!(result, UpdateCheckResult::Available(_)),
            "{result:?}"
        );
        assert!(
            server
                .requests()
                .iter()
                .all(|request| request.method == "GET")
        );
    }

    #[test]
    fn a_hooks_build_refuses_a_manifest_signed_with_a_release_key_id() {
        // Nobody here holds the release secret keys, so sign with a key that claims the primary
        // release key's ID: the test key replaced the release keys, so the ID is unknown.
        let impostor = TestKey::with_key_id(9, key_id_bytes(PRIMARY_KEY_ID));
        let server = release_server("1.2.0", impostor);
        let (_dir, key) = key_file(&TestKey::new(1).public_key_file());
        let env = E2eEnv::new(
            Some(&format!("{}{LATEST_PATH}", server.base_url())),
            Some(&key),
        );

        let result = hooks_checker(&env, ProxyPlan::default()).check_now();

        assert_eq!(
            result,
            UpdateCheckResult::Error(UpdateCheckError::Untrusted(VerifyError::UnknownKey))
        );
    }

    #[test]
    fn the_test_key_replaces_the_release_keys() {
        let (_dir, key) = key_file(&TestKey::new(1).public_key_file());
        let keys = TrustedKeys::from_e2e(&E2eEnv::new(None, Some(&key))).expect("keys");
        let manifest = br#"{"schema_version":1}"#;

        // Only one key, and it is the test key.
        assert_eq!(format!("{keys:?}"), "[Primary]");
        for release_id in [PRIMARY_KEY_ID, NEXT_KEY_ID] {
            let claims_release = TestKey::with_key_id(7, key_id_bytes(release_id));
            assert_eq!(
                keys.verify_manifest(manifest, claims_release.sign(manifest).as_bytes())
                    .map(|_| ()),
                Err(VerifyError::UnknownKey),
                "{release_id}"
            );
        }
    }

    #[test]
    fn a_release_key_file_is_refused_as_the_test_key() {
        for release in [PRIMARY_PUB, NEXT_PUB] {
            let (_dir, key) = key_file(release);
            assert_eq!(
                TrustedKeys::from_e2e(&E2eEnv::new(None, Some(&key))).map(|_| ()),
                Err(E2eHookError::ReleaseKey)
            );
        }
        // The same Ed25519 key under another key ID is still a release key.
        let mut raw = STANDARD
            .decode(PRIMARY_PUB.lines().nth(1).expect("key line").trim())
            .expect("base64");
        raw[2] ^= 0xff;
        let renamed = format!("untrusted comment: x\n{}\n", STANDARD.encode(&raw));
        let (_dir, key) = key_file(&renamed);
        assert_eq!(
            TrustedKeys::from_e2e(&E2eEnv::new(None, Some(&key))).map(|_| ()),
            Err(E2eHookError::ReleaseKey)
        );
    }

    #[test]
    fn unusable_key_files_are_refused() {
        let missing = E2eEnv::new(None, Some(Path::new("/nonexistent/transitus-e2e.pub")));
        assert!(matches!(
            TrustedKeys::from_e2e(&missing),
            Err(E2eHookError::PubkeyUnreadable(_))
        ));
        for garbage in ["", "untrusted comment: x\nnot base64!\n", &"A".repeat(5000)] {
            let (_dir, key) = key_file(garbage);
            assert_eq!(
                TrustedKeys::from_e2e(&E2eEnv::new(None, Some(&key))).map(|_| ()),
                Err(E2eHookError::InvalidPubkey)
            );
        }
    }

    #[test]
    fn the_marker_is_reachable_from_code_a_hooks_build_runs() {
        assert_eq!(HooksBuild::marker(), MARKER);
        HooksBuild::announce();
    }
}
