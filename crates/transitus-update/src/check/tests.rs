use std::sync::Arc;

use serde_json::{Value, json};
use transitus_core::logging::Secret;
use transitus_core::model::{CredentialRef, SocksVersion};
use transitus_core::settings::{
    AdminPolicy, ProxyConfig, ProxyKind, ProxyMode, UserSettings, resolve_settings,
};

use super::source::ReleaseShape;
use super::*;
use crate::manifest::MAX_RELEASE_NOTES_BYTES;
use crate::proxy::ProxyAuth;
use crate::test_server::{MockResponse, MockServer, RecordedRequest};
use crate::test_sign::TestKey;
use crate::verify::KeySlot;

const LATEST_PATH: &str = "/api/v4/projects/p/releases/permalink/latest";
const SHA: &str = "a948904f2f0f479b8f8197694b30184b0d2ed1c1cd2a1ec0fb85d299a192a447";

/// The throwaway release keys every test checker trusts (primary, next).
fn test_keys() -> TrustedKeys {
    TrustedKeys::for_tests(
        &TestKey::new(1).public_key_file(),
        &TestKey::new(2).public_key_file(),
    )
}

fn version(text: &str) -> Version {
    Version::parse(text).expect("test version")
}

fn manifest_json(version: &str) -> Value {
    json!({
        "schema_version": 1,
        "name": "transitus",
        "version": version,
        "tag": format!("v{version}"),
        "assets": [{
            "name": format!("transitus-{version}-linux-x86_64.AppImage"),
            "kind": "appimage", "os": "linux", "arch": "x86_64",
            "size": 10, "sha256": SHA,
        }],
    })
}

/// What a release server answers for one release: the API JSON (asset links point back at the
/// requesting host) plus the manifest and its signature, made at serve time with the primary
/// test key unless `signature` overrides it.
#[derive(Clone)]
struct FakeRelease {
    tag: String,
    manifest: Value,
    with_signature: bool,
    signature: Option<String>,
    link_host: Option<String>,
    /// Answer in the GitHub release shape instead of the GitLab one.
    github: bool,
    /// Extra top-level fields of the release JSON (`description`, `_links`).
    extra: serde_json::Map<String, Value>,
}

impl FakeRelease {
    fn new(version: &str) -> Self {
        Self {
            tag: format!("v{version}"),
            manifest: manifest_json(version),
            with_signature: true,
            signature: None,
            link_host: None,
            github: false,
            extra: serde_json::Map::new(),
        }
    }

    fn manifest_bytes(&self) -> Vec<u8> {
        self.manifest.to_string().into_bytes()
    }

    fn signature(&self) -> String {
        self.signature
            .clone()
            .unwrap_or_else(|| TestKey::new(1).sign(&self.manifest_bytes()))
    }

    fn release_json(&self, host: &str) -> Value {
        let mut release = self.release_json_links(host);
        for (key, value) in &self.extra {
            release[key] = value.clone();
        }
        release
    }

    fn release_json_links(&self, host: &str) -> Value {
        let host = self.link_host.as_deref().unwrap_or(host);
        let mut links = vec![json!({
            "name": MANIFEST_ASSET_NAME,
            "url": format!("http://{host}/dl/{MANIFEST_ASSET_NAME}"),
            "link_type": "other",
        })];
        if self.with_signature {
            links.push(json!({
                "name": SIGNATURE_ASSET_NAME,
                "url": format!("http://{host}/dl/{SIGNATURE_ASSET_NAME}"),
                "link_type": "other",
            }));
        }
        if self.github {
            let assets: Vec<_> = links
                .iter()
                .map(|link| {
                    json!({
                        "name": link["name"],
                        "browser_download_url": link["url"].as_str().map(|url| url.replace("/dl/", "/gh/")),
                        "size": 10,
                    })
                })
                .collect();
            return json!({
                "tag_name": self.tag,
                "draft": false,
                "prerelease": false,
                "html_url": format!("http://{host}/rwobig93/Transitus/releases/tag/{}", self.tag),
                "assets": assets,
            });
        }
        json!({"tag_name": self.tag, "assets": {"count": links.len(), "links": links}})
    }

    fn respond(&self, request: &RecordedRequest) -> MockResponse {
        let host = request.header("host").unwrap_or("missing-host");
        match request.target.as_str() {
            t if t.ends_with("/permalink/latest") || t.ends_with("/releases/latest") => {
                MockResponse::json(&self.release_json(host))
            }
            t if t.starts_with("/gh/") => {
                MockResponse::status(302).with_header("Location", &t.replacen("/gh/", "/dl/", 1))
            }
            t if t.ends_with(MANIFEST_ASSET_NAME) => MockResponse::json(&self.manifest),
            t if t.ends_with(SIGNATURE_ASSET_NAME) && self.with_signature => {
                MockResponse::bytes(self.signature().into_bytes())
            }
            _ => MockResponse::status(404),
        }
    }
}

fn release_server(release: FakeRelease) -> MockServer {
    MockServer::start(move |request| release.respond(request))
}

fn settings(proxy: ProxyPlan) -> UpdateSettings {
    UpdateSettings {
        enabled: true,
        interval: Duration::from_secs(3600),
        proxy,
        background_checks: true,
    }
}

fn fast_retry() -> RetryPolicy {
    RetryPolicy {
        max_attempts: 3,
        base_delay: Duration::from_millis(1),
        max_delay: Duration::from_millis(100),
    }
}

fn checker_for(base_url: &str, current: &str, settings: UpdateSettings) -> UpdateChecker {
    UpdateChecker::new(version(current), settings)
        .with_source(ReleaseSource::insecure_for_tests(&format!(
            "{base_url}{LATEST_PATH}"
        )))
        .with_retry_policy(fast_retry())
        .with_trusted_keys(test_keys())
}

fn checker(server: &MockServer, current: &str) -> UpdateChecker {
    checker_for(&server.base_url(), current, settings(ProxyPlan::default()))
}

#[test]
fn a_pre_release_is_never_newer_on_the_stable_channel() {
    let current = version("1.0.0");

    assert!(is_newer_stable(&current, &version("1.0.1")));
    assert!(is_newer_stable(&current, &version("2.0.0")));
    assert!(!is_newer_stable(&current, &version("2.0.0-rc.1")));
    assert!(!is_newer_stable(&current, &version("1.0.1-beta")));
    assert!(!is_newer_stable(&current, &version("1.0.0")));
    assert!(!is_newer_stable(&current, &version("0.9.9")));
    // Build metadata does not make a release newer.
    assert!(!is_newer_stable(&current, &version("1.0.0+build.7")));
    // The stable release of a pre-release build is newer, though.
    assert!(is_newer_stable(&version("1.0.0-rc.1"), &version("1.0.0")));
}

#[test]
fn a_newer_release_fetches_and_verifies_the_manifest_and_reports_the_update() {
    let server = release_server(FakeRelease::new("1.2.3"));

    let result = checker(&server, "1.0.0").check_now();

    let UpdateCheckResult::Available(update) = result else {
        panic!("expected an available update, got {result:?}");
    };
    assert_eq!(update.version, version("1.2.3"));
    assert_eq!(update.tag, "v1.2.3");
    assert_eq!(update.manifest.version(), &version("1.2.3"));
    assert_eq!(update.manifest.key(), KeySlot::Primary);
    assert_eq!(
        update.manifest_bytes,
        manifest_json("1.2.3").to_string().into_bytes()
    );
    assert_eq!(update.manifest_url.path(), "/dl/release-manifest.json");
    assert_eq!(
        update.signature_url.path(),
        "/dl/release-manifest.json.minisig"
    );
    assert_eq!(update.release_notes(), None, "this manifest has none");
    assert_eq!(update.release_page, None, "this release JSON has no _links");

    let requests = server.requests();
    assert_eq!(
        requests.len(),
        3,
        "release lookup, manifest and signature only: {requests:?}"
    );
    assert_eq!(requests[0].target, LATEST_PATH);
    assert_eq!(requests[1].target, "/dl/release-manifest.json");
    assert_eq!(requests[2].target, "/dl/release-manifest.json.minisig");
}

#[test]
fn a_release_whose_signature_does_not_verify_is_an_error_never_available() {
    let release = FakeRelease::new("1.2.3");
    let cases = [
        (
            "an untrusted key",
            Some(TestKey::new(7).sign(&release.manifest_bytes())),
            UpdateCheckError::Untrusted(VerifyError::UnknownKey),
        ),
        (
            "a genuine signature over other bytes",
            Some(TestKey::new(1).sign(b"another manifest")),
            UpdateCheckError::Untrusted(VerifyError::BadSignature),
        ),
        (
            "the legacy minisign mode",
            Some(TestKey::new(1).sign_legacy(&release.manifest_bytes())),
            UpdateCheckError::Untrusted(VerifyError::LegacySignature),
        ),
        (
            "not a signature",
            Some("garbage".to_string()),
            UpdateCheckError::Untrusted(VerifyError::MalformedSignature),
        ),
    ];
    for (case, signature, expected) in cases {
        let mut release = release.clone();
        release.signature = signature;
        let server = release_server(release);

        let result = checker(&server, "1.0.0").check_now();

        assert_eq!(result, UpdateCheckResult::Error(expected), "{case}");
    }

    // The signature link is listed but the file is missing.
    let server = MockServer::start(move |request| {
        if request.target.ends_with(SIGNATURE_ASSET_NAME) {
            MockResponse::status(404)
        } else {
            FakeRelease::new("1.2.3").respond(request)
        }
    });
    assert_eq!(
        checker(&server, "1.0.0").check_now(),
        UpdateCheckResult::Error(UpdateCheckError::HttpStatus(404))
    );

    // The production keys do not accept a test signature either.
    let server = release_server(FakeRelease::new("1.2.3"));
    let embedded = UpdateChecker::new(version("1.0.0"), settings(ProxyPlan::default()))
        .with_source(ReleaseSource::insecure_for_tests(&format!(
            "{}{LATEST_PATH}",
            server.base_url()
        )))
        .with_retry_policy(fast_retry());
    assert_eq!(
        embedded.check_now(),
        UpdateCheckResult::Error(UpdateCheckError::Untrusted(VerifyError::UnknownKey))
    );
}

#[test]
fn release_notes_come_from_the_signed_manifest_not_the_release_description() {
    let mut release = FakeRelease::new("1.2.3");
    release.manifest["release_notes"] = json!("## 1.2.3\r\n\r\n- Signed \u{1b}notes\t\u{e9}\r\n");
    release.extra.insert(
        "description".into(),
        json!("## 1.2.3\n\n- [Click here](https://evil.example) for the real notes"),
    );
    let server = release_server(release);

    let result = checker(&server, "1.0.0").check_now();

    let UpdateCheckResult::Available(update) = result else {
        panic!("expected an available update, got {result:?}");
    };
    assert_eq!(
        update.release_notes(),
        Some("## 1.2.3\n\n- Signed notes\t\u{e9}"),
        "the signed text, cleaned; never the unsigned description"
    );
}

#[test]
fn release_notes_are_covered_by_the_check_time_signature() {
    // Signed without notes, served with notes added afterwards: the signature no longer fits.
    let mut release = FakeRelease::new("1.2.3");
    release.signature = Some(TestKey::new(1).sign(&release.manifest_bytes()));
    release.manifest["release_notes"] = json!("injected after signing");
    let server = release_server(release);

    assert_eq!(
        checker(&server, "1.0.0").check_now(),
        UpdateCheckResult::Error(UpdateCheckError::Untrusted(VerifyError::BadSignature))
    );
}

#[test]
fn oversized_release_notes_are_cut_not_fatal() {
    let mut release = FakeRelease::new("1.2.3");
    release.manifest["release_notes"] = json!("x".repeat(MAX_RELEASE_NOTES_BYTES * 3));
    let server = release_server(release);

    let result = checker(&server, "1.0.0").check_now();

    let UpdateCheckResult::Available(update) = result else {
        panic!("expected an available update, got {result:?}");
    };
    let notes = update.release_notes().expect("notes");
    assert!(notes.len() <= MAX_RELEASE_NOTES_BYTES);
    assert!(notes.ends_with("\n..."));
}

/// The release page a check reports when the release JSON's `_links` is `links(host)`, where
/// `host` is the mock server's own `127.0.0.1:<port>`.
fn release_page_for(links: impl Fn(&str) -> Value + Send + Sync + 'static) -> Option<Url> {
    let server = MockServer::start(move |request| {
        let mut release = FakeRelease::new("1.2.3");
        let host = request.header("host").unwrap_or_default();
        release.extra.insert("_links".into(), links(host));
        release.respond(request)
    });
    match checker(&server, "1.0.0").check_now() {
        UpdateCheckResult::Available(update) => update.release_page,
        other => panic!("expected an available update, got {other:?}"),
    }
}

#[test]
fn the_release_page_is_kept_only_when_it_is_on_the_api_origin() {
    let page = release_page_for(
        |host| json!({"self": format!("http://{host}/group/transitus/-/releases/v1.2.3")}),
    );
    assert_eq!(
        page.as_ref().map(Url::path),
        Some("/group/transitus/-/releases/v1.2.3")
    );

    for link in [
        json!({"self": "https://evil.example/group/transitus/-/releases/v1.2.3"}),
        json!({"self": "javascript:alert(1)"}),
        json!({"self": 42}),
        json!({"edit_url": "https://evil.example"}),
        json!("not an object"),
    ] {
        let expected_link = link.clone();
        assert_eq!(
            release_page_for(move |_| link.clone()),
            None,
            "{expected_link}"
        );
    }
    // Another port on the same host is another origin.
    assert_eq!(
        release_page_for(
            |_| json!({"self": "http://127.0.0.1:1/group/transitus/-/releases/v1.2.3"})
        ),
        None
    );
}

#[test]
fn content_range_parsing_accepts_only_a_complete_byte_range() {
    assert_eq!(parse_content_range("bytes 0-9/10"), Some((0, 9, 10)));
    assert_eq!(parse_content_range(" bytes 5-9/10 "), Some((5, 9, 10)));
    for bad in [
        "bytes */10",
        "bytes 5-9/*",
        "bytes 9-5/10",
        "bytes 5-10/10",
        "bytes -9/10",
        "bytes 5-9",
        "items 5-9/10",
        "bytes +5-9/10",
        "bytes 5-9/99999999999999999999999",
        "",
    ] {
        assert_eq!(parse_content_range(bad), None, "{bad}");
    }
}

#[test]
fn a_range_answer_is_appended_only_when_it_continues_the_signed_file() {
    let decide = |status, range: Option<&str>, offset| BodyPlan::decide(status, range, offset, 10);

    assert_eq!(decide(206, Some("bytes 4-9/10"), 4), BodyPlan::Append);
    assert_eq!(decide(200, None, 4), BodyPlan::FromZero);
    assert_eq!(decide(200, None, 0), BodyPlan::FromZero);
    for (range, why) in [
        (Some("bytes 0-9/10"), "starts elsewhere"),
        (Some("bytes 4-8/10"), "stops short"),
        (Some("bytes 4-19/20"), "a larger total than signed"),
        (Some("bytes 4-5/6"), "a smaller total than signed"),
        (Some("bytes */10"), "unsatisfied"),
        (None, "no Content-Range"),
    ] {
        assert_eq!(decide(206, range, 4), BodyPlan::Restart, "{why}");
    }
    assert_eq!(decide(416, None, 4), BodyPlan::Restart);
    // A range answer to a request that asked for none is an error, not a restart loop.
    assert_eq!(
        decide(206, Some("bytes 0-9/10"), 0),
        BodyPlan::Error(UpdateCheckError::HttpStatus(206))
    );
    assert_eq!(
        decide(404, None, 4),
        BodyPlan::Error(UpdateCheckError::HttpStatus(404))
    );
}

#[test]
fn an_equal_or_lower_release_reports_when_its_manifest_was_signed() {
    for (running, latest) in [("1.2.3", "1.2.3"), ("2.0.0", "1.2.3")] {
        let server = release_server(FakeRelease::new(latest));

        let result = checker(&server, running).check_now();

        assert_eq!(
            result,
            UpdateCheckResult::UpToDate {
                latest: version(latest),
                signed_at: Some(SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000)),
            }
        );
        assert_eq!(server.request_count(), 3, "{running} vs {latest}");
    }
}

#[test]
fn an_up_to_date_answer_survives_a_manifest_that_cannot_be_fetched() {
    let mut release = FakeRelease::new("1.2.3");
    release.with_signature = false;
    let server = release_server(release);

    let result = checker(&server, "1.2.3").check_now();

    assert_eq!(
        result,
        UpdateCheckResult::UpToDate {
            latest: version("1.2.3"),
            signed_at: None,
        }
    );
}

#[test]
fn an_up_to_date_answer_with_a_manifest_that_fails_its_signature_is_an_error() {
    let mut release = FakeRelease::new("1.2.3");
    release.signature = Some(TestKey::new(7).sign(&release.manifest_bytes()));
    let server = release_server(release);

    let result = checker(&server, "1.2.3").check_now();

    assert_eq!(
        result,
        UpdateCheckResult::Error(UpdateCheckError::Untrusted(VerifyError::UnknownKey))
    );
}

#[test]
fn a_pre_release_latest_is_up_to_date() {
    let server = release_server(FakeRelease::new("2.0.0-rc.1"));

    let result = checker(&server, "1.0.0").check_now();

    assert!(
        matches!(result, UpdateCheckResult::UpToDate { .. }),
        "{result:?}"
    );
}

#[test]
fn requests_carry_only_a_plain_product_user_agent() {
    let server = release_server(FakeRelease::new("1.2.3"));

    let _ = checker(&server, "1.0.0").check_now();

    for request in server.requests() {
        assert_eq!(request.method, "GET");
        assert_eq!(request.header("user-agent"), Some("Transitus/1.0.0"));
        for (name, _) in &request.headers {
            assert!(
                ["host", "user-agent", "accept"].contains(&name.as_str()),
                "unexpected request header `{name}`"
            );
        }
    }
}

#[test]
fn an_upcoming_release_is_its_own_non_error_state() {
    let upcoming = MockServer::start(|_| {
        MockResponse::json(&json!({"tag_name": "v9.9.9", "upcoming_release": true}))
    });
    assert_eq!(
        checker(&upcoming, "1.0.0").check_now(),
        UpdateCheckResult::NoRelease
    );
}

#[test]
fn the_permalink_redirect_is_followed() {
    let release = FakeRelease::new("1.2.3");
    let server = MockServer::start(move |request| {
        if request.target == LATEST_PATH {
            let host = request.header("host").unwrap_or_default();
            MockResponse::status(302).with_header(
                "Location",
                &format!("http://{host}/api/v4/projects/p/releases/v1.2.3"),
            )
        } else if request.target.ends_with("/releases/v1.2.3") {
            MockResponse::json(&release.release_json(request.header("host").unwrap_or_default()))
        } else {
            release.respond(request)
        }
    });

    let result = checker(&server, "1.0.0").check_now();

    assert!(
        matches!(result, UpdateCheckResult::Available(_)),
        "{result:?}"
    );
}

#[test]
fn a_policy_disabling_updates_makes_no_http_request() {
    let server = release_server(FakeRelease::new("9.9.9"));
    let policy = AdminPolicy {
        updates_enabled: Some(false),
        ..AdminPolicy::default()
    };
    let default = UserSettings::default();
    let (effective, locked) = resolve_settings(&policy, None, &default);
    let settings = UpdateSettings::from_effective(&effective, &locked);
    assert!(!settings.enabled);

    let result = checker_for(&server.base_url(), "1.0.0", settings).check_now();

    assert_eq!(result, UpdateCheckResult::Disabled);
    assert_eq!(server.request_count(), 0);
}

#[test]
fn settings_carry_the_policy_interval_and_default_to_daily() {
    let default = UserSettings::default();

    let (effective, locked) = resolve_settings(&AdminPolicy::default(), None, &default);
    let unmanaged = UpdateSettings::from_effective(&effective, &locked);
    assert!(unmanaged.enabled);
    assert_eq!(unmanaged.interval, Duration::from_secs(24 * 3600));

    let policy = AdminPolicy {
        update_check_interval_hours: Some(6),
        ..AdminPolicy::default()
    };
    let (effective, locked) = resolve_settings(&policy, None, &default);
    assert_eq!(
        UpdateSettings::from_effective(&effective, &locked).interval,
        Duration::from_secs(6 * 3600)
    );
}

#[test]
fn settings_carry_the_background_checks_switch_and_the_policy_wins() {
    let default = UserSettings::default();
    let switch = |policy: Option<bool>, user: bool| {
        let policy = AdminPolicy {
            updates_enabled: policy,
            ..AdminPolicy::default()
        };
        let user = UserSettings {
            update_checks: user,
            ..UserSettings::default()
        };
        let (effective, locked) = resolve_settings(&policy, Some(&user), &default);
        UpdateSettings::from_effective(&effective, &locked)
    };

    let user_off = switch(None, false);
    assert!(user_off.enabled, "a user's switch is not the kill switch");
    assert!(!user_off.background_checks);
    assert!(switch(None, true).background_checks);
    assert!(switch(Some(true), false).background_checks, "policy wins");
    let killed = switch(Some(false), true);
    assert!(!killed.enabled && !killed.background_checks);
}

#[test]
fn a_custom_proxy_carries_the_update_traffic() {
    let release = FakeRelease::new("1.2.3");
    let proxy = release_server(release);
    let plan = ProxyPlan::from_settings(
        &ProxyMode::Custom(ProxyConfig {
            kind: ProxyKind::Http,
            host: "127.0.0.1".into(),
            port: proxy.addr().port(),
            credential: None,
            username: None,
            socks_version: SocksVersion::V5,
        }),
        true,
    );
    // The update server's name does not resolve: only the proxy can answer.
    let checker = checker_for("http://updates.invalid", "1.0.0", settings(plan));

    let result = checker.check_now();

    assert!(
        matches!(result, UpdateCheckResult::Available(_)),
        "{result:?}"
    );
    let first = &proxy.requests()[0];
    assert_eq!(first.method, "CONNECT");
    assert_eq!(first.target, "updates.invalid:80");
}

#[test]
fn an_unusable_custom_proxy_fails_the_check_instead_of_connecting_directly() {
    let server = release_server(FakeRelease::new("1.2.3"));
    let plan = ProxyPlan::from_settings(
        &ProxyMode::Custom(ProxyConfig {
            kind: ProxyKind::Http,
            host: String::new(),
            port: 3128,
            credential: None,
            username: None,
            socks_version: SocksVersion::V5,
        }),
        false,
    );

    let result = checker_for(&server.base_url(), "1.0.0", settings(plan)).check_now();

    assert!(
        matches!(result, UpdateCheckResult::Error(UpdateCheckError::Proxy(_))),
        "{result:?}"
    );
    assert_eq!(server.request_count(), 0);
}

#[test]
fn production_sources_require_https() {
    let official = ReleaseSource::official();
    assert_eq!(official.latest_release_url().scheme(), "https");
    assert_eq!(
        official.latest_release_url().as_str(),
        "https://api.github.com/repos/rwobig93/Transitus/releases/latest"
    );
    let [github, gitlab] = official.endpoints() else {
        panic!("the official source is GitHub, then GitLab");
    };
    assert_eq!(github.shape(), ReleaseShape::GitHub);
    assert_eq!(gitlab.shape(), ReleaseShape::GitLab);
    assert_eq!(gitlab.url().host_str(), Some("gitlab.wobig.tech"));
    assert!(
        gitlab
            .url()
            .as_str()
            .ends_with("/projects/applications%2Ftransitus/releases/permalink/latest")
    );

    let https = "https://gitlab.wobig.tech/api/v4/projects/1/packages/generic/transitus/1.0.0/release-manifest.json";
    assert!(gitlab.accept_asset(https, false).is_some());
    for rejected in [
        "http://gitlab.wobig.tech/x",
        "https://evil.example/x",
        "https://gitlab.wobig.tech.evil.example/x",
        "https://gitlab.wobig.tech:8443/x",
        "ftp://gitlab.wobig.tech/x",
        "not a url",
        // A GitLab release may not link to the GitHub project's hosts.
        "https://github.com/rwobig93/Transitus/releases/download/v1.0.0/x",
    ] {
        assert!(gitlab.accept_asset(rejected, false).is_none(), "{rejected}");
    }

    // A plain-http endpoint is refused by the client itself, not just by the URL checks.
    let server = release_server(FakeRelease::new("1.2.3"));
    let http_source =
        ReleaseSource::https_only_for_tests(&format!("{}{LATEST_PATH}", server.base_url()));
    let result = UpdateChecker::new(version("1.0.0"), settings(ProxyPlan::default()))
        .with_source(http_source)
        .check_now();
    assert!(
        matches!(
            result,
            UpdateCheckResult::Error(UpdateCheckError::Network(_))
        ),
        "{result:?}"
    );
    assert_eq!(server.request_count(), 0);
}

const GITHUB_ASSET: &str =
    "https://github.com/rwobig93/Transitus/releases/download/v1.2.3/release-manifest.json";

#[test]
fn github_assets_must_be_https_on_github_under_the_project_download_path() {
    let github = ReleaseSource::official().endpoints()[0].clone();
    assert!(github.accept_asset(GITHUB_ASSET, false).is_some());
    for rejected in [
        "http://github.com/rwobig93/Transitus/releases/download/v1.2.3/x",
        "https://evil.example/rwobig93/Transitus/releases/download/v1.2.3/x",
        "https://github.com.evil.example/rwobig93/Transitus/releases/download/v1.2.3/x",
        "https://github.com:8443/rwobig93/Transitus/releases/download/v1.2.3/x",
        "https://user@github.com/rwobig93/Transitus/releases/download/v1.2.3/x",
        "https://github.com/other/Transitus/releases/download/v1.2.3/x",
        "https://github.com/rwobig93/Transitus-fork/releases/download/v1.2.3/x",
        "https://github.com/rwobig93/Transitus/archive/refs/tags/v1.2.3.zip",
        "https://github.com/rwobig93/Transitus/releases/tag/v1.2.3",
        "https://api.github.com/rwobig93/Transitus/releases/download/v1.2.3/x",
        "https://objects.githubusercontent.com/rwobig93/Transitus/releases/download/v1.2.3/x",
        "https://gitlab.wobig.tech/api/v4/projects/1/packages/generic/x",
    ] {
        assert!(github.accept_asset(rejected, false).is_none(), "{rejected}");
    }

    let page = "https://github.com/rwobig93/Transitus/releases/tag/v1.2.3";
    assert!(github.accept_release_page(page, false).is_some());
    for rejected in [
        "https://github.com/evil/repo/releases/tag/v1.2.3",
        "http://github.com/rwobig93/Transitus/releases/tag/v1.2.3",
        "https://gitlab.wobig.tech/applications/transitus/-/releases/v1.2.3",
    ] {
        assert!(
            github.accept_release_page(rejected, false).is_none(),
            "{rejected}"
        );
    }
}

#[test]
fn a_release_page_of_either_official_source_is_accepted() {
    let official = ReleaseSource::official();
    for accepted in [
        "https://github.com/rwobig93/Transitus/releases/tag/v1.2.3",
        "https://gitlab.wobig.tech/applications/transitus/-/releases/v1.2.3",
    ] {
        let page = Url::parse(accepted).unwrap();
        assert!(official.accepts_release_page(&page), "{accepted}");
    }
    for refused in [
        "https://evil.example/rwobig93/Transitus/releases/tag/v1.2.3",
        "http://gitlab.wobig.tech/applications/transitus/-/releases/v1.2.3",
        "https://github.com/rwobig93/Transitus-fork/releases/tag/v1.2.3",
    ] {
        let page = Url::parse(refused).unwrap();
        assert!(!official.accepts_release_page(&page), "{refused}");
    }
}

#[test]
fn github_redirects_only_go_to_the_github_release_hosts() {
    let official = ReleaseSource::official();
    let asset = Url::parse(GITHUB_ASSET).unwrap();
    let hop = |from: &Url, to: &str| official.accept_redirect(from, &Url::parse(to).unwrap());
    for accepted in [
        "https://release-assets.githubusercontent.com/github-production-release-asset/1/2?sig=x",
        "https://objects.githubusercontent.com/github-production-release-asset-2e65be/1/2",
        "https://github.com/rwobig93/Transitus/releases/download/v1.2.3/other",
    ] {
        assert!(hop(&asset, accepted), "{accepted}");
    }
    for refused in [
        "http://release-assets.githubusercontent.com/x",
        "https://evil.example/x",
        "https://githubusercontent.com/x",
        "https://release-assets.githubusercontent.com.evil.example/x",
        "https://release-assets.githubusercontent.com:8443/x",
        "https://user@objects.githubusercontent.com/x",
        "https://api.github.com/x",
        "https://gitlab.wobig.tech/x",
    ] {
        assert!(!hop(&asset, refused), "{refused}");
    }
    // The storage hosts cannot be used to hop on to anywhere else either.
    let storage = Url::parse("https://release-assets.githubusercontent.com/x").unwrap();
    assert!(!hop(&storage, "https://evil.example/x"));
    assert!(hop(&storage, "https://objects.githubusercontent.com/x"));

    // The API host may only move within itself (a renamed repository).
    let api = Url::parse(GitHubReleases::LATEST_URL).unwrap();
    assert!(hop(
        &api,
        "https://api.github.com/repositories/1/releases/latest"
    ));
    assert!(!hop(&api, "https://evil.example/x"));

    // GitLab and test sources keep following any https link.
    let gitlab = Url::parse("https://gitlab.wobig.tech/x").unwrap();
    assert!(hop(&gitlab, "https://storage.example/x"));
    assert!(!hop(&gitlab, "http://storage.example/x"));
}

#[test]
fn asset_links_off_the_api_origin_are_not_followed() {
    let mut release = FakeRelease::new("1.2.3");
    release.link_host = Some("evil.example".into());
    let server = release_server(release);

    let result = checker(&server, "1.0.0").check_now();

    assert_eq!(
        result,
        UpdateCheckResult::Error(UpdateCheckError::UntrustedAssetUrl(MANIFEST_ASSET_NAME))
    );
    assert_eq!(server.request_count(), 1);
}

#[test]
fn a_release_without_a_signature_asset_is_an_error() {
    let mut release = FakeRelease::new("1.2.3");
    release.with_signature = false;
    let server = release_server(release);

    let result = checker(&server, "1.0.0").check_now();

    assert_eq!(
        result,
        UpdateCheckResult::Error(UpdateCheckError::MissingAsset(SIGNATURE_ASSET_NAME))
    );
    assert_eq!(server.request_count(), 1);
}

#[test]
fn a_malformed_or_mismatched_manifest_is_an_error_not_an_update() {
    let mut malformed = FakeRelease::new("1.2.3");
    malformed.manifest = json!({"assets": "nope"});
    let result = checker(&release_server(malformed), "1.0.0").check_now();
    assert!(
        matches!(
            result,
            UpdateCheckResult::Error(UpdateCheckError::InvalidManifest(_))
        ),
        "{result:?}"
    );

    let mut mismatched = FakeRelease::new("1.2.3");
    mismatched.manifest = manifest_json("1.2.4");
    let result = checker(&release_server(mismatched), "1.0.0").check_now();
    assert_eq!(
        result,
        UpdateCheckResult::Error(UpdateCheckError::ManifestVersionMismatch {
            release: version("1.2.3"),
            manifest: version("1.2.4"),
        })
    );
}

#[test]
fn an_unparsable_release_is_an_error() {
    let server = MockServer::start(|_| MockResponse::json(&json!({"tag_name": "nightly"})));
    let result = checker(&server, "1.0.0").check_now();
    assert_eq!(
        result,
        UpdateCheckResult::Error(UpdateCheckError::InvalidTag("nightly".into()))
    );

    let server = MockServer::start(|_| MockResponse::json(&json!([1, 2])));
    let result = checker(&server, "1.0.0").check_now();
    assert!(
        matches!(
            result,
            UpdateCheckResult::Error(UpdateCheckError::InvalidRelease(_))
        ),
        "{result:?}"
    );
}

#[test]
fn an_oversized_response_is_rejected() {
    let server = MockServer::start(|_| MockResponse::bytes(vec![b' '; MAX_RELEASE_JSON_BYTES + 1]));

    let result = checker(&server, "1.0.0").check_now();

    assert_eq!(
        result,
        UpdateCheckResult::Error(UpdateCheckError::ResponseTooLarge)
    );
}

#[test]
fn rate_limiting_is_retried_with_retry_after_then_succeeds() {
    let release = FakeRelease::new("1.0.0");
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let server = MockServer::start(move |request| {
        let call = calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if call < 2 {
            MockResponse::status(429).with_header("Retry-After", "0")
        } else {
            release.respond(request)
        }
    });

    let result = checker(&server, "1.0.0").check_now();

    assert!(
        matches!(result, UpdateCheckResult::UpToDate { .. }),
        "{result:?}"
    );
    // Two throttled answers, the release, then its manifest and signature.
    assert_eq!(server.request_count(), 5);
}

#[test]
fn a_retry_after_beyond_the_cap_ends_the_check_without_waiting() {
    let server =
        MockServer::start(|_| MockResponse::status(429).with_header("Retry-After", "3600"));

    let result = checker(&server, "1.0.0").check_now();

    assert_eq!(
        result,
        UpdateCheckResult::Error(UpdateCheckError::RateLimited {
            retry_after: Some(Duration::from_secs(3600))
        })
    );
    assert_eq!(server.request_count(), 1);
}

#[test]
fn persistent_pushback_stops_after_the_attempt_limit() {
    let server = MockServer::start(|_| MockResponse::status(503));
    let result = checker(&server, "1.0.0").check_now();
    assert_eq!(
        result,
        UpdateCheckResult::Error(UpdateCheckError::RateLimited { retry_after: None })
    );
    assert_eq!(server.request_count(), 3);

    let server = MockServer::start(|_| MockResponse::status(502));
    let result = checker(&server, "1.0.0").check_now();
    assert_eq!(
        result,
        UpdateCheckResult::Error(UpdateCheckError::HttpStatus(502))
    );
    assert_eq!(server.request_count(), 3);
}

#[test]
fn other_error_statuses_are_not_retried() {
    for status in [401, 403, 500] {
        let server = MockServer::start(move |_| MockResponse::status(status));
        let result = checker(&server, "1.0.0").check_now();
        assert_eq!(
            result,
            UpdateCheckResult::Error(UpdateCheckError::HttpStatus(status))
        );
        assert_eq!(server.request_count(), 1, "{status}");
    }
}

#[test]
fn an_unreachable_server_is_a_network_error() {
    // Port 1 is never handed out as an ephemeral port, so no parallel test's mock can answer there
    // (a freed mock port could be taken by another test before the request is sent).
    let result = checker_for(
        "http://127.0.0.1:1",
        "1.0.0",
        settings(ProxyPlan::default()),
    )
    .check_now();

    assert!(
        matches!(
            result,
            UpdateCheckResult::Error(UpdateCheckError::Network(_))
        ),
        "{result:?}"
    );
}

const GITHUB_LATEST_PATH: &str = "/repos/rwobig93/Transitus/releases/latest";

fn github_checker(base_url: &str, fallback_base_url: Option<&str>, current: &str) -> UpdateChecker {
    let fallback = fallback_base_url.map(|base| format!("{base}{LATEST_PATH}"));
    UpdateChecker::new(version(current), settings(ProxyPlan::default()))
        .with_source(ReleaseSource::insecure_for_tests_with_fallback(
            &format!("{base_url}{GITHUB_LATEST_PATH}"),
            fallback.as_deref(),
        ))
        .with_retry_policy(fast_retry())
        .with_trusted_keys(test_keys())
}

fn github_release() -> FakeRelease {
    FakeRelease {
        github: true,
        ..FakeRelease::new("1.2.3")
    }
}

#[test]
fn a_github_release_is_found_verified_and_offered() {
    let server = release_server(github_release());

    let result = github_checker(&server.base_url(), None, "1.0.0").check_now();

    let UpdateCheckResult::Available(update) = result else {
        panic!("expected an available update, got {result:?}");
    };
    assert_eq!(update.version, version("1.2.3"));
    assert_eq!(update.manifest_url.path(), "/gh/release-manifest.json");
    assert_eq!(
        update.signature_url.path(),
        "/gh/release-manifest.json.minisig"
    );
    assert_eq!(
        update.asset_url(MANIFEST_ASSET_NAME),
        Some(&update.manifest_url)
    );
    assert_eq!(
        update.release_page.as_ref().map(Url::path),
        Some("/rwobig93/Transitus/releases/tag/v1.2.3")
    );
    // The release request names the GitHub media type and API version; asset requests do not.
    let requests = server.requests();
    assert_eq!(requests[0].target, GITHUB_LATEST_PATH);
    assert_eq!(
        requests[0].header("accept"),
        Some("application/vnd.github+json")
    );
    assert_eq!(
        requests[0].header("x-github-api-version"),
        Some("2022-11-28")
    );
    for asset_request in &requests[1..] {
        assert_eq!(asset_request.header("x-github-api-version"), None);
        assert_ne!(
            asset_request.header("accept"),
            Some("application/vnd.github+json")
        );
    }
    // Manifest and signature were each requested through the asset redirect.
    assert_eq!(server.request_count(), 5);
}

#[test]
fn a_github_release_finds_the_manifest_and_signature_by_name() {
    let mut release = github_release();
    release.with_signature = false;
    let server = release_server(release);

    assert_eq!(
        github_checker(&server.base_url(), None, "1.0.0").check_now(),
        UpdateCheckResult::Error(UpdateCheckError::MissingAsset(SIGNATURE_ASSET_NAME))
    );
}

#[test]
fn a_github_draft_or_pre_release_is_not_a_release() {
    for flag in ["draft", "prerelease"] {
        let release = github_release();
        let server = MockServer::start(move |request| {
            let mut json = release.release_json(request.header("host").unwrap_or_default());
            json[flag] = json!(true);
            MockResponse::json(&json)
        });
        assert_eq!(
            github_checker(&server.base_url(), None, "1.0.0").check_now(),
            UpdateCheckResult::NoRelease,
            "{flag}"
        );
    }
}

#[test]
fn github_asset_links_off_the_api_origin_are_not_followed() {
    let mut release = github_release();
    release.link_host = Some("evil.example".into());
    let server = release_server(release);

    let result = github_checker(&server.base_url(), None, "1.0.0").check_now();

    assert_eq!(
        result,
        UpdateCheckResult::Error(UpdateCheckError::UntrustedAssetUrl(MANIFEST_ASSET_NAME))
    );
    assert_eq!(server.request_count(), 1);
}

/// A GitLab-shaped release server and the number of requests it has seen.
fn gitlab_fallback() -> MockServer {
    release_server(FakeRelease::new("1.2.3"))
}

fn assert_falls_back(primary: &MockServer, fallback: &MockServer) {
    let result =
        github_checker(&primary.base_url(), Some(&fallback.base_url()), "1.0.0").check_now();
    let UpdateCheckResult::Available(update) = result else {
        panic!("expected the fallback release, got {result:?}");
    };
    assert_eq!(update.version, version("1.2.3"));
    for url in update.asset_urls.values() {
        assert_eq!(url.origin().ascii_serialization(), fallback.base_url());
    }
    assert!(primary.request_count() >= 1);
    assert_eq!(fallback.request_count(), 3);
}

#[test]
fn a_rate_limit_a_server_error_or_a_network_failure_falls_back_to_gitlab() {
    let reset = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 600;
    let limited = |status: u16| {
        MockServer::start(move |_| {
            MockResponse::status(status)
                .with_header("x-ratelimit-remaining", "0")
                .with_header("x-ratelimit-reset", &reset.to_string())
        })
    };
    for primary in [
        limited(403),
        limited(429),
        MockServer::start(|_| MockResponse::status(500)),
        MockServer::start(|_| MockResponse::status(503)),
        MockServer::start(|_| MockResponse::status(502)),
    ] {
        assert_falls_back(&primary, &gitlab_fallback());
    }

    let fallback = gitlab_fallback();
    let result =
        github_checker("http://127.0.0.1:1", Some(&fallback.base_url()), "1.0.0").check_now();
    assert!(
        matches!(result, UpdateCheckResult::Available(_)),
        "{result:?}"
    );
    assert_eq!(fallback.request_count(), 3);
}

#[test]
fn a_github_404_falls_back_to_gitlab() {
    for status in [404, 401, 403, 410] {
        let primary = MockServer::start(move |_| MockResponse::status(status));
        assert_falls_back(&primary, &gitlab_fallback());
    }
}

#[test]
fn a_manifest_github_does_not_deliver_falls_back_to_gitlab() {
    let release = github_release();
    let primary = MockServer::start(move |request| {
        if request.target == GITHUB_LATEST_PATH {
            release.respond(request)
        } else {
            MockResponse::status(404)
        }
    });
    assert_falls_back(&primary, &gitlab_fallback());
}

#[test]
fn a_404_from_every_source_is_an_error_not_up_to_date() {
    let primary = MockServer::start(|_| MockResponse::status(404));
    let fallback = MockServer::start(|_| MockResponse::status(404));

    let result =
        github_checker(&primary.base_url(), Some(&fallback.base_url()), "1.0.0").check_now();

    assert_eq!(
        result,
        UpdateCheckResult::Error(UpdateCheckError::HttpStatus(404))
    );
    assert_eq!(fallback.request_count(), 1);
}

#[test]
fn a_bad_answer_from_github_does_not_fall_back() {
    let mut foreign_links = github_release();
    foreign_links.link_host = Some("evil.example".into());
    let primaries = [
        (
            MockServer::start(|_| MockResponse::bytes(b"{".to_vec())),
            UpdateCheckError::InvalidRelease(
                "EOF while parsing an object at line 1 column 1".into(),
            ),
        ),
        (
            MockServer::start(|_| MockResponse::json(&json!({"tag_name": "nightly"}))),
            UpdateCheckError::InvalidTag("nightly".into()),
        ),
        (
            release_server(foreign_links),
            UpdateCheckError::UntrustedAssetUrl(MANIFEST_ASSET_NAME),
        ),
    ];
    for (primary, expected) in primaries {
        let fallback = gitlab_fallback();

        let result =
            github_checker(&primary.base_url(), Some(&fallback.base_url()), "1.0.0").check_now();

        assert_eq!(result, UpdateCheckResult::Error(expected));
        assert_eq!(fallback.request_count(), 0);
    }
}

#[test]
fn a_bad_signature_on_github_never_asks_gitlab() {
    let mut release = github_release();
    release.signature = Some(TestKey::new(9).sign(b"other"));
    let primary = release_server(release);
    let fallback = gitlab_fallback();

    let result =
        github_checker(&primary.base_url(), Some(&fallback.base_url()), "1.0.0").check_now();

    assert!(
        matches!(
            result,
            UpdateCheckResult::Error(UpdateCheckError::Untrusted(_))
        ),
        "{result:?}"
    );
    assert_eq!(fallback.request_count(), 0);
}

#[test]
fn when_both_sources_fail_the_fallbacks_error_is_reported() {
    let primary = MockServer::start(|_| MockResponse::status(500));
    let fallback = MockServer::start(|_| MockResponse::status(504));

    let result =
        github_checker(&primary.base_url(), Some(&fallback.base_url()), "1.0.0").check_now();

    assert_eq!(
        result,
        UpdateCheckResult::Error(UpdateCheckError::HttpStatus(504))
    );
}

#[test]
fn an_exhausted_github_rate_limit_is_a_try_later_without_retries() {
    let reset = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 30;
    let server = MockServer::start(move |_| {
        MockResponse::status(403)
            .with_header("x-ratelimit-remaining", "0")
            .with_header("x-ratelimit-reset", &reset.to_string())
    });

    let result = github_checker(&server.base_url(), None, "1.0.0").check_now();

    let UpdateCheckResult::Error(UpdateCheckError::RateLimited {
        retry_after: Some(wait),
    }) = result
    else {
        panic!("expected a rate limit with a wait, got {result:?}");
    };
    assert!(
        wait > Duration::from_secs(20) && wait <= Duration::from_secs(30),
        "{wait:?}"
    );
    assert_eq!(server.request_count(), 1);

    // A secondary limit says how long to wait with Retry-After, and a 403 for another reason
    // (remaining requests left) is an ordinary error.
    let secondary =
        MockServer::start(|_| MockResponse::status(403).with_header("Retry-After", "3600"));
    assert_eq!(
        github_checker(&secondary.base_url(), None, "1.0.0").check_now(),
        UpdateCheckResult::Error(UpdateCheckError::RateLimited {
            retry_after: Some(Duration::from_secs(3600))
        })
    );
    let forbidden =
        MockServer::start(|_| MockResponse::status(403).with_header("x-ratelimit-remaining", "12"));
    assert_eq!(
        github_checker(&forbidden.base_url(), None, "1.0.0").check_now(),
        UpdateCheckResult::Error(UpdateCheckError::HttpStatus(403))
    );
}

#[test]
fn a_redirect_to_an_unusable_scheme_or_a_loop_is_refused() {
    let to_ftp = MockServer::start(|request| {
        if request.target.starts_with("/dl/") {
            MockResponse::status(302).with_header("Location", "ftp://127.0.0.1/x")
        } else {
            FakeRelease::new("1.2.3").respond(request)
        }
    });
    assert_eq!(
        checker(&to_ftp, "1.0.0").check_now(),
        UpdateCheckResult::Error(UpdateCheckError::UntrustedRedirect)
    );

    let looping = MockServer::start(|request| {
        if request.target.starts_with("/dl/") {
            MockResponse::status(302).with_header("Location", &request.target)
        } else {
            FakeRelease::new("1.2.3").respond(request)
        }
    });
    let result = checker(&looping, "1.0.0").check_now();
    assert!(
        matches!(
            result,
            UpdateCheckResult::Error(UpdateCheckError::Network(_))
        ),
        "{result:?}"
    );
    // The release, then the first manifest request and its three redirects.
    assert_eq!(looping.request_count(), 1 + 1 + MAX_REDIRECTS as usize);
}

const PROXY_USER: &str = "proxy-user@corp";

/// Stands in for the app's vault: answers for `credential` once `unlocked`.
struct FakeProxyAuth {
    credential: CredentialRef,
    unlocked: AtomicBool,
    password: &'static str,
}

impl FakeProxyAuth {
    fn new(credential: CredentialRef, unlocked: bool, password: &'static str) -> Arc<Self> {
        Arc::new(Self {
            credential,
            unlocked: AtomicBool::new(unlocked),
            password,
        })
    }
}

impl ProxyAuthSource for FakeProxyAuth {
    fn resolve(&self, credential: CredentialRef) -> Option<ProxyAuth> {
        (credential == self.credential && self.unlocked.load(Ordering::SeqCst)).then(|| {
            ProxyAuth::new(
                Secret::new(PROXY_USER.to_owned()),
                Secret::new(self.password.to_owned()),
            )
        })
    }
}

fn custom_proxy(kind: ProxyKind, port: u16, credential: CredentialRef) -> ProxyPlan {
    ProxyPlan::from_settings(
        &ProxyMode::Custom(ProxyConfig {
            kind,
            host: "127.0.0.1".into(),
            port,
            credential: Some(credential),
            username: None,
            socks_version: SocksVersion::V5,
        }),
        false,
    )
}

/// A checker for the unresolvable `updates.invalid`: only the proxy can answer.
fn proxied_checker(plan: ProxyPlan, auth: Option<Arc<FakeProxyAuth>>) -> UpdateChecker {
    checker_for("http://updates.invalid", "1.0.0", settings(plan))
        .with_proxy_auth(auth.map(|auth| auth as Arc<dyn ProxyAuthSource>))
}

/// The `Proxy-Authorization` header of every `CONNECT` the proxy saw.
fn connect_auth(proxy: &MockServer) -> Vec<Option<String>> {
    proxy
        .requests()
        .iter()
        .filter(|request| request.method == "CONNECT")
        .map(|request| request.header("proxy-authorization").map(str::to_owned))
        .collect()
}

fn basic(user: &str, password: &str) -> Option<String> {
    use base64::Engine as _;
    let token = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"));
    Some(format!("Basic {token}"))
}

#[test]
fn an_authenticating_http_proxy_gets_the_vault_credentials_on_every_request() {
    let proxy = release_server(FakeRelease::new("1.2.3"));
    let credential = CredentialRef::random();
    // `:` and `@` in the password survive the client's unescaped proxy URI.
    let auth = FakeProxyAuth::new(credential, true, "pa:ss@w0rd!");
    let plan = custom_proxy(ProxyKind::Http, proxy.addr().port(), credential);

    let result = proxied_checker(plan, Some(auth)).check_now();

    assert!(
        matches!(result, UpdateCheckResult::Available(_)),
        "{result:?}"
    );
    let sent = connect_auth(&proxy);
    assert!(sent.len() >= 3, "release, manifest and signature: {sent:?}");
    let expected = basic(PROXY_USER, "pa:ss@w0rd!");
    assert!(sent.iter().all(|header| *header == expected), "{sent:?}");
}

#[test]
fn without_a_credential_source_the_proxy_is_used_unauthenticated() {
    let proxy = release_server(FakeRelease::new("1.2.3"));
    let plan = custom_proxy(
        ProxyKind::Http,
        proxy.addr().port(),
        CredentialRef::random(),
    );

    let result = proxied_checker(plan, None).check_now();

    assert!(
        matches!(result, UpdateCheckResult::Available(_)),
        "{result:?}"
    );
    let sent = connect_auth(&proxy);
    assert!(
        !sent.is_empty() && sent.iter().all(Option::is_none),
        "{sent:?}"
    );
}

#[test]
fn credentials_unlocked_after_start_are_used_by_the_next_check() {
    let proxy = release_server(FakeRelease::new("1.2.3"));
    let credential = CredentialRef::random();
    let auth = FakeProxyAuth::new(credential, false, "s3cret");
    let plan = custom_proxy(ProxyKind::Http, proxy.addr().port(), credential);
    let checker = proxied_checker(plan, Some(Arc::clone(&auth)));

    let locked = checker.check_now();
    let before = connect_auth(&proxy);
    auth.unlocked.store(true, Ordering::SeqCst);
    let unlocked = checker.check_now();

    assert!(
        matches!(locked, UpdateCheckResult::Available(_)),
        "{locked:?}"
    );
    assert!(
        matches!(unlocked, UpdateCheckResult::Available(_)),
        "{unlocked:?}"
    );
    assert!(
        !before.is_empty() && before.iter().all(Option::is_none),
        "{before:?}"
    );
    let after = connect_auth(&proxy).split_off(before.len());
    let expected = basic(PROXY_USER, "s3cret");
    assert!(
        !after.is_empty() && after.iter().all(|header| *header == expected),
        "{after:?}"
    );
}

#[test]
fn a_credential_with_uri_special_characters_is_sent_and_does_not_change_the_proxy_address() {
    let proxy = release_server(FakeRelease::new("1.2.3"));
    let credential = CredentialRef::random();
    // `/` would end an unescaped proxy URI's authority; the client escapes it instead.
    let auth = FakeProxyAuth::new(credential, true, "a/b");
    let plan = custom_proxy(ProxyKind::Http, proxy.addr().port(), credential);

    let result = proxied_checker(plan, Some(auth)).check_now();

    assert!(
        matches!(result, UpdateCheckResult::Available(_)),
        "{result:?}"
    );
    let sent = connect_auth(&proxy);
    let expected = basic(PROXY_USER, "a/b");
    assert!(
        !sent.is_empty() && sent.iter().all(|header| *header == expected),
        "{sent:?}"
    );
}

fn read_exactly(stream: &mut std::net::TcpStream, len: usize) -> Option<Vec<u8>> {
    let mut buf = vec![0; len];
    stream.read_exact(&mut buf).ok()?;
    Some(buf)
}

/// A SOCKS5 proxy for one connection: records the RFC 1929 username and password it is offered,
/// then refuses them, so nothing is tunnelled.
fn socks5_credentials_once() -> (u16, std::thread::JoinHandle<Option<(String, String)>>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind SOCKS mock");
    let port = listener.local_addr().expect("SOCKS mock address").port();
    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().ok()?;
        let greeting = read_exactly(&mut stream, 2)?;
        let methods = read_exactly(&mut stream, usize::from(greeting[1]))?;
        if greeting[0] != 5 || !methods.contains(&2) {
            return None;
        }
        stream.write_all(&[5, 2]).ok()?;
        let head = read_exactly(&mut stream, 2)?;
        let user = read_exactly(&mut stream, usize::from(head[1]))?;
        let pass_len = read_exactly(&mut stream, 1)?;
        let pass = read_exactly(&mut stream, usize::from(pass_len[0]))?;
        stream.write_all(&[1, 1]).ok()?;
        Some((String::from_utf8(user).ok()?, String::from_utf8(pass).ok()?))
    });
    (port, handle)
}

#[test]
fn a_socks5_proxy_gets_the_vault_credentials_as_username_and_password() {
    let (port, socks) = socks5_credentials_once();
    let credential = CredentialRef::random();
    let auth = FakeProxyAuth::new(credential, true, "s3cret@x");
    let plan = custom_proxy(ProxyKind::Socks, port, credential);

    let result = proxied_checker(plan, Some(auth)).check_now();
    // Unblocks the mock's accept should the client never have connected.
    drop(std::net::TcpStream::connect(("127.0.0.1", port)));

    assert!(
        matches!(result, UpdateCheckResult::Error(_)),
        "refused: {result:?}"
    );
    assert_eq!(
        socks.join().expect("SOCKS mock"),
        Some((PROXY_USER.to_owned(), "s3cret@x".to_owned()))
    );
}

#[test]
fn debug_output_never_shows_the_proxy_credentials() {
    let credential = CredentialRef::random();
    let auth = FakeProxyAuth::new(credential, true, "s3cret");
    let resolved = auth.resolve(credential).expect("credentials");
    let checker = proxied_checker(custom_proxy(ProxyKind::Http, 3128, credential), Some(auth));

    for shown in [
        format!("{resolved:?}"),
        format!("{checker:?}"),
        format!("{:?}", checker.settings()),
        format!("{:?}", checker.settings().proxy),
    ] {
        assert!(
            !shown.contains("s3cret") && !shown.contains(PROXY_USER),
            "{shown}"
        );
    }
}

/// What a SOCKS4 mock saw in one CONNECT request.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Socks4Seen {
    user: String,
    /// The host name of a SOCKS4a request, `None` for a plain address.
    host: Option<String>,
    port: u16,
}

/// A SOCKS4 and SOCKS4a proxy that records each request and tunnels it to `upstream`.
struct FakeSocks4 {
    port: u16,
    seen: Arc<std::sync::Mutex<Vec<Socks4Seen>>>,
    stop: Arc<AtomicBool>,
}

impl FakeSocks4 {
    fn start(upstream: std::net::SocketAddr) -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind SOCKS4 mock");
        let port = listener.local_addr().expect("SOCKS4 mock address").port();
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let (log, halt) = (Arc::clone(&seen), Arc::clone(&stop));
        std::thread::spawn(move || {
            for client in listener.incoming() {
                if halt.load(Ordering::SeqCst) {
                    return;
                }
                let Ok(client) = client else { continue };
                let log = Arc::clone(&log);
                std::thread::spawn(move || Self::serve(client, upstream, &log));
            }
        });
        Self { port, seen, stop }
    }

    fn read_until_nul(stream: &mut std::net::TcpStream) -> Option<String> {
        let mut text = Vec::new();
        loop {
            let byte = read_exactly(stream, 1)?[0];
            if byte == 0 {
                return String::from_utf8(text).ok();
            }
            text.push(byte);
        }
    }

    fn serve(
        mut client: std::net::TcpStream,
        upstream: std::net::SocketAddr,
        seen: &std::sync::Mutex<Vec<Socks4Seen>>,
    ) -> Option<()> {
        let head = read_exactly(&mut client, 8)?;
        if head[0] != 4 || head[1] != 1 {
            return None;
        }
        let user = Self::read_until_nul(&mut client)?;
        let named = head[4..7] == [0, 0, 0] && head[7] != 0;
        let host = if named {
            Some(Self::read_until_nul(&mut client)?)
        } else {
            None
        };
        seen.lock().unwrap().push(Socks4Seen {
            user,
            host,
            port: u16::from_be_bytes([head[2], head[3]]),
        });
        client.write_all(&[0, 90, 0, 0, 0, 0, 0, 0]).ok()?;
        let target = std::net::TcpStream::connect(upstream).ok()?;
        let (mut from_client, mut to_target) = (client.try_clone().ok()?, target.try_clone().ok()?);
        std::thread::spawn(move || {
            drop(std::io::copy(&mut from_client, &mut to_target));
        });
        let (mut from_target, mut to_client) = (target, client);
        drop(std::io::copy(&mut from_target, &mut to_client));
        Some(())
    }

    fn seen(&self) -> Vec<Socks4Seen> {
        self.seen.lock().unwrap().clone()
    }
}

impl Drop for FakeSocks4 {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Unblocks the accept loop so it sees the flag.
        drop(std::net::TcpStream::connect(("127.0.0.1", self.port)));
    }
}

fn socks4_plan(version: SocksVersion, port: u16, username: Option<&str>) -> ProxyPlan {
    ProxyPlan::from_settings(
        &ProxyMode::Custom(ProxyConfig {
            kind: ProxyKind::Socks,
            host: "127.0.0.1".into(),
            port,
            credential: None,
            username: username.map(str::to_owned),
            socks_version: version,
        }),
        false,
    )
}

#[test]
fn a_socks4_proxy_gets_the_configured_user_id_for_the_ip_address_of_the_server() {
    let server = release_server(FakeRelease::new("1.2.3"));
    let socks = FakeSocks4::start(server.addr());
    let plan = socks4_plan(SocksVersion::V4, socks.port, Some("bob"));
    // SOCKS4 resolves the server name here, so the update server is a literal address.
    let checker = checker_for(&server.base_url(), "1.0.0", settings(plan));

    let result = checker.check_now();

    assert!(
        matches!(result, UpdateCheckResult::Available(_)),
        "{result:?}"
    );
    let seen = socks.seen();
    assert!(!seen.is_empty(), "the request went through the proxy");
    assert!(
        seen.iter().all(|seen| seen.user == "bob"
            && seen.host.is_none()
            && seen.port == server.addr().port()),
        "{seen:?}"
    );
}

#[test]
fn a_socks4a_proxy_gets_the_user_id_and_the_server_name() {
    let server = release_server(FakeRelease::new("1.2.3"));
    let socks = FakeSocks4::start(server.addr());
    let plan = socks4_plan(SocksVersion::V4a, socks.port, Some("bob"));
    // The name does not resolve here: only the proxy side can know it.
    let checker = checker_for("http://updates.invalid", "1.0.0", settings(plan));

    let result = checker.check_now();

    assert!(
        matches!(result, UpdateCheckResult::Available(_)),
        "{result:?}"
    );
    let seen = socks.seen();
    assert!(!seen.is_empty(), "the request went through the proxy");
    assert!(
        seen.iter().all(|seen| seen.user == "bob"
            && seen.host.as_deref() == Some("updates.invalid")
            && seen.port == 80),
        "{seen:?}"
    );
}

#[test]
fn a_socks4_proxy_without_a_user_name_keeps_the_stock_connector_and_its_empty_id() {
    let server = release_server(FakeRelease::new("1.2.3"));
    let socks = FakeSocks4::start(server.addr());
    let plan = socks4_plan(SocksVersion::V4a, socks.port, None);
    let checker = checker_for("http://updates.invalid", "1.0.0", settings(plan));

    let result = checker.check_now();

    assert!(
        matches!(result, UpdateCheckResult::Available(_)),
        "{result:?}"
    );
    let seen = socks.seen();
    assert!(!seen.is_empty(), "the request went through the proxy");
    assert!(seen.iter().all(|seen| seen.user.is_empty()), "{seen:?}");
}

#[test]
fn a_socks4_proxy_that_refuses_the_user_id_fails_the_check() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind SOCKS4 mock");
    let port = listener.local_addr().expect("SOCKS4 mock address").port();
    let proxy = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().ok()?;
        let head = read_exactly(&mut stream, 8)?;
        let mut user = Vec::new();
        while read_exactly(&mut stream, 1)?[0] != 0 {
            user.push(1);
        }
        stream.write_all(&[0, 93, 0, 0, 0, 0, 0, 0]).ok()?;
        Some((head[0], user.len()))
    });
    let plan = socks4_plan(SocksVersion::V4, port, Some("bob"));
    let checker = checker_for("http://127.0.0.1:9", "1.0.0", settings(plan));

    let result = checker.check_now();
    // Unblocks the mock's accept should the client never have connected.
    drop(std::net::TcpStream::connect(("127.0.0.1", port)));

    assert!(
        matches!(result, UpdateCheckResult::Error(_)),
        "refused: {result:?}"
    );
    assert_eq!(proxy.join().expect("SOCKS4 mock"), Some((4, 3)));
}
