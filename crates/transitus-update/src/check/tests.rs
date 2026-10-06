use std::sync::Arc;

use serde_json::{Value, json};
use transitus_core::settings::{
    AdminPolicy, ProxyConfig, ProxyKind, ProxyMode, UserSettings, resolve_settings,
};

use super::*;
use crate::manifest::MAX_RELEASE_NOTES_BYTES;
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
        json!({"tag_name": self.tag, "assets": {"count": links.len(), "links": links}})
    }

    fn respond(&self, request: &RecordedRequest) -> MockResponse {
        let host = request.header("host").unwrap_or("missing-host");
        match request.target.as_str() {
            t if t.ends_with("/permalink/latest") => MockResponse::json(&self.release_json(host)),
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
fn an_equal_or_lower_release_makes_no_manifest_request() {
    for (running, latest) in [("1.2.3", "1.2.3"), ("2.0.0", "1.2.3")] {
        let server = release_server(FakeRelease::new(latest));

        let result = checker(&server, running).check_now();

        assert_eq!(
            result,
            UpdateCheckResult::UpToDate {
                latest: version(latest)
            }
        );
        assert_eq!(server.request_count(), 1, "{running} vs {latest}");
    }
}

#[test]
fn a_pre_release_latest_is_up_to_date_and_makes_no_manifest_request() {
    let server = release_server(FakeRelease::new("2.0.0-rc.1"));

    let result = checker(&server, "1.0.0").check_now();

    assert!(
        matches!(result, UpdateCheckResult::UpToDate { .. }),
        "{result:?}"
    );
    assert_eq!(server.request_count(), 1);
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
fn no_published_release_is_its_own_non_error_state() {
    let not_found = MockServer::start(|_| MockResponse::status(404));
    assert_eq!(
        checker(&not_found, "1.0.0").check_now(),
        UpdateCheckResult::NoRelease
    );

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
        official.latest_release_url().host_str(),
        Some("gitlab.wobig.tech")
    );
    assert!(
        official
            .latest_release_url()
            .as_str()
            .ends_with("/projects/applications%2Ftransitus/releases/permalink/latest")
    );

    let https = "https://gitlab.wobig.tech/api/v4/projects/1/packages/generic/transitus/1.0.0/release-manifest.json";
    assert!(official.accept_asset_url(https).is_some());
    for rejected in [
        "http://gitlab.wobig.tech/x",
        "https://evil.example/x",
        "https://gitlab.wobig.tech.evil.example/x",
        "https://gitlab.wobig.tech:8443/x",
        "ftp://gitlab.wobig.tech/x",
        "not a url",
    ] {
        assert!(official.accept_asset_url(rejected).is_none(), "{rejected}");
    }

    // A plain-http endpoint is refused by the client itself, not just by the URL checks.
    let server = release_server(FakeRelease::new("1.2.3"));
    let http_source = ReleaseSource {
        latest_release_url: Url::parse(&format!("{}{LATEST_PATH}", server.base_url())).unwrap(),
        allow_http: false,
        direct: false,
    };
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
    assert_eq!(server.request_count(), 3);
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
    let dead = MockServer::start(|_| MockResponse::status(200));
    let base = dead.base_url();
    drop(dead);

    let result = checker_for(&base, "1.0.0", settings(ProxyPlan::default())).check_now();

    assert!(
        matches!(
            result,
            UpdateCheckResult::Error(UpdateCheckError::Network(_))
        ),
        "{result:?}"
    );
}
