use std::sync::Arc;

use serde_json::{Value, json};
use transitus_core::settings::{
    AdminPolicy, ProxyConfig, ProxyKind, ProxyMode, UserSettings, resolve_settings,
};

use super::*;
use crate::test_server::{MockResponse, MockServer, RecordedRequest};

const LATEST_PATH: &str = "/api/v4/projects/p/releases/permalink/latest";
const SHA: &str = "a948904f2f0f479b8f8197694b30184b0d2ed1c1cd2a1ec0fb85d299a192a447";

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
/// requesting host) plus the manifest and signature downloads.
#[derive(Clone)]
struct FakeRelease {
    tag: String,
    manifest: Value,
    with_signature: bool,
    link_host: Option<String>,
}

impl FakeRelease {
    fn new(version: &str) -> Self {
        Self {
            tag: format!("v{version}"),
            manifest: manifest_json(version),
            with_signature: true,
            link_host: None,
        }
    }

    fn release_json(&self, host: &str) -> Value {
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
fn a_newer_release_fetches_the_manifest_and_reports_an_unverified_update() {
    let server = release_server(FakeRelease::new("1.2.3"));

    let result = checker(&server, "1.0.0").check_now();

    let UpdateCheckResult::Available(update) = result else {
        panic!("expected an available update, got {result:?}");
    };
    assert_eq!(update.version, version("1.2.3"));
    assert_eq!(update.tag, "v1.2.3");
    assert_eq!(update.manifest.version, version("1.2.3"));
    assert_eq!(
        update.manifest_bytes,
        manifest_json("1.2.3").to_string().into_bytes()
    );
    assert_eq!(update.manifest_url.path(), "/dl/release-manifest.json");
    assert_eq!(
        update.signature_url.path(),
        "/dl/release-manifest.json.minisig"
    );

    let requests = server.requests();
    assert_eq!(
        requests.len(),
        2,
        "release lookup then manifest only: {requests:?}"
    );
    assert_eq!(requests[0].target, LATEST_PATH);
    assert_eq!(requests[1].target, "/dl/release-manifest.json");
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
    let server = MockServer::start(|_| MockResponse {
        status: 200,
        headers: Vec::new(),
        body: vec![b' '; MAX_RELEASE_JSON_BYTES + 1],
    });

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
