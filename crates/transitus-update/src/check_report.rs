//! What `transitus --check-for-updates [--json]` reports: one check, classified into a
//! fixed status, a stable exit code and one output line.
//!
//! The command ships in every build. It only checks: it never downloads or installs, writes no
//! [`crate::UpdateState`] and opens no store. A check runs with the release source and keys the
//! build selects ([`UpdateChecker::new`]), so a release build only ever asks the official server.
//!
//! The output carries version strings and fixed words only - never URLs, proxy details or error
//! text (those go to stderr as diagnostics).
//!
//! | Exit | Status       | Meaning                                                        |
//! |------|--------------|----------------------------------------------------------------|
//! | 0    | `up_to_date` | Nothing newer (or the latest release is not a stable one)       |
//! | 10   | `available`  | A newer stable release with a valid signature exists           |
//! | 11   | `disabled`   | The admin policy turned updates off; no request was made       |
//! | 12   | `failed`     | The check failed (network, proxy, server, signature, manifest) |
//!
//! The app adds 2 (usage error) and 1 (internal error: paths, settings).

use semver::Version;
use serde::Serialize;

use crate::check::{UpdateCheckResult, UpdateChecker};
use crate::install::{InstallKind, MsiScope};
use crate::state::CheckErrorClass;

/// The outcome classes of the command, in the order of the exit-code table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckStatus {
    UpToDate,
    Available,
    Disabled,
    Failed,
}

impl CheckStatus {
    /// The stable exit code (module docs).
    pub const fn exit_code(self) -> u8 {
        match self {
            Self::UpToDate => 0,
            Self::Available => 10,
            Self::Disabled => 11,
            Self::Failed => 12,
        }
    }

    /// The stable word of the JSON `status` field.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UpToDate => "up_to_date",
            Self::Available => "available",
            Self::Disabled => "disabled",
            Self::Failed => "failed",
        }
    }
}

/// One check as the command reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckReport {
    pub status: CheckStatus,
    pub current_version: Version,
    /// The newest release the server named; `None` when the check did not get that far, or
    /// the latest release is not a stable one.
    pub latest_version: Option<Version>,
    pub install_kind: InstallKind,
    pub error_class: Option<CheckErrorClass>,
    /// Why the check failed, for stderr only (never stdout: it may name hosts).
    pub detail: Option<String>,
}

/// The JSON line, field order as documented.
#[derive(Serialize)]
struct JsonLine<'a> {
    status: &'static str,
    current_version: String,
    latest_version: Option<String>,
    install_kind: &'static str,
    error_class: Option<&'a str>,
}

impl CheckReport {
    /// Runs one check with `checker` (blocking). A checker whose settings are disabled by policy
    /// makes no request and reports [`CheckStatus::Disabled`].
    pub fn run(checker: &UpdateChecker, install_kind: InstallKind) -> Self {
        let result = checker.check_now();
        Self::from_result(checker.current_version().clone(), &result, install_kind)
    }

    /// The report when the policy turned updates off and no checker was even built.
    pub fn disabled(current_version: Version, install_kind: InstallKind) -> Self {
        Self::from_result(current_version, &UpdateCheckResult::Disabled, install_kind)
    }

    pub fn from_result(
        current_version: Version,
        result: &UpdateCheckResult,
        install_kind: InstallKind,
    ) -> Self {
        let (status, latest_version, error_class, detail) = match result {
            UpdateCheckResult::UpToDate { latest, .. } => {
                (CheckStatus::UpToDate, Some(latest.clone()), None, None)
            }
            UpdateCheckResult::NoRelease => (CheckStatus::UpToDate, None, None, None),
            UpdateCheckResult::Available(update) => (
                CheckStatus::Available,
                Some(update.version.clone()),
                None,
                None,
            ),
            UpdateCheckResult::Disabled => (CheckStatus::Disabled, None, None, None),
            UpdateCheckResult::Error(error) => (
                CheckStatus::Failed,
                None,
                Some(CheckErrorClass::of(error)),
                Some(error.to_string()),
            ),
        };
        Self {
            status,
            current_version,
            latest_version,
            install_kind,
            error_class,
            detail,
        }
    }

    pub fn exit_code(&self) -> u8 {
        self.status.exit_code()
    }

    /// The stable word of this report's install type ([`Self::kind_word`]).
    pub fn install_kind_word(&self) -> &'static str {
        Self::kind_word(&self.install_kind)
    }

    /// The stable word of an install type: `msi_per_user`, `msi_per_machine`, `portable` (zip
    /// and tarball), `appimage`, `deb`, `flatpak` or `unknown`.
    pub fn kind_word(kind: &InstallKind) -> &'static str {
        match kind {
            InstallKind::Msi {
                scope: MsiScope::PerUser,
            } => "msi_per_user",
            InstallKind::Msi {
                scope: MsiScope::PerMachine,
            } => "msi_per_machine",
            InstallKind::PortableZip | InstallKind::PortableTarball => "portable",
            InstallKind::AppImage { .. } => "appimage",
            InstallKind::Deb => "deb",
            InstallKind::Flatpak => "flatpak",
            InstallKind::Unknown => "unknown",
        }
    }

    /// The default output: one line for people and simple scripts.
    pub fn text_line(&self) -> String {
        let current = &self.current_version;
        match self.status {
            CheckStatus::UpToDate => format!("transitus {current}: up to date"),
            CheckStatus::Available => format!(
                "transitus {current}: update available {} ({})",
                self.latest_version
                    .as_ref()
                    .map_or_else(|| "unknown".to_owned(), Version::to_string),
                self.install_kind_word()
            ),
            CheckStatus::Disabled => {
                format!("transitus {current}: updates are turned off by policy")
            }
            CheckStatus::Failed => format!(
                "transitus {current}: check failed ({})",
                self.error_class.map_or("unknown", CheckErrorClass::as_str)
            ),
        }
    }

    /// The `--json` output: exactly one JSON object on one line.
    pub fn json_line(&self) -> String {
        let line = JsonLine {
            status: self.status.as_str(),
            current_version: self.current_version.to_string(),
            latest_version: self.latest_version.as_ref().map(Version::to_string),
            install_kind: self.install_kind_word(),
            error_class: self.error_class.map(CheckErrorClass::as_str),
        };
        // The line holds only strings and options, which always serialize.
        serde_json::to_string(&line).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use serde_json::{Value, json};

    use super::*;
    use crate::check::{ReleaseSource, RetryPolicy, UpdateSettings};
    use crate::manifest::{MANIFEST_ASSET_NAME, SIGNATURE_ASSET_NAME};
    use crate::proxy::ProxyPlan;
    use crate::test_server::{MockResponse, MockServer, RecordedRequest};
    use crate::test_sign::TestKey;
    use crate::verify::TrustedKeys;

    const LATEST_PATH: &str = "/api/v4/projects/p/releases/permalink/latest";

    /// A release server for `version`, signing the manifest with `signer`.
    fn release_server(version: &'static str, signer: TestKey) -> MockServer {
        let manifest = json!({
            "schema_version": 1, "name": "transitus", "version": version,
            "tag": format!("v{version}"),
            "assets": [{"name": format!("transitus-{version}-linux-x86_64.tar.gz"),
                        "kind": "tarball", "os": "linux", "arch": "x86_64", "size": 10,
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

    fn checker(base_url: &str, enabled: bool) -> UpdateChecker {
        let settings = UpdateSettings {
            enabled,
            interval: Duration::from_secs(3600),
            proxy: ProxyPlan::default(),
            background_checks: false,
        };
        UpdateChecker::new(Version::new(1, 0, 0), settings)
            .with_source(ReleaseSource::insecure_for_tests(&format!(
                "{base_url}{LATEST_PATH}"
            )))
            .with_retry_policy(RetryPolicy {
                max_attempts: 1,
                base_delay: Duration::from_millis(1),
                max_delay: Duration::from_millis(1),
            })
            .with_trusted_keys(TrustedKeys::for_tests(
                &TestKey::new(1).public_key_file(),
                &TestKey::new(2).public_key_file(),
            ))
    }

    fn parsed(report: &CheckReport) -> Value {
        let line = report.json_line();
        assert!(!line.contains('\n'), "one line: {line}");
        serde_json::from_str(&line).expect("valid JSON")
    }

    #[test]
    fn an_up_to_date_install_exits_0() {
        let server = release_server("1.0.0", TestKey::new(1));

        let report = CheckReport::run(&checker(&server.base_url(), true), InstallKind::Deb);

        assert_eq!(report.status, CheckStatus::UpToDate);
        assert_eq!(report.exit_code(), 0);
        assert_eq!(report.text_line(), "transitus 1.0.0: up to date");
        assert_eq!(
            parsed(&report),
            json!({"status": "up_to_date", "current_version": "1.0.0",
                   "latest_version": "1.0.0", "install_kind": "deb", "error_class": null})
        );
    }

    #[test]
    fn a_newer_signed_release_exits_10_with_the_version_and_install_kind() {
        let server = release_server("1.2.3", TestKey::new(1));

        let report = CheckReport::run(
            &checker(&server.base_url(), true),
            InstallKind::Msi {
                scope: MsiScope::PerUser,
            },
        );

        assert_eq!(report.status, CheckStatus::Available);
        assert_eq!(report.exit_code(), 10);
        assert_eq!(
            report.text_line(),
            "transitus 1.0.0: update available 1.2.3 (msi_per_user)"
        );
        assert_eq!(
            parsed(&report),
            json!({"status": "available", "current_version": "1.0.0",
                   "latest_version": "1.2.3", "install_kind": "msi_per_user",
                   "error_class": null})
        );
        // Check only: the release JSON, the manifest and its signature - no package download.
        let targets: Vec<_> = server.requests().into_iter().map(|r| r.target).collect();
        assert_eq!(targets.len(), 3, "{targets:?}");
        assert!(
            targets.iter().all(|t| !t.ends_with(".tar.gz")),
            "{targets:?}"
        );
    }

    #[test]
    fn a_bad_signature_is_a_failed_check_exiting_12() {
        let server = release_server("1.2.3", TestKey::new(3));

        let report = CheckReport::run(&checker(&server.base_url(), true), InstallKind::Unknown);

        assert_eq!(report.status, CheckStatus::Failed);
        assert_eq!(report.exit_code(), 12);
        assert_eq!(report.error_class, Some(CheckErrorClass::Untrusted));
        assert_eq!(
            report.text_line(),
            "transitus 1.0.0: check failed (untrusted)"
        );
        assert_eq!(
            parsed(&report),
            json!({"status": "failed", "current_version": "1.0.0", "latest_version": null,
                   "install_kind": "unknown", "error_class": "untrusted"})
        );
    }

    #[test]
    fn an_unreachable_server_is_a_failed_check_exiting_12() {
        let server = release_server("1.2.3", TestKey::new(1));
        let base_url = server.base_url();
        drop(server);

        let report = CheckReport::run(&checker(&base_url, true), InstallKind::PortableZip);

        assert_eq!(report.exit_code(), 12);
        assert_eq!(report.error_class, Some(CheckErrorClass::Network));
        assert_eq!(
            report.text_line(),
            "transitus 1.0.0: check failed (network)"
        );
        assert!(report.detail.is_some());
        let json = parsed(&report);
        assert_eq!(json["error_class"], "network");
        assert_eq!(json["install_kind"], "portable");
        // No raw error text on stdout.
        assert!(!report.json_line().contains(&base_url));
        assert!(!report.text_line().contains(&base_url));
    }

    #[test]
    fn a_404_from_both_sources_is_a_failed_check_exiting_12() {
        let missing = || MockServer::start(|_| MockResponse::status(404));
        let (github, gitlab) = (missing(), missing());
        let checker = checker(&github.base_url(), true).with_source(
            ReleaseSource::insecure_for_tests_with_fallback(
                &format!("{}/repos/x/releases/latest", github.base_url()),
                Some(&format!("{}{LATEST_PATH}", gitlab.base_url())),
            ),
        );

        let report = CheckReport::run(&checker, InstallKind::Deb);

        assert_eq!(gitlab.request_count(), 1);
        assert_eq!(report.exit_code(), 12);
        assert_eq!(report.error_class, Some(CheckErrorClass::Server));
        assert_eq!(report.text_line(), "transitus 1.0.0: check failed (server)");
    }

    #[test]
    fn disabled_by_policy_makes_no_request_and_exits_11() {
        let server = release_server("1.2.3", TestKey::new(1));

        let report = CheckReport::run(
            &checker(&server.base_url(), false),
            InstallKind::PortableTarball,
        );

        assert_eq!(server.request_count(), 0);
        assert_eq!(report.status, CheckStatus::Disabled);
        assert_eq!(report.exit_code(), 11);
        assert_eq!(
            report.text_line(),
            "transitus 1.0.0: updates are turned off by policy"
        );
        assert_eq!(
            parsed(&report),
            json!({"status": "disabled", "current_version": "1.0.0", "latest_version": null,
                   "install_kind": "portable", "error_class": null})
        );
        assert_eq!(
            CheckReport::disabled(Version::new(1, 0, 0), InstallKind::PortableTarball),
            report
        );
    }

    #[test]
    fn an_unpublished_latest_release_is_up_to_date_without_a_latest_version() {
        let report = CheckReport::from_result(
            Version::parse("0.0.0-dev").expect("version"),
            &UpdateCheckResult::NoRelease,
            InstallKind::AppImage {
                image: "/tmp/x.AppImage".into(),
            },
        );

        assert_eq!(report.exit_code(), 0);
        assert_eq!(
            parsed(&report),
            json!({"status": "up_to_date", "current_version": "0.0.0-dev",
                   "latest_version": null, "install_kind": "appimage", "error_class": null})
        );
    }

    #[test]
    fn exit_codes_and_words_are_stable() {
        let table = [
            (CheckStatus::UpToDate, 0, "up_to_date"),
            (CheckStatus::Available, 10, "available"),
            (CheckStatus::Disabled, 11, "disabled"),
            (CheckStatus::Failed, 12, "failed"),
        ];
        for (status, code, word) in table {
            assert_eq!(status.exit_code(), code);
            assert_eq!(status.as_str(), word);
        }
    }
}
