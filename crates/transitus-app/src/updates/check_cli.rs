//! `transitus --check-for-updates [--json]` (15-9): one update check for admins and scripts, in
//! every build. It runs before the GUI and before the data directories are prepared, like
//! `--run-script`.
//!
//! It only checks: no download, no install, no update state written, no window, no sessions and
//! no store lock, so it is safe while the GUI runs. It resolves the settings as the GUI does
//! (admin policy over the user settings, proxy included) and checks with the release source and
//! keys the build selects - a release build only ever asks the official server. When the policy
//! turns updates off (`updates_enabled = false`) no checker is even built: no request, exit 11.
//! The user switch for background checks does not apply (a manual check is not a background
//! check). A manifest whose signature does not verify is a failed check.
//!
//! Output: exactly one line on stdout ([`CheckReport::text_line`], or [`CheckReport::json_line`]
//! with `--json`); diagnostics go to stderr. Exit codes (stable, also in
//! `docs/admin/update-check-policy.md`; they are not the `transitus-cli` codes):
//!
//! | Exit | Meaning                                                     |
//! |------|-------------------------------------------------------------|
//! | 0    | up to date (or nothing published yet)                       |
//! | 10   | update available                                            |
//! | 11   | updates are turned off by policy (no request made)          |
//! | 12   | check failed (network, proxy, server, signature, manifest)  |
//! | 2    | usage error                                                 |
//! | 1    | internal error (paths, settings)                            |
//!
//! Windows: `transitus.exe` is a GUI-subsystem program, so no console window opens when it is
//! started from Explorer. For this flag it attaches to the console of the program that started
//! it (`console.rs`), and redirected output (`> file`, a pipe) is untouched, the same as for
//! `--run-script`. cmd.exe and PowerShell do not wait for a GUI program, so a script that needs
//! the exit code waits explicitly (see `docs/admin/update-check-policy.md`).

use std::ffi::OsString;
use std::io::{self, Write};
use std::process::ExitCode;

use semver::Version;
use transitus_core::paths::AppPaths;
use transitus_core::settings::{
    self, AdminPolicy, EffectiveSettings, LockedFields, UserSettings, resolve_settings,
};
use transitus_update::install::{InstallKind, InstallTarget, SystemPlatform};
use transitus_update::{CheckReport, UpdateChecker, UpdateSettings};

/// The flag that selects the command; it must be the first argument.
pub const FLAG: &str = "--check-for-updates";
const JSON_FLAG: &str = "--json";
const USAGE: &str = "usage: transitus --check-for-updates [--json]";
/// Paths or settings could not be read.
pub const EXIT_INTERNAL: u8 = 1;
/// Unknown or repeated arguments.
pub const EXIT_USAGE: u8 = 2;

/// Runs the check and returns the exit code when the command line asks for it; `None` starts the
/// GUI as usual.
pub fn requested() -> Option<ExitCode> {
    let args = args_after(std::env::args_os(), FLAG)?;
    let code = CheckCommand::run_cli(
        &args,
        &SystemCheck,
        &mut io::stdout().lock(),
        &mut io::stderr().lock(),
    );
    Some(ExitCode::from(code))
}

/// The arguments after `flag`, when it is the first argument.
pub(super) fn args_after(
    args: impl IntoIterator<Item = OsString>,
    flag: &str,
) -> Option<Vec<OsString>> {
    let mut args = args.into_iter().skip(1);
    (args.next()? == flag).then(|| args.collect())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OutputFormat {
    Text,
    Json,
}

/// A parsed `--check-for-updates` command line.
#[derive(Debug, PartialEq, Eq)]
pub struct CheckCommand {
    format: OutputFormat,
}

impl CheckCommand {
    /// Only `--json`, at most once.
    fn parse(args: &[OsString]) -> Result<Self, String> {
        let mut format = OutputFormat::Text;
        for arg in args {
            match arg.to_str() {
                Some(JSON_FLAG) if format == OutputFormat::Text => format = OutputFormat::Json,
                Some(JSON_FLAG) => return Err(format!("`{JSON_FLAG}` is given twice")),
                Some(other) => return Err(format!("unknown argument `{other}`")),
                None => return Err("an argument is not valid text".to_owned()),
            }
        }
        Ok(Self { format })
    }

    /// Parses `args`, runs the check and writes the result; returns the exit code.
    fn run_cli(
        args: &[OsString],
        host: &dyn CheckHost,
        out: &mut dyn Write,
        err: &mut dyn Write,
    ) -> u8 {
        match Self::parse(args) {
            Ok(command) => command.run(host, out, err),
            Err(message) => {
                let _ = writeln!(err, "transitus: {message}\n{USAGE}");
                EXIT_USAGE
            }
        }
    }

    fn run(&self, host: &dyn CheckHost, out: &mut dyn Write, err: &mut dyn Write) -> u8 {
        let current = host.current_version();
        let settings = match host.settings() {
            Ok(settings) => settings,
            Err(message) => {
                let _ = writeln!(err, "transitus: cannot read the settings: {message}");
                return EXIT_INTERNAL;
            }
        };
        let kind = host.install_kind();
        // Policy first: with updates turned off nothing that could make a request is built.
        let report = if settings.enabled {
            host.check(current, settings, kind)
        } else {
            CheckReport::disabled(current, kind)
        };
        if let Some(detail) = &report.detail {
            let _ = writeln!(err, "transitus: the update check failed: {detail}");
        }
        let line = match self.format {
            OutputFormat::Text => report.text_line(),
            OutputFormat::Json => report.json_line(),
        };
        if writeln!(out, "{line}").and_then(|()| out.flush()).is_err() {
            return EXIT_INTERNAL;
        }
        report.exit_code()
    }
}

/// What the command needs from the machine; the tests use a fake.
trait CheckHost {
    fn current_version(&self) -> Version;
    fn settings(&self) -> Result<UpdateSettings, String>;
    fn install_kind(&self) -> InstallKind;
    /// One check; only called when the policy allows updates.
    fn check(&self, current: Version, settings: UpdateSettings, kind: InstallKind) -> CheckReport;
}

/// The real machine: this build's version, settings and install, and the engine's checker.
struct SystemCheck;

impl CheckHost for SystemCheck {
    fn current_version(&self) -> Version {
        transitus_core::build_info::release_version()
    }

    fn settings(&self) -> Result<UpdateSettings, String> {
        let paths = AppPaths::resolve().map_err(|err| err.to_string())?;
        Ok(ResolvedSettings::load(&paths)?.update_settings())
    }

    fn install_kind(&self) -> InstallKind {
        InstallTarget::detect(&SystemPlatform).kind().clone()
    }

    fn check(&self, current: Version, settings: UpdateSettings, kind: InstallKind) -> CheckReport {
        CheckReport::run(&UpdateChecker::new(current, settings), kind)
    }
}

/// The settings the GUI would run with (admin policy over the user settings), read without a
/// store lock. With no settings directory yet nothing is created: the policy over the defaults.
pub struct ResolvedSettings {
    pub effective: EffectiveSettings,
    pub locked: LockedFields,
}

impl ResolvedSettings {
    pub fn load(paths: &AppPaths) -> Result<Self, String> {
        let (effective, locked) = if paths.config_dir().is_dir() {
            let (effective, locked, _issues) =
                settings::load_effective(paths.config_dir()).map_err(|err| err.to_string())?;
            (effective, locked)
        } else {
            let (policy, _issues) = AdminPolicy::load();
            resolve_settings(&policy, None, &UserSettings::default())
        };
        Ok(Self { effective, locked })
    }

    /// What the update service would be given (policy switch, interval, proxy).
    pub fn update_settings(&self) -> UpdateSettings {
        UpdateSettings::from_effective(&self.effective, &self.locked)
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::time::Duration;

    use serde_json::{Value, json};
    use transitus_update::{CheckStatus, ProxyPlan};

    use super::*;

    fn line(args: &[&str]) -> Vec<OsString> {
        args.iter().map(OsString::from).collect()
    }

    /// A machine whose policy and check outcome the test picks; counts checks.
    struct FakeHost {
        settings: Result<UpdateSettings, String>,
        outcome: Option<CheckReport>,
        checks: Cell<usize>,
    }

    impl FakeHost {
        fn with(enabled: bool, outcome: Option<CheckReport>) -> Self {
            Self {
                settings: Ok(UpdateSettings {
                    enabled,
                    interval: Duration::from_secs(3600),
                    proxy: ProxyPlan::default(),
                    background_checks: false,
                }),
                outcome,
                checks: Cell::new(0),
            }
        }

        fn run(&self, args: &[&str]) -> (u8, String, String) {
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let code = CheckCommand::run_cli(&line(args), self, &mut out, &mut err);
            (
                code,
                String::from_utf8(out).expect("utf-8"),
                String::from_utf8(err).expect("utf-8"),
            )
        }
    }

    impl CheckHost for FakeHost {
        fn current_version(&self) -> Version {
            Version::new(1, 0, 0)
        }

        fn settings(&self) -> Result<UpdateSettings, String> {
            self.settings.clone()
        }

        fn install_kind(&self) -> InstallKind {
            InstallKind::PortableZip
        }

        fn check(&self, _: Version, _: UpdateSettings, _: InstallKind) -> CheckReport {
            self.checks.set(self.checks.get() + 1);
            self.outcome.clone().expect("this test expects no check")
        }
    }

    fn report(status: CheckStatus, latest: Option<&str>) -> CheckReport {
        CheckReport {
            status,
            current_version: Version::new(1, 0, 0),
            latest_version: latest.map(|v| Version::parse(v).expect("version")),
            install_kind: InstallKind::PortableZip,
            error_class: (status == CheckStatus::Failed)
                .then_some(transitus_update::CheckErrorClass::Network),
            detail: (status == CheckStatus::Failed)
                .then(|| "could not reach the update server: refused".to_owned()),
        }
    }

    fn json_of(stdout: &str) -> Value {
        let mut lines = stdout.lines();
        let first = lines.next().expect("one line");
        assert_eq!(lines.next(), None, "exactly one line: {stdout:?}");
        serde_json::from_str(first).expect("valid JSON")
    }

    #[test]
    fn only_a_leading_flag_selects_the_command() {
        assert_eq!(
            args_after(line(&["transitus", FLAG, "--json"]), FLAG),
            Some(line(&["--json"]))
        );
        assert_eq!(args_after(line(&["transitus"]), FLAG), None);
        assert_eq!(args_after(line(&["transitus", "--json", FLAG]), FLAG), None);
    }

    #[test]
    fn unknown_or_repeated_arguments_are_a_usage_error_exiting_2() {
        for args in [
            &["--verbose"][..],
            &["--json", "--json"],
            &["now"],
            &["--json", "--install"],
        ] {
            let host = FakeHost::with(true, None);
            let (code, out, err) = host.run(args);
            assert_eq!(code, EXIT_USAGE, "{args:?}");
            assert_eq!(out, "", "nothing on stdout for {args:?}");
            assert!(err.contains(USAGE), "{err}");
            assert_eq!(host.checks.get(), 0);
        }
    }

    #[test]
    fn policy_off_makes_no_check_and_exits_11() {
        let host = FakeHost::with(false, None);

        let (code, out, _) = host.run(&[]);
        assert_eq!(code, 11);
        assert_eq!(out, "transitus 1.0.0: updates are turned off by policy\n");

        let (code, out, _) = host.run(&["--json"]);
        assert_eq!(code, 11);
        assert_eq!(
            json_of(&out),
            json!({"status": "disabled", "current_version": "1.0.0", "latest_version": null,
                   "install_kind": "portable", "error_class": null})
        );
        assert_eq!(host.checks.get(), 0, "no checker was asked");
    }

    #[test]
    fn each_outcome_prints_one_line_and_its_exit_code() {
        let cases = [
            (
                report(CheckStatus::UpToDate, Some("1.0.0")),
                0,
                "transitus 1.0.0: up to date",
            ),
            (
                report(CheckStatus::Available, Some("1.1.0")),
                10,
                "transitus 1.0.0: update available 1.1.0 (portable)",
            ),
            (
                report(CheckStatus::Failed, None),
                12,
                "transitus 1.0.0: check failed (network)",
            ),
        ];
        for (outcome, code, text) in cases {
            let host = FakeHost::with(true, Some(outcome.clone()));

            let (got, out, err) = host.run(&[]);
            assert_eq!((got, out.trim_end()), (code, text));
            if code == 12 {
                assert!(err.contains("could not reach the update server"), "{err}");
                assert!(!out.contains("could not reach"), "no raw error on stdout");
            }

            let (got, out, _) = host.run(&["--json"]);
            assert_eq!(got, code);
            let json = json_of(&out);
            assert_eq!(json["status"], outcome.status.as_str());
            assert_eq!(json["current_version"], "1.0.0");
            // Exactly the documented fields, in the documented order.
            let fields = [
                "status",
                "current_version",
                "latest_version",
                "install_kind",
                "error_class",
            ];
            assert_eq!(json.as_object().map(|object| object.len()), Some(5));
            let positions: Vec<_> = fields
                .iter()
                .map(|field| out.find(&format!("\"{field}\":")).expect(field))
                .collect();
            assert!(positions.is_sorted(), "{out}");
            assert_eq!(host.checks.get(), 2);
        }
    }

    #[test]
    fn unreadable_settings_are_an_internal_error_exiting_1() {
        let host = FakeHost {
            settings: Err("settings.toml is not valid".to_owned()),
            outcome: None,
            checks: Cell::new(0),
        };

        let (code, out, err) = host.run(&["--json"]);

        assert_eq!(code, EXIT_INTERNAL);
        assert_eq!(out, "");
        assert!(err.contains("cannot read the settings"), "{err}");
        assert_eq!(host.checks.get(), 0);
    }

    #[test]
    fn settings_are_read_without_creating_the_settings_directory() {
        let exe_dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(exe_dir.path().join("portable"), b"").expect("marker");
        let paths = AppPaths::resolve_from(exe_dir.path()).expect("paths");

        let resolved = ResolvedSettings::load(&paths).expect("defaults");

        assert!(!paths.config_dir().exists(), "nothing was created");
        assert_eq!(
            resolved.update_settings().enabled,
            resolved.effective.updates_enabled
        );
    }
}
