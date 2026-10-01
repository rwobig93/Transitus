use std::fmt;
use std::fs;
use std::io;
use std::path::Path;

use tracing::Level;
use tracing_appender::non_blocking::WorkerGuard;
use tracing_subscriber::Registry;
use tracing_subscriber::filter::{LevelFilter, Targets};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::reload;
use tracing_subscriber::util::{SubscriberInitExt, TryInitError};

/// Prefix shared by every rotated log file, so a caller (or [`init`] itself) can identify
/// this crate's log files in `log_dir` without needing to know `tracing-appender`'s internal
/// date-formatting scheme.
const LOG_FILE_PREFIX: &str = "transitus";

/// Targets whose debug and trace events print secrets or whole protocol messages. Each is capped
/// at INFO whatever the level, so none of it reaches the log (7-4, 2-5 redaction). A target is a
/// plain string prefix, so a crate root also covers its nested modules.
///
/// - `ironrdp_rdpdr`: the file data and paths of a redirected drive.
/// - `ironrdp_rdpsnd`: audio data.
/// - `sspi`: the CredSSP/NLA credential path (sspi 0.22.1). `#[instrument(ret)]` on
///   `write_password_credentials` (`credssp/ts_request/mod.rs:320`, debug) and
///   `write_smart_card_credentials` (`:256`, debug) logs the encoded TSCredentials, which hold
///   the password or smart card PIN in the clear; `write_ts_credentials` (`:293`, trace) does the
///   same; the smart card identity's `Debug` prints its private key PEM; and the Kerberos paths
///   trace session and sub-session keys and the plain authenticator.
/// - `ironrdp_session::x224`: logs the whole Save Session Info PDU, whose auto-reconnect cookie
///   (`random_bits`) is a session secret (`x224/mod.rs:155`, debug).
const CONTENT_LOGGING_TARGETS: &[&str] = &[
    "ironrdp_rdpdr",
    "ironrdp_rdpsnd",
    "sspi",
    "ironrdp_session::x224",
];

/// The filter that applies [`CONTENT_LOGGING_TARGETS`]; every other target passes.
fn content_guard() -> Targets {
    CONTENT_LOGGING_TARGETS.iter().fold(
        Targets::new().with_default(LevelFilter::TRACE),
        |targets, target| targets.with_target(*target, LevelFilter::INFO),
    )
}

/// Handle returned by [`init`] for runtime-adjustable log level control.
///
/// This is consumed later by the diagnostic log level setting in `UserSettings` (2-3); the
/// UI/setting wiring itself is out of scope here (phase 4) - this only exposes the
/// [`LogHandle::set_level`] hook.
pub struct LogHandle {
    reload: reload::Handle<LevelFilter, Registry>,
}

impl LogHandle {
    /// Changes the minimum level the subscriber emits, effective for subsequently recorded
    /// events.
    pub fn set_level(&self, level: Level) -> Result<(), InitError> {
        self.reload
            .modify(|filter| *filter = LevelFilter::from_level(level))
            .map_err(InitError::Reload)
    }
}

/// Errors from [`init`].
#[derive(Debug)]
pub enum InitError {
    /// The log directory could not be created.
    CreateLogDir(io::Error),
    /// The log directory or a log file's permissions could not be restricted.
    HardenPermissions(io::Error),
    /// A `tracing` subscriber was already installed as the global default.
    SetGlobalDefault(TryInitError),
    /// The level filter could not be reloaded.
    Reload(reload::Error),
}

impl fmt::Display for InitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CreateLogDir(err) => write!(f, "failed to create log directory: {err}"),
            Self::HardenPermissions(err) => {
                write!(
                    f,
                    "failed to restrict log file/directory permissions: {err}"
                )
            }
            Self::SetGlobalDefault(err) => write!(f, "failed to install log subscriber: {err}"),
            Self::Reload(err) => write!(f, "failed to reload log level filter: {err}"),
        }
    }
}

impl std::error::Error for InitError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::CreateLogDir(err) | Self::HardenPermissions(err) => Some(err),
            Self::SetGlobalDefault(err) => Some(err),
            Self::Reload(err) => Some(err),
        }
    }
}

/// Installs the global `tracing` subscriber with a daily-rotating file appender under
/// `log_dir` and an initial minimum level of `level`.
///
/// See the [module docs][crate::logging] for the rotation policy and the log directory/file
/// permission policy. `log_dir` must already be resolved by the caller (for example via
/// `AppPaths`); this function does not derive or create application-specific paths, only the
/// directory it is given.
///
/// Returns a [`WorkerGuard`] that must be kept alive for the lifetime of the process - the
/// non-blocking writer only flushes buffered log lines when this guard is dropped - and a
/// [`LogHandle`] for runtime level changes.
pub fn init(log_dir: &Path, level: Level) -> Result<(WorkerGuard, LogHandle), InitError> {
    let (subscriber, guard, handle) = build_subscriber(log_dir, level)?;
    subscriber.try_init().map_err(InitError::SetGlobalDefault)?;

    Ok((guard, handle))
}

/// Builds the same layered subscriber [`init`] installs as the process-global default, without
/// installing it anywhere.
///
/// Split out so callers that must not touch (or share) the global default - namely this
/// module's own tests, which would otherwise conflict with each other and with any other test
/// in the process under a single-process test runner - can instead scope the returned
/// subscriber to the current thread via `tracing::subscriber::set_default`/`with_default`.
/// [`init`] itself calls this and then installs the result as the global default; the panics on
/// double-installation it guards against are unchanged for callers.
fn build_subscriber(
    log_dir: &Path,
    level: Level,
) -> Result<
    (
        impl tracing::Subscriber + Send + Sync + 'static,
        WorkerGuard,
        LogHandle,
    ),
    InitError,
> {
    fs::create_dir_all(log_dir).map_err(InitError::CreateLogDir)?;
    harden_dir_permissions(log_dir).map_err(InitError::HardenPermissions)?;

    // `tracing_appender::rolling::daily` opens (creating if necessary) the current period's
    // log file synchronously before returning, so it is safe to harden permissions on it
    // immediately below rather than racing a lazily-created file.
    let appender = tracing_appender::rolling::daily(log_dir, LOG_FILE_PREFIX);
    harden_log_file_permissions(log_dir).map_err(InitError::HardenPermissions)?;

    let (non_blocking, guard) = tracing_appender::non_blocking(appender);

    let (filter, reload_handle) = reload::Layer::new(LevelFilter::from_level(level));
    let fmt_layer = tracing_subscriber::fmt::layer()
        .with_writer(non_blocking)
        .with_ansi(false);

    let subscriber = Registry::default()
        .with(filter)
        .with(content_guard())
        .with(fmt_layer);

    Ok((
        subscriber,
        guard,
        LogHandle {
            reload: reload_handle,
        },
    ))
}

#[cfg(unix)]
fn harden_dir_permissions(log_dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    fs::set_permissions(log_dir, fs::Permissions::from_mode(0o700))
}

#[cfg(not(unix))]
fn harden_dir_permissions(_log_dir: &Path) -> io::Result<()> {
    // Windows relies on the per-user profile ACL of the resolved directory; see the module
    // docs for the full rationale.
    Ok(())
}

#[cfg(unix)]
fn harden_log_file_permissions(log_dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    for entry in fs::read_dir(log_dir)? {
        let entry = entry?;
        let is_log_file = entry.file_type()?.is_file()
            && entry
                .file_name()
                .to_string_lossy()
                .starts_with(LOG_FILE_PREFIX);
        if is_log_file {
            fs::set_permissions(entry.path(), fs::Permissions::from_mode(0o600))?;
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn harden_log_file_permissions(_log_dir: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    fn unique_log_dir(case: &str) -> std::path::PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock before unix epoch")
            .as_nanos();
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "transitus-core-logging-test-{case}-{}-{nanos}-{n}",
            std::process::id()
        ))
    }

    fn read_log_contents(log_dir: &Path) -> String {
        for entry in fs::read_dir(log_dir).expect("log dir should exist") {
            let entry = entry.expect("readable dir entry");
            let name = entry.file_name().to_string_lossy().into_owned();
            if entry.file_type().expect("file type").is_file() && name.starts_with(LOG_FILE_PREFIX)
            {
                return fs::read_to_string(entry.path()).expect("log file should be valid utf8");
            }
        }
        panic!("no log file with prefix {LOG_FILE_PREFIX} found in {log_dir:?}");
    }

    #[test]
    fn init_writes_to_a_rotating_file_and_honors_runtime_level_changes() {
        let log_dir = unique_log_dir("level-reload");
        let (subscriber, guard, handle) =
            build_subscriber(&log_dir, Level::INFO).expect("build_subscriber should succeed");

        tracing::subscriber::with_default(subscriber, || {
            tracing::debug!("below-initial-level-should-be-filtered");
            tracing::info!("at-initial-level-should-appear");

            handle
                .set_level(Level::DEBUG)
                .expect("runtime level change should succeed");
            tracing::debug!("after-reload-should-appear");
        });

        drop(guard);

        let contents = read_log_contents(&log_dir);
        assert!(
            !contents.contains("below-initial-level-should-be-filtered"),
            "event below the initial level leaked into the log: {contents}"
        );
        assert!(
            contents.contains("at-initial-level-should-appear"),
            "event at the initial level is missing from the log: {contents}"
        );
        assert!(
            contents.contains("after-reload-should-appear"),
            "event below the reloaded level is missing from the log: {contents}"
        );

        let _ = fs::remove_dir_all(&log_dir);
    }

    /// 7-4: the RDP drive and audio channel crates print whole messages (file data, paths) at
    /// debug and trace; even at TRACE only their INFO and above reach the log.
    #[test]
    fn channel_content_targets_stay_capped_at_info_at_any_level() {
        let log_dir = unique_log_dir("content-guard");
        let (subscriber, guard, _handle) =
            build_subscriber(&log_dir, Level::TRACE).expect("build_subscriber should succeed");
        tracing::subscriber::with_default(subscriber, || {
            tracing::debug!(target: "ironrdp_rdpdr", "drive-write-data-probe");
            tracing::trace!(target: "ironrdp_rdpdr::pdu", "drive-read-data-probe");
            tracing::debug!(target: "ironrdp_rdpsnd::client", "audio-data-probe");
            tracing::info!(target: "ironrdp_rdpdr", "drive-info-probe");
            tracing::debug!(target: "ironrdp_session", "other-debug-probe");
        });
        drop(guard);

        let contents = read_log_contents(&log_dir);
        for leaked in [
            "drive-write-data-probe",
            "drive-read-data-probe",
            "audio-data-probe",
        ] {
            assert!(!contents.contains(leaked), "{leaked} reached the log");
        }
        assert!(contents.contains("drive-info-probe"));
        assert!(
            contents.contains("other-debug-probe"),
            "other crates keep TRACE"
        );
        let _ = fs::remove_dir_all(&log_dir);
    }

    /// The NLA credential path: sspi logs the encoded TSCredentials (password, smart card PIN) and
    /// Kerberos keys at debug and trace, and the session crate logs the auto-reconnect cookie.
    /// Each must stay at INFO and above at any level, nested modules included.
    #[test]
    fn credential_path_targets_stay_capped_at_info_at_any_level() {
        let log_dir = unique_log_dir("credential-guard");
        let (subscriber, guard, _handle) =
            build_subscriber(&log_dir, Level::TRACE).expect("build_subscriber should succeed");
        tracing::subscriber::with_default(subscriber, || {
            tracing::debug!(target: "sspi::credssp::ts_request", "nla-password-debug-probe");
            tracing::trace!(target: "sspi::credssp::ts_request", "nla-credentials-trace-probe");
            tracing::trace!(target: "sspi::kerberos::client::generators", "krb-key-trace-probe");
            tracing::debug!(target: "sspi", "sspi-root-debug-probe");
            tracing::debug!(target: "ironrdp_session::x224", "reconnect-cookie-debug-probe");
            tracing::info!(target: "sspi::credssp", "sspi-info-probe");
            tracing::info!(target: "ironrdp_session::x224", "session-info-probe");
            tracing::debug!(target: "ironrdp_session::fast_path", "session-graphics-debug-probe");
        });
        drop(guard);

        let contents = read_log_contents(&log_dir);
        for leaked in [
            "nla-password-debug-probe",
            "nla-credentials-trace-probe",
            "krb-key-trace-probe",
            "sspi-root-debug-probe",
            "reconnect-cookie-debug-probe",
        ] {
            assert!(!contents.contains(leaked), "{leaked} reached the log");
        }
        for kept in [
            "sspi-info-probe",
            "session-info-probe",
            "session-graphics-debug-probe",
        ] {
            assert!(contents.contains(kept), "{kept} is missing from the log");
        }
        let _ = fs::remove_dir_all(&log_dir);
    }

    #[cfg(unix)]
    #[test]
    fn init_restricts_log_directory_and_file_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let log_dir = unique_log_dir("permissions");
        let (subscriber, guard, _handle) =
            build_subscriber(&log_dir, Level::INFO).expect("build_subscriber should succeed");
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!("permission-probe");
        });
        drop(guard);

        let dir_mode = fs::metadata(&log_dir)
            .expect("log dir metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700, "log directory should be mode 0700");

        for entry in fs::read_dir(&log_dir).expect("log dir should exist") {
            let entry = entry.expect("readable dir entry");
            if entry.file_type().expect("file type").is_file() {
                let file_mode = entry
                    .metadata()
                    .expect("file metadata")
                    .permissions()
                    .mode()
                    & 0o777;
                assert_eq!(
                    file_mode,
                    0o600,
                    "log file {:?} should be mode 0600",
                    entry.path()
                );
            }
        }

        let _ = fs::remove_dir_all(&log_dir);
    }
}
