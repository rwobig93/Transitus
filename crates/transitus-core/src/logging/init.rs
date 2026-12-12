use std::fmt;
use std::fs;
use std::io;
use std::path::Path;

use tracing::Level;
use tracing_appender::non_blocking::WorkerGuard;
use tracing_subscriber::Layer as _;
use tracing_subscriber::Registry;
use tracing_subscriber::filter::{LevelFilter, Targets};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::reload;
use tracing_subscriber::util::{SubscriberInitExt, TryInitError};

use super::graphics::{GraphicsMonitor, GraphicsSignals};
use super::single_line::SingleLine;

/// Prefix shared by every rotated log file, so a caller (or [`init`] itself) can identify
/// this crate's log files in `log_dir` without needing to know `tracing-appender`'s internal
/// date-formatting scheme.
pub(crate) const LOG_FILE_PREFIX: &str = "transitus";

/// Extension of every rotated log file, without the dot. Files written before the extension was
/// added are named `transitus.YYYY-MM-DD`.
pub(crate) const LOG_FILE_EXTENSION: &str = "log";

/// Targets whose debug and trace events print secrets or whole protocol messages. Each is capped
/// at INFO whatever the level, so none of it reaches the log (the logging layer redaction). A target is a
/// plain string prefix, so a crate root also covers its nested modules.
///
/// - `ironrdp_rdpdr`: the file data and paths of a redirected drive.
/// - `ironrdp_rdpsnd`: audio data.
/// - `sspi`: the CredSSP/NLA credential path (sspi 0.23.0). `#[instrument(ret)]` on
///   `write_password_credentials` (`credssp/ts_request/mod.rs:320`, debug) and
///   `write_smart_card_credentials` (`:256`, debug) logs the encoded TSCredentials, which hold
///   the password or smart card PIN in the clear; `write_ts_credentials` (`:293`, trace) does the
///   same; the smart card identity's `Debug` prints its private key PEM; and the Kerberos paths
///   trace session and sub-session keys and the plain authenticator.
/// - `ironrdp_session::x224`: logs the whole Save Session Info PDU, whose auto-reconnect cookie
///   (`random_bits`) is a session secret (`x224/mod.rs:403`, debug).
/// - `tungstenite`, `tokio_tungstenite`: the RD Gateway WebSocket (`ironrdp-mstsgu` 0.1.0,
///   tungstenite 0.29.0) traces every frame with its payload in hex (`protocol/frame/mod.rs:228`,
///   `:257`, trace): the gateway's NTLM extended-auth tokens and the tunnelled RDP bytes.
/// - `ironrdp_dvc_com_plugin`: webauthn.dll as the WebAuthn channel plugin (0.3.0). Its debug and
///   trace lines carry channel names, ids, sizes and COM errors only, no request or answer bytes;
///   capped anyway because it bridges the WebAuthn channel's content.
///
/// [`SITE_LOGGING_TARGETS`] are capped at WARN for the same reason.
///
/// `ci/logging-audit.toml` records the audited crate versions and `cargo xtask lint` fails when
/// the lock differs, so re-audit this list on every sspi, IronRDP, picky or tungstenite upgrade.
const CONTENT_LOGGING_TARGETS: &[&str] = &[
    "ironrdp_rdpdr",
    "ironrdp_rdpsnd",
    "sspi",
    "ironrdp_session::x224",
    "tungstenite",
    "tokio_tungstenite",
    "ironrdp_dvc_com_plugin",
];

/// Targets whose INFO events name the website a WebAuthn ceremony signs in to, capped at WARN:
/// Transitus logs the rpId at DEBUG at most.
///
/// - `ironrdp_rdpewa_native`: the public webauthn.dll API backend (0.3.0) logs `rp_id` at INFO
///   before every MakeCredential and GetAssertion (`backend.rs:300`, `:364`); its WARN lines
///   carry static error texts and HRESULTs only.
const SITE_LOGGING_TARGETS: &[&str] = &["ironrdp_rdpewa_native"];

/// Graphics targets that flood the default INFO log, each capped at WARN so warnings and errors
/// still reach a bug report. The adapter, format and settings lines come from `iced_wgpu`, which
/// stays uncapped. Measured on the first window at INFO (DX12 host, debug build): the log held
/// 2092 lines, 1965 of them (127 remain with the cap) in 20 `wgpu_hal` INFO events, one HLSL
/// shader dump per pipeline stage.
///
/// - `wgpu_hal`: the shader dumps above and backend setup.
/// - `naga`: the shader translator whose output `wgpu_hal` dumps; no events measured on DX12.
/// - `wgpu_core`: device and adapter bookkeeping; no events measured on DX12.
const NOISY_TARGETS: &[&str] = &["wgpu_hal", "naga", "wgpu_core"];

/// The filter that applies [`CONTENT_LOGGING_TARGETS`] (INFO), [`SITE_LOGGING_TARGETS`] and
/// [`NOISY_TARGETS`] (WARN); every other target passes.
fn content_guard() -> Targets {
    let capped = CONTENT_LOGGING_TARGETS
        .iter()
        .map(|target| (*target, LevelFilter::INFO))
        .chain(
            SITE_LOGGING_TARGETS
                .iter()
                .chain(NOISY_TARGETS)
                .map(|target| (*target, LevelFilter::WARN)),
        );
    capped.fold(
        Targets::new().with_default(LevelFilter::TRACE),
        |targets, (target, level)| targets.with_target(target, level),
    )
}

/// Handle returned by [`init`] for runtime-adjustable log level control.
///
/// The Logging page of the settings screen changes the level through [`LogHandle::set_level`].
#[derive(Clone)]
pub struct LogHandle {
    reload: reload::Handle<LevelFilter, Registry>,
    graphics: GraphicsSignals,
}

impl LogHandle {
    /// Changes the minimum level the subscriber emits, effective for subsequently recorded
    /// events.
    pub fn set_level(&self, level: Level) -> Result<(), InitError> {
        self.reload
            .modify(|filter| *filter = LevelFilter::from_level(level))
            .map_err(InitError::Reload)
    }

    /// What the renderer's log lines say about the graphics device.
    pub fn graphics(&self) -> GraphicsSignals {
        self.graphics.clone()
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
    create_log_dir(log_dir).map_err(InitError::CreateLogDir)?;
    harden_dir_permissions(log_dir).map_err(InitError::HardenPermissions)?;

    // The appender opens (creating if necessary) the current day's log file synchronously
    // before returning, so it is safe to harden permissions on earlier files immediately below
    // rather than racing a lazily-created file.
    let appender = open_appender(log_dir).map_err(InitError::CreateLogDir)?;
    harden_log_file_permissions(log_dir).map_err(InitError::HardenPermissions)?;

    let (non_blocking, guard) = tracing_appender::non_blocking(appender);

    let (filter, reload_handle) = reload::Layer::new(LevelFilter::from_level(level));
    let graphics = GraphicsMonitor::new(non_blocking.clone());
    let fmt_layer = tracing_subscriber::fmt::layer()
        .event_format(SingleLine::new())
        .with_writer(non_blocking)
        .with_ansi(false)
        .with_filter(graphics.repeat_guard());

    let subscriber = Registry::default()
        .with(filter)
        .with(content_guard())
        .with(fmt_layer)
        .with(graphics.layer());

    Ok((
        subscriber,
        guard,
        LogHandle {
            reload: reload_handle,
            graphics: graphics.signals(),
        },
    ))
}

#[cfg(unix)]
fn open_appender(log_dir: &Path) -> io::Result<DailyFileWriter<SystemClock>> {
    DailyFileWriter::open(log_dir, SystemClock)
}

#[cfg(not(unix))]
fn open_appender(log_dir: &Path) -> io::Result<tracing_appender::rolling::RollingFileAppender> {
    tracing_appender::rolling::Builder::new()
        .rotation(tracing_appender::rolling::Rotation::DAILY)
        .filename_prefix(LOG_FILE_PREFIX)
        .filename_suffix(LOG_FILE_EXTENSION)
        .build(log_dir)
        .map_err(io::Error::other)
}

/// Seconds since the Unix epoch, injectable so rotation can be tested without waiting for
/// midnight.
#[cfg(unix)]
trait Clock {
    fn unix_seconds(&self) -> u64;
}

#[cfg(unix)]
struct SystemClock;

#[cfg(unix)]
impl Clock for SystemClock {
    fn unix_seconds(&self) -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs())
    }
}

/// A file writer that rotates daily on the UTC date and creates every file with mode `0600`, so
/// a file opened by a midnight rotation in a long-running process is as private as the first
/// one. Files are named `transitus.YYYY-MM-DD.log`, the scheme `tracing-appender` uses.
#[cfg(unix)]
struct DailyFileWriter<C: Clock> {
    dir: std::path::PathBuf,
    clock: C,
    day: u64,
    file: fs::File,
}

#[cfg(unix)]
impl<C: Clock> DailyFileWriter<C> {
    const SECONDS_PER_DAY: u64 = 86_400;

    fn open(dir: &Path, clock: C) -> io::Result<Self> {
        let day = clock.unix_seconds() / Self::SECONDS_PER_DAY;
        let file = Self::open_day(dir, day)?;
        Ok(Self {
            dir: dir.to_path_buf(),
            clock,
            day,
            file,
        })
    }

    fn open_day(dir: &Path, day: u64) -> io::Result<fs::File> {
        use std::os::unix::fs::OpenOptionsExt;

        fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(dir.join(format!(
                "{LOG_FILE_PREFIX}.{}.{LOG_FILE_EXTENSION}",
                Self::date_stamp(day)
            )))
    }

    /// `YYYY-MM-DD` for a day count since the Unix epoch (proleptic Gregorian calendar).
    fn date_stamp(day: u64) -> String {
        let shifted = day + 719_468;
        let era = shifted / 146_097;
        let day_of_era = shifted % 146_097;
        let year_of_era =
            (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
        let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
        let month_index = (5 * day_of_year + 2) / 153;
        let day_of_month = day_of_year - (153 * month_index + 2) / 5 + 1;
        let month = if month_index < 10 {
            month_index + 3
        } else {
            month_index - 9
        };
        let year = year_of_era + era * 400 + u64::from(month <= 2);
        format!("{year:04}-{month:02}-{day_of_month:02}")
    }

    fn rotate_if_due(&mut self) -> io::Result<()> {
        let day = self.clock.unix_seconds() / Self::SECONDS_PER_DAY;
        if day != self.day {
            self.file = Self::open_day(&self.dir, day)?;
            self.day = day;
        }
        Ok(())
    }
}

#[cfg(unix)]
impl<C: Clock> io::Write for DailyFileWriter<C> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.rotate_if_due()?;
        io::Write::write(&mut self.file, buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        io::Write::flush(&mut self.file)
    }
}

#[cfg(unix)]
fn harden_dir_permissions(log_dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    fs::set_permissions(log_dir, fs::Permissions::from_mode(0o700))
}

#[cfg(unix)]
fn create_log_dir(log_dir: &Path) -> io::Result<()> {
    fs::create_dir_all(log_dir)
}

#[cfg(not(unix))]
fn create_log_dir(log_dir: &Path) -> io::Result<()> {
    crate::storage::ensure_private_dir(log_dir)
}

#[cfg(not(unix))]
fn harden_dir_permissions(_log_dir: &Path) -> io::Result<()> {
    // An existing folder keeps its ACL on Windows; see the module docs.
    Ok(())
}

#[cfg(any(unix, windows))]
fn log_files(log_dir: &Path) -> io::Result<Vec<std::path::PathBuf>> {
    let mut files = Vec::new();
    for entry in fs::read_dir(log_dir)? {
        let entry = entry?;
        let is_log_file = entry.file_type()?.is_file()
            && entry
                .file_name()
                .to_string_lossy()
                .starts_with(LOG_FILE_PREFIX);
        if is_log_file {
            files.push(entry.path());
        }
    }
    Ok(files)
}

#[cfg(unix)]
fn harden_log_file_permissions(log_dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    for file in log_files(log_dir)? {
        fs::set_permissions(file, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

#[cfg(windows)]
fn harden_log_file_permissions(log_dir: &Path) -> io::Result<()> {
    let owner_only = crate::storage::windows_acl::ProtectedDescriptor::current_user_and_system()?;
    for file in log_files(log_dir)? {
        owner_only.apply(&file)?;
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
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

    /// The RDP drive and audio channel crates print whole messages (file data, paths) at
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
            tracing::trace!(target: "tungstenite::protocol::frame", "gateway-frame-trace-probe");
            tracing::trace!(target: "tokio_tungstenite", "gateway-stream-trace-probe");
            tracing::warn!(target: "ironrdp_mstsgu", "gateway-service-message-probe");
            tracing::debug!(target: "ironrdp_mstsgu::http_auth", "gateway-fallback-debug-probe");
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
            "gateway-frame-trace-probe",
            "gateway-stream-trace-probe",
        ] {
            assert!(!contents.contains(leaked), "{leaked} reached the log");
        }
        for kept in [
            "sspi-info-probe",
            "session-info-probe",
            "session-graphics-debug-probe",
            "gateway-service-message-probe",
            "gateway-fallback-debug-probe",
        ] {
            assert!(contents.contains(kept), "{kept} is missing from the log");
        }
        let _ = fs::remove_dir_all(&log_dir);
    }

    /// The graphics crates flood INFO with shader dumps; only their warnings and errors pass,
    /// while the app's own and `iced_wgpu`'s adapter lines are kept.
    #[test]
    fn graphics_noise_targets_are_capped_at_warn() {
        let log_dir = unique_log_dir("noise-guard");
        let (subscriber, guard, _handle) =
            build_subscriber(&log_dir, Level::INFO).expect("build_subscriber should succeed");
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(target: "naga", "naga-info-probe");
            tracing::info!(target: "wgpu_hal::dx12::device", "hal-shader-info-probe");
            tracing::info!(target: "wgpu_core::device", "core-info-probe");
            tracing::warn!(target: "wgpu_hal::vulkan::instance", "hal-warn-probe");
            tracing::info!(target: "iced_wgpu::window::compositor", "adapter-info-probe");
            tracing::info!(target: "transitus_app", "app-info-probe");
        });
        drop(guard);

        let contents = read_log_contents(&log_dir);
        for dropped in [
            "naga-info-probe",
            "hal-shader-info-probe",
            "core-info-probe",
        ] {
            assert!(!contents.contains(dropped), "{dropped} reached the log");
        }
        for kept in ["hal-warn-probe", "adapter-info-probe", "app-info-probe"] {
            assert!(contents.contains(kept), "{kept} is missing from the log");
        }
        let _ = fs::remove_dir_all(&log_dir);
    }

    #[derive(Debug)]
    #[allow(dead_code)]
    struct Pretty {
        name: &'static str,
        ids: [u8; 2],
    }

    /// A pretty `{:#?}` message at DEBUG, from `tracing` and from the `log` crate, is one file
    /// line each, whatever the level.
    #[test]
    fn multi_line_messages_are_written_as_single_lines() {
        let log_dir = unique_log_dir("single-line");
        let (subscriber, guard, _handle) =
            build_subscriber(&log_dir, Level::TRACE).expect("build_subscriber should succeed");
        let value = Pretty {
            name: "pretty-probe",
            ids: [1, 2],
        };
        tracing::subscriber::with_default(subscriber, || {
            tracing::debug!("native {value:#?}");
            let message = format!("bridged {value:#?}");
            let args = format_args!("{message}");
            let record = tracing_log::log::Record::builder()
                .args(args)
                .level(tracing_log::log::Level::Debug)
                .target("iced_wgpu::probe")
                .build();
            tracing_log::format_trace(&record).expect("bridge the log record");
            tracing::info!("after-probe");
        });
        drop(guard);

        let contents = read_log_contents(&log_dir);
        let lines: Vec<&str> = contents.lines().collect();
        assert_eq!(lines.len(), 3, "{contents}");
        assert!(lines[0].contains("native Pretty { name: \"pretty-probe\", ids: [ 1, 2, ], }"));
        assert!(lines[1].contains("bridged Pretty { name: \"pretty-probe\", ids: [ 1, 2, ], }"));
        assert!(lines[1].contains("iced_wgpu::probe"));
        assert!(lines[2].contains("after-probe"));
        let _ = fs::remove_dir_all(&log_dir);
    }

    /// The renderer's adapter line still reaches the graphics monitor through the single-line
    /// file layer.
    #[test]
    fn adapter_line_still_fills_the_graphics_signals() {
        let log_dir = unique_log_dir("single-line-adapter");
        let (subscriber, guard, handle) =
            build_subscriber(&log_dir, Level::INFO).expect("build_subscriber should succeed");
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(
                target: "iced_wgpu::window::compositor",
                "Selected: AdapterInfo {{\n    name: \"Probe GPU\",\n    vendor: 1,\n    device: 2,\n    device_type: DiscreteGpu,\n    driver: \"d\",\n    driver_info: \"1.0\",\n    backend: Vulkan,\n}}"
            );
        });
        drop(guard);

        let adapter = handle
            .graphics()
            .snapshot()
            .adapter
            .expect("adapter parsed");
        assert_eq!(adapter.name, "Probe GPU");
        assert_eq!(read_log_contents(&log_dir).lines().count(), 1);
        let _ = fs::remove_dir_all(&log_dir);
    }

    /// The public WebAuthn API backend names the website at INFO; at any level only its warnings
    /// pass. The channel plugin's debug lines stay below the log too.
    #[test]
    fn webauthn_backend_targets_keep_the_site_out_of_the_log() {
        let log_dir = unique_log_dir("webauthn-guard");
        let (subscriber, guard, _handle) =
            build_subscriber(&log_dir, Level::TRACE).expect("build_subscriber should succeed");
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(target: "ironrdp_rdpewa_native", "rpid-info-probe");
            tracing::debug!(target: "ironrdp_rdpewa_native::backend", "native-debug-probe");
            tracing::warn!(target: "ironrdp_rdpewa_native::backend", "native-warn-probe");
            tracing::debug!(target: "ironrdp_dvc_com_plugin::worker", "plugin-debug-probe");
            tracing::info!(target: "ironrdp_dvc_com_plugin", "plugin-info-probe");
        });
        drop(guard);

        let contents = read_log_contents(&log_dir);
        for dropped in [
            "rpid-info-probe",
            "native-debug-probe",
            "plugin-debug-probe",
        ] {
            assert!(!contents.contains(dropped), "{dropped} reached the log");
        }
        for kept in ["native-warn-probe", "plugin-info-probe"] {
            assert!(contents.contains(kept), "{kept} is missing from the log");
        }
        let _ = fs::remove_dir_all(&log_dir);
    }

    #[cfg(unix)]
    struct TestClock(std::sync::Arc<AtomicU64>);

    #[cfg(unix)]
    impl Clock for TestClock {
        fn unix_seconds(&self) -> u64 {
            self.0.load(Ordering::Relaxed)
        }
    }

    #[cfg(unix)]
    #[test]
    fn daily_writer_creates_the_next_days_file_with_mode_0600() {
        use std::io::Write;
        use std::os::unix::fs::PermissionsExt;
        use std::sync::Arc;

        let log_dir = unique_log_dir("rotation");
        fs::create_dir_all(&log_dir).expect("log dir");
        // 2024-02-29 23:59:59 UTC, one second before a midnight rotation.
        let now = Arc::new(AtomicU64::new(19_782 * 86_400 + 86_399));
        let mut writer =
            DailyFileWriter::open(&log_dir, TestClock(Arc::clone(&now))).expect("open writer");
        writer.write_all(b"before-midnight\n").expect("first write");

        now.store(19_783 * 86_400, Ordering::Relaxed);
        writer.write_all(b"after-midnight\n").expect("second write");
        writer.flush().expect("flush");

        let day_one = log_dir.join("transitus.2024-02-29.log");
        let day_two = log_dir.join("transitus.2024-03-01.log");
        assert_eq!(
            fs::read_to_string(&day_one).expect("first file"),
            "before-midnight\n"
        );
        assert_eq!(
            fs::read_to_string(&day_two).expect("second file"),
            "after-midnight\n"
        );
        for file in [&day_one, &day_two] {
            let mode = fs::metadata(file).expect("metadata").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{file:?} should be mode 0600");
        }
        let _ = fs::remove_dir_all(&log_dir);
    }

    #[cfg(unix)]
    #[test]
    fn daily_writer_date_stamps_follow_the_gregorian_calendar() {
        for (day, expected) in [
            (0, "1970-01-01"),
            (11_017, "2000-03-01"),
            (19_782, "2024-02-29"),
            (19_783, "2024-03-01"),
            (19_723 + 365, "2024-12-31"),
        ] {
            assert_eq!(DailyFileWriter::<TestClock>::date_stamp(day), expected);
        }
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

    #[cfg(windows)]
    #[test]
    fn init_creates_an_owner_only_log_directory_and_restricts_every_log_file() {
        use crate::storage::windows_acl::{ObjectAccess, ProtectedDescriptor, current_user_sid};

        let me = current_user_sid().expect("sid");
        let owner_only = |path: &Path| {
            let access = ObjectAccess::read(path).expect("read");
            access.is_protected() && !access.writable_by_others(&me)
        };

        let new_dir = unique_log_dir("new-acl");
        let (_subscriber, guard, _handle) =
            build_subscriber(&new_dir, Level::INFO).expect("build_subscriber should succeed");
        drop(guard);
        assert!(owner_only(&new_dir), "a new log directory is owner-only");
        let dotted_extension = format!(".{LOG_FILE_EXTENSION}");
        assert!(
            log_files(&new_dir)
                .expect("log files")
                .iter()
                .all(|file| file.to_string_lossy().ends_with(&dotted_extension)),
            "new log files carry the extension"
        );

        // An existing folder that Authenticated Users can modify keeps its ACL, but the log
        // files in it, old and new, are restricted.
        let shared = tempfile::tempdir().expect("tempdir");
        ProtectedDescriptor::from_sddl(&format!("D:P(A;OICI;FA;;;{me})(A;OICI;0x1301bf;;;AU)"))
            .expect("descriptor")
            .apply(shared.path())
            .expect("apply");
        // A file from before the extension was added still matches.
        let old = shared.path().join(format!("{LOG_FILE_PREFIX}.2020-01-01"));
        fs::write(&old, "old").expect("old log");
        assert!(!owner_only(&old));

        let (_subscriber, guard, _handle) =
            build_subscriber(shared.path(), Level::INFO).expect("build_subscriber should succeed");
        drop(guard);

        let files = log_files(shared.path()).expect("log files");
        assert!(files.len() >= 2, "{files:?}");
        for file in files {
            assert!(owner_only(&file), "{}", file.display());
        }
        assert!(!owner_only(shared.path()));

        let _ = fs::remove_dir_all(&new_dir);
    }
}
