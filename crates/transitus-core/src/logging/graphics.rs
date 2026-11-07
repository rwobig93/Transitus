//! Graphics failure diagnostics.
//!
//! When the graphics device is reset or removed (a driver update, a TDR) iced keeps asking for
//! frames that can never be presented and logs the same error for every attempt, thousands of
//! lines per second. This module keeps the log readable and turns that noise into one clear line
//! plus a signal the app can poll:
//!
//! - [`RepeatGuard`] is a per-layer filter for the log file: identical WARN and ERROR messages
//!   from the graphics crates pass three times, then are counted and summarised.
//! - [`GraphicsLayer`] reads the graphics crates' events (it sees every event, also those the
//!   guard hides), records the adapter and the present failures in [`GraphicsSignals`], and writes
//!   the repeat summaries and one `rendering stopped` line per incident.
//!
//! [`GraphicsMonitor`] creates the three parts around one shared state.

use std::collections::{HashMap, VecDeque};
use std::io::Write as _;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use tracing::field::{Field, Visit};
use tracing::{Event, Level, Metadata, Subscriber};
use tracing_log::NormalizeEvent;
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::fmt::format::Writer;
use tracing_subscriber::fmt::time::{FormatTime, SystemTime};
use tracing_subscriber::layer::{Context, Filter, Layer};

/// Target of the lines this module writes; it is not in [`GRAPHICS_TARGETS`], so they are never
/// filtered or inspected again.
pub const GRAPHICS_LOG_TARGET: &str = "transitus::graphics";

/// Targets read by [`GraphicsLayer`] and rate limited by [`RepeatGuard`]. A target is a plain
/// string prefix, so a crate root also covers its nested modules.
const GRAPHICS_TARGETS: &[&str] = &["iced_winit", "iced_wgpu", "wgpu_hal", "wgpu_core"];

/// `iced_wgpu` 0.14.0 `window/compositor.rs` logs `Selected: {:?}` of the `AdapterInfo` at INFO.
const ADAPTER_PREFIX: &str = "Selected:";

/// `iced_winit` 0.14.1 `lib.rs` logs `Error {error:?} when presenting surface.` at ERROR for the
/// surface errors it cannot repair (`Other`, `Timeout`) and retries every frame.
const PRESENT_FAILURE_PREFIX: &str = "Error ";
const PRESENT_FAILURE_SUFFIX: &str = " when presenting surface.";

/// `wgpu-hal` 27.0.4 `auxil/dxgi/result.rs` logs `<call> failed: <HRESULT>` at ERROR. The needles
/// are DXGI_ERROR_DEVICE_REMOVED, DEVICE_RESET, DEVICE_HUNG, and the text of a lost device.
/// Compared case-insensitively.
const DEVICE_LOST_NEEDLES: &[&str] = &["0x887a0005", "0x887a0007", "0x887a0006", "device lost"];

/// Identical messages that pass before the rest are counted instead.
const REPEATS_SHOWN: u32 = 3;
/// How often a running count is written while a message keeps repeating.
const REPEAT_SUMMARY_INTERVAL: Duration = Duration::from_secs(10);
/// Present failures within this span make an incident.
const INCIDENT_SPAN: Duration = Duration::from_secs(2);
const INCIDENT_FAILURES: usize = 3;
/// Failures remembered for the rolling count.
const FAILURE_WINDOW: Duration = Duration::from_secs(10);
/// A new incident can be reported after this long without failures.
const REARM_AFTER: Duration = Duration::from_secs(30);
/// Bound on remembered failure times and repeat entries under a flood.
const MAX_TRACKED_FAILURES: usize = 1024;
const MAX_REPEAT_TARGETS: usize = 64;

/// Source of the current time, injectable so tests do not wait.
pub type GraphicsClock = Arc<dyn Fn() -> Instant + Send + Sync>;

/// Receives the lines this module writes itself, complete with timestamp and newline.
pub type LineSink = Arc<dyn Fn(&str) + Send + Sync>;

/// The adapter the renderer selected, from the `Selected:` line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterSummary {
    pub name: String,
    pub backend: String,
    /// wgpu's device type as text: `Cpu` for a software adapter such as WARP or llvmpipe.
    pub device_type: String,
    pub driver: String,
    pub driver_info: String,
}

impl AdapterSummary {
    /// Whether the adapter is a software one.
    pub fn is_software(&self) -> bool {
        self.device_type == "Cpu"
    }

    /// Parses the debug text of a `wgpu::AdapterInfo`; falls back to the first 200 characters as
    /// the name when it has no `name` field.
    fn parse(text: &str) -> Self {
        let field = |key: &str| debug_field(text, key).unwrap_or_default();
        let name = field("name");
        Self {
            name: if name.is_empty() {
                text.chars().take(200).collect()
            } else {
                name
            },
            backend: field("backend"),
            device_type: field("device_type"),
            driver: field("driver"),
            driver_info: field("driver_info"),
        }
    }
}

/// The value of `key: value` in derived debug text (pretty or compact), unquoted.
fn debug_field(text: &str, key: &str) -> Option<String> {
    let needle = format!("{key}: ");
    let mut from = 0;
    while let Some(found) = text[from..].find(&needle) {
        let start = from + found;
        let value_start = start + needle.len();
        from = value_start;
        let boundary = text[..start]
            .chars()
            .next_back()
            .is_none_or(|before| !(before.is_alphanumeric() || before == '_'));
        if !boundary {
            continue;
        }
        let rest = &text[value_start..];
        if let Some(quoted) = rest.strip_prefix('"') {
            let mut value = String::new();
            let mut chars = quoted.chars();
            while let Some(ch) = chars.next() {
                match ch {
                    '\\' => value.extend(chars.next()),
                    '"' => break,
                    other => value.push(other),
                }
            }
            return Some(value);
        }
        let end = rest.find([',', '\n', '}']).unwrap_or(rest.len());
        return Some(rest[..end].trim().to_owned());
    }
    None
}

/// Plain data view of [`GraphicsSignals`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GraphicsSnapshot {
    pub adapter: Option<AdapterSummary>,
    /// Present failures since the last quiet period of 30 seconds.
    pub consecutive_present_failures: u32,
    /// Present failures in the last 10 seconds (saturates at 1024).
    pub present_failures_last_10s: u32,
    /// The surface error of the latest present failure, such as `Other` or `Timeout`.
    pub last_failure_kind: Option<String>,
    /// A graphics-driver log line named a removed, reset or hung device.
    pub device_lost_suspected: bool,
}

#[derive(Default)]
struct SignalState {
    adapter: Option<AdapterSummary>,
    consecutive: u32,
    failures: VecDeque<Instant>,
    last_failure: Option<Instant>,
    last_kind: Option<String>,
    device_lost: bool,
    armed: bool,
}

impl SignalState {
    fn prune(&mut self, now: Instant) {
        while self
            .failures
            .front()
            .is_some_and(|at| now.saturating_duration_since(*at) > FAILURE_WINDOW)
        {
            self.failures.pop_front();
        }
    }

    /// Starts a fresh incident when the previous failure is long past.
    fn rearm_if_quiet(&mut self, now: Instant) {
        let quiet = self
            .last_failure
            .is_none_or(|at| now.saturating_duration_since(at) > REARM_AFTER);
        if quiet {
            self.armed = true;
            self.consecutive = 0;
            self.device_lost = false;
        }
        self.last_failure = Some(now);
    }

    fn burst_in_span(&self, now: Instant) -> bool {
        self.failures
            .iter()
            .rev()
            .take_while(|at| now.saturating_duration_since(**at) <= INCIDENT_SPAN)
            .count()
            >= INCIDENT_FAILURES
    }

    /// The incident line, once per incident.
    fn take_incident(&mut self, now: Instant) -> Option<String> {
        if !self.armed || !(self.device_lost || self.burst_in_span(now)) {
            return None;
        }
        self.armed = false;
        let kind = self.last_kind.as_deref().unwrap_or("DeviceLost");
        let (name, backend, driver_info) =
            self.adapter
                .as_ref()
                .map_or(("unknown", "unknown", "unknown"), |adapter| {
                    (
                        adapter.name.as_str(),
                        adapter.backend.as_str(),
                        adapter.driver_info.as_str(),
                    )
                });
        Some(format!(
            "rendering stopped: {kind} x{count}; adapter {name} ({backend}, driver {driver_info}); \
             the graphics device was probably reset or removed",
            count = self.consecutive.max(1)
        ))
    }
}

struct RepeatEntry {
    message: String,
    shown: u32,
    hidden: u32,
    last_summary: Instant,
}

struct PendingSummary {
    target: String,
    hidden: u32,
    level: Level,
}

#[derive(Default)]
struct RepeatState {
    entries: HashMap<String, RepeatEntry>,
    pending: Vec<PendingSummary>,
}

struct Shared {
    clock: GraphicsClock,
    version: AtomicU64,
    state: Mutex<SignalState>,
    repeats: Mutex<RepeatState>,
    has_pending: AtomicBool,
    /// Writes a finished log line to the log file.
    sink: LineSink,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Shared {
    fn new(clock: GraphicsClock, sink: LineSink) -> Arc<Self> {
        Arc::new(Self {
            clock,
            version: AtomicU64::new(0),
            state: Mutex::new(SignalState {
                armed: true,
                ..SignalState::default()
            }),
            repeats: Mutex::new(RepeatState::default()),
            has_pending: AtomicBool::new(false),
            sink,
        })
    }

    fn now(&self) -> Instant {
        (self.clock)()
    }

    fn bump(&self) {
        self.version.fetch_add(1, Ordering::Relaxed);
    }
}

/// What the renderer's log lines say about the graphics device; cheap to clone, all clones share
/// the state. The app polls [`GraphicsSignals::version`] and reads [`GraphicsSignals::snapshot`]
/// when it changed.
#[derive(Clone)]
pub struct GraphicsSignals {
    shared: Arc<Shared>,
}

impl Default for GraphicsSignals {
    /// Detached signals that never change.
    fn default() -> Self {
        Self {
            shared: Shared::new(Arc::new(Instant::now), Arc::new(|_| {})),
        }
    }
}

impl GraphicsSignals {
    /// Detached signals that report `adapter` as the selected one and never change after that.
    pub fn with_adapter(adapter: AdapterSummary) -> Self {
        let signals = Self::default();
        lock(&signals.shared.state).adapter = Some(adapter);
        signals
    }

    /// Bumped on every change of the snapshot.
    pub fn version(&self) -> u64 {
        self.shared.version.load(Ordering::Relaxed)
    }

    pub fn snapshot(&self) -> GraphicsSnapshot {
        let now = self.shared.now();
        let mut state = lock(&self.shared.state);
        state.prune(now);
        GraphicsSnapshot {
            adapter: state.adapter.clone(),
            consecutive_present_failures: state.consecutive,
            present_failures_last_10s: u32::try_from(state.failures.len()).unwrap_or(u32::MAX),
            last_failure_kind: state.last_kind.clone(),
            device_lost_suspected: state.device_lost,
        }
    }
}

/// The three parts that observe the graphics log lines, around one shared state.
pub struct GraphicsMonitor {
    shared: Arc<Shared>,
}

impl GraphicsMonitor {
    /// A monitor whose own lines go to `writer`, the writer of the log file.
    pub fn new<W>(writer: W) -> Self
    where
        W: for<'a> MakeWriter<'a> + Send + Sync + 'static,
    {
        Self::with_clock(writer, Arc::new(Instant::now))
    }

    pub fn with_clock<W>(writer: W, clock: GraphicsClock) -> Self
    where
        W: for<'a> MakeWriter<'a> + Send + Sync + 'static,
    {
        let sink: LineSink = Arc::new(move |line| {
            let _ = writer.make_writer().write_all(line.as_bytes());
        });
        Self {
            shared: Shared::new(clock, sink),
        }
    }

    pub fn signals(&self) -> GraphicsSignals {
        GraphicsSignals {
            shared: Arc::clone(&self.shared),
        }
    }

    /// The layer that records signals and writes the incident and summary lines; add it after the
    /// layer that writes the log so a summary follows the line that triggered it.
    pub fn layer(&self) -> GraphicsLayer {
        GraphicsLayer {
            shared: Arc::clone(&self.shared),
        }
    }

    /// The filter for the layer that writes the log.
    pub fn repeat_guard(&self) -> RepeatGuard {
        RepeatGuard {
            shared: Arc::clone(&self.shared),
        }
    }
}

/// The event's real target and level: events bridged from the `log` crate carry the original
/// target in a field.
fn target_and_level(event: &Event<'_>) -> (String, Level) {
    let normalized = event.normalized_metadata();
    let meta: &Metadata<'_> = normalized.as_ref().unwrap_or_else(|| event.metadata());
    (meta.target().to_owned(), *meta.level())
}

fn is_graphics_target(target: &str) -> bool {
    GRAPHICS_TARGETS
        .iter()
        .any(|prefix| target.starts_with(prefix))
}

#[derive(Default)]
struct MessageVisitor {
    message: Option<String>,
}

impl Visit for MessageVisitor {
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.message = Some(value.to_owned());
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.message = Some(format!("{value:?}"));
        }
    }
}

fn message_of(event: &Event<'_>) -> String {
    let mut visitor = MessageVisitor::default();
    event.record(&mut visitor);
    visitor.message.unwrap_or_default()
}

/// Limits repeated WARN and ERROR messages of the graphics crates in the log file. Only for the
/// layer that writes the log: [`GraphicsLayer`] still sees every event.
pub struct RepeatGuard {
    shared: Arc<Shared>,
}

impl RepeatGuard {
    /// Whether the event passes. A different message after hidden repeats queues a summary.
    fn admit(&self, target: &str, level: Level, message: String) -> bool {
        let now = self.shared.now();
        let mut repeats = lock(&self.shared.repeats);
        let repeats = &mut *repeats;
        let Some(entry) = repeats.entries.get_mut(target) else {
            if repeats.entries.len() >= MAX_REPEAT_TARGETS {
                repeats.entries.clear();
            }
            repeats.entries.insert(
                target.to_owned(),
                RepeatEntry {
                    message,
                    shown: 1,
                    hidden: 0,
                    last_summary: now,
                },
            );
            return true;
        };
        if entry.message == message {
            if entry.shown < REPEATS_SHOWN {
                entry.shown += 1;
                return true;
            }
            entry.hidden = entry.hidden.saturating_add(1);
            if now.saturating_duration_since(entry.last_summary) >= REPEAT_SUMMARY_INTERVAL {
                repeats.pending.push(PendingSummary {
                    target: target.to_owned(),
                    hidden: std::mem::take(&mut entry.hidden),
                    level,
                });
                entry.last_summary = now;
                self.shared.has_pending.store(true, Ordering::Release);
            }
            return false;
        }
        if entry.hidden > 0 {
            repeats.pending.push(PendingSummary {
                target: target.to_owned(),
                hidden: entry.hidden,
                level,
            });
            self.shared.has_pending.store(true, Ordering::Release);
        }
        *entry = RepeatEntry {
            message,
            shown: 1,
            hidden: 0,
            last_summary: now,
        };
        true
    }
}

impl<S: Subscriber> Filter<S> for RepeatGuard {
    fn enabled(&self, _meta: &Metadata<'_>, _cx: &Context<'_, S>) -> bool {
        true
    }

    fn event_enabled(&self, event: &Event<'_>, _cx: &Context<'_, S>) -> bool {
        let (target, level) = target_and_level(event);
        if !is_graphics_target(&target) || !(level == Level::WARN || level == Level::ERROR) {
            return true;
        }
        self.admit(&target, level, message_of(event))
    }
}

/// Records the adapter and the present failures from the graphics crates' events and writes the
/// repeat summaries and the incident line.
///
/// Its lines go straight to the log writer: tracing does not dispatch an event from inside a
/// subscriber callback.
pub struct GraphicsLayer {
    shared: Arc<Shared>,
}

impl GraphicsLayer {
    fn write_line(&self, level: Level, message: &str) {
        let mut stamp = String::new();
        let _ = SystemTime.format_time(&mut Writer::new(&mut stamp));
        (self.shared.sink)(&format!(
            "{stamp} {level:>5} {GRAPHICS_LOG_TARGET}: {message}\n"
        ));
    }

    fn emit_summaries(&self) {
        if !self.shared.has_pending.swap(false, Ordering::Acquire) {
            return;
        }
        let pending = std::mem::take(&mut lock(&self.shared.repeats).pending);
        for PendingSummary {
            target,
            hidden,
            level,
        } in pending
        {
            self.write_line(
                level,
                &format!("{target}: previous message repeated {hidden} times"),
            );
        }
    }

    fn record_present_failure(&self, kind: &str) -> Option<String> {
        let now = self.shared.now();
        let mut state = lock(&self.shared.state);
        state.rearm_if_quiet(now);
        state.consecutive = state.consecutive.saturating_add(1);
        state.prune(now);
        if state.failures.len() >= MAX_TRACKED_FAILURES {
            state.failures.pop_front();
        }
        state.failures.push_back(now);
        state.last_kind = Some(kind.to_owned());
        let incident = state.take_incident(now);
        drop(state);
        self.shared.bump();
        incident
    }

    fn record_device_lost(&self) -> Option<String> {
        let now = self.shared.now();
        let mut state = lock(&self.shared.state);
        state.rearm_if_quiet(now);
        state.device_lost = true;
        let incident = state.take_incident(now);
        drop(state);
        self.shared.bump();
        incident
    }

    fn record_adapter(&self, text: &str) {
        let adapter = AdapterSummary::parse(text);
        lock(&self.shared.state).adapter = Some(adapter);
        self.shared.bump();
    }
}

impl<S: Subscriber> Layer<S> for GraphicsLayer {
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        self.emit_summaries();
        let (target, level) = target_and_level(event);
        if !is_graphics_target(&target) {
            return;
        }
        let message = message_of(event);
        let incident = if level == Level::INFO && target.starts_with("iced_wgpu") {
            if let Some(info) = message.strip_prefix(ADAPTER_PREFIX) {
                self.record_adapter(info);
            }
            None
        } else if level == Level::ERROR && target.starts_with("iced_winit") {
            message
                .strip_prefix(PRESENT_FAILURE_PREFIX)
                .and_then(|rest| rest.strip_suffix(PRESENT_FAILURE_SUFFIX))
                .and_then(|kind| self.record_present_failure(kind))
        } else if level == Level::ERROR && target.starts_with("wgpu_hal") {
            let lowered = message.to_lowercase();
            if DEVICE_LOST_NEEDLES
                .iter()
                .any(|needle| lowered.contains(needle))
            {
                self.record_device_lost()
            } else {
                None
            }
        } else {
            None
        };
        if let Some(line) = incident {
            self.write_line(Level::ERROR, &line);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use tracing_subscriber::Registry;
    use tracing_subscriber::fmt::MakeWriter;
    use tracing_subscriber::layer::SubscriberExt;

    use super::*;

    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<Vec<u8>>>);

    impl io::Write for Capture {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            lock(&self.0).extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<'a> MakeWriter<'a> for Capture {
        type Writer = Capture;

        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    impl Capture {
        fn text(&self) -> String {
            String::from_utf8(lock(&self.0).clone()).expect("utf8 log")
        }
    }

    struct TestClock {
        base: Instant,
        offset_ms: AtomicU64,
    }

    impl TestClock {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                base: Instant::now(),
                offset_ms: AtomicU64::new(0),
            })
        }

        fn advance(&self, by: Duration) {
            let millis = u64::try_from(by.as_millis()).expect("small duration");
            self.offset_ms.fetch_add(millis, Ordering::Relaxed);
        }

        fn clock(self: &Arc<Self>) -> GraphicsClock {
            let this = Arc::clone(self);
            Arc::new(move || {
                this.base + Duration::from_millis(this.offset_ms.load(Ordering::Relaxed))
            })
        }
    }

    struct Rig {
        monitor: GraphicsMonitor,
        clock: Arc<TestClock>,
        capture: Capture,
    }

    impl Rig {
        fn new() -> Self {
            let clock = TestClock::new();
            let capture = Capture::default();
            Self {
                monitor: GraphicsMonitor::with_clock(capture.clone(), clock.clock()),
                clock,
                capture,
            }
        }

        fn run(&self, body: impl FnOnce()) {
            use tracing_subscriber::Layer as _;

            let fmt = tracing_subscriber::fmt::layer()
                .with_writer(self.capture.clone())
                .with_ansi(false)
                .with_filter(self.monitor.repeat_guard());
            let subscriber = Registry::default().with(fmt).with(self.monitor.layer());
            tracing::subscriber::with_default(subscriber, body);
        }
    }

    fn present_failure() {
        tracing::error!(target: "iced_winit", "Error Other when presenting surface.");
    }

    fn count(haystack: &str, needle: &str) -> usize {
        haystack.matches(needle).count()
    }

    const VULKAN_INFO: &str = "Selected: AdapterInfo {\n    name: \"NVIDIA GeForce RTX 5090\",\n    vendor: 4318,\n    device: 11,\n    device_type: DiscreteGpu,\n    driver: \"NVIDIA\",\n    driver_info: \"621.01\",\n    backend: Vulkan,\n}";
    const COMPACT_VULKAN_INFO: &str = "Selected: AdapterInfo { name: \"NVIDIA GeForce RTX 5090\", vendor: 4318, device: 11, device_type: DiscreteGpu, driver: \"NVIDIA\", driver_info: \"621.01\", backend: Vulkan }";
    const DX12_INFO: &str = "Selected: AdapterInfo {\n    name: \"Microsoft Basic Render Driver\",\n    vendor: 5140,\n    device: 140,\n    device_type: Cpu,\n    driver: \"\",\n    driver_info: \"\",\n    backend: Dx12,\n}";

    #[test]
    fn a_flood_of_identical_errors_is_bounded_and_summarised() {
        let rig = Rig::new();
        rig.run(|| {
            for _ in 0..1000 {
                present_failure();
            }
            tracing::error!(target: "iced_winit", "a different error");
        });

        let text = rig.capture.text();
        assert_eq!(
            count(&text, "Error Other when presenting surface."),
            3,
            "{text}"
        );
        assert!(
            text.contains("iced_winit: previous message repeated 997 times"),
            "{text}"
        );
        assert!(text.contains("a different error"));
    }

    #[test]
    fn a_running_count_is_written_while_a_message_keeps_repeating() {
        let rig = Rig::new();
        rig.run(|| {
            for _ in 0..10 {
                present_failure();
            }
            rig.clock.advance(Duration::from_secs(11));
            present_failure();
        });

        let text = rig.capture.text();
        assert_eq!(
            count(&text, "Error Other when presenting surface."),
            3,
            "{text}"
        );
        assert!(text.contains("previous message repeated 8 times"), "{text}");
    }

    #[test]
    fn unrelated_targets_are_never_limited() {
        let rig = Rig::new();
        rig.run(|| {
            for _ in 0..1000 {
                tracing::error!(target: "transitus_app", "same line");
            }
        });

        assert_eq!(count(&rig.capture.text(), "same line"), 1000);
    }

    #[test]
    fn signals_built_with_an_adapter_report_it_and_stay_quiet() {
        let adapter = AdapterSummary {
            name: "Example".to_owned(),
            backend: "Dx12".to_owned(),
            device_type: "DiscreteGpu".to_owned(),
            driver: String::new(),
            driver_info: String::new(),
        };
        let signals = GraphicsSignals::with_adapter(adapter.clone());

        let snapshot = signals.snapshot();
        assert_eq!(snapshot.adapter, Some(adapter));
        assert_eq!(snapshot.consecutive_present_failures, 0);
        assert!(!snapshot.device_lost_suspected);
    }

    #[test]
    fn adapter_lines_are_parsed_for_both_backends_and_formats() {
        for (info, name, backend, driver_info) in [
            (VULKAN_INFO, "NVIDIA GeForce RTX 5090", "Vulkan", "621.01"),
            (DX12_INFO, "Microsoft Basic Render Driver", "Dx12", ""),
            (
                COMPACT_VULKAN_INFO,
                "NVIDIA GeForce RTX 5090",
                "Vulkan",
                "621.01",
            ),
        ] {
            let rig = Rig::new();
            let signals = rig.monitor.signals();
            let before = signals.version();
            rig.run(|| tracing::info!(target: "iced_wgpu::window::compositor", "{info}"));

            let adapter = signals.snapshot().adapter.expect("adapter parsed");
            assert_eq!(adapter.name, name);
            assert_eq!(adapter.backend, backend);
            assert_eq!(adapter.driver_info, driver_info);
            assert_eq!(adapter.is_software(), info == DX12_INFO, "{info}");
            assert_ne!(signals.version(), before, "version bumps on change");
        }
    }

    #[test]
    fn a_burst_of_present_failures_reports_one_incident_per_quiet_period() {
        let rig = Rig::new();
        let signals = rig.monitor.signals();
        rig.run(|| {
            tracing::info!(target: "iced_wgpu::window::compositor", "{VULKAN_INFO}");
            present_failure();
            present_failure();
            assert_eq!(count(&rig.capture.text(), "rendering stopped"), 0);
            present_failure();
            present_failure();
            rig.clock.advance(Duration::from_secs(31));
            present_failure();
            present_failure();
            present_failure();
        });

        let text = rig.capture.text();
        assert_eq!(count(&text, "rendering stopped"), 2, "{text}");
        assert!(
            text.contains(
                "transitus::graphics: rendering stopped: Other x3; adapter NVIDIA GeForce RTX 5090 (Vulkan, driver 621.01); the graphics device was probably reset or removed"
            ),
            "{text}"
        );
        let snapshot = signals.snapshot();
        assert_eq!(snapshot.last_failure_kind.as_deref(), Some("Other"));
        assert_eq!(snapshot.consecutive_present_failures, 3);
        assert_eq!(snapshot.present_failures_last_10s, 3);
    }

    #[test]
    fn slow_present_failures_do_not_make_an_incident() {
        let rig = Rig::new();
        rig.run(|| {
            for _ in 0..5 {
                present_failure();
                rig.clock.advance(Duration::from_secs(3));
            }
        });

        assert_eq!(count(&rig.capture.text(), "rendering stopped"), 0);
    }

    #[test]
    fn a_dxgi_device_removed_error_reports_an_incident() {
        let rig = Rig::new();
        let signals = rig.monitor.signals();
        rig.run(|| {
            tracing::info!(target: "iced_wgpu::window::compositor", "{DX12_INFO}");
            tracing::error!(target: "wgpu_hal::dx12::suballocation", "Present failed: 0x887A0005");
        });

        let text = rig.capture.text();
        assert_eq!(
            count(&text, "rendering stopped: DeviceLost x1"),
            1,
            "{text}"
        );
        assert!(text.contains("(Dx12, driver )"), "{text}");
        assert!(signals.snapshot().device_lost_suspected);
    }

    #[test]
    fn unrelated_errors_do_not_set_the_device_lost_signal() {
        let rig = Rig::new();
        let signals = rig.monitor.signals();
        rig.run(|| {
            tracing::error!(target: "wgpu_hal::dx12", "CreateBuffer failed: 0x80070057");
            tracing::error!(target: "transitus_app", "0x887A0005");
        });

        assert!(!signals.snapshot().device_lost_suspected);
        assert_eq!(count(&rig.capture.text(), "rendering stopped"), 0);
    }

    #[test]
    fn detached_signals_never_change() {
        let signals = GraphicsSignals::default();

        assert_eq!(signals.version(), 0);
        assert_eq!(signals.snapshot(), GraphicsSnapshot::default());
    }
}
