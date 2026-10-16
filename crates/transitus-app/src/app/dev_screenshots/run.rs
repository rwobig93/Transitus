//! The order of a screenshot run: open a scenario's window, size it, let it settle, capture it,
//! then the next. [`Run`] holds no windows and reads no clock; the caller feeds it the time and
//! what it sees of the window, and does what each [`Step`] says.

use std::collections::VecDeque;
use std::fs::File;
use std::io::BufWriter;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use iced::{Size, window};

use super::scenario::{Request, Scenario};

/// How often the caller steps the run.
pub const TICK: Duration = Duration::from_millis(100);
/// How long a window rests at its size before it is captured: the session tree loads, fonts
/// rasterise and the focus settles.
const SETTLE: Duration = Duration::from_millis(1500);
/// How long a window gets to report its scale and reach the asked size.
const SIZE_WAIT: Duration = Duration::from_secs(10);
/// How long a capture gets to come back.
const CAPTURE_WAIT: Duration = Duration::from_secs(20);
/// How long the whole run may take.
const TOTAL_WAIT: Duration = Duration::from_secs(300);

/// The result file name in the output directory.
pub const RESULTS_FILE: &str = "results.txt";

/// What the caller sees of a window.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct WindowProbe {
    /// The OS scale factor, once the window reported it.
    pub scale: Option<f32>,
    /// The size the layout sees, in logical pixels.
    pub size: Option<Size>,
}

/// What the caller does next.
#[derive(Debug, PartialEq)]
pub enum Step {
    Wait,
    /// Open the scenario's window and report it with [`Run::opened`].
    Open(&'static Scenario),
    /// Resize the window to this size in layout pixels.
    Resize(window::Id, Size),
    /// Capture the window and report it with [`Run::captured`] or [`Run::failed`].
    Capture(window::Id),
    Finished,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Ok,
    Skipped,
    Failed,
}

impl Status {
    fn word(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Skipped => "skipped",
            Self::Failed => "failed",
        }
    }
}

/// What became of one scenario.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    pub scenario: &'static str,
    pub status: Status,
    pub detail: String,
}

#[derive(Debug)]
enum Stage {
    Sizing { resized: bool },
    Settling { until: Instant },
    Capturing,
}

#[derive(Debug)]
struct Current {
    scenario: &'static Scenario,
    window: window::Id,
    stage: Stage,
    since: Instant,
    note: Option<String>,
}

pub struct Run {
    request: Request,
    queue: VecDeque<&'static Scenario>,
    current: Option<Current>,
    outcomes: Vec<Outcome>,
    started: Instant,
    done: bool,
}

impl Run {
    pub fn new(request: Request, now: Instant) -> Self {
        Self {
            queue: request.scenarios.iter().copied().collect(),
            request,
            current: None,
            outcomes: Vec::new(),
            started: now,
            done: false,
        }
    }

    /// Pixels per logical pixel the PNGs are made at.
    pub fn scale(&self) -> f32 {
        self.request.scale
    }

    pub fn dir(&self) -> &Path {
        &self.request.dir
    }

    /// The scenario whose window is being sized or captured.
    pub fn current_scenario(&self) -> Option<&'static Scenario> {
        self.current.as_ref().map(|current| current.scenario)
    }

    #[cfg(test)]
    pub fn outcomes(&self) -> &[Outcome] {
        &self.outcomes
    }

    pub fn png_path(&self, scenario: &Scenario) -> PathBuf {
        self.request.dir.join(format!("{}.png", scenario.name))
    }

    /// One line per scenario: status, name and detail, separated by tabs.
    pub fn results_text(&self) -> String {
        self.outcomes
            .iter()
            .map(|outcome| {
                format!(
                    "{}\t{}\t{}\n",
                    outcome.status.word(),
                    outcome.scenario,
                    outcome.detail
                )
            })
            .collect()
    }

    /// What to do now. `main_ready` is true once the main window has opened and reported its
    /// scale; `probe` looks at a window, `None` when it is gone.
    pub fn step(
        &mut self,
        now: Instant,
        main_ready: bool,
        probe: impl Fn(window::Id) -> Option<WindowProbe>,
    ) -> Step {
        if self.done {
            return Step::Finished;
        }
        if now.saturating_duration_since(self.started) > TOTAL_WAIT {
            self.give_up("the run took too long");
            return Step::Finished;
        }
        let Some(current) = self.current.as_mut() else {
            if !main_ready {
                return Step::Wait;
            }
            return match self.queue.pop_front() {
                Some(scenario) => Step::Open(scenario),
                None => {
                    self.done = true;
                    Step::Finished
                }
            };
        };
        let Some(window) = probe(current.window) else {
            self.fail_current("the window closed before it was captured");
            return Step::Wait;
        };
        let waited = now.saturating_duration_since(current.since);
        match current.stage {
            Stage::Sizing { resized: false } => {
                // The app scales its layout by the run scale over the OS scale once that is known,
                // and iced counts a resize in layout pixels, so the window is asked for the
                // scenario size itself.
                if window.scale.is_some() {
                    current.stage = Stage::Sizing { resized: true };
                    let size = Size::new(current.scenario.width, current.scenario.height);
                    return Step::Resize(current.window, size);
                }
                if waited > SIZE_WAIT {
                    current.note = Some("the window never reported its scale".to_owned());
                    current.stage = Stage::Settling {
                        until: now + SETTLE,
                    };
                }
            }
            Stage::Sizing { resized: true } => {
                let wanted = Size::new(current.scenario.width, current.scenario.height);
                if window.size.is_some_and(|size| near(size, wanted)) {
                    current.stage = Stage::Settling {
                        until: now + SETTLE,
                    };
                } else if waited > SIZE_WAIT {
                    current.note = Some(format!(
                        "the layout is {} but {} was asked",
                        window.size.map_or("unknown".to_owned(), dimensions),
                        dimensions(wanted)
                    ));
                    current.stage = Stage::Settling {
                        until: now + SETTLE,
                    };
                }
            }
            Stage::Settling { until } => {
                if now >= until {
                    current.stage = Stage::Capturing;
                    current.since = now;
                    return Step::Capture(current.window);
                }
            }
            Stage::Capturing => {
                if waited > CAPTURE_WAIT {
                    self.fail_current("no screenshot came back");
                }
            }
        }
        Step::Wait
    }

    /// Reports the window of a [`Step::Open`], or why the scenario has none.
    pub fn opened(
        &mut self,
        scenario: &'static Scenario,
        window: Result<window::Id, &str>,
        now: Instant,
    ) {
        match window {
            Ok(window) => {
                self.current = Some(Current {
                    scenario,
                    window,
                    stage: Stage::Sizing { resized: false },
                    since: now,
                    note: None,
                });
            }
            Err(reason) => self.record(scenario, Status::Skipped, reason.to_owned()),
        }
    }

    /// Reports the pixel size of the PNG just written for the current scenario; the window to
    /// close.
    pub fn captured(&mut self, pixels: (u32, u32)) -> Option<window::Id> {
        let current = self.current.take()?;
        let scale = self.request.scale;
        let wanted = (
            scaled(current.scenario.width, scale),
            scaled(current.scenario.height, scale),
        );
        let mut detail = format!("{}x{}", pixels.0, pixels.1);
        let asked = (pixels != wanted && current.note.is_none())
            .then(|| format!("{}x{} was asked", wanted.0, wanted.1));
        for note in current.note.iter().cloned().chain(asked) {
            detail.push_str(&format!(" ({note})"));
        }
        self.record(current.scenario, Status::Ok, detail);
        Some(current.window)
    }

    /// Reports that the current scenario could not be captured.
    pub fn failed(&mut self, reason: &str) -> Option<window::Id> {
        self.fail_current(reason)
    }

    fn fail_current(&mut self, reason: &str) -> Option<window::Id> {
        let current = self.current.take()?;
        self.record(current.scenario, Status::Failed, reason.to_owned());
        Some(current.window)
    }

    fn give_up(&mut self, reason: &str) {
        self.fail_current(reason);
        for scenario in std::mem::take(&mut self.queue) {
            self.record(scenario, Status::Failed, reason.to_owned());
        }
        self.done = true;
    }

    fn record(&mut self, scenario: &'static Scenario, status: Status, detail: String) {
        tracing::info!(scenario = scenario.name, status = status.word(), %detail, "screenshot");
        self.outcomes.push(Outcome {
            scenario: scenario.name,
            status,
            detail,
        });
    }
}

fn scaled(logical: f32, scale: f32) -> u32 {
    (logical * scale).round() as u32
}

fn near(a: Size, b: Size) -> bool {
    (a.width - b.width).abs() <= 1.0 && (a.height - b.height).abs() <= 1.0
}

fn dimensions(size: Size) -> String {
    format!("{}x{}", size.width.round(), size.height.round())
}

/// Writes `rgba` (`width` x `height`, 8 bits per channel) to a PNG at `path`.
pub fn write_png(path: &Path, rgba: &[u8], width: u32, height: u32) -> Result<(), String> {
    let wanted = u64::from(width) * u64::from(height) * 4;
    if rgba.len() as u64 != wanted || wanted == 0 {
        return Err(format!(
            "{} bytes of pixels for {width}x{height}",
            rgba.len()
        ));
    }
    let file = File::create(path).map_err(|err| format!("{}: {err}", path.display()))?;
    let mut encoder = png::Encoder::new(BufWriter::new(file), width, height);
    encoder.set_color(png::ColorType::Rgba);
    encoder.set_depth(png::BitDepth::Eight);
    let mut writer = encoder.write_header().map_err(|err| err.to_string())?;
    writer
        .write_image_data(rgba)
        .and_then(|()| writer.finish())
        .map_err(|err| err.to_string())
}

#[cfg(test)]
mod tests {
    use transitus_core::settings::ThemeChoice;

    use super::*;
    use crate::app::dev_screenshots::scenario::Target;

    static FIRST: Scenario = Scenario {
        name: "first",
        target: Target::Main,
        width: 100.0,
        height: 50.0,
        theme: ThemeChoice::Dark,
    };
    static SECOND: Scenario = Scenario {
        name: "second",
        target: Target::Settings,
        width: 80.0,
        height: 40.0,
        theme: ThemeChoice::Dark,
    };

    fn run(scale: f32, scenarios: Vec<&'static Scenario>, now: Instant) -> Run {
        Run::new(
            Request {
                dir: PathBuf::from("out"),
                scenarios,
                scale,
            },
            now,
        )
    }

    fn sees(scale: Option<f32>, size: Option<Size>) -> impl Fn(window::Id) -> Option<WindowProbe> {
        move |_| Some(WindowProbe { scale, size })
    }

    fn opens(step: Step, name: &str) -> bool {
        matches!(step, Step::Open(scenario) if scenario.name == name)
    }

    #[test]
    fn nothing_opens_before_the_main_window_is_ready() {
        let t0 = Instant::now();
        let mut run = run(1.0, vec![&FIRST], t0);

        assert_eq!(run.step(t0, false, sees(None, None)), Step::Wait);
        assert!(opens(run.step(t0, true, sees(None, None)), "first"));
    }

    #[test]
    fn a_window_is_resized_once_its_scale_is_known_then_settles_then_is_captured() {
        let t0 = Instant::now();
        let mut run = run(2.0, vec![&FIRST], t0);
        let window = window::Id::unique();
        assert!(opens(run.step(t0, true, sees(None, None)), "first"));
        run.opened(&FIRST, Ok(window), t0);

        // Not asked to resize before the OS scale is known.
        assert_eq!(run.step(t0, true, sees(None, None)), Step::Wait);
        let Step::Resize(resized, size) = run.step(t0, true, sees(Some(1.5), None)) else {
            panic!("expected a resize");
        };
        assert_eq!(resized, window);
        assert_eq!(size, Size::new(100.0, 50.0));

        // Still the wrong layout size: wait. Right size: settle, then capture.
        let wrong = sees(Some(1.5), Some(Size::new(90.0, 50.0)));
        assert_eq!(run.step(t0, true, wrong), Step::Wait);
        let right = sees(Some(1.5), Some(Size::new(100.0, 50.0)));
        assert_eq!(run.step(t0, true, &right), Step::Wait);
        assert_eq!(run.step(t0 + SETTLE / 2, true, &right), Step::Wait);
        assert_eq!(run.step(t0 + SETTLE, true, &right), Step::Capture(window));
        assert_eq!(run.step(t0 + SETTLE, true, &right), Step::Wait);

        assert_eq!(run.captured((200, 100)), Some(window));
        assert_eq!(
            run.outcomes(),
            [Outcome {
                scenario: "first",
                status: Status::Ok,
                detail: "200x100".to_owned()
            }]
        );
        assert_eq!(run.step(t0 + SETTLE, true, &right), Step::Finished);
    }

    #[test]
    fn a_scenario_without_a_window_is_skipped_and_the_next_one_goes_on() {
        let t0 = Instant::now();
        let mut run = run(1.0, vec![&FIRST, &SECOND], t0);
        assert!(opens(run.step(t0, true, sees(None, None)), "first"));
        run.opened(&FIRST, Err("not in this build"), t0);

        assert!(opens(run.step(t0, true, sees(None, None)), "second"));
        assert_eq!(run.results_text(), "skipped\tfirst\tnot in this build\n");
    }

    #[test]
    fn a_window_that_never_reaches_its_size_is_captured_and_says_so() {
        let t0 = Instant::now();
        let mut run = run(1.0, vec![&FIRST], t0);
        let window = window::Id::unique();
        assert!(opens(run.step(t0, true, sees(None, None)), "first"));
        run.opened(&FIRST, Ok(window), t0);
        let small = sees(Some(1.0), Some(Size::new(60.0, 50.0)));
        assert!(matches!(run.step(t0, true, &small), Step::Resize(..)));

        let late = t0 + SIZE_WAIT + Duration::from_millis(1);
        assert_eq!(run.step(late, true, &small), Step::Wait);
        assert_eq!(run.step(late + SETTLE, true, &small), Step::Capture(window));
        run.captured((60, 50));

        assert_eq!(
            run.outcomes()[0].detail,
            "60x50 (the layout is 60x50 but 100x50 was asked)"
        );
    }

    #[test]
    fn a_window_that_closes_fails_its_scenario() {
        let t0 = Instant::now();
        let mut run = run(1.0, vec![&FIRST, &SECOND], t0);
        assert!(opens(run.step(t0, true, sees(None, None)), "first"));
        run.opened(&FIRST, Ok(window::Id::unique()), t0);

        assert_eq!(run.step(t0, true, |_| None), Step::Wait);
        assert_eq!(run.outcomes()[0].status, Status::Failed);
        assert!(opens(run.step(t0, true, sees(None, None)), "second"));
    }

    #[test]
    fn a_capture_that_never_comes_back_fails() {
        let t0 = Instant::now();
        let mut run = run(1.0, vec![&FIRST], t0);
        let window = window::Id::unique();
        assert!(opens(run.step(t0, true, sees(None, None)), "first"));
        run.opened(&FIRST, Ok(window), t0);
        let right = sees(Some(1.0), Some(Size::new(100.0, 50.0)));
        assert!(matches!(run.step(t0, true, &right), Step::Resize(..)));
        assert_eq!(run.step(t0, true, &right), Step::Wait);
        assert_eq!(run.step(t0 + SETTLE, true, &right), Step::Capture(window));

        let stuck = t0 + SETTLE + CAPTURE_WAIT + Duration::from_millis(1);
        assert_eq!(run.step(stuck, true, &right), Step::Wait);
        assert_eq!(run.outcomes()[0].status, Status::Failed);
    }

    #[test]
    fn a_run_that_takes_too_long_fails_what_is_left() {
        let t0 = Instant::now();
        let mut run = run(1.0, vec![&FIRST, &SECOND], t0);

        let late = t0 + TOTAL_WAIT + Duration::from_millis(1);
        assert_eq!(run.step(late, false, sees(None, None)), Step::Finished);
        let seen: Vec<_> = run
            .outcomes()
            .iter()
            .map(|outcome| (outcome.scenario, outcome.status))
            .collect();
        assert_eq!(
            seen,
            [("first", Status::Failed), ("second", Status::Failed)]
        );
    }

    #[test]
    fn png_files_round_trip_and_wrong_lengths_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.png");
        let pixels: Vec<u8> = (0..2 * 3 * 4).map(|i| i as u8).collect();

        write_png(&path, &pixels, 2, 3).unwrap();
        let decoder = png::Decoder::new(std::io::BufReader::new(File::open(&path).unwrap()));
        let mut reader = decoder.read_info().unwrap();
        let mut decoded = vec![0; reader.output_buffer_size().unwrap()];
        let info = reader.next_frame(&mut decoded).unwrap();

        assert_eq!((info.width, info.height), (2, 3));
        assert_eq!(decoded, pixels);
        assert!(write_png(&path, &pixels[1..], 2, 3).is_err());
        assert!(write_png(&path, &[], 0, 0).is_err());
    }
}
