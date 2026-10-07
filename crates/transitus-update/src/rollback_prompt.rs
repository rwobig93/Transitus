//! The question asked when an updated version keeps failing to start (15-5).
//!
//! The GUI may be the very thing that is broken, so the question is a native dialog shown before
//! iced starts: a Windows message box, or `zenity`/`kdialog` on Linux. [`RollbackPrompt`] is the
//! seam: [`NativePrompt`] is the real one and [`ScriptedPrompt`] answers from a script in tests.
//!
//! Nothing is rolled back without an answer. When no dialog can be shown (no interactive
//! desktop, no display, no dialog tool, the dialog failed) the answer is
//! [`Answer::Unavailable`] and the caller leaves everything as it is and points at
//! `transitus --rollback-update`. The dialog shows version strings, two local paths and fixed
//! text only.

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::Mutex;

use semver::Version;

/// The command that rolls back by hand when no question could be asked.
pub const ROLLBACK_COMMAND: &str = "transitus --rollback-update";
/// Window title of every dialog.
pub const PROMPT_TITLE: &str = "Transitus";
/// The button that keeps the new version.
pub const KEEP_TRYING_LABEL: &str = "Keep trying";
/// The button that shows the details (where the dialog has one).
pub const DETAILS_LABEL: &str = "Details";

/// What the user is asked: go back from `to` to `from`?
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Question {
    /// The previous version, kept for rollback.
    pub from: Version,
    /// The installed version that does not start.
    pub to: Version,
    /// Starts of `to` that ended before it reported a healthy start.
    pub failed_starts: u32,
    /// Where the previous version is kept.
    pub rollback: PathBuf,
    /// Where the logs are, if known.
    pub log_dir: Option<PathBuf>,
}

impl Question {
    /// The question itself.
    pub fn text(&self) -> String {
        let times = if self.failed_starts == 1 {
            "once".to_string()
        } else {
            format!("{} times", self.failed_starts)
        };
        format!(
            "Transitus {} did not start properly {times}. Go back to {}?",
            self.to, self.from
        )
    }

    /// The label of the button that rolls back.
    pub fn roll_back_label(&self) -> String {
        format!("Roll back to {}", self.from)
    }

    /// The expanded information: versions, attempt count, log directory, rollback location.
    pub fn details(&self) -> String {
        let mut details = format!(
            "Installed version: {}\nPrevious version: {}\nStarts without a healthy start: {}\nPrevious version kept in: {}\n",
            self.to,
            self.from,
            self.failed_starts,
            self.rollback.display()
        );
        if let Some(log_dir) = &self.log_dir {
            let _ = writeln!(details, "Log files: {}", log_dir.display());
        }
        let _ = write!(
            details,
            "Keep trying asks again after three more starts. To go back later, run: {ROLLBACK_COMMAND}"
        );
        details
    }
}

/// The user's answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    /// Restore the previous version.
    RollBack,
    /// Keep the new version; ask again after three more failed starts.
    KeepTrying,
    /// No dialog could be shown or it failed: nothing is decided.
    Unavailable,
}

/// Asks the rollback question.
pub trait RollbackPrompt: Send + Sync {
    /// Shows `question` and waits for the answer.
    fn ask(&self, question: &Question) -> Answer;

    /// Tells the user that something went wrong (a revert that failed), with `text` holding the
    /// path and the manual steps; nothing when no dialog can be shown.
    fn tell(&self, text: &str) {
        let _ = text;
    }
}

/// The real dialog: a message box on Windows (Yes rolls back, No keeps trying, details in the
/// text; the app has no comctl32 v6 manifest, so no task dialog), `zenity` (with a Details
/// button) or `kdialog` elsewhere.
#[derive(Clone, Copy, Debug, Default)]
pub struct NativePrompt;

impl RollbackPrompt for NativePrompt {
    fn ask(&self, question: &Question) -> Answer {
        let answer = platform::ask(question);
        tracing::info!(?answer, to = %question.to, from = %question.from, "rollback question answered");
        answer
    }

    fn tell(&self, text: &str) {
        platform::tell(text);
    }
}

/// A [`RollbackPrompt`] that answers from a script (tests and the e2e hooks): the queued
/// answers in order, then `then` forever. Records every question and message.
#[derive(Debug)]
pub struct ScriptedPrompt {
    answers: Mutex<VecDeque<Answer>>,
    then: Answer,
    asked: Mutex<Vec<Question>>,
    told: Mutex<Vec<String>>,
}

impl ScriptedPrompt {
    /// Always answers `answer`.
    pub fn always(answer: Answer) -> Self {
        Self::answering([], answer)
    }

    /// Answers `answers` in order, then `then`.
    pub fn answering(answers: impl IntoIterator<Item = Answer>, then: Answer) -> Self {
        Self {
            answers: Mutex::new(answers.into_iter().collect()),
            then,
            asked: Mutex::new(Vec::new()),
            told: Mutex::new(Vec::new()),
        }
    }

    /// Every question asked so far.
    pub fn questions(&self) -> Vec<Question> {
        lock(&self.asked).clone()
    }

    /// How many questions were asked.
    pub fn asked(&self) -> usize {
        lock(&self.asked).len()
    }

    /// Every message shown through [`RollbackPrompt::tell`].
    pub fn told(&self) -> Vec<String> {
        lock(&self.told).clone()
    }
}

impl RollbackPrompt for ScriptedPrompt {
    fn ask(&self, question: &Question) -> Answer {
        lock(&self.asked).push(question.clone());
        lock(&self.answers).pop_front().unwrap_or(self.then)
    }

    fn tell(&self, text: &str) {
        lock(&self.told).push(text.to_string());
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(windows)]
use win as platform;

#[cfg(windows)]
#[allow(unsafe_code)]
mod win {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;

    use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
    use windows_sys::Win32::System::StationsAndDesktops::{
        GetProcessWindowStation, GetUserObjectInformationW, UOI_FLAGS, USEROBJECTFLAGS,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcessId;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        IDNO, IDYES, MB_DEFBUTTON2, MB_ICONERROR, MB_ICONWARNING, MB_OK, MB_SETFOREGROUND,
        MB_TOPMOST, MB_YESNO, MessageBoxW, WSF_VISIBLE,
    };

    use super::{Answer, KEEP_TRYING_LABEL, PROMPT_TITLE, Question};

    fn wide(text: &str) -> Vec<u16> {
        OsStr::new(text).encode_wide().chain(Some(0)).collect()
    }

    /// `false` in session 0 (services) and on a window station without a visible desktop: a
    /// message box there would wait for an answer nobody can give.
    fn interactive_desktop() -> bool {
        let mut session = 0u32;
        // SAFETY: `session` is a valid, writable u32 for the duration of the call.
        let known = unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut session) } != 0;
        if !known || session == 0 {
            return false;
        }
        // SAFETY: no arguments; the returned handle is not owned and must not be closed.
        let station = unsafe { GetProcessWindowStation() };
        if station.is_null() {
            return false;
        }
        // SAFETY: an all-zero USEROBJECTFLAGS is a valid value of this plain C struct.
        let mut flags: USEROBJECTFLAGS = unsafe { std::mem::zeroed() };
        let mut needed = 0u32;
        // SAFETY: `station` is the process's window station handle; `flags` is writable for
        // the size passed.
        let read = unsafe {
            GetUserObjectInformationW(
                station,
                UOI_FLAGS,
                (&raw mut flags).cast(),
                std::mem::size_of::<USEROBJECTFLAGS>() as u32,
                &mut needed,
            )
        };
        read != 0 && flags.dwFlags & (WSF_VISIBLE as u32) != 0
    }

    pub(super) fn ask(question: &Question) -> Answer {
        if !interactive_desktop() {
            return Answer::Unavailable;
        }
        let text = format!(
            "{}\n\nYes: {}\nNo: {KEEP_TRYING_LABEL}\n\n{}",
            question.text(),
            question.roll_back_label(),
            question.details()
        );
        let (text, title) = (wide(&text), wide(PROMPT_TITLE));
        // Keep trying is the default button: Enter alone never rolls back.
        // SAFETY: both strings are NUL-terminated UTF-16 that outlive the call; no owner window.
        let result = unsafe {
            MessageBoxW(
                std::ptr::null_mut(),
                text.as_ptr(),
                title.as_ptr(),
                MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2 | MB_SETFOREGROUND | MB_TOPMOST,
            )
        };
        match result {
            IDYES => Answer::RollBack,
            IDNO => Answer::KeepTrying,
            _ => Answer::Unavailable,
        }
    }

    pub(super) fn tell(text: &str) {
        if !interactive_desktop() {
            return;
        }
        let (text, title) = (wide(text), wide(PROMPT_TITLE));
        // SAFETY: both strings are NUL-terminated UTF-16 that outlive the call; no owner window.
        unsafe {
            MessageBoxW(
                std::ptr::null_mut(),
                text.as_ptr(),
                title.as_ptr(),
                MB_OK | MB_ICONERROR | MB_SETFOREGROUND | MB_TOPMOST,
            );
        }
    }
}

#[cfg(not(windows))]
use unix as platform;

#[cfg(not(windows))]
mod unix {
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};

    use super::{Answer, DETAILS_LABEL, KEEP_TRYING_LABEL, PROMPT_TITLE, Question};

    /// How often the Details button may bring the question back before it counts as no answer.
    const MAX_DETAIL_ROUNDS: usize = 8;

    enum Tool {
        Zenity(PathBuf),
        Kdialog(PathBuf),
    }

    /// A dialog tool, when a graphical session is there to show it.
    fn tool() -> Option<Tool> {
        let display = ["DISPLAY", "WAYLAND_DISPLAY"]
            .iter()
            .any(|name| std::env::var_os(name).is_some_and(|value| !value.is_empty()));
        if !display {
            return None;
        }
        let path = std::env::var_os("PATH")?;
        find_on_path(&path, "zenity")
            .map(Tool::Zenity)
            .or_else(|| find_on_path(&path, "kdialog").map(Tool::Kdialog))
    }

    /// The first executable `name` in an absolute directory of `path`.
    fn find_on_path(path: &OsString, name: &str) -> Option<PathBuf> {
        use std::os::unix::fs::PermissionsExt;
        std::env::split_paths(path)
            .filter(|dir| dir.is_absolute())
            .map(|dir| dir.join(name))
            .find(|candidate| {
                std::fs::metadata(candidate)
                    .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
            })
    }

    fn run(program: &Path, args: &[String]) -> Option<(i32, String)> {
        let output = Command::new(program)
            .args(args)
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .ok()?;
        let code = output.status.code()?;
        Some((
            code,
            String::from_utf8_lossy(&output.stdout).trim().to_string(),
        ))
    }

    pub(super) fn ask(question: &Question) -> Answer {
        match tool() {
            Some(Tool::Zenity(zenity)) => ask_zenity(&zenity, question),
            Some(Tool::Kdialog(kdialog)) => ask_kdialog(&kdialog, question),
            None => Answer::Unavailable,
        }
    }

    fn ask_zenity(zenity: &Path, question: &Question) -> Answer {
        let args = vec![
            "--question".to_string(),
            format!("--title={PROMPT_TITLE}"),
            "--no-markup".to_string(),
            "--width=440".to_string(),
            format!("--text={}", question.text()),
            format!("--ok-label={}", question.roll_back_label()),
            format!("--cancel-label={KEEP_TRYING_LABEL}"),
            format!("--extra-button={DETAILS_LABEL}"),
        ];
        for _ in 0..MAX_DETAIL_ROUNDS {
            match run(zenity, &args) {
                Some((0, _)) => return Answer::RollBack,
                Some((1, pressed)) if pressed == DETAILS_LABEL => {
                    let details = vec![
                        "--info".to_string(),
                        format!("--title={PROMPT_TITLE}"),
                        "--no-markup".to_string(),
                        "--width=520".to_string(),
                        format!("--text={}", question.details()),
                    ];
                    let _ = run(zenity, &details);
                }
                // The Keep trying button, or the window closed.
                Some((1, _)) => return Answer::KeepTrying,
                _ => return Answer::Unavailable,
            }
        }
        Answer::Unavailable
    }

    fn ask_kdialog(kdialog: &Path, question: &Question) -> Answer {
        let args = vec![
            "--title".to_string(),
            PROMPT_TITLE.to_string(),
            "--warningyesno".to_string(),
            format!("{}\n\n{}", question.text(), question.details()),
            "--yes-label".to_string(),
            question.roll_back_label(),
            "--no-label".to_string(),
            KEEP_TRYING_LABEL.to_string(),
        ];
        match run(kdialog, &args) {
            Some((0, _)) => Answer::RollBack,
            Some((1, _)) => Answer::KeepTrying,
            _ => Answer::Unavailable,
        }
    }

    pub(super) fn tell(text: &str) {
        let _ = match tool() {
            Some(Tool::Zenity(zenity)) => run(
                &zenity,
                &[
                    "--error".to_string(),
                    format!("--title={PROMPT_TITLE}"),
                    "--no-markup".to_string(),
                    format!("--text={text}"),
                ],
            ),
            Some(Tool::Kdialog(kdialog)) => run(
                &kdialog,
                &[
                    "--title".to_string(),
                    PROMPT_TITLE.to_string(),
                    "--error".to_string(),
                    text.to_string(),
                ],
            ),
            None => None,
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn question(failed_starts: u32) -> Question {
        Question {
            from: Version::new(1, 2, 0),
            to: Version::new(1, 3, 0),
            failed_starts,
            rollback: PathBuf::from("app/.transitus-update/rollback-1.2.0"),
            log_dir: Some(PathBuf::from("app/data/logs")),
        }
    }

    #[test]
    fn the_question_names_both_versions_and_the_failed_starts() {
        assert_eq!(
            question(2).text(),
            "Transitus 1.3.0 did not start properly 2 times. Go back to 1.2.0?"
        );
        assert_eq!(
            question(1).text(),
            "Transitus 1.3.0 did not start properly once. Go back to 1.2.0?"
        );
        assert_eq!(question(2).roll_back_label(), "Roll back to 1.2.0");
    }

    #[test]
    fn the_details_carry_versions_attempts_paths_and_the_manual_command() {
        let details = question(3).details();
        for expected in [
            "Installed version: 1.3.0",
            "Previous version: 1.2.0",
            "Starts without a healthy start: 3",
            "rollback-1.2.0",
            "logs",
            ROLLBACK_COMMAND,
        ] {
            assert!(details.contains(expected), "{expected} in {details}");
        }
        let without_logs = Question {
            log_dir: None,
            ..question(3)
        };
        assert!(!without_logs.details().contains("Log files"));
    }

    #[test]
    fn the_scripted_prompt_answers_in_order_then_falls_back() {
        let prompt = ScriptedPrompt::answering([Answer::KeepTrying], Answer::RollBack);
        assert_eq!(prompt.ask(&question(2)), Answer::KeepTrying);
        assert_eq!(prompt.ask(&question(5)), Answer::RollBack);
        assert_eq!(prompt.ask(&question(8)), Answer::RollBack);
        assert_eq!(prompt.asked(), 3);
        assert_eq!(prompt.questions()[1].failed_starts, 5);
        prompt.tell("revert failed");
        assert_eq!(prompt.told(), ["revert failed"]);
    }
}
