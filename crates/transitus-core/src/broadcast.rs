//! Broadcast send: which sessions receive a line, what bytes they get, and the command
//! history and preferences kept between runs.
//!
//! Everything here is plain data and pure functions with no UI types, so the command panel
//! and the automation API call the same code. A caller describes what is open with
//! a [`TargetContext`], picks a [`SendTarget`] and gets the tabs to write to from
//! [`SendTarget::resolve`]; [`SendMode::encode`] turns the typed text into the bytes to write
//! (raw mode reads `{key:NAME}` tokens, see [`SendMode::encode_raw`]).
//! The tab type `T` is the caller's (the GUI's tab id); this crate only needs it to be `Copy`.
//!
//! Named groups are [`BroadcastGroup`]s of saved session ids (stored by the store layer), not tab ids:
//! tab ids do not outlive a run, session ids do, so a group finds its members again by the
//! session each open tab was connected from.

use std::collections::HashSet;
use std::hash::Hash;

use serde::{Deserialize, Serialize};

use crate::button_bar::{KeyToken, Piece};
use crate::model::{BroadcastGroup, BroadcastGroupId, SessionId};
use crate::storage::Versioned;

/// Most lines the command history keeps; the oldest is dropped first.
pub const HISTORY_CAP: usize = 100;

/// More targets than this need a confirmation before a send, unless the user changed it; 0 never
/// asks.
pub const DEFAULT_CONFIRM_THRESHOLD: usize = 1;

/// Which sessions a send goes to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SendTarget<T> {
    /// The active tab of the focused tile.
    CurrentTab,
    /// Every session tab of the window.
    AllTabsInWindow,
    /// The tab showing in each tile.
    AllTilesInView,
    /// A transient, hand-picked set of tabs.
    Selected(Vec<T>),
    /// A saved [`BroadcastGroup`].
    Group(BroadcastGroupId),
}

/// What is open right now, as the caller sees it. Every list is in display order.
#[derive(Clone, Debug)]
pub struct TargetContext<T> {
    /// The active tab of the focused tile.
    pub current: Option<T>,
    /// Every session tab of the window.
    pub window_tabs: Vec<T>,
    /// The tab showing in each tile.
    pub view_tabs: Vec<T>,
    /// The saved session each tab was connected from; tabs of quick connects are absent.
    pub saved_sessions: Vec<(T, SessionId)>,
}

impl<T> Default for TargetContext<T> {
    fn default() -> Self {
        Self {
            current: None,
            window_tabs: Vec::new(),
            view_tabs: Vec::new(),
            saved_sessions: Vec::new(),
        }
    }
}

impl<T: Copy + Eq + Hash> SendTarget<T> {
    /// The tabs a send goes to, in display order without repeats: the tabs the target names that
    /// are open, minus `excluded`. An unknown group resolves to nothing.
    pub fn resolve(
        &self,
        context: &TargetContext<T>,
        groups: &[BroadcastGroup],
        excluded: &HashSet<T>,
    ) -> Vec<T> {
        let named: Vec<T> = match self {
            Self::CurrentTab => context.current.into_iter().collect(),
            Self::AllTabsInWindow => context.window_tabs.clone(),
            Self::AllTilesInView => context.view_tabs.clone(),
            Self::Selected(tabs) => context
                .window_tabs
                .iter()
                .copied()
                .filter(|tab| tabs.contains(tab))
                .collect(),
            Self::Group(id) => groups
                .iter()
                .find(|group| group.id == *id)
                .map(|group| {
                    context
                        .saved_sessions
                        .iter()
                        .filter(|(_, session)| group.session_ids.contains(session))
                        .map(|(tab, _)| *tab)
                        .collect()
                })
                .unwrap_or_default(),
        };
        let mut seen = HashSet::new();
        named
            .into_iter()
            .filter(|tab| !excluded.contains(tab) && seen.insert(*tab))
            .collect()
    }
}

/// The line terminator of a line-mode send: what the remote shell expects for Enter.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum LineEnding {
    /// What the Enter key sends on a terminal.
    #[default]
    Cr,
    Lf,
    CrLf,
}

impl LineEnding {
    pub const ALL: [LineEnding; 3] = [Self::Cr, Self::Lf, Self::CrLf];

    pub const fn bytes(self) -> &'static [u8] {
        match self {
            Self::Cr => b"\r",
            Self::Lf => b"\n",
            Self::CrLf => b"\r\n",
        }
    }
}

/// How typed text becomes bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendMode {
    /// Every line of the text followed by the line ending, as if typed and Enter pressed; a text
    /// of several lines runs several commands.
    Line(LineEnding),
    /// The text as key input with no terminator, so a line is not completed. `{key:ctrl-c}`
    /// style tokens send keys; see [`SendMode::encode_raw`].
    Raw,
}

/// Why raw text cannot be sent. Positions count characters from 1.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RawError {
    #[error("`{{` at position {0} is never closed (write `{{{{` for a literal brace)")]
    Unclosed(usize),
    #[error(
        "`{{` at position {0} does not start a `{{key:NAME}}` token (write `{{{{` for a brace)"
    )]
    NotAKey(usize),
    #[error("`{name}` at position {position} is not a key name")]
    UnknownKey { name: String, position: usize },
    #[error("`}}` at position {0} closes nothing (write `}}}}` for a literal brace)")]
    UnmatchedClose(usize),
}

impl SendMode {
    /// The bytes to write. Line mode sends each line of the text as typed plus the ending (see
    /// [`SendMode::lines`]); raw mode reads key tokens and rejects text it cannot read rather
    /// than sending it.
    pub fn encode(self, text: &str) -> Result<Vec<u8>, RawError> {
        match self {
            Self::Line(ending) => {
                let mut bytes = Vec::with_capacity(text.len() + ending.bytes().len());
                for line in Self::lines(text) {
                    bytes.extend_from_slice(line.as_bytes());
                    bytes.extend_from_slice(ending.bytes());
                }
                Ok(bytes)
            }
            Self::Raw => Self::encode_raw(text),
        }
    }

    /// The lines of a line-mode text: it is split at `\n` (a `\r\n` counts as one separator), the
    /// empty line a trailing newline leaves is dropped and an empty line in the middle stays. A
    /// text without a newline is one line, whatever it holds.
    pub fn lines(text: &str) -> impl Iterator<Item = &str> {
        let mut lines: Vec<&str> = text
            .split('\n')
            .map(|line| line.strip_suffix('\r').unwrap_or(line))
            .collect();
        if lines.len() > 1 && lines.last() == Some(&"") {
            lines.pop();
        }
        lines.into_iter()
    }

    /// The text byte for byte, plus the ending in line mode, with no token reading. For callers
    /// that must not reinterpret braces (the automation API).
    pub fn encode_verbatim(self, text: &str) -> Vec<u8> {
        let mut bytes = text.as_bytes().to_vec();
        if let Self::Line(ending) = self {
            bytes.extend_from_slice(ending.bytes());
        }
        bytes
    }

    /// Reads raw text: `{key:NAME}` becomes the key's bytes (see [`KeyToken`]), `{{` and `}}`
    /// are literal braces, anything else is sent as typed. A `{` or `}` that is none of these
    /// is an error, never sent by accident.
    pub fn encode_raw(text: &str) -> Result<Vec<u8>, RawError> {
        let mut bytes = Vec::with_capacity(text.len());
        for piece in Self::raw_pieces(text)? {
            match piece {
                Piece::Text(text) => bytes.extend_from_slice(text.as_bytes()),
                Piece::Key(key) => bytes.extend(key.bytes()),
            }
        }
        Ok(bytes)
    }

    /// What a session that takes keys rather than bytes (VNC) is sent: each line is its text and
    /// an Enter press whatever the line ending, raw text is read as [`SendMode::encode_raw`] does.
    pub fn pieces(self, text: &str) -> Result<Vec<Piece<'_>>, RawError> {
        match self {
            Self::Line(_) => Ok(Self::lines(text)
                .flat_map(|line| [Piece::Text(line.into()), Piece::Key(KeyToken::Enter)])
                .collect()),
            Self::Raw => Self::raw_pieces(text),
        }
    }

    pub(crate) fn raw_pieces(text: &str) -> Result<Vec<Piece<'_>>, RawError> {
        let position = |at: usize| text[..at].chars().count() + 1;
        let mut pieces = Vec::new();
        let mut run = String::new();
        let mut chars = text.char_indices().peekable();
        while let Some((at, c)) = chars.next() {
            match c {
                '{' | '}' if chars.next_if(|&(_, next)| next == c).is_some() => run.push(c),
                '{' => {
                    let body = &text[at + 1..];
                    let end = body.find('}').ok_or(RawError::Unclosed(position(at)))?;
                    let name = body[..end]
                        .strip_prefix("key:")
                        .ok_or(RawError::NotAKey(position(at)))?;
                    let key = KeyToken::parse(name).ok_or_else(|| RawError::UnknownKey {
                        name: name.to_owned(),
                        position: position(at),
                    })?;
                    if !run.is_empty() {
                        pieces.push(Piece::Text(std::mem::take(&mut run).into()));
                    }
                    pieces.push(Piece::Key(key));
                    while chars.next_if(|&(i, _)| i <= at + 1 + end).is_some() {}
                }
                '}' => return Err(RawError::UnmatchedClose(position(at))),
                other => run.push(other),
            }
        }
        if !run.is_empty() {
            pieces.push(Piece::Text(run.into()));
        }
        Ok(pieces)
    }
}

/// Previously sent lines, newest first, never more than [`HISTORY_CAP`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CommandHistory(Vec<String>);

impl CommandHistory {
    /// Records `line` as the newest entry; a blank line is ignored and an earlier copy moves up.
    pub fn push(&mut self, line: &str) {
        if line.trim().is_empty() {
            return;
        }
        self.0.retain(|entry| entry != line);
        self.0.insert(0, line.to_owned());
        self.0.truncate(HISTORY_CAP);
    }

    pub fn entries(&self) -> &[String] {
        &self.0
    }

    pub fn clear(&mut self) {
        self.0.clear();
    }
}

/// Which way an Up or Down key walks through the history.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecallStep {
    /// Toward earlier lines (Up).
    Older,
    /// Toward the line being typed (Down).
    Newer,
}

/// Walking back through a [`CommandHistory`] like a shell: remembers where the walk is and the
/// line that was being typed when it began.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Recall {
    /// Index into the history entries; `None` while the user is on their own line.
    position: Option<usize>,
    draft: String,
}

impl Recall {
    /// Steps through `history` from the line `current`. Returns the text the input should now
    /// hold, or `None` when nothing changes (empty history, past the oldest line, or not
    /// recalling when going newer).
    pub fn step(
        &mut self,
        step: RecallStep,
        history: &CommandHistory,
        current: &str,
    ) -> Option<String> {
        let entries = history.entries();
        let position = self.position.filter(|position| *position < entries.len());
        let next = match (step, position) {
            (RecallStep::Older, None) if !entries.is_empty() => {
                self.draft = current.to_owned();
                0
            }
            (RecallStep::Older, Some(at)) if at + 1 < entries.len() => at + 1,
            (RecallStep::Newer, Some(at)) if at > 0 => at - 1,
            (RecallStep::Newer, Some(_)) => {
                self.position = None;
                return Some(std::mem::take(&mut self.draft));
            }
            _ => return None,
        };
        self.position = Some(next);
        Some(entries[next].clone())
    }

    /// Leaves recall: the next walk starts again from the newest line.
    pub fn reset(&mut self) {
        self.position = None;
        self.draft.clear();
    }
}

/// What the command panel keeps between runs (one file in the config directory).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct BroadcastPrefs {
    pub schema_version: u32,
    pub line_ending: LineEnding,
    /// A send to more targets than this waits for a confirmation; 0 never asks.
    pub confirm_threshold: usize,
    /// Whether sent lines are kept in `history` (and so in the file). Off keeps passwords out.
    pub record_history: bool,
    pub history: CommandHistory,
    /// The height in logical pixels the user gave the drawer's text box; none keeps the default.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub editor_height: Option<f32>,
}

impl BroadcastPrefs {
    pub const PREFS_SCHEMA_VERSION: u32 = 1;

    /// Whether a send to `targets` sessions needs a confirmation first.
    pub fn needs_confirmation(&self, targets: usize) -> bool {
        self.confirm_threshold > 0 && targets > self.confirm_threshold
    }

    /// Cuts a hand-edited history to [`HISTORY_CAP`] and drops an unusable text box height.
    #[must_use]
    pub fn sanitized(mut self) -> Self {
        self.history.0.truncate(HISTORY_CAP);
        self.editor_height = self
            .editor_height
            .filter(|height| height.is_finite() && *height > 0.0);
        self
    }
}

impl Default for BroadcastPrefs {
    fn default() -> Self {
        Self {
            schema_version: Self::PREFS_SCHEMA_VERSION,
            line_ending: LineEnding::default(),
            confirm_threshold: DEFAULT_CONFIRM_THRESHOLD,
            record_history: true,
            history: CommandHistory::default(),
            editor_height: None,
        }
    }
}

impl Versioned for BroadcastPrefs {
    const SCHEMA_VERSION: u32 = BroadcastPrefs::PREFS_SCHEMA_VERSION;

    fn schema_version(&self) -> u32 {
        self.schema_version
    }
}

#[cfg(test)]
mod tests {
    use crate::storage::{SingletonStore, TypedStore};

    use super::*;

    fn group(name: &str, sessions: &[SessionId]) -> BroadcastGroup {
        BroadcastGroup {
            id: BroadcastGroupId::random(),
            name: name.to_owned(),
            session_ids: sessions.to_vec(),
            schema_version: BroadcastGroup::SCHEMA_VERSION,
        }
    }

    fn context(tabs: &[u32]) -> TargetContext<u32> {
        TargetContext {
            current: tabs.first().copied(),
            window_tabs: tabs.to_vec(),
            view_tabs: tabs.iter().copied().take(2).collect(),
            saved_sessions: Vec::new(),
        }
    }

    #[test]
    fn a_target_names_the_matching_open_tabs() {
        let ctx = context(&[1, 2, 3]);
        let none = HashSet::new();

        let of = |target: SendTarget<u32>| target.resolve(&ctx, &[], &none);

        assert_eq!(of(SendTarget::CurrentTab), [1]);
        assert_eq!(of(SendTarget::AllTabsInWindow), [1, 2, 3]);
        assert_eq!(of(SendTarget::AllTilesInView), [1, 2]);
        // Tab 9 is not open, and the result follows the window's order, not the pick order.
        assert_eq!(of(SendTarget::Selected(vec![3, 9, 2, 3])), [2, 3]);
    }

    #[test]
    fn an_excluded_tab_is_left_out_of_every_kind_of_target() {
        let ctx = context(&[1, 2, 3]);
        let excluded = HashSet::from([1]);

        assert_eq!(
            SendTarget::AllTabsInWindow.resolve(&ctx, &[], &excluded),
            [2, 3]
        );
        assert!(
            SendTarget::CurrentTab
                .resolve(&ctx, &[], &excluded)
                .is_empty()
        );
        assert_eq!(
            SendTarget::Selected(vec![1, 2]).resolve(&ctx, &[], &excluded),
            [2]
        );
    }

    #[test]
    fn a_group_resolves_to_the_open_tabs_of_its_saved_sessions() {
        let (core, edge, other) = (
            SessionId::random(),
            SessionId::random(),
            SessionId::random(),
        );
        let groups = [group("core", &[core, edge])];
        let mut ctx = context(&[1, 2, 3, 4]);
        // Tab 4 is a quick connect; tab 3 belongs to a session outside the group.
        ctx.saved_sessions = vec![(1, core), (2, edge), (3, other)];

        let target = SendTarget::Group(groups[0].id);

        assert_eq!(target.resolve(&ctx, &groups, &HashSet::new()), [1, 2]);
        assert_eq!(target.resolve(&ctx, &groups, &HashSet::from([2])), [1]);
        assert!(
            SendTarget::Group(BroadcastGroupId::random())
                .resolve(&ctx, &groups, &HashSet::new())
                .is_empty(),
            "an unknown group has no members"
        );
    }

    #[test]
    fn a_group_survives_a_restart_and_finds_its_tabs_under_new_tab_ids() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (core, edge) = (SessionId::random(), SessionId::random());
        let saved = group("core", &[core, edge]);
        TypedStore::<BroadcastGroup>::open(dir.path(), 3)
            .expect("open")
            .save(&saved)
            .expect("save");

        // A new run: a new store handle, and tab ids numbered afresh.
        let store = TypedStore::<BroadcastGroup>::open(dir.path(), 3).expect("reopen");
        let loaded = store.load(saved.id).expect("load").into_value();
        let mut ctx = context(&[7, 8, 9]);
        ctx.saved_sessions = vec![(8, edge), (9, core)];

        assert_eq!(loaded, saved);
        assert_eq!(
            SendTarget::Group(loaded.id).resolve(&ctx, &[loaded], &HashSet::new()),
            [8, 9]
        );
    }

    #[test]
    fn a_line_gets_its_ending_and_raw_keys_do_not() {
        let text = "show version";

        let encode = |mode: SendMode| mode.encode(text).expect("plain text");

        assert_eq!(encode(SendMode::Line(LineEnding::Cr)), b"show version\r");
        assert_eq!(encode(SendMode::Line(LineEnding::Lf)), b"show version\n");
        assert_eq!(
            encode(SendMode::Line(LineEnding::CrLf)),
            b"show version\r\n"
        );
        assert_eq!(encode(SendMode::Raw), b"show version");
        assert_ne!(
            encode(SendMode::Raw),
            encode(SendMode::Line(LineEnding::default()))
        );
    }

    #[test]
    fn a_line_and_the_verbatim_encoding_leave_braces_alone() {
        let text = "echo {key:up} }";

        assert_eq!(
            SendMode::Line(LineEnding::Cr).encode(text).expect("line"),
            b"echo {key:up} }\r"
        );
        assert_eq!(SendMode::Raw.encode_verbatim(text), text.as_bytes());
        assert_eq!(
            SendMode::Line(LineEnding::Lf).encode_verbatim(text),
            b"echo {key:up} }\n"
        );
    }

    fn raw(text: &str) -> Result<Vec<u8>, RawError> {
        SendMode::Raw.encode(text)
    }

    fn line(ending: LineEnding, text: &str) -> Vec<u8> {
        SendMode::Line(ending)
            .encode(text)
            .expect("line mode reads any text")
    }

    #[test]
    fn every_line_of_a_multi_line_text_gets_the_ending() {
        assert_eq!(line(LineEnding::Cr, "a"), b"a\r");
        assert_eq!(line(LineEnding::Cr, "a\nb"), b"a\rb\r");
        assert_eq!(line(LineEnding::CrLf, "a\nb"), b"a\r\nb\r\n");
        assert_eq!(line(LineEnding::Lf, "a\nb\nc"), b"a\nb\nc\n");
    }

    #[test]
    fn a_trailing_newline_adds_no_line_a_crlf_is_one_separator_and_empty_lines_stay() {
        assert_eq!(line(LineEnding::Cr, "a\n"), b"a\r");
        assert_eq!(line(LineEnding::Cr, "a\r\nb\r\n"), b"a\rb\r");
        assert_eq!(line(LineEnding::Cr, "a\n\nb"), b"a\r\rb\r");
        assert_eq!(
            line(LineEnding::Cr, ""),
            b"\r",
            "an empty box is one Enter, as before"
        );
        assert_eq!(line(LineEnding::Cr, "\n"), b"\r");
    }

    #[test]
    fn a_multi_line_text_is_one_text_and_enter_pair_per_line_for_vnc() {
        assert_eq!(
            SendMode::Line(LineEnding::Cr).pieces("a\n\nb\n"),
            Ok(vec![
                Piece::Text("a".into()),
                Piece::Key(KeyToken::Enter),
                Piece::Text("".into()),
                Piece::Key(KeyToken::Enter),
                Piece::Text("b".into()),
                Piece::Key(KeyToken::Enter),
            ])
        );
    }

    #[test]
    fn raw_mode_and_the_verbatim_encoding_send_a_newline_as_typed() {
        assert_eq!(raw("a\nb").expect("raw"), b"a\nb");
        assert_eq!(
            SendMode::Raw.pieces("a\nb"),
            Ok(vec![Piece::Text("a\nb".into())])
        );
        assert_eq!(
            SendMode::Line(LineEnding::Cr).encode_verbatim("a\nb"),
            b"a\nb\r",
            "the automation API keeps its bytes"
        );
    }

    #[test]
    fn raw_key_tokens_send_the_key_bytes() {
        assert_eq!(raw("{key:ctrl-c}").expect("ctrl-c"), [0x03]);
        assert_eq!(raw("{key:f5}").expect("f5"), b"\x1b[15~");
        assert_eq!(raw("{key:up}").expect("up"), b"\x1b[A");
        assert_eq!(raw("{key:Ctrl+D}").expect("case and plus"), [0x04]);
        assert_eq!(
            raw("q{key:esc}:wq{key:enter}").expect("mixed"),
            b"q\x1b:wq\r"
        );
        assert_eq!(raw("héllo ✓").expect("utf-8"), "héllo ✓".as_bytes());
        assert_eq!(raw("").expect("empty"), b"");
    }

    #[test]
    fn a_line_is_its_text_and_an_enter_key_whatever_the_ending() {
        for ending in LineEnding::ALL {
            assert_eq!(
                SendMode::Line(ending).pieces("ls -l").expect("line"),
                [Piece::Text("ls -l".into()), Piece::Key(KeyToken::Enter)]
            );
        }
        assert_eq!(
            SendMode::Line(LineEnding::Cr)
                .pieces("echo {key:up}")
                .expect("braces are text in a line"),
            [
                Piece::Text("echo {key:up}".into()),
                Piece::Key(KeyToken::Enter)
            ]
        );
    }

    #[test]
    fn raw_text_is_text_and_key_pieces_in_order() {
        assert_eq!(
            SendMode::Raw.pieces("q{key:esc}:w{{x}}{key:ctrl-c}"),
            Ok(vec![
                Piece::Text("q".into()),
                Piece::Key(KeyToken::Esc),
                Piece::Text(":w{x}".into()),
                Piece::Key(KeyToken::Ctrl('c')),
            ])
        );
        assert_eq!(SendMode::Raw.pieces(""), Ok(Vec::new()));
        assert_eq!(
            SendMode::Raw.pieces("{key:nope}"),
            Err(RawError::UnknownKey {
                name: "nope".to_owned(),
                position: 1
            })
        );
    }

    #[test]
    fn doubled_braces_are_literal_braces() {
        assert_eq!(raw("{{key:up}}").expect("literal"), b"{key:up}");
        assert_eq!(raw("{{{{}}}}").expect("four"), b"{{}}");
        assert_eq!(raw("{{{key:tab}}}").expect("literal then key"), b"{\t}");
    }

    #[test]
    fn raw_text_that_cannot_be_read_is_an_error_naming_the_position() {
        assert_eq!(
            raw("ab{key:nope}"),
            Err(RawError::UnknownKey {
                name: "nope".to_owned(),
                position: 3
            })
        );
        assert_eq!(raw("é{x}"), Err(RawError::NotAKey(2)));
        assert_eq!(raw("{delay:1s}"), Err(RawError::NotAKey(1)));
        assert_eq!(raw("{}"), Err(RawError::NotAKey(1)));
        assert_eq!(raw("a{key:up"), Err(RawError::Unclosed(2)));
        assert_eq!(raw("{"), Err(RawError::Unclosed(1)));
        assert_eq!(raw("ab}"), Err(RawError::UnmatchedClose(3)));
        assert_eq!(raw("{key:up}}"), Err(RawError::UnmatchedClose(9)));
        assert!(
            raw("x{key:nope}")
                .expect_err("error")
                .to_string()
                .contains("position 2")
        );
    }

    #[test]
    fn a_long_run_of_tokens_is_read_in_one_pass() {
        let tokens = 10_000;
        let bytes = raw(&"{key:f5}".repeat(tokens)).expect("tokens");
        assert_eq!(bytes.len(), tokens * 5);
        assert_eq!(raw(&"{".repeat(2 * tokens)).expect("braces").len(), tokens);
        assert!(raw(&"{key:up".repeat(tokens)).is_err());
    }

    #[test]
    fn history_is_newest_first_without_repeats_and_capped() {
        let mut history = CommandHistory::default();
        history.push("first");
        history.push("   ");
        history.push("second");
        history.push("first");

        assert_eq!(history.entries(), ["first", "second"]);

        for n in 0..HISTORY_CAP + 20 {
            history.push(&format!("line {n}"));
        }
        assert_eq!(history.entries().len(), HISTORY_CAP);
        assert_eq!(
            history.entries()[0],
            format!("line {}", HISTORY_CAP + 19),
            "the newest survives"
        );
        assert!(!history.entries().iter().any(|line| line == "first"));
    }

    #[test]
    fn prefs_and_history_round_trip_through_the_store() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut prefs = BroadcastPrefs {
            line_ending: LineEnding::CrLf,
            confirm_threshold: 2,
            ..BroadcastPrefs::default()
        };
        prefs.history.push("uptime");
        SingletonStore::<BroadcastPrefs>::open(dir.path(), "command-panel.toml", 3)
            .expect("open")
            .save(&prefs)
            .expect("save");

        let loaded = SingletonStore::<BroadcastPrefs>::open(dir.path(), "command-panel.toml", 3)
            .expect("reopen")
            .load()
            .expect("load")
            .into_value();

        assert_eq!(loaded, prefs);
    }

    #[test]
    fn a_prefs_file_from_before_the_record_switch_still_records() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            dir.path().join("command-panel.toml"),
            "schema_version = 1\nconfirm_threshold = 4\nhistory = [\"uptime\"]\n",
        )
        .expect("write");

        let loaded = SingletonStore::<BroadcastPrefs>::open(dir.path(), "command-panel.toml", 3)
            .expect("open")
            .load()
            .expect("load")
            .into_value();

        assert!(loaded.record_history);
        assert_eq!(loaded.history.entries(), ["uptime"]);
    }

    #[test]
    fn the_text_box_height_survives_a_restart_and_an_old_file_has_none() {
        let dir = tempfile::tempdir().expect("tempdir");
        let open = || {
            SingletonStore::<BroadcastPrefs>::open(dir.path(), "command-panel.toml", 3)
                .expect("open")
        };
        std::fs::write(
            dir.path().join("command-panel.toml"),
            "schema_version = 1\nconfirm_threshold = 4\n",
        )
        .expect("write");
        let old = open().load().expect("load").into_value();
        assert_eq!(old.editor_height, None);

        let prefs = BroadcastPrefs {
            editor_height: Some(87.5),
            ..BroadcastPrefs::default()
        };
        open().save(&prefs).expect("save");

        assert_eq!(open().load().expect("load").into_value(), prefs);
    }

    #[test]
    fn an_unusable_text_box_height_is_dropped_when_sanitizing() {
        let sanitized = |editor_height| {
            BroadcastPrefs {
                editor_height,
                ..BroadcastPrefs::default()
            }
            .sanitized()
            .editor_height
        };

        assert_eq!(sanitized(Some(f32::NAN)), None);
        assert_eq!(sanitized(Some(f32::INFINITY)), None);
        assert_eq!(sanitized(Some(-4.0)), None);
        assert_eq!(sanitized(Some(0.0)), None);
        assert_eq!(sanitized(Some(60.0)), Some(60.0));
        assert_eq!(sanitized(None), None);
    }

    #[test]
    fn the_record_switch_survives_a_restart() {
        let dir = tempfile::tempdir().expect("tempdir");
        let prefs = BroadcastPrefs {
            record_history: false,
            ..BroadcastPrefs::default()
        };
        let store = SingletonStore::<BroadcastPrefs>::open(dir.path(), "command-panel.toml", 3)
            .expect("open");
        store.save(&prefs).expect("save");

        assert!(!store.load().expect("load").into_value().record_history);
    }

    fn history_of(lines: &[&str]) -> CommandHistory {
        let mut history = CommandHistory::default();
        for line in lines.iter().rev() {
            history.push(line);
        }
        history
    }

    #[test]
    fn up_and_down_walk_the_history_and_return_to_the_draft() {
        let history = history_of(&["newest", "middle", "oldest"]);
        let mut recall = Recall::default();

        assert_eq!(
            recall.step(RecallStep::Older, &history, "dra"),
            Some("newest".to_owned())
        );
        assert_eq!(
            recall.step(RecallStep::Older, &history, "newest"),
            Some("middle".to_owned())
        );
        assert_eq!(
            recall.step(RecallStep::Older, &history, "middle"),
            Some("oldest".to_owned())
        );
        assert_eq!(
            recall.step(RecallStep::Older, &history, "oldest"),
            None,
            "the oldest line is the end"
        );
        assert_eq!(
            recall.step(RecallStep::Newer, &history, "oldest"),
            Some("middle".to_owned())
        );
        assert_eq!(
            recall.step(RecallStep::Newer, &history, "middle"),
            Some("newest".to_owned())
        );
        assert_eq!(
            recall.step(RecallStep::Newer, &history, "newest"),
            Some("dra".to_owned()),
            "past the newest line the draft comes back"
        );
        assert_eq!(recall.step(RecallStep::Newer, &history, "dra"), None);
    }

    #[test]
    fn recall_does_nothing_without_history_or_without_a_walk() {
        let mut recall = Recall::default();

        assert_eq!(
            recall.step(RecallStep::Older, &CommandHistory::default(), "x"),
            None
        );
        assert_eq!(
            recall.step(RecallStep::Newer, &history_of(&["a"]), "x"),
            None,
            "Down on your own line has nowhere to go"
        );
    }

    #[test]
    fn an_edit_or_a_new_line_restarts_the_walk_from_the_newest_line() {
        let mut history = history_of(&["b", "a"]);
        let mut recall = Recall::default();
        recall.step(RecallStep::Older, &history, "");
        recall.step(RecallStep::Older, &history, "b");

        recall.reset();
        assert_eq!(
            recall.step(RecallStep::Older, &history, "edited"),
            Some("b".to_owned())
        );

        // A repeat of an older line moves to the top and the cap drops the oldest: indexes
        // stay inside the history and the walk starts again at the newest.
        recall.reset();
        history.push("a");
        assert_eq!(
            recall.step(RecallStep::Older, &history, ""),
            Some("a".to_owned())
        );
        assert_eq!(
            recall.step(RecallStep::Newer, &history, "a"),
            Some(String::new())
        );
    }

    #[test]
    fn a_walk_position_past_a_shrunk_history_is_treated_as_no_walk() {
        let mut history = history_of(&["c", "b", "a"]);
        let mut recall = Recall::default();
        for _ in 0..3 {
            recall.step(RecallStep::Older, &history, "d");
        }

        history.clear();

        assert_eq!(recall.step(RecallStep::Older, &history, "d"), None);
        assert_eq!(recall.step(RecallStep::Newer, &history, "d"), None);
    }

    #[test]
    fn the_confirmation_starts_above_the_threshold() {
        let prefs = BroadcastPrefs {
            confirm_threshold: 3,
            ..BroadcastPrefs::default()
        };

        assert!(!prefs.needs_confirmation(3));
        assert!(prefs.needs_confirmation(4));
    }

    #[test]
    fn by_default_a_send_to_two_or_more_sessions_asks_and_one_does_not() {
        let prefs = BroadcastPrefs::default();

        assert_eq!(prefs.confirm_threshold, 1);
        assert!(!prefs.needs_confirmation(1));
        assert!(prefs.needs_confirmation(2));
    }

    #[test]
    fn a_threshold_of_zero_never_asks() {
        let prefs = BroadcastPrefs {
            confirm_threshold: 0,
            ..BroadcastPrefs::default()
        };

        assert!(!prefs.needs_confirmation(1));
        assert!(!prefs.needs_confirmation(100));
    }

    #[test]
    fn a_stored_threshold_is_kept_and_a_missing_one_gets_the_new_default() {
        let dir = tempfile::tempdir().expect("tempdir");
        let open = || SingletonStore::<BroadcastPrefs>::open(dir.path(), "command-panel.toml", 3);
        let load = |text: &str| {
            std::fs::write(dir.path().join("command-panel.toml"), text).expect("write");
            open().expect("open").load().expect("load").into_value()
        };

        assert_eq!(
            load("schema_version = 1\nconfirm_threshold = 5\n").confirm_threshold,
            5
        );
        assert_eq!(
            load("schema_version = 1\nconfirm_threshold = 0\n").confirm_threshold,
            0
        );
        let fresh = load("schema_version = 1\n");
        assert_eq!(fresh.confirm_threshold, 1);

        open().expect("open").save(&fresh).expect("save");
        let text = std::fs::read_to_string(dir.path().join("command-panel.toml")).expect("read");
        assert!(text.contains("schema_version = 1"), "{text}");
        assert!(text.contains("confirm_threshold = 1"), "{text}");
    }
}
