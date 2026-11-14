//! The failure panel of a session tab ([`FailurePanel`]) and what it reports
//! ([`FailureReport`]): why the session is down in a few words, the error cleaned to fit the
//! panel, Retry and the tab's own actions, and `Show detail`, which hands the whole report (the
//! untruncated error) to whoever shows it.

use iced::Element;
use iced::widget::{column, row, text};
use transitus_proto::restriction::Restriction;

use super::annotated::annotate;
use super::connecting::centred_card;
use super::ui::{ButtonKind, WindowHeader};
use crate::session::status_bar::clean_remote_text;
use crate::settings_screen::RowId;
use crate::strings;
use crate::style;

/// The `Show detail` button.
pub const SHOW_DETAIL_ID: &str = "failure-show-detail";
/// The Retry button of a terminal tab's panel.
pub const RETRY_ID: &str = "failure-retry";
/// The Open settings button of a failure a user setting is behind.
pub const OPEN_SETTINGS_ID: &str = "failure-open-settings";
/// Longest error shown on the panel, in characters; the detail keeps all of it.
const MAX_SHORT: usize = 300;

/// Why a session is down, as the panel heads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailureReason {
    /// The connect did not finish within the protocol's connect timeout.
    TimedOut,
    ConnectFailed,
    /// The server refused the credentials or the account.
    SignInFailed,
    /// The server's identity (certificate, key) was not trusted.
    Untrusted,
    ConnectionLost,
    Protocol,
    KeepaliveFailed,
    /// The session could not be started at all.
    NotStarted,
    /// Closed without an error.
    Closed,
    /// The user cancelled the connect.
    Cancelled,
}

impl FailureReason {
    pub fn heading(self) -> &'static str {
        strings::failure_heading(self)
    }
}

/// What went wrong with a session: the reason, the error as the panel shows it, and the whole
/// error for a detail view.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FailureReport {
    pub reason: FailureReason,
    /// One cleaned line, cut to fit the panel.
    pub short: String,
    /// The whole error as it came, untruncated.
    pub detail: String,
    /// The error cleaned to one line for the quiet `Details` line under `short`; set when
    /// `short` explains the error in plain words and does not show it.
    pub note: Option<String>,
    /// The setting that refused the connection, when one did.
    pub blocked_by: Option<Restriction>,
}

impl FailureReport {
    /// A report whose panel line is `detail` cleaned to one line.
    pub fn new(reason: FailureReason, detail: impl Into<String>) -> Self {
        let detail = detail.into();
        Self {
            reason,
            short: clean_remote_text(&detail, MAX_SHORT),
            detail,
            note: None,
            blocked_by: None,
        }
    }

    /// The report of a failure `restriction` is behind.
    pub fn with_restriction(mut self, restriction: Restriction) -> Self {
        self.blocked_by = Some(restriction);
        self
    }

    /// The Settings row that lifts the restriction behind the failure, when the user can.
    pub fn settings_row(&self) -> Option<RowId> {
        self.blocked_by.as_ref().and_then(RowId::lifting)
    }

    /// The panel says `sentence` in plain words and keeps the error as its `Details` line.
    pub fn explained(mut self, sentence: &str) -> Self {
        self.short = clean_remote_text(sentence, MAX_SHORT);
        self.note = Some(clean_remote_text(&self.detail, MAX_SHORT));
        self
    }

    /// The panel shows `short` instead of the cleaned detail.
    pub fn with_short(mut self, short: impl Into<String>) -> Self {
        self.short = short.into();
        self
    }

    /// The panel shows `line`, cleaned and cut like the detail, instead of the detail.
    pub fn with_line(mut self, line: &str) -> Self {
        self.short = clean_remote_text(line, MAX_SHORT);
        self
    }
}

/// Whether an error says a connect ran out of time: the SSH, Telnet, RDP and VNC connect
/// timeouts all word it "timed out after"; an unanswered prompt does not.
pub fn says_timed_out(error: &str) -> bool {
    error.contains("timed out after")
}

/// The centred panel of a session that is down: reason, error line, hint, then the actions
/// (the first is the primary one) and `Show detail`.
pub struct FailurePanel<'a, M> {
    report: FailureReport,
    hint: Option<&'a str>,
    actions: Vec<(&'static str, &'static str, M)>,
    show_detail: M,
}

impl<'a, M: Clone + 'a> FailurePanel<'a, M> {
    /// `show_detail` is what the `Show detail` button sends.
    pub fn new(report: FailureReport, show_detail: M) -> Self {
        Self {
            report,
            hint: None,
            actions: Vec::new(),
            show_detail,
        }
    }

    /// A line of advice under the error.
    pub fn hint(mut self, hint: Option<&'a str>) -> Self {
        self.hint = hint;
        self
    }

    /// A button before `Show detail`, with widget id `id`.
    pub fn action(mut self, label: &'static str, id: &'static str, message: M) -> Self {
        self.actions.push((label, id, message));
        self
    }

    /// `Open settings` at `row` (see [`FailureReport::settings_row`]), when there is one; added
    /// first, it is the primary action, since retrying meets the same setting.
    pub fn open_settings(self, row: Option<RowId>, open: impl FnOnce(RowId) -> M) -> Self {
        match row {
            Some(row) => self.action(strings::FAILURE_OPEN_SETTINGS, OPEN_SETTINGS_ID, open(row)),
            None => self,
        }
    }

    pub fn view(self) -> Element<'a, M> {
        let mut lines =
            column![WindowHeader::new(self.report.reason.heading())].spacing(style::SPACE_SM);
        if !self.report.short.is_empty() {
            lines = lines.push(text(self.report.short.clone()).style(crate::theme::secondary_text));
        }
        if let Some(note) = &self.report.note {
            lines = lines.push(
                text(strings::failure_details(note))
                    .size(style::TEXT_SM)
                    .style(crate::theme::secondary_text),
            );
        }
        if let Some(hint) = self.hint {
            lines = lines.push(text(hint).style(crate::theme::secondary_text));
        }
        let mut buttons = row![].spacing(style::SPACE_SM);
        for (index, (label, id, message)) in self.actions.into_iter().enumerate() {
            let kind = if index == 0 {
                ButtonKind::Primary
            } else {
                ButtonKind::Secondary
            };
            buttons = buttons.push(kind.button(label).id(id).on_press(message));
        }
        buttons = buttons.push(
            ButtonKind::Secondary
                .button(strings::FAILURE_SHOW_DETAIL)
                .id(SHOW_DETAIL_ID)
                .on_press(self.show_detail),
        );
        annotate(centred_card(lines.push(buttons)), self.report)
    }
}

#[cfg(test)]
pub(crate) mod probe {
    use iced::Element;

    use super::FailureReport;
    use crate::widgets::annotated::probe::collect;

    /// The failure panels `view` shows.
    pub fn reports<M: 'static>(view: Element<'_, M>) -> Vec<FailureReport> {
        collect::<FailureReport, M>(view)
    }
}

#[cfg(test)]
mod tests {
    use iced::keyboard::key::Named;

    use super::*;
    use crate::dialogs::keys::harness::Ui;
    use crate::widgets::annotated::probe::collect;
    use crate::widgets::ui::Part;

    #[test]
    fn the_panel_line_is_cleaned_and_cut_but_the_detail_keeps_everything() {
        let long = format!("could not connect:\n  {}", "x".repeat(MAX_SHORT * 2));
        let report = FailureReport::new(FailureReason::ConnectFailed, long.clone());
        assert_eq!(report.detail, long);
        assert!(!report.short.contains('\n'));
        assert!(report.short.chars().count() <= MAX_SHORT + 1);
        assert!(report.short.ends_with('\u{2026}'));

        let shorter = report.with_short("Last reason: refused");
        assert_eq!(shorter.short, "Last reason: refused");
        assert_eq!(shorter.detail, long);
    }

    #[test]
    fn an_explained_report_keeps_the_error_cleaned_for_the_panel_and_whole_in_the_detail() {
        let raw = format!("connection lost:\n early eof {}", "x".repeat(MAX_SHORT * 2));
        let report = FailureReport::new(FailureReason::ConnectionLost, raw.clone())
            .explained("The server closed the connection");

        assert_eq!(report.short, "The server closed the connection");
        assert_eq!(report.detail, raw);
        let note = report.note.expect("a details line");
        assert!(note.starts_with("connection lost: early eof"));
        assert!(!note.contains('\n'));
        assert!(note.chars().count() <= MAX_SHORT + 1);
        assert_eq!(FailureReport::new(FailureReason::Closed, "gone").note, None);
    }

    #[test]
    fn the_panel_shows_the_sentence_then_a_details_line_only_for_an_explained_report() {
        let texts = |report: FailureReport| {
            crate::credential_origin::probe::texts(FailurePanel::new(report, Pressed::Retry).view())
        };
        let plain = texts(FailureReport::new(
            FailureReason::ConnectionLost,
            "connection lost: early eof",
        ));
        assert!(
            plain.contains(&"connection lost: early eof".to_owned()),
            "{plain:?}"
        );
        assert!(
            !plain.iter().any(|line| line.starts_with("Details:")),
            "{plain:?}"
        );

        let explained = texts(
            FailureReport::new(FailureReason::ConnectionLost, "connection lost: early eof")
                .explained("The server closed the connection"),
        );
        let at = |line: &str| explained.iter().position(|shown| shown == line);
        let sentence = at("The server closed the connection").expect("the sentence");
        let details = at("Details: connection lost: early eof").expect("the details line");
        assert!(sentence < details, "{explained:?}");
        assert_eq!(at("connection lost: early eof"), None, "not repeated bare");
    }

    #[test]
    fn only_a_connect_timeout_counts_as_timed_out() {
        assert!(says_timed_out("connecting to h:22 timed out after 20s"));
        assert!(says_timed_out("h:23: timed out after 15s"));
        assert!(!says_timed_out("the certificate question timed out"));
        assert!(!says_timed_out("connection refused"));
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    enum Pressed {
        Retry,
        Detail(FailureReport),
        Settings(RowId),
    }

    #[test]
    fn retry_and_show_detail_answer_enter_and_the_view_reports_the_failure() {
        let report = FailureReport::new(FailureReason::TimedOut, "timed out after 20s");
        let panel = || {
            FailurePanel::new(report.clone(), Pressed::Detail(report.clone()))
                .hint(Some("hint"))
                .action("Retry", RETRY_ID, Pressed::Retry)
                .view()
        };
        assert_eq!(probe::reports(panel()), std::slice::from_ref(&report));
        assert_eq!(
            collect::<Part, Pressed>(panel()),
            [Part::WindowTitle(
                strings::failure_heading(FailureReason::TimedOut).into()
            )]
        );

        let mut ui = Ui::new(panel());
        ui.focus(RETRY_ID);
        assert_eq!(ui.tap(Named::Enter), [Pressed::Retry]);
        ui.focus(SHOW_DETAIL_ID);
        assert_eq!(ui.tap(Named::Enter), [Pressed::Detail(report)]);
    }

    #[test]
    fn a_failure_behind_a_user_setting_offers_open_settings_first_then_retry_then_show_detail() {
        use transitus_proto::restriction::{RestrictedSetting, Restriction};

        let report =
            FailureReport::new(FailureReason::ConnectFailed, "no common host key algorithm")
                .with_restriction(Restriction::user(RestrictedSetting::LegacyHostKeys));
        assert_eq!(report.settings_row(), Some(RowId::HostKeyLegacy));
        let panel = FailurePanel::new(report.clone(), Pressed::Detail(report.clone()))
            .open_settings(report.settings_row(), Pressed::Settings)
            .action(strings::FAILURE_RETRY, RETRY_ID, Pressed::Retry)
            .view();

        let buttons: Vec<String> = crate::credential_origin::probe::texts(panel)
            .into_iter()
            .filter(|shown| ["Open settings", "Retry", "Show detail"].contains(&shown.as_str()))
            .collect();
        assert_eq!(buttons, ["Open settings", "Retry", "Show detail"]);
    }
}
