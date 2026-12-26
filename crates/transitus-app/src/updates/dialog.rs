//! The update window's content and what its buttons do.
//!
//! One window (`WindowRole::Update`) shows whatever the update needs from the user right now,
//! from the details of an offer through the download, the questions before an install and the
//! result. [`Model`] is that content as plain values, built from the service's status plus the
//! little the UI itself remembers ([`UpdateUi`]); [`Model::into_view`] draws it. Every button is
//! a [`Message`], and [`Updates::ui_update`] sends each one to exactly one [`UpdateControl`]
//! command. The app opens the window when [`Updates::window_open`] turns true after
//! `Message::Open`, and closes it when it turns false; a window closed by the OS is reported back
//! with [`Updates::window_closed`].
//!
//! # What shows when
//!
//! | Status | Window | Buttons |
//! |---|---|---|
//! | `Available` | Current version, Available version, Download size, What will happen and Changelog sections | Install now (Download now for a deb, none for an unknown install), Remind me tomorrow, Skip this version, Release page, Close |
//! | `Available`, remembered from the previous run | the same, with the size and notes still unknown | Install now disabled, Check now, Remind me tomorrow, Skip this version, Close |
//! | `Available`, install pressed | a confirmation (below) | |
//! | `Checking`, while the window is open | "Checking for updates" | Close |
//! | `Downloading` | progress bar, bytes and percent | Cancel download, Close (the download goes on) |
//! | `Failed` (cancelled) | "Download paused" | Resume, Close |
//! | `Failed` (other) | one sentence for the class of failure | Retry (when trying again can work), Open log folder, Release page, Close |
//! | `RestartRequired` | "Restart to finish the update" | Restart now, Later |
//! | `ManualInstall` | the verified package and its `sudo apt install` command | Copy command, Close |
//! | `Deferred` | when the install happens | Install now, Close |
//! | `Ready`, `Applying`, `InstallerLaunched` | "Installing update" | Close |
//! | `Disabled`, `Idle`, `UpToDate`, `Checking` while closed | no window (an open one closes) | |
//!
//! A result of the installer run before this start is shown first, once, with what to do next.
//!
//! # Confirmations
//!
//! - An MSI install closes Transitus, so Install now first says so ("Close Transitus and
//!   install").
//! - Sessions open (the service answers `NeedsConfirmation`): "Close N sessions and install"
//!   installs now; "Install on next start" is the other answer (`install_on_next_start`), hidden
//!   when the service refuses it (`Refusal::NotAutomatic`: deb, per-machine MSI, unknown installs,
//!   development builds). A deb only downloads and closes nothing, so it is never asked.
//! - Neither confirmation has an Enter default and both start on Cancel: closing sessions is
//!   never what a stray Enter does.
//!
//! # Keyboard
//!
//! The window follows the modal contract of `dialogs::keys`: Escape is the window's cancel
//! (Close, or Cancel on a confirmation), focus starts on the safe button (Close, Later, Cancel,
//! never one that installs), Enter with nothing focused runs the default (Install now on the
//! details of an installable update, Restart now when no session is open) and a focused button is
//! pressed by Enter on release. Tab moves between the buttons inside the window, the changelog's
//! link buttons before the footer, and scrolls a focused link into view. PageUp, PageDown, Home
//! and End scroll the changelog.
//!
//! # Security
//!
//! The window only asks the service to act; verification and policy are the service's. Release
//! notes are untrusted even when signed: the Markdown ones are drawn by the restricted renderer
//! ([`MarkdownView`]), the others as plain text ([`PlainText`]). The only links are release pages
//! of the project (`opener::is_release_link`), checked again when pressed.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use iced::advanced::widget::Id;
use iced::widget::{column, container, progress_bar, row, space, text};
use iced::{Element, Font, Length, Padding, Task};
use transitus_update::install::{MsiInstallResult, MsiScope};
use transitus_update::{
    CommandOutcome, DeferredUntil, InstallKind, MAX_RELEASE_NOTES_BYTES, Refusal, UpdateFailure,
    UpdateInfo, UpdateStatus,
};

use super::control::UpdateControl;
use super::view::{self, FailureClass, Indicator, PlainText};
use super::{Message, Updated, Updates};
use crate::dialogs::{FocusRestore, ModalKeys};
use crate::opener::{self, Opener, ProjectLink, SystemOpener};
use crate::strings;
use crate::style;
use crate::widgets::markdown::{MarkdownDoc, MarkdownView};
use crate::widgets::section_card::SectionCard;
use crate::widgets::ui::{ButtonKind, WindowHeader};

/// "Remind me tomorrow".
const REMIND_DELAY: Duration = Duration::from_secs(24 * 60 * 60);

/// Widget ids of the buttons, so focus can be asked for the safe one.
mod ids {
    pub const INSTALL: &str = "update-install";
    pub const REMIND: &str = "update-remind";
    pub const SKIP: &str = "update-skip";
    pub const RELEASE: &str = "update-release-page";
    pub const CLOSE: &str = "update-close";
    pub const CANCEL: &str = "update-cancel-download";
    pub const RESUME: &str = "update-resume";
    pub const RETRY: &str = "update-retry";
    pub const LOG: &str = "update-open-log";
    pub const COPY: &str = "update-copy-command";
    pub const RESTART: &str = "update-restart-now";
    pub const LATER: &str = "update-restart-later";
    pub const PROCEED: &str = "update-proceed";
    pub const NEXT_START: &str = "update-install-next-start";
    pub const BACK: &str = "update-back";
    pub const CHECK: &str = "update-check-now";
    pub const NOTES_RELEASE: &str = "update-notes-release-page";
    /// The scroll area of the changelog.
    pub const NOTES_SCROLL: &str = "update-notes-scroll";
    /// The container of the button row.
    pub const BUTTONS: &str = "update-buttons";
}

/// Whether "Install on next start" is on offer in a confirmation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NextStart {
    Offered,
    /// The install type cannot install by itself, or the service refused.
    Hidden,
}

/// The question asked before an install that closes sessions or Transitus.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Confirm {
    /// Sessions the install would close (0: only Transitus closes).
    pub sessions: usize,
    /// The MSI scope, when installing closes Transitus for Windows Installer.
    pub msi: Option<MsiScope>,
    pub next_start: NextStart,
}

/// What the update UI remembers between messages. The service owns everything else.
pub struct UpdateUi {
    /// The dialog is up (it also needs something to show, see [`Updates::is_modal`]).
    open: bool,
    confirm: Option<Confirm>,
    /// Why the service did not take the last command, drawn in the dialog.
    feedback: Option<&'static str>,
    /// A rejected download was retried by hand once; the second rejection offers no retry.
    rejected_retried: bool,
    /// The last offered update, for the release page and "Skip this version" after the status
    /// has moved on to a failure.
    offer: Option<Box<UpdateInfo>>,
    /// The Markdown notes of the offer, parsed when it changes rather than on each view.
    markdown: Option<Arc<MarkdownDoc>>,
    /// What had focus before the dialog opened; given back on close.
    restore: FocusRestore,
    opener: Box<dyn Opener>,
}

impl Default for UpdateUi {
    fn default() -> Self {
        Self {
            open: false,
            confirm: None,
            feedback: None,
            rejected_retried: false,
            offer: None,
            markdown: None,
            restore: FocusRestore::default(),
            opener: Box::new(SystemOpener),
        }
    }
}

impl UpdateUi {
    /// Takes note of a new status: remembers the offer, forgets a confirmation (the service has
    /// acted or moved on) and the answer to an earlier command.
    pub fn observe(&mut self, status: &UpdateStatus) {
        self.confirm = None;
        self.feedback = None;
        match status {
            UpdateStatus::Available { info, .. } => {
                let notes = info.release_notes_markdown.as_deref();
                let parsed = self
                    .offer
                    .as_ref()
                    .and_then(|offer| offer.release_notes_markdown.as_deref());
                if notes != parsed {
                    self.markdown = notes.and_then(Notes::markdown);
                }
                self.offer = Some(info.clone());
                self.rejected_retried = false;
            }
            UpdateStatus::Downloading { .. }
            | UpdateStatus::Ready
            | UpdateStatus::Applying
            | UpdateStatus::Failed { .. } => {}
            UpdateStatus::Disabled
            | UpdateStatus::Idle { .. }
            | UpdateStatus::Checking
            | UpdateStatus::UpToDate
            | UpdateStatus::RestartRequired { .. }
            | UpdateStatus::InstallerLaunched { .. }
            | UpdateStatus::ManualInstall { .. }
            | UpdateStatus::Deferred { .. } => self.rejected_retried = false,
        }
    }

    #[cfg(test)]
    pub fn with_opener(mut self, opener: impl Opener + 'static) -> Self {
        self.opener = Box::new(opener);
        self
    }
}

/// One button of the dialog.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Button {
    pub id: &'static str,
    pub label: String,
    pub message: Message,
    /// The first, highlighted choice.
    pub primary: bool,
    /// Drawn but not pressable (and skipped by Tab) while `false`.
    pub enabled: bool,
}

impl Button {
    fn primary(id: &'static str, label: impl Into<String>, message: Message) -> Self {
        Self {
            id,
            label: label.into(),
            message,
            primary: true,
            enabled: true,
        }
    }

    fn plain(id: &'static str, label: impl Into<String>, message: Message) -> Self {
        Self {
            primary: false,
            ..Self::primary(id, label, message)
        }
    }

    fn disabled(self) -> Self {
        Self {
            enabled: false,
            ..self
        }
    }

    fn view<'a>(self) -> Element<'a, Message> {
        let kind = if self.primary {
            ButtonKind::Primary
        } else {
            ButtonKind::Secondary
        };
        kind.button(self.label)
            .id(self.id)
            .on_press_maybe(self.enabled.then_some(self.message))
            .into()
    }
}

/// What a section says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Body {
    Text(String),
    /// A numbered list, one step per line.
    Steps(Vec<String>),
}

/// One headed block of the update details.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Section {
    pub heading: &'static str,
    pub body: Body,
}

impl Section {
    /// The width of the number column of a step list, so wrapped steps stay aligned.
    const STEP_NUMBER_WIDTH: f32 = 20.0;

    fn new(heading: &'static str, body: impl Into<String>) -> Self {
        Self {
            heading,
            body: Body::Text(body.into()),
        }
    }

    fn steps(heading: &'static str, steps: &[&str]) -> Self {
        Self {
            heading,
            body: Body::Steps(steps.iter().map(|&step| step.to_owned()).collect()),
        }
    }

    fn view<'a>(self) -> Element<'a, Message> {
        let body: Element<'a, Message> = match self.body {
            Body::Text(body) => text(body).size(style::TEXT_BASE).into(),
            Body::Steps(steps) => column(steps.into_iter().enumerate().map(|(at, step)| {
                row![
                    text(strings::update_step_number(at + 1))
                        .size(style::TEXT_BASE)
                        .width(Self::STEP_NUMBER_WIDTH),
                    text(step).size(style::TEXT_BASE).width(Length::Fill),
                ]
                .into()
            }))
            .spacing(style::SPACE_XS)
            .into(),
        };
        SectionCard::new(self.heading).push(body).into_element()
    }
}

/// What the changelog shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Notes {
    Markdown(Arc<MarkdownDoc>),
    /// Plain text, drawn as it is.
    Plain(String),
}

impl Notes {
    /// `source` as a Markdown document the window can show.
    fn markdown(source: &str) -> Option<Arc<MarkdownDoc>> {
        MarkdownDoc::parse(source, MAX_RELEASE_NOTES_BYTES, opener::is_release_link).map(Arc::new)
    }

    /// The notes of a release: its Markdown when that can be shown, else its cleaned plain text.
    /// Markdown is never guessed in the plain text. `None` when neither has anything to show.
    fn choose(markdown: Option<Arc<MarkdownDoc>>, plain: Option<&str>) -> Option<Self> {
        markdown.map(Self::Markdown).or_else(|| {
            plain
                .map(PlainText::clean)
                .filter(|notes| !notes.is_empty())
                .map(Self::Plain)
        })
    }
}

/// The content of the dialog, as plain values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Model {
    /// Names the kind of dialog; widget state is reset when it changes (see `ModalKeys`).
    pub scope: &'static str,
    pub title: String,
    pub lines: Vec<String>,
    /// Short facts drawn side by side (the versions and the download size).
    pub facts: Vec<Section>,
    /// Headed blocks drawn across the window (what installing does).
    pub sections: Vec<Section>,
    /// Release notes, under the Changelog heading.
    pub notes: Option<Notes>,
    /// The changelog links to the release page: the notes are missing and the page is known.
    pub notes_link: bool,
    /// A command to copy.
    pub command: Option<String>,
    /// Bytes done and total of a download.
    pub progress: Option<(u64, u64)>,
    pub feedback: Option<String>,
    pub buttons: Vec<Button>,
    /// What Escape does.
    pub cancel: Message,
    /// What Enter does when nothing is focused.
    pub default: Option<Message>,
    /// The button that has focus when the dialog appears: a safe one.
    pub focus: &'static str,
}

impl Model {
    fn new(
        scope: &'static str,
        title: impl Into<String>,
        cancel: Message,
        focus: &'static str,
    ) -> Self {
        Self {
            scope,
            title: title.into(),
            lines: Vec::new(),
            facts: Vec::new(),
            sections: Vec::new(),
            notes: None,
            notes_link: false,
            command: None,
            progress: None,
            feedback: None,
            buttons: Vec::new(),
            cancel,
            default: None,
            focus,
        }
    }

    fn line(mut self, line: impl Into<String>) -> Self {
        self.lines.push(line.into());
        self
    }

    fn button(mut self, button: Button) -> Self {
        self.buttons.push(button);
        self
    }

    fn close_button() -> Button {
        Button::plain(ids::CLOSE, strings::UPDATE_CLOSE, Message::Close)
    }

    /// The labels of the buttons, in order.
    #[cfg(test)]
    pub fn labels(&self) -> Vec<&str> {
        self.buttons
            .iter()
            .map(|button| button.label.as_str())
            .collect()
    }

    /// Whether any status or notice has a dialog (the same answer as [`Model::build`] being
    /// `Some`, without building it). A check shows only in a window that is already open.
    fn exists(updates: &Updates) -> bool {
        updates.msi_result.is_some()
            || updates.updated.is_some()
            || match updates.status {
                UpdateStatus::Disabled | UpdateStatus::Idle { .. } | UpdateStatus::UpToDate => {
                    false
                }
                UpdateStatus::Checking => updates.ui.open,
                UpdateStatus::Available { .. }
                | UpdateStatus::Downloading { .. }
                | UpdateStatus::Ready
                | UpdateStatus::Applying
                | UpdateStatus::RestartRequired { .. }
                | UpdateStatus::InstallerLaunched { .. }
                | UpdateStatus::ManualInstall { .. }
                | UpdateStatus::Deferred { .. }
                | UpdateStatus::Failed { .. } => true,
            }
    }

    /// The dialog for what the service reports now, `None` when there is nothing to ask.
    pub fn build(updates: &Updates) -> Option<Self> {
        let control = updates.control.as_ref()?;
        let kind = control.install_kind();
        let ui = &updates.ui;
        let mut model = if let Some(result) = &updates.msi_result {
            Self::installer_result(result)
        } else if let Some(updated) = &updates.updated {
            Self::updated_notice(&updated.to, updated.from.as_ref(), updated.notes.clone())
        } else if let Some(confirm) = &ui.confirm {
            Self::confirmation(confirm)
        } else {
            match &updates.status {
                UpdateStatus::Checking if ui.open => Self::checking(),
                UpdateStatus::Disabled
                | UpdateStatus::Idle { .. }
                | UpdateStatus::Checking
                | UpdateStatus::UpToDate => return None,
                UpdateStatus::Available { info, .. } => {
                    Self::details(info, &kind, ui.markdown.clone())
                }
                UpdateStatus::Downloading { done, total } => Self::downloading(*done, *total),
                UpdateStatus::Ready | UpdateStatus::Applying => Self::installing(None),
                UpdateStatus::InstallerLaunched { .. } => {
                    Self::installing(Some(strings::UPDATE_LAUNCHED_LINE))
                }
                UpdateStatus::RestartRequired { version } => {
                    Self::restart(version, updates.activity.active())
                }
                UpdateStatus::ManualInstall { version, package } => Self::manual(version, package),
                UpdateStatus::Deferred { version, until } => Self::deferred(version, *until),
                UpdateStatus::Failed { error, retryable } => {
                    Self::failed(error, *retryable, ui, &kind)
                }
            }
        };
        model.feedback = ui.feedback.map(str::to_owned);
        Some(model)
    }

    fn details(info: &UpdateInfo, kind: &InstallKind, markdown: Option<Arc<MarkdownDoc>>) -> Self {
        let installable = !matches!(kind, InstallKind::Unknown | InstallKind::Flatpak);
        let mut model = Self::new(
            "update-details",
            strings::UPDATE_DETAILS_TITLE,
            Message::Close,
            ids::CLOSE,
        );
        if info.remembered {
            model = model.line(strings::UPDATE_DETAILS_PENDING);
        }
        let size = match info.download_size {
            Some(size) => strings::update_download_size(size),
            None if info.remembered => strings::UPDATE_SIZE_PENDING.to_owned(),
            None => strings::UPDATE_SIZE_UNKNOWN.to_owned(),
        };
        model.facts = vec![
            Section::new(
                strings::UPDATE_CURRENT_VERSION_HEADING,
                info.running.to_string(),
            ),
            Section::new(
                strings::UPDATE_AVAILABLE_VERSION_HEADING,
                info.version.to_string(),
            ),
            Section::new(strings::UPDATE_SIZE_HEADING, size),
        ];
        model.sections = vec![Section::steps(
            strings::UPDATE_WHAT_HAPPENS_HEADING,
            kind_steps(kind),
        )];
        let page = opener::release_page(info).is_some();
        let notes = Notes::choose(markdown, info.release_notes.as_deref());
        model.notes_link = notes.is_none() && page;
        model.notes = Some(notes.unwrap_or_else(|| {
            let missing = if info.remembered {
                strings::UPDATE_NOTES_PENDING
            } else {
                strings::UPDATE_NO_NOTES
            };
            Notes::Plain(missing.to_owned())
        }));
        let install = Button::primary(ids::INSTALL, install_label(kind), Message::Install);
        if installable && info.remembered {
            // The service refuses to install until this run's check has answered.
            model = model.button(install.disabled()).button(Button::plain(
                ids::CHECK,
                strings::BUTTON_UPDATE_CHECK_NOW,
                Message::CheckNow,
            ));
        } else if installable {
            model = model.button(install);
            model.default = Some(Message::Install);
        }
        model = model
            .button(Button::plain(
                ids::REMIND,
                strings::UPDATE_REMIND_TOMORROW,
                Message::RemindTomorrow,
            ))
            .button(Button::plain(
                ids::SKIP,
                strings::UPDATE_SKIP_VERSION,
                Message::Skip,
            ));
        if page {
            model = model.button(release_button());
        }
        model.button(Self::close_button())
    }

    /// A check the user started from the window; the result replaces it.
    fn checking() -> Self {
        Self::new(
            "update-checking",
            strings::UPDATE_CHECKING_TITLE,
            Message::Close,
            ids::CLOSE,
        )
        .line(strings::UPDATE_CHECKING_LINE)
        .button(Self::close_button())
    }

    fn confirmation(confirm: &Confirm) -> Self {
        let mut model = Self::new(
            "update-confirm",
            strings::UPDATE_CONFIRM_TITLE,
            Message::Back,
            ids::BACK,
        );
        if confirm.sessions > 0 {
            model = model.line(strings::update_confirm_sessions(confirm.sessions));
        }
        if let Some(scope) = confirm.msi {
            model = model.line(strings::UPDATE_CONFIRM_MSI);
            if scope == MsiScope::PerMachine {
                model = model.line(strings::UPDATE_KIND_MSI_MACHINE);
            }
        }
        if confirm.sessions > 0 {
            model = model.line(match confirm.next_start {
                NextStart::Offered => strings::UPDATE_CONFIRM_NEXT_START,
                NextStart::Hidden => strings::UPDATE_CONFIRM_NO_NEXT_START,
            });
        }
        let proceed = if confirm.sessions > 0 {
            strings::update_close_sessions_and_install(confirm.sessions)
        } else {
            strings::UPDATE_CLOSE_AND_INSTALL.to_owned()
        };
        model = model.button(Button::primary(ids::PROCEED, proceed, Message::Proceed));
        if confirm.sessions > 0 && confirm.next_start == NextStart::Offered {
            model = model.button(Button::plain(
                ids::NEXT_START,
                strings::UPDATE_INSTALL_NEXT_START,
                Message::InstallNextStart,
            ));
        }
        model.button(Button::plain(
            ids::BACK,
            strings::UPDATE_CONFIRM_CANCEL,
            Message::Back,
        ))
    }

    fn downloading(done: u64, total: u64) -> Self {
        let percent = view::percent(done, total);
        let mut model = Self::new(
            "update-progress",
            strings::UPDATE_DOWNLOADING_TITLE,
            Message::Close,
            ids::CLOSE,
        )
        .line(strings::update_progress_line(done, total, percent))
        .line(strings::UPDATE_DOWNLOAD_CONTINUES)
        .button(Button::primary(
            ids::CANCEL,
            strings::UPDATE_CANCEL_DOWNLOAD,
            Message::CancelDownload,
        ))
        .button(Self::close_button());
        model.progress = Some((done, total));
        model
    }

    fn installing(line: Option<&'static str>) -> Self {
        Self::new(
            "update-installing",
            strings::UPDATE_INSTALLING_TITLE,
            Message::Close,
            ids::CLOSE,
        )
        .line(line.unwrap_or(strings::UPDATE_INSTALLING_LINE))
        .button(Self::close_button())
    }

    fn restart(version: &semver::Version, sessions: usize) -> Self {
        let mut model = Self::new(
            "update-restart",
            strings::UPDATE_RESTART_TITLE,
            Message::Close,
            ids::LATER,
        )
        .line(strings::update_restart_line(version));
        if sessions > 0 {
            model = model.line(strings::update_restart_sessions(sessions));
        } else {
            // Nothing is lost by a restart: Enter may do it.
            model.default = Some(Message::RestartNow);
        }
        model
            .button(Button::primary(
                ids::RESTART,
                strings::UPDATE_RESTART_NOW,
                Message::RestartNow,
            ))
            .button(Button::plain(
                ids::LATER,
                strings::UPDATE_RESTART_LATER,
                Message::Close,
            ))
    }

    fn manual(version: &semver::Version, package: &Path) -> Self {
        let mut model = Self::new(
            "update-manual",
            strings::UPDATE_MANUAL_TITLE,
            Message::Close,
            ids::CLOSE,
        )
        .line(strings::update_manual_line(version, package))
        .line(strings::UPDATE_MANUAL_RUN)
        .button(Button::primary(
            ids::COPY,
            strings::UPDATE_COPY_COMMAND,
            Message::CopyCommand,
        ))
        .button(Self::close_button());
        model.command = Some(install_command(package));
        model
    }

    fn deferred(version: &semver::Version, until: DeferredUntil) -> Self {
        Self::new(
            "update-deferred",
            strings::update_waiting_title(version),
            Message::Close,
            ids::CLOSE,
        )
        .line(match until {
            DeferredUntil::NextStart => strings::UPDATE_WAITING_NEXT_START,
            DeferredUntil::SessionsClose => strings::UPDATE_WAITING_SESSIONS,
        })
        .button(Button::primary(
            ids::INSTALL,
            strings::UPDATE_INSTALL_NOW,
            Message::Install,
        ))
        .button(Self::close_button())
    }

    fn failed(error: &UpdateFailure, retryable: bool, ui: &UpdateUi, kind: &InstallKind) -> Self {
        let class = FailureClass::of(error);
        if class == FailureClass::Paused {
            return Self::new(
                "update-paused",
                strings::UPDATE_PAUSED_TITLE,
                Message::Close,
                ids::CLOSE,
            )
            .line(class.sentence())
            .button(Button::primary(
                ids::RESUME,
                strings::UPDATE_RESUME,
                Message::Install,
            ))
            .button(Self::close_button());
        }
        let title = match error {
            UpdateFailure::Check(_) => strings::UPDATE_CHECK_FAILED_TITLE,
            UpdateFailure::Install(_) => strings::UPDATE_FAILED_TITLE,
        };
        let mut model =
            Self::new("update-failed", title, Message::Close, ids::CLOSE).line(class.sentence());
        // A rejected download is tried once more by hand; more would only repeat it.
        let retry = retryable || (class.is_rejection() && !ui.rejected_retried);
        if retry && !matches!(kind, InstallKind::Unknown | InstallKind::Flatpak) {
            model = model.button(Button::primary(
                ids::RETRY,
                strings::UPDATE_RETRY,
                Message::Retry,
            ));
        }
        if class.offers_log() {
            model = model.button(Button::plain(
                ids::LOG,
                strings::UPDATE_OPEN_LOG_FOLDER,
                Message::OpenLogFolder,
            ));
        }
        let page = ui.offer.as_deref().and_then(opener::release_page);
        if class.offers_release_page() && page.is_some() {
            model = model.button(release_button());
        }
        model.button(Self::close_button())
    }

    fn installer_result(result: &MsiInstallResult) -> Self {
        let mut model = match result {
            MsiInstallResult::Succeeded { version } => {
                return Self::updated_notice(version, None, None);
            }
            MsiInstallResult::Failed {
                version,
                status,
                log,
            } => Self::new(
                "update-notice",
                strings::update_notice_failed_title(version),
                Message::DismissNotice,
                ids::CLOSE,
            )
            .line(status.to_string())
            .line(view::installer_next_step(*status))
            .line(strings::update_notice_log_line(log))
            .button(Button::primary(
                ids::LOG,
                strings::UPDATE_OPEN_LOG_FOLDER,
                Message::OpenLogFolder,
            )),
        };
        model.buttons.push(Button::plain(
            ids::CLOSE,
            strings::UPDATE_CLOSE,
            Message::DismissNotice,
        ));
        model
    }

    /// The notice after an update, with the changelog of the new version when there is one.
    fn updated_notice(
        to: &semver::Version,
        from: Option<&semver::Version>,
        notes: Option<Notes>,
    ) -> Self {
        let mut model = Self::new(
            "update-installed",
            strings::update_notice_installed_title(to),
            Message::DismissNotice,
            ids::CLOSE,
        )
        .line(strings::update_notice_updated_line(from, to))
        .button(release_button())
        .button(Button::plain(
            ids::CLOSE,
            strings::UPDATE_CLOSE,
            Message::DismissNotice,
        ));
        model.notes = notes;
        model
    }

    /// Draws the window's content with its key contract: the sections at the top, the changelog
    /// filling the space left and the buttons at the bottom.
    pub fn into_view<'a>(self) -> Element<'a, Message> {
        let mut content = column![WindowHeader::new(self.title)].spacing(style::SPACE_MD);
        for line in self.lines {
            content = content.push(text(line).size(style::TEXT_BASE));
        }
        if !self.facts.is_empty() {
            let facts = self.facts.into_iter().map(Section::view);
            content = content.push(row(facts).spacing(style::SPACE_MD));
        }
        for section in self.sections {
            content = content.push(section.view());
        }
        if let Some((done, total)) = self.progress {
            let fraction = view::percent(done, total).map_or(0.0, f32::from);
            content = content.push(progress_bar(0.0..=100.0, fraction));
        }
        if let Some(command) = self.command {
            content = content.push(
                container(text(command).size(13).font(Font::MONOSPACE))
                    .padding(8)
                    .width(Length::Fill)
                    .style(style::card),
            );
        }
        content = content.push(match self.notes {
            Some(notes) => Self::changelog(notes, self.notes_link),
            // Without a changelog to fill the window the buttons still sit at the bottom.
            None => space::vertical().into(),
        });
        if let Some(feedback) = self.feedback {
            content = content.push(text(feedback).size(style::TEXT_BASE));
        }
        content = content.push(Self::button_row(self.buttons));
        let window: Element<'a, Message> = container(content)
            .padding(16)
            .width(Length::Fill)
            .height(Length::Fill)
            .into();
        ModalKeys::new(self.scope)
            .cancel(self.cancel)
            .default_action_maybe(self.default)
            .scroll(Message::NotesScroll)
            .with_tab_traversal()
            .wrap(window)
    }

    /// The changelog card, filling the space left in the window.
    fn changelog<'a>(notes: Notes, release_link: bool) -> Element<'a, Message> {
        let notes: Element<'a, Message> = match notes {
            Notes::Markdown(doc) => MarkdownView::view(&doc, Message::NotesLink),
            Notes::Plain(notes) => text(notes).size(style::TEXT_BASE).into(),
        };
        // The right padding keeps the scroll bar off the text.
        let notes = container(notes)
            .width(Length::Fill)
            .padding(Padding::ZERO.right(style::SPACE_MD));
        let mut changelog = SectionCard::new(strings::UPDATE_NOTES_HEADING).push(
            style::scroll_form(notes)
                .id(ids::NOTES_SCROLL)
                .width(Length::Fill)
                .height(Length::Fill),
        );
        if release_link {
            changelog = changelog.push(
                ButtonKind::Secondary
                    .button(strings::UPDATE_NOTES_RELEASE_PAGE)
                    .id(ids::NOTES_RELEASE)
                    .on_press(Message::ReleasePage),
            );
        }
        changelog.into_element()
    }

    /// The buttons, right-aligned at the bottom.
    fn button_row<'a>(buttons: Vec<Button>) -> Element<'a, Message> {
        let buttons = buttons.into_iter().map(Button::view);
        container(
            row![
                space::horizontal(),
                row(buttons).spacing(style::SPACE_SM).wrap()
            ]
            .spacing(style::SPACE_SM),
        )
        .id(ids::BUTTONS)
        .into()
    }
}

fn release_button() -> Button {
    Button::plain(
        ids::RELEASE,
        strings::UPDATE_RELEASE_PAGE,
        Message::ReleasePage,
    )
}

/// What installing does for this install type, one step per entry.
fn kind_steps(kind: &InstallKind) -> &'static [&'static str] {
    match kind {
        InstallKind::Msi {
            scope: MsiScope::PerUser,
        } => strings::UPDATE_STEPS_MSI_USER,
        InstallKind::Msi {
            scope: MsiScope::PerMachine,
        } => strings::UPDATE_STEPS_MSI_MACHINE,
        InstallKind::PortableZip | InstallKind::PortableTarball | InstallKind::AppImage { .. } => {
            strings::UPDATE_STEPS_SWAP
        }
        InstallKind::Deb => strings::UPDATE_STEPS_DEB,
        InstallKind::Flatpak => strings::UPDATE_STEPS_FLATPAK,
        InstallKind::Unknown => strings::UPDATE_STEPS_UNKNOWN,
    }
}

/// A deb is only downloaded; everything else installs.
fn install_label(kind: &InstallKind) -> &'static str {
    match kind {
        InstallKind::Deb => strings::UPDATE_DOWNLOAD_NOW,
        _ => strings::UPDATE_INSTALL_NOW,
    }
}

/// `sudo apt install <package> && pkill ...`, the path quoted for a shell, stopping Transitus once
/// the install succeeded. An absolute path works from any
/// folder, which `./<file>` would not.
pub fn install_command(package: &Path) -> String {
    let path = package.to_string_lossy();
    let plain = !path.is_empty()
        && path
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | '+' | ':'));
    let quoted = if plain {
        path.into_owned()
    } else {
        format!("'{}'", path.replace('\'', "'\\''"))
    };
    format!(
        "{} {quoted} && {}",
        strings::UPDATE_DEB_INSTALL_COMMAND,
        strings::UPDATE_DEB_STOP_COMMAND
    )
}

/// The sentence for a command the service did not take; `None` when it did.
fn feedback_of(outcome: &CommandOutcome) -> Option<&'static str> {
    match outcome {
        CommandOutcome::Accepted | CommandOutcome::NeedsConfirmation { .. } => None,
        CommandOutcome::Busy => Some(strings::UPDATE_FEEDBACK_BUSY),
        CommandOutcome::Refused(refusal) => Some(match refusal {
            Refusal::Disabled => strings::UPDATE_FEEDBACK_DISABLED,
            Refusal::NoUpdate => strings::UPDATE_FEEDBACK_NO_UPDATE,
            Refusal::RestartPending => strings::UPDATE_FEEDBACK_RESTART_PENDING,
            Refusal::NotAutomatic => strings::UPDATE_FEEDBACK_NOT_AUTOMATIC,
            Refusal::NothingToCancel => strings::UPDATE_FEEDBACK_NOTHING_TO_CANCEL,
            Refusal::ShutDown => strings::UPDATE_FEEDBACK_SHUT_DOWN,
        }),
    }
}

/// Where focus is now: the kind of dialog and its focused button; a change means a new dialog
/// that has to ask for its own initial focus.
pub(super) type FocusTarget = Option<(&'static str, &'static str)>;

impl Updates {
    /// The update pill for the right end of a status bar, when there is news.
    pub fn status_pill<'a, M: 'a>(
        &self,
        wrap: impl Fn(Message) -> M + 'a,
    ) -> Option<Element<'a, M>> {
        self.indicator().map(|indicator| indicator.view().map(wrap))
    }

    /// What the status line says about updates: a failed installer run first, then the update
    /// this start follows, then the state of the service.
    pub fn indicator(&self) -> Option<Indicator> {
        self.control.as_ref()?;
        if let Some(result) = &self.msi_result {
            Some(Indicator::of_notice(result))
        } else if let Some(updated) = &self.updated {
            Some(Indicator::of_notice(&MsiInstallResult::Succeeded {
                version: updated.to.clone(),
            }))
        } else {
            Indicator::of_status(&self.status).filter(|_| self.pill_key() != self.dismissed)
        }
    }

    /// The content of the update window while it is open.
    pub fn window_view(&self) -> Option<Element<'_, Message>> {
        if !self.ui.open {
            return None;
        }
        Model::build(self).map(Model::into_view)
    }

    /// Whether the update window should be open. The app opens it after [`Message::Open`] and
    /// closes it once this turns false; it is not modal.
    pub fn window_open(&self) -> bool {
        self.ui.open && self.control.is_some() && Model::exists(self)
    }

    /// The update window went away without asking (the OS or its title bar closed it).
    pub fn window_closed(&mut self) -> Task<Message> {
        self.close_dialog()
    }

    pub(super) fn focus_target(&self) -> FocusTarget {
        if !self.ui.open {
            return None;
        }
        Model::build(self).map(|model| (model.scope, model.focus))
    }

    /// Asks for the initial focus of a dialog that just changed (a confirmation, a failure).
    fn refocus(&self, before: FocusTarget) -> Task<Message> {
        match self.focus_target() {
            Some((scope, focus)) if before.is_none_or(|(old, _)| old != scope) => {
                iced::widget::operation::focus(Id::new(focus))
            }
            _ => Task::none(),
        }
    }

    /// This start follows an update: its notice takes the changelog of the running version.
    pub(super) fn version_changed(
        &mut self,
        from: Option<semver::Version>,
        to: semver::Version,
    ) -> Task<Message> {
        let before = self.focus_target();
        let notes = Notes::markdown(&self.installed_notes).map(Notes::Markdown);
        self.updated = Some(Updated { from, to, notes });
        self.refocus(before)
    }

    /// A status arrived: the UI notes it, and an open dialog that has nothing left to show
    /// closes.
    pub(super) fn ui_status_changed(&mut self, before: FocusTarget) -> Task<Message> {
        let status = self.status.clone();
        self.ui.observe(&status);
        if self.ui.open && !Model::exists(self) {
            return self.close_dialog();
        }
        self.refocus(before)
    }

    /// Applies a message of the update UI.
    pub(super) fn ui_update(&mut self, message: Message) -> Task<Message> {
        let before = self.focus_target();
        let close = match message {
            Message::Remembered(id) => {
                if self.ui.open {
                    self.ui.restore.remember(id);
                }
                return Task::none();
            }
            Message::Open => return self.open_dialog(),
            Message::Close => true,
            Message::DismissNotice => {
                if self.take_msi_result().is_none() {
                    self.updated = None;
                }
                true
            }
            Message::DismissPill => {
                self.dismissed = self.pill_key();
                return Task::none();
            }
            Message::Back => {
                self.ui.confirm = None;
                self.ui.feedback = None;
                false
            }
            Message::Install => self.install(),
            Message::Proceed => self.proceed(),
            Message::InstallNextStart => self.install_next_start(),
            Message::RemindTomorrow => self.remind_tomorrow(),
            Message::Skip => self.skip(),
            Message::CancelDownload => self.cancel_download(),
            Message::Retry => self.retry(),
            Message::CheckNow => self.check_now(),
            Message::ReleasePage => {
                self.open_release_page();
                false
            }
            Message::NotesLink(link) => {
                // The rule once more: the message is not proof of where it came from.
                self.open_link(opener::release_link(&link));
                false
            }
            Message::NotesScroll(key) => return key.task(ids::NOTES_SCROLL),
            Message::OpenLogFolder => {
                self.open_log_folder();
                false
            }
            Message::CopyCommand => return self.copy_command(),
            Message::Event(_) | Message::HealthTimer | Message::RestartNow => false,
        };
        if close {
            return self.close_dialog();
        }
        self.refocus(before)
    }

    fn open_dialog(&mut self) -> Task<Message> {
        if !Model::exists(self) || self.control.is_none() {
            return Task::none();
        }
        // Opening again only brings the window forward: a question on screen stays.
        let first = !self.ui.open;
        self.ui.open = true;
        let Some(model) = Model::build(self) else {
            return Task::none();
        };
        let focus = iced::widget::operation::focus(Id::new(model.focus));
        if first {
            // Ask what has focus before the dialog is drawn, so closing can give it back.
            FocusRestore::capture()
                .map(Message::Remembered)
                .chain(focus)
        } else {
            focus
        }
    }

    fn close_dialog(&mut self) -> Task<Message> {
        if !self.ui.open {
            return Task::none();
        }
        self.ui.open = false;
        self.ui.confirm = None;
        self.ui.feedback = None;
        self.ui.restore.restore()
    }

    /// "Install now", "Resume" and the retry of an install. Returns whether the dialog closes.
    fn install(&mut self) -> bool {
        self.ui.feedback = None;
        let Some(control) = self.control.clone() else {
            return false;
        };
        let kind = control.install_kind();
        if let InstallKind::Msi { scope } = &kind
            && self.ui.confirm.is_none()
        {
            // Windows Installer needs Transitus closed: say so before anything starts.
            self.ui.confirm = Some(Confirm {
                sessions: self.activity.active(),
                msi: Some(*scope),
                next_start: next_start_for(control.as_ref(), &kind),
            });
            return false;
        }
        self.settle_install(control.as_ref(), &kind, control.install())
    }

    /// Acts on the answer to `install`.
    fn settle_install(
        &mut self,
        control: &dyn UpdateControl,
        kind: &InstallKind,
        outcome: CommandOutcome,
    ) -> bool {
        match outcome {
            CommandOutcome::NeedsConfirmation { .. } if matches!(kind, InstallKind::Deb) => {
                // A deb is only downloaded: no session closes, so there is nothing to confirm.
                let outcome = control.confirm_install();
                self.settle(&outcome)
            }
            CommandOutcome::NeedsConfirmation { sessions } => {
                self.ui.confirm = Some(Confirm {
                    sessions,
                    msi: match kind {
                        InstallKind::Msi { scope } => Some(*scope),
                        _ => None,
                    },
                    next_start: next_start_for(control, kind),
                });
                false
            }
            other => self.settle(&other),
        }
    }

    /// Notes why the service did not take a command; `false` (the dialog stays).
    fn settle(&mut self, outcome: &CommandOutcome) -> bool {
        self.ui.feedback = feedback_of(outcome);
        if matches!(outcome, CommandOutcome::Accepted) {
            self.ui.confirm = None;
        }
        false
    }

    /// The confirmation's primary button.
    fn proceed(&mut self) -> bool {
        let Some(control) = self.control.clone() else {
            return false;
        };
        let Some(confirm) = self.ui.confirm.clone() else {
            return false;
        };
        self.ui.feedback = None;
        let kind = control.install_kind();
        if confirm.sessions > 0 {
            let outcome = control.confirm_install();
            self.settle(&outcome)
        } else {
            self.settle_install(control.as_ref(), &kind, control.install())
        }
    }

    /// The other answer of "close N sessions": install when Transitus starts next.
    fn install_next_start(&mut self) -> bool {
        let Some(control) = self.control.clone() else {
            return false;
        };
        self.ui.feedback = None;
        match control.install_on_next_start() {
            CommandOutcome::Accepted => {
                self.ui.confirm = None;
                true
            }
            outcome => {
                if outcome == CommandOutcome::Refused(Refusal::NotAutomatic)
                    && let Some(confirm) = &mut self.ui.confirm
                {
                    confirm.next_start = NextStart::Hidden;
                }
                self.ui.feedback = feedback_of(&outcome);
                false
            }
        }
    }

    fn remind_tomorrow(&mut self) -> bool {
        let Some(control) = self.control.clone() else {
            return false;
        };
        let outcome = control.remind_later(REMIND_DELAY);
        self.settle(&outcome);
        outcome == CommandOutcome::Accepted
    }

    fn skip(&mut self) -> bool {
        let (Some(control), Some(offer)) = (self.control.clone(), &self.ui.offer) else {
            return false;
        };
        let outcome = control.skip_version(&offer.version);
        self.settle(&outcome);
        outcome == CommandOutcome::Accepted
    }

    fn cancel_download(&mut self) -> bool {
        let Some(control) = self.control.clone() else {
            return false;
        };
        let outcome = control.cancel();
        self.settle(&outcome)
    }

    /// Tries a failed check or install again.
    fn retry(&mut self) -> bool {
        let UpdateStatus::Failed { error, .. } = self.status.clone() else {
            return false;
        };
        if FailureClass::of(&error).is_rejection() {
            self.ui.rejected_retried = true;
        }
        match error {
            UpdateFailure::Check(_) => self.check_now(),
            UpdateFailure::Install(_) => self.install(),
        }
    }

    /// Checks again; the window stays open and shows the check, then its result.
    fn check_now(&mut self) -> bool {
        let Some(control) = self.control.clone() else {
            return false;
        };
        let outcome = control.check_now();
        self.settle(&outcome)
    }

    /// The release page of what the window is about: the version just installed, or the offer.
    fn open_release_page(&mut self) {
        let link = match &self.updated {
            Some(updated) if self.msi_result.is_none() => {
                opener::release_link(&ProjectLink::release_tag_url(&updated.to))
            }
            _ => self.ui.offer.as_deref().and_then(opener::release_page),
        };
        self.open_link(link);
    }

    /// Opens a release page that passed the link rule.
    fn open_link(&mut self, link: Option<String>) {
        let Some(link) = link else {
            return;
        };
        self.ui.feedback = match self.ui.opener.open_url(&link) {
            Ok(()) => None,
            Err(err) => {
                tracing::warn!(error = %err, "could not open the release page");
                Some(strings::UPDATE_FEEDBACK_OPEN_FAILED)
            }
        };
    }

    /// The folder of the installer log for an installer result, the app's log folder otherwise.
    fn open_log_folder(&mut self) {
        let dir = match &self.msi_result {
            Some(result) => view::installer_log_dir(result).map(Path::to_path_buf),
            None => self
                .paths
                .as_ref()
                .map(|paths| paths.log_dir().to_path_buf()),
        };
        let Some(dir) = dir else {
            return;
        };
        self.ui.feedback = match self.ui.opener.open_folder(&dir) {
            Ok(()) => None,
            Err(err) => {
                tracing::warn!(error = %err, "could not open the log folder");
                Some(strings::UPDATE_FEEDBACK_OPEN_FAILED)
            }
        };
    }

    fn copy_command(&mut self) -> Task<Message> {
        match &self.status {
            UpdateStatus::ManualInstall { package, .. } => {
                iced::clipboard::write(install_command(package))
            }
            _ => Task::none(),
        }
    }
}

/// Whether "Install on next start" is worth offering: the install type installs by itself and
/// the running build is a release (a development build never installs by itself).
fn next_start_for(control: &dyn UpdateControl, kind: &InstallKind) -> NextStart {
    if kind.supports_automatic_install() && control.running_version().pre.is_empty() {
        NextStart::Offered
    } else {
        NextStart::Hidden
    }
}

#[cfg(test)]
mod tests;
