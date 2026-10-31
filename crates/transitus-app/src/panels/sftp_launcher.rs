//! The Open SFTP tab of the Extensibility drawer: opens or closes the SFTP panel of the session
//! in the active tab of the focused window.
//!
//! The panel is stateless besides the tab it acts on; the app tells it with [`SftpLauncher::set_target`]
//! whenever the windows, the sessions or the open panels change. Both buttons send the same
//! message as the status bar button did, so opening and closing take the one path of
//! `SessionSftp::toggle`.

use iced::widget::{self, column, text};
use iced::{Element, Length, Task};

use super::sftp_panel::SFTP_SIZE_KEY;
use super::{PanelHost, PanelId, Slot};
use crate::app;
use crate::session;
use crate::session::status_bar::{BarAction, SftpButton};
use crate::strings;
use crate::style;
use crate::widgets::ui::ButtonKind;
use crate::workspace::TabId;

const PANEL_ID: &str = "sftp-launcher";
const BUTTON_ID: widget::Id = widget::Id::new("sftp-launcher-button");

/// The tab the launcher acts on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    pub tab: TabId,
    /// The tab's title.
    pub title: String,
    pub button: SftpButton,
    /// The title of the session's open SFTP panel.
    pub panel: Option<String>,
}

#[derive(Default)]
pub struct SftpLauncher {
    target: Option<Target>,
}

impl SftpLauncher {
    pub fn panel_id() -> PanelId {
        PanelId::new(PANEL_ID)
    }

    /// The tab the buttons act on; `None` when the focused window has no active tab.
    pub fn set_target(&mut self, target: Option<Target>) {
        self.target = target;
    }

    #[cfg(test)]
    pub fn target(&self) -> Option<&Target> {
        self.target.as_ref()
    }

    /// The button of the shown target when it can be pressed.
    fn press(target: &Target) -> Option<app::Message> {
        (target.button != SftpButton::Hidden)
            .then(|| app::Message::Session(session::Message::Bar(target.tab, BarAction::Sftp)))
    }
}

impl PanelHost<app::Message> for SftpLauncher {
    fn id(&self) -> PanelId {
        Self::panel_id()
    }

    fn size_key(&self) -> String {
        SFTP_SIZE_KEY.to_owned()
    }

    fn title(&self) -> &str {
        strings::SESSION_SFTP_OPEN
    }

    fn icon(&self) -> &str {
        strings::SFTP_ICON
    }

    fn slots(&self) -> &[Slot] {
        &[Slot::Bottom]
    }

    fn view(&self) -> Element<'_, app::Message> {
        let mut body = column![].spacing(style::SPACE_SM).width(Length::Fill);
        let Some(target) = &self.target else {
            return body
                .push(ButtonKind::Primary.button(strings::SESSION_SFTP_OPEN))
                .push(text(strings::SESSION_SFTP_NOT_CONNECTED).size(style::TEXT_SM))
                .into();
        };
        body = body.push(text(strings::sftp_launcher_session(&target.title)).size(style::TEXT_SM));
        let press = Self::press(target);
        let button = if target.button == SftpButton::Close {
            ButtonKind::Secondary.button(strings::SESSION_SFTP_CLOSE)
        } else {
            ButtonKind::Primary.button(strings::SESSION_SFTP_OPEN)
        };
        body = body.push(button.id(BUTTON_ID).on_press_maybe(press));
        body = match (&target.button, &target.panel) {
            (SftpButton::Close, Some(panel)) => {
                body.push(text(strings::sftp_launcher_open_tab(panel)).size(style::TEXT_SM))
            }
            (SftpButton::Hidden, _) => {
                body.push(text(strings::SESSION_SFTP_NOT_CONNECTED).size(style::TEXT_SM))
            }
            _ => body,
        };
        body.into()
    }

    fn focus_changed(&mut self, focused: bool) -> Task<app::Message> {
        let enabled = self
            .target
            .as_ref()
            .is_some_and(|target| target.button != SftpButton::Hidden);
        if focused && enabled {
            widget::operation::focus(BUTTON_ID)
        } else {
            Task::none()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::credential_origin::probe::texts;
    use crate::panels::focus_probe::Probe;

    fn target(button: SftpButton, panel: Option<&str>) -> Target {
        Target {
            tab: TabId::test(7),
            title: "web".to_owned(),
            button,
            panel: panel.map(str::to_owned),
        }
    }

    fn launcher(target: Option<Target>) -> SftpLauncher {
        let mut launcher = SftpLauncher::default();
        launcher.set_target(target);
        launcher
    }

    fn presses(launcher: &SftpLauncher) -> Vec<String> {
        Probe::new(launcher.view())
            .activate_each(iced::keyboard::key::Named::Enter)
            .into_iter()
            .map(|messages| format!("{messages:?}"))
            .collect()
    }

    #[test]
    fn the_tab_is_called_open_sftp() {
        assert_eq!(
            PanelHost::title(&SftpLauncher::default()),
            strings::SESSION_SFTP_OPEN
        );
    }

    #[test]
    fn a_connected_session_offers_open_and_names_the_session() {
        let launcher = launcher(Some(target(SftpButton::Open, None)));

        let shown = texts(launcher.view());
        assert_eq!(
            shown,
            [
                strings::sftp_launcher_session("web"),
                strings::SESSION_SFTP_OPEN.to_owned()
            ]
        );
        let tab = TabId::test(7);
        assert_eq!(
            presses(&launcher),
            [format!("[Session(Bar({tab:?}, Sftp))]")]
        );
    }

    #[test]
    fn an_open_panel_offers_close_and_names_its_tab() {
        let launcher = launcher(Some(target(SftpButton::Close, Some("SFTP - web"))));

        assert_eq!(
            texts(launcher.view()),
            [
                strings::sftp_launcher_session("web"),
                strings::SESSION_SFTP_CLOSE.to_owned(),
                strings::sftp_launcher_open_tab("SFTP - web"),
            ]
        );
        assert_eq!(presses(&launcher).len(), 1);
    }

    #[test]
    fn a_tab_that_cannot_open_sftp_shows_the_hint_and_a_disabled_button() {
        for target in [Some(target(SftpButton::Hidden, None)), None] {
            let launcher = launcher(target);

            let shown = texts(launcher.view());
            assert!(
                shown.contains(&strings::SESSION_SFTP_OPEN.to_owned()),
                "{shown:?}"
            );
            assert!(
                shown.contains(&strings::SESSION_SFTP_NOT_CONNECTED.to_owned()),
                "{shown:?}"
            );
            assert!(presses(&launcher).is_empty(), "the button is disabled");
        }
    }
}
