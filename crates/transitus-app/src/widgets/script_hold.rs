//! What a tab shows while a script's run holds it: the script, how far it got and for how long.
//! The app works it out for each held tab on every update (`Automation::hold_views`) and the
//! workspace keeps it on the tab ([`crate::workspace::Tab::hold`]); a held tab takes no user
//! input.
//!
//! [`ScriptHold::view`] is the card drawn over the held tab's tile: a progress ring, the script,
//! what it reports, the time it has taken, a note that the tab takes no input and Cancel script.
//! The terminal stays visible behind a light scrim that takes the pointer. Cancel is never
//! focused on its own and Escape does nothing to it; Tab reaches it like any button. The view
//! wraps itself with the hold, so a test reads what it shows with `annotated::probe::collect`.

use std::time::Duration;

use iced::advanced::widget::Id;
use iced::widget::{column, container, mouse_area, opaque, text};
use iced::{Alignment, Element, Length, mouse};

use super::annotated::annotate;
use super::connecting::CARD_WIDTH;
use super::progress_ring::ProgressRing;
use super::ui::ButtonKind;
use crate::strings;
use crate::style;

/// The hold of one tab by a running script.
#[derive(Clone, Debug, PartialEq)]
pub struct ScriptHold {
    /// The number of the run in the Scripts drawer's history.
    pub run: u64,
    pub script: String,
    /// How much of its work the script reported done, 0 to 1; `None` while it said nothing.
    pub fraction: Option<f32>,
    /// What the script reported it is doing.
    pub message: Option<String>,
    pub elapsed: Duration,
    /// The frame of a turning progress ring.
    pub frame: usize,
    /// Motion is reduced: the ring does not turn.
    pub still: bool,
    /// Cancel was asked for and the run has not ended yet.
    pub cancelling: bool,
}

impl ScriptHold {
    /// The card over the held tab, centred on a scrim that fills the tile and takes every
    /// press; Cancel script (named `cancel_id`) publishes `on_cancel`, and turns into a disabled
    /// Cancelling... once Cancel was asked for.
    pub fn view<'a, M: Clone + 'a>(&'a self, cancel_id: Id, on_cancel: M) -> Element<'a, M> {
        let ring = match self.fraction {
            Some(fraction) => ProgressRing::determinate(fraction),
            None if self.still => ProgressRing::still(),
            None => ProgressRing::indeterminate(self.frame),
        };
        let message = self
            .message
            .as_deref()
            .unwrap_or(strings::SCRIPT_HOLD_IN_PROGRESS);
        let mut lines = column![
            ring,
            text(strings::script_hold_heading(&self.script)).size(style::TEXT_TITLE),
            text(message),
        ]
        .spacing(style::SPACE_SM)
        .align_x(Alignment::Center);
        if let Some(fraction) = self.fraction {
            lines = lines.push(text(strings::script_hold_percent(fraction)));
        }
        let cancel = if self.cancelling {
            ButtonKind::Secondary.button(strings::SCRIPT_HOLD_CANCELLING)
        } else {
            ButtonKind::Secondary
                .button(strings::SCRIPT_HOLD_CANCEL)
                .id(cancel_id)
                .on_press(on_cancel)
        };
        lines = lines
            .push(text(strings::scripts_elapsed(self.elapsed)).font(iced::Font::MONOSPACE))
            .push(text(strings::SCRIPT_HOLD_NOTE).style(crate::theme::secondary_text))
            .push(cancel);
        let card = container(lines)
            .padding(style::SPACE_MD * 1.5)
            .max_width(CARD_WIDTH)
            .style(style::card);
        let scrim = container(card)
            .center(Length::Fill)
            .clip(true)
            .style(style::script_hold_scrim);
        annotate(
            opaque(mouse_area(scrim).interaction(mouse::Interaction::Idle)),
            self.clone(),
        )
    }
}

#[cfg(test)]
mod tests {
    use iced::keyboard::key::Named;

    use super::*;
    use crate::widgets::annotated::probe::collect;
    use crate::widgets::progress_ring::RingShown;
    use crate::widgets::test_support::focus_probe::Probe;
    use crate::widgets::test_support::texts::texts;

    #[derive(Clone, Debug, PartialEq)]
    struct Cancel;

    fn hold() -> ScriptHold {
        ScriptHold {
            run: 3,
            script: "deploy.lua".to_owned(),
            fraction: Some(0.4),
            message: Some("copying".to_owned()),
            elapsed: Duration::from_secs(65),
            frame: 5,
            still: false,
            cancelling: false,
        }
    }

    fn view(hold: &ScriptHold) -> Element<'_, Cancel> {
        hold.view(Id::new("cancel"), Cancel)
    }

    fn ring(hold: &ScriptHold) -> RingShown {
        let rings = collect::<RingShown, Cancel>(view(hold));
        assert_eq!(rings.len(), 1);
        rings[0]
    }

    #[test]
    fn the_card_shows_the_script_its_progress_and_time_and_one_cancel() {
        let hold = hold();
        assert_eq!(
            ring(&hold),
            RingShown {
                fraction: Some(0.4),
                moving: false
            }
        );
        let shown = texts(view(&hold));
        for line in [
            "Running deploy.lua",
            "copying",
            "40%",
            "1:05",
            strings::SCRIPT_HOLD_NOTE,
            strings::SCRIPT_HOLD_CANCEL,
        ] {
            assert!(shown.iter().any(|text| text == line), "{line}: {shown:?}");
        }
        assert_eq!(
            collect::<ScriptHold, Cancel>(view(&hold)),
            std::slice::from_ref(&hold)
        );

        let mut probe = Probe::new(view(&hold));
        assert_eq!(probe.focused(), None, "Cancel is not focused on its own");
        assert_eq!(probe.activate_each(Named::Enter), [vec![Cancel]]);
    }

    #[test]
    fn cancelling_shows_a_disabled_button_and_nothing_to_focus() {
        let hold = ScriptHold {
            cancelling: true,
            ..hold()
        };
        let shown = texts(view(&hold));
        assert!(
            shown
                .iter()
                .any(|text| text == strings::SCRIPT_HOLD_CANCELLING)
        );
        assert!(!shown.iter().any(|text| text == strings::SCRIPT_HOLD_CANCEL));
        assert_eq!(Probe::new(view(&hold)).focusable_count(), 0);
    }

    #[test]
    fn without_a_fraction_the_ring_turns_unless_motion_is_reduced() {
        let turning = ScriptHold {
            fraction: None,
            message: None,
            ..hold()
        };
        assert_eq!(
            ring(&turning),
            RingShown {
                fraction: None,
                moving: true
            }
        );
        let shown = texts(view(&turning));
        assert!(
            shown
                .iter()
                .any(|text| text == strings::SCRIPT_HOLD_IN_PROGRESS)
        );
        assert!(!shown.iter().any(|text| text.ends_with('%')), "{shown:?}");

        let still = ScriptHold {
            still: true,
            ..turning
        };
        assert_eq!(
            ring(&still),
            RingShown {
                fraction: None,
                moving: false
            }
        );
    }
}
