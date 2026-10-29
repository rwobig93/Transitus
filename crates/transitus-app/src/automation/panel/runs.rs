//! The runs half of the Scripts panel: the list of this session's runs with their state and a
//! Cancel button, and the log of the selected run.

use iced::widget::{column, row, text};
use iced::{Alignment, Element, Length};
use transitus_script::host::LogStream;

use super::{GAP, Message, ScriptsPanel, TEXT_SIZE};
use crate::strings;
use crate::style;
use crate::widgets::key_button::key_button;
use crate::widgets::selection_cue::marked;
use crate::widgets::ui::ButtonKind;

impl ScriptsPanel {
    pub(super) fn runs_view(&self) -> Element<'_, Message> {
        let runs = self.history.newest_first().map(|run| {
            let label = strings::scripts_run_label(&run.name, run.state);
            let cancel = run.is_running().then_some(Message::Cancel(run.id));
            let chosen = self.selected == Some(run.id);
            row![
                key_button(marked(text(label).size(TEXT_SIZE), chosen, TEXT_SIZE))
                    .style(if chosen {
                        style::button_primary
                    } else {
                        style::button_ghost
                    })
                    .padding([2.0, 6.0])
                    .width(Length::Fill)
                    .on_press(Message::Select(run.id)),
                ButtonKind::Secondary
                    .compact(strings::SCRIPTS_CANCEL)
                    .on_press_maybe(cancel),
            ]
            .spacing(GAP)
            .align_y(Alignment::Center)
            .into()
        });
        let log = self
            .selected
            .and_then(|id| self.history.get(id))
            .map(|run| {
                column(run.log.iter().map(|(stream, line)| {
                    let line = match stream {
                        LogStream::Output => line.clone(),
                        LogStream::Error => strings::scripts_error_line(line),
                    };
                    text(line).size(TEXT_SIZE).into()
                }))
            })
            .unwrap_or_else(|| column![text(strings::SCRIPTS_NO_RUNS).size(TEXT_SIZE)]);
        column![
            style::scroll(column(runs).spacing(GAP)).height(Length::FillPortion(1)),
            style::scroll(log.spacing(1.0).width(Length::Fill)).height(Length::FillPortion(2)),
        ]
        .spacing(GAP)
        .width(Length::FillPortion(2))
        .into()
    }
}

#[cfg(test)]
mod tests {
    use transitus_script::api::CancelToken;

    use super::*;
    use crate::automation::panel::RunId;

    #[test]
    fn the_selected_run_has_a_marker_the_others_lack() {
        use crate::widgets::selection_cue::{Shape, probe::flags};

        let mut panel = ScriptsPanel::default();
        panel.started(RunId(1), "one.lua".to_owned(), CancelToken::new());
        panel.started(RunId(2), "two.lua".to_owned(), CancelToken::new());

        // The list shows the newest run first.
        assert_eq!(flags(panel.content(), Shape::Marker), [true, false]);
        panel.update(Message::Select(RunId(1)));
        assert_eq!(flags(panel.content(), Shape::Marker), [false, true]);
    }
}
