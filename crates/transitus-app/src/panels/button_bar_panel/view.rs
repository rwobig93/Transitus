//! The panel's drawing: bar switcher, target line, buttons and the prompt popup.

use iced::widget::{column, row};

use super::*;

impl ButtonBarPanel {
    pub(super) fn content(&self) -> Element<'_, Message> {
        let mut body = column![self.switcher()].spacing(GAP);
        if let Some(line) = self.target_line() {
            body = body.push(line);
        }
        if let Some(notice) = &self.notice {
            body = body.push(
                container(
                    row![
                        text(notice.as_str()).size(TEXT_SIZE).width(Length::Fill),
                        ButtonKind::Secondary
                            .compact(strings::BUTTON_BARS_DISMISS)
                            .on_press(Message::DismissNotice),
                    ]
                    .spacing(GAP)
                    .align_y(Alignment::Center),
                )
                .padding(GAP)
                .width(Length::Fill)
                .style(style::card),
            );
        }
        body = match self.shown() {
            Some(bar) => body.push(self.buttons(bar)),
            None => body.push(text(strings::BUTTON_BARS_EMPTY).size(TEXT_SIZE)),
        };
        body.width(Length::Fill).height(Length::Fill).into()
    }

    /// The bar selection: every bar, the shown one chosen. The drawer's carries `PICKER_ID`; a
    /// second one on screen must not, or focusing the picker would be ambiguous.
    pub(super) fn bar_select(
        &self,
        id: Option<widget::Id>,
    ) -> KeySelect<'_, BarChoice, Vec<BarChoice>, BarChoice, Message> {
        let choices: Vec<BarChoice> = self
            .bars
            .iter()
            .map(|bar| BarChoice {
                id: bar.id,
                name: bar.name.clone(),
            })
            .collect();
        let selected = self
            .shown()
            .and_then(|shown| choices.iter().find(|choice| choice.id == shown.id).cloned());
        let select = key_select(choices, selected, Message::BarPicked)
            .placeholder(strings::BUTTON_BARS_CHOOSE)
            .text_size(TEXT_SIZE);
        match id {
            Some(id) => select.id(id),
            None => select,
        }
    }

    /// The bar select with the buttons that act on the shown bar.
    pub(super) fn switcher(&self) -> Element<'_, Message> {
        let shown = self.shown();
        let tip = shown.map(|bar| strings::button_bars_edit_bar_tip(&bar.name));
        row![
            self.bar_select(Some(PICKER_ID)).width(Length::Fill),
            ButtonKind::Secondary
                .compact(strings::BUTTON_BARS_MAKE_DEFAULT)
                .on_press_maybe(shown.map(|_| Message::MakeDefault)),
            with_reason(
                ButtonKind::Secondary
                    .compact(strings::BUTTON_BARS_EDIT_BAR)
                    .on_press_maybe(shown.map(|bar| Message::EditBar(bar.id))),
                tip.as_deref(),
                Position::Bottom,
            ),
        ]
        .spacing(GAP)
        .align_y(Alignment::Center)
        .into()
    }

    /// The tab the buttons follow and, when groups exist, the choice of where a button sends to.
    pub(super) fn target_line(&self) -> Option<Element<'_, Message>> {
        // A group decides its own targets, so the line only names the followed tab.
        let target = (self.send_to == SendChoice::ThisSession)
            .then_some(self.target_title.as_ref())
            .flatten()
            .map(|title| {
                ClippedLine::new(strings::button_bars_target(title), TEXT_SIZE)
                    .style(crate::theme::secondary_text)
                    .view()
            });
        let send_to = (!self.groups.is_empty()).then(|| {
            let options = iter::once(SendChoice::ThisSession)
                .chain(
                    self.groups
                        .iter()
                        .map(|group| SendChoice::Group(group.id, group.name.clone())),
                )
                .collect::<Vec<_>>();
            row![
                text(strings::BUTTON_BARS_SEND_TO).size(TEXT_SIZE),
                key_select(options, Some(self.send_to.clone()), Message::SendToPicked)
                    .text_size(TEXT_SIZE),
            ]
            .spacing(GAP)
            .align_y(Alignment::Center)
        });
        if target.is_none() && send_to.is_none() {
            return None;
        }
        let line = row![]
            .spacing(GAP)
            .align_y(Alignment::Center)
            .push(target.unwrap_or_else(|| space::horizontal().into()))
            .extend(send_to.map(Element::from));
        Some(line.into())
    }

    pub(super) fn buttons<'a>(&'a self, bar: &'a ButtonBar) -> Element<'a, Message> {
        if bar.buttons.is_empty() {
            return text(strings::BUTTON_BARS_EMPTY_BAR).size(TEXT_SIZE).into();
        }
        // The list runs down and continues in the next column to the right once the drawer is
        // too short, so only the horizontal rail is needed.
        let rail = scrollable::Scrollbar::new();
        style::scroll(
            column(self.button_items(bar))
                .spacing(GAP)
                .wrap()
                .horizontal_spacing(GAP),
        )
        .direction(scrollable::Direction::Horizontal(rail))
        .height(Length::Fill)
        .into()
    }

    /// One button per entry of `bar`, in order, as the drawer and the strip both show them.
    pub(super) fn button_items<'a>(&self, bar: &'a ButtonBar) -> Vec<Element<'a, Message>> {
        let gate = self.gate();
        bar.buttons
            .iter()
            .enumerate()
            .map(|(index, entry)| {
                let refusal = gate.check(&entry.action).err();
                let button = ButtonKind::Secondary
                    .compact(&entry.label)
                    .focus_on_click(false)
                    .on_press_maybe(refusal.is_none().then_some(Message::Pressed(index)));
                with_reason(
                    button,
                    refusal.map(strings::button_bars_refusal),
                    Position::Top,
                )
            })
            .collect()
    }

    /// The question a send waits on, as a popup: the values of the button's prompts, then, for a
    /// group send, the confirmation of how many sessions it reaches.
    pub(super) fn question(&self) -> Option<Popup<'_, Message>> {
        let pending = self.pending.as_ref()?;
        let cancel = PopupButton::new(strings::BUTTON_BARS_CANCEL, Message::PromptCancelled).safe();
        Some(if pending.prompts.is_empty() {
            Popup::new(
                CONFIRM_POPUP,
                strings::BUTTON_BARS_CONFIRM_HEADING,
                Message::PromptCancelled,
            )
            .text(strings::button_bars_confirm_title(
                &pending.button,
                pending.send.plans.len(),
                pending.send.desktops(),
            ))
            .button(cancel)
            .button(PopupButton::new(
                strings::BUTTON_BARS_SEND,
                Message::Confirmed,
            ))
        } else {
            Popup::new(
                PROMPT_POPUP,
                strings::button_bars_prompt_title(&pending.button),
                Message::PromptCancelled,
            )
            .body(Self::prompt_fields(pending))
            .focus_on(Self::prompt_field_id(0))
            .button(cancel)
            .button(PopupButton::new(
                strings::BUTTON_BARS_SEND,
                Message::PromptSubmitted,
            ))
        })
    }

    pub(super) fn prompt_fields(pending: &Pending) -> Element<'_, Message> {
        let mut fields = column![].spacing(GAP);
        for (index, (prompt, value)) in pending.prompts.iter().zip(&pending.values).enumerate() {
            fields = fields
                .push(text(prompt.label.as_str()).size(TEXT_SIZE))
                .push(
                    style::text_field(strings::PROMPT_ANSWER_PLACEHOLDER, value)
                        .id(Self::prompt_field_id(index))
                        .on_input(move |value| Message::PromptEdited(index, value))
                        .on_submit(Message::PromptSubmitted)
                        .size(TEXT_SIZE)
                        .padding(3.0),
                );
        }
        fields.into()
    }
}
