//! The look of the script dialogs: one function per kind of question under the fixed chrome
//! (banner, title, message, buttons). Every string a script supplied goes through
//! [`PlainText::clean`] on its way in.

use iced::widget::{Column, column, container, row, space, text};
use iced::{Element, Length};
use transitus_script::api::{
    CallOrigin, ChecklistRequest, ChooseRequest, ConfirmRequest, FormField, FormFieldType,
    FormRequest, InputRequest, PlainText, SecretRequest, SelectRequest, UiPrompt,
};

use super::draft::{Draft, Entry, FILTER_FROM, Standing};
use super::field::{
    self, FocusSlot, error_line, labelled, pick_kind, plain, secret_control, text_control,
};
use super::{FOCUS_ID, Item, Message};
use crate::dialogs::ModalKeys;
use crate::dialogs::secret_field::SecretField;
use crate::strings;
use crate::style;
use crate::widgets::key_button::key_button;
use crate::widgets::key_check::key_check;
use crate::widgets::key_hook::key_hook;
use crate::widgets::selection_cue::{DEFAULT_TEXT_SIZE, marked};
use crate::widgets::ui::{ButtonKind, ButtonRow, WindowHeader};

/// The dialog fills the window up to this width.
const DIALOG_MAX_WIDTH: f32 = 720.0;
const BODY_MAX_HEIGHT: f32 = 520.0;
const PADDING: f32 = 20.0;
const CHECK_SIZE: f32 = 16.0;
const CHECK_GAP: f32 = 8.0;
/// Where a checklist label starts, so a description lines up under it.
const CHECK_LABEL_OFFSET: f32 = CHECK_SIZE + CHECK_GAP;
/// The width of the number column of a step line.
const STEP_NUMBER_WIDTH: f32 = 24.0;
/// The longest script name the banner shows, in characters.
const MAX_BANNER_LABEL: usize = 60;

/// Who asks, as the banner says it. The name comes from the run's trusted origin; a request
/// can neither set nor extend it.
pub(super) fn banner_text(origin: &CallOrigin) -> String {
    let label = PlainText::clean(origin.label(), false);
    let label = label.trim();
    if label.is_empty() {
        return strings::SCRIPT_PROMPT_UNNAMED.to_owned();
    }
    let shown: String = label.chars().take(MAX_BANNER_LABEL).collect();
    let cut = if shown.len() < label.len() { "..." } else { "" };
    strings::script_prompt_banner(&format!("{shown}{cut}"))
}

fn plain_lines(text: &str) -> String {
    PlainText::clean(text, true)
}

/// One block of a message, as the text structure of a plan reads.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Block {
    /// A line ending in `:` that opens a section.
    Heading(String),
    /// A numbered step, `N. text`.
    Step(String, String),
    /// A `Note:` line or a parenthesised hint.
    Note(String),
    Paragraph(String),
}

impl Block {
    fn of_line(line: &str) -> Self {
        let line = line.trim();
        if let Some((number, rest)) = line.split_once(". ")
            && !number.is_empty()
            && number.len() <= 3
            && number.bytes().all(|byte| byte.is_ascii_digit())
        {
            return Self::Step(format!("{number}."), rest.trim().to_owned());
        }
        if line.len() >= 5 && line.is_char_boundary(5) && line[..5].eq_ignore_ascii_case("note:") {
            return Self::Note(line.to_owned());
        }
        if line.ends_with(':') {
            return Self::Heading(line.to_owned());
        }
        if line.starts_with('(') && line.ends_with(')') {
            return Self::Note(line.to_owned());
        }
        Self::Paragraph(line.to_owned())
    }

    /// Splits `message` on blank lines; consecutive plain lines stay one paragraph.
    pub(super) fn parse(message: &str) -> Vec<Self> {
        let mut blocks: Vec<Self> = Vec::new();
        let mut joined = false;
        for line in message.lines() {
            if line.trim().is_empty() {
                joined = false;
                continue;
            }
            match (Self::of_line(line), blocks.last_mut()) {
                (Self::Paragraph(next), Some(Self::Paragraph(last))) if joined => {
                    last.push('\n');
                    last.push_str(&next);
                }
                (block, _) => {
                    joined = matches!(block, Self::Paragraph(_));
                    blocks.push(block);
                }
            }
        }
        blocks
    }

    fn view<'a>(self) -> Element<'a, Message> {
        match self {
            Self::Heading(line) => text(line)
                .size(style::TEXT_BASE)
                .font(iced::Font {
                    weight: iced::font::Weight::Bold,
                    ..iced::Font::DEFAULT
                })
                .into(),
            Self::Step(number, line) => row![
                text(number)
                    .size(style::TEXT_BASE)
                    .width(Length::Fixed(STEP_NUMBER_WIDTH)),
                text(line).size(style::TEXT_BASE).width(Length::Fill),
            ]
            .into(),
            Self::Note(line) => text(line)
                .size(style::TEXT_SM)
                .style(crate::theme::secondary_text)
                .into(),
            Self::Paragraph(line) => text(line).size(style::TEXT_BASE).into(),
        }
    }
}

/// The message as paragraphs, headings, step rows and notes.
fn message_view<'a>(message: &str) -> Element<'a, Message> {
    let mut blocks = Column::new().spacing(style::SPACE_SM).width(Length::Fill);
    for block in Block::parse(message) {
        blocks = blocks.push(block.view());
    }
    blocks.into()
}

/// What a kind of question draws: its content, which scrolls, and its buttons.
struct Parts<'a> {
    content: Element<'a, Message>,
    buttons: Element<'a, Message>,
}

/// The dialog for `item`, with a note of how many more wait behind it.
pub(super) fn dialog(item: &Item, waiting: usize) -> Element<'_, Message> {
    let prompt = &item.prompt;
    let can_accept = item.draft.answer(prompt).is_some();
    let parts = match (prompt, &item.draft) {
        (UiPrompt::Confirm(request), _) => confirm(request),
        (UiPrompt::Select(request), Draft::Select { filter, picked }) => {
            select(request, filter, picked.as_deref(), can_accept)
        }
        (UiPrompt::Choose(request), _) => choose(request),
        (UiPrompt::Checklist(request), Draft::Checklist(flags)) => {
            checklist(request, flags, can_accept)
        }
        (UiPrompt::Input(request), draft) => input(request, draft, can_accept),
        (UiPrompt::Form(request), Draft::Form(entries)) => form(request, entries, can_accept),
        (UiPrompt::Secret(request), Draft::Secret { typed, again }) => secret(
            request,
            typed,
            again.as_ref(),
            item.draft.secret_standing(prompt),
            can_accept,
        ),
        _ => unreachable!("a draft is always built from its own prompt"),
    };

    let banner = container(text(banner_text(&item.origin)).size(style::TEXT_BASE))
        .padding([style::SPACE_SM, PADDING])
        .width(Length::Fill)
        .style(style::card_title);
    let mut head = Column::new().spacing(style::SPACE_MD);
    if let Some(title) = prompt
        .title()
        .map(plain)
        .filter(|title| !title.trim().is_empty())
    {
        head = head.push(WindowHeader::new(title));
    }
    if let Some(message) = prompt
        .message()
        .map(plain_lines)
        .filter(|message| !message.trim().is_empty())
    {
        head = head.push(message_view(&message));
    }
    let mut body = column![head, parts.content].spacing(style::SPACE_MD);
    if waiting > 0 {
        body = body.push(text(strings::prompt_more_waiting(waiting)).size(style::TEXT_SM));
    }
    let inner = column![
        container(style::scroll_form(body)).max_height(BODY_MAX_HEIGHT),
        parts.buttons
    ]
    .spacing(style::SPACE_MD)
    .padding(PADDING);
    let card = container(column![banner, inner])
        .width(Length::Fill)
        .max_width(DIALOG_MAX_WIDTH)
        .style(style::card);
    ModalKeys::new(prompt.method())
        .cancel(Message::Cancel)
        .wrap(card.into())
}

fn cancel_button<'a>(focus: bool) -> Element<'a, Message> {
    let button = ButtonKind::Secondary
        .button(strings::SCRIPT_PROMPT_CANCEL)
        .on_press(Message::Cancel);
    if focus {
        button.id(FOCUS_ID).into()
    } else {
        button.into()
    }
}

fn accept_button<'a>(label: String, enabled: bool) -> Element<'a, Message> {
    ButtonKind::Primary
        .button(label)
        .on_press_maybe(enabled.then_some(Message::Submit))
        .into()
}

fn confirm(request: &ConfirmRequest) -> Parts<'_> {
    let no = ButtonKind::Secondary
        .button(labelled(
            request.no_label.as_deref(),
            strings::SCRIPT_PROMPT_NO,
        ))
        .on_press(Message::Cancel);
    let yes = if request.danger {
        ButtonKind::Danger
    } else {
        ButtonKind::Primary
    }
    .button(labelled(
        request.yes_label.as_deref(),
        strings::SCRIPT_PROMPT_YES,
    ))
    .on_press(Message::Yes);
    // A destructive Yes never has the focus: No does.
    let (no, yes) = if request.danger {
        (no.id(FOCUS_ID), yes)
    } else {
        (no, yes.id(FOCUS_ID))
    };
    Parts {
        content: space().height(0).into(),
        buttons: ButtonRow::new().push(no).push(yes).into(),
    }
}

fn choose(request: &ChooseRequest) -> Parts<'_> {
    let mut choices = row![].spacing(style::SPACE_SM);
    for button in &request.buttons {
        let is_default = request.default.as_deref() == Some(button.value.as_str());
        let kind = if button.danger == Some(true) {
            ButtonKind::Danger
        } else if is_default {
            ButtonKind::Primary
        } else {
            ButtonKind::Secondary
        };
        let widget = kind
            .button(labelled(button.label.as_deref(), &button.value))
            .on_press(Message::Choose(button.value.clone()));
        choices = choices.push(if is_default {
            widget.id(FOCUS_ID)
        } else {
            widget
        });
    }
    let cancel_has_focus = request.default.is_none();
    Parts {
        content: choices.wrap().into(),
        buttons: ButtonRow::new()
            .push(cancel_button(cancel_has_focus))
            .into(),
    }
}

fn select<'a>(
    request: &'a SelectRequest,
    filter: &'a str,
    picked: Option<&'a str>,
    can_accept: bool,
) -> Parts<'a> {
    let shows_filter = request.filter || request.options.len() > FILTER_FROM;
    let shown = Draft::shown(&request.options, filter);
    // Without a filter box the focus starts on the pick, or on the first row that can be picked.
    let focus_value = if shows_filter {
        None
    } else {
        shown
            .iter()
            .find(|option| Some(option.value.as_str()) == picked && option.disabled != Some(true))
            .or_else(|| shown.iter().find(|option| option.disabled != Some(true)))
            .map(|option| option.value.as_str())
    };
    let mut list = Column::new().spacing(style::SPACE_SM).width(Length::Fill);
    for option in &shown {
        let is_picked = Some(option.value.as_str()) == picked;
        let mut label = column![text(labelled(option.label.as_deref(), &option.value))];
        if let Some(description) = option.description.as_deref().map(plain) {
            label = label.push(text(description).size(style::TEXT_SM));
        }
        let enabled = option.disabled != Some(true);
        let mut row = key_button(marked(label, is_picked, DEFAULT_TEXT_SIZE))
            .width(Length::Fill)
            .style(pick_kind(is_picked).style())
            .on_press_maybe(enabled.then(|| Message::Pick(option.value.clone())));
        if focus_value == Some(option.value.as_str()) {
            row = row.id(FOCUS_ID);
        }
        list = list.push(row);
    }
    let list: Element<'a, Message> = if shown.is_empty() {
        text(strings::SCRIPT_PROMPT_NO_MATCHES).into()
    } else {
        list.into()
    };
    let mut content = Column::new().spacing(style::SPACE_SM);
    if shows_filter {
        content = content.push(
            style::text_field(strings::SCRIPT_PROMPT_FILTER, filter)
                .id(FOCUS_ID)
                .on_input(Message::Filter),
        );
    }
    content = content.push(list);
    Parts {
        content: key_hook(content, |key| {
            Message::Step(key == crate::widgets::key_hook::ArrowKey::Down)
        })
        .into(),
        buttons: ButtonRow::new()
            .push(cancel_button(focus_value.is_none() && !shows_filter))
            .push(accept_button(
                strings::SCRIPT_PROMPT_OK.to_owned(),
                can_accept,
            ))
            .into(),
    }
}

fn checklist<'a>(request: &'a ChecklistRequest, flags: &[bool], can_accept: bool) -> Parts<'a> {
    let mut focus = FocusSlot::new(FOCUS_ID);
    let mut list = Column::new().spacing(style::SPACE_SM);
    for (index, (option, checked)) in request.options.iter().zip(flags).enumerate() {
        let enabled = option.disabled != Some(true);
        let mut check = key_check(*checked)
            .size(CHECK_SIZE)
            .spacing(CHECK_GAP)
            .label(labelled(option.label.as_deref(), &option.value))
            .on_toggle_maybe(enabled.then_some(move |on| Message::Toggle(index, on)));
        if enabled && let Some(id) = focus.take() {
            check = check.id(id);
        }
        let mut entry = column![check];
        if let Some(description) = option.description.as_deref().map(plain) {
            entry = entry.push(row![
                space().width(CHECK_LABEL_OFFSET),
                text(description).size(style::TEXT_SM)
            ]);
        }
        list = list.push(entry);
    }
    let count = flags.iter().filter(|checked| **checked).count();
    let all_buttons = row![
        ButtonKind::Secondary
            .button(strings::SCRIPT_PROMPT_SELECT_ALL)
            .on_press(Message::CheckAll(true)),
        ButtonKind::Secondary
            .button(strings::SCRIPT_PROMPT_SELECT_NONE)
            .on_press(Message::CheckAll(false)),
    ]
    .spacing(style::SPACE_SM);
    let content = column![
        all_buttons,
        list,
        text(strings::script_prompt_checked(
            count,
            request.min,
            request.max
        ))
        .size(style::TEXT_SM)
    ]
    .spacing(style::SPACE_SM);
    Parts {
        content: content.into(),
        buttons: ButtonRow::new()
            .push(cancel_button(!focus.is_taken()))
            .push(accept_button(
                strings::SCRIPT_PROMPT_OK.to_owned(),
                can_accept,
            ))
            .into(),
    }
}

fn input<'a>(request: &'a InputRequest, draft: &'a Draft, can_accept: bool) -> Parts<'a> {
    let Some((field, entry)) = draft.input() else {
        unreachable!("an input has an entry");
    };
    let mut content = Column::new().spacing(style::SPACE_XS);
    if let Some(label) = request.label.as_deref().map(plain) {
        content = content.push(text(label));
    }
    let placeholder = request
        .placeholder
        .as_deref()
        .map(plain)
        .unwrap_or_default();
    content = content.push(text_control(
        entry,
        &placeholder,
        |edit| Message::Edit(0, edit),
        Some(FOCUS_ID),
    ));
    if let Some(error) = error_line(&entry.standing(field)) {
        content = content.push(error);
    }
    Parts {
        content: content.into(),
        buttons: ButtonRow::new()
            .push(cancel_button(false))
            .push(accept_button(
                strings::SCRIPT_PROMPT_OK.to_owned(),
                can_accept,
            ))
            .into(),
    }
}

fn secret_note<'a>() -> Element<'a, Message> {
    text(strings::SCRIPT_PROMPT_SECRET_NOTE)
        .size(style::TEXT_SM)
        .into()
}

fn secret<'a>(
    request: &'a SecretRequest,
    typed: &'a SecretField,
    again: Option<&'a SecretField>,
    standing: Option<Standing>,
    can_accept: bool,
) -> Parts<'a> {
    let mut content = Column::new().spacing(style::SPACE_XS);
    content = content.push(text(labelled(
        request.label.as_deref(),
        strings::SCRIPT_PROMPT_SECRET,
    )));
    content = content.push(secret_control(
        typed,
        |edit| Message::Edit(0, edit),
        Some(FOCUS_ID),
    ));
    if let Some(again) = again {
        content = content.push(text(strings::SCRIPT_PROMPT_SECRET_AGAIN));
        content = content.push(secret_control(again, |edit| Message::Edit(1, edit), None));
    }
    if let Some(error) = standing.as_ref().and_then(error_line) {
        content = content.push(error);
    }
    content = content.push(secret_note());
    Parts {
        content: content.into(),
        buttons: ButtonRow::new()
            .push(cancel_button(false))
            .push(accept_button(
                strings::SCRIPT_PROMPT_OK.to_owned(),
                can_accept,
            ))
            .into(),
    }
}

fn form<'a>(request: &'a FormRequest, entries: &'a [Entry], can_accept: bool) -> Parts<'a> {
    let mut focus = FocusSlot::new(FOCUS_ID);
    let mut content = Column::new().spacing(style::SPACE_MD);
    for (index, (field, entry)) in request.fields.iter().zip(entries).enumerate() {
        content = content.push(field_view(index, field, entry, &mut focus));
    }
    let submit = labelled(request.submit_label.as_deref(), strings::SCRIPT_PROMPT_OK);
    Parts {
        content: content.into(),
        buttons: ButtonRow::new()
            .push(cancel_button(!focus.is_taken()))
            .push(accept_button(submit, can_accept))
            .into(),
    }
}

fn field_view<'a>(
    index: usize,
    field: &'a FormField,
    entry: &'a Entry,
    focus: &mut FocusSlot,
) -> Element<'a, Message> {
    let required = field.required == Some(true);
    let heading =
        strings::script_prompt_field(&labelled(field.label.as_deref(), &field.name), required);
    let mut block = Column::new().spacing(style::SPACE_XS);
    let control = field::control(
        field,
        entry,
        heading.clone(),
        move |edit| Message::Edit(index, edit),
        focus,
    );
    if field.field_type != FormFieldType::Boolean {
        block = block.push(text(heading));
    }
    if let Some(description) = field.description.as_deref().map(plain) {
        block = block.push(text(description).size(style::TEXT_SM));
    }
    block = block.push(control);
    if let Some(error) = error_line(&entry.standing(field)) {
        block = block.push(error);
    }
    if field.field_type == FormFieldType::Secret {
        block = block.push(secret_note());
    }
    block.into()
}
