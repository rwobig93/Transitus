//! The look of the script dialogs: one function per kind of question under the fixed chrome
//! (banner, title, message, buttons). Every string a script supplied goes through
//! [`PlainText::clean`] on its way in.

use iced::widget::{Column, column, container, row, space, text, text_editor};
use iced::{Element, Length};
use transitus_script::api::{
    CallOrigin, ChecklistRequest, ChooseRequest, ConfirmRequest, FormChoice, FormField,
    FormFieldType, FormRequest, InputRequest, PlainText, SecretRequest, SelectRequest, UiPrompt,
};

use super::draft::{Draft, Edit, Entry, FILTER_FROM, Standing};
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

const DIALOG_WIDTH: f32 = 540.0;
const BODY_MAX_HEIGHT: f32 = 420.0;
const EDITOR_HEIGHT: f32 = 120.0;
const PADDING: f32 = 16.0;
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

fn plain(text: &str) -> String {
    PlainText::clean(text, false)
}

fn plain_lines(text: &str) -> String {
    PlainText::clean(text, true)
}

/// A label the script gave, or `fallback`.
fn labelled(label: Option<&str>, fallback: &str) -> String {
    label
        .map(plain)
        .filter(|label| !label.trim().is_empty())
        .unwrap_or_else(|| plain(fallback))
}

/// Hands out the focus id once.
#[derive(Default)]
struct FocusSlot(bool);

impl FocusSlot {
    fn take(&mut self) -> bool {
        !std::mem::replace(&mut self.0, true)
    }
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
        head = head.push(text(message));
    }
    let mut body = column![head, parts.content].spacing(style::SPACE_MD);
    if waiting > 0 {
        body = body.push(text(strings::prompt_more_waiting(waiting)).size(style::TEXT_SM));
    }
    let inner = column![
        container(style::scroll(body)).max_height(BODY_MAX_HEIGHT),
        parts.buttons
    ]
    .spacing(style::SPACE_MD)
    .padding(PADDING);
    let card = container(column![banner, inner])
        .width(Length::Fixed(DIALOG_WIDTH))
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

/// The look of a pick row: the picked one is emphasised.
fn pick_kind(picked: bool) -> ButtonKind {
    if picked {
        ButtonKind::Primary
    } else {
        ButtonKind::Secondary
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
    let mut list = Column::new().spacing(style::SPACE_XS).width(Length::Fill);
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
    let mut focus = FocusSlot::default();
    let mut list = Column::new().spacing(style::SPACE_XS);
    for (index, (option, checked)) in request.options.iter().zip(flags).enumerate() {
        let enabled = option.disabled != Some(true);
        let mut check = key_check(*checked)
            .label(labelled(option.label.as_deref(), &option.value))
            .on_toggle_maybe(enabled.then_some(move |on| Message::Toggle(index, on)));
        if enabled && focus.take() {
            check = check.id(FOCUS_ID);
        }
        let mut entry = column![check];
        if let Some(description) = option.description.as_deref().map(plain) {
            entry = entry.push(row![
                space().width(24),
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
            .push(cancel_button(!focus.0))
            .push(accept_button(
                strings::SCRIPT_PROMPT_OK.to_owned(),
                can_accept,
            ))
            .into(),
    }
}

/// The typing control of a text entry: a line, or an editor for several.
fn text_control<'a>(
    index: usize,
    entry: &'a Entry,
    placeholder: &str,
    focus: bool,
) -> Element<'a, Message> {
    match entry {
        Entry::Lines(content) => {
            let mut editor = text_editor(content)
                .placeholder(placeholder.to_owned())
                .on_action(move |action| Message::Edit(index, Edit::Editor(action)))
                .style(style::text_editor)
                .height(Length::Fixed(EDITOR_HEIGHT));
            if focus {
                editor = editor.id(FOCUS_ID);
            }
            editor.into()
        }
        Entry::Text(value) => {
            let mut field = style::text_field(placeholder, value)
                .on_input(move |text| Message::Edit(index, Edit::Text(text)));
            if focus {
                field = field.id(FOCUS_ID);
            }
            field.into()
        }
        _ => space().into(),
    }
}

fn error_line<'a>(standing: &Standing) -> Option<Element<'a, Message>> {
    match standing {
        Standing::Invalid(message) => Some(
            text(plain(message))
                .size(style::TEXT_SM)
                .style(text::danger)
                .into(),
        ),
        Standing::Ready(_) | Standing::Missing => None,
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
    content = content.push(text_control(0, entry, &placeholder, true));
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

/// A masked secret field that is never shown in clear; `index` is the entry it edits.
fn secret_control<'a>(index: usize, typed: &'a SecretField, focus: bool) -> Element<'a, Message> {
    let field = typed
        .masked("")
        .on_input(move |text| Message::Edit(index, Edit::Secret(text)));
    if focus {
        field.id(FOCUS_ID).into()
    } else {
        field.into()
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
    content = content.push(secret_control(0, typed, true));
    if let Some(again) = again {
        content = content.push(text(strings::SCRIPT_PROMPT_SECRET_AGAIN));
        content = content.push(secret_control(1, again, false));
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
    let mut focus = FocusSlot::default();
    let mut content = Column::new().spacing(style::SPACE_MD);
    for (index, (field, entry)) in request.fields.iter().zip(entries).enumerate() {
        content = content.push(field_view(index, field, entry, &mut focus));
    }
    let submit = labelled(request.submit_label.as_deref(), strings::SCRIPT_PROMPT_OK);
    Parts {
        content: content.into(),
        buttons: ButtonRow::new()
            .push(cancel_button(!focus.0))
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
    let control: Element<'a, Message> = match (field.field_type, entry) {
        (FormFieldType::Boolean, Entry::Check(checked)) => {
            let mut check = key_check(*checked)
                .label(heading.clone())
                .on_toggle(move |on| Message::Edit(index, Edit::Check(on)));
            if focus.take() {
                check = check.id(FOCUS_ID);
            }
            check.into()
        }
        (FormFieldType::Choice, Entry::Pick(picked)) => {
            choice_rows(index, field, picked.as_deref(), focus)
        }
        (FormFieldType::Multichoice, Entry::Many(flags)) => many_rows(index, field, flags, focus),
        (FormFieldType::Secret, Entry::Secret(typed)) => secret_control(index, typed, focus.take()),
        _ => text_control(index, entry, "", focus.take()),
    };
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

fn choice_label(choice: &FormChoice) -> String {
    labelled(choice.label.as_deref(), &choice.value)
}

fn choice_rows<'a>(
    index: usize,
    field: &'a FormField,
    picked: Option<&str>,
    focus: &mut FocusSlot,
) -> Element<'a, Message> {
    let mut list = Column::new().spacing(style::SPACE_XS);
    for choice in field.choices.iter().flatten() {
        let is_picked = picked == Some(choice.value.as_str());
        let mut row = key_button(marked(
            text(choice_label(choice)),
            is_picked,
            DEFAULT_TEXT_SIZE,
        ))
        .width(Length::Fill)
        .style(pick_kind(is_picked).style())
        .on_press(Message::Edit(index, Edit::Pick(choice.value.clone())));
        if focus.take() {
            row = row.id(FOCUS_ID);
        }
        list = list.push(row);
    }
    list.into()
}

fn many_rows<'a>(
    index: usize,
    field: &'a FormField,
    flags: &[bool],
    focus: &mut FocusSlot,
) -> Element<'a, Message> {
    let mut list = Column::new().spacing(style::SPACE_XS);
    for (at, (choice, checked)) in field.choices.iter().flatten().zip(flags).enumerate() {
        let mut check = key_check(*checked)
            .label(choice_label(choice))
            .on_toggle(move |on| Message::Edit(index, Edit::Toggle(at, on)));
        if focus.take() {
            check = check.id(FOCUS_ID);
        }
        list = list.push(check);
    }
    list.into()
}
