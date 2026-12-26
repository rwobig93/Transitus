//! The widgets the editor's tabs share: labelled field rows (each its own framed block) that
//! apply the settings screen's lock pattern, toggle rows with the box at the far right, and a
//! pick list over choices with owned labels.
//!
//! The rows also draw a bulk edit (several sessions at once): [`FieldView::bulk`] makes a field
//! nobody touched read `<unchanged>`, a changed one carry a reset button, and a field the whole
//! selection does not have disappear. The tabs build their rows the same way in both cases.

use std::cell::RefCell;
use std::collections::HashSet;
use std::fmt;

use iced::widget::text::IntoFragment;
use iced::widget::{Column, Row, TextInput, column, container, row, space, text};
use iced::{Alignment, Element, Length};

use super::Message;
use super::bulk::BulkForm;
use super::form::{Edit, FieldId, FormError, SessionForm};
use super::search::Hits;
use super::sections::SectionId;
use crate::settings_screen::RowState;
use crate::strings;
use crate::style;
use crate::widgets::annotated::annotate;
use crate::widgets::key_check::key_check;
use crate::widgets::key_select::key_select;
use crate::widgets::tri_state::tri_state;
use crate::widgets::ui::{ButtonKind, Collapsible, SectionHeader};

/// Width of the label column of a field row; the control takes the rest of the line.
pub const LABEL_WIDTH: f32 = 240.0;
/// Space between the blocks of a column of rows, enough to show each one's outline.
pub const ROW_GAP: f32 = style::SPACE_SM;
const LABEL_GAP: f32 = style::SPACE_MD;

/// A pick-list option: a value with the label shown for it. Two choices are equal when their
/// values are, whatever their labels.
#[derive(Clone, Debug)]
pub struct Choice<T> {
    pub value: T,
    pub label: String,
}

impl<T: PartialEq> PartialEq for Choice<T> {
    fn eq(&self, other: &Self) -> bool {
        self.value == other.value
    }
}

impl<T> fmt::Display for Choice<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.label)
    }
}

/// A pick list of `options` with `current` selected (nothing when `None` or not offered).
pub fn choice_list<'a, T>(
    options: Vec<Choice<T>>,
    current: Option<&T>,
    on_select: impl Fn(T) -> Message + 'a,
) -> Element<'a, Message>
where
    T: Clone + PartialEq + 'a,
{
    choice_list_as(strings::EDITOR_CHOOSE, options, current, on_select)
}

/// A [`choice_list`] that reads `placeholder` while nothing is selected.
fn choice_list_as<'a, T>(
    placeholder: &'static str,
    options: Vec<Choice<T>>,
    current: Option<&T>,
    on_select: impl Fn(T) -> Message + 'a,
) -> Element<'a, Message>
where
    T: Clone + PartialEq + 'a,
{
    let selected = current.and_then(|value| options.iter().find(|c| &c.value == value).cloned());
    key_select(options, selected, move |choice: Choice<T>| {
        on_select(choice.value)
    })
    .placeholder(placeholder)
    .width(Length::Fill)
    .into()
}

pub use crate::dialogs::form_rows::note;

/// `content` as one separate block of the form: padded, on the raised fill with an outline.
pub fn framed<'a>(content: impl Into<Element<'a, Message>>) -> Element<'a, Message> {
    container(content)
        .padding([style::SPACE_SM, style::SPACE_MD])
        .width(Length::Fill)
        .style(style::form_row)
        .into()
}

/// A read-only row: `label` and the `value` it is fixed to, as one framed block.
pub fn static_row<'a>(label: &'static str, value: String) -> Element<'a, Message> {
    framed(
        row![text(label).width(LABEL_WIDTH), text(value)]
            .spacing(LABEL_GAP)
            .align_y(Alignment::Center),
    )
}

/// A full-width line with `label` on the left and its checkbox at the far right.
pub fn check_line<'a>(
    label: &'static str,
    on: bool,
    on_toggle: impl Fn(bool) -> Message + 'a,
) -> Element<'a, Message> {
    row![
        text(label).width(Length::Fill),
        key_check(on).on_toggle(on_toggle)
    ]
    .spacing(LABEL_GAP)
    .align_y(Alignment::Center)
    .into()
}

/// A [`check_line`] with `notes` under it, as one framed block.
pub fn check_block<'a>(
    label: &'static str,
    notes: &[&'static str],
    on: bool,
    on_toggle: impl Fn(bool) -> Message + 'a,
) -> Element<'a, Message> {
    let mut block = column![check_line(label, on, on_toggle)].spacing(2);
    for line in notes {
        block = block.push(note(*line));
    }
    framed(block)
}

/// How an inheritable unit stands in its row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UnitState {
    /// The session (or profile) sets the unit: the row offers "Reset to inherited".
    Set,
    /// The unit is not set: the row shows what it resolves to, with this caption.
    Inherited(String),
}

impl UnitState {
    /// `Set` when `set`, else `Inherited` with the caption `inherited` builds.
    pub fn new(set: bool, inherited: impl FnOnce() -> String) -> Self {
        if set {
            Self::Set
        } else {
            Self::Inherited(inherited())
        }
    }
}

/// Reported by the block of a bulk row that is still `<unchanged>`, for tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unchanged(pub FieldId);

/// Reported by the block of every field row: which field it edits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FieldRow(pub FieldId);

/// Fields that are edited as a whole (a list, a display choice): a bulk row shows
/// `<unchanged>` and a Change button for them until the user starts editing, because their
/// control cannot show a missing value.
const fn edited_as_whole(field: FieldId) -> bool {
    matches!(
        field,
        FieldId::Forwarding | FieldId::SshPortKnock | FieldId::RdpMonitors | FieldId::Accent
    )
}

/// The field and label of every field row drawn, for naming the settings of a bulk edit.
#[derive(Default)]
pub struct RowLabels(RefCell<Vec<(FieldId, String)>>);

impl RowLabels {
    pub fn into_vec(self) -> Vec<(FieldId, String)> {
        self.0.into_inner()
    }
}

/// What the tabs need to draw a field: the form (its values and each field's lock state) and
/// the errors to show. For a bulk edit `bulk` is the edit and `form` its scratch form: a field
/// the user has not touched is drawn empty as `<unchanged>`, and a field that does not apply to
/// every selected session is not drawn.
#[derive(Clone, Copy)]
pub struct FieldView<'f> {
    pub form: &'f SessionForm,
    /// Empty until the user first tries to save.
    pub errors: &'f [FormError],
    pub bulk: Option<&'f BulkForm>,
    /// The search that narrows the rows and counts those it lets through; `None` shows every
    /// row.
    search: Option<&'f Hits>,
    /// The expanded sections; `None` expands every one.
    open: Option<&'f HashSet<SectionId>>,
    /// Whether a search expands the sections it has hits in.
    expand_on_search: bool,
    /// Where the rows drawn are noted, if anywhere.
    labels: Option<&'f RowLabels>,
}

impl<'f> FieldView<'f> {
    pub fn new(form: &'f SessionForm, errors: &'f [FormError]) -> Self {
        Self {
            form,
            errors,
            bulk: None,
            search: None,
            open: None,
            expand_on_search: false,
            labels: None,
        }
    }

    /// These rows, noting each field row in `labels` as it is drawn.
    pub fn collecting(self, labels: &'f RowLabels) -> Self {
        Self {
            labels: Some(labels),
            ..self
        }
    }

    pub fn with_bulk(self, bulk: Option<&'f BulkForm>) -> Self {
        Self { bulk, ..self }
    }

    /// These rows narrowed by `search`; none shows every row.
    pub fn searching(self, search: Option<&'f Hits>) -> Self {
        Self { search, ..self }
    }

    /// These rows without the errors, for a group that draws its own.
    pub fn without_errors(&self) -> Self {
        Self {
            errors: &[],
            ..*self
        }
    }

    /// These rows without the search, for a group that checked it as a whole.
    pub fn unfiltered(&self) -> Self {
        Self {
            search: None,
            ..*self
        }
    }

    /// Whether a search narrows the rows.
    pub fn is_searching(&self) -> bool {
        self.search.is_some()
    }

    /// Whether a field passes the search (always without one): its `label`, `notes` and
    /// `value` are what the query is looked for in. A field that passes is counted.
    pub fn admits(&self, label: &str, notes: &[&str], value: &str) -> bool {
        let mut texts = vec![label];
        texts.extend_from_slice(notes);
        texts.push(value);
        self.admits_any(&texts)
    }

    /// [`Self::admits`] for a group that is one unit in the count: it passes when its words are
    /// found across `texts`.
    pub fn admits_any(&self, texts: &[&str]) -> bool {
        self.search.is_none_or(|search| search.admits_any(texts))
    }

    /// Whether what was asked last passed (always without a search): for a warning drawn
    /// under the row it belongs to, which shows only with that row.
    pub fn row_shown(&self) -> bool {
        self.search.is_none_or(Hits::last_admitted)
    }

    /// How many fields passed so far; a point to compare with [`Self::passed_since`].
    pub fn mark(&self) -> usize {
        self.search.map_or(0, Hits::count)
    }

    /// Whether a field passed since `mark` (always without a search): for a group of rows that
    /// shows its heading only when one of them does.
    pub fn passed_since(&self, mark: usize) -> bool {
        self.search.is_none_or(|search| search.count() > mark)
    }

    /// These rows with `open` as the expanded sections; without it every section is expanded.
    /// While searching, sections with hits also expand when `expand_on_search`.
    pub fn with_sections(self, open: &'f HashSet<SectionId>, expand_on_search: bool) -> Self {
        Self {
            open: Some(open),
            expand_on_search,
            ..self
        }
    }

    /// The `rows` of section `id` under a collapsible header. The rows are built whether or not
    /// the section is expanded, so a search counts the hits inside a collapsed one; a search
    /// with no hit in them leaves the section out.
    pub fn section<'a>(
        &self,
        id: SectionId,
        rows: impl FnOnce() -> Element<'a, Message>,
    ) -> Element<'a, Message> {
        let mark = self.mark();
        let body = rows();
        if !self.passed_since(mark) {
            return space().into();
        }
        let expanded = (self.is_searching() && self.expand_on_search)
            || self.open.is_none_or(|open| open.contains(&id));
        Collapsible::new(id.title(), expanded, Message::ToggleSection(id))
            .body(move || body)
            .into()
    }

    /// `body` under the heading `title`; a search that passed none of its fields since `mark`
    /// leaves out both.
    pub fn headed<'a>(
        &self,
        mark: usize,
        title: &'static str,
        body: Element<'a, Message>,
    ) -> Element<'a, Message> {
        if !self.passed_since(mark) {
            return space().into();
        }
        column![SectionHeader::new(title), body]
            .spacing(ROW_GAP)
            .into()
    }

    /// `value` as the search sees it: nothing while a bulk edit leaves the field as it is.
    fn searched_value<'v>(&self, field: FieldId, value: &'v str) -> &'v str {
        if self.unchanged(field) { "" } else { value }
    }

    /// A row of `field` passes the search; see [`Self::admits`].
    fn admits_row(&self, field: FieldId, label: &str, notes: &[&str], shown: &str) -> bool {
        if let Some(labels) = self.labels {
            labels.0.borrow_mut().push((field, label.to_owned()));
        }
        self.admits(label, notes, self.searched_value(field, shown))
    }

    /// [`Self::admits_row`] for rows whose notes may be owned text.
    fn admits_noted_row<'a, N: Clone + IntoFragment<'a>>(
        &self,
        field: FieldId,
        label: &str,
        notes: &[N],
        shown: &str,
    ) -> bool {
        let texts: Vec<_> = notes
            .iter()
            .cloned()
            .map(IntoFragment::into_fragment)
            .collect();
        let notes: Vec<&str> = texts.iter().map(AsRef::as_ref).collect();
        self.admits_row(field, label, &notes, shown)
    }

    /// A read-only row: `label` and the `value` it is fixed to, as one framed block.
    pub fn static_row<'a>(&self, label: &'static str, value: String) -> Element<'a, Message> {
        if !self.admits(label, &[], &value) {
            return space().into();
        }
        static_row(label, value)
    }

    /// A [`check_block`] that passes the search by its label and `notes`.
    pub fn check_block<'a>(
        &self,
        label: &'static str,
        notes: &[&'static str],
        on: bool,
        on_toggle: impl Fn(bool) -> Message + 'a,
    ) -> Element<'a, Message> {
        if !self.admits(label, notes, "") {
            return space().into();
        }
        check_block(label, notes, on, on_toggle)
    }

    /// Whether `field` is drawn: always, except in a bulk edit of sessions that do not all have
    /// it, in a profile, which has no row for a host or a name, and for a protocol without it.
    pub fn applies(&self, field: FieldId) -> bool {
        self.form.shows(field) && self.bulk.is_none_or(|bulk| bulk.applies_to_all(field))
    }

    pub fn is_bulk(&self) -> bool {
        self.bulk.is_some()
    }

    /// Whether a bulk edit leaves `field` as each session has it or resets it: either way the
    /// row has no value of its own to show.
    pub fn unchanged(&self, field: FieldId) -> bool {
        self.bulk.is_some_and(|bulk| !bulk.is_set(field))
    }

    /// Whether a bulk edit resets `field` to inherited in every session.
    pub fn inherits(&self, field: FieldId) -> bool {
        self.bulk.is_some_and(|bulk| bulk.inherits(field))
    }

    /// These rows without the bulk look and the reset button: for the rows below a field that
    /// is already changed, which belong to its group.
    pub fn dependent(&self) -> Self {
        Self {
            bulk: None,
            ..*self
        }
    }

    /// `placeholder`, or `<unchanged>` while a bulk edit leaves `field` as each session has it.
    pub fn placeholder(&self, field: FieldId, placeholder: &'static str) -> &'static str {
        self.bulk
            .and_then(|bulk| bulk.placeholder(field))
            .unwrap_or(placeholder)
    }

    /// A text field for `field`: empty with the `<unchanged>` placeholder while a bulk edit
    /// leaves it as each session has it.
    pub fn input<'a>(
        &self,
        field: FieldId,
        placeholder: &'static str,
        value: &str,
    ) -> TextInput<'a, Message> {
        let value = if self.unchanged(field) { "" } else { value };
        style::text_field(self.placeholder(field, placeholder), value)
    }

    /// A pick list for `field`: nothing selected and `<unchanged>` as its placeholder while a
    /// bulk edit leaves it as each session has it.
    pub fn choice<'a, T>(
        &self,
        field: FieldId,
        options: Vec<Choice<T>>,
        current: Option<&T>,
        on_select: impl Fn(T) -> Message + 'a,
    ) -> Element<'a, Message>
    where
        T: Clone + PartialEq + 'a,
    {
        let current = current.filter(|_| !self.unchanged(field));
        choice_list_as(
            self.placeholder(field, strings::EDITOR_CHOOSE),
            options,
            current,
            on_select,
        )
    }

    /// One labelled row. An editable field shows `control()`; a locked or fixed one shows
    /// `shown` as plain text with no way to edit it, like the settings screen, and a locked one
    /// adds the lock badge and note.
    pub fn row<'a>(
        &self,
        field: FieldId,
        label: &'static str,
        shown: String,
        control: impl FnOnce() -> Element<'a, Message>,
    ) -> Element<'a, Message> {
        self.noted_row::<&str>(field, label, shown, &[], control)
    }

    /// A [`Self::row`] with `notes` inside its block, under the line.
    pub fn noted_row<'a, N: Clone + IntoFragment<'a>>(
        &self,
        field: FieldId,
        label: &'static str,
        shown: String,
        notes: &[N],
        control: impl FnOnce() -> Element<'a, Message>,
    ) -> Element<'a, Message> {
        if !self.applies(field) || !self.admits_noted_row(field, label, notes, &shown) {
            return space().into();
        }
        let state = self.form.field_state(field);
        let control = if state != RowState::Editable {
            text(self.fixed_text(shown)).into()
        } else if self.inherits(field) {
            self.inherit_prompt()
        } else if self.unchanged(field) && edited_as_whole(field) {
            self.change_prompt(field)
        } else {
            control()
        };
        let line = row![
            text(label).width(LABEL_WIDTH),
            container(control).width(Length::Fill)
        ]
        .spacing(LABEL_GAP);
        self.block(field, state, line, notes, None)
    }

    /// A [`Self::row`] for an inheritable unit: while the unit is not set the control shows what
    /// it resolves to and the row says where that comes from; a set unit gets a button that
    /// takes it back to inheriting. A bulk edit draws the plain row.
    pub fn unit_row<'a>(
        &self,
        field: FieldId,
        label: &'static str,
        unit: &UnitState,
        shown: String,
        control: impl FnOnce() -> Element<'a, Message>,
    ) -> Element<'a, Message> {
        self.noted_unit_row::<&str>(field, label, &[], unit, shown, control)
    }

    /// A [`Self::unit_row`] with `notes` inside its block, under the line.
    pub fn noted_unit_row<'a, N: Clone + IntoFragment<'a>>(
        &self,
        field: FieldId,
        label: &'static str,
        notes: &[N],
        unit: &UnitState,
        shown: String,
        control: impl FnOnce() -> Element<'a, Message>,
    ) -> Element<'a, Message> {
        if self.is_bulk() {
            return self.noted_row(field, label, shown, notes, control);
        }
        if !self.applies(field) || !self.admits_noted_row(field, label, notes, &shown) {
            return space().into();
        }
        let state = self.form.field_state(field);
        let control = if state == RowState::Editable {
            control()
        } else {
            text(shown).into()
        };
        let line = row![
            text(label).width(LABEL_WIDTH),
            container(control).width(Length::Fill)
        ]
        .spacing(LABEL_GAP);
        self.block(field, state, line, notes, Some(unit))
    }

    /// A [`Self::toggle_row`] for an inheritable unit, as [`Self::noted_unit_row`] is for a row.
    #[allow(clippy::too_many_arguments)]
    pub fn noted_unit_toggle_row<'a>(
        &self,
        field: FieldId,
        label: &'static str,
        notes: &[&'static str],
        unit: &UnitState,
        shown_on: String,
        on: bool,
        on_toggle: impl Fn(bool) -> Message + 'a,
    ) -> Element<'a, Message> {
        if self.is_bulk() {
            return self.toggle_row(field, label, notes, shown_on, on, Some(on_toggle));
        }
        if !self.applies(field) || !self.admits_row(field, label, notes, &shown_on) {
            return space().into();
        }
        let state = self.form.field_state(field);
        let line = row![text(label).width(Length::Fill)]
            .spacing(LABEL_GAP)
            .align_y(Alignment::Center);
        let line = if state == RowState::Editable {
            line.push(key_check(on).on_toggle(on_toggle))
        } else {
            line.push(text(shown_on))
        };
        self.block(field, state, line, notes, Some(unit))
    }

    /// A row for an on/off setting: `label` on the left and the checkbox at the far right. A
    /// locked or fixed field shows `shown_on` instead of the box, and a `None` `on_toggle`
    /// leaves the box disabled. A bulk edit draws a three-way box instead (unchanged, on,
    /// off).
    pub fn toggle_row<'a>(
        &self,
        field: FieldId,
        label: &'static str,
        notes: &[&'static str],
        shown_on: String,
        on: bool,
        on_toggle: Option<impl Fn(bool) -> Message + 'a>,
    ) -> Element<'a, Message> {
        if !self.applies(field) || !self.admits_row(field, label, notes, &shown_on) {
            return space().into();
        }
        let state = self.form.field_state(field);
        let line = row![text(label).width(Length::Fill)]
            .spacing(LABEL_GAP)
            .align_y(Alignment::Center);
        let line = match (state, self.bulk, on_toggle) {
            (RowState::Editable, Some(bulk), Some(on_toggle)) => {
                if bulk.inherits(field) {
                    line.push(self.inherit_prompt())
                } else {
                    let value = bulk.is_set(field).then_some(on);
                    line.push(tri_state(value, move |next| {
                        next.map_or(Message::Reset(field), &on_toggle)
                    }))
                }
            }
            (RowState::Editable, None, on_toggle) => {
                line.push(key_check(on).on_toggle_maybe(on_toggle))
            }
            _ => line.push(text(self.fixed_text(shown_on))),
        };
        self.block(field, state, line, notes, None)
    }

    /// What a locked or fixed field shows: its value, or `<unchanged>` in a bulk edit, which
    /// has no value of its own to show.
    fn fixed_text(&self, shown: String) -> String {
        if self.is_bulk() {
            strings::BULK_UNCHANGED.to_owned()
        } else {
            shown
        }
    }

    /// The stand-in for the control of a bulk row that resets its unit to inherited.
    fn inherit_prompt<'a>(&self) -> Element<'a, Message> {
        text(strings::BULK_INHERITED)
            .style(crate::theme::secondary_text)
            .width(Length::Fill)
            .into()
    }

    /// The stand-in for the control of a field edited as a whole: `<unchanged>` and a button
    /// that starts changing it.
    fn change_prompt<'a>(&self, field: FieldId) -> Element<'a, Message> {
        row![
            text(strings::BULK_UNCHANGED)
                .style(crate::theme::secondary_text)
                .width(Length::Fill),
            ButtonKind::Secondary
                .button(strings::BULK_CHANGE)
                .on_press(Message::Touch(field)),
        ]
        .spacing(LABEL_GAP)
        .align_y(Alignment::Center)
        .into()
    }

    /// The button that takes the unit of `field` back to inheriting.
    fn inherit_button<'a>(field: FieldId) -> Element<'a, Message> {
        ButtonKind::Secondary
            .button(strings::EDITOR_RESET_INHERITED)
            .on_press(Message::Edit(Edit::inherit(field)))
            .into()
    }

    /// The framed block of one field: its `line` (with the lock badge when an administrator
    /// locked it, the reset button of a changed bulk field or that of a unit set here), the
    /// `notes`, the caption of an inherited `unit`, the lock note and the field's error.
    fn block<'a, N: Clone + IntoFragment<'a>>(
        &self,
        field: FieldId,
        state: RowState,
        mut line: Row<'a, Message>,
        notes: &[N],
        unit: Option<&UnitState>,
    ) -> Element<'a, Message> {
        if state == RowState::AdminLocked {
            line = line.push(text(strings::LOCKED_BADGE).style(text::warning));
        }
        if state == RowState::Editable
            && let Some(bulk) = self.bulk
        {
            if bulk.is_touched(field) {
                line = line.push(
                    ButtonKind::Secondary
                        .button(strings::BULK_RESET)
                        .on_press(Message::Reset(field)),
                );
            }
            if bulk.offers_inherit(field) && !bulk.inherits(field) {
                line = line.push(Self::inherit_button(field));
            }
        }
        if state == RowState::Editable && unit == Some(&UnitState::Set) {
            line = line.push(Self::inherit_button(field));
        }
        let mut cell: Column<'a, Message> = column![line].spacing(2);
        for line in notes {
            cell = cell.push(note(line.clone()));
        }
        if let Some(UnitState::Inherited(caption)) = unit {
            cell = cell.push(note(caption.clone()));
        }
        if state == RowState::AdminLocked {
            cell = cell.push(
                text(strings::LOCKED_BY_POLICY)
                    .size(style::TEXT_SM)
                    .style(crate::theme::secondary_text),
            );
        }
        if let Some(error) = self.errors.iter().find(|error| error.field == field) {
            cell = cell.push(
                text(strings::form_error(error.kind))
                    .size(style::TEXT_SM)
                    .style(text::danger),
            );
        }
        let block = annotate(framed(cell), FieldRow(field));
        if self.unchanged(field) {
            annotate(block, Unchanged(field))
        } else {
            block
        }
    }
}

#[cfg(test)]
mod tests {
    use iced::advanced::renderer::Headless;
    use iced::advanced::widget::operation::focusable;
    use iced::advanced::widget::{Id, Operation};
    use iced::widget::{column, space};
    use iced::{Font, Pixels, Rectangle, Size, Theme};
    use iced_runtime::user_interface::{Cache, UserInterface};

    use super::*;
    use crate::dialogs::session_editor::form::FieldPolicy;

    const VIEW_WIDTH: f32 = 900.0;

    /// The bounds of the containers and focusable widgets of a laid-out view, in tree order.
    #[derive(Default)]
    struct Bounds {
        containers: Vec<Rectangle>,
        focusables: Vec<Rectangle>,
    }

    impl Operation for Bounds {
        fn container(&mut self, _: Option<&Id>, bounds: Rectangle) {
            self.containers.push(bounds);
        }

        fn focusable(
            &mut self,
            _: Option<&Id>,
            bounds: Rectangle,
            _: &mut dyn focusable::Focusable,
        ) {
            self.focusables.push(bounds);
        }

        fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
            operate(self);
        }
    }

    impl Bounds {
        fn of(view: Element<'_, Message>) -> Self {
            // The software renderer finishes at once, so one poll is enough.
            let creating = std::pin::pin!(<iced::Renderer as Headless>::new(
                Font::default(),
                Pixels(16.0),
                Some("tiny-skia"),
            ));
            let mut context = std::task::Context::from_waker(std::task::Waker::noop());
            let mut renderer = match creating.poll(&mut context) {
                std::task::Poll::Ready(renderer) => renderer.expect("the software renderer"),
                std::task::Poll::Pending => panic!("the software renderer waited on something"),
            };
            let mut ui: UserInterface<'_, Message, Theme, iced::Renderer> = UserInterface::build(
                view,
                Size::new(VIEW_WIDTH, 700.0),
                Cache::default(),
                &mut renderer,
            );
            let mut bounds = Self::default();
            ui.operate(&renderer, &mut bounds);
            bounds
        }

        /// The row blocks: the innermost containers as wide as the view (a column of rows is
        /// as wide too, but holds them).
        fn frames(&self) -> Vec<Rectangle> {
            let wide: Vec<Rectangle> = self
                .containers
                .iter()
                .copied()
                .filter(|bounds| bounds.width == VIEW_WIDTH)
                .collect();
            wide.iter()
                .copied()
                .filter(|outer| {
                    !wide.iter().any(|inner| {
                        inner != outer
                            && inner.y >= outer.y
                            && inner.y + inner.height <= outer.y + outer.height
                    })
                })
                .collect()
        }
    }

    fn form(policy: FieldPolicy) -> SessionForm {
        SessionForm::new_session(None, policy)
    }

    fn marker<'a>() -> Element<'a, Message> {
        container(space::horizontal()).height(10).into()
    }

    #[test]
    fn a_row_gives_its_label_the_label_width_and_the_control_the_rest() {
        let form = form(FieldPolicy::default());
        let fields = FieldView::new(&form, &[]);

        let bounds = Bounds::of(fields.row(FieldId::Name, "Name", String::new(), marker));

        let frame = bounds.frames()[0];
        let control = bounds
            .containers
            .iter()
            .copied()
            .find(|inner| inner.x > frame.x + style::SPACE_MD)
            .expect("the control column");
        assert_eq!(
            control.x,
            frame.x + style::SPACE_MD + LABEL_WIDTH + LABEL_GAP
        );
        assert_eq!(
            control.x + control.width,
            frame.x + frame.width - style::SPACE_MD
        );
    }

    #[test]
    fn a_toggle_row_puts_the_box_at_the_far_right_of_its_block() {
        let form = form(FieldPolicy::default());
        let fields = FieldView::new(&form, &[]);

        let bounds = Bounds::of(fields.toggle_row(
            FieldId::AgentForwarding,
            "Forward the SSH agent",
            &["A note"],
            String::new(),
            true,
            Some(|_| Message::Save),
        ));

        let frame = bounds.frames()[0];
        let [check] = bounds.focusables[..] else {
            panic!("one checkbox, found {:?}", bounds.focusables);
        };
        assert_eq!(
            check.x + check.width,
            frame.x + frame.width - style::SPACE_MD
        );
        assert!(check.y < frame.y + frame.height / 2.0, "above the note");
    }

    #[test]
    fn a_check_block_puts_the_box_at_the_far_right_of_its_block() {
        let bounds = Bounds::of(check_block("Compression", &["A note"], false, |_| {
            Message::Save
        }));

        let frame = bounds.frames()[0];
        let [check] = bounds.focusables[..] else {
            panic!("one checkbox");
        };
        assert_eq!(
            check.x + check.width,
            frame.x + frame.width - style::SPACE_MD
        );
    }

    #[test]
    fn a_locked_toggle_row_shows_no_checkbox_and_a_disabled_one_cannot_be_focused() {
        let locked = form(FieldPolicy::locking([FieldId::AgentForwarding]));
        let open = form(FieldPolicy::default());
        let checkboxes = |form: &SessionForm, on_toggle: Option<fn(bool) -> Message>| {
            let fields = FieldView::new(form, &[]);
            Bounds::of(fields.toggle_row(
                FieldId::AgentForwarding,
                "Forward the SSH agent",
                &[],
                "On".to_owned(),
                true,
                on_toggle,
            ))
            .focusables
            .len()
        };

        assert_eq!(checkboxes(&locked, Some(|_| Message::Save)), 0);
        assert_eq!(checkboxes(&open, Some(|_| Message::Save)), 1);
        assert_eq!(checkboxes(&open, None), 0);
    }

    #[test]
    fn stacked_rows_are_separate_blocks_with_a_gap() {
        let form = form(FieldPolicy::default());
        let fields = FieldView::new(&form, &[]);
        let stacked = column![
            fields.row(FieldId::Name, "Name", String::new(), marker),
            fields.row(FieldId::Host, "Host", String::new(), marker),
        ]
        .spacing(ROW_GAP);

        let frames = Bounds::of(stacked.into()).frames();

        let [first, second] = frames[..] else {
            panic!("two blocks, found {frames:?}");
        };
        assert_ne!(first, second);
        assert_eq!(second.y - (first.y + first.height), ROW_GAP);
    }

    #[test]
    fn a_note_stays_inside_the_block_of_its_row() {
        let form = form(FieldPolicy::default());
        let fields = FieldView::new(&form, &[]);
        let stacked = column![
            fields.noted_row(FieldId::Name, "Name", String::new(), &["A note"], marker),
            fields.row(FieldId::Host, "Host", String::new(), marker),
        ]
        .spacing(ROW_GAP);

        let frames = Bounds::of(stacked.into()).frames();

        let [noted, plain] = frames[..] else {
            panic!("two blocks, found {frames:?}");
        };
        assert!(noted.height > plain.height);
    }
}

#[cfg(test)]
mod bulk_tests {
    use iced::keyboard::key::Named;
    use iced::widget::space;
    use transitus_core::model::Session;

    use super::super::form::{Edit, FieldPolicy};
    use super::super::protocol_tabs::{ProtocolKind, blank_config};
    use super::super::store::test_support::{folder, ssh_session};
    use super::*;
    use crate::dialogs::keys::harness::Ui;
    use crate::widgets::annotated::probe::collect;

    fn bulk_of(sessions: &[Session]) -> BulkForm {
        BulkForm::from_sessions(sessions, FieldPolicy::default())
    }

    fn ssh_pair() -> Vec<Session> {
        let lab = folder("Lab", None);
        vec![
            ssh_session("a", lab.id, "10.0.0.1"),
            ssh_session("b", lab.id, "10.0.0.2"),
        ]
    }

    fn marker<'a>() -> Element<'a, Message> {
        container(space::horizontal()).height(10).into()
    }

    fn view_of<'a>(bulk: &'a BulkForm, errors: &'a [FormError]) -> FieldView<'a> {
        FieldView::new(bulk.scratch(), errors).with_bulk(Some(bulk))
    }

    fn unchanged_fields(view: Element<'_, Message>) -> Vec<FieldId> {
        collect::<Unchanged, Message>(view)
            .into_iter()
            .map(|Unchanged(field)| field)
            .collect()
    }

    #[test]
    fn an_unchanged_row_is_marked_and_a_changed_one_has_a_reset_that_clears_it() {
        let mut bulk = bulk_of(&ssh_pair());
        let host =
            |bulk: &BulkForm| view_of(bulk, &[]).row(FieldId::Host, "Host", String::new(), marker);

        assert_eq!(unchanged_fields(host(&bulk)), [FieldId::Host]);
        assert!(Ui::new(host(&bulk)).focusables().is_empty());

        bulk.edit(Edit::Host("10.9.9.9".to_owned())).expect("host");

        assert!(unchanged_fields(host(&bulk)).is_empty());
        let mut ui = Ui::new(host(&bulk));
        assert_eq!(ui.focusables().len(), 1, "the reset button");
        ui.tab();
        let pressed = ui.tap(Named::Space);
        assert!(
            matches!(pressed[..], [Message::Reset(FieldId::Host)]),
            "{pressed:?}"
        );
    }

    #[test]
    fn a_plain_editor_row_has_neither_the_mark_nor_a_reset() {
        let form = SessionForm::new_session(None, FieldPolicy::default());
        let fields = FieldView::new(&form, &[]);

        let row = fields.row(FieldId::Host, "Host", String::new(), marker);

        assert!(unchanged_fields(row).is_empty());
        let row = fields.row(FieldId::Host, "Host", String::new(), marker);
        assert!(Ui::new(row).focusables().is_empty());
    }

    #[test]
    fn a_row_for_a_field_not_every_session_has_is_not_drawn() {
        let lab = folder("Lab", None);
        let serial = Session {
            protocol: blank_config(ProtocolKind::Serial),
            ..ssh_session("s", lab.id, "h")
        };
        let bulk = bulk_of(&[ssh_session("a", lab.id, "10.0.0.1"), serial]);
        let fields = view_of(&bulk, &[]);
        assert!(!fields.applies(FieldId::Host));

        let host = fields.row(FieldId::Host, "Host", String::new(), marker);
        let agent = fields.toggle_row(
            FieldId::AgentForwarding,
            "Agent",
            &[],
            String::new(),
            false,
            Some(|_| Message::Save),
        );

        for row in [host, agent] {
            assert!(unchanged_fields(row).is_empty());
        }
        let folder_row = fields.row(FieldId::Folder, "Folder", String::new(), marker);
        assert_eq!(unchanged_fields(folder_row), [FieldId::Folder]);
    }

    #[test]
    fn a_toggle_is_a_three_way_box_that_cycles_and_can_go_back_to_unchanged() {
        let mut bulk = bulk_of(&ssh_pair());
        let toggle = |bulk: &BulkForm| {
            view_of(bulk, &[]).toggle_row(
                FieldId::AgentForwarding,
                "Agent",
                &[],
                String::new(),
                false,
                Some(|on| if on { Message::Save } else { Message::Cancel }),
            )
        };
        let space_pressed = |bulk: &BulkForm| {
            let mut ui = Ui::new(toggle(bulk));
            ui.tab();
            ui.tap(Named::Space)
        };

        assert_eq!(
            unchanged_fields(toggle(&bulk)),
            [FieldId::AgentForwarding],
            "starts unchanged"
        );
        let first = space_pressed(&bulk);
        assert!(matches!(first[..], [Message::Save]), "on first: {first:?}");

        bulk.touch(FieldId::AgentForwarding).expect("touch");
        assert!(unchanged_fields(toggle(&bulk)).is_empty());
        let off = space_pressed(&bulk);
        assert!(
            matches!(off[..], [Message::Reset(FieldId::AgentForwarding)]),
            "an off box goes back to unchanged: {off:?}"
        );
    }

    #[test]
    fn a_field_edited_as_a_whole_offers_change_until_it_is_touched() {
        let mut bulk = bulk_of(&ssh_pair());
        let forwards = |bulk: &BulkForm| {
            view_of(bulk, &[]).row(FieldId::Forwarding, "Forwards", String::new(), marker)
        };
        let mut ui = Ui::new(forwards(&bulk));

        ui.tab();
        let pressed = ui.tap(Named::Enter);

        assert!(
            matches!(pressed[..], [Message::Touch(FieldId::Forwarding)]),
            "{pressed:?}"
        );
        assert_eq!(unchanged_fields(forwards(&bulk)), [FieldId::Forwarding]);
        bulk.touch(FieldId::Forwarding).expect("touch");
        assert!(unchanged_fields(forwards(&bulk)).is_empty());
        let mut ui = Ui::new(forwards(&bulk));
        ui.tab();
        let reset = ui.tap(Named::Space);
        assert!(
            matches!(reset[..], [Message::Reset(FieldId::Forwarding)]),
            "the control shows and the reset button is the only stop: {reset:?}"
        );
    }

    #[test]
    fn a_locked_field_reads_unchanged_and_cannot_be_edited() {
        let sessions = ssh_pair();
        let bulk = BulkForm::from_sessions(&sessions, FieldPolicy::locking([FieldId::Jump]));
        let fields = view_of(&bulk, &[]);

        let row = fields.row(FieldId::Jump, "Connect through", "shown".to_owned(), marker);

        assert_eq!(unchanged_fields(row), [FieldId::Jump]);
        let row = fields.row(FieldId::Jump, "Connect through", "shown".to_owned(), marker);
        assert!(Ui::new(row).focusables().is_empty());
    }

    #[test]
    fn a_text_field_is_empty_with_the_unchanged_placeholder_until_it_is_edited() {
        let mut bulk = bulk_of(&ssh_pair());

        assert_eq!(
            view_of(&bulk, &[]).placeholder(FieldId::Port, "22"),
            strings::BULK_UNCHANGED
        );
        bulk.edit(Edit::Port("2222".to_owned())).expect("port");
        assert_eq!(view_of(&bulk, &[]).placeholder(FieldId::Port, "22"), "22");
        let plain = SessionForm::new_session(None, FieldPolicy::default());
        let fields = FieldView::new(&plain, &[]);
        assert_eq!(fields.placeholder(FieldId::Port, "22"), "22");
    }

    #[test]
    fn a_new_view_is_not_a_bulk_edit_until_one_is_attached() {
        let bulk = bulk_of(&ssh_pair());
        let plain = SessionForm::new_session(None, FieldPolicy::default());

        assert!(FieldView::new(&plain, &[]).bulk.is_none());
        assert!(
            FieldView::new(bulk.scratch(), &[])
                .with_bulk(Some(&bulk))
                .is_bulk()
        );
    }
}

#[cfg(test)]
mod section_tests {
    use iced::widget::space;

    use super::super::form::FieldPolicy;
    use super::*;
    use crate::widgets::annotated::probe::collect;
    use crate::widgets::field_filter::FieldFilter;
    use crate::widgets::ui::Part;

    fn marker<'a>() -> Element<'a, Message> {
        container(space::horizontal()).height(10).into()
    }

    fn hits(query: &str) -> Hits {
        let mut filter = FieldFilter::default();
        filter.set(query);
        Hits::of(&filter).expect("an active query")
    }

    fn section_of(fields: &FieldView<'_>, id: SectionId) -> Element<'static, Message> {
        fields.section(id, || {
            fields.row(FieldId::Name, "Name", String::new(), marker)
        })
    }

    fn parts(view: Element<'_, Message>) -> Vec<Part> {
        collect::<Part, Message>(view)
    }

    #[test]
    fn a_section_is_open_only_when_listed_without_a_search() {
        let form = SessionForm::new_session(None, FieldPolicy::default());
        let open = HashSet::from([SectionId::General]);
        let fields = FieldView::new(&form, &[]).with_sections(&open, true);

        assert_eq!(
            parts(section_of(&fields, SectionId::General)),
            [Part::Collapsible("General".to_owned(), true)]
        );
        assert_eq!(
            parts(section_of(&fields, SectionId::Notes)),
            [Part::Collapsible("Notes".to_owned(), false)]
        );
    }

    #[test]
    fn a_collapsed_section_counts_its_hits_and_a_search_expands_it_when_asked() {
        let form = SessionForm::new_session(None, FieldPolicy::default());
        let open = HashSet::new();
        let search = hits("name");
        let fields = FieldView::new(&form, &[])
            .searching(Some(&search))
            .with_sections(&open, true);

        let view = section_of(&fields, SectionId::Notes);

        assert_eq!(search.count(), 1);
        assert_eq!(parts(view), [Part::Collapsible("Notes".to_owned(), true)]);
        let search = hits("name");
        let fields = FieldView::new(&form, &[])
            .searching(Some(&search))
            .with_sections(&open, false);
        assert_eq!(
            parts(section_of(&fields, SectionId::Notes)),
            [Part::Collapsible("Notes".to_owned(), false)]
        );
        assert_eq!(search.count(), 1);
    }

    #[test]
    fn a_section_without_hits_is_hidden_while_searching() {
        let form = SessionForm::new_session(None, FieldPolicy::default());
        let open = SectionId::initially_open(false);
        let search = hits("zzzz");
        let fields = FieldView::new(&form, &[])
            .searching(Some(&search))
            .with_sections(&open, true);

        assert!(parts(section_of(&fields, SectionId::General)).is_empty());
        assert_eq!(search.count(), 0);
    }
}
