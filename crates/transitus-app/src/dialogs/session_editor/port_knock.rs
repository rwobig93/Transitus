//! The Port knocking group of the SSH tab: the sequence an SSH, SFTP or SCP connection sends
//! before it dials the server.
//!
//! [`KnockForm`] is the draft of `SshSessionOptions::knock`, which is one inheritable unit, the
//! whole sequence. The draft has three states, the three-way choice of the row: inherit (stores
//! nothing and the row shows the inherited sequence read-only), no knock (stores an empty
//! sequence, "explicitly no knock") and a custom sequence (stores the rows). Ports and pauses
//! are kept as typed text so a half-typed value survives until it is fixed;
//! [`KnockSequence::validate`] decides what a sequence may store. The ports are shown in the
//! editor but never logged: the types here hide them from `Debug`.

use std::fmt;

use iced::widget::{column, container, row, space, text};
use iced::{Element, Length};
use transitus_core::model::{
    KnockError, KnockProtocol, KnockSequence, KnockStep, MAX_KNOCK_STEPS, ProxyChoice,
    SshConnectionSettings, SshSessionOptions,
};

use super::Message;
use super::fields::{Choice, FieldView, ROW_GAP, UnitState, choice_list, note};
use super::form::{Edit, ErrorKind, FieldId, FieldPolicy, FormError};
use super::protocol_tabs::{ProtocolEdit, SshEdit};
use super::unit::UnitRows;
use crate::strings;
use crate::style;
use crate::widgets::ui::ButtonKind;

/// The pause a new step starts with, in milliseconds.
const NEW_STEP_DELAY_MS: u32 = 100;

/// The three states of the choice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KnockMode {
    /// The session sets nothing and takes the sequence of its profile.
    Inherit,
    /// The session sends no knock, whatever its profile sets.
    NoKnock,
    /// The session sends its own sequence.
    Custom,
}

impl KnockMode {
    pub const ALL: [Self; 3] = [Self::Inherit, Self::NoKnock, Self::Custom];
}

/// What is wrong with the sequence. Names the step and the limit, never a port.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KnockProblem {
    /// A custom sequence with no step.
    NoSteps,
    /// The port of this (one-based) step is empty, no number, or beyond 65535.
    Port { step: usize },
    /// The pause of this step is no whole number of milliseconds.
    Delay { step: usize },
    /// The steps are complete and the sequence refuses them.
    Sequence(KnockError),
}

impl KnockProblem {
    /// The (one-based) step the problem belongs to; `None` for one of the whole sequence.
    pub const fn step(&self) -> Option<usize> {
        match self {
            Self::Port { step } | Self::Delay { step } => Some(*step),
            Self::Sequence(KnockError::ZeroPort { step } | KnockError::StepDelay { step, .. }) => {
                Some(*step)
            }
            Self::NoSteps
            | Self::Sequence(KnockError::TooManySteps { .. } | KnockError::TotalDelay { .. }) => {
                None
            }
        }
    }
}

/// One step as typed.
#[derive(Clone, PartialEq, Eq)]
pub struct KnockRow {
    pub port: String,
    pub protocol: KnockProtocol,
    /// The pause after the step, in milliseconds; empty is none.
    pub delay: String,
}

impl fmt::Debug for KnockRow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KnockRow(..)")
    }
}

impl KnockRow {
    /// A step that waits for its port.
    fn new() -> Self {
        Self {
            port: String::new(),
            protocol: KnockProtocol::Tcp,
            delay: NEW_STEP_DELAY_MS.to_string(),
        }
    }

    fn from_step(step: &KnockStep) -> Self {
        Self {
            port: step.port.to_string(),
            protocol: step.protocol,
            delay: step.delay_ms.to_string(),
        }
    }

    /// The step this row types, or what is wrong with it at (one-based) number `step`. A port
    /// of 0 and a pause beyond the limit are for [`KnockSequence::validate`].
    fn step(&self, step: usize) -> Result<KnockStep, KnockProblem> {
        let port = self
            .port
            .trim()
            .parse()
            .map_err(|_| KnockProblem::Port { step })?;
        let delay_ms = match self.delay.trim() {
            "" => 0,
            text => text.parse().map_err(|_| KnockProblem::Delay { step })?,
        };
        Ok(KnockStep {
            port,
            protocol: self.protocol,
            delay_ms,
        })
    }
}

/// An edit of one step.
#[derive(Clone, PartialEq)]
pub enum RowEdit {
    Port(String),
    Protocol(KnockProtocol),
    Delay(String),
}

impl fmt::Debug for RowEdit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Port(_) => "Port(..)",
            Self::Protocol(_) => "Protocol(..)",
            Self::Delay(_) => "Delay(..)",
        })
    }
}

/// One edit of the Port knocking group. Taking the unit back to inheriting is the
/// "Reset to inherited" edit every unit has.
#[derive(Clone, Debug, PartialEq)]
pub enum KnockEdit {
    NoKnock,
    /// Sends a sequence of the session's own: the steps already typed, else a copy of `start`
    /// (the inherited sequence), else one new step.
    Custom(KnockSequence),
    /// Adds a step; from another state this starts a custom sequence with that one step.
    Add,
    Remove(usize),
    Up(usize),
    Down(usize),
    Row(usize, RowEdit),
}

impl KnockEdit {
    pub const fn field(&self) -> FieldId {
        FieldId::SshPortKnock
    }
}

/// The draft of a session's port knock.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum KnockForm {
    #[default]
    Inherit,
    NoKnock,
    /// The typed steps; none left is a problem the save reports.
    Custom(Vec<KnockRow>),
}

impl KnockForm {
    /// The draft of the sequence a session stores.
    pub fn from_stored(stored: Option<&KnockSequence>) -> Self {
        match stored {
            None => Self::Inherit,
            Some(sequence) if sequence.is_empty() => Self::NoKnock,
            Some(sequence) => {
                Self::Custom(sequence.steps().iter().map(KnockRow::from_step).collect())
            }
        }
    }

    pub const fn mode(&self) -> KnockMode {
        match self {
            Self::Inherit => KnockMode::Inherit,
            Self::NoKnock => KnockMode::NoKnock,
            Self::Custom(_) => KnockMode::Custom,
        }
    }

    pub const fn is_set(&self) -> bool {
        !matches!(self, Self::Inherit)
    }

    /// The typed steps; none unless the sequence is custom.
    pub fn rows(&self) -> &[KnockRow] {
        match self {
            Self::Custom(rows) => rows,
            Self::Inherit | Self::NoKnock => &[],
        }
    }

    pub fn can_add(&self) -> bool {
        self.rows().len() < MAX_KNOCK_STEPS
    }

    /// The draft as a bulk edit writes it: a changed sequence is the session's own, so one that
    /// still inherits is "no knock".
    pub fn own(&self) -> Self {
        match self {
            Self::Inherit => Self::NoKnock,
            other => other.clone(),
        }
    }

    pub fn edit(&mut self, edit: KnockEdit) {
        match edit {
            KnockEdit::NoKnock => *self = Self::NoKnock,
            KnockEdit::Custom(start) => {
                if !matches!(self, Self::Custom(rows) if !rows.is_empty()) {
                    let mut rows: Vec<KnockRow> =
                        start.steps().iter().map(KnockRow::from_step).collect();
                    if rows.is_empty() {
                        rows.push(KnockRow::new());
                    }
                    *self = Self::Custom(rows);
                }
            }
            KnockEdit::Add => {
                if self.can_add() {
                    let mut rows = std::mem::take(self).into_rows();
                    rows.push(KnockRow::new());
                    *self = Self::Custom(rows);
                }
            }
            KnockEdit::Remove(index) => {
                if let Self::Custom(rows) = self
                    && index < rows.len()
                {
                    rows.remove(index);
                }
            }
            KnockEdit::Up(index) => {
                if let Self::Custom(rows) = self
                    && index > 0
                    && index < rows.len()
                {
                    rows.swap(index - 1, index);
                }
            }
            KnockEdit::Down(index) => {
                if let Self::Custom(rows) = self
                    && index + 1 < rows.len()
                {
                    rows.swap(index, index + 1);
                }
            }
            KnockEdit::Row(index, edit) => {
                if let Self::Custom(rows) = self
                    && let Some(row) = rows.get_mut(index)
                {
                    match edit {
                        RowEdit::Port(value) => row.port = value,
                        RowEdit::Protocol(protocol) => row.protocol = protocol,
                        RowEdit::Delay(value) => row.delay = value,
                    }
                }
            }
        }
    }

    fn into_rows(self) -> Vec<KnockRow> {
        match self {
            Self::Custom(rows) => rows,
            Self::Inherit | Self::NoKnock => Vec::new(),
        }
    }

    /// Takes the unit back to inheriting.
    pub fn reset(&mut self) {
        *self = Self::Inherit;
    }

    /// Everything wrong with the draft: a step is reported once, with the first thing wrong with
    /// it. Only when every step is complete does the sequence judge the whole (the count, the
    /// ports and the pauses).
    pub fn problems(&self) -> Vec<KnockProblem> {
        let Self::Custom(rows) = self else {
            return Vec::new();
        };
        if rows.is_empty() {
            return vec![KnockProblem::NoSteps];
        }
        let mut steps = Vec::with_capacity(rows.len());
        let mut problems = Vec::new();
        for (index, row) in rows.iter().enumerate() {
            match row.step(index + 1) {
                Ok(step) => steps.push(step),
                Err(problem) => problems.push(problem),
            }
        }
        if problems.is_empty()
            && let Err(error) = KnockSequence(steps).validate()
        {
            problems.push(KnockProblem::Sequence(error));
        }
        problems
    }

    /// The value the session stores; `None` inherits. Meant for a draft without problems: a
    /// step that does not parse is left out.
    pub fn stored(&self) -> Option<KnockSequence> {
        match self {
            Self::Inherit => None,
            Self::NoKnock => Some(KnockSequence::default()),
            Self::Custom(rows) => Some(KnockSequence(
                rows.iter()
                    .enumerate()
                    .filter_map(|(index, row)| row.step(index + 1).ok())
                    .collect(),
            )),
        }
    }

    pub fn validate(&self, policy: &FieldPolicy, errors: &mut Vec<FormError>) {
        if policy.allows(FieldId::SshPortKnock) {
            errors.extend(
                self.problems().into_iter().map(|problem| {
                    FormError::new(FieldId::SshPortKnock, ErrorKind::Knock(problem))
                }),
            );
        }
    }

    /// Writes the sequence into `options` when the field is editable, the draft changed and it
    /// is valid; a sequence held as stored stays as it is.
    pub fn apply(&self, options: &mut SshSessionOptions, policy: &FieldPolicy) {
        if policy.allows(FieldId::SshPortKnock)
            && *self != Self::from_stored(options.knock.as_ref())
            && self.problems().is_empty()
        {
            options.knock = self.stored();
        }
    }
}

fn message(edit: KnockEdit) -> Message {
    Message::Edit(Edit::Protocol(ProtocolEdit::Ssh(SshEdit::Knock(edit))))
}

/// The group: the three-way choice, the inherited sequence or the editable steps under it, and
/// a note when the sequence would not be sent.
pub fn view<'a>(fields: &FieldView<'_>, form: &KnockForm) -> Element<'a, Message> {
    // The steps draw their own errors beside the step they belong to.
    let quiet = fields.without_errors();
    let mark = fields.mark();
    let inherited = UnitRows::new(fields).inherited(
        fields.form.resolution().effective().ssh.as_ref(),
        SshConnectionSettings::builtin,
        |settings| &settings.knock,
        |sources| sources.knock,
    );
    let bulk = fields.is_bulk();
    let shown = if bulk { form.own() } else { form.clone() };
    let state = UnitState::new(form.is_set(), || {
        strings::editor_inherited_caption(
            &strings::knock_summary(inherited.value.steps().len()),
            &inherited.source,
        )
    });
    let words = match &shown {
        KnockForm::Inherit => strings::knock_summary(inherited.value.steps().len()),
        KnockForm::NoKnock => strings::knock_summary(0),
        KnockForm::Custom(rows) => strings::knock_summary(rows.len()),
    };
    // The search looks into the steps themselves, so it is settled here for the whole group.
    let steps = match &shown {
        KnockForm::Inherit => inherited
            .value
            .steps()
            .iter()
            .enumerate()
            .map(|(index, step)| strings::knock_step_line(index + 1, step))
            .collect::<Vec<_>>(),
        KnockForm::NoKnock => Vec::new(),
        KnockForm::Custom(rows) => rows
            .iter()
            .map(|row| format!("{} {}", row.port, row.delay))
            .collect(),
    };
    if quiet.applies(FieldId::SshPortKnock)
        && !quiet.admits(
            strings::EDITOR_LABEL_KNOCK,
            &[],
            &format!("{words} {}", steps.join(" ")),
        )
    {
        return space().into();
    }
    let quiet = quiet.unfiltered();
    let start = inherited.value.clone();
    let row_view = quiet.unit_row(
        FieldId::SshPortKnock,
        strings::EDITOR_LABEL_KNOCK,
        &state,
        words,
        move || {
            // A bulk edit has no one inherited sequence to show or to go back to here: its row
            // offers the reset itself.
            let modes: Vec<Choice<KnockMode>> = KnockMode::ALL
                .into_iter()
                .filter(|mode| !bulk || *mode != KnockMode::Inherit)
                .map(|mode| Choice {
                    value: mode,
                    label: strings::knock_mode_label(mode).to_owned(),
                })
                .collect();
            let choice = choice_list(modes, Some(&shown.mode()), move |mode| match mode {
                KnockMode::Inherit => Message::Edit(Edit::inherit(FieldId::SshPortKnock)),
                KnockMode::NoKnock => message(KnockEdit::NoKnock),
                KnockMode::Custom => message(KnockEdit::Custom(start.clone())),
            });
            let body = match &shown {
                KnockForm::Inherit => inherited_view(&inherited.value),
                KnockForm::NoKnock => note(strings::EDITOR_KNOCK_OFF_NOTE),
                KnockForm::Custom(_) => steps_view(fields, &shown),
            };
            column![choice, body].spacing(4).into()
        },
    );
    let mut content = column![row_view].spacing(ROW_GAP);
    if !bulk
        && fields
            .form
            .resolution()
            .connect_through()
            .is_some_and(|hop| hop.value != ProxyChoice::Direct)
    {
        content = content.push(note(strings::EDITOR_KNOCK_NOT_SENT_VIA_HOP));
    }
    fields.headed(mark, strings::EDITOR_GROUP_KNOCK, content.into())
}

/// The inherited sequence, one line a step, read-only.
fn inherited_view<'a>(inherited: &KnockSequence) -> Element<'a, Message> {
    if inherited.is_empty() {
        return note(strings::EDITOR_KNOCK_NONE);
    }
    let mut list = column![].spacing(2);
    for (index, step) in inherited.steps().iter().enumerate() {
        list = list.push(note(strings::knock_step_line(index + 1, step)));
    }
    list.into()
}

fn steps_view<'a>(fields: &FieldView<'_>, form: &KnockForm) -> Element<'a, Message> {
    let rows = form.rows();
    let mut list = column![].spacing(10);
    for (index, draft) in rows.iter().enumerate() {
        let problems: Vec<KnockProblem> = fields
            .errors
            .iter()
            .filter_map(|error| match error.kind {
                ErrorKind::Knock(problem) if problem.step() == Some(index + 1) => Some(problem),
                _ => None,
            })
            .collect();
        list = list.push(step_view(index, rows.len(), draft, &problems));
    }
    for error in fields
        .errors
        .iter()
        .filter(|error| matches!(error.kind, ErrorKind::Knock(problem) if problem.step().is_none()))
    {
        list = list.push(
            text(strings::form_error(error.kind))
                .size(style::TEXT_SM)
                .style(text::danger),
        );
    }
    let add = ButtonKind::Secondary
        .button(strings::EDITOR_KNOCK_ADD)
        .on_press_maybe(form.can_add().then(|| message(KnockEdit::Add)));
    let mut footer = column![add].spacing(4);
    if !form.can_add() {
        footer = footer.push(note(strings::editor_knock_limit(MAX_KNOCK_STEPS)));
    }
    list.push(footer).into()
}

fn step_view<'a>(
    index: usize,
    count: usize,
    draft: &KnockRow,
    problems: &[KnockProblem],
) -> Element<'a, Message> {
    let edit = move |edit: RowEdit| message(KnockEdit::Row(index, edit));
    let protocols = [KnockProtocol::Tcp, KnockProtocol::Udp]
        .map(|value| Choice {
            value,
            label: strings::knock_protocol_label(value).to_owned(),
        })
        .to_vec();
    let button = |label: &'static str, press: Option<KnockEdit>| {
        ButtonKind::Secondary
            .button(label)
            .on_press_maybe(press.map(message))
    };
    let mut block = column![
        text(strings::knock_step_title(index + 1)).size(style::TEXT_SM),
        row![
            style::text_field(strings::EDITOR_KNOCK_PORT_PLACEHOLDER, &draft.port)
                .on_input(move |value| edit(RowEdit::Port(value))),
            choice_list(protocols, Some(&draft.protocol), move |value| edit(
                RowEdit::Protocol(value)
            )),
            style::text_field(strings::EDITOR_KNOCK_DELAY_PLACEHOLDER, &draft.delay)
                .on_input(move |value| edit(RowEdit::Delay(value))),
        ]
        .spacing(8),
    ]
    .spacing(4);
    for problem in problems {
        block = block.push(
            text(strings::knock_problem(*problem))
                .size(style::TEXT_SM)
                .style(text::danger),
        );
    }
    block = block.push(
        row![
            button(
                strings::EDITOR_KNOCK_UP,
                (index > 0).then_some(KnockEdit::Up(index))
            ),
            button(
                strings::EDITOR_KNOCK_DOWN,
                (index + 1 < count).then_some(KnockEdit::Down(index))
            ),
            button(strings::EDITOR_KNOCK_REMOVE, Some(KnockEdit::Remove(index))),
        ]
        .spacing(8),
    );
    container(block)
        .padding(8)
        .width(Length::Fill)
        .style(style::card)
        .into()
}

#[cfg(test)]
mod tests;
