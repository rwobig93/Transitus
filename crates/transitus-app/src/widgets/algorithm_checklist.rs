//! One SSH algorithm list as checkboxes over the whole catalog of its kind.
//!
//! [`AlgorithmChecklist`] is the draft of the list: the names in preference order, as stored,
//! which is the order offered to the server. The view draws three groups of rows:
//!
//! - the ticked algorithms in that order, each with a drag handle (mouse) and Up and Down
//!   buttons (keyboard) to reorder it
//! - the rest of the catalog, unticked, in catalog order; ticking one appends it to the order
//! - stored names the catalog does not offer, and repeats of a listed name, flagged with what is
//!   wrong and a Remove button; they stay in the stored order until removed, so validation keeps
//!   refusing the list exactly as it would refuse the stored one
//!
//! Legacy algorithms carry a tag. While legacy algorithms are not allowed an unticked legacy
//! box cannot be ticked; turning the allowance off unticks the legacy names but keeps them aside,
//! so turning it back on before saving puts them back where they were.
//!
//! The rows are [`keyed_rows`], so focus and a drag in progress follow a row when it moves.

use std::collections::HashSet;

use iced::widget::tooltip::Position;
use iced::widget::{column, row, space, text};
use iced::{Alignment, Element, Length};
use transitus_ssh::algorithms::{
    AlgorithmCatalog, AlgorithmInfo, AlgorithmKind, IssueKind, ProfileIssue,
};

use crate::strings;
use crate::style;
use crate::widgets::icon::Icon;
use crate::widgets::key_check::key_check;
use crate::widgets::keyed_rows::keyed_rows;
use crate::widgets::named_button::{named_icon, tip, with_reason};
use crate::widgets::resize_grip::{HANDLE_WIDTH, drag_handle};
use crate::widgets::ui::ButtonKind;

/// Height of every row. Rows sit edge to edge, so a drag of this distance is one row.
pub const ROW_HEIGHT: f32 = 28.0;

/// A direction to move a ticked algorithm in the order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    Up,
    Down,
}

/// One change to a checklist. An edit that does not fit (a name not on the list, a legacy name
/// while legacy algorithms are not allowed, a move past an end) is ignored.
#[derive(Clone, Debug, PartialEq)]
pub enum ChecklistEdit {
    /// Ticks a catalog algorithm (appended to the order) or unticks it.
    Toggle(String, bool),
    Move(String, Step),
    /// The drag handle of a ticked algorithm has moved this far from where it was pressed.
    Drag(String, f32),
    DragEnd,
    /// Drops a flagged name: a name the catalog does not offer, or the repeats of a listed one.
    RemoveUnknown(String),
}

/// Which group a row is drawn in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    Ticked,
    Unticked,
    Flagged,
}

/// One row as the view draws it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChecklistRow {
    pub name: String,
    pub place: Place,
    /// Why the algorithm is legacy, `None` for a modern or unknown one.
    pub legacy: Option<&'static str>,
    /// Whether its box (or Remove button) can be used, the lock aside.
    pub enabled: bool,
}

/// What the view needs besides the list.
#[derive(Clone, Copy, Debug)]
pub struct ChecklistLook<'i> {
    pub allow_legacy: bool,
    /// Draws every control disabled.
    pub locked: bool,
    /// What the legacy switch belongs to ("profile" or "session"), named in the reason a legacy
    /// box cannot be ticked.
    pub owner: &'static str,
    /// What validation found; the problems of this list's kind are shown on their rows.
    pub issues: &'i [ProfileIssue],
}

/// The ticked algorithm being dragged and where it was when the drag began.
#[derive(Clone, Debug)]
struct DragStart {
    name: String,
    from: usize,
}

/// The key a row keeps its widget state under: an algorithm keeps its row (and its focused
/// box) whether it is ticked or not.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum RowKey {
    Catalog(String),
    Flagged(String),
}

/// The draft of one algorithm list. See the module docs.
#[derive(Clone, Debug)]
pub struct AlgorithmChecklist {
    kind: AlgorithmKind,
    /// The stored list as edited: ticked catalog names in preference order, with any flagged
    /// names where they were stored.
    names: Vec<String>,
    /// Legacy names unticked when legacy algorithms were turned off, with where they stood.
    parked: Vec<(usize, String)>,
    drag: Option<DragStart>,
}

/// Two drafts are equal when they would save the same list.
impl PartialEq for AlgorithmChecklist {
    fn eq(&self, other: &Self) -> bool {
        self.kind == other.kind && self.names == other.names
    }
}

impl Eq for AlgorithmChecklist {}

impl AlgorithmChecklist {
    pub fn new(kind: AlgorithmKind, names: &[String]) -> Self {
        Self {
            kind,
            names: names.to_vec(),
            parked: Vec::new(),
            drag: None,
        }
    }

    pub fn kind(&self) -> AlgorithmKind {
        self.kind
    }

    /// The list to save, in preference order.
    pub fn names(&self) -> &[String] {
        &self.names
    }

    fn info(&self, name: &str) -> Option<AlgorithmInfo> {
        AlgorithmCatalog::find(self.kind, name)
    }

    /// Where the ticked algorithms sit in `names`: the first entry of each catalog name.
    fn ticked_slots(&self) -> Vec<usize> {
        let mut seen = HashSet::new();
        self.names
            .iter()
            .enumerate()
            .filter(|(_, name)| self.info(name).is_some() && seen.insert(name.as_str()))
            .map(|(slot, _)| slot)
            .collect()
    }

    /// The ticked algorithms in preference order.
    pub fn ticked(&self) -> Vec<&str> {
        self.ticked_slots()
            .into_iter()
            .map(|slot| self.names[slot].as_str())
            .collect()
    }

    /// Every row the view draws, in order.
    pub fn rows(&self, allow_legacy: bool) -> Vec<ChecklistRow> {
        let ticked = self.ticked();
        let mut rows: Vec<ChecklistRow> = ticked
            .iter()
            .map(|name| ChecklistRow {
                name: (*name).to_owned(),
                place: Place::Ticked,
                legacy: AlgorithmCatalog::legacy_reason(self.kind, name),
                enabled: true,
            })
            .collect();
        rows.extend(
            AlgorithmCatalog::of_kind(self.kind)
                .into_iter()
                .filter(|info| !ticked.contains(&info.name))
                .map(|info| ChecklistRow {
                    name: info.name.to_owned(),
                    place: Place::Unticked,
                    legacy: info.legacy,
                    enabled: allow_legacy || !info.is_legacy(),
                }),
        );
        let slots: HashSet<usize> = self.ticked_slots().into_iter().collect();
        let mut flagged = HashSet::new();
        rows.extend(
            self.names
                .iter()
                .enumerate()
                .filter(|(slot, name)| !slots.contains(slot) && flagged.insert(name.as_str()))
                .map(|(_, name)| ChecklistRow {
                    name: name.clone(),
                    place: Place::Flagged,
                    legacy: AlgorithmCatalog::legacy_reason(self.kind, name),
                    enabled: true,
                }),
        );
        rows
    }

    /// Every name the rows show, for the search to look in.
    pub fn search_text(&self) -> String {
        self.rows(true)
            .into_iter()
            .map(|row| row.name)
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// How many controls of an unlocked view the keyboard reaches: every usable box and Remove
    /// button, and the Up and Down buttons that can move their row.
    #[cfg(test)]
    pub fn keyboard_stops(&self, allow_legacy: bool) -> usize {
        let rows = self.rows(allow_legacy);
        let ticked = rows.iter().filter(|row| row.place == Place::Ticked).count();
        rows.iter().filter(|row| row.enabled).count() + 2 * ticked.saturating_sub(1)
    }

    /// How many listed names are legacy algorithms.
    pub fn legacy_count(&self) -> usize {
        self.names
            .iter()
            .filter(|name| AlgorithmCatalog::legacy_reason(self.kind, name).is_some())
            .count()
    }

    pub fn edit(&mut self, edit: ChecklistEdit, allow_legacy: bool) {
        match edit {
            ChecklistEdit::Toggle(name, true) => {
                let Some(info) = self.info(&name) else {
                    return;
                };
                if self.names.contains(&name) || (info.is_legacy() && !allow_legacy) {
                    return;
                }
                self.parked.retain(|(_, parked)| *parked != name);
                self.names.push(name);
            }
            ChecklistEdit::Toggle(name, false) => {
                if self.info(&name).is_some() {
                    self.names.retain(|listed| *listed != name);
                }
            }
            ChecklistEdit::Move(name, step) => {
                let Some(at) = self.position(&name) else {
                    return;
                };
                let to = match step {
                    Step::Up => at.checked_sub(1),
                    Step::Down => Some(at + 1),
                };
                if let Some(to) = to {
                    self.move_to(&name, to);
                }
            }
            ChecklistEdit::Drag(name, distance) => self.drag(name, distance),
            ChecklistEdit::DragEnd => self.drag = None,
            ChecklistEdit::RemoveUnknown(name) => {
                // A catalog name keeps its ticked entry; only its repeats go.
                let mut keep_first = self.info(&name).is_some();
                self.names.retain(|listed| {
                    if *listed != name {
                        true
                    } else {
                        std::mem::take(&mut keep_first)
                    }
                });
            }
        }
    }

    /// Unticks the legacy names when legacy algorithms are turned off, keeping them aside, and
    /// puts them back where they were when they are turned on again.
    pub fn set_legacy_allowed(&mut self, allowed: bool) {
        if allowed {
            for (slot, name) in std::mem::take(&mut self.parked) {
                let slot = slot.min(self.names.len());
                self.names.insert(slot, name);
            }
            return;
        }
        let kind = self.kind;
        let mut kept = Vec::with_capacity(self.names.len());
        for (slot, name) in std::mem::take(&mut self.names).into_iter().enumerate() {
            if AlgorithmCatalog::legacy_reason(kind, &name).is_some() {
                self.parked.push((slot, name));
            } else {
                kept.push(name);
            }
        }
        self.names = kept;
    }

    fn position(&self, name: &str) -> Option<usize> {
        self.ticked().iter().position(|ticked| *ticked == name)
    }

    /// Moves the ticked `name` to position `to` among the ticked ones (clamped to the last);
    /// flagged names keep their places.
    fn move_to(&mut self, name: &str, to: usize) {
        let mut order: Vec<String> = self.ticked().into_iter().map(str::to_owned).collect();
        let Some(from) = order.iter().position(|ticked| ticked == name) else {
            return;
        };
        let to = to.min(order.len() - 1);
        if from == to {
            return;
        }
        let moved = order.remove(from);
        order.insert(to, moved);
        for (slot, name) in self.ticked_slots().into_iter().zip(order) {
            self.names[slot] = name;
        }
    }

    /// Moves the dragged algorithm one place for every row height the pointer has travelled
    /// from the press, rounded to the nearest row.
    fn drag(&mut self, name: String, distance: f32) {
        let Some(at) = self.position(&name) else {
            return;
        };
        let from = match &self.drag {
            Some(drag) if drag.name == name => drag.from,
            Some(_) => return,
            None => {
                self.drag = Some(DragStart {
                    name: name.clone(),
                    from: at,
                });
                at
            }
        };
        let rows = (distance / ROW_HEIGHT).round() as isize;
        let to = (from as isize + rows).max(0) as usize;
        self.move_to(&name, to);
    }

    /// The rows, publishing their edits through `on_edit`.
    pub fn view<'a, Message: 'a>(
        &self,
        look: ChecklistLook<'_>,
        on_edit: impl Fn(ChecklistEdit) -> Message + 'a,
    ) -> Element<'a, Message> {
        let rows = self.rows(look.allow_legacy);
        let ticked = rows.iter().filter(|row| row.place == Place::Ticked).count();
        let lines = rows.into_iter().enumerate().map(|(index, row)| {
            let key = match row.place {
                Place::Ticked | Place::Unticked => RowKey::Catalog(row.name.clone()),
                Place::Flagged => RowKey::Flagged(row.name.clone()),
            };
            let line = match row.place {
                Place::Ticked => ticked_row(row, index, ticked, look),
                Place::Unticked => unticked_row(row, look),
                Place::Flagged => self.flagged_row(row, look),
            };
            (key, line)
        });
        let mut content = column![keyed_rows(lines).width(Length::Fill)];
        if look
            .issues
            .iter()
            .any(|issue| issue.kind == self.kind && issue.problem == IssueKind::Empty)
        {
            content = content.push(
                text(strings::SSH_NONE_TICKED)
                    .size(style::TEXT_SM)
                    .style(text::danger),
            );
        }
        Element::from(content).map(on_edit)
    }

    fn flagged_row<'a>(
        &self,
        row: ChecklistRow,
        look: ChecklistLook<'_>,
    ) -> Element<'a, ChecklistEdit> {
        let fallback = if self.info(&row.name).is_some() {
            IssueKind::Duplicate
        } else {
            IssueKind::Unknown
        };
        let problem = look
            .issues
            .iter()
            .find(|issue| {
                issue.kind == self.kind
                    && issue.name == row.name
                    && issue.problem != IssueKind::Empty
            })
            .map_or(&fallback, |issue| &issue.problem);
        let remove = (!look.locked).then(|| ChecklistEdit::RemoveUnknown(row.name.clone()));
        line(row![
            space().width(HANDLE_WIDTH),
            text(row.name),
            text(strings::ssh_issue_note(problem))
                .size(style::TEXT_SM)
                .style(text::danger)
                .width(Length::Fill),
            ButtonKind::Danger
                .compact(strings::SSH_REMOVE)
                .on_press_maybe(remove),
        ])
    }
}

/// A ticked algorithm: handle, box, legacy tag, Up and Down.
fn ticked_row<'a>(
    row: ChecklistRow,
    index: usize,
    ticked: usize,
    look: ChecklistLook<'_>,
) -> Element<'a, ChecklistEdit> {
    let editable = !look.locked;
    let name = row.name.clone();
    let handle: Element<'a, ChecklistEdit> = if editable {
        let dragged = name.clone();
        drag_handle(
            move |distance| ChecklistEdit::Drag(dragged.clone(), distance),
            ChecklistEdit::DragEnd,
        )
        .into()
    } else {
        space().width(HANDLE_WIDTH).into()
    };
    let moved = |step, possible: bool| {
        (editable && possible).then(|| ChecklistEdit::Move(name.clone(), step))
    };
    let (up, down) = (
        moved(Step::Up, index > 0),
        moved(Step::Down, index + 1 < ticked),
    );
    line(row![
        handle,
        check(&row, true, editable, look),
        named_icon(Icon::ChevronUp, strings::SSH_MOVE_UP_HINT, up)
            .padding(2.0)
            .position(Position::Top),
        named_icon(Icon::ChevronDown, strings::SSH_MOVE_DOWN_HINT, down)
            .padding(2.0)
            .position(Position::Top),
    ])
}

/// An unticked catalog algorithm: the box and its legacy tag, aligned with the ticked rows.
fn unticked_row<'a>(row: ChecklistRow, look: ChecklistLook<'_>) -> Element<'a, ChecklistEdit> {
    let editable = !look.locked && row.enabled;
    line(row![
        space().width(HANDLE_WIDTH),
        check(&row, false, editable, look),
    ])
}

/// The box of an algorithm with its name, then the legacy tag of a legacy one. The box is the
/// second widget of both kinds of row, so its state carries over when it is ticked or unticked.
fn check<'a>(
    row: &ChecklistRow,
    on: bool,
    editable: bool,
    look: ChecklistLook<'_>,
) -> Element<'a, ChecklistEdit> {
    let allow_legacy = look.allow_legacy;
    // One tip over the whole row says why the box is dead; the tag keeps none then, so two tips
    // never stack.
    let gate = row
        .legacy
        .filter(|_| !allow_legacy && !on && !look.locked)
        .map(|reason| strings::ssh_legacy_locked_out(look.owner, reason));
    let name = row.name.clone();
    let toggle = editable.then_some(move |on: bool| ChecklistEdit::Toggle(name.clone(), on));
    let mut content = iced::widget::Row::new()
        .push(
            key_check(on)
                .label(row.name.clone())
                .on_toggle_maybe(toggle),
        )
        .spacing(style::SPACE_SM)
        .align_y(Alignment::Center)
        .width(Length::Fill);
    if let Some(reason) = row.legacy {
        // A ticked legacy name is refused until legacy algorithms are allowed.
        let style = if on && !allow_legacy {
            text::danger
        } else {
            text::warning
        };
        let tag = text(strings::SSH_LEGACY_TAG)
            .size(style::TEXT_SM)
            .style(style);
        content = if gate.is_some() {
            content.push(tag)
        } else {
            content.push(tip(
                tag,
                text(strings::ssh_legacy_entry(reason, allow_legacy)).size(style::TEXT_SM),
                Position::Top,
            ))
        };
    }
    with_reason(content, gate.as_deref(), Position::Top)
}

/// One row at the fixed row height.
fn line<'a>(content: iced::widget::Row<'a, ChecklistEdit>) -> Element<'a, ChecklistEdit> {
    content
        .spacing(style::SPACE_SM)
        .align_y(Alignment::Center)
        .height(ROW_HEIGHT)
        .into()
}

#[cfg(test)]
mod tests;
