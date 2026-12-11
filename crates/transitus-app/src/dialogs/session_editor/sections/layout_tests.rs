//! The drawn editor against the registry: every row is drawn in the section and on the tab
//! [`SectionId::of_field`] names, and each protocol draws the sections [`sections`] lists, in
//! that order.

use std::any::Any;
use std::collections::{HashMap, HashSet};

use iced::advanced::widget::{Id, Operation};
use iced::{Element, Rectangle, Size};

use super::*;
use crate::dialogs::session_editor::connect_attempts::ConnectEdit;
use crate::dialogs::session_editor::fields::{FieldRow, FieldView};
use crate::dialogs::session_editor::form::{Edit, FieldPolicy, SessionForm};
use crate::dialogs::session_editor::protocol_tabs::{GatewayMode, ProtocolEdit, RdpEdit};
use crate::dialogs::session_editor::proxy_hop::JumpKind;
use crate::dialogs::session_editor::state::{EditorState, SaveOutcome};
use crate::dialogs::session_editor::store::EditorContext;
use crate::dialogs::session_editor::store::test_support::store_with;
use crate::dialogs::session_editor::{
    EditorIds, Message, editor_counts, editor_tab, show_first_match,
};
use crate::panels::focus_probe::Probe;
use crate::widgets::ui::Part;

/// The sections and the field rows of a drawn tab with their bounds.
#[derive(Default)]
struct Layout {
    sections: Vec<(SectionId, Rectangle)>,
    rows: Vec<(FieldId, Rectangle)>,
}

impl Operation for Layout {
    fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
        operate(self);
    }

    fn custom(&mut self, _: Option<&Id>, bounds: Rectangle, state: &mut dyn Any) {
        if let Some(Part::Collapsible(title, _)) = state.downcast_ref::<Part>() {
            let id = SectionId::ALL
                .into_iter()
                .find(|id| id.title() == title)
                .unwrap_or_else(|| panic!("no section is titled {title}"));
            self.sections.push((id, bounds));
        }
        if let Some(FieldRow(field)) = state.downcast_ref::<FieldRow>() {
            self.rows.push((*field, bounds));
        }
    }
}

impl Layout {
    fn of(view: Element<'_, Message>) -> Self {
        let mut layout = Self::default();
        // Tall enough that no section is squeezed to nothing below the fold.
        Probe::sized(view, Size::new(900.0, 100_000.0)).operate(&mut layout);
        layout
    }

    /// The sections whose bounds hold `row`, judged by its middle: the summed float bounds of a
    /// last row can overshoot its section's by a rounding error.
    fn holding(&self, row: Rectangle) -> Vec<SectionId> {
        let middle = row.y + row.height / 2.0;
        self.sections
            .iter()
            .filter(|(_, section)| section.y <= middle && middle <= section.y + section.height)
            .map(|(id, _)| *id)
            .collect()
    }
}

/// A new session of `kind` after `edits`.
fn editor(kind: ProtocolKind, edits: &[Edit]) -> EditorState {
    let mut state = EditorState::new(
        SessionForm::new_session(None, FieldPolicy::default()),
        EditorContext::default(),
    );
    state.edit(Edit::Kind(kind));
    for edit in edits {
        state.edit(edit.clone());
    }
    assert_eq!(state.form().kind(), kind);
    state
}

/// The forms that between them draw every row of `kind`: the rows below a choice show only once
/// it is made.
fn editors(kind: ProtocolKind) -> Vec<EditorState> {
    let mut variants = vec![Vec::new()];
    if kind.is_network() {
        variants.extend(
            [JumpKind::Session, JumpKind::Http, JumpKind::Socks]
                .map(|jump| vec![Edit::JumpKind(jump)]),
        );
    }
    if kind == ProtocolKind::Rdp {
        variants.push(vec![Edit::Protocol(ProtocolEdit::Rdp(
            RdpEdit::GatewayMode(GatewayMode::Custom),
        ))]);
    }
    variants.iter().map(|edits| editor(kind, edits)).collect()
}

/// A drawn row: its field, tab and section (None for rows drawn straight on the tab).
type DrawnRow = (FieldId, Tab, Option<SectionId>);

/// The sections each tab of `state` draws, in order, and the tab and section of every row.
fn drawn(state: &EditorState) -> (Vec<SectionId>, Vec<DrawnRow>) {
    let ids = EditorIds::default();
    let mut sections = Vec::new();
    let mut rows = Vec::new();
    for tab in state.tabs() {
        let fields = FieldView::new(state.form(), &[]);
        let layout = Layout::of(editor_tab(state, &fields, &ids, tab, Some(state.notes())));
        sections.extend(layout.sections.iter().map(|(id, _)| *id));
        for (field, bounds) in &layout.rows {
            let section = match layout.holding(*bounds)[..] {
                [] => None,
                [section] => Some(section),
                _ => {
                    panic!(
                        "{:?}: {field:?} is in {:?}",
                        state.form().kind(),
                        layout.holding(*bounds)
                    );
                }
            };
            rows.push((*field, tab, section));
        }
    }
    (sections, rows)
}

#[test]
fn every_row_is_drawn_in_the_one_section_and_tab_its_field_maps_to() {
    for kind in ProtocolKind::ALL {
        let mut placed: HashMap<FieldId, HashSet<Option<SectionId>>> = HashMap::new();
        for state in editors(kind) {
            for (field, tab, section) in drawn(&state).1 {
                assert_eq!(tab, Tab::of_field(field, kind), "{kind:?} {field:?}");
                placed.entry(field).or_default().insert(section);
            }
        }
        for (field, places) in placed {
            let expected = SectionId::of_field(field);
            assert_eq!(places, HashSet::from([expected]), "{kind:?} {field:?}");
            assert!(
                expected.is_none_or(|section| sections(kind).contains(&section)),
                "{kind:?} draws {field:?}, but its registry has no {expected:?}"
            );
        }
    }
}

#[test]
fn every_protocol_draws_the_sections_of_its_registry_in_order() {
    for kind in ProtocolKind::ALL {
        let mut shown = HashSet::new();
        for state in editors(kind) {
            let (order, _) = drawn(&state);
            let listed: Vec<SectionId> = sections(kind)
                .iter()
                .copied()
                .filter(|id| order.contains(id))
                .collect();
            assert_eq!(order, listed, "{kind:?}");
            shown.extend(order);
        }
        // Scripts shows only while scripts are offered, which the script parameters tests cover.
        let expected: HashSet<SectionId> = sections(kind)
            .iter()
            .copied()
            .filter(|id| *id != SectionId::Scripts)
            .collect();
        assert_eq!(shown, expected, "{kind:?}");
    }
}

#[test]
fn every_field_maps_to_one_section_of_the_registry_of_each_protocol_that_draws_it() {
    let mut fields_of: HashMap<ProtocolKind, HashSet<FieldId>> = HashMap::new();
    for kind in ProtocolKind::ALL {
        for state in editors(kind) {
            fields_of
                .entry(kind)
                .or_default()
                .extend(drawn(&state).1.into_iter().map(|(field, _, _)| field));
        }
    }
    for (kind, fields) in fields_of {
        let holding: Vec<SectionId> = sections(kind)
            .iter()
            .copied()
            .filter(|id| {
                fields
                    .iter()
                    .any(|field| SectionId::of_field(*field) == Some(*id))
            })
            .collect();
        for field in fields
            .iter()
            .filter(|field| SectionId::of_field(**field).is_some())
        {
            let owners = sections(kind)
                .iter()
                .filter(|id| SectionId::of_field(*field) == Some(**id))
                .count();
            assert_eq!(owners, 1, "{kind:?} {field:?}");
        }
        // Every section but Scripts, which holds no field row, holds a field of the protocol.
        for id in sections(kind) {
            assert!(
                *id == SectionId::Scripts || holding.contains(id),
                "{kind:?} lists {id:?} with no field in it"
            );
        }
    }
}

#[test]
fn the_tags_tab_draws_its_rows_without_a_section() {
    let state = editor(ProtocolKind::Ssh, &[]);
    let fields = FieldView::new(state.form(), &[]);
    let layout = Layout::of(editor_tab(
        &state,
        &fields,
        &EditorIds::default(),
        Tab::Tags,
        Some(state.notes()),
    ));
    assert!(layout.sections.is_empty());
    assert!(layout.rows.iter().any(|(field, _)| *field == FieldId::Tags));
}

#[test]
fn section_titles_are_unique() {
    let titles: HashSet<&str> = SectionId::ALL.into_iter().map(SectionId::title).collect();
    assert_eq!(titles.len(), SectionId::ALL.len());
}

#[test]
fn a_search_counts_hits_in_collapsed_sections_and_lands_on_their_tab() {
    let mut state = editor(ProtocolKind::Ssh, &[]);
    assert_eq!(state.open_sections(), &HashSet::from([SectionId::General]));
    let ids = EditorIds::default();
    let ssh = Tab::Protocol(ProtocolKind::Ssh);

    state.set_search(strings::EDITOR_CONNECT_TIMEOUT.to_owned());
    let counts = editor_counts(&state, &ids, true).expect("searching");
    show_first_match(&mut state, &ids);

    assert!(counts.of(ssh) > 0);
    assert_eq!(state.tab(), ssh);
    assert!(!state.open_sections().contains(&SectionId::Attempts));
}

#[test]
fn a_failed_save_opens_the_sections_of_its_errors() {
    let (_dir, store) = store_with(&[], &[]);
    let mut state = editor(
        ProtocolKind::Ssh,
        &[
            Edit::Name("core".to_owned()),
            Edit::Host("10.0.0.1".to_owned()),
            Edit::Protocol(ProtocolEdit::Connect(ConnectEdit::Timeout("x".to_owned()))),
        ],
    );

    assert_eq!(state.save(&store), SaveOutcome::Blocked);

    assert_eq!(state.tab(), Tab::Protocol(ProtocolKind::Ssh));
    assert!(state.open_sections().contains(&SectionId::Attempts));
}
