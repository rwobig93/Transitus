use std::collections::HashSet;
use std::time::Instant;

use transitus_core::model::{Folder, Session};

use super::test_support::{folder, session};
use super::update::{escape_event, escape_in_rename};
use super::view::{RowTip, folder_icon, row_style};
use super::*;
use crate::panels::Panels;

fn folder_row_icons(model: &TreeModel) -> Vec<Icon> {
    model
        .rows()
        .iter()
        .filter(|row| matches!(row.node, NodeId::Folder(_)))
        .map(|row| folder_icon(row.expanded))
        .collect()
}

#[test]
fn a_session_with_a_color_shows_a_named_dot_and_a_search_leaves_it_with_its_row() {
    use crate::widgets::accent_dot::AccentMark;

    let mut marked = test_support::root_session("marked", "10.0.0.1", &[]);
    marked.accent = Some(SessionAccent::Teal);
    let plain = test_support::root_session("plain", "10.0.0.2", &[]);
    let mut h = Harness::new(&[], &[marked.clone(), plain]);
    let teal = AccentMark {
        accent: SessionAccent::Teal,
        name: "Color: Teal".to_owned(),
    };

    assert_eq!(
        collect::<AccentMark, Message>(h.tree.content()),
        std::slice::from_ref(&teal),
        "one dot, on the colored session only"
    );
    assert_eq!(
        RowTip::of(&marked).lines().last(),
        Some("Color: Teal"),
        "the tip names the color"
    );

    let _ = h.tree.update(Message::SearchChanged("plain".to_owned()));
    assert!(collect::<AccentMark, Message>(h.tree.content()).is_empty());
    let _ = h.tree.update(Message::SearchChanged("marked".to_owned()));
    assert_eq!(collect::<AccentMark, Message>(h.tree.content()), [teal]);
}

#[test]
fn a_session_tip_has_the_name_and_host_then_the_description_when_there_is_one() {
    let lab = folder("Lab", None);
    let mut described = session("core", lab.id, "10.0.0.1", &[]);
    described.description = "Core switch, rack 4".to_owned();
    let plain = session("edge", lab.id, "10.0.0.2", &[]);

    let with = RowTip::of(&described);
    let without = RowTip::of(&plain);

    assert_eq!(
        with.lines().collect::<Vec<_>>(),
        ["core (10.0.0.1)", "Core switch, rack 4"]
    );
    assert_eq!(without.lines().collect::<Vec<_>>(), ["edge (10.0.0.2)"]);
}

#[test]
fn a_local_shell_tip_names_localhost_and_the_row_names_its_protocol() {
    let lab = folder("Lab", None);
    let mut shell = session("here", lab.id, "", &[]);
    shell.protocol = transitus_core::model::ProtocolConfig::LocalShell(Default::default());

    assert_eq!(
        RowTip::of(&shell).lines().collect::<Vec<_>>(),
        ["here (localhost)"]
    );
    assert_eq!(strings::protocol_tag(&shell.protocol), "SHELL");
}

#[test]
fn a_blank_description_adds_no_tip_line_and_a_session_without_host_shows_its_name() {
    let lab = folder("Lab", None);
    let mut blank = session("core", lab.id, "", &[]);
    blank.description = "   ".to_owned();

    let tip = RowTip::of(&blank);

    assert_eq!(tip.lines().collect::<Vec<_>>(), ["core"]);
}

#[test]
fn a_folder_row_shows_an_open_folder_only_while_expanded() {
    let lab = folder("Lab", None);
    let empty = folder("Empty", None);
    let (lab_id, empty_id) = (lab.id, empty.id);
    let mut model = TreeModel::default();
    model.replace_all(
        vec![lab.clone(), empty],
        vec![session("alpha", lab.id, "10.0.0.1", &[])],
    );
    let icons = |model: &TreeModel| {
        model
            .rows()
            .iter()
            .filter_map(|row| match row.node {
                NodeId::Folder(id) => Some((id, folder_icon(row.expanded))),
                NodeId::Session(_) => None,
            })
            .collect::<Vec<_>>()
    };

    assert_eq!(
        icons(&model),
        [(empty_id, Icon::Folder), (lab_id, Icon::FolderOpen)]
    );
    model.toggle_collapsed(lab_id);
    assert_eq!(
        icons(&model),
        [(empty_id, Icon::Folder), (lab_id, Icon::Folder)]
    );
}

#[test]
fn a_filtered_tree_shows_open_folders_on_the_way_to_a_match() {
    let lab = folder("Lab", None);
    let mut model = TreeModel::default();
    model.replace_all(
        vec![lab.clone()],
        vec![session("alpha", lab.id, "10.0.0.1", &[])],
    );
    model.toggle_collapsed(lab.id);
    assert_eq!(folder_row_icons(&model), [Icon::Folder]);

    model.set_filter("alpha");

    assert_eq!(folder_row_icons(&model), [Icon::FolderOpen]);
}

#[test]
fn a_selected_row_stands_out_from_the_page_in_every_built_in_theme() {
    for app_theme in crate::theme::ThemeCatalog::builtin().themes() {
        let theme = app_theme.iced();
        let Some(iced::Background::Color(fill)) = row_style(&theme, true, None, false).background
        else {
            panic!("a selected row has a color fill");
        };

        let ratio = fill.relative_contrast(theme.palette().background);

        assert!(
            ratio >= crate::theme::floor::SELECTION,
            "{}: selected row fill {ratio:.2}",
            app_theme.id
        );
        assert!(row_style(&theme, false, None, false).background.is_none());
    }
}

#[test]
fn a_drop_fill_beats_the_selected_fill_which_beats_the_hover_fill() {
    let fill = |style: container::Style| style.background;
    let color = |color| Some(iced::Background::Color(color));
    for app_theme in crate::theme::ThemeCatalog::builtin().themes() {
        let theme = app_theme.iced();
        let hover = color(theme::Derived::hover_fill(&theme));
        let selected = color(theme::Derived::selected_row(&theme).color);

        for accepted in [true, false] {
            let drop = color(theme::Derived::drop_fill(&theme, accepted));
            for (is_selected, hovered) in [(false, false), (true, false), (true, true)] {
                assert_eq!(
                    fill(row_style(&theme, is_selected, Some(accepted), hovered)),
                    drop,
                    "{}: a drop target keeps its fill",
                    app_theme.id
                );
            }
        }
        assert_eq!(fill(row_style(&theme, true, None, true)), selected);
        assert_eq!(fill(row_style(&theme, false, None, true)), hover);
        assert_eq!(fill(row_style(&theme, false, None, false)), None);
        assert_ne!(hover, selected, "{}: told apart", app_theme.id);
    }
}

/// A panel over a temp-dir store, loaded synchronously. Ticks are sent by the tests, in
/// place of the subscription's timer.
struct Harness {
    dir: tempfile::TempDir,
    tree: SessionTree,
    /// The automation events the panel reported, in order.
    events: Vec<Event>,
}

impl Harness {
    fn new(folders: &[Folder], sessions: &[Session]) -> Self {
        Self::with_setup(folders, sessions, |_| {})
    }

    /// Like [`new`](Self::new), with `setup` run on the panel before the stores load.
    fn with_setup(
        folders: &[Folder],
        sessions: &[Session],
        setup: impl FnOnce(&mut SessionTree),
    ) -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let repo = SessionRepo::open(dir.path()).expect("open store");
        for f in folders {
            repo.save_folder(f).expect("save folder");
        }
        for s in sessions {
            repo.save_session(s).expect("save session");
        }
        let mut tree = SessionTree::new();
        tree.attach(dir.path(), Duration::from_millis(20))
            .expect("attach");
        setup(&mut tree);
        let snapshot = tree.repo.as_ref().expect("repo").load_all().expect("load");
        let _ = tree.update(Message::Loaded(Arc::new(Ok(snapshot))));
        let _ = PanelHost::<crate::app::Message>::visibility_changed(&mut tree, true);
        Self {
            dir,
            tree,
            events: Vec::new(),
        }
    }

    /// Sends a message and returns the actions the app would route, less the automation
    /// events, which are collected in `events`.
    fn send(&mut self, message: Message) -> Vec<Action> {
        let mut actions = Vec::new();
        for action in self.tree.update(message).actions {
            match action {
                Action::StoreChanged(events) => self.events.extend(events),
                other => actions.push(other),
            }
        }
        actions
    }

    /// Connects through the menu of `on`, which acts on the whole selection when `on` is in it.
    fn connect_through_menu(&mut self, on: NodeId) -> Vec<Action> {
        let _ = self.send(Message::OpenMenu(on));
        self.send(Message::Menu(MenuCommand::Connect))
    }

    /// What another process would see: the stored entities.
    fn stored(&self) -> Snapshot {
        SessionRepo::open(self.dir.path())
            .expect("open")
            .load_all()
            .expect("load")
    }

    /// A second store handle, standing in for a script or another window.
    fn outside(&self) -> SessionRepo {
        SessionRepo::open(self.dir.path()).expect("open")
    }

    fn names(&self) -> Vec<String> {
        self.tree
            .rows
            .iter()
            .map(|row| {
                let name = self.tree.model.name_of(row.node).expect("name");
                format!("{}{name}", "  ".repeat(row.depth))
            })
            .collect()
    }

    /// Ticks until `done` holds or a generous limit (not an expectation) passes.
    fn tick_until(&mut self, done: impl Fn(&Self) -> bool) -> bool {
        let deadline = Instant::now() + Duration::from_secs(60);
        while !done(self) {
            if Instant::now() > deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(20));
            let _ = self.send(Message::Tick);
        }
        true
    }
}

fn lab_fixture() -> (Folder, Folder, Session, Session) {
    let lab = folder("Lab", None);
    let core = folder("Core", Some(lab.id));
    let a = session("alpha", core.id, "10.0.0.1", &["switch"]);
    let b = session("bravo", core.id, "10.0.0.2", &["router"]);
    (lab, core, a, b)
}

fn node_of(session: &Session) -> NodeId {
    NodeId::Session(session.id)
}

#[test]
fn creating_and_renaming_a_folder_persists_it() {
    let mut h = Harness::new(&[], &[]);

    let _ = h.send(Message::NewFolder);

    let stored = h.stored();
    assert_eq!(stored.folders.len(), 1);
    assert_eq!(stored.folders[0].name, strings::new_folder_name(1));
    assert_eq!(stored.folders[0].parent, None);
    assert!(h.tree.rename.is_some(), "a new folder is named right away");

    let _ = h.send(Message::RenameChanged("  Lab  ".into()));
    let _ = h.send(Message::RenameSubmit);

    assert_eq!(h.stored().folders[0].name, "Lab");
    assert_eq!(h.names(), ["Lab"]);
    assert!(h.tree.rename.is_none());
}

#[test]
fn a_new_folder_goes_under_the_selected_folder() {
    let (lab, ..) = lab_fixture();
    let mut h = Harness::new(std::slice::from_ref(&lab), &[]);
    let _ = h.send(Message::Pressed(NodeId::Folder(lab.id)));

    let _ = h.send(Message::NewFolder);

    let created: Vec<Folder> = h
        .stored()
        .folders
        .into_iter()
        .filter(|f| f.id != lab.id)
        .collect();
    assert_eq!(created.len(), 1);
    assert_eq!(created[0].parent, Some(lab.id));
    assert_eq!(h.names(), ["Lab", "  New folder"]);
}

#[test]
fn renaming_a_session_keeps_the_rest_of_it() {
    let (lab, core, a, b) = lab_fixture();
    let mut h = Harness::new(&[lab, core], &[a.clone(), b]);

    let _ = h.send(Message::OpenMenu(node_of(&a)));
    let _ = h.send(Message::Menu(MenuCommand::Rename));
    let _ = h.send(Message::RenameChanged("alpha-2".into()));
    let _ = h.send(Message::RenameSubmit);

    let stored = h.stored().sessions;
    let renamed = stored.iter().find(|s| s.id == a.id).expect("still stored");
    assert_eq!(renamed.name, "alpha-2");
    assert_eq!(renamed.protocol, a.protocol);
    assert_eq!(renamed.tags, a.tags);
    assert_eq!(stored.len(), 2);
}

#[test]
fn an_invalid_name_is_refused_and_nothing_is_saved() {
    let (lab, core, a, _) = lab_fixture();
    let mut h = Harness::new(&[lab, core], std::slice::from_ref(&a));
    let _ = h.send(Message::OpenMenu(node_of(&a)));
    let _ = h.send(Message::Menu(MenuCommand::Rename));

    let _ = h.send(Message::RenameChanged("   ".into()));
    let _ = h.send(Message::RenameSubmit);

    assert_eq!(
        h.tree.notice.as_deref(),
        Some(strings::name_error(model::NameError::Empty))
    );
    assert!(h.tree.rename.is_some(), "the field stays open for a fix");
    assert_eq!(h.stored().sessions[0].name, "alpha");
}

#[test]
fn duplicating_a_session_saves_a_second_one_with_a_new_id() {
    let (lab, core, a, _) = lab_fixture();
    let mut h = Harness::new(&[lab, core.clone()], std::slice::from_ref(&a));

    let _ = h.send(Message::OpenMenu(node_of(&a)));
    let _ = h.send(Message::Menu(MenuCommand::Duplicate));

    let stored = h.stored().sessions;
    assert_eq!(stored.len(), 2);
    let copy = stored.iter().find(|s| s.id != a.id).expect("the copy");
    assert_eq!(copy.name, "alpha (copy)");
    assert_eq!(copy.folder, Some(core.id));
    assert_eq!(copy.protocol, a.protocol);
    assert_eq!(h.tree.selection.ordered(&h.tree.rows), vec![node_of(copy)]);
}

#[test]
fn copying_a_folder_into_another_copies_its_subtree() {
    let (mut h, lab, _, other, ..) = move_fixture();

    let _ = choose(&mut h, NodeId::Folder(lab.id), MenuCommand::Copy);
    let _ = choose(&mut h, NodeId::Folder(other.id), MenuCommand::Paste);

    let stored = h.stored();
    assert_eq!(stored.folders.len(), 5);
    assert_eq!(stored.sessions.len(), 4);
    let ids: HashSet<_> = stored.sessions.iter().map(|s| s.id).collect();
    assert_eq!(ids.len(), 4, "every copied session has its own id");
    let copy = stored
        .folders
        .iter()
        .find(|f| f.id != lab.id && f.name == "Lab")
        .expect("the copied folder");
    assert_eq!(copy.parent, Some(other.id));
    assert!(
        stored
            .folders
            .iter()
            .any(|f| f.name == "Core" && f.parent == Some(copy.id)),
        "its subfolder is copied with it"
    );
}

#[test]
fn a_folder_cannot_be_duplicated_from_its_menu() {
    let (mut h, lab, ..) = move_fixture();

    let _ = choose(&mut h, NodeId::Folder(lab.id), MenuCommand::Duplicate);

    assert_eq!(h.stored().folders.len(), 3, "nothing is copied");
    assert_eq!(h.stored().sessions.len(), 2);
}

#[test]
fn delete_waits_for_confirmation_and_cancel_keeps_everything() {
    let (lab, core, a, b) = lab_fixture();
    let mut h = Harness::new(&[lab.clone(), core], &[a, b]);

    let _ = h.send(Message::OpenMenu(NodeId::Folder(lab.id)));
    let _ = h.send(Message::Menu(MenuCommand::Delete));

    assert!(h.tree.delete.is_some());
    assert_eq!(h.stored().folders.len(), 2, "nothing is deleted yet");
    assert_eq!(h.stored().sessions.len(), 2);

    let _ = h.send(Message::DeleteCancel);
    let _ = h.send(Message::DeleteConfirm);

    assert!(h.tree.delete.is_none());
    assert_eq!(h.stored().folders.len(), 2, "cancel deletes nothing");

    let _ = h.send(Message::OpenMenu(NodeId::Folder(lab.id)));
    let _ = h.send(Message::Menu(MenuCommand::Delete));
    let _ = h.send(Message::DeleteConfirm);

    let stored = h.stored();
    assert!(stored.folders.is_empty());
    assert!(stored.sessions.is_empty());
    assert!(h.names().is_empty());
}

#[test]
fn the_delete_prompt_says_what_will_go() {
    let (lab, core, a, b) = lab_fixture();
    let mut h = Harness::new(&[lab.clone(), core], &[a, b]);
    let _ = h.send(Message::OpenMenu(NodeId::Folder(lab.id)));
    let _ = h.send(Message::Menu(MenuCommand::Delete));

    let pending = h.tree.delete.as_ref().expect("pending");
    let plan = h.tree.model.delete_plan(&pending.nodes);
    let prompt = strings::delete_prompt(Some("Lab"), plan.folders.len(), plan.sessions.len());

    assert!(prompt.contains("\"Lab\""), "{prompt}");
    assert!(prompt.contains("2 sessions"), "{prompt}");
    assert!(prompt.contains("1 subfolder"), "{prompt}");
}

#[test]
fn deleting_the_selection_removes_all_selected_nodes() {
    let (lab, core, a, b) = lab_fixture();
    let mut h = Harness::new(&[lab, core], &[a.clone(), b.clone()]);
    let _ = h.send(Message::ModifiersChanged(Modifiers::COMMAND));
    let _ = h.send(Message::Pressed(node_of(&a)));
    let _ = h.send(Message::Pressed(node_of(&b)));

    let _ = h.send(Message::OpenMenu(node_of(&b)));
    let _ = h.send(Message::Menu(MenuCommand::Delete));
    let _ = h.send(Message::DeleteConfirm);

    assert!(h.stored().sessions.is_empty());
    assert_eq!(h.stored().folders.len(), 2, "only the selected nodes go");
}

#[test]
fn a_change_that_cannot_be_saved_is_reported_and_not_shown() {
    let mut tree = SessionTree::new();

    let _ = tree.update(Message::NewFolder);

    assert_eq!(
        tree.notice.as_deref(),
        Some(strings::SESSION_STORE_UNAVAILABLE)
    );
    assert!(tree.rows.is_empty());
}

#[test]
fn typing_in_the_search_box_narrows_the_tree_and_clearing_restores_it() {
    let (lab, core, a, b) = lab_fixture();
    let other = folder("Other", None);
    let c = session("charlie", other.id, "203.0.113.9", &["edge"]);
    let mut h = Harness::new(&[lab, core, other], &[a, b, c]);
    assert_eq!(h.names().len(), 6);

    let _ = h.send(Message::SearchChanged("ROUTER".into()));
    assert_eq!(h.names(), ["Lab", "  Core", "    bravo"], "matches the tag");

    let _ = h.send(Message::SearchChanged("203.0".into()));
    assert_eq!(h.names(), ["Other", "  charlie"], "matches the host");

    let _ = h.send(Message::SearchChanged("alph".into()));
    assert_eq!(
        h.names(),
        ["Lab", "  Core", "    alpha"],
        "matches the name"
    );

    let _ = h.send(Message::SearchCleared);
    assert_eq!(h.names().len(), 6);
    assert_eq!(h.tree.search, "");
}

#[test]
fn a_filter_drops_hidden_nodes_from_the_selection() {
    let (lab, core, a, b) = lab_fixture();
    let mut h = Harness::new(&[lab, core], &[a.clone(), b.clone()]);
    let _ = h.send(Message::ModifiersChanged(Modifiers::COMMAND));
    let _ = h.send(Message::Pressed(node_of(&a)));
    let _ = h.send(Message::Pressed(node_of(&b)));

    let _ = h.send(Message::SearchChanged("alpha".into()));
    let actions = h.connect_through_menu(node_of(&a));

    assert_eq!(actions, vec![Action::Connect(a.id)]);
}

/// Presses `source` and moves the pointer past the deadband, so the press is a drag.
fn begin_drag(h: &mut Harness, source: NodeId) {
    let _ = h.send(Message::Pressed(source));
    drag_pointer(h);
}

/// Moves the pointer of the pressed row past the deadband.
fn drag_pointer(h: &mut Harness) {
    let _ = h.send(Message::DragMoved(Point::new(100.0, 100.0)));
    let _ = h.send(Message::DragMoved(Point::new(100.0, 101.0 + DRAG_DEADBAND)));
}

fn drag(h: &mut Harness, source: NodeId, target: DropTarget) {
    begin_drag(h, source);
    let _ = h.send(Message::Entered(target));
    let _ = h.send(Message::Released);
}

#[test]
fn dropping_a_session_on_a_folder_moves_it_in_the_store() {
    let (lab, core, a, _) = lab_fixture();
    let elsewhere = folder("Elsewhere", None);
    let mut h = Harness::new(&[lab, core, elsewhere.clone()], std::slice::from_ref(&a));

    drag(
        &mut h,
        node_of(&a),
        DropTarget::Node(NodeId::Folder(elsewhere.id)),
    );

    let stored = h.stored().sessions;
    assert_eq!(stored[0].folder, Some(elsewhere.id));
    assert_eq!(stored[0].name, "alpha");
    assert_eq!(h.names(), ["Elsewhere", "  alpha", "Lab", "  Core"]);
    assert!(h.tree.drag.pressed.is_none());
}

#[test]
fn dropping_on_a_session_moves_next_to_it() {
    let (lab, core, a, _) = lab_fixture();
    let elsewhere = folder("Elsewhere", None);
    let x = session("xray", elsewhere.id, "h", &[]);
    let mut h = Harness::new(&[lab, core, elsewhere.clone()], &[a.clone(), x.clone()]);

    drag(&mut h, node_of(&a), DropTarget::Node(node_of(&x)));

    assert_eq!(
        h.stored()
            .sessions
            .iter()
            .find(|s| s.id == a.id)
            .map(|s| s.folder),
        Some(Some(elsewhere.id))
    );
}

#[test]
fn dropping_a_folder_on_the_top_level_and_on_another_folder_updates_its_parent() {
    let (lab, core, a, _) = lab_fixture();
    let other = folder("Other", None);
    let mut h = Harness::new(
        &[lab.clone(), core.clone(), other.clone()],
        std::slice::from_ref(&a),
    );

    drag(&mut h, NodeId::Folder(core.id), DropTarget::TopLevel);
    let parent = |h: &Harness, id| {
        h.stored()
            .folders
            .iter()
            .find(|f| f.id == id)
            .map(|f| f.parent)
    };
    assert_eq!(parent(&h, core.id), Some(None));

    drag(
        &mut h,
        NodeId::Folder(core.id),
        DropTarget::Node(NodeId::Folder(other.id)),
    );
    assert_eq!(parent(&h, core.id), Some(Some(other.id)));
    assert_eq!(
        h.stored().sessions[0].folder,
        Some(core.id),
        "its content goes along"
    );
}

#[test]
fn a_rename_to_a_sibling_name_ignoring_case_is_refused_but_a_case_change_is_not() {
    let (lab, core, a, b) = lab_fixture();
    let mut h = Harness::new(&[lab, core], &[a.clone(), b.clone()]);
    let _ = h.send(Message::OpenMenu(node_of(&b)));
    let _ = h.send(Message::Menu(MenuCommand::Rename));

    for taken in ["alpha", "ALPHA"] {
        let _ = h.send(Message::RenameChanged(taken.into()));
        let _ = h.send(Message::RenameSubmit);

        assert_eq!(h.tree.notice.as_deref(), Some(strings::TREE_NAME_TAKEN));
        assert!(h.tree.rename.is_some(), "the field stays open for a fix");
        let stored = h.stored().sessions;
        let unchanged = stored.iter().find(|s| s.id == b.id).expect("stored");
        assert_eq!(unchanged.name, "bravo");
    }

    let _ = h.send(Message::RenameCancel);
    let _ = h.send(Message::OpenMenu(node_of(&a)));
    let _ = h.send(Message::Menu(MenuCommand::Rename));
    let _ = h.send(Message::RenameChanged("ALPHA".into()));
    let _ = h.send(Message::RenameSubmit);

    let stored = h.stored().sessions;
    let renamed = stored.iter().find(|s| s.id == a.id).expect("stored");
    assert_eq!(renamed.name, "ALPHA");
    assert!(h.tree.rename.is_none());
}

#[test]
fn a_drop_beside_a_case_twin_is_refused_with_a_notice() {
    let (lab, core, a, _) = lab_fixture();
    let elsewhere = folder("Elsewhere", None);
    let twin = session("ALPHA", elsewhere.id, "10.0.0.9", &[]);
    let mut h = Harness::new(&[lab, core, elsewhere.clone()], &[a.clone(), twin]);

    drag(
        &mut h,
        node_of(&a),
        DropTarget::Node(NodeId::Folder(elsewhere.id)),
    );

    assert_eq!(
        h.tree.notice.as_deref(),
        Some(strings::move_error(MoveError::NameTaken))
    );
    let stored = h.stored().sessions;
    let kept = stored.iter().find(|s| s.id == a.id).expect("stored");
    assert_ne!(kept.folder, Some(elsewhere.id), "nothing moved");
}

#[test]
fn a_folder_cannot_be_dropped_into_its_own_descendant() {
    let (lab, core, ..) = lab_fixture();
    let mut h = Harness::new(&[lab.clone(), core.clone()], &[]);

    drag(
        &mut h,
        NodeId::Folder(lab.id),
        DropTarget::Node(NodeId::Folder(core.id)),
    );

    assert_eq!(
        h.tree.notice.as_deref(),
        Some(strings::move_error(MoveError::IntoDescendant))
    );
    let stored = h.stored().folders;
    assert_eq!(
        stored.iter().find(|f| f.id == lab.id).map(|f| f.parent),
        Some(None),
        "the stored hierarchy is unchanged"
    );
    assert_eq!(
        stored.iter().find(|f| f.id == core.id).map(|f| f.parent),
        Some(Some(lab.id))
    );
}

#[test]
fn a_release_off_any_row_cancels_the_drag() {
    let (lab, core, a, _) = lab_fixture();
    let other = folder("Other", None);
    let mut h = Harness::new(&[lab, core, other.clone()], std::slice::from_ref(&a));

    begin_drag(&mut h, node_of(&a));
    let _ = h.send(Message::Entered(DropTarget::Node(NodeId::Folder(other.id))));
    let _ = h.send(Message::Exited(DropTarget::Node(NodeId::Folder(other.id))));
    let _ = h.send(Message::Released);

    assert_ne!(h.stored().sessions[0].folder, Some(other.id));
    assert!(h.tree.drag.pressed.is_none());
    // A later release with no press does nothing either.
    let _ = h.send(Message::Released);
    assert_ne!(h.stored().sessions[0].folder, Some(other.id));
}

#[test]
fn dragging_a_session_to_the_top_level_strip_takes_it_out_of_its_folder() {
    let (lab, core, a, _) = lab_fixture();
    let mut h = Harness::new(&[lab, core.clone()], std::slice::from_ref(&a));

    let _ = h.send(Message::Pressed(node_of(&a)));
    assert!(
        !h.tree.shows_top_level_drop(),
        "a plain press on a row is not a drag yet"
    );
    drag_pointer(&mut h);
    let _ = h.send(Message::Exited(DropTarget::Node(node_of(&a))));
    assert!(
        h.tree.shows_top_level_drop(),
        "a session drag offers the top level"
    );
    let _ = h.send(Message::Entered(DropTarget::TopLevel));
    assert_eq!(h.tree.drop_hint(DropTarget::TopLevel), Some(true));
    let _ = h.send(Message::Released);

    assert_eq!(h.stored().sessions[0].folder, None);
    assert_eq!(h.names(), ["Lab", "  Core", "alpha"]);
    assert!(h.tree.notice.is_none());

    drag(
        &mut h,
        node_of(&a),
        DropTarget::Node(NodeId::Folder(core.id)),
    );
    assert_eq!(h.stored().sessions[0].folder, Some(core.id));
}

#[test]
fn a_move_edits_the_stored_session_not_the_panels_stale_copy() {
    let (lab, core, a, _) = lab_fixture();
    let other = folder("Other", None);
    let mut h = Harness::new(&[lab, core, other.clone()], std::slice::from_ref(&a));
    // A script retags the session after the panel loaded it.
    let mut scripted = a.clone();
    scripted.tags = vec!["scripted".into()];
    h.outside().save_session(&scripted).expect("script save");

    drag(
        &mut h,
        node_of(&a),
        DropTarget::Node(NodeId::Folder(other.id)),
    );

    let stored = h.stored().sessions;
    assert_eq!(stored[0].tags, vec!["scripted".to_owned()]);
    assert_eq!(stored[0].folder, Some(other.id));
}

/// Folder `Box` with sessions s0..s3, and a folder `Other` with `o0`.
fn reorder_fixture() -> (Harness, Folder, Folder, Vec<Session>, Session) {
    let boxed = folder("Box", None);
    let other = folder("Other", None);
    let sessions: Vec<Session> = (0..4)
        .map(|i| session(&format!("s{i}"), boxed.id, "10.0.0.1", &[]))
        .collect();
    let o0 = session("o0", other.id, "10.0.0.2", &[]);
    let mut all = sessions.clone();
    all.push(o0.clone());
    let h = Harness::new(&[boxed.clone(), other.clone()], &all);
    (h, boxed, other, sessions, o0)
}

#[test]
fn dropping_above_or_below_a_session_reorders_it_among_its_siblings_in_the_store() {
    let (mut h, _, _, s, _) = reorder_fixture();

    drag(&mut h, node_of(&s[3]), DropTarget::Before(node_of(&s[1])));
    assert_eq!(
        h.names()[..5],
        ["Box", "  s0", "  s3", "  s1", "  s2"],
        "s3 is above s1"
    );
    assert_eq!(
        [0, 3, 1, 2].map(|i| stored_order(&h, &s[i])),
        [Some(0), Some(1), Some(2), Some(3)],
        "the order is stored for the siblings"
    );

    drag(&mut h, node_of(&s[0]), DropTarget::After(node_of(&s[2])));
    assert_eq!(h.names()[..5], ["Box", "  s3", "  s1", "  s2", "  s0"]);
    assert_eq!(stored_order(&h, &s[0]), Some(3));
    assert!(h.tree.notice.is_none());
}

#[test]
fn a_drop_that_leaves_the_order_alone_writes_nothing() {
    let (mut h, _, _, s, _) = reorder_fixture();

    drag(&mut h, node_of(&s[1]), DropTarget::Before(node_of(&s[2])));
    drag(&mut h, node_of(&s[1]), DropTarget::After(node_of(&s[0])));

    assert!(h.tree.notice.is_none(), "not a refusal");
    assert!(
        h.stored().sessions.iter().all(|s| s.order.is_none()),
        "nothing was numbered"
    );
}

#[test]
fn dropping_next_to_a_session_in_another_folder_moves_it_there_at_that_place() {
    let (mut h, _, other, s, o0) = reorder_fixture();

    drag(&mut h, node_of(&s[0]), DropTarget::After(node_of(&o0)));

    assert_eq!(stored_session(&h, s[0].id).folder, Some(other.id));
    assert_eq!(
        h.names(),
        ["Box", "  s1", "  s2", "  s3", "Other", "  o0", "  s0"],
        "below o0 in Other"
    );
    assert_eq!(stored_order(&h, &o0), Some(0));
    assert_eq!(stored_order(&h, &s[0]), Some(1));
    assert!(h.tree.notice.is_none());
}

#[test]
fn folders_are_reordered_the_same_way() {
    let (mut h, boxed, other, ..) = reorder_fixture();
    let third = folder("Third", None);
    h.outside().save_folder(&third).expect("outside save");
    let snapshot = h.stored();
    let _ = h.send(Message::Loaded(Arc::new(Ok(snapshot))));

    drag(
        &mut h,
        NodeId::Folder(third.id),
        DropTarget::Before(NodeId::Folder(boxed.id)),
    );

    let top: Vec<_> = h
        .names()
        .into_iter()
        .filter(|name| !name.starts_with(' '))
        .collect();
    assert_eq!(top, ["Third", "Box", "Other"]);
    let order = |id| {
        h.stored()
            .folders
            .iter()
            .find(|f| f.id == id)
            .and_then(|f| f.order)
    };
    assert_eq!(
        [third.id, boxed.id, other.id].map(order),
        [Some(0), Some(1), Some(2)]
    );
}

#[test]
fn a_folder_dropped_above_a_row_of_its_own_subtree_is_refused() {
    let (lab, core, a, _) = lab_fixture();
    let mut h = Harness::new(&[lab.clone(), core.clone()], std::slice::from_ref(&a));

    drag(
        &mut h,
        NodeId::Folder(lab.id),
        DropTarget::Before(node_of(&a)),
    );

    assert_eq!(
        h.tree.notice.as_deref(),
        Some(strings::move_error(MoveError::IntoDescendant))
    );
    assert_eq!(h.names(), ["Lab", "  Core", "    alpha"]);
    assert!(h.stored().folders.iter().all(|f| f.order.is_none()));
}

#[test]
fn dragging_a_selection_keeps_the_rows_in_their_relative_order() {
    let (mut h, _, _, s, _) = reorder_fixture();
    let select = |h: &mut Harness, nodes: &[&Session]| {
        let _ = h.send(Message::ModifiersChanged(Modifiers::COMMAND));
        for node in nodes {
            let _ = h.send(Message::Pressed(node_of(node)));
        }
        drag_pointer(h);
    };

    // s3 then s1 are picked, but they travel in the list's order: s1, s3.
    select(&mut h, &[&s[3], &s[1]]);
    let _ = h.send(Message::Entered(DropTarget::Before(node_of(&s[0]))));
    let _ = h.send(Message::Released);
    assert_eq!(h.names()[1..5], ["  s1", "  s3", "  s0", "  s2"]);

    let (mut h, _, _, s, _) = reorder_fixture();
    select(&mut h, &[&s[3], &s[1]]);
    let _ = h.send(Message::Entered(DropTarget::After(node_of(&s[0]))));
    let _ = h.send(Message::Released);
    assert_eq!(h.names()[1..5], ["  s0", "  s1", "  s3", "  s2"]);
}

#[test]
fn dragging_a_selected_folder_takes_its_selected_content_along() {
    let (mut h, boxed, other, s, _) = reorder_fixture();
    let _ = h.send(Message::ModifiersChanged(Modifiers::COMMAND));
    let _ = h.send(Message::Pressed(NodeId::Folder(boxed.id)));
    begin_drag(&mut h, node_of(&s[0]));
    let _ = h.send(Message::Entered(DropTarget::After(NodeId::Folder(
        other.id,
    ))));
    let _ = h.send(Message::Released);

    let stored = h.stored();
    let at = |id| {
        stored
            .sessions
            .iter()
            .find(|s| s.id == id)
            .map(|s| s.folder)
    };
    assert_eq!(at(s[0].id), Some(Some(boxed.id)), "s0 stays in its folder");
    let order = |id| stored.folders.iter().find(|f| f.id == id).map(|f| f.order);
    assert_eq!(
        [other.id, boxed.id].map(order),
        [Some(Some(0)), Some(Some(1))],
        "Box went below Other"
    );
}

#[test]
fn a_plain_press_on_a_selected_row_drags_the_whole_selection() {
    let (mut h, _, other, s, _) = reorder_fixture();
    ctrl_select(&mut h, &[node_of(&s[0]), node_of(&s[1]), node_of(&s[2])]);

    drag(
        &mut h,
        node_of(&s[1]),
        DropTarget::Node(NodeId::Folder(other.id)),
    );

    for moved in &s[..3] {
        assert_eq!(stored_session(&h, moved.id).folder, Some(other.id));
    }
    assert_eq!(stored_session(&h, s[3].id).folder, s[3].folder, "s3 stays");
    assert_eq!(
        selected(&h),
        ["s0", "s1", "s2"],
        "the moved rows stay selected"
    );
    assert!(!h.tree.drag.collapse_on_release);
}

#[test]
fn a_plain_click_on_a_selected_row_collapses_the_selection_to_it() {
    let (mut h, _, _, s, _) = reorder_fixture();
    ctrl_select(&mut h, &[node_of(&s[0]), node_of(&s[1]), node_of(&s[2])]);

    let _ = h.send(Message::Pressed(node_of(&s[1])));
    assert_eq!(selected(&h), ["s0", "s1", "s2"], "kept for a drag");
    let _ = h.send(Message::Released);

    assert_eq!(selected(&h), ["s1"]);
}

#[test]
fn a_drag_cancelled_off_every_row_keeps_the_selection() {
    let (mut h, _, _, s, _) = reorder_fixture();
    ctrl_select(&mut h, &[node_of(&s[0]), node_of(&s[1])]);

    begin_drag(&mut h, node_of(&s[1]));
    let _ = h.send(Message::Exited(DropTarget::Node(node_of(&s[1]))));
    let _ = h.send(Message::Released);

    assert_eq!(selected(&h), ["s0", "s1"]);
}

#[test]
fn a_press_with_shift_or_ctrl_still_edits_the_selection() {
    let (mut h, _, _, s, _) = reorder_fixture();
    ctrl_select(&mut h, &[node_of(&s[0]), node_of(&s[1])]);

    let _ = h.send(Message::ModifiersChanged(Modifiers::COMMAND));
    let _ = h.send(Message::Pressed(node_of(&s[1])));
    let _ = h.send(Message::Released);
    assert_eq!(selected(&h), ["s0"], "Ctrl toggles the row off");

    let _ = h.send(Message::ModifiersChanged(Modifiers::SHIFT));
    let _ = h.send(Message::Pressed(node_of(&s[3])));
    let _ = h.send(Message::Released);
    assert_eq!(
        selected(&h),
        ["s1", "s2", "s3"],
        "Shift extends from the anchor"
    );
}

#[test]
fn a_multi_row_drop_stores_the_orders_once_and_reports_each_row_once() {
    let (mut h, _, _, s, _) = reorder_fixture();
    ctrl_select(&mut h, &[node_of(&s[1]), node_of(&s[3])]);
    h.events.clear();

    drag(&mut h, node_of(&s[1]), DropTarget::Before(node_of(&s[0])));

    assert_eq!(h.names()[1..5], ["  s1", "  s3", "  s0", "  s2"]);
    assert_eq!(
        [1, 3, 0, 2].map(|i| stored_order(&h, &s[i])),
        [Some(0), Some(1), Some(2), Some(3)]
    );
    for session in &s {
        let updated = Event::SessionUpdated {
            session: session.id,
        };
        assert_eq!(
            h.events.iter().filter(|event| **event == updated).count(),
            1,
            "{} is written and reported once",
            session.name
        );
    }
}

#[test]
fn a_multi_row_drop_below_a_row_keeps_the_rows_in_their_order_with_one_write() {
    let (mut h, _, _, s, _) = reorder_fixture();
    ctrl_select(&mut h, &[node_of(&s[0]), node_of(&s[1])]);
    h.events.clear();

    drag(&mut h, node_of(&s[0]), DropTarget::After(node_of(&s[3])));

    assert_eq!(h.names()[1..5], ["  s2", "  s3", "  s0", "  s1"]);
    assert_eq!(
        [2, 3, 0, 1].map(|i| stored_order(&h, &s[i])),
        [Some(0), Some(1), Some(2), Some(3)]
    );
    assert_eq!(h.events.len(), 4, "each of the four rows is reported once");
}

#[test]
fn a_multi_row_drop_next_to_a_row_of_another_folder_reparents_and_places_them() {
    let (mut h, _, other, s, o0) = reorder_fixture();
    ctrl_select(&mut h, &[node_of(&s[0]), node_of(&s[2])]);

    drag(&mut h, node_of(&s[0]), DropTarget::After(node_of(&o0)));

    assert_eq!(
        h.names(),
        ["Box", "  s1", "  s3", "Other", "  o0", "  s0", "  s2"]
    );
    for moved in [&s[0], &s[2]] {
        assert_eq!(stored_session(&h, moved.id).folder, Some(other.id));
    }
    assert_eq!(
        [&o0, &s[0], &s[2]].map(|session| stored_order(&h, session)),
        [Some(0), Some(1), Some(2)]
    );
}

#[test]
fn a_multi_row_drop_against_a_stale_order_is_refused_whole_and_reloads() {
    let (mut h, _, _, s, _) = reorder_fixture();
    ctrl_select(&mut h, &[node_of(&s[1]), node_of(&s[3])]);
    h.outside()
        .update_session(s[2].id, |session| session.order = Some(7))
        .expect("script order");

    drag(&mut h, node_of(&s[1]), DropTarget::Before(node_of(&s[0])));

    assert!(
        h.tree
            .notice
            .as_deref()
            .is_some_and(|n| n.contains("changed elsewhere")),
        "{:?}",
        h.tree.notice
    );
    let orders: Vec<_> = h.stored().sessions.iter().filter_map(|s| s.order).collect();
    assert_eq!(orders, [7], "nothing but the script's order is stored");
    assert!(h.tick_until(|h| h.names()[1..5] == ["  s2", "  s0", "  s1", "  s3"]));
}

#[test]
fn cut_paste_and_move_to_carry_several_rows_at_once() {
    let (mut h, _, _, other, a, b) = move_fixture();
    ctrl_select(&mut h, &[node_of(&a), node_of(&b)]);
    let _ = key(&mut h, TreeKey::Cut);
    let _ = h.send(Message::Pressed(NodeId::Folder(other.id)));
    let _ = key(&mut h, TreeKey::Paste);
    for moved in [&a, &b] {
        assert_eq!(stored_session(&h, moved.id).folder, Some(other.id));
    }
    assert_eq!(selected(&h), ["alpha", "bravo"]);

    let (mut h, lab, _, _, a, b) = move_fixture();
    let _ = h.send(Message::MoveTo(
        vec![node_of(&a), node_of(&b)],
        Some(lab.id),
    ));
    for moved in [&a, &b] {
        assert_eq!(stored_session(&h, moved.id).folder, Some(lab.id));
    }
    assert_eq!(selected(&h), ["alpha", "bravo"]);
}

#[test]
fn a_reorder_against_an_order_changed_from_outside_is_refused_and_writes_nothing() {
    let (mut h, _, _, s, _) = reorder_fixture();
    let mut scripted = s[1].clone();
    scripted.order = Some(7);
    h.outside().save_session(&scripted).expect("script save");

    drag(&mut h, node_of(&s[3]), DropTarget::Before(node_of(&s[0])));

    assert!(h.tree.notice.is_some(), "the refusal is shown");
    let stored = h.stored();
    let orders: Vec<_> = stored.sessions.iter().filter_map(|s| s.order).collect();
    assert_eq!(orders, [7], "only the script's order is stored");
}

#[test]
fn the_pointer_height_over_a_row_picks_the_drop_target() {
    use crate::panels::row_cues::paint::pointer_moved;
    let (mut h, lab, core, other, a, _) = move_fixture();
    begin_drag(&mut h, node_of(&a));
    let target_at = |h: &Harness, node: NodeId, y: f32| {
        let line = h.tree.rows.iter().find(|r| r.node == node).expect("row");
        let size = iced::Size::new(300, ROW_HEIGHT as u32);
        let messages = pointer_moved(h.tree.row_view(line), size, Point::new(100.0, y));
        match messages.last() {
            Some(Message::Entered(target)) => *target,
            unexpected => panic!("the row reports the target, got {unexpected:?}"),
        }
    };
    let folder = |f: &Folder| NodeId::Folder(f.id);

    // A session: the top half is before it, the bottom half after it.
    assert_eq!(
        target_at(&h, node_of(&a), 3.0),
        DropTarget::Before(node_of(&a))
    );
    assert_eq!(
        target_at(&h, node_of(&a), 20.0),
        DropTarget::After(node_of(&a))
    );
    // A folder without content: edges before and after, the middle into.
    assert_eq!(
        target_at(&h, folder(&other), 2.0),
        DropTarget::Before(folder(&other))
    );
    assert_eq!(
        target_at(&h, folder(&other), 12.0),
        DropTarget::Node(folder(&other))
    );
    assert_eq!(
        target_at(&h, folder(&other), 22.0),
        DropTarget::After(folder(&other))
    );
    // An open folder's lower edge is on top of its first child.
    assert_eq!(
        target_at(&h, folder(&lab), 2.0),
        DropTarget::Before(folder(&lab))
    );
    assert_eq!(
        target_at(&h, folder(&core), 22.0),
        DropTarget::Node(folder(&core))
    );
}

#[test]
fn hovering_over_the_pressed_rows_edge_is_no_drop_and_keeps_the_strip_hidden() {
    let (mut h, _, _, _, a, _) = move_fixture();
    begin_drag(&mut h, node_of(&a));

    let _ = h.send(Message::Entered(DropTarget::Before(node_of(&a))));

    assert_eq!(h.tree.drop_hint(DropTarget::Before(node_of(&a))), None);
    assert!(!h.tree.shows_top_level_drop());
    let _ = h.send(Message::Exited(DropTarget::Node(node_of(&a))));
    assert!(
        h.tree.drag.hover.is_none(),
        "leaving any part of the row ends the hover"
    );
    assert!(h.tree.shows_top_level_drop());
}

#[test]
fn an_insertion_is_marked_by_a_line_along_the_edge_and_in_words() {
    use crate::contrast::Floors;
    use crate::panels::row_cues::paint::{GLYPH_SCALE, rgb8};
    let (mut h, _, _, _, a, b) = move_fixture();
    begin_drag(&mut h, node_of(&b));
    for app_theme in crate::theme::ThemeCatalog::builtin().themes() {
        let theme = app_theme.iced();
        let line = rgb8(row_cues::insertion_line_color(&theme));
        let last = ROW_HEIGHT as u32 - 1;
        let floors = if app_theme.id.starts_with("high-contrast") {
            Floors::HIGH_CONTRAST
        } else {
            Floors::BUILT_IN
        };

        let _ = h.send(Message::Exited(DropTarget::Node(node_of(&a))));
        let plain = paint_row(&h, node_of(&a), &theme);
        let row = paint_row_scaled(&h, node_of(&a), &theme, GLYPH_SCALE);
        let label_end = row
            .ink(0, row.rgb(row.width - 1, 0))
            .pixels
            .iter()
            .map(|pixel| pixel.0)
            .max()
            .expect("the label is drawn");
        for y in [0, last] {
            assert_ne!(
                plain.rgb(150, y),
                line,
                "{}: no line without a drag",
                app_theme.id
            );
        }

        // Bravo is dragged over alpha: above alpha is a move, below it is where bravo is.
        let _ = h.send(Message::Entered(DropTarget::Before(node_of(&a))));
        let above = paint_row(&h, node_of(&a), &theme);
        for y in [0, 1] {
            assert_eq!(
                above.rgb(150, y),
                line,
                "{}: line on top, y {y}",
                app_theme.id
            );
        }
        assert_ne!(
            above.rgb(150, last),
            line,
            "{}: not at the bottom",
            app_theme.id
        );
        let row = paint_row_scaled(&h, node_of(&a), &theme, GLYPH_SCALE);
        let words = row.ink(label_end + 1, row.rgb(row.width - 1, 0));
        assert!(
            words.pixels.len() > 40 && words.contrast >= floors.text,
            "{}: the words are drawn and readable",
            app_theme.id
        );

        let _ = h.send(Message::Entered(DropTarget::After(node_of(&a))));
        assert_eq!(h.tree.drop_hint(DropTarget::After(node_of(&a))), None);
    }
}

#[test]
fn an_insertion_above_and_below_say_different_words_and_a_refusal_has_no_line() {
    use crate::panels::row_cues::paint::{GLYPH_SCALE, rgb8};
    let (lab, core, a, b) = lab_fixture();
    let c = session("charlie", core.id, "10.0.0.3", &[]);
    let mut h = Harness::new(
        &[lab.clone(), core.clone()],
        &[a.clone(), b.clone(), c.clone()],
    );
    let theme = crate::theme::ThemeCatalog::builtin().themes()[0].iced();
    let line = rgb8(row_cues::insertion_line_color(&theme));
    let last = ROW_HEIGHT as u32 - 1;

    begin_drag(&mut h, node_of(&c));
    let _ = h.send(Message::Entered(DropTarget::Before(node_of(&b))));
    let above = paint_row_scaled(&h, node_of(&b), &theme, GLYPH_SCALE);
    let _ = h.send(Message::Entered(DropTarget::After(node_of(&a))));
    let below = paint_row_scaled(&h, node_of(&a), &theme, GLYPH_SCALE);
    assert_ne!(
        above.ink(0, above.rgb(above.width - 1, 0)).pixels,
        below.ink(0, below.rgb(below.width - 1, 0)).pixels,
        "different rows and words"
    );
    let below = paint_row(&h, node_of(&a), &theme);
    assert_eq!(
        below.rgb(150, last),
        line,
        "the line is along the bottom edge"
    );
    assert_ne!(below.rgb(150, 0), line);

    // Lab dragged above a row of its own subtree: refused, so words and fill but no line.
    let _ = h.send(Message::Released);
    begin_drag(&mut h, NodeId::Folder(lab.id));
    let _ = h.send(Message::Entered(DropTarget::Before(node_of(&a))));
    assert_eq!(
        h.tree.drop_hint(DropTarget::Before(node_of(&a))),
        Some(false)
    );
    let refused = paint_row(&h, node_of(&a), &theme);
    for y in [0, 1] {
        assert_ne!(refused.rgb(150, y), line, "no insertion line for a refusal");
    }
}

#[test]
fn a_write_from_outside_refreshes_the_tree_without_any_ui_action() {
    let (lab, core, a, _) = lab_fixture();
    let mut h = Harness::new(&[lab, core.clone()], std::slice::from_ref(&a));
    assert_eq!(h.names(), ["Lab", "  Core", "    alpha"]);

    let scripted = session("scripted", core.id, "10.9.9.9", &[]);
    h.outside().save_session(&scripted).expect("outside save");

    assert!(
        h.tick_until(|h| h.names().contains(&"    scripted".to_owned())),
        "the new session appeared within the watcher's cycle"
    );

    h.outside()
        .delete(&model::DeletePlan {
            sessions: vec![scripted.id],
            folders: Vec::new(),
        })
        .expect("outside delete");
    assert!(h.tick_until(|h| !h.names().contains(&"    scripted".to_owned())));
}

#[test]
fn the_session_index_follows_the_store_also_while_hidden() {
    let (lab, core, a, _) = lab_fixture();
    assert!(
        SessionTree::new().session_index().is_none(),
        "no store is open"
    );
    for state in [LoadState::Loading, LoadState::Failed("x".into())] {
        let mut tree = SessionTree::new();
        tree.load = state;
        assert!(tree.session_index().is_none(), "not loaded");
    }
    let mut h = Harness::new(&[lab, core.clone()], std::slice::from_ref(&a));
    let index = h.tree.session_index().expect("loaded and shown");
    assert_eq!(index.len(), 1);
    assert_eq!(index[0].name, "alpha");
    assert_eq!(index[0].id, a.id);

    let scripted = session("scripted", core.id, "10.9.9.9", &[]);
    h.outside().save_session(&scripted).expect("outside save");
    assert!(h.tick_until(|h| h.tree.session_index().is_some_and(|i| i.len() == 2)));

    let _ = PanelHost::<crate::app::Message>::visibility_changed(&mut h.tree, false);
    assert!(h.tree.session_index().is_some_and(|i| i.len() == 2));

    let hidden = session("hidden-added", core.id, "10.9.9.8", &[]);
    h.outside().save_session(&hidden).expect("outside save");
    assert!(h.tick_until(|h| h.tree.session_index().is_some_and(|i| i.len() == 3)));
}

#[test]
fn an_outside_rename_shows_up_and_folders_too() {
    let (lab, core, a, _) = lab_fixture();
    let mut h = Harness::new(&[lab.clone(), core], std::slice::from_ref(&a));

    h.outside()
        .update_folder(lab.id, |f| f.name = "Lab renamed".into())
        .expect("outside rename");

    assert!(h.tick_until(|h| h.names().first().is_some_and(|n| n == "Lab renamed")));
}

#[test]
fn a_hidden_panel_keeps_following_the_store_and_reporting_it() {
    let (lab, core, a, _) = lab_fixture();
    let mut h = Harness::new(&[lab, core.clone()], std::slice::from_ref(&a));
    let _ = PanelHost::<crate::app::Message>::visibility_changed(&mut h.tree, false);
    assert_eq!(
        h.tree.subscription().units(),
        1,
        "a hidden panel only ticks"
    );

    let scripted = session("scripted", core.id, "10.9.9.9", &[]);
    h.outside().save_session(&scripted).expect("outside save");

    assert!(h.tick_until(|h| h.names().contains(&"    scripted".to_owned())));
    assert_eq!(
        h.events,
        [Event::SessionCreated {
            session: scripted.id
        }]
    );
}

/// Ticks for a while after a change so a duplicate report would have time to arrive.
fn settle(h: &mut Harness) {
    for _ in 0..15 {
        std::thread::sleep(Duration::from_millis(20));
        let _ = h.send(Message::Tick);
    }
}

#[test]
fn renaming_in_the_panel_reports_one_update_even_though_the_watcher_sees_the_file() {
    let (lab, core, a, b) = lab_fixture();
    let mut h = Harness::new(&[lab, core], &[a.clone(), b]);

    let _ = h.send(Message::OpenMenu(node_of(&a)));
    let _ = h.send(Message::Menu(MenuCommand::Rename));
    let _ = h.send(Message::RenameChanged("alpha-2".into()));
    let _ = h.send(Message::RenameSubmit);
    settle(&mut h);

    assert_eq!(h.events, [Event::SessionUpdated { session: a.id }]);
}

#[test]
fn creating_moving_and_duplicating_in_the_panel_are_reported_once_each() {
    let (lab, core, a, _) = lab_fixture();
    let elsewhere = folder("Elsewhere", None);
    let mut h = Harness::new(
        &[lab.clone(), core.clone(), elsewhere.clone()],
        std::slice::from_ref(&a),
    );
    let known = [lab.id, core.id, elsewhere.id];

    let _ = h.send(Message::NewFolder);
    settle(&mut h);
    let created = h
        .stored()
        .folders
        .iter()
        .map(|f| f.id)
        .find(|id| !known.contains(id))
        .expect("the new folder");
    assert_eq!(h.events, [Event::FolderCreated { folder: created }]);

    h.events.clear();
    drag(
        &mut h,
        NodeId::Folder(core.id),
        DropTarget::Node(NodeId::Folder(elsewhere.id)),
    );
    settle(&mut h);
    assert_eq!(h.events, [Event::FolderUpdated { folder: core.id }]);

    h.events.clear();
    let _ = h.send(Message::OpenMenu(node_of(&a)));
    let _ = h.send(Message::Menu(MenuCommand::Duplicate));
    settle(&mut h);
    assert!(matches!(
        h.events.as_slice(),
        [Event::SessionCreated { .. }]
    ));
}

#[test]
fn deleting_a_folder_reports_every_entity_removed_with_it() {
    let (lab, core, a, b) = lab_fixture();
    let mut h = Harness::new(&[lab.clone(), core.clone()], &[a.clone(), b.clone()]);

    let _ = h.send(Message::OpenMenu(NodeId::Folder(lab.id)));
    let _ = h.send(Message::Menu(MenuCommand::Delete));
    let _ = h.send(Message::DeleteConfirm);
    settle(&mut h);

    let mut reported = h.events.clone();
    let mut expected = vec![
        Event::SessionDeleted { session: a.id },
        Event::SessionDeleted { session: b.id },
        Event::FolderDeleted { folder: core.id },
        Event::FolderDeleted { folder: lab.id },
    ];
    let key = |event: &Event| format!("{event:?}");
    reported.sort_by_key(key);
    expected.sort_by_key(key);
    assert_eq!(reported, expected);
}

#[test]
fn outside_writes_are_reported_once_each_as_created_updated_and_deleted() {
    let (lab, core, a, _) = lab_fixture();
    let mut h = Harness::new(&[lab, core.clone()], std::slice::from_ref(&a));

    let scripted = session("scripted", core.id, "10.9.9.9", &[]);
    h.outside().save_session(&scripted).expect("create");
    assert!(h.tick_until(|h| !h.events.is_empty()));
    settle(&mut h);
    assert_eq!(
        h.events,
        [Event::SessionCreated {
            session: scripted.id
        }]
    );

    h.events.clear();
    h.outside()
        .update_session(scripted.id, |s| s.name = "renamed".into())
        .expect("update");
    assert!(h.tick_until(|h| !h.events.is_empty()));
    settle(&mut h);
    assert_eq!(
        h.events,
        [Event::SessionUpdated {
            session: scripted.id
        }]
    );

    h.events.clear();
    h.outside()
        .delete(&model::DeletePlan {
            sessions: vec![scripted.id],
            folders: Vec::new(),
        })
        .expect("delete");
    assert!(h.tick_until(|h| !h.events.is_empty()));
    settle(&mut h);
    assert_eq!(
        h.events,
        [Event::SessionDeleted {
            session: scripted.id
        }]
    );
}

#[test]
fn rewriting_a_file_with_the_same_content_reports_nothing() {
    let (lab, core, a, b) = lab_fixture();
    let mut h = Harness::new(&[lab, core], &[a.clone(), b.clone()]);

    h.outside()
        .update_session(a.id, |_| {})
        .expect("touch only");
    h.outside()
        .update_session(b.id, |s| s.tags = vec!["changed".into()])
        .expect("real change");
    assert!(h.tick_until(|h| !h.events.is_empty()));
    settle(&mut h);

    assert_eq!(h.events, [Event::SessionUpdated { session: b.id }]);
}

#[test]
fn a_thousand_outside_changes_are_all_reported() {
    let (lab, core, a, _) = lab_fixture();
    let mut h = Harness::new(&[lab, core.clone()], std::slice::from_ref(&a));
    let outside = h.outside();
    let created: Vec<Session> = (0..1_000)
        .map(|n| session(&format!("bulk-{n}"), core.id, "10.0.1.1", &[]))
        .collect();
    for session in &created {
        outside.save_session(session).expect("save");
    }

    let arrived = h.tick_until(|h| h.events.len() >= created.len());
    assert!(arrived, "{} of {} events", h.events.len(), created.len());
    settle(&mut h);

    let reported: HashSet<String> = h.events.iter().map(|e| format!("{e:?}")).collect();
    let expected: HashSet<String> = created
        .iter()
        .map(|s| format!("{:?}", Event::SessionCreated { session: s.id }))
        .collect();
    assert_eq!(h.events.len(), 1_000);
    assert_eq!(reported, expected);
}

#[test]
fn something_that_disappears_takes_its_selection_and_menu_with_it() {
    let (lab, core, a, b) = lab_fixture();
    let mut h = Harness::new(&[lab, core], &[a.clone(), b]);
    let _ = h.send(Message::OpenMenu(node_of(&a)));
    assert_eq!(h.tree.row_menu(), Some(node_of(&a)));

    h.outside()
        .delete(&model::DeletePlan {
            sessions: vec![a.id],
            folders: Vec::new(),
        })
        .expect("outside delete");

    assert!(h.tick_until(|h| h.tree.menu.is_none()));
    assert_eq!(h.tree.selection.len(), 0);
}

#[test]
fn connecting_emits_one_request_per_selected_session_in_display_order() {
    let (lab, core, a, b) = lab_fixture();
    let c = session("charlie", core.id, "10.0.0.3", &[]);
    let mut h = Harness::new(&[lab.clone(), core], &[a.clone(), b.clone(), c.clone()]);
    let _ = h.send(Message::ModifiersChanged(Modifiers::COMMAND));
    // Selected out of display order, and with a folder among them.
    for node in [node_of(&c), node_of(&a), NodeId::Folder(lab.id)] {
        let _ = h.send(Message::Pressed(node));
    }

    let actions = h.connect_through_menu(node_of(&c));

    assert_eq!(actions, vec![Action::Connect(a.id), Action::Connect(c.id)]);
}

#[test]
fn shift_click_selects_a_range_for_connecting() {
    let (lab, core, a, b) = lab_fixture();
    let c = session("charlie", core.id, "10.0.0.3", &[]);
    let mut h = Harness::new(&[lab, core], &[a.clone(), b.clone(), c.clone()]);
    let _ = h.send(Message::Pressed(node_of(&a)));
    let _ = h.send(Message::ModifiersChanged(Modifiers::SHIFT));
    let _ = h.send(Message::Pressed(node_of(&c)));

    let actions = h.connect_through_menu(node_of(&c));

    assert_eq!(
        actions,
        vec![
            Action::Connect(a.id),
            Action::Connect(b.id),
            Action::Connect(c.id)
        ]
    );
}

#[test]
fn a_plain_click_replaces_the_selection() {
    let (lab, core, a, b) = lab_fixture();
    let mut h = Harness::new(&[lab, core], &[a.clone(), b.clone()]);
    let _ = h.send(Message::Pressed(node_of(&a)));
    let _ = h.send(Message::Pressed(node_of(&b)));

    assert_eq!(
        h.connect_through_menu(node_of(&b)),
        vec![Action::Connect(b.id)]
    );
}

#[test]
fn the_menu_connect_uses_the_whole_selection_when_opened_inside_it() {
    let (lab, core, a, b) = lab_fixture();
    let mut h = Harness::new(&[lab, core], &[a.clone(), b.clone()]);
    let _ = h.send(Message::ModifiersChanged(Modifiers::COMMAND));
    let _ = h.send(Message::Pressed(node_of(&a)));
    let _ = h.send(Message::Pressed(node_of(&b)));

    let _ = h.send(Message::OpenMenu(node_of(&b)));
    let actions = h.send(Message::Menu(MenuCommand::Connect));

    assert_eq!(actions, vec![Action::Connect(a.id), Action::Connect(b.id)]);
    assert!(h.tree.menu.is_none());
}

#[test]
fn double_click_connects_a_session_and_toggles_a_folder() {
    let (lab, core, a, _) = lab_fixture();
    let mut h = Harness::new(&[lab.clone(), core], std::slice::from_ref(&a));

    assert_eq!(
        h.send(Message::Activated(node_of(&a))),
        vec![Action::Connect(a.id)]
    );
    assert!(
        h.send(Message::Activated(NodeId::Folder(lab.id)))
            .is_empty()
    );
    assert_eq!(h.names(), ["Lab"], "the folder collapsed");
}

#[test]
fn double_clicking_a_folder_at_the_bottom_of_a_scrolled_list_only_collapses_it() {
    let bulk = folder("Bulk", None);
    let other = folder("Other", None);
    let zed = folder("Zed", None);
    let mut sessions: Vec<Session> = (0..95)
        .map(|i| session(&format!("host-{i:03}"), bulk.id, "10.0.0.1", &[]))
        .collect();
    sessions.push(session("other-1", other.id, "10.0.0.2", &[]));
    sessions.extend((0..3).map(|i| session(&format!("zed-{i}"), zed.id, "10.0.0.3", &[])));
    let mut h = Harness::new(&[bulk, other.clone(), zed.clone()], &sessions);
    let rows = h.tree.rows.len() as f32;
    assert_eq!(h.names().last().map(String::as_str), Some("  zed-2"));
    let _ = h.send(Message::Scrolled {
        offset_y: rows * ROW_HEIGHT - 240.0,
        viewport_height: 240.0,
    });

    // The double click: the first press and release, then the second press, which the row
    // reports together with the double click.
    let zed_node = NodeId::Folder(zed.id);
    let _ = h.send(Message::Pressed(zed_node));
    let _ = h.send(Message::Released);
    let _ = h.send(Message::Pressed(zed_node));
    let _ = h.send(Message::Activated(zed_node));
    // The shorter list scrolled back, so another folder is now under the still pointer.
    let _ = h.send(Message::Entered(DropTarget::Node(NodeId::Folder(other.id))));
    let _ = h.send(Message::Released);

    assert!(h.tree.model.is_collapsed(zed.id), "the folder collapsed");
    let stored = h.stored();
    let zed_stored = stored
        .folders
        .iter()
        .find(|f| f.id == zed.id)
        .expect("stored");
    assert_eq!(zed_stored.parent, None, "the folder stayed where it was");
}

fn folder_parent(h: &Harness, id: FolderId) -> Option<FolderId> {
    h.stored()
        .folders
        .iter()
        .find(|f| f.id == id)
        .expect("stored")
        .parent
}

#[test]
fn a_press_that_moves_past_the_deadband_onto_another_folder_moves_it() {
    let (mut h, lab, _, other, ..) = move_fixture();

    let _ = h.send(Message::Pressed(NodeId::Folder(lab.id)));
    let _ = h.send(Message::DragMoved(Point::new(50.0, 10.0)));
    let _ = h.send(Message::DragMoved(Point::new(
        50.0,
        10.0 + DRAG_DEADBAND + 1.0,
    )));
    let _ = h.send(Message::Entered(DropTarget::Node(NodeId::Folder(other.id))));
    let _ = h.send(Message::Released);

    assert_eq!(folder_parent(&h, lab.id), Some(other.id));
}

#[test]
fn pointer_jitter_within_the_deadband_leaves_a_press_a_click() {
    use crate::panels::row_cues::paint::pointer_moved;
    let (mut h, lab, _, other, ..) = move_fixture();

    let _ = h.send(Message::Pressed(NodeId::Folder(lab.id)));
    let _ = h.send(Message::DragMoved(Point::new(50.0, 10.0)));
    let _ = h.send(Message::DragMoved(Point::new(53.0, 13.0)));

    let line = h
        .tree
        .rows
        .iter()
        .find(|r| r.node == NodeId::Folder(other.id))
        .expect("row");
    let size = iced::Size::new(300, ROW_HEIGHT as u32);
    let messages = pointer_moved(h.tree.row_view(line), size, Point::new(100.0, 12.0));
    assert!(
        !messages.iter().any(|m| matches!(m, Message::Entered(_))),
        "no row offers a drop yet, got {messages:?}"
    );
    assert!(!h.tree.shows_top_level_drop());
    let _ = h.send(Message::Entered(DropTarget::Node(NodeId::Folder(other.id))));
    let _ = h.send(Message::Released);

    assert_eq!(folder_parent(&h, lab.id), None);
    assert!(h.tree.drag.pressed.is_none());
}

#[test]
fn a_drag_survives_a_refresh_that_keeps_the_rows_and_ends_with_one_that_changes_them() {
    let (mut h, lab, ..) = move_fixture();
    begin_drag(&mut h, NodeId::Folder(lab.id));

    let _ = h.tree.refresh_rows();
    assert!(h.tree.drag.active, "the same rows keep the drag");

    let _ = h.send(Message::ToggleFolder(lab.id));
    assert!(h.tree.drag.pressed.is_none(), "other rows end it");
}

/// Feeds the pointer press the widget tree would get, with the pointer at `at`, to a view
/// built on `cache`; returns the messages it made and the widget state to continue from.
fn press_row(
    h: &Harness,
    cache: Option<iced_runtime::user_interface::Cache>,
    at: iced::Point,
) -> (Vec<Message>, iced_runtime::user_interface::Cache) {
    let mut probe = match cache {
        Some(cache) => Probe::with_cache(h.tree.content(), cache),
        None => Probe::new(h.tree.content()),
    };
    let pressed = iced::Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left));
    let released = iced::Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left));
    let messages = probe.send_at(&[pressed], at);
    let _ = probe.send_at(&[released], at);
    (messages, probe.into_cache())
}

#[test]
fn two_presses_on_a_session_row_through_the_view_connect_it() {
    let a = test_support::root_session("alpha", "10.0.0.1", &[]);
    let mut h = Harness::new(&[], std::slice::from_ref(&a));

    // Find the row by pressing down the list until it answers.
    let mut cache = None;
    let mut at = None;
    for y in (0..400).step_by(2) {
        let point = iced::Point::new(300.0, y as f32);
        let (messages, next) = press_row(&h, cache.take(), point);
        cache = Some(next);
        if messages
            .iter()
            .any(|m| matches!(m, Message::Pressed(node) if *node == node_of(&a)))
        {
            at = Some((point, messages));
            break;
        }
    }
    let (point, first) = at.expect("a row answers a press");

    // What the app does between the clicks: applies the press, draws the view of a pressed
    // row (the pointer is down), then applies the release the window-wide subscription
    // reports and draws the next view.
    for message in first {
        let _ = h.send(message);
    }
    let cache = Probe::with_cache(h.tree.content(), cache.expect("a view was drawn")).into_cache();
    let _ = h.send(Message::Released);
    let (second, _) = press_row(&h, Some(cache), point);

    assert!(
        second
            .iter()
            .any(|m| matches!(m, Message::Activated(node) if *node == node_of(&a))),
        "the second press is a double click: {second:?}"
    );
}

fn remembering_tree(
    config: &Path,
    mode: FolderMode,
    folders: &[Folder],
    sessions: &[Session],
) -> Harness {
    Harness::with_setup(folders, sessions, |tree| {
        tree.folder_mode(config, mode);
    })
}

#[test]
fn the_closed_folders_come_back_closed_in_the_next_run() {
    let (lab, core, a, _) = lab_fixture();
    let config = tempfile::tempdir().expect("tempdir");
    let folders = [lab.clone(), core.clone()];
    let sessions = [a.clone()];
    let mut first = remembering_tree(config.path(), FolderMode::Remember, &folders, &sessions);
    assert_eq!(
        first.names(),
        ["Lab", "  Core", "    alpha"],
        "all open at first"
    );

    let _ = first.send(Message::ToggleFolder(core.id));
    let mut second = remembering_tree(config.path(), FolderMode::Remember, &folders, &sessions);
    assert_eq!(second.names(), ["Lab", "  Core"], "Core stays closed");

    let _ = second.send(Message::CollapseAll);
    let mut third = remembering_tree(config.path(), FolderMode::Remember, &folders, &sessions);
    assert_eq!(third.names(), ["Lab"]);

    let _ = third.send(Message::ExpandAll);
    let fourth = remembering_tree(config.path(), FolderMode::Remember, &folders, &sessions);
    assert_eq!(
        fourth.names(),
        ["Lab", "  Core", "    alpha"],
        "opening is saved too"
    );
}

#[test]
fn a_menu_expand_or_collapse_of_a_subtree_is_saved() {
    let (lab, core, a, _) = lab_fixture();
    let config = tempfile::tempdir().expect("tempdir");
    let folders = [lab.clone(), core];
    let sessions = [a];
    let mut first = remembering_tree(config.path(), FolderMode::Remember, &folders, &sessions);

    let _ = first.send(Message::OpenMenu(NodeId::Folder(lab.id)));
    let _ = first.send(Message::Menu(MenuCommand::CollapseSubtree));

    let next = remembering_tree(config.path(), FolderMode::Remember, &folders, &sessions);
    assert_eq!(next.names(), ["Lab"]);
}

#[test]
fn nothing_is_restored_or_saved_while_folder_state_is_not_remembered() {
    let (lab, core, a, _) = lab_fixture();
    let config = tempfile::tempdir().expect("tempdir");
    let folders = [lab.clone(), core];
    let sessions = [a];
    let mut first = remembering_tree(config.path(), FolderMode::Remember, &folders, &sessions);
    let _ = first.send(Message::ToggleFolder(lab.id));

    let mut off = remembering_tree(config.path(), FolderMode::Expanded, &folders, &sessions);
    assert_eq!(
        off.names(),
        ["Lab", "  Core", "    alpha"],
        "every folder opens"
    );
    let _ = off.send(Message::ExpandAll);
    let _ = off.send(Message::CollapseAll);

    let back = remembering_tree(config.path(), FolderMode::Remember, &folders, &sessions);
    assert_eq!(
        back.names(),
        ["Lab"],
        "the file kept what the first run saved"
    );
}

#[test]
fn turning_remembering_on_saves_the_folders_as_they_are_now() {
    let (lab, core, a, _) = lab_fixture();
    let config = tempfile::tempdir().expect("tempdir");
    let folders = [lab.clone(), core];
    let sessions = [a];
    let mut first = remembering_tree(config.path(), FolderMode::Expanded, &folders, &sessions);
    let _ = first.send(Message::ToggleFolder(lab.id));

    first.tree.set_folder_mode(FolderMode::Remember);

    let next = remembering_tree(config.path(), FolderMode::Remember, &folders, &sessions);
    assert_eq!(next.names(), ["Lab"]);
}

#[test]
fn the_collapsed_mode_closes_every_folder_with_content_on_the_first_load_only() {
    let (lab, core, a, _) = lab_fixture();
    let config = tempfile::tempdir().expect("tempdir");
    let empty = folder("Empty", None);
    let folders = [lab.clone(), core, empty];
    let sessions = [a];

    let mut h = remembering_tree(config.path(), FolderMode::Collapsed, &folders, &sessions);
    assert_eq!(
        h.names(),
        ["Empty", "Lab"],
        "only folders with content close"
    );
    assert!(
        !config.path().join("folder-state.toml").exists(),
        "the mode saves nothing"
    );

    let _ = h.send(Message::ToggleFolder(lab.id));
    let snapshot = h
        .tree
        .repo
        .as_ref()
        .expect("repo")
        .load_all()
        .expect("load");
    let _ = h.send(Message::Loaded(Arc::new(Ok(snapshot))));

    assert_eq!(
        h.names(),
        ["Empty", "Lab", "  Core"],
        "a later load does not close the folders again"
    );
}

#[test]
fn the_expanded_and_collapsed_modes_ignore_and_keep_the_saved_folders() {
    let (lab, core, a, _) = lab_fixture();
    let config = tempfile::tempdir().expect("tempdir");
    let folders = [lab.clone(), core];
    let sessions = [a];
    let mut first = remembering_tree(config.path(), FolderMode::Remember, &folders, &sessions);
    let _ = first.send(Message::ToggleFolder(lab.id));

    let mut expanded = remembering_tree(config.path(), FolderMode::Expanded, &folders, &sessions);
    assert_eq!(expanded.names(), ["Lab", "  Core", "    alpha"]);
    let _ = expanded.send(Message::CollapseAll);
    let mut collapsed = remembering_tree(config.path(), FolderMode::Collapsed, &folders, &sessions);
    assert_eq!(collapsed.names(), ["Lab"]);
    let _ = collapsed.send(Message::ExpandAll);

    let back = remembering_tree(config.path(), FolderMode::Remember, &folders, &sessions);
    assert_eq!(
        back.names(),
        ["Lab"],
        "the file kept what the first run saved"
    );
}

#[test]
fn switching_from_the_collapsed_mode_to_remember_saves_the_folders_as_they_are_now() {
    let (lab, core, a, _) = lab_fixture();
    let config = tempfile::tempdir().expect("tempdir");
    let folders = [lab.clone(), core];
    let sessions = [a];
    let mut first = remembering_tree(config.path(), FolderMode::Remember, &folders, &sessions);
    let _ = first.send(Message::ToggleFolder(lab.id));
    let mut second = remembering_tree(config.path(), FolderMode::Collapsed, &folders, &sessions);
    let _ = second.send(Message::ExpandAll);

    second.tree.set_folder_mode(FolderMode::Remember);

    let next = remembering_tree(config.path(), FolderMode::Remember, &folders, &sessions);
    assert_eq!(next.names(), ["Lab", "  Core", "    alpha"]);
}

#[test]
fn a_deleted_folder_is_dropped_from_the_saved_state() {
    let (lab, core, a, _) = lab_fixture();
    let config = tempfile::tempdir().expect("tempdir");
    let folders = [lab.clone(), core.clone()];
    let sessions = [a];
    let mut first = remembering_tree(config.path(), FolderMode::Remember, &folders, &sessions);
    let _ = first.send(Message::ToggleFolder(core.id));
    let _ = first.send(Message::ToggleFolder(lab.id));
    assert_eq!(
        folder_state::FolderStore::open(config.path())
            .expect("open")
            .load()
            .len(),
        2
    );

    first.tree.apply_changes([Change::FolderRemoved(core.id)]);
    let _ = first.tree.refresh_rows();

    let saved = folder_state::FolderStore::open(config.path())
        .expect("open")
        .load();
    assert_eq!(saved, HashSet::from([lab.id]));
}

#[test]
fn edit_and_new_session_are_requests_not_edits() {
    let (lab, core, a, _) = lab_fixture();
    let mut h = Harness::new(&[lab.clone(), core.clone()], std::slice::from_ref(&a));

    let _ = h.send(Message::OpenMenu(node_of(&a)));
    assert_eq!(
        h.send(Message::Menu(MenuCommand::Edit)),
        vec![Action::Edit(a.id)]
    );

    assert_eq!(
        h.send(Message::NewSession),
        vec![Action::NewSession {
            folder: Some(core.id)
        }],
        "the selected session's folder is preselected"
    );

    let _ = h.send(Message::OpenMenu(NodeId::Folder(lab.id)));
    assert_eq!(
        h.send(Message::Menu(MenuCommand::NewSession)),
        vec![Action::NewSession {
            folder: Some(lab.id)
        }]
    );
    assert_eq!(
        h.stored().sessions.len(),
        1,
        "the panel saved nothing itself"
    );
}

#[test]
fn the_connect_bar_searches_the_loaded_sessions_also_while_the_panel_is_hidden() {
    let (lab, core, a, _) = lab_fixture();
    assert!(
        SessionTree::new().connect_matches("alpha", 20).is_empty(),
        "nothing is loaded"
    );
    let mut h = Harness::new(&[lab, core], std::slice::from_ref(&a));
    let _ = PanelHost::<crate::app::Message>::visibility_changed(&mut h.tree, false);

    let found = h.tree.connect_matches(" ALP ", 20);

    assert_eq!(found.iter().map(|info| info.id).collect::<Vec<_>>(), [a.id]);
    assert!(h.tree.connect_matches("alpha", 0).is_empty(), "the limit");
}

#[test]
fn collapse_and_expand_all_change_the_rows() {
    let (lab, core, a, b) = lab_fixture();
    let mut h = Harness::new(&[lab, core], &[a, b]);

    let _ = h.send(Message::CollapseAll);
    assert_eq!(h.names(), ["Lab"]);

    let _ = h.send(Message::ExpandAll);
    assert_eq!(h.names().len(), 4);
}

#[test]
fn a_shorter_list_pulls_the_scroll_position_back() {
    let (lab, core, a, b) = lab_fixture();
    let mut h = Harness::new(&[lab, core], &[a, b]);
    let _ = h.send(Message::Scrolled {
        offset_y: 5000.0,
        viewport_height: 100.0,
    });

    let _ = h.send(Message::SearchChanged("alpha".into()));

    assert!(h.tree.scroll.offset_y <= 3.0 * ROW_HEIGHT);
}

#[test]
fn every_state_of_the_panel_builds_a_view() {
    let (lab, core, a, b) = lab_fixture();
    let mut h = Harness::new(&[lab.clone(), core], &[a.clone(), b]);
    drop(h.tree.content());

    let _ = h.send(Message::SearchChanged("alpha".into()));
    drop(h.tree.content());
    let _ = h.send(Message::SearchChanged("no-such-thing".into()));
    drop(h.tree.content());
    let _ = h.send(Message::SearchCleared);

    let _ = h.send(Message::OpenMenu(node_of(&a)));
    drop(h.tree.content());
    let _ = h.send(Message::Menu(MenuCommand::Rename));
    drop(h.tree.content());
    let _ = h.send(Message::RenameCancel);

    let _ = h.send(Message::OpenMenu(NodeId::Folder(lab.id)));
    let _ = h.send(Message::Menu(MenuCommand::Delete));
    drop(h.tree.content());
    let _ = h.send(Message::DeleteCancel);

    let _ = h.send(Message::Pressed(NodeId::Folder(lab.id)));
    drop(h.tree.content());
    drag_pointer(&mut h);
    drop(h.tree.content());
    let _ = h.send(Message::Entered(DropTarget::TopLevel));
    drop(h.tree.content());
    let _ = h.send(Message::Released);

    h.tree.notice = Some("notice".into());
    drop(h.tree.content());

    for state in [
        LoadState::NotOpened,
        LoadState::Loading,
        LoadState::Failed("x".into()),
        LoadState::Ready {
            skipped: 2,
            newer: 1,
        },
    ] {
        h.tree.load = state;
        drop(h.tree.content());
    }
}

#[test]
fn a_history_row_connects_on_a_double_click_and_its_menu_removes_or_clears() {
    let (lab, core, a, b) = lab_fixture();
    let mut h = Harness::new(&[lab, core], &[a.clone(), b.clone()]);
    h.tree.record_connect(a.id);
    h.tree.record_connect(b.id);
    assert_eq!(h.tree.history_entries(), [b.id, a.id]);
    drop(h.tree.content());

    assert_eq!(
        h.send(Message::HistoryActivated(a.id)),
        [Action::Connect(a.id)]
    );

    let _ = h.send(Message::OpenHistoryMenu(a.id, Point::ORIGIN));
    assert_eq!(h.tree.menu, Some(MenuTarget::History(a.id)));
    assert!(
        h.tree.keeps_open(),
        "an auto-hidden list stays open under it"
    );
    drop(h.tree.content());
    let _ = h.send(Message::HistoryRemove(a.id));
    assert_eq!(h.tree.menu, None);
    assert_eq!(h.tree.history_entries(), [b.id]);

    let _ = h.send(Message::OpenHistoryMenu(b.id, Point::ORIGIN));
    let _ = h.send(Message::Cancel);
    assert_eq!(h.tree.menu, None, "Escape closes it");
    let _ = h.send(Message::HistoryClear);
    assert!(h.tree.history_entries().is_empty());
    drop(h.tree.content());
}

#[test]
fn a_deleted_session_leaves_the_history_and_an_unknown_one_never_enters_it() {
    let (lab, core, a, b) = lab_fixture();
    let config = tempfile::tempdir().expect("tempdir");
    let mut h = Harness::with_setup(&[lab, core], &[a.clone(), b.clone()], |tree| {
        tree.open_history(config.path(), false);
    });
    h.tree.record_connect(a.id);
    h.tree.record_connect(b.id);
    h.tree.record_connect(SessionId::random());
    assert_eq!(h.tree.history_entries(), [b.id, a.id]);

    let _ = h.send(Message::OpenHistoryMenu(a.id, Point::ORIGIN));
    h.tree.apply_changes([Change::SessionRemoved(a.id)]);
    let _ = h.tree.refresh_rows();

    assert_eq!(h.tree.history_entries(), [b.id]);
    assert_eq!(h.tree.menu, None, "the menu of a removed row closes");
    let mut reopened = SessionHistory::new(20);
    reopened.open(config.path(), false);
    assert_eq!(reopened.entries(), [b.id], "pruned on disk too");
}

#[test]
fn the_divider_keeps_both_parts_two_rows_high_and_a_hidden_history_gives_the_tree_all() {
    let mut tree = SessionTree::new();
    let state = tree.history_split_state().expect("shown by default");
    assert!(
        (state.clamp(1000.0) - 0.75).abs() < 1e-6,
        "a quarter for the history"
    );
    let (tree_part, history_part) = state.lengths(100.0);
    assert!(tree_part >= SPLIT_MIN_HEIGHT && history_part >= SPLIT_MIN_HEIGHT);

    let _ = tree.update(Message::HistoryResized(SplitChange {
        fraction: 0.999,
        finished: false,
    }));
    assert_eq!(tree.history_split(), 0.05, "kept in the saved bounds");
    let state = tree.history_split_state().expect("shown");
    let (_, history_part) = state.lengths(400.0);
    assert_eq!(history_part, SPLIT_MIN_HEIGHT, "the history keeps two rows");
    let _ = tree.update(Message::HistoryResized(SplitChange {
        fraction: 0.6,
        finished: true,
    }));
    assert!((tree.history_split() - 0.4).abs() < 1e-6);

    let _ = tree.set_history_shown(false);
    assert!(
        tree.history_split_state().is_none(),
        "no divider, no history"
    );
    drop(tree.content());
    let _ = tree.set_history_shown(true);
    assert!(tree.history_split_state().is_some());
    assert!(
        (tree.history_split() - 0.4).abs() < 1e-6,
        "the share is kept"
    );
}

#[test]
fn a_loading_failure_is_shown_instead_of_an_empty_tree() {
    let mut tree = SessionTree::new();

    let _ = tree.update(Message::Loaded(Arc::new(Err("disk on fire".into()))));

    assert!(matches!(&tree.load, LoadState::Failed(reason) if reason == "disk on fire"));
}

#[test]
fn unreadable_files_are_counted_not_fatal() {
    let (lab, core, a, _) = lab_fixture();
    let h = Harness::new(&[lab, core], std::slice::from_ref(&a));
    std::fs::write(
        h.dir
            .path()
            .join("sessions")
            .join(format!("{}.toml", SessionId::random().0)),
        "garbage = [",
    )
    .expect("write");
    let mut tree = SessionTree::new();
    tree.attach(h.dir.path(), Duration::from_millis(20))
        .expect("attach");
    let snapshot = tree.repo.as_ref().expect("repo").load_all().expect("load");

    let _ = tree.update(Message::Loaded(Arc::new(Ok(snapshot))));

    assert!(matches!(
        tree.load,
        LoadState::Ready {
            skipped: 1,
            newer: 0
        }
    ));
    assert_eq!(tree.rows.len(), 3);
}

#[test]
fn the_session_list_counts_files_from_a_newer_version_apart() {
    let (lab, core, a, _) = lab_fixture();
    let h = Harness::new(&[lab, core], std::slice::from_ref(&a));
    let sessions = h.dir.path().join("sessions");
    for text in ["garbage = [", "schema_version = 99\n"] {
        let name = format!("{}.toml", SessionId::random().0);
        std::fs::write(sessions.join(name), text).expect("write");
    }
    let mut tree = SessionTree::new();
    tree.attach(h.dir.path(), Duration::from_millis(20))
        .expect("attach");
    let snapshot = tree.repo.as_ref().expect("repo").load_all().expect("load");

    let _ = tree.update(Message::Loaded(Arc::new(Ok(snapshot))));

    assert!(matches!(
        tree.load,
        LoadState::Ready {
            skipped: 1,
            newer: 1
        }
    ));
    assert_eq!(
        strings::newer_items(1),
        "1 file was written by a newer version of Transitus and is not shown. Update Transitus \
         to use it"
    );
}

#[test]
fn the_panel_registers_in_the_left_slot_and_reads_its_text_from_the_catalog() {
    let mut panels = Panels::<crate::app::Message>::default();

    panels
        .register(SessionTree::new(), Slot::Left)
        .expect("register left");

    let tree = panels
        .host::<SessionTree>(&SessionTree::panel_id())
        .expect("registered");
    assert_eq!(
        PanelHost::<crate::app::Message>::title(tree),
        strings::SESSION_TREE_TITLE
    );
    assert_eq!(
        PanelHost::<crate::app::Message>::icon(tree),
        strings::SESSION_TREE_ICON
    );
    assert!(!PanelHost::<crate::app::Message>::slots(tree).contains(&Slot::Bottom));
    assert_eq!(
        panels.dock().slot_of(&SessionTree::panel_id()),
        Some(Slot::Left)
    );
}

#[test]
fn one_time_connect_is_offered_on_a_session_and_asks_the_app_to_choose() {
    let (lab, core, a, _) = lab_fixture();
    let mut h = Harness::new(&[lab.clone(), core], std::slice::from_ref(&a));
    let offered = |node| {
        MenuCommand::flatten(MenuCommand::for_node(node)).any(|c| c == MenuCommand::OneTimeConnect)
    };
    assert!(offered(node_of(&a)));
    assert!(
        !offered(NodeId::Folder(lab.id)),
        "a folder has nothing to connect"
    );
    assert_eq!(
        strings::menu_label(MenuCommand::OneTimeConnect),
        "One-time connect with..."
    );

    let _ = h.send(Message::OpenMenu(node_of(&a)));
    let actions = h.send(Message::Menu(MenuCommand::OneTimeConnect));

    assert_eq!(actions, vec![Action::ChooseOneTimeConnect(a.id)]);
    assert!(h.tree.menu.is_none());
}

#[test]
fn menu_labels_are_present_and_distinct() {
    let all = [
        MenuCommand::Connect,
        MenuCommand::OneTimeConnect,
        MenuCommand::Edit,
        MenuCommand::NewFolder,
        MenuCommand::NewSession,
        MenuCommand::Copy,
        MenuCommand::Paste,
        MenuCommand::MoveToFolder,
        MenuCommand::MoveUp,
        MenuCommand::MoveDown,
        MenuCommand::ExpandSubtree,
        MenuCommand::CollapseSubtree,
        MenuCommand::Duplicate,
        MenuCommand::Rename,
        MenuCommand::Delete,
        MenuCommand::PanelNewFolder,
        MenuCommand::PanelNewSession,
        MenuCommand::PanelExpandAll,
        MenuCommand::PanelCollapseAll,
        MenuCommand::ConnectSelected,
        MenuCommand::BulkPropertiesFolder,
        MenuCommand::ConnectFolder,
        MenuCommand::BulkProperties,
        MenuCommand::DeleteSelected,
    ];
    let labels: HashSet<&str> = all.iter().map(|c| strings::menu_label(*c)).collect();
    assert_eq!(labels.len(), all.len());
    assert!(labels.iter().all(|l| !l.trim().is_empty()));
    for node in [
        NodeId::Folder(FolderId::random()),
        NodeId::Session(SessionId::random()),
    ] {
        assert!(
            MenuCommand::flatten(MenuCommand::for_node(node)).any(|c| c == MenuCommand::Delete)
        );
        assert!(
            MenuCommand::flatten(MenuCommand::for_node(node)).any(|c| c == MenuCommand::Rename)
        );
    }
}

#[test]
fn a_debug_print_of_a_load_does_not_list_names() {
    let (lab, core, a, _) = lab_fixture();
    let snapshot = Snapshot {
        folders: vec![lab],
        sessions: vec![a],
        skipped: 0,
        newer: 0,
    };

    let printed = format!("{:?}", Message::Loaded(Arc::new(Ok(snapshot))));

    assert!(
        !printed.contains("alpha") && !printed.contains("10.0.0.1"),
        "{printed}"
    );
    let _ = core;
}

use crate::panels::focus_probe::{Probe, named};
use crate::widgets::annotated::probe::collect;
use crate::widgets::context_menu::MenuNode;
use crate::widgets::named_button::ControlName;

const SPAN: Span = Span {
    offset_y: 0.0,
    height: 1000.0,
};

fn key(h: &mut Harness, key: TreeKey) -> Outcome {
    h.tree.update(Message::Key(key, SPAN))
}

fn step(h: &mut Harness, step: Step, reach: Reach) {
    let _ = key(h, TreeKey::Move(step, reach));
}

fn down(h: &mut Harness) {
    step(h, Step::Down, Reach::Select);
}

/// The current row's name, or `None`.
fn current(h: &Harness) -> Option<String> {
    h.tree
        .current_node()
        .and_then(|node| h.tree.model.name_of(node).map(str::to_owned))
}

fn selected(h: &Harness) -> Vec<String> {
    h.tree
        .selection
        .ordered(&h.tree.rows)
        .into_iter()
        .filter_map(|node| h.tree.model.name_of(node).map(str::to_owned))
        .collect()
}

/// Runs `task` against the panel's view and says which control then has focus.
fn focus_after(h: &Harness, task: Task<Message>) -> Option<String> {
    let mut probe = Probe::new(h.tree.content());
    assert!(probe.apply(task) > 0, "the task is a focus operation");
    probe.focused()
}

/// Lab > Core > alpha, bravo; and a top-level Other. Rows: Lab, Core, alpha, bravo, Other.
fn move_fixture() -> (Harness, Folder, Folder, Folder, Session, Session) {
    let (lab, core, a, b) = lab_fixture();
    let other = folder("Other", None);
    let h = Harness::new(
        &[lab.clone(), core.clone(), other.clone()],
        &[a.clone(), b.clone()],
    );
    (h, lab, core, other, a, b)
}

#[test]
fn the_arrow_keys_walk_the_rows_and_stop_at_the_ends() {
    let (mut h, ..) = move_fixture();
    assert_eq!(current(&h), None, "nothing is current before the first key");

    let mut seen = Vec::new();
    for _ in 0..5 {
        down(&mut h);
        seen.push(current(&h).expect("a current row"));
    }
    assert_eq!(seen, ["Lab", "Core", "alpha", "bravo", "Other"]);
    down(&mut h);
    assert_eq!(current(&h).as_deref(), Some("Other"), "no wrap at the end");
    assert_eq!(
        selected(&h),
        ["Other"],
        "a plain arrow selects only the row"
    );

    step(&mut h, Step::Up, Reach::Select);
    assert_eq!(current(&h).as_deref(), Some("bravo"));
    step(&mut h, Step::First, Reach::Select);
    assert_eq!(current(&h).as_deref(), Some("Lab"));
    step(&mut h, Step::Up, Reach::Select);
    assert_eq!(current(&h).as_deref(), Some("Lab"), "no wrap at the start");
    step(&mut h, Step::Last, Reach::Select);
    assert_eq!(current(&h).as_deref(), Some("Other"));
}

#[test]
fn up_with_no_current_row_starts_at_the_bottom() {
    let (mut h, ..) = move_fixture();

    step(&mut h, Step::Up, Reach::Select);

    assert_eq!(current(&h).as_deref(), Some("Other"));
}

#[test]
fn the_keyboard_continues_from_a_clicked_row() {
    let (mut h, _, core, _, a, _) = move_fixture();
    let _ = h.send(Message::Pressed(NodeId::Folder(core.id)));
    assert_eq!(current(&h).as_deref(), Some("Core"), "a click is current");

    down(&mut h);
    assert_eq!(current(&h).as_deref(), Some("alpha"));
    assert_eq!(selected(&h), ["alpha"]);
    let _ = h.send(Message::Pressed(node_of(&a)));
    down(&mut h);
    assert_eq!(current(&h).as_deref(), Some("bravo"));
}

#[test]
fn ctrl_arrows_move_the_current_row_but_leave_the_selection() {
    let (mut h, _, _, _, a, _) = move_fixture();
    let _ = h.send(Message::Pressed(node_of(&a)));

    step(&mut h, Step::Down, Reach::Focus);
    step(&mut h, Step::Down, Reach::Focus);

    assert_eq!(current(&h).as_deref(), Some("Other"));
    assert_eq!(selected(&h), ["alpha"], "the selection stayed");
}

#[test]
fn shift_arrows_extend_the_selection_from_the_anchor() {
    let (mut h, ..) = move_fixture();
    down(&mut h);
    down(&mut h);
    assert_eq!(selected(&h), ["Core"]);

    step(&mut h, Step::Down, Reach::Extend);
    step(&mut h, Step::Down, Reach::Extend);
    assert_eq!(selected(&h), ["Core", "alpha", "bravo"]);
    step(&mut h, Step::Up, Reach::Extend);
    assert_eq!(selected(&h), ["Core", "alpha"], "Shift+Up shrinks it again");
    step(&mut h, Step::Last, Reach::Extend);
    assert_eq!(selected(&h), ["Core", "alpha", "bravo", "Other"]);
    step(&mut h, Step::First, Reach::Extend);
    assert_eq!(selected(&h), ["Lab", "Core"], "the anchor stays at Core");
}

#[test]
fn a_shift_range_can_start_at_a_row_reached_without_selecting() {
    let (mut h, ..) = move_fixture();
    step(&mut h, Step::Down, Reach::Focus);
    assert_eq!(current(&h).as_deref(), Some("Lab"));
    assert!(selected(&h).is_empty());

    step(&mut h, Step::Down, Reach::Extend);

    assert_eq!(selected(&h), ["Lab", "Core"], "the range starts at the row");
}

#[test]
fn space_toggles_the_current_row_in_the_selection() {
    let (mut h, ..) = move_fixture();
    down(&mut h);
    down(&mut h);
    down(&mut h);
    assert_eq!(selected(&h), ["alpha"]);

    step(&mut h, Step::Down, Reach::Focus);
    let _ = key(&mut h, TreeKey::ToggleSelect);
    assert_eq!(selected(&h), ["alpha", "bravo"]);
    let _ = key(&mut h, TreeKey::ToggleSelect);
    assert_eq!(selected(&h), ["alpha"], "a second Space deselects");
}

#[test]
fn right_expands_then_steps_in_and_left_collapses_then_steps_out() {
    let (mut h, ..) = move_fixture();
    down(&mut h);
    assert_eq!(current(&h).as_deref(), Some("Lab"));

    let _ = key(&mut h, TreeKey::Expand);
    assert_eq!(
        current(&h).as_deref(),
        Some("Core"),
        "an open folder: step in"
    );
    let _ = key(&mut h, TreeKey::Expand);
    assert_eq!(current(&h).as_deref(), Some("alpha"));
    let _ = key(&mut h, TreeKey::Expand);
    assert_eq!(current(&h).as_deref(), Some("alpha"), "a session: nothing");

    let _ = key(&mut h, TreeKey::Collapse);
    assert_eq!(current(&h).as_deref(), Some("Core"), "a session: step out");
    let _ = key(&mut h, TreeKey::Collapse);
    assert_eq!(
        h.names(),
        ["Lab", "  Core", "Other"],
        "an open folder: collapse"
    );
    assert_eq!(current(&h).as_deref(), Some("Core"));
    let _ = key(&mut h, TreeKey::Collapse);
    assert_eq!(
        current(&h).as_deref(),
        Some("Lab"),
        "a closed folder: step out"
    );
    let _ = key(&mut h, TreeKey::Collapse);
    assert_eq!(h.names(), ["Lab", "Other"]);
    let _ = key(&mut h, TreeKey::Collapse);
    assert_eq!(current(&h).as_deref(), Some("Lab"), "top level: nothing");

    let _ = key(&mut h, TreeKey::Expand);
    assert_eq!(
        h.names(),
        ["Lab", "  Core", "Other"],
        "a closed folder opens"
    );
    assert_eq!(current(&h).as_deref(), Some("Lab"), "and stays current");
}

#[test]
fn enter_connects_a_session_and_toggles_a_folder() {
    let (mut h, lab, _, _, a, _) = move_fixture();
    let _ = h.send(Message::Pressed(node_of(&a)));

    let outcome = key(&mut h, TreeKey::Open);
    assert_eq!(outcome.actions, vec![Action::Connect(a.id)]);

    let _ = h.send(Message::Pressed(NodeId::Folder(lab.id)));
    let outcome = key(&mut h, TreeKey::Open);
    assert!(outcome.actions.is_empty(), "a folder is not connected");
    assert_eq!(h.names(), ["Lab", "Other"], "it collapsed instead");
    let _ = key(&mut h, TreeKey::Open);
    assert_eq!(h.names().len(), 5, "and opens again");
}

#[test]
fn enter_connects_the_whole_selection_when_the_current_row_is_in_it() {
    let (mut h, _, _, _, a, b) = move_fixture();
    let _ = h.send(Message::Pressed(node_of(&a)));
    step(&mut h, Step::Down, Reach::Extend);

    let outcome = key(&mut h, TreeKey::Open);

    assert_eq!(
        outcome.actions,
        vec![Action::Connect(a.id), Action::Connect(b.id)]
    );
}

#[test]
fn enter_on_a_row_outside_the_selection_connects_only_that_row() {
    let (mut h, _, _, _, a, b) = move_fixture();
    let _ = h.send(Message::Pressed(node_of(&a)));
    step(&mut h, Step::Down, Reach::Focus);
    assert_eq!(current(&h).as_deref(), Some("bravo"));

    let outcome = key(&mut h, TreeKey::Open);

    assert_eq!(outcome.actions, vec![Action::Connect(b.id)]);
}

#[test]
fn no_key_but_enter_connects_anything() {
    let (mut h, _, _, _, a, _) = move_fixture();
    let _ = h.send(Message::Pressed(node_of(&a)));
    let all = [
        TreeKey::Move(Step::Down, Reach::Select),
        TreeKey::Move(Step::Up, Reach::Extend),
        TreeKey::Move(Step::Last, Reach::Focus),
        TreeKey::Collapse,
        TreeKey::Expand,
        TreeKey::ToggleSelect,
        TreeKey::Rename,
        TreeKey::Delete,
        TreeKey::Menu,
        TreeKey::Cut,
        TreeKey::Paste,
        TreeKey::PasteTopLevel,
    ];
    for k in all {
        assert!(key(&mut h, k).actions.is_empty(), "{k:?} requests nothing");
    }
    assert!(h.tree.update(Message::Cancel).actions.is_empty());
}

#[test]
fn keys_do_nothing_on_an_empty_tree_or_before_the_load() {
    let mut h = Harness::new(&[], &[]);
    for k in [
        TreeKey::Move(Step::Down, Reach::Select),
        TreeKey::Move(Step::Up, Reach::Extend),
        TreeKey::Open,
        TreeKey::Delete,
        TreeKey::Rename,
        TreeKey::Menu,
        TreeKey::Cut,
        TreeKey::Paste,
    ] {
        assert!(key(&mut h, k).actions.is_empty(), "{k:?}");
    }
    assert!(h.tree.delete.is_none() && h.tree.menu.is_none() && h.tree.rename.is_none());
    let mut fresh = SessionTree::new();
    let _ = fresh.update(Message::Key(TreeKey::Open, SPAN));
}

#[test]
fn f2_renames_the_current_row_and_focus_returns_to_the_list() {
    let (mut h, _, _, _, a, _) = move_fixture();
    let _ = h.send(Message::Pressed(node_of(&a)));

    let outcome = key(&mut h, TreeKey::Rename);
    assert_eq!(
        h.tree.rename.as_ref().map(|r| (r.node, r.buffer.as_str())),
        Some((node_of(&a), "alpha"))
    );
    assert_eq!(
        focus_after(&h, outcome.task),
        Some(named(RENAME_ID)),
        "typing goes into the name field"
    );

    let _ = h.send(Message::RenameChanged("renamed".into()));
    let outcome = h.tree.update(Message::RenameSubmit);
    assert!(
        h.stored().sessions.iter().any(|s| s.name == "renamed"),
        "saved"
    );
    assert_eq!(focus_after(&h, outcome.task), Some(named(TREE_ID)));
}

#[test]
fn a_refused_name_keeps_focus_in_the_field() {
    let (mut h, _, _, _, a, _) = move_fixture();
    let _ = h.send(Message::Pressed(node_of(&a)));
    let _ = key(&mut h, TreeKey::Rename);
    let _ = h.send(Message::RenameChanged("  ".into()));

    let outcome = h.tree.update(Message::RenameSubmit);

    assert!(h.tree.rename.is_some(), "still open");
    let mut probe = Probe::new(h.tree.content());
    assert_eq!(probe.apply(outcome.task), 0, "no focus is stolen back");
}

#[test]
fn tree_keys_are_ignored_while_a_name_is_being_typed() {
    let (mut h, _, _, _, a, _) = move_fixture();
    let _ = h.send(Message::Pressed(node_of(&a)));
    let _ = key(&mut h, TreeKey::Rename);

    let _ = key(&mut h, TreeKey::Delete);
    let _ = key(&mut h, TreeKey::Move(Step::Down, Reach::Select));

    assert!(h.tree.delete.is_none());
    assert_eq!(current(&h).as_deref(), Some("alpha"));
}

#[test]
fn escape_cancels_a_rename_and_returns_focus_to_the_list() {
    let (mut h, _, _, _, a, _) = move_fixture();
    let _ = h.send(Message::Pressed(node_of(&a)));
    let _ = key(&mut h, TreeKey::Rename);

    let outcome = h.tree.update(Message::Cancel);

    assert!(h.tree.rename.is_none());
    assert_eq!(focus_after(&h, outcome.task), Some(named(TREE_ID)));
    assert_eq!(h.stored().sessions.len(), 2);
}

#[test]
fn delete_asks_first_focuses_cancel_and_deletes_only_on_confirmation() {
    use crate::dialogs::keys::harness::Ui;

    let (mut h, _, _, _, a, b) = move_fixture();
    let _ = h.send(Message::Pressed(node_of(&a)));
    step(&mut h, Step::Down, Reach::Extend);

    let controls_before = Probe::new(h.tree.content()).focusable_count();
    let outcome = key(&mut h, TreeKey::Delete);

    assert_eq!(
        h.tree.delete.as_ref().map(|d| d.nodes.clone()),
        Some(vec![node_of(&a), node_of(&b)]),
        "the whole selection is asked about"
    );
    assert_eq!(h.stored().sessions.len(), 2, "nothing is deleted yet");
    assert_eq!(
        Probe::new(h.tree.content()).focusable_count(),
        controls_before,
        "the question is not drawn inside the panel"
    );
    let panel_popup = PanelHost::popup(&h.tree);
    assert!(
        panel_popup.is_some(),
        "the panel hands the popup to the app"
    );
    drop(panel_popup);

    let mut probe = Probe::new(h.tree.delete_popup().expect("asking").view());
    assert!(
        probe.apply(outcome.task) > 0,
        "the task is a focus operation"
    );
    assert_eq!(
        probe.focused(),
        Some(named(popup::focus_id(DELETE_POPUP))),
        "focus lands on Cancel, so Enter cannot delete"
    );
    let mut ui = Ui::new(h.tree.delete_popup().expect("asking").view());
    ui.focus(popup::focus_id(DELETE_POPUP));
    assert_eq!(
        format!("{:?}", ui.tap(iced::keyboard::key::Named::Enter)),
        "[DeleteCancel]"
    );
    assert_eq!(h.stored().sessions.len(), 2, "Enter did not delete");
    drop((probe, ui));

    let outcome = h.tree.update(Message::DeleteConfirm);
    assert!(h.stored().sessions.is_empty(), "confirmed");
    assert_eq!(focus_after(&h, outcome.task), Some(named(TREE_ID)));
}

#[test]
fn escape_in_the_delete_prompt_keeps_everything() {
    let (mut h, _, _, _, a, _) = move_fixture();
    let _ = h.send(Message::Pressed(node_of(&a)));
    let _ = key(&mut h, TreeKey::Delete);

    let outcome = h.tree.update(Message::Cancel);

    assert!(h.tree.delete.is_none());
    assert_eq!(h.stored().sessions.len(), 2);
    assert_eq!(focus_after(&h, outcome.task), Some(named(TREE_ID)));
}

#[test]
fn deleting_from_the_keyboard_leaves_the_current_row_where_it_was() {
    let (mut h, _, _, _, a, _) = move_fixture();
    let _ = h.send(Message::Pressed(node_of(&a)));
    let _ = key(&mut h, TreeKey::Delete);
    let _ = h.send(Message::DeleteConfirm);

    assert_eq!(h.names(), ["Lab", "  Core", "    bravo", "Other"]);
    assert_eq!(
        current(&h).as_deref(),
        Some("bravo"),
        "the row that took its place"
    );
}

/// What the menu in the panel's view reports: the menu itself, then its items.
fn menu_nodes(h: &Harness) -> Vec<MenuNode> {
    collect::<MenuNode, Message>(h.tree.content())
}

fn menu_labels(h: &Harness) -> Vec<String> {
    menu_nodes(h)
        .into_iter()
        .filter_map(|node| match node {
            MenuNode::Item { label, .. } => Some(label),
            MenuNode::Menu { .. } => None,
        })
        .collect()
}

fn shown(messages: &[Message]) -> Vec<String> {
    messages.iter().map(|m| format!("{m:?}")).collect()
}

/// Whether the task runs a widget operation.
fn runs_operation(h: &Harness, task: Task<Message>) -> bool {
    Probe::new(h.tree.content()).apply(task) > 0
}

#[test]
fn the_menu_key_opens_the_menu_and_leaves_focus_on_the_list() {
    let (mut h, _, _, _, a, _) = move_fixture();
    let _ = h.send(Message::Pressed(node_of(&a)));
    assert!(menu_nodes(&h).is_empty(), "no menu until asked");

    let outcome = key(&mut h, TreeKey::Menu);

    assert_eq!(h.tree.row_menu(), Some(node_of(&a)));
    assert!(
        !runs_operation(&h, outcome.task),
        "no widget takes focus from the list"
    );
    assert_eq!(menu_labels(&h), SESSION_MENU);
    assert!(matches!(menu_nodes(&h)[0], MenuNode::Menu { .. }));
    assert_eq!(
        h.send(Message::Menu(MenuCommand::Connect)),
        vec![Action::Connect(a.id)]
    );
}

const SESSION_MENU: [&str; 10] = [
    "Connect",
    "One-time connect with...",
    "Rename",
    "Properties...",
    "Copy",
    "Duplicate",
    "Move up",
    "Move down",
    "Move to folder...",
    "Delete...",
];

/// One character per entry: `i` for an item, `s` for a submenu, `-` for a separator.
fn entry_shape<M>(entries: &[MenuEntry<M>]) -> String {
    entries
        .iter()
        .map(|entry| match entry {
            MenuEntry::Item(_) => 'i',
            MenuEntry::Submenu(_) => 's',
            MenuEntry::Separator => '-',
        })
        .collect()
}

#[test]
fn the_session_menu_has_a_separator_between_its_three_groups_only() {
    let (h, _, _, _, a, _) = move_fixture();
    let node = node_of(&a);

    let entries = h.tree.menu_entries(MenuCommand::for_node(node), Some(node));

    assert_eq!(entry_shape(&entries), "iiii-iiiii-i");
}

#[test]
fn the_folder_menu_has_a_separator_between_its_three_groups_only() {
    let (h, lab, ..) = move_fixture();
    let folder = NodeId::Folder(lab.id);

    let entries = h
        .tree
        .menu_entries(MenuCommand::for_node(folder), Some(folder));

    assert_eq!(entry_shape(&entries), "iiiii-iiiiiii-i");
    assert!(
        !MenuCommand::flatten(MenuCommand::for_node(folder))
            .any(|command| command == MenuCommand::Duplicate)
    );
}

#[test]
fn the_panel_menu_has_no_separator() {
    let (h, ..) = move_fixture();

    let entries = h.tree.menu_entries(MenuCommand::for_panel(), None);

    assert_eq!(entry_shape(&entries), "i".repeat(PANEL_MENU.len()));
}

#[test]
fn separators_are_never_leading_trailing_or_doubled() {
    let group = |count: usize| -> Vec<MenuEntry<()>> {
        (0..count).map(|_| MenuItem::new("x", ()).into()).collect()
    };

    let entries = MenuCommand::separated([group(0), group(2), group(0), group(1), group(0)]);

    assert_eq!(entry_shape(&entries), "ii-i");
    assert!(MenuCommand::separated([group(0), group(0)]).is_empty());
}

const SELECTION_MENU: [&str; 4] = [
    "Connect to selected",
    "Bulk properties...",
    "Move to folder...",
    "Delete selected...",
];

/// Clicks the first node, then Ctrl+clicks the others: they are the selection.
fn ctrl_select(h: &mut Harness, nodes: &[NodeId]) {
    let _ = h.send(Message::Pressed(nodes[0]));
    let _ = h.send(Message::ModifiersChanged(Modifiers::COMMAND));
    for node in &nodes[1..] {
        let _ = h.send(Message::Pressed(*node));
    }
    let _ = h.send(Message::ModifiersChanged(Modifiers::default()));
}

#[test]
fn a_right_click_inside_a_ctrl_selection_opens_the_grouped_selection_menu() {
    let (mut h, _, _, _, a, b) = move_fixture();
    ctrl_select(&mut h, &[node_of(&a), node_of(&b)]);

    let _ = h.send(Message::OpenMenuAt(node_of(&a), Point::new(4.0, 4.0)));

    assert_eq!(menu_labels(&h), SELECTION_MENU);
    let entries = h
        .tree
        .menu_entries(MenuCommand::for_selection(), Some(node_of(&a)));
    assert_eq!(entry_shape(&entries), "ii-i-i");
    assert_eq!(selected(&h), ["alpha", "bravo"], "the selection is kept");
}

#[test]
fn a_right_click_inside_a_shift_selection_opens_the_grouped_selection_menu() {
    let (mut h, lab, _, other, ..) = move_fixture();
    let _ = h.send(Message::Pressed(NodeId::Folder(lab.id)));
    let _ = h.send(Message::ModifiersChanged(Modifiers::SHIFT));
    let _ = h.send(Message::Pressed(NodeId::Folder(other.id)));
    let _ = h.send(Message::ModifiersChanged(Modifiers::default()));
    assert_eq!(h.tree.selection.len(), 5);

    let _ = h.send(Message::OpenMenuAt(
        NodeId::Folder(lab.id),
        Point::new(4.0, 4.0),
    ));

    assert_eq!(menu_labels(&h), SELECTION_MENU);
}

#[test]
fn a_single_row_selection_gets_the_normal_menu() {
    let (mut h, _, _, _, a, _) = move_fixture();
    let _ = h.send(Message::Pressed(node_of(&a)));

    let _ = h.send(Message::OpenMenu(node_of(&a)));

    assert_eq!(menu_labels(&h), SESSION_MENU);
}

#[test]
fn a_right_click_outside_the_selection_selects_only_that_row_and_shows_the_normal_menu() {
    let (mut h, _, _, other, a, b) = move_fixture();
    ctrl_select(&mut h, &[node_of(&a), node_of(&b)]);

    let _ = h.send(Message::OpenMenuAt(
        NodeId::Folder(other.id),
        Point::new(4.0, 4.0),
    ));

    assert_eq!(selected(&h), ["Other"]);
    assert_eq!(menu_labels(&h), FOLDER_MENU);
}

#[test]
fn the_menu_key_inside_a_multi_selection_opens_the_selection_menu() {
    let (mut h, _, _, _, a, b) = move_fixture();
    ctrl_select(&mut h, &[node_of(&a), node_of(&b)]);

    let _ = key(&mut h, TreeKey::Menu);

    assert_eq!(h.tree.row_menu(), Some(node_of(&b)));
    assert_eq!(menu_labels(&h), SELECTION_MENU);
}

#[test]
fn connect_to_selected_connects_the_selected_sessions_in_display_order() {
    let (mut h, lab, _, _, a, b) = move_fixture();
    ctrl_select(&mut h, &[node_of(&b), NodeId::Folder(lab.id), node_of(&a)]);

    let actions = choose(&mut h, node_of(&a), MenuCommand::ConnectSelected);

    assert_eq!(actions, vec![Action::Connect(a.id), Action::Connect(b.id)]);
}

#[test]
fn bulk_properties_asks_for_the_selected_sessions_in_display_order() {
    let (mut h, _, _, _, a, b) = move_fixture();
    ctrl_select(&mut h, &[node_of(&b), node_of(&a)]);

    let actions = choose(&mut h, node_of(&a), MenuCommand::BulkProperties);

    assert_eq!(actions, vec![Action::BulkEdit(vec![a.id, b.id])]);
}

#[test]
fn bulk_properties_of_a_folder_and_a_session_inside_it_lists_each_session_once() {
    let (mut h, lab, _, _, a, b) = move_fixture();
    ctrl_select(&mut h, &[node_of(&b), NodeId::Folder(lab.id), node_of(&a)]);

    let actions = choose(&mut h, node_of(&a), MenuCommand::BulkProperties);

    assert_eq!(
        actions,
        vec![Action::BulkEditFolders {
            sessions: vec![a.id, b.id],
            folders: 1
        }]
    );
}

#[test]
fn bulk_properties_of_two_folders_with_nested_children_opens_the_union() {
    let lab = folder("Lab", None);
    let core = folder("Core", Some(lab.id));
    let edge = folder("Edge", None);
    let deep = folder("Deep", Some(edge.id));
    let a = session("alpha", core.id, "10.0.0.1", &[]);
    let b = session("bravo", deep.id, "10.0.0.2", &[]);
    let mut h = Harness::new(
        &[lab.clone(), core, edge.clone(), deep],
        &[a.clone(), b.clone()],
    );
    ctrl_select(&mut h, &[NodeId::Folder(lab.id), NodeId::Folder(edge.id)]);

    let actions = choose(&mut h, NodeId::Folder(lab.id), MenuCommand::BulkProperties);

    assert_eq!(
        actions,
        vec![Action::BulkEditFolders {
            sessions: vec![b.id, a.id],
            folders: 2
        }]
    );
}

#[test]
fn bulk_properties_with_one_session_in_the_selection_opens_its_own_editor() {
    let (mut h, _, _, other, a, _) = move_fixture();
    ctrl_select(&mut h, &[node_of(&a), NodeId::Folder(other.id)]);

    let actions = choose(&mut h, node_of(&a), MenuCommand::BulkProperties);

    assert_eq!(actions, vec![Action::Edit(a.id)]);
}

#[test]
fn bulk_properties_is_off_while_the_selection_holds_no_session_at_any_depth() {
    let first = folder("First", None);
    let second = folder("Second", None);
    let full = folder("Full", None);
    let a = session("alpha", full.id, "10.0.0.1", &[]);
    let mut h = Harness::new(
        &[first.clone(), second.clone(), full.clone()],
        std::slice::from_ref(&a),
    );
    ctrl_select(
        &mut h,
        &[NodeId::Folder(first.id), NodeId::Folder(second.id)],
    );

    let _ = h.send(Message::OpenMenu(NodeId::Folder(first.id)));
    assert!(!enabled(&h, "Bulk properties..."));
    let _ = h.send(Message::CloseMenu);

    ctrl_select(&mut h, &[NodeId::Folder(first.id), NodeId::Folder(full.id)]);
    let _ = h.send(Message::OpenMenu(NodeId::Folder(first.id)));
    assert!(
        enabled(&h, "Bulk properties..."),
        "a folder with a session below it is enough"
    );
}

#[test]
fn a_folders_bulk_edit_asks_for_every_session_below_it_even_when_collapsed() {
    let (mut h, lab, core, _, a, b) = move_fixture();
    let _ = h.send(Message::ToggleFolder(core.id));
    assert_eq!(h.names(), ["Lab", "  Core", "Other"]);

    let actions = choose(
        &mut h,
        NodeId::Folder(lab.id),
        MenuCommand::BulkPropertiesFolder,
    );

    assert_eq!(
        actions,
        vec![Action::BulkEditFolders {
            sessions: vec![a.id, b.id],
            folders: 1
        }]
    );
}

#[test]
fn a_folders_bulk_edit_is_off_without_sessions_and_sessions_do_not_offer_it() {
    let (mut h, _, _, other, a, _) = move_fixture();

    let _ = h.send(Message::OpenMenu(NodeId::Folder(other.id)));
    assert!(!enabled(&h, "Bulk edit properties..."));
    let reason = menu_nodes(&h).into_iter().find_map(|node| match node {
        MenuNode::Item { label, reason, .. } if label == "Bulk edit properties..." => reason,
        _ => None,
    });
    assert_eq!(reason.as_deref(), Some("No sessions in this folder"));

    let _ = h.send(Message::OpenMenu(node_of(&a)));
    assert!(!menu_labels(&h).contains(&"Bulk edit properties...".to_owned()));
}

#[test]
fn move_to_folder_in_the_selection_menu_covers_every_selected_row() {
    let (mut h, lab, _, _, a, b) = move_fixture();
    ctrl_select(&mut h, &[node_of(&a), NodeId::Folder(lab.id), node_of(&b)]);

    let request = request_of(choose(&mut h, node_of(&a), MenuCommand::MoveToFolder));

    assert_eq!(request.subject(), "Move 3 items to");
}

#[test]
fn delete_selected_asks_about_every_selected_row() {
    let (mut h, lab, _, _, a, b) = move_fixture();
    ctrl_select(&mut h, &[node_of(&a), NodeId::Folder(lab.id), node_of(&b)]);

    let actions = choose(&mut h, node_of(&a), MenuCommand::DeleteSelected);

    assert!(actions.is_empty());
    let pending = h.tree.delete.as_ref().expect("a delete question");
    assert_eq!(pending.nodes.len(), 3);
    assert_eq!(h.stored().sessions.len(), 2, "asking deletes nothing");
    assert!(h.tree.delete_popup().is_some());
}

#[test]
fn a_selection_of_only_folders_cannot_connect_and_bulk_edits_only_when_they_hold_sessions() {
    let (mut h, lab, _, other, ..) = move_fixture();
    ctrl_select(&mut h, &[NodeId::Folder(lab.id), NodeId::Folder(other.id)]);
    let _ = h.send(Message::OpenMenu(NodeId::Folder(lab.id)));

    assert_eq!(menu_labels(&h), SELECTION_MENU);
    assert!(!enabled(&h, "Connect to selected"));
    assert!(
        enabled(&h, "Bulk properties..."),
        "Lab holds sessions below it"
    );
    assert!(enabled(&h, "Move to folder..."));
    assert!(enabled(&h, "Delete selected..."));
}

#[test]
fn a_selection_with_a_session_can_connect_and_bulk_edit() {
    let (mut h, lab, _, _, a, _) = move_fixture();
    ctrl_select(&mut h, &[node_of(&a), NodeId::Folder(lab.id)]);
    let _ = h.send(Message::OpenMenu(node_of(&a)));

    assert!(enabled(&h, "Connect to selected"));
    assert!(enabled(&h, "Bulk properties..."));
}

const FOLDER_MENU: [&str; 13] = [
    "Connect to all sessions",
    "New session here...",
    "New folder here",
    "Rename",
    "Bulk edit properties...",
    "Copy",
    "Paste",
    "Collapse",
    "Expand",
    "Move up",
    "Move down",
    "Move to folder...",
    "Delete...",
];

const PANEL_MENU: [&str; 5] = [
    "New folder",
    "New session...",
    "Paste",
    "Expand all",
    "Collapse all",
];

/// The menu's items with whether each can be chosen.
fn menu_items(h: &Harness) -> Vec<(String, bool)> {
    menu_nodes(h)
        .into_iter()
        .filter_map(|node| match node {
            MenuNode::Item { label, enabled, .. } => Some((label, enabled)),
            MenuNode::Menu { .. } => None,
        })
        .collect()
}

fn enabled(h: &Harness, label: &str) -> bool {
    menu_items(h)
        .into_iter()
        .find(|(item, _)| item == label)
        .map(|(_, enabled)| enabled)
        .unwrap_or_else(|| panic!("no menu item {label}"))
}

#[test]
fn a_folder_menu_offers_its_own_commands() {
    let (mut h, lab, ..) = move_fixture();
    let _ = h.send(Message::OpenMenu(NodeId::Folder(lab.id)));

    assert_eq!(menu_labels(&h), FOLDER_MENU);
}

#[test]
fn only_the_row_the_menu_belongs_to_gets_the_menu() {
    let (mut h, _, _, _, a, b) = move_fixture();
    let _ = h.send(Message::OpenMenu(node_of(&a)));
    assert_eq!(menu_labels(&h).len(), SESSION_MENU.len());

    let _ = h.send(Message::OpenMenu(node_of(&b)));
    assert_eq!(
        menu_labels(&h).len(),
        SESSION_MENU.len(),
        "one menu at a time"
    );
    assert_eq!(h.tree.row_menu(), Some(node_of(&b)));

    let _ = h.send(Message::OpenPanelMenu(Point::new(4.0, 4.0)));
    assert_eq!(menu_labels(&h), PANEL_MENU, "the panel menu replaces it");
    assert_eq!(h.tree.row_menu(), None);
}

#[test]
fn a_right_click_on_a_row_opens_its_menu_at_the_pointer() {
    let (mut h, _, _, _, a, _) = move_fixture();
    let mut probe = Probe::new(h.tree.content());
    let right = iced::Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Right));
    let opened = (0..700)
        .step_by(4)
        .flat_map(|y| {
            (0..900)
                .step_by(24)
                .map(move |x| Point::new(x as f32, y as f32))
        })
        .flat_map(|at| probe.send_at(std::slice::from_ref(&right), at))
        .find(|message| matches!(message, Message::OpenMenuAt(node, _) if *node == node_of(&a)))
        .expect("a row of the list answers a right press");
    drop(probe);

    let _ = h.tree.update(opened);

    assert_eq!(h.tree.row_menu(), Some(node_of(&a)));
    assert!(h.tree.menu_at.is_some(), "opened where the pointer is");
    assert_eq!(selected(&h), ["alpha"], "the row is selected");
    assert_eq!(menu_labels(&h), SESSION_MENU);
}

/// The message a right press at each point of the list publishes, first point first.
fn right_clicks(h: &Harness) -> Vec<(Point, Message)> {
    let mut probe = Probe::new(h.tree.content());
    let right = iced::Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Right));
    (0..700)
        .step_by(4)
        .flat_map(|y| {
            (0..900)
                .step_by(24)
                .map(move |x| Point::new(x as f32, y as f32))
        })
        .flat_map(|at| {
            probe
                .send_at(std::slice::from_ref(&right), at)
                .into_iter()
                .map(move |message| (at, message))
        })
        .collect()
}

#[test]
fn a_right_click_on_empty_space_opens_the_panel_menu_and_not_a_row_menu() {
    let (mut h, ..) = move_fixture();
    let clicks = right_clicks(&h);

    let panel = clicks
        .iter()
        .find(|(_, message)| matches!(message, Message::OpenPanelMenu(_)))
        .expect("the space below the rows answers a right press");
    assert_eq!(
        clicks.iter().filter(|(at, _)| *at == panel.0).count(),
        1,
        "a click on empty space opens no row menu as well"
    );
    assert!(
        clicks
            .iter()
            .any(|(_, message)| matches!(message, Message::OpenMenuAt(..))),
        "the rows still answer"
    );

    let _ = h.tree.update(panel.1.clone());

    assert_eq!(menu_labels(&h), PANEL_MENU);
    assert!(h.tree.menu_at.is_some(), "opened where the pointer is");
    assert!(matches!(menu_nodes(&h)[0], MenuNode::Menu { .. }));
}

#[test]
fn the_empty_and_loading_text_open_the_panel_menu_too() {
    let h = Harness::new(&[], &[]);
    assert!(
        right_clicks(&h)
            .iter()
            .any(|(_, message)| matches!(message, Message::OpenPanelMenu(_))),
        "an empty store"
    );

    let mut loading = SessionTree::new();
    loading.load = LoadState::Loading;
    let mut probe = Probe::new(loading.content());
    let right = iced::Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Right));
    let opened = [Point::new(20.0, 150.0), Point::new(40.0, 400.0)]
        .into_iter()
        .flat_map(|at| probe.send_at(std::slice::from_ref(&right), at))
        .any(|message| matches!(message, Message::OpenPanelMenu(_)));
    assert!(opened, "while loading");
}

#[test]
fn enter_on_the_highlighted_item_chooses_it_and_escape_closes_the_menu() {
    use crate::dialogs::keys::harness::press;
    use iced::keyboard::key::Named;

    let (mut h, _, _, _, a, _) = move_fixture();
    let _ = h.send(Message::Pressed(node_of(&a)));
    let _ = key(&mut h, TreeKey::Menu);

    let chosen = Probe::new(h.tree.content()).send(&[press(Named::Enter, false)]);
    assert_eq!(
        shown(&chosen),
        [
            format!("{:?}", Message::Menu(MenuCommand::Connect)),
            format!("{:?}", Message::CloseMenu)
        ],
        "the first command is highlighted when a key opens the menu"
    );

    let closed = Probe::new(h.tree.content()).send(&[press(Named::Escape, false)]);
    assert_eq!(shown(&closed), [format!("{:?}", Message::CloseMenu)]);
    let outcome = h.tree.update(Message::CloseMenu);
    assert!(h.tree.menu.is_none());
    assert_eq!(focus_after(&h, outcome.task), Some(named(TREE_ID)));
    assert!(menu_nodes(&h).is_empty());
}

#[test]
fn closing_after_an_item_does_not_take_focus_from_what_the_item_opened() {
    let (mut h, _, _, _, a, _) = move_fixture();
    let _ = h.send(Message::OpenMenu(node_of(&a)));

    let chosen = h.tree.update(Message::Menu(MenuCommand::Rename));
    assert_eq!(focus_after(&h, chosen.task), Some(named(RENAME_ID)));
    let closed = h.tree.update(Message::CloseMenu);

    assert!(
        !runs_operation(&h, closed.task),
        "the menu's own close must not move focus off the rename box"
    );
}

fn keeps_open(h: &Harness) -> bool {
    PanelHost::<crate::app::Message>::keeps_open(&h.tree)
}

#[test]
fn an_open_menu_or_a_row_drag_keeps_an_auto_hidden_list_open() {
    let (mut h, _, _, _, a, _) = move_fixture();
    assert!(!keeps_open(&h));

    let _ = h.send(Message::OpenMenu(node_of(&a)));
    assert!(keeps_open(&h), "a menu is open");
    let _ = h.send(Message::CloseMenu);
    assert!(!keeps_open(&h));

    let _ = h.send(Message::Pressed(node_of(&a)));
    assert!(keeps_open(&h), "a drag runs");
    let _ = h.send(Message::Released);
    assert!(!keeps_open(&h));
}

#[test]
fn escape_closes_the_menu_and_returns_focus_to_the_list() {
    let (mut h, _, _, _, a, _) = move_fixture();
    let _ = h.send(Message::Pressed(node_of(&a)));
    let _ = key(&mut h, TreeKey::Menu);

    let outcome = h.tree.update(Message::Cancel);

    assert!(h.tree.menu.is_none());
    assert_eq!(focus_after(&h, outcome.task), Some(named(TREE_ID)));
}

#[test]
fn every_menu_command_is_reachable_from_the_keyboard() {
    // The menu owns the keys: Down walks the commands and Enter chooses the highlighted one.
    use crate::dialogs::keys::harness::press;
    use iced::keyboard::key::Named;

    let (mut h, lab, _, _, a, _) = move_fixture();
    let _ = h.send(Message::Pressed(node_of(&a)));
    let _ = key(&mut h, TreeKey::Menu);
    // Down skips what cannot be chosen: alpha is the first of its siblings, so no Move up.
    let offered: Vec<MenuCommand> = MenuCommand::flatten(MenuCommand::for_node(node_of(&a)))
        .zip(menu_items(&h))
        .filter(|(_, (_, on))| *on)
        .map(|(command, _)| command)
        .collect();
    assert_eq!(offered.len(), SESSION_MENU.len() - 1);
    assert!(!offered.contains(&MenuCommand::MoveUp));
    for (downs, command) in offered.iter().enumerate() {
        let mut probe = Probe::new(h.tree.content());
        let mut events = vec![press(Named::ArrowDown, false); downs];
        events.push(press(Named::Enter, false));
        assert_eq!(
            shown(&probe.send(&events)),
            [
                format!("{:?}", Message::Menu(*command)),
                format!("{:?}", Message::CloseMenu)
            ],
            "{command:?}"
        );
    }

    // Duplicate refocuses the list, Rename and Delete move to their own controls.
    let outcome = h.tree.update(Message::Menu(MenuCommand::Duplicate));
    assert_eq!(h.stored().sessions.len(), 3, "duplicated");
    assert_eq!(focus_after(&h, outcome.task), Some(named(TREE_ID)));

    let _ = h.send(Message::OpenMenu(NodeId::Folder(lab.id)));
    let outcome = h.tree.update(Message::Menu(MenuCommand::NewFolder));
    assert_eq!(
        focus_after(&h, outcome.task),
        Some(named(RENAME_ID)),
        "a new folder is named at once"
    );
}

#[test]
fn cut_and_paste_move_a_session_into_a_folder_like_a_drop() {
    let (mut h, _, _, other, a, _) = move_fixture();
    let _ = h.send(Message::Pressed(node_of(&a)));
    let _ = key(&mut h, TreeKey::Cut);
    assert_eq!(h.tree.clip_nodes(), [node_of(&a)]);
    assert_eq!(h.stored().sessions.len(), 2, "cutting alone moves nothing");

    let _ = h.send(Message::Pressed(NodeId::Folder(other.id)));
    let _ = key(&mut h, TreeKey::Paste);

    let moved = h
        .stored()
        .sessions
        .into_iter()
        .find(|s| s.id == a.id)
        .expect("alpha");
    assert_eq!(moved.folder, Some(other.id));
    assert!(h.tree.clip.is_none(), "the cut is spent");
    assert_eq!(selected(&h), ["alpha"]);
    assert_eq!(current(&h).as_deref(), Some("alpha"), "and shown");
    assert_eq!(
        h.names(),
        ["Lab", "  Core", "    bravo", "Other", "  alpha"]
    );
}

#[test]
fn pasting_on_a_session_moves_next_to_it() {
    let (mut h, _, _, other, a, b) = move_fixture();
    // bravo goes to Other first, then alpha is pasted onto bravo.
    let _ = h.send(Message::Pressed(node_of(&b)));
    let _ = key(&mut h, TreeKey::Cut);
    let _ = h.send(Message::Pressed(NodeId::Folder(other.id)));
    let _ = key(&mut h, TreeKey::Paste);
    let _ = h.send(Message::Pressed(node_of(&a)));
    let _ = key(&mut h, TreeKey::Cut);
    let _ = h.send(Message::Pressed(node_of(&b)));

    let _ = key(&mut h, TreeKey::Paste);

    let stored = h.stored();
    let folder_of = |id| {
        stored
            .sessions
            .iter()
            .find(|s| s.id == id)
            .map(|s| s.folder)
    };
    assert_eq!(folder_of(a.id), Some(Some(other.id)), "next to bravo");
}

#[test]
fn a_cut_folder_moves_into_a_folder_or_to_the_top_level() {
    let (mut h, lab, core, other, ..) = move_fixture();
    let _ = h.send(Message::Pressed(NodeId::Folder(core.id)));
    let _ = key(&mut h, TreeKey::Cut);
    let _ = h.send(Message::Pressed(NodeId::Folder(other.id)));
    let _ = key(&mut h, TreeKey::Paste);
    let parent_of = |h: &Harness, id| {
        h.stored()
            .folders
            .iter()
            .find(|f| f.id == id)
            .and_then(|f| f.parent)
    };
    assert_eq!(parent_of(&h, core.id), Some(other.id));

    let _ = h.send(Message::Pressed(NodeId::Folder(core.id)));
    let _ = key(&mut h, TreeKey::Cut);
    let _ = key(&mut h, TreeKey::PasteTopLevel);

    assert_eq!(parent_of(&h, core.id), None, "Ctrl+Shift+V: top level");
    let _ = lab;
}

#[test]
fn a_paste_the_rules_refuse_says_why_and_changes_nothing() {
    let (mut h, lab, core, ..) = move_fixture();

    // A folder into its own subfolder.
    let _ = h.send(Message::Pressed(NodeId::Folder(lab.id)));
    let _ = key(&mut h, TreeKey::Cut);
    let _ = h.send(Message::Pressed(NodeId::Folder(core.id)));
    let _ = key(&mut h, TreeKey::Paste);
    assert_eq!(
        h.tree.notice.as_deref(),
        Some(strings::move_error(MoveError::IntoDescendant))
    );
    assert_eq!(
        h.tree.clip_nodes(),
        [NodeId::Folder(lab.id)],
        "the cut waits"
    );
    assert_eq!(
        h.stored()
            .folders
            .iter()
            .find(|f| f.id == lab.id)
            .map(|f| f.parent),
        Some(None)
    );
}

#[test]
fn a_cut_session_pastes_to_the_top_level() {
    let (mut h, _, _, _, a, _) = move_fixture();
    let _ = h.send(Message::Pressed(node_of(&a)));
    let _ = key(&mut h, TreeKey::Cut);

    let _ = key(&mut h, TreeKey::PasteTopLevel);

    assert!(h.tree.notice.is_none());
    let moved = h
        .stored()
        .sessions
        .into_iter()
        .find(|s| s.id == a.id)
        .expect("alpha");
    assert_eq!(moved.folder, None, "Ctrl+Shift+V: top level");
    assert_eq!(h.names(), ["Lab", "  Core", "    bravo", "Other", "alpha"]);
}

#[test]
fn pasting_where_it_already_is_clears_the_cut_quietly() {
    let (mut h, _, core, _, a, _) = move_fixture();
    let _ = h.send(Message::Pressed(node_of(&a)));
    let _ = key(&mut h, TreeKey::Cut);
    let _ = h.send(Message::Pressed(NodeId::Folder(core.id)));

    let _ = key(&mut h, TreeKey::Paste);

    assert!(h.tree.clip.is_none());
    assert!(h.tree.notice.is_none());
}

#[test]
fn pasting_with_nothing_cut_does_nothing_and_escape_drops_a_cut() {
    let (mut h, _, core, other, a, _) = move_fixture();
    let folder_of_alpha = |h: &Harness| {
        h.stored()
            .sessions
            .iter()
            .find(|s| s.id == a.id)
            .map(|s| s.folder)
    };
    let _ = h.send(Message::Pressed(NodeId::Folder(other.id)));
    let _ = key(&mut h, TreeKey::Paste);
    assert_eq!(folder_of_alpha(&h), Some(Some(core.id)), "nothing was cut");

    let _ = h.send(Message::Pressed(node_of(&a)));
    let _ = key(&mut h, TreeKey::Cut);
    let _ = h.tree.update(Message::Cancel);
    assert!(h.tree.clip.is_none());
    let _ = h.send(Message::Pressed(NodeId::Folder(other.id)));
    let _ = key(&mut h, TreeKey::Paste);
    assert_eq!(
        folder_of_alpha(&h),
        Some(Some(core.id)),
        "after Escape a paste moves nothing"
    );
}

#[test]
fn a_cut_node_that_disappears_is_forgotten() {
    let (mut h, _, _, _, a, _) = move_fixture();
    let _ = h.send(Message::Pressed(node_of(&a)));
    let _ = key(&mut h, TreeKey::Cut);

    h.outside()
        .delete(&model::DeletePlan {
            sessions: vec![a.id],
            folders: Vec::new(),
        })
        .expect("outside delete");

    assert!(h.tick_until(|h| h.tree.clip.is_none()));
}

fn stored_session(h: &Harness, id: SessionId) -> Session {
    h.stored()
        .sessions
        .into_iter()
        .find(|s| s.id == id)
        .expect("stored session")
}

/// Chooses `command` in the menu of `node`.
fn choose(h: &mut Harness, node: NodeId, command: MenuCommand) -> Vec<Action> {
    let _ = h.send(Message::OpenMenu(node));
    h.send(Message::Menu(command))
}

/// The names of the stored sessions in `folder`, sorted.
fn stored_names_in(h: &Harness, folder: Option<FolderId>) -> Vec<String> {
    let mut names: Vec<String> = h
        .stored()
        .sessions
        .into_iter()
        .filter(|s| s.folder == folder)
        .map(|s| s.name)
        .collect();
    names.sort();
    names
}

#[test]
fn the_panel_menu_offers_its_own_commands_and_paste_is_off_without_a_copy() {
    let (mut h, ..) = move_fixture();
    let _ = h.send(Message::OpenPanelMenu(Point::new(4.0, 4.0)));

    assert_eq!(menu_labels(&h), PANEL_MENU);
    assert!(!enabled(&h, "Paste"));
    assert!(
        menu_nodes(&h).into_iter().any(|node| matches!(
            node,
            MenuNode::Item { reason: Some(reason), .. }
                if reason == strings::TREE_MENU_NOTHING_COPIED
        )),
        "the disabled Paste says why"
    );
    for label in ["New folder", "New session...", "Expand all", "Collapse all"] {
        assert!(enabled(&h, label), "{label}");
    }
}

#[test]
fn paste_is_offered_once_something_is_copied_and_does_nothing_before() {
    let (mut h, _, core, other, a, _) = move_fixture();
    let _ = choose(&mut h, NodeId::Folder(other.id), MenuCommand::Paste);
    assert_eq!(
        h.stored().sessions.len(),
        2,
        "nothing copied, nothing pasted"
    );
    let _ = h.send(Message::OpenMenu(NodeId::Folder(other.id)));
    assert!(!enabled(&h, "Paste"));

    let _ = choose(&mut h, node_of(&a), MenuCommand::Copy);

    let _ = h.send(Message::OpenMenu(NodeId::Folder(core.id)));
    assert!(enabled(&h, "Paste"));
    let _ = h.send(Message::OpenPanelMenu(Point::new(4.0, 4.0)));
    assert!(enabled(&h, "Paste"));
}

#[test]
fn copy_then_paste_in_a_folder_copies_the_session_and_leaves_the_source() {
    let (mut h, _, core, other, a, b) = move_fixture();
    let _ = h.send(Message::Pressed(node_of(&a)));
    let _ = choose(&mut h, node_of(&a), MenuCommand::Copy);
    assert_eq!(h.tree.clip_nodes(), [node_of(&a)]);
    assert_eq!(
        h.stored().sessions.len(),
        2,
        "copying alone creates nothing"
    );

    let _ = choose(&mut h, NodeId::Folder(other.id), MenuCommand::Paste);

    let stored = h.stored();
    assert_eq!(stored.sessions.len(), 3);
    assert_eq!(
        stored_session(&h, a.id).folder,
        Some(core.id),
        "the source stays"
    );
    assert_eq!(stored_session(&h, b.id).folder, Some(core.id));
    let copy = stored
        .sessions
        .iter()
        .find(|s| s.folder == Some(other.id))
        .expect("a copy in Other");
    assert_ne!(copy.id, a.id, "a new session");
    assert_eq!(copy.name, "alpha", "no sibling has the name, so it is kept");
    assert_eq!(host_of(copy), "10.0.0.1", "the same settings");
    assert_eq!(
        h.tree.clip_nodes(),
        [node_of(&a)],
        "a copy can be pasted again"
    );
    assert_eq!(h.names().last().map(String::as_str), Some("  alpha"));
}

#[test]
fn a_copy_takes_the_copy_name_only_when_a_sibling_has_its_name() {
    let (mut h, _, core, other, a, _) = move_fixture();
    let _ = choose(&mut h, node_of(&a), MenuCommand::Copy);

    let _ = choose(&mut h, NodeId::Folder(other.id), MenuCommand::Paste);
    let _ = choose(&mut h, NodeId::Folder(other.id), MenuCommand::Paste);
    let _ = choose(&mut h, NodeId::Folder(core.id), MenuCommand::Paste);

    assert_eq!(
        stored_names_in(&h, Some(other.id)),
        ["alpha", "alpha (copy)"]
    );
    assert_eq!(
        stored_names_in(&h, Some(core.id)),
        ["alpha", "alpha (copy)", "bravo"]
    );
}

#[test]
fn ctrl_c_and_ctrl_v_copy_a_folder_with_its_content_to_the_top_level() {
    let (mut h, _, core, ..) = move_fixture();
    let _ = h.send(Message::Pressed(NodeId::Folder(core.id)));

    let _ = key(&mut h, TreeKey::Copy);
    assert_eq!(h.stored().folders.len(), 3, "copying alone creates nothing");
    let _ = key(&mut h, TreeKey::PasteTopLevel);

    let stored = h.stored();
    assert_eq!(stored.folders.len(), 4);
    assert_eq!(stored.sessions.len(), 4);
    let copy = stored
        .folders
        .iter()
        .find(|f| f.id != core.id && f.name == "Core")
        .expect("the copied folder");
    assert_eq!(copy.parent, None);
    assert_eq!(
        stored
            .sessions
            .iter()
            .filter(|s| s.folder == Some(copy.id))
            .count(),
        2,
        "its sessions are copied with it"
    );
}

#[test]
fn ctrl_v_next_to_a_session_pastes_into_its_folder() {
    let (mut h, _, core, _, a, b) = move_fixture();
    let _ = h.send(Message::Pressed(node_of(&a)));
    let _ = key(&mut h, TreeKey::Copy);
    let _ = h.send(Message::Pressed(node_of(&b)));

    let _ = key(&mut h, TreeKey::Paste);

    assert_eq!(
        stored_names_in(&h, Some(core.id)),
        ["alpha", "alpha (copy)", "bravo"]
    );
}

#[test]
fn copy_and_cut_take_the_whole_selection() {
    let (mut h, _, core, other, a, b) = move_fixture();
    let _ = h.send(Message::Pressed(node_of(&a)));
    let _ = h.send(Message::ModifiersChanged(Modifiers::COMMAND));
    let _ = h.send(Message::Pressed(node_of(&b)));
    let _ = h.send(Message::ModifiersChanged(Modifiers::default()));

    let _ = key(&mut h, TreeKey::Copy);
    assert_eq!(h.tree.clip_nodes(), [node_of(&a), node_of(&b)]);
    let _ = h.send(Message::Pressed(NodeId::Folder(other.id)));
    let _ = key(&mut h, TreeKey::Paste);
    assert_eq!(stored_names_in(&h, Some(other.id)), ["alpha", "bravo"]);
    assert_eq!(stored_names_in(&h, Some(core.id)), ["alpha", "bravo"]);

    let _ = h.send(Message::Pressed(node_of(&a)));
    let _ = h.send(Message::ModifiersChanged(Modifiers::COMMAND));
    let _ = h.send(Message::Pressed(node_of(&b)));
    let _ = h.send(Message::ModifiersChanged(Modifiers::default()));
    let _ = key(&mut h, TreeKey::Cut);
    let _ = key(&mut h, TreeKey::PasteTopLevel);

    assert_eq!(stored_names_in(&h, None), ["alpha", "bravo"]);
    assert_eq!(stored_session(&h, a.id).folder, None, "the cut ones moved");
    assert!(h.tree.clip.is_none(), "and the cut is spent");
}

#[test]
fn escape_drops_a_pending_copy() {
    let (mut h, _, _, _, a, _) = move_fixture();
    let _ = h.send(Message::Pressed(node_of(&a)));
    let _ = key(&mut h, TreeKey::Copy);
    assert!(h.tree.clip.is_some());

    let _ = h.tree.update(Message::Cancel);

    assert!(h.tree.clip.is_none());
}

#[test]
fn the_panel_menu_creates_and_pastes_at_the_top_level() {
    let (mut h, _, _, _, a, _) = move_fixture();
    let _ = choose(&mut h, node_of(&a), MenuCommand::Copy);

    let _ = h.send(Message::OpenPanelMenu(Point::new(4.0, 4.0)));
    let _ = h.send(Message::Menu(MenuCommand::Paste));
    assert_eq!(
        stored_names_in(&h, None),
        ["alpha"],
        "pasted at the top level"
    );

    let _ = h.send(Message::Pressed(NodeId::Folder(h.stored().folders[0].id)));
    let _ = h.send(Message::OpenPanelMenu(Point::new(4.0, 4.0)));
    let _ = h.send(Message::Menu(MenuCommand::PanelNewFolder));
    let created = h
        .stored()
        .folders
        .into_iter()
        .find(|f| f.name == "New folder")
        .expect("a new folder");
    assert_eq!(
        created.parent, None,
        "at the top level whatever is selected"
    );

    let _ = h.send(Message::OpenPanelMenu(Point::new(4.0, 4.0)));
    assert_eq!(
        h.send(Message::Menu(MenuCommand::PanelNewSession)),
        vec![Action::NewSession { folder: None }]
    );
}

#[test]
fn the_panel_menu_expands_and_collapses_everything() {
    let (mut h, ..) = move_fixture();
    let _ = h.send(Message::OpenPanelMenu(Point::new(4.0, 4.0)));
    let _ = h.send(Message::Menu(MenuCommand::PanelCollapseAll));
    assert_eq!(h.names(), ["Lab", "Other"]);

    let _ = h.send(Message::OpenPanelMenu(Point::new(4.0, 4.0)));
    let _ = h.send(Message::Menu(MenuCommand::PanelExpandAll));
    assert_eq!(
        h.names(),
        ["Lab", "  Core", "    alpha", "    bravo", "Other"]
    );
}

#[test]
fn a_folder_menu_expands_and_collapses_its_subtree_only() {
    let lab = folder("Lab", None);
    let core = folder("Core", Some(lab.id));
    let rack = folder("Rack", Some(core.id));
    let a = session("alpha", rack.id, "10.0.0.1", &[]);
    let other = folder("Other", None);
    let b = session("bravo", other.id, "10.0.0.2", &[]);
    let mut h = Harness::new(&[lab.clone(), core, rack, other.clone()], &[a, b]);
    let _ = h.send(Message::ToggleFolder(other.id));
    assert_eq!(
        h.names(),
        ["Lab", "  Core", "    Rack", "      alpha", "Other"]
    );

    let _ = choose(&mut h, NodeId::Folder(lab.id), MenuCommand::CollapseSubtree);
    assert_eq!(h.names(), ["Lab", "Other"]);
    let _ = h.send(Message::ToggleFolder(lab.id));
    assert_eq!(
        h.names(),
        ["Lab", "  Core", "Other"],
        "the folders below stayed collapsed with it"
    );

    let _ = choose(&mut h, NodeId::Folder(lab.id), MenuCommand::ExpandSubtree);
    assert_eq!(
        h.names(),
        ["Lab", "  Core", "    Rack", "      alpha", "Other"],
        "every folder below opened, Other did not"
    );
}

#[test]
fn properties_opens_the_session_properties_window() {
    let (mut h, _, _, _, a, _) = move_fixture();

    assert_eq!(
        choose(&mut h, node_of(&a), MenuCommand::Edit),
        vec![Action::Edit(a.id)]
    );
}

#[test]
fn the_move_items_reorder_like_alt_up_and_alt_down() {
    let (mut by_menu, a, b, c) = order_fixture();
    let (mut by_key, key_a, key_b, key_c) = order_fixture();
    let _ = by_menu.send(Message::OpenMenu(node_of(&b)));
    assert!(enabled(&by_menu, "Move up"));
    assert!(enabled(&by_menu, "Move down"));
    let _ = by_menu.send(Message::Menu(MenuCommand::MoveDown));
    let _ = by_key.send(Message::Pressed(node_of(&key_b)));
    let _ = key(&mut by_key, TreeKey::MoveSibling(Direction::Down));

    assert_eq!(by_menu.names(), ["Lab", "  alpha", "  charlie", "  bravo"]);
    assert_eq!(by_menu.names(), by_key.names());
    for (menu_side, key_side) in [(&a, &key_a), (&b, &key_b), (&c, &key_c)] {
        assert_eq!(
            stored_order(&by_menu, menu_side),
            stored_order(&by_key, key_side)
        );
    }
    assert_eq!(stored_order(&by_menu, &b), Some(2));
    assert_eq!(
        selected(&by_menu),
        ["bravo"],
        "the selection follows the row"
    );

    let _ = choose(&mut by_menu, node_of(&b), MenuCommand::MoveUp);
    assert_eq!(by_menu.names(), ["Lab", "  alpha", "  bravo", "  charlie"]);
}

#[test]
fn move_up_and_down_are_off_at_the_ends_and_a_moved_folder_stays_among_folders() {
    let (mut h, a, _, c) = order_fixture();

    let _ = h.send(Message::OpenMenu(node_of(&a)));
    assert!(!enabled(&h, "Move up"));
    assert!(enabled(&h, "Move down"));
    let _ = h.send(Message::OpenMenu(node_of(&c)));
    assert!(enabled(&h, "Move up"));
    assert!(!enabled(&h, "Move down"));

    let (mut h, lab, ..) = move_fixture();
    let _ = h.send(Message::OpenMenu(NodeId::Folder(lab.id)));
    assert!(!enabled(&h, "Move up"));
    assert!(enabled(&h, "Move down"), "Other is a sibling folder");
    let _ = h.send(Message::Menu(MenuCommand::MoveDown));
    assert_eq!(
        h.names(),
        ["Other", "Lab", "  Core", "    alpha", "    bravo"]
    );
}

fn request_of(actions: Vec<Action>) -> MoveRequest {
    match actions.as_slice() {
        [Action::ChooseFolder(request)] => request.clone(),
        other => panic!("expected a folder question, got {other:?}"),
    }
}

#[test]
fn move_to_folder_asks_with_every_folder_by_path_and_marks_where_it_is() {
    let (mut h, lab, core, other, a, _) = move_fixture();

    let request = request_of(choose(&mut h, node_of(&a), MenuCommand::MoveToFolder));

    assert_eq!(
        request.folders(),
        [
            (lab.id, "/Lab".to_owned()),
            (core.id, "/Lab/Core".to_owned()),
            (other.id, "/Other".to_owned()),
        ]
    );
    assert_eq!(request.here(), Some(Some(core.id)));
    assert_eq!(request.subject(), "Move \"alpha\" to");
}

#[test]
fn move_to_folder_leaves_out_a_moved_folder_and_everything_below_it() {
    let (mut h, lab, _, other, ..) = move_fixture();

    let request = request_of(choose(
        &mut h,
        NodeId::Folder(lab.id),
        MenuCommand::MoveToFolder,
    ));

    assert_eq!(request.folders(), [(other.id, "/Other".to_owned())]);
    assert_eq!(request.here(), Some(None), "Lab is at the top level");
}

#[test]
fn the_pickers_answer_moves_the_session_and_nothing_moves_before_it() {
    let (mut h, _, core, other, a, _) = move_fixture();
    let request = request_of(choose(&mut h, node_of(&a), MenuCommand::MoveToFolder));
    assert_eq!(
        stored_session(&h, a.id).folder,
        Some(core.id),
        "asking moves nothing"
    );

    let _ = h.send(Message::MoveTo(request.into_nodes(), Some(other.id)));

    assert_eq!(stored_session(&h, a.id).folder, Some(other.id));
    assert_eq!(selected(&h), ["alpha"]);
}

#[test]
fn the_pickers_answer_can_be_the_top_level_and_covers_the_whole_selection() {
    let (mut h, _, _, _, a, b) = move_fixture();
    let _ = h.send(Message::Pressed(node_of(&a)));
    let _ = h.send(Message::ModifiersChanged(Modifiers::COMMAND));
    let _ = h.send(Message::Pressed(node_of(&b)));
    let _ = h.send(Message::ModifiersChanged(Modifiers::default()));
    let request = request_of(choose(&mut h, node_of(&b), MenuCommand::MoveToFolder));
    assert_eq!(request.subject(), "Move 2 items to");

    let _ = h.send(Message::MoveTo(request.into_nodes(), None));

    assert_eq!(stored_names_in(&h, None), ["alpha", "bravo"]);
}

#[test]
fn a_move_the_rules_refuse_says_why() {
    let (mut h, lab, core, ..) = move_fixture();

    let _ = h.send(Message::MoveTo(vec![NodeId::Folder(lab.id)], Some(core.id)));

    assert_eq!(
        h.tree.notice.as_deref(),
        Some(strings::move_error(MoveError::IntoDescendant))
    );
    assert_eq!(
        h.stored()
            .folders
            .iter()
            .find(|f| f.id == lab.id)
            .map(|f| f.parent),
        Some(None)
    );
}

/// Lab > alpha, bravo, charlie, none of them ordered yet.
fn order_fixture() -> (Harness, Session, Session, Session) {
    let lab = folder("Lab", None);
    let a = session("alpha", lab.id, "10.0.0.1", &[]);
    let b = session("bravo", lab.id, "10.0.0.2", &[]);
    let c = session("charlie", lab.id, "10.0.0.3", &[]);
    let h = Harness::new(
        std::slice::from_ref(&lab),
        &[a.clone(), b.clone(), c.clone()],
    );
    (h, a, b, c)
}

fn stored_order(h: &Harness, session: &Session) -> Option<u32> {
    h.stored()
        .sessions
        .iter()
        .find(|s| s.id == session.id)
        .expect("stored")
        .order
}

#[test]
fn alt_down_moves_the_current_row_and_the_selection_follows() {
    let (mut h, a, b, c) = order_fixture();
    let _ = h.send(Message::Pressed(node_of(&b)));

    let _ = h.send(Message::Key(TreeKey::MoveSibling(Direction::Down), SPAN));
    settle(&mut h);

    assert_eq!(h.names(), ["Lab", "  alpha", "  charlie", "  bravo"]);
    assert_eq!(selected(&h), ["bravo"]);
    assert_eq!(current(&h).as_deref(), Some("bravo"));
    // The first move numbers every sibling.
    assert_eq!(
        [&a, &c, &b].map(|s| stored_order(&h, s)),
        [Some(0), Some(1), Some(2)]
    );
    // Each is an update: nothing was created or deleted.
    assert_eq!(h.events.len(), 3);
    for s in [&a, &b, &c] {
        assert!(h.events.contains(&Event::SessionUpdated { session: s.id }));
    }
}

#[test]
fn a_later_move_writes_and_reports_only_the_two_that_swap() {
    let (mut h, a, b, c) = order_fixture();
    let _ = h.send(Message::Pressed(node_of(&a)));
    let _ = h.send(Message::Key(TreeKey::MoveSibling(Direction::Down), SPAN));
    settle(&mut h);
    h.events.clear();

    let _ = h.send(Message::Key(TreeKey::MoveSibling(Direction::Down), SPAN));
    settle(&mut h);

    assert_eq!(h.names(), ["Lab", "  bravo", "  charlie", "  alpha"]);
    assert_eq!(h.events.len(), 2, "{:?}", h.events);
    assert!(h.events.contains(&Event::SessionUpdated { session: a.id }));
    assert!(h.events.contains(&Event::SessionUpdated { session: c.id }));
    assert_eq!(stored_order(&h, &b), Some(0), "bravo kept its number");
}

#[test]
fn alt_up_at_the_top_and_alt_down_at_the_bottom_do_nothing() {
    let (mut h, a, b, c) = order_fixture();

    let _ = h.send(Message::Pressed(node_of(&a)));
    let _ = h.send(Message::Key(TreeKey::MoveSibling(Direction::Up), SPAN));
    let _ = h.send(Message::Pressed(node_of(&c)));
    let _ = h.send(Message::Key(TreeKey::MoveSibling(Direction::Down), SPAN));
    settle(&mut h);

    assert_eq!(h.names(), ["Lab", "  alpha", "  bravo", "  charlie"]);
    assert!(h.events.is_empty());
    assert!(h.tree.notice.is_none());
    for s in [&a, &b, &c] {
        assert_eq!(stored_order(&h, s), None, "sessions keep their old look");
    }
}

#[test]
fn a_session_does_not_move_above_the_folders_beside_it() {
    let lab = folder("Lab", None);
    let sub = folder("sub", Some(lab.id));
    let a = session("alpha", lab.id, "h", &[]);
    let mut h = Harness::new(&[lab, sub], std::slice::from_ref(&a));

    let _ = h.send(Message::Pressed(node_of(&a)));
    let _ = h.send(Message::Key(TreeKey::MoveSibling(Direction::Up), SPAN));

    assert_eq!(h.names(), ["Lab", "  sub", "  alpha"]);
    assert!(h.events.is_empty());
}

#[test]
fn the_order_survives_a_reload_of_the_store() {
    let (mut h, _, b, _) = order_fixture();
    let _ = h.send(Message::Pressed(node_of(&b)));
    let _ = h.send(Message::Key(TreeKey::MoveSibling(Direction::Up), SPAN));

    let stored = h.stored();
    let mut fresh = TreeModel::default();
    fresh.replace_all(stored.folders, stored.sessions);

    let listed: Vec<String> = fresh
        .rows()
        .iter()
        .filter_map(|row| fresh.name_of(row.node).map(str::to_owned))
        .collect();
    assert_eq!(listed, ["Lab", "bravo", "alpha", "charlie"]);
}

#[test]
fn a_move_refused_because_the_stored_order_changed_reloads_and_says_so() {
    let (mut h, a, b, c) = order_fixture();
    // A script orders charlie first, which the panel has not heard of yet.
    let outside = h.outside();
    outside
        .update_session(c.id, |s| s.order = Some(0))
        .expect("outside order");

    let _ = h.send(Message::Pressed(node_of(&b)));
    let outcome = key(&mut h, TreeKey::MoveSibling(Direction::Down));

    assert!(
        h.tree
            .notice
            .as_deref()
            .is_some_and(|n| n.contains("changed elsewhere")),
        "{:?}",
        h.tree.notice
    );
    assert!(outcome.task.units() > 0, "the store is read again");
    assert_eq!(stored_order(&h, &a), None, "nothing else was written");
    assert_eq!(stored_order(&h, &b), None);
    assert_eq!(stored_order(&h, &c), Some(0));
    // The tree catches up with the outside edit.
    assert!(h.tick_until(|h| h.names() == ["Lab", "  charlie", "  alpha", "  bravo"]));
}

/// The row view of `node` drawn at 300 px wide, as pixels.
fn paint_row(h: &Harness, node: NodeId, theme: &Theme) -> crate::panels::row_cues::paint::Image {
    paint_row_scaled(h, node, theme, 1.0)
}

/// [`paint_row`] with `scale` pixels per logical pixel.
fn paint_row_scaled(
    h: &Harness,
    node: NodeId,
    theme: &Theme,
    scale: f32,
) -> crate::panels::row_cues::paint::Image {
    paint_row_with(h, node, theme, scale, None)
}

/// [`paint_row_scaled`] with the pointer resting at `pointer`, in the row's coordinates.
fn paint_row_with(
    h: &Harness,
    node: NodeId,
    theme: &Theme,
    scale: f32,
    pointer: Option<iced::Point>,
) -> crate::panels::row_cues::paint::Image {
    let line = h
        .tree
        .rows
        .iter()
        .find(|r| r.node == node)
        .expect("the row exists");
    crate::panels::row_cues::paint::render_with_pointer(
        h.tree.row_view(line),
        theme,
        iced::Size::new(300, ROW_HEIGHT as u32),
        scale,
        theme.palette().background,
        pointer,
    )
}

#[test]
fn the_pointer_over_an_idle_row_fills_it_and_leaving_clears_it() {
    use crate::panels::row_cues::paint::rgb8;
    let (h, _, _, _, a, _) = move_fixture();
    for app_theme in crate::theme::ThemeCatalog::builtin().themes() {
        let theme = app_theme.iced();
        let hover = rgb8(theme::Derived::hover_fill(&theme));
        let over = Some(iced::Point::new(150.0, 12.0));

        let hovered = paint_row_with(&h, node_of(&a), &theme, 1.0, over);
        let away = paint_row_with(&h, node_of(&a), &theme, 1.0, None);

        assert_eq!(hovered.rgb(290, 12), hover, "{}: filled", app_theme.id);
        assert_eq!(
            away.rgb(290, 12),
            rgb8(theme.palette().background),
            "{}: cleared",
            app_theme.id
        );
    }
}

#[test]
fn a_row_under_an_open_menu_takes_no_hover_fill_or_tooltip() {
    crate::widgets::named_button::TipDelay::instant_on_this_thread();
    let (mut h, _, _, _, a, _) = move_fixture();
    let theme = iced::Theme::Dark;
    // On the row, right of the menu.
    let over = Some(iced::Point::new(450.0, 12.0));
    let paint = |h: &Harness, pointer| {
        let line = h.tree.rows.iter().find(|r| r.node == node_of(&a));
        crate::panels::row_cues::paint::render_settled(
            h.tree.row_view(line.expect("the row exists")),
            &theme,
            iced::Size::new(600, 700),
            theme.palette().background,
            pointer,
        )
        .rgba
    };
    assert!(
        paint(&h, over) != paint(&h, None),
        "with no menu the row reacts to the pointer"
    );

    let _ = h.send(Message::OpenMenuAt(
        node_of(&a),
        Point::new(4.0, ROW_HEIGHT),
    ));

    assert!(paint(&h, over) == paint(&h, None));
}

#[test]
fn a_selected_row_keeps_its_fill_under_the_pointer() {
    use crate::panels::row_cues::paint::rgb8;
    let (mut h, _, _, _, a, _) = move_fixture();
    let _ = h.send(Message::Pressed(node_of(&a)));
    let _ = h.send(Message::Released);
    for app_theme in crate::theme::ThemeCatalog::builtin().themes() {
        let theme = app_theme.iced();
        let over = Some(iced::Point::new(150.0, 12.0));

        let row = paint_row_with(&h, node_of(&a), &theme, 1.0, over);

        assert_eq!(
            row.rgb(290, 12),
            rgb8(theme::Derived::selected_row(&theme).color),
            "{}",
            app_theme.id
        );
    }
}

#[test]
fn no_row_takes_the_hover_fill_while_a_drag_is_in_progress() {
    use crate::panels::row_cues::paint::rgb8;
    let (mut h, _, _, _, a, b) = move_fixture();
    let _ = h.send(Message::Pressed(node_of(&b)));
    assert!(h.tree.drag.pressed.is_some());
    for app_theme in crate::theme::ThemeCatalog::builtin().themes() {
        let theme = app_theme.iced();
        let over = Some(iced::Point::new(150.0, 12.0));

        let row = paint_row_with(&h, node_of(&a), &theme, 1.0, over);

        assert_ne!(
            row.rgb(290, 12),
            rgb8(theme::Derived::hover_fill(&theme)),
            "{}",
            app_theme.id
        );
    }
}

#[test]
fn a_selected_row_carries_a_bar_at_its_left_edge_and_an_unselected_one_does_not() {
    let (mut h, _, _, _, a, b) = move_fixture();
    let _ = h.send(Message::Pressed(node_of(&a)));
    for app_theme in crate::theme::ThemeCatalog::builtin().themes() {
        let theme = app_theme.iced();
        let bar = crate::panels::row_cues::paint::rgb8(row_cues::selection_bar_color(&theme));
        let selected = paint_row(&h, node_of(&a), &theme);
        let other = paint_row(&h, node_of(&b), &theme);
        for y in [2, ROW_HEIGHT as u32 / 2, ROW_HEIGHT as u32 - 2] {
            assert_eq!(selected.rgb(1, y), bar, "{}: bar at y {y}", app_theme.id);
            assert_ne!(other.rgb(1, y), bar, "{}: no bar at y {y}", app_theme.id);
        }
    }
}

fn blur(h: &mut Harness, cause: BlurCause) {
    let _ = PanelHost::<crate::app::Message>::blur(&mut h.tree, cause);
}

#[test]
fn a_blur_drops_the_current_row_and_the_menu_and_only_an_empty_click_the_selection() {
    let (mut h, _, _, _, a, _) = move_fixture();
    let _ = h.send(Message::Pressed(node_of(&a)));
    let _ = h.send(Message::Released);
    let _ = h.send(Message::OpenMenu(node_of(&a)));

    blur(&mut h, BlurCause::WindowUnfocus);
    assert_eq!(h.tree.focus, None);
    assert!(h.tree.menu.is_none());
    assert_eq!(selected(&h), ["alpha"], "a window blur keeps the selection");

    blur(&mut h, BlurCause::EmptyClick);
    assert!(selected(&h).is_empty(), "an empty click drops it");
    assert_eq!(current(&h), None);
}

#[test]
fn a_press_on_blank_list_space_is_an_empty_click_and_one_on_a_row_is_not() {
    use crate::app::Message as AppMessage;
    use crate::panels::{Message as PanelMessage, Panels};

    let (h, ..) = move_fixture();
    let mut panels = Panels::<AppMessage>::default();
    panels.register(h.tree, Slot::Left).expect("register");
    let press_at = |y: f32| {
        let mut slots = crate::layout::Slots::default();
        panels.fill_slots(&mut slots, AppMessage::Panels);
        let mut probe = Probe::new(slots.left.take().expect("the docked list"));
        let at = Point::new(60.0, y);
        let moved = iced::Event::Mouse(mouse::Event::CursorMoved { position: at });
        let pressed = iced::Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left));
        probe.send_at(&[moved, pressed], at)
    };
    let empty = |messages: &[AppMessage]| {
        messages
            .iter()
            .any(|m| matches!(m, AppMessage::Panels(PanelMessage::EmptyPressed(_))))
    };

    let presses: Vec<Vec<AppMessage>> = (0..400).step_by(4).map(|y| press_at(y as f32)).collect();
    let on_rows: Vec<&Vec<AppMessage>> = presses
        .iter()
        .filter(|messages| {
            messages
                .iter()
                .any(|m| matches!(m, AppMessage::SessionTree(Message::Pressed(_))))
        })
        .collect();
    assert!(!on_rows.is_empty(), "the sweep reaches the rows");
    assert!(on_rows.iter().all(|messages| !empty(messages)));
    assert!(
        presses.iter().any(|messages| empty(messages)),
        "the blank space below the rows is an empty click"
    );
}

#[test]
fn a_selection_kept_through_a_window_blur_still_connects_and_deletes() {
    let (lab, core, a, b) = lab_fixture();
    let pick_both = |h: &mut Harness| {
        let _ = h.send(Message::ModifiersChanged(Modifiers::COMMAND));
        for session in [&a, &b] {
            let _ = h.send(Message::Pressed(node_of(session)));
            let _ = h.send(Message::Released);
        }
        let _ = h.send(Message::ModifiersChanged(Modifiers::empty()));
        blur(h, BlurCause::WindowUnfocus);
    };

    let mut h = Harness::new(&[lab.clone(), core.clone()], &[a.clone(), b.clone()]);
    pick_both(&mut h);
    assert_eq!(
        h.connect_through_menu(node_of(&b)),
        vec![Action::Connect(a.id), Action::Connect(b.id)]
    );

    let mut h = Harness::new(&[lab, core], &[a.clone(), b.clone()]);
    pick_both(&mut h);
    let _ = key(&mut h, TreeKey::Delete);
    let _ = h.send(Message::DeleteConfirm);
    assert!(h.stored().sessions.is_empty(), "both selected sessions go");
}

#[test]
fn a_blur_during_a_drag_or_a_rename_keeps_them() {
    let (mut h, _, _, _, a, b) = move_fixture();
    let _ = h.send(Message::Pressed(node_of(&a)));
    assert!(h.tree.drag.pressed.is_some());

    blur(&mut h, BlurCause::EmptyClick);
    assert_eq!(h.tree.drag.pressed, Some(node_of(&a)), "the drag goes on");
    assert_eq!(selected(&h), ["alpha"]);
    assert_eq!(current(&h).as_deref(), Some("alpha"));
    let _ = h.send(Message::Released);

    let _ = h.send(Message::Pressed(node_of(&b)));
    let _ = h.send(Message::Released);
    let _ = key(&mut h, TreeKey::Rename);
    assert!(h.tree.rename.is_some());
    blur(&mut h, BlurCause::EmptyClick);
    assert!(h.tree.rename.is_some(), "the rename stays");
}

#[test]
fn a_selection_kept_through_a_window_blur_is_drawn_quiet_until_the_list_is_used() {
    use crate::panels::row_cues::paint::rgb8;

    let (mut h, _, _, _, a, _) = move_fixture();
    let _ = h.send(Message::Pressed(node_of(&a)));
    let _ = h.send(Message::Released);
    blur(&mut h, BlurCause::WindowUnfocus);

    for app_theme in crate::theme::ThemeCatalog::builtin().themes() {
        let theme = app_theme.iced();
        let row = paint_row(&h, node_of(&a), &theme);
        assert_eq!(
            row.rgb(290, 12),
            rgb8(theme::Derived::hover_fill(&theme)),
            "{}: the quiet fill",
            app_theme.id
        );
        assert_eq!(
            row.rgb(1, 12),
            rgb8(theme.palette().text),
            "{}: the bar in the text color",
            app_theme.id
        );
    }

    let _ = h.send(Message::Pressed(node_of(&a)));
    let _ = h.send(Message::Released);
    let theme = crate::theme::ThemeCatalog::builtin().themes()[0].iced();
    assert_eq!(
        paint_row(&h, node_of(&a), &theme).rgb(290, 12),
        rgb8(theme::Derived::selected_row(&theme).color),
        "drawn as selected again"
    );
}

/// The first column, in logical pixels, that has ink in the row view of `node`.
fn first_ink_x(h: &Harness, node: NodeId, theme: &Theme) -> f32 {
    use crate::panels::row_cues::paint::GLYPH_SCALE;

    let row = paint_row_scaled(h, node, theme, GLYPH_SCALE);
    let ink = row.ink(0, row.rgb(row.width - 1, 0));
    let first = ink.pixels.iter().map(|pixel| pixel.0).min();
    first.expect("the row is drawn") as f32 / GLYPH_SCALE
}

#[test]
fn a_session_in_a_folder_starts_one_indent_step_in_without_a_blank_icon_column() {
    let lab = folder("Lab", None);
    let a = session("alpha", lab.id, "10.0.0.1", &[]);
    let h = Harness::new(std::slice::from_ref(&lab), std::slice::from_ref(&a));
    assert_eq!(h.tree.row_depths(), [0, 1]);
    let theme = crate::theme::ThemeCatalog::builtin().themes()[0].iced();

    let folder_icon_x = first_ink_x(&h, NodeId::Folder(lab.id), &theme);
    let label_x = first_ink_x(&h, node_of(&a), &theme);

    let indent_start = row_cues::SELECTION_BAR_WIDTH + INDENT;
    assert!(
        label_x >= indent_start && label_x < indent_start + ICON_WIDTH / 2.0,
        "the type label starts {label_x} px in, right after the indent at {indent_start}"
    );
    assert!(
        label_x > folder_icon_x,
        "the label ({label_x}) is right of the folder icon ({folder_icon_x})"
    );
}

#[test]
fn a_drop_over_a_row_is_marked_in_words_as_accepted_or_refused() {
    let (mut h, lab, core, other, ..) = move_fixture();
    let target = |folder: &Folder| DropTarget::Node(NodeId::Folder(folder.id));

    // A folder dragged into its own subfolder is refused, onto a sibling it is accepted.
    begin_drag(&mut h, NodeId::Folder(lab.id));
    let _ = h.send(Message::Entered(target(&core)));
    let refused = row_cues::drop_label(h.tree.drop_hint(target(&core)));
    assert_eq!(refused, Some(strings::TREE_DROP_REFUSE));

    let _ = h.send(Message::Entered(target(&other)));
    let accepted = row_cues::drop_label(h.tree.drop_hint(target(&other)));
    assert_eq!(accepted, Some(strings::TREE_DROP_ACCEPT));
    assert_ne!(accepted, refused);

    // Rows the pointer is not over say nothing.
    assert_eq!(row_cues::drop_label(h.tree.drop_hint(target(&core))), None);
}

#[test]
fn the_drop_words_are_drawn_after_the_row_label_and_readable_in_every_theme() {
    use crate::contrast::Floors;
    use crate::panels::row_cues::paint::GLYPH_SCALE;

    let (mut h, lab, core, other, ..) = move_fixture();
    let target = |folder: &Folder| DropTarget::Node(NodeId::Folder(folder.id));
    begin_drag(&mut h, NodeId::Folder(lab.id));
    for app_theme in crate::theme::ThemeCatalog::builtin().themes() {
        let theme = app_theme.iced();
        let floors = if app_theme.id.starts_with("high-contrast") {
            Floors::HIGH_CONTRAST
        } else {
            Floors::BUILT_IN
        };
        // Nothing is drawn right of the label while no drag is over the row.
        let _ = h.send(Message::Exited(target(&core)));
        let row = paint_row_scaled(&h, NodeId::Folder(core.id), &theme, GLYPH_SCALE);
        let label_end = row
            .ink(0, row.rgb(row.width - 1, 0))
            .pixels
            .iter()
            .map(|pixel| pixel.0)
            .max()
            .expect("the label is drawn");

        let mut words = Vec::new();
        for over in [&core, &other] {
            let _ = h.send(Message::Entered(target(over)));
            let row = paint_row_scaled(&h, NodeId::Folder(over.id), &theme, GLYPH_SCALE);
            let ink = row.ink(label_end + 1, row.rgb(row.width - 1, 0));
            assert!(
                ink.pixels.len() > 40,
                "{}: the words are drawn ({} pixels)",
                app_theme.id,
                ink.pixels.len()
            );
            assert!(
                ink.contrast >= floors.text,
                "{}: the words contrast {:.2}",
                app_theme.id,
                ink.contrast
            );
            words.push(ink.pixels);
            let _ = h.send(Message::Exited(target(over)));
        }
        assert_ne!(
            words[0], words[1],
            "{}: refused is not accepted",
            app_theme.id
        );
    }
}

#[test]
fn a_cut_row_says_so_in_the_view() {
    // Built twice, with and without a cut: both build; the marker is text (keys::CUT_MARK).
    let (mut h, _, _, _, a, _) = move_fixture();
    let _ = h.send(Message::Pressed(node_of(&a)));
    drop(h.tree.content());
    let _ = key(&mut h, TreeKey::Cut);
    drop(h.tree.content());
    let _ = key(&mut h, TreeKey::Copy);
    drop(h.tree.content());
    assert!(!keys::CUT_MARK.trim().is_empty());
    assert!(!keys::COPY_MARK.trim().is_empty());
    assert_ne!(keys::CUT_MARK, keys::COPY_MARK);
}

#[test]
fn moving_the_current_row_scrolls_it_into_view() {
    let lab = folder("Lab", None);
    let sessions: Vec<Session> = (0..100)
        .map(|i| session(&format!("host-{i:03}"), lab.id, "10.0.0.1", &[]))
        .collect();
    let mut h = Harness::new(std::slice::from_ref(&lab), &sessions);
    // The panel has been told its list is 240 px (ten rows) tall.
    let span = Span {
        offset_y: 0.0,
        height: 240.0,
    };
    let send_key = |h: &mut Harness, k| {
        let _ = h.tree.update(Message::Key(k, span));
    };

    for _ in 0..10 {
        send_key(&mut h, TreeKey::Move(Step::Down, Reach::Select));
    }
    // Row 9 (the tenth) ends at 240 px: still whole in view.
    assert_eq!(h.tree.scroll.offset_y, 0.0);
    assert_eq!(
        h.tree.scroll.viewport_height, 240.0,
        "the real height is used"
    );

    send_key(&mut h, TreeKey::Move(Step::Down, Reach::Select));
    assert_eq!(
        h.tree.scroll.offset_y,
        11.0 * ROW_HEIGHT - 240.0,
        "the eleventh row's bottom meets the viewport's bottom"
    );

    send_key(&mut h, TreeKey::Move(Step::Last, Reach::Select));
    assert_eq!(h.tree.scroll.offset_y, 101.0 * ROW_HEIGHT - 240.0);

    // Back at the top: the offset the list reports comes along with the next key.
    let at_bottom = Span {
        offset_y: h.tree.scroll.offset_y,
        height: 240.0,
    };
    let _ = h.tree.update(Message::Key(
        TreeKey::Move(Step::First, Reach::Select),
        at_bottom,
    ));
    assert_eq!(h.tree.scroll.offset_y, 0.0);
}

#[test]
fn a_duplicate_made_while_scrolled_far_away_is_brought_into_view() {
    let lab = folder("Lab", None);
    let sessions: Vec<Session> = (0..100)
        .map(|i| session(&format!("host-{i:03}"), lab.id, "10.0.0.1", &[]))
        .collect();
    let mut h = Harness::new(std::slice::from_ref(&lab), &sessions);
    // The list is 240 px tall and scrolled to the bottom; the copy sorts near the top.
    let _ = h.tree.update(Message::Scrolled {
        offset_y: 2000.0,
        viewport_height: 240.0,
    });
    let _ = h.send(Message::Pressed(node_of(&sessions[0])));
    let _ = h.send(Message::OpenMenu(node_of(&sessions[0])));

    let _ = h.send(Message::Menu(MenuCommand::Duplicate));

    let index = h.tree.current_index().expect("the copy is current");
    let top = index as f32 * ROW_HEIGHT;
    assert!(index < 10, "the copy sorts near the top, at row {index}");
    assert!(
        top >= h.tree.scroll.offset_y
            && top + ROW_HEIGHT <= h.tree.scroll.offset_y + h.tree.scroll.viewport_height,
        "the copy at row {index} is inside the view (offset {})",
        h.tree.scroll.offset_y
    );
}

#[test]
fn f6_lands_on_the_search_box_and_tab_reaches_the_list_then_leaves_it() {
    let (mut h, ..) = move_fixture();
    let task = PanelHost::<crate::app::Message>::focus_changed(&mut h.tree, true);
    let mut probe = Probe::new(h.tree.content());
    // The hook's task is typed for the app message; run its operations on the panel's view.
    assert!(probe.apply(task) > 0);
    assert_eq!(probe.focused(), Some(named(SEARCH_ID)));

    let _ = probe.apply(widget::operation::focus_next::<Message>());
    assert_eq!(
        probe.focused(),
        Some(named(TREE_ID)),
        "Tab from the search box reaches the rows"
    );
    let _ = probe.apply(widget::operation::focus_next::<Message>());
    assert_ne!(
        probe.focused(),
        Some(named(TREE_ID)),
        "Tab leaves the rows for the next control"
    );
    let _ = probe.apply(widget::operation::focus_previous::<Message>());
    assert_eq!(
        probe.focused(),
        Some(named(TREE_ID)),
        "and Shift+Tab returns"
    );
    let _ = probe.apply(widget::operation::focus_previous::<Message>());
    assert_eq!(probe.focused(), Some(named(SEARCH_ID)));
}

#[test]
fn moving_focus_to_the_workspace_unfocuses_the_search_box() {
    use crate::panels::focus_probe::focus_round_trip;

    let (h, ..) = move_fixture();
    let (held, after) =
        focus_round_trip::<crate::app::Message, _>(h.tree, crate::panels::Slot::Left);

    assert_eq!(held, Some(named(SEARCH_ID)));
    assert_eq!(after, None);
}

#[test]
fn the_open_context_menu_is_not_a_tab_stop_and_tab_closes_it() {
    use crate::dialogs::keys::harness::press;
    use iced::keyboard::key::Named;

    let (mut h, _, _, _, a, _) = move_fixture();
    let _ = h.send(Message::Pressed(node_of(&a)));
    let _ = key(&mut h, TreeKey::Menu);
    assert_eq!(
        menu_labels(&h).len(),
        SESSION_MENU.len(),
        "the menu is open"
    );

    // The search box is followed by the list: no menu control sits between them.
    let mut probe = Probe::new(h.tree.content());
    let _ = probe.apply(widget::operation::focus::<Message>(SEARCH_ID));
    let _ = probe.apply(widget::operation::focus_next::<Message>());
    assert_eq!(probe.focused(), Some(named(TREE_ID)));
    drop(probe);

    let tab = Probe::new(h.tree.content()).send(&[press(Named::Tab, false)]);
    assert_eq!(shown(&tab), [format!("{:?}", Message::CloseMenu)]);
    let outcome = h.tree.update(Message::CloseMenu);
    assert_eq!(focus_after(&h, outcome.task), Some(named(TREE_ID)));
}

fn escape(modifiers: Modifiers) -> iced::Event {
    iced::Event::Keyboard(keyboard::Event::KeyPressed {
        key: keyboard::Key::Named(keyboard::key::Named::Escape),
        modified_key: keyboard::Key::Named(keyboard::key::Named::Escape),
        physical_key: keyboard::key::Physical::Unidentified(
            keyboard::key::NativeCode::Unidentified,
        ),
        location: keyboard::Location::Standard,
        modifiers,
        text: None,
        repeat: false,
    })
}

#[test]
fn escape_is_heard_only_when_no_widget_used_it_except_in_a_rename() {
    let window = window::Id::unique();
    let is_cancel = |message: Option<FromWindow<Message>>| matches!(message, Some((Some(source), Message::Cancel)) if source == window);

    assert!(is_cancel(escape_event(
        escape(Modifiers::empty()),
        event::Status::Ignored,
        window
    )));
    assert!(
        !is_cancel(escape_event(
            escape(Modifiers::empty()),
            event::Status::Captured,
            window
        )),
        "a widget that used Escape keeps it"
    );
    assert!(
        !is_cancel(escape_event(
            escape(Modifiers::SHIFT),
            event::Status::Ignored,
            window
        )),
        "Shift+Escape is not Escape"
    );
    assert!(is_cancel(escape_in_rename(
        escape(Modifiers::empty()),
        event::Status::Captured,
        window
    )));
    assert!(!is_cancel(escape_event(
        iced::Event::Keyboard(keyboard::Event::ModifiersChanged(Modifiers::empty())),
        event::Status::Ignored,
        window
    )));
}

#[test]
fn the_panel_listens_for_escape_only_while_something_can_be_cancelled() {
    let (mut h, _, _, _, a, _) = move_fixture();
    let _ = h.send(Message::Pressed(node_of(&a)));
    let _ = h.send(Message::Released);
    let idle = h.tree.subscription().units();

    let _ = key(&mut h, TreeKey::Menu);
    assert_eq!(h.tree.subscription().units(), idle + 1, "menu open");
    let _ = h.tree.update(Message::Cancel);
    assert_eq!(h.tree.subscription().units(), idle, "closed again");

    let _ = key(&mut h, TreeKey::Delete);
    assert_eq!(h.tree.subscription().units(), idle + 1, "delete prompt");
    let _ = h.tree.update(Message::Cancel);

    let _ = key(&mut h, TreeKey::Cut);
    assert_eq!(h.tree.subscription().units(), idle + 1, "a cut waits");
    let _ = h.tree.update(Message::Cancel);

    let _ = key(&mut h, TreeKey::Rename);
    assert_eq!(h.tree.subscription().units(), idle + 1, "rename");
    let _ = h.tree.update(Message::Cancel);
    assert_eq!(h.tree.subscription().units(), idle);
}

/// How many controls Tab can reach in the panel's view.
fn tab_stops(view: Element<'_, Message>) -> usize {
    use iced::advanced::widget::{Operation, operation::focusable};
    use iced_runtime::user_interface::{Cache, UserInterface};

    struct Count(usize);
    impl Operation for Count {
        fn focusable(
            &mut self,
            _: Option<&widget::Id>,
            _: iced::Rectangle,
            _: &mut dyn focusable::Focusable,
        ) {
            self.0 += 1;
        }

        fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
            operate(self);
        }
    }

    let mut renderer = crate::widgets::test_support::renderer();
    let mut ui = UserInterface::build(
        view,
        iced::Size::new(900.0, 700.0),
        Cache::default(),
        &mut renderer,
    );
    let mut count = Count(0);
    ui.operate(&renderer, &mut count);
    count.0
}

#[test]
fn the_header_and_every_prompt_button_are_tab_stops() {
    // Nothing selected: the five header buttons, the search box, the row list and the
    // history's divider.
    let (mut h, _, _, _, a, _) = move_fixture();
    assert_eq!(tab_stops(h.tree.content()), 8);

    // A selection adds nothing: Connect and Move live on the keyboard and in the menus.
    let _ = h.send(Message::Pressed(node_of(&a)));
    assert_eq!(tab_stops(h.tree.content()), 8);

    // The floating menu adds none: it owns the keys while it is open.
    let _ = key(&mut h, TreeKey::Menu);
    assert_eq!(tab_stops(h.tree.content()), 8);
    let _ = h.tree.update(Message::Cancel);

    // The delete question is a popup over the window: Cancel and Delete are its stops, the
    // panel gains none.
    let _ = key(&mut h, TreeKey::Delete);
    assert_eq!(tab_stops(h.tree.content()), 8);
    assert_eq!(tab_stops(h.tree.delete_popup().expect("asking").view()), 2);
    let _ = h.tree.update(Message::Cancel);

    // A notice adds Dismiss; typing in the search box adds Clear.
    h.tree.notice = Some("notice".into());
    assert_eq!(tab_stops(h.tree.content()), 9);
    let _ = h.send(Message::SearchChanged("alpha".into()));
    assert_eq!(tab_stops(h.tree.content()), 10);

    // A hidden history takes its divider along.
    let _ = h.tree.set_history_shown(false);
    assert_eq!(tab_stops(h.tree.content()), 9);
}

/// How many pixels of `pixels` (RGBA) are `color`, give or take one level per channel.
fn pixels_of(pixels: &[u8], color: iced::Color) -> usize {
    let [r, g, b, _] = color.into_rgba8();
    pixels
        .as_chunks::<4>()
        .0
        .iter()
        .filter(|px| {
            [(px[0], r), (px[1], g), (px[2], b)]
                .iter()
                .all(|(seen, want)| seen.abs_diff(*want) <= 1)
        })
        .count()
}

#[test]
fn a_notice_is_drawn_on_the_danger_card_until_it_is_dismissed() {
    for app_theme in crate::theme::ThemeCatalog::builtin().themes() {
        let theme = app_theme.iced();
        let danger = theme::Derived::danger_card(&theme).color;
        let (mut h, ..) = move_fixture();
        let drawn = |h: &Harness| Probe::new(h.tree.content()).pixels(&theme);

        assert_eq!(
            pixels_of(&drawn(&h), danger),
            0,
            "{}: no strip without a notice",
            app_theme.id
        );

        h.tree.notice = Some("The folder cannot move there".into());
        assert!(
            pixels_of(&drawn(&h), danger) > 100,
            "{}: the strip is danger-filled",
            app_theme.id
        );

        let _ = h.send(Message::DismissNotice);
        assert!(h.tree.notice.is_none());
        assert_eq!(pixels_of(&drawn(&h), danger), 0, "{}", app_theme.id);
    }
}

fn header_names(tree: &SessionTree) -> Vec<(String, String)> {
    collect::<ControlName, Message>(tree.content())
        .into_iter()
        .inspect(|name| assert!(!name.labelled, "icon only: {name:?}"))
        .map(|name| (name.glyph, name.name))
        .collect()
}

fn icon_named(icon: Icon, name: &str) -> (String, String) {
    (icon.glyph().to_string(), name.to_owned())
}

#[test]
fn the_header_is_the_five_named_icon_buttons_in_order_above_the_search_box() {
    let (mut h, ..) = move_fixture();
    // The history's divider is the panel's only other named control.
    let _ = h.tree.set_history_shown(false);

    assert_eq!(
        header_names(&h.tree),
        [
            icon_named(Icon::PinOff, strings::SESSION_HEADER_UNPIN),
            icon_named(Icon::FolderPlus, strings::TREE_NEW_FOLDER),
            icon_named(Icon::ChevronsDown, strings::TREE_EXPAND_ALL),
            icon_named(Icon::ChevronsUp, strings::TREE_COLLAPSE_ALL),
            icon_named(Icon::Plus, strings::TREE_NEW_SESSION),
        ],
        "no Move up, Move down or Connect selected button"
    );

    // The search box is the focusable right after the five buttons.
    let mut probe = Probe::new(h.tree.content());
    for _ in 0..5 {
        let _ = probe.apply(widget::operation::focus_next::<Message>());
        assert_ne!(probe.focused(), Some(named(SEARCH_ID)));
    }
    let _ = probe.apply(widget::operation::focus_next::<Message>());
    assert_eq!(probe.focused(), Some(named(SEARCH_ID)));
}

#[test]
fn the_header_buttons_send_the_messages_they_are_named_for() {
    let (h, ..) = move_fixture();
    let sent: Vec<String> = Probe::new(PanelHost::<crate::app::Message>::view(&h.tree))
        .activate_each(iced::keyboard::key::Named::Enter)
        .into_iter()
        .take(5)
        .map(|messages| format!("{messages:?}"))
        .collect();

    assert_eq!(
        sent,
        [
            "[Panels(TogglePinned(PanelId(\"session-tree\")))]",
            "[SessionTree(NewFolder)]",
            "[SessionTree(ExpandAll)]",
            "[SessionTree(CollapseAll)]",
            "[SessionTree(NewSession)]",
        ]
    );
}

#[test]
fn the_pin_button_flips_the_dock_pin_and_follows_it() {
    let mut panels = Panels::<crate::app::Message>::default();
    panels
        .register(SessionTree::new(), Slot::Left)
        .expect("left");
    let id = SessionTree::panel_id();
    let _ = panels.sync();
    assert!(panels.dock().is_pinned(&id));
    let pin_face = |panels: &Panels<crate::app::Message>| {
        let tree = panels.host::<SessionTree>(&id).expect("the tree");
        header_names(tree).remove(0)
    };
    assert_eq!(
        pin_face(&panels),
        icon_named(Icon::PinOff, strings::SESSION_HEADER_UNPIN)
    );

    let tree = panels.host::<SessionTree>(&id).expect("the tree");
    let mut pressed = Probe::new(PanelHost::<crate::app::Message>::view(tree))
        .activate_each(iced::keyboard::key::Named::Enter)
        .remove(0);
    let Some(crate::app::Message::Panels(message)) = pressed.pop() else {
        panic!("the pin button sends the dock message");
    };
    let _ = panels.update(message);

    assert!(!panels.dock().is_pinned(&id), "the dock auto-hides it");
    assert_eq!(
        pin_face(&panels),
        icon_named(Icon::Pin, strings::SESSION_HEADER_PIN)
    );
}

#[test]
fn a_plain_press_on_a_row_shows_no_top_level_strip_until_the_pointer_leaves_it() {
    let (mut h, _, _, _, a, _) = move_fixture();

    let _ = h.send(Message::Pressed(node_of(&a)));
    assert!(!h.tree.shows_top_level_drop(), "a click is not a drag");
    let _ = h.send(Message::Released);

    begin_drag(&mut h, node_of(&a));
    let _ = h.send(Message::Exited(DropTarget::Node(node_of(&a))));
    assert!(h.tree.shows_top_level_drop(), "the pointer left the row");
    let _ = h.send(Message::Entered(DropTarget::TopLevel));
    assert!(
        h.tree.shows_top_level_drop(),
        "still dragging over a target"
    );
    let _ = h.send(Message::Released);
    assert!(!h.tree.shows_top_level_drop(), "the drag ended");
}

#[test]
fn dropping_a_session_with_a_missing_folder_on_the_top_level_clears_its_stored_folder() {
    let orphan = session("orphan", FolderId::random(), "10.0.0.9", &[]);
    let mut h = Harness::new(&[], std::slice::from_ref(&orphan));
    assert_eq!(h.names(), ["orphan"], "it shows at the top level");

    drag(&mut h, node_of(&orphan), DropTarget::TopLevel);

    assert_eq!(h.stored().sessions[0].folder, None);
    assert!(h.tree.notice.is_none());
}

/// `Prod` holds `own` sessions and a `Sub` folder with `nested` more; `Empty` holds only an
/// empty folder.
struct ConnectTree {
    h: Harness,
    prod: Folder,
    sub: Folder,
    empty: Folder,
    own: Vec<Session>,
    nested: Vec<Session>,
}

fn connect_tree(own: usize, nested: usize) -> ConnectTree {
    let prod = folder("Prod", None);
    let sub = folder("Sub", Some(prod.id));
    let empty = folder("Empty", None);
    let hollow = folder("Hollow", Some(empty.id));
    let make = |prefix: &str, count: usize, parent: &Folder| -> Vec<Session> {
        (0..count)
            .map(|n| session(&format!("{prefix}{n:02}"), parent.id, "10.0.0.1", &[]))
            .collect()
    };
    let own = make("own", own, &prod);
    let nested = make("sub", nested, &sub);
    let sessions: Vec<Session> = own.iter().chain(&nested).cloned().collect();
    let h = Harness::new(
        &[prod.clone(), sub.clone(), empty.clone(), hollow],
        &sessions,
    );
    ConnectTree {
        h,
        prod,
        sub,
        empty,
        own,
        nested,
    }
}

fn connects(ids: impl IntoIterator<Item = SessionId>) -> Vec<Action> {
    ids.into_iter().map(Action::Connect).collect()
}

fn ids_of(sessions: &[Session]) -> Vec<SessionId> {
    sessions.iter().map(|session| session.id).collect()
}

/// Every text of the connect question.
fn connect_texts(h: &Harness) -> Vec<String> {
    let popup = h.tree.connect_popup().expect("a connect question");
    crate::credential_origin::probe::texts(popup.view())
}

fn connect_controls(h: &Harness) -> usize {
    let popup = h.tree.connect_popup().expect("a connect question");
    Probe::new(popup.view()).focusable_count()
}

#[test]
fn the_folder_menu_leads_with_connect_to_all_sessions_and_sessions_do_not_offer_it() {
    let mut t = connect_tree(0, 2);

    let _ = t.h.send(Message::OpenMenu(NodeId::Folder(t.prod.id)));
    assert_eq!(
        menu_labels(&t.h).first().map(String::as_str),
        Some("Connect to all sessions")
    );
    assert!(
        enabled(&t.h, "Connect to all sessions"),
        "its sessions are only in a subfolder"
    );

    let _ = t.h.send(Message::OpenMenu(NodeId::Folder(t.empty.id)));
    assert!(!enabled(&t.h, "Connect to all sessions"));
    let reason = menu_nodes(&t.h).into_iter().find_map(|node| match node {
        MenuNode::Item { label, reason, .. } if label == "Connect to all sessions" => reason,
        _ => None,
    });
    assert_eq!(
        reason.as_deref(),
        Some(strings::TREE_MENU_NO_SESSIONS_IN_FOLDER)
    );

    let _ = t.h.send(Message::OpenMenu(node_of(&t.nested[0])));
    assert!(!menu_labels(&t.h).contains(&"Connect to all sessions".to_owned()));
    let _ = t.h.send(Message::OpenPanelMenu(Point::new(4.0, 4.0)));
    assert!(!menu_labels(&t.h).contains(&"Connect to all sessions".to_owned()));
}

#[test]
fn a_folder_without_sessions_in_subfolders_connects_its_own_at_once() {
    let mut t = connect_tree(3, 0);

    let actions = choose(
        &mut t.h,
        NodeId::Folder(t.prod.id),
        MenuCommand::ConnectFolder,
    );

    assert_eq!(actions, connects(ids_of(&t.own)));
    assert!(t.h.tree.connect_popup().is_none());
    let none = choose(
        &mut t.h,
        NodeId::Folder(t.empty.id),
        MenuCommand::ConnectFolder,
    );
    assert!(none.is_empty() && t.h.tree.connect_popup().is_none());
}

#[test]
fn more_sessions_than_the_setting_are_confirmed_with_their_count_first() {
    let mut t = connect_tree(6, 0);

    let asked = choose(
        &mut t.h,
        NodeId::Folder(t.prod.id),
        MenuCommand::ConnectFolder,
    );

    assert!(asked.is_empty(), "nothing connects before the answer");
    let texts = connect_texts(&t.h);
    assert!(
        texts.contains(&"Connect to 6 sessions?".to_owned()),
        "{texts:?}"
    );
    assert!(texts.contains(&strings::TREE_CONNECT_CONFIRM.to_owned()));
    assert!(
        !texts.iter().any(|text| text.starts_with("Direct")),
        "{texts:?}"
    );
    assert_eq!(connect_controls(&t.h), 2, "Cancel and Connect");

    let connected = t.h.send(Message::ConnectPick(ConnectScope::All));

    assert_eq!(connected, connects(ids_of(&t.own)));
    assert!(t.h.tree.connect.is_none());
}

#[test]
fn the_confirmation_boundary_is_the_setting() {
    for (count, above, asks) in [(5, 5, false), (6, 5, true), (30, 0, false), (3, 2, true)] {
        let mut t = connect_tree(count, 0);
        t.h.tree.set_confirm_connect_above(above);

        let actions = choose(
            &mut t.h,
            NodeId::Folder(t.prod.id),
            MenuCommand::ConnectFolder,
        );

        assert_eq!(
            t.h.tree.connect.is_some(),
            asks,
            "{count} sessions above {above}"
        );
        assert_eq!(actions.len(), if asks { 0 } else { count });
    }
}

#[test]
fn subfolder_sessions_make_the_folder_ask_which_set_whatever_the_setting() {
    for (own, nested, above) in [(3, 6, 5), (1, 1, 5), (1, 1, 0)] {
        let mut t = connect_tree(own, nested);
        t.h.tree.set_confirm_connect_above(above);

        let asked = choose(
            &mut t.h,
            NodeId::Folder(t.prod.id),
            MenuCommand::ConnectFolder,
        );

        assert!(asked.is_empty());
        let texts = connect_texts(&t.h);
        let expected = [
            strings::connect_scope_prompt("Prod", own, own + nested),
            strings::connect_scope_direct(own),
            strings::connect_scope_all(own + nested),
        ];
        for text in expected {
            assert!(texts.contains(&text), "{text:?} in {texts:?}");
        }
        assert_eq!(connect_controls(&t.h), 3, "Cancel, Direct and All");
    }
}

#[test]
fn picking_a_scope_connects_exactly_that_set_without_a_second_question() {
    let mut t = connect_tree(3, 6);
    let _ = t.h.send(Message::ToggleFolder(t.sub.id));
    let all = t.h.tree.model.sessions_under(t.prod.id);
    assert_eq!(all.len(), 9);

    let _ = choose(
        &mut t.h,
        NodeId::Folder(t.prod.id),
        MenuCommand::ConnectFolder,
    );
    let direct = t.h.send(Message::ConnectPick(ConnectScope::Direct));
    assert_eq!(direct, connects(ids_of(&t.own)));
    assert!(t.h.tree.connect.is_none(), "no second question");

    let _ = choose(
        &mut t.h,
        NodeId::Folder(t.prod.id),
        MenuCommand::ConnectFolder,
    );
    let everything = t.h.send(Message::ConnectPick(ConnectScope::All));
    assert_eq!(
        everything,
        connects(all),
        "display order, the collapsed subfolder included"
    );
    assert!(
        t.h.tree.connect.is_none(),
        "above the setting, still no second question"
    );
}

#[test]
fn cancelling_or_escape_connects_nothing() {
    let mut t = connect_tree(3, 6);
    let folder = NodeId::Folder(t.prod.id);

    let _ = choose(&mut t.h, folder, MenuCommand::ConnectFolder);
    assert!(t.h.send(Message::ConnectCancel).is_empty());
    assert!(t.h.tree.connect.is_none());

    let _ = choose(&mut t.h, folder, MenuCommand::ConnectFolder);
    assert!(t.h.send(Message::Cancel).is_empty());
    assert!(t.h.tree.connect.is_none());
}

#[test]
fn a_folder_with_only_subfolder_sessions_cannot_connect_its_own() {
    let mut t = connect_tree(0, 4);

    let _ = choose(
        &mut t.h,
        NodeId::Folder(t.prod.id),
        MenuCommand::ConnectFolder,
    );

    assert_eq!(connect_controls(&t.h), 2, "the Direct button is disabled");
    assert!(
        connect_texts(&t.h).contains(&strings::connect_scope_direct(0)),
        "it still shows both counts"
    );
    assert!(
        t.h.send(Message::ConnectPick(ConnectScope::Direct))
            .is_empty()
    );
}

/// Reloads the store without `gone`, as a deletion by another process would.
fn reload_without(h: &mut Harness, gone: &[SessionId]) {
    let mut snapshot = h.stored();
    snapshot
        .sessions
        .retain(|session| !gone.contains(&session.id));
    let _ = h.send(Message::Loaded(Arc::new(Ok(snapshot))));
}

#[test]
fn the_question_follows_sessions_that_disappear_while_it_is_open() {
    let mut t = connect_tree(3, 6);
    let _ = choose(
        &mut t.h,
        NodeId::Folder(t.prod.id),
        MenuCommand::ConnectFolder,
    );

    reload_without(&mut t.h, &ids_of(&t.nested[..2]));
    let texts = connect_texts(&t.h);
    assert!(texts.contains(&strings::connect_scope_all(7)), "{texts:?}");

    reload_without(&mut t.h, &ids_of(&t.nested));
    let texts = connect_texts(&t.h);
    assert!(
        texts.contains(&"Connect to 3 sessions?".to_owned()),
        "the subfolder is empty now, so it is a plain confirmation: {texts:?}"
    );
    let picked = t.h.send(Message::ConnectPick(ConnectScope::All));
    assert_eq!(picked, connects(ids_of(&t.own)));

    let mut t = connect_tree(3, 6);
    let _ = choose(
        &mut t.h,
        NodeId::Folder(t.prod.id),
        MenuCommand::ConnectFolder,
    );
    let everything: Vec<_> = ids_of(&t.own)
        .into_iter()
        .chain(ids_of(&t.nested))
        .collect();
    reload_without(&mut t.h, &everything);
    assert!(t.h.tree.connect.is_none(), "nothing is left to ask about");
}

#[test]
fn a_session_deleted_while_the_question_is_open_is_not_connected() {
    let mut t = connect_tree(3, 6);
    let _ = choose(
        &mut t.h,
        NodeId::Folder(t.prod.id),
        MenuCommand::ConnectFolder,
    );
    let gone = t.own[1].id;

    reload_without(&mut t.h, &[gone]);
    let picked = t.h.send(Message::ConnectPick(ConnectScope::Direct));

    assert_eq!(picked, connects([t.own[0].id, t.own[2].id]));
}

#[test]
fn connecting_a_selection_asks_above_the_setting_and_ignores_folders() {
    let mut t = connect_tree(6, 0);
    let sessions: Vec<NodeId> = t.own.iter().map(node_of).collect();
    let mut selection = sessions.clone();
    selection.push(NodeId::Folder(t.empty.id));
    ctrl_select(&mut t.h, &selection);

    let asked = choose(&mut t.h, sessions[0], MenuCommand::ConnectSelected);

    assert!(asked.is_empty());
    assert!(connect_texts(&t.h).contains(&"Connect to 6 sessions?".to_owned()));
    let _ = t.h.send(Message::ConnectCancel);

    let by_enter = t.h.connect_through_menu(sessions[0]);
    assert!(by_enter.is_empty(), "Connect inside a selection asks too");
    let picked = t.h.send(Message::ConnectPick(ConnectScope::All));
    assert_eq!(picked, connects(ids_of(&t.own)));
}

#[test]
fn one_session_and_a_small_selection_never_ask() {
    let mut t = connect_tree(6, 0);
    t.h.tree.set_confirm_connect_above(1);
    let [first, second, ..] = t.own.as_slice() else {
        panic!("six sessions");
    };

    assert_eq!(
        t.h.connect_through_menu(node_of(first)),
        connects([first.id])
    );
    ctrl_select(&mut t.h, &[node_of(first), node_of(second)]);
    let asked = choose(&mut t.h, node_of(first), MenuCommand::ConnectSelected);
    assert!(asked.is_empty(), "two sessions are above 1");
    let _ = t.h.send(Message::ConnectCancel);

    let _ = t.h.send(Message::Pressed(node_of(second)));
    let _ = t.h.send(Message::Released);
    let one = choose(&mut t.h, node_of(second), MenuCommand::ConnectSelected);
    assert_eq!(one, connects([second.id]));
}

fn assert_no_stale_drag(h: &mut Harness) {
    drag_pointer(h);
    assert!(h.tree.drag.source().is_none(), "no drag source");
    assert!(!h.tree.shows_top_level_drop(), "no top-level drop");
}

#[test]
fn a_press_left_over_a_hide_is_not_a_drag_when_the_list_is_shown_again() {
    let (mut h, lab, ..) = move_fixture();
    let _ = h.send(Message::Pressed(NodeId::Folder(lab.id)));

    let _ = PanelHost::<crate::app::Message>::visibility_changed(&mut h.tree, false);
    let _ = PanelHost::<crate::app::Message>::visibility_changed(&mut h.tree, true);

    assert_no_stale_drag(&mut h);
}

#[test]
fn a_window_unfocus_ends_a_press_but_an_empty_click_does_not() {
    let (mut h, lab, ..) = move_fixture();
    let _ = h.send(Message::Pressed(NodeId::Folder(lab.id)));
    blur(&mut h, BlurCause::EmptyClick);
    assert!(h.tree.drag.pressed.is_some());

    blur(&mut h, BlurCause::WindowUnfocus);

    assert_no_stale_drag(&mut h);
}

#[test]
fn escape_ends_a_press_and_a_drag() {
    let (mut h, lab, ..) = move_fixture();
    begin_drag(&mut h, NodeId::Folder(lab.id));
    assert!(h.tree.drag.active);

    let _ = h.send(Message::Cancel);

    assert!(h.tree.drag.pressed.is_none());
    assert_no_stale_drag(&mut h);
}

#[test]
fn activating_a_row_or_opening_a_menu_ends_a_press() {
    let (mut h, lab, ..) = move_fixture();
    let _ = h.send(Message::Pressed(NodeId::Folder(lab.id)));
    let _ = h.send(Message::Activated(NodeId::Folder(lab.id)));
    assert_no_stale_drag(&mut h);

    let _ = h.send(Message::Pressed(NodeId::Folder(lab.id)));
    let _ = h.send(Message::OpenMenu(NodeId::Folder(lab.id)));
    assert_no_stale_drag(&mut h);
}

#[test]
fn a_long_host_is_elided_in_a_narrow_tree() {
    use crate::panels::focus_probe::Probe;

    let host = "a-rather-long-host-name.in-a-long-domain.example.net";
    let h = Harness::new(&[], &[test_support::root_session("core", host, &[])]);

    let drawn = Probe::sized(h.tree.content(), iced::Size::new(240.0, 600.0)).texts();

    assert!(drawn.iter().any(|text| text == "core"), "{drawn:?}");
    assert!(
        drawn.iter().any(|text| text
            .strip_suffix('…')
            .is_some_and(|start| !start.is_empty() && host.starts_with(start))),
        "{drawn:?}"
    );
}
