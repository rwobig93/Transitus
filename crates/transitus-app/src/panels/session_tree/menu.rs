//! Context menu commands, their menu entries and the actions each one runs.

use super::*;

/// The commands of the context menu.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MenuCommand {
    Connect,
    /// Asks for a protocol and a credential, then connects the session once with them.
    OneTimeConnect,
    /// Opens the session properties window.
    Edit,
    NewFolder,
    NewSession,
    Copy,
    /// Into the folder of the row, or next to a session; at the top level from the panel menu.
    Paste,
    MoveToFolder,
    MoveUp,
    MoveDown,
    ExpandSubtree,
    CollapseSubtree,
    Duplicate,
    Rename,
    Delete,
    /// Connects the selected sessions; folders in the selection are ignored.
    ConnectSelected,
    /// Edits the selected sessions together; folders in the selection are ignored.
    BulkProperties,
    /// Connects the sessions of the folder, asking first whether to include its subfolders when
    /// they hold sessions.
    ConnectFolder,
    /// Edits every session in the folder and the folders below it together.
    BulkPropertiesFolder,
    /// Deletes every selected row.
    DeleteSelected,
    /// The panel menu's commands act on the whole tree and create at the top level.
    PanelNewFolder,
    PanelNewSession,
    PanelExpandAll,
    PanelCollapseAll,
}

/// Commands shown together; a separator line sits between two groups.
pub(super) type Group = &'static [MenuCommand];

impl MenuCommand {
    /// The commands offered for a node, in menu order, split into groups.
    pub(super) const fn for_node(node: NodeId) -> &'static [Group] {
        match node {
            NodeId::Session(_) => &[
                &[
                    Self::Connect,
                    Self::OneTimeConnect,
                    Self::Rename,
                    Self::Edit,
                ],
                &[
                    Self::Copy,
                    Self::Duplicate,
                    Self::MoveUp,
                    Self::MoveDown,
                    Self::MoveToFolder,
                ],
                &[Self::Delete],
            ],
            NodeId::Folder(_) => &[
                &[
                    Self::ConnectFolder,
                    Self::NewSession,
                    Self::NewFolder,
                    Self::Rename,
                    Self::BulkPropertiesFolder,
                ],
                &[
                    Self::Copy,
                    Self::Paste,
                    Self::CollapseSubtree,
                    Self::ExpandSubtree,
                    Self::MoveUp,
                    Self::MoveDown,
                    Self::MoveToFolder,
                ],
                &[Self::Delete],
            ],
        }
    }

    /// The commands offered inside a selection of several rows, in menu order, split into groups.
    pub(super) const fn for_selection() -> &'static [Group] {
        &[
            &[Self::ConnectSelected, Self::BulkProperties],
            &[Self::MoveToFolder],
            &[Self::DeleteSelected],
        ]
    }

    /// The commands of the menu on empty space, in menu order, split into groups.
    pub(super) const fn for_panel() -> &'static [Group] {
        &[&[
            Self::PanelNewFolder,
            Self::PanelNewSession,
            Self::Paste,
            Self::PanelExpandAll,
            Self::PanelCollapseAll,
        ]]
    }

    /// Every command of `groups` in menu order.
    #[cfg(test)]
    pub(super) fn flatten(groups: &[Group]) -> impl Iterator<Item = MenuCommand> + '_ {
        groups.iter().flat_map(|group| group.iter().copied())
    }

    /// Joins the entries of each group with one separator between neighbouring non-empty groups,
    /// never leading, trailing or doubled.
    pub(super) fn separated<M>(
        groups: impl IntoIterator<Item = Vec<MenuEntry<M>>>,
    ) -> Vec<MenuEntry<M>> {
        let mut entries = Vec::new();
        for group in groups.into_iter().filter(|group| !group.is_empty()) {
            if !entries.is_empty() {
                entries.push(MenuEntry::Separator);
            }
            entries.extend(group);
        }
        entries
    }
}

/// What an open menu belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum MenuTarget {
    Row(NodeId),
    /// The empty space of the panel.
    Panel,
    /// A row of the session history.
    History(SessionId),
}

impl SessionTree {
    pub(super) fn menu_command(&mut self, command: MenuCommand) -> Outcome {
        match self.menu.take() {
            Some(MenuTarget::Row(node)) => self.row_command(command, node),
            Some(MenuTarget::Panel) => self.panel_command(command),
            // The history's items send their own messages.
            Some(MenuTarget::History(_)) | None => Outcome::none(),
        }
    }

    pub(super) fn row_command(&mut self, command: MenuCommand, node: NodeId) -> Outcome {
        match (command, node) {
            (MenuCommand::Connect, NodeId::Session(_)) => self.connect_node(node),
            (MenuCommand::OneTimeConnect, NodeId::Session(id)) => {
                Outcome::actions(vec![Action::ChooseOneTimeConnect(id)])
            }
            (MenuCommand::Edit, NodeId::Session(id)) => Outcome::actions(vec![Action::Edit(id)]),
            (MenuCommand::NewFolder, NodeId::Folder(id)) => self.create_folder(Some(id)),
            (MenuCommand::NewSession, NodeId::Folder(id)) => {
                Outcome::actions(vec![Action::NewSession { folder: Some(id) }])
            }
            (MenuCommand::Copy, node) => Self::refocus_tree(self.fill_clip(ClipMode::Copy, node)),
            (MenuCommand::Paste, node) => Self::refocus_tree(self.paste(DropTarget::Node(node))),
            (MenuCommand::MoveToFolder, node) => {
                let request = self.model.move_request(self.nodes_for(node));
                Outcome::actions(vec![Action::ChooseFolder(request)])
            }
            (MenuCommand::MoveUp, node) => self.move_sibling_of(node, Direction::Up),
            (MenuCommand::MoveDown, node) => self.move_sibling_of(node, Direction::Down),
            (MenuCommand::ExpandSubtree, NodeId::Folder(id)) => {
                self.model.expand_subtree(id);
                Self::refocus_tree(Outcome::task(self.refresh_rows()))
            }
            (MenuCommand::CollapseSubtree, NodeId::Folder(id)) => {
                self.model.collapse_subtree(id);
                Self::refocus_tree(Outcome::task(self.refresh_rows()))
            }
            (MenuCommand::Duplicate, NodeId::Session(_)) => {
                Self::refocus_tree(self.duplicate(node))
            }
            (MenuCommand::Rename, node) => match self.model.name_of(node).map(str::to_owned) {
                Some(name) => Outcome::task(self.begin_rename(node, name)),
                None => Outcome::none(),
            },
            (MenuCommand::Delete | MenuCommand::DeleteSelected, node) => {
                Outcome::task(self.request_delete(node))
            }
            (MenuCommand::ConnectSelected, _) => {
                let selected = self.selection.sessions(&self.rows);
                self.connect_many(selected)
            }
            (MenuCommand::ConnectFolder, NodeId::Folder(id)) => self.connect_folder(id),
            (MenuCommand::BulkProperties, _) => {
                let targets = self.selection.bulk_targets(&self.rows, &self.model);
                Outcome::actions(vec![match targets.sessions.as_slice() {
                    // One session is not a bulk edit.
                    [only] => Action::Edit(*only),
                    _ if targets.folders == 0 => Action::BulkEdit(targets.sessions),
                    _ => Action::BulkEditFolders {
                        sessions: targets.sessions,
                        folders: targets.folders,
                    },
                }])
            }
            (MenuCommand::BulkPropertiesFolder, NodeId::Folder(id)) => {
                let BulkTargets { sessions, folders } =
                    self.model.bulk_targets(&[NodeId::Folder(id)]);
                Outcome::actions(vec![Action::BulkEditFolders { sessions, folders }])
            }
            // A command the node's menu never offers.
            (
                MenuCommand::Connect
                | MenuCommand::OneTimeConnect
                | MenuCommand::Edit
                | MenuCommand::Duplicate,
                NodeId::Folder(_),
            )
            | (
                MenuCommand::NewFolder
                | MenuCommand::NewSession
                | MenuCommand::BulkPropertiesFolder
                | MenuCommand::ConnectFolder,
                NodeId::Session(_),
            )
            | (MenuCommand::ExpandSubtree | MenuCommand::CollapseSubtree, NodeId::Session(_))
            | (
                MenuCommand::PanelNewFolder
                | MenuCommand::PanelNewSession
                | MenuCommand::PanelExpandAll
                | MenuCommand::PanelCollapseAll,
                _,
            ) => Outcome::none(),
        }
    }

    pub(super) fn panel_command(&mut self, command: MenuCommand) -> Outcome {
        match command {
            MenuCommand::PanelNewFolder => self.create_folder(None),
            MenuCommand::PanelNewSession => {
                Outcome::actions(vec![Action::NewSession { folder: None }])
            }
            MenuCommand::Paste => Self::refocus_tree(self.paste(DropTarget::TopLevel)),
            MenuCommand::PanelExpandAll => Self::refocus_tree(self.handle(Message::ExpandAll)),
            MenuCommand::PanelCollapseAll => Self::refocus_tree(self.handle(Message::CollapseAll)),
            // A command the panel's menu never offers.
            _ => Outcome::none(),
        }
    }

    /// Opens the menu of `node` at `at` in its row, or below the row.
    pub(super) fn open_menu(&mut self, node: NodeId, at: Option<Point>) {
        self.focus = Some(node);
        if !self.selection.contains(node) {
            self.selection.select_only(node);
        }
        self.menu = Some(MenuTarget::Row(node));
        self.menu_at = at;
        self.rename = None;
    }

    /// Wraps the row of `node` in the context menu. Only the row the menu is open on is given
    /// the open state and the items, so a long list builds none for rows that cannot show them.
    pub(super) fn with_row_menu<'a>(
        &self,
        node: NodeId,
        line: Element<'a, Message>,
    ) -> Element<'a, Message> {
        let mut state = ContextMenuState::new(TREE_ID);
        let mut entries = Vec::new();
        if self.menu == Some(MenuTarget::Row(node)) {
            match self.menu_at {
                Some(at) => state.open_at(at),
                None => state.open_on_content(),
            }
            let groups = if self.is_multi(node) {
                MenuCommand::for_selection()
            } else {
                MenuCommand::for_node(node)
            };
            entries = self.menu_entries(groups, Some(node));
        }
        context_menu(line, entries, &state)
            .on_open(move |at| Message::OpenMenuAt(node, at))
            .on_close(Message::CloseMenu)
            .into()
    }

    /// Wraps the list in the menu of its empty space. The rows' own menus take their right
    /// clicks first, so this one only hears the clicks that land between and below them.
    pub(super) fn with_panel_menu<'a>(&self, list: Element<'a, Message>) -> Element<'a, Message> {
        let mut state = ContextMenuState::new(TREE_ID);
        let mut entries = Vec::new();
        if self.menu == Some(MenuTarget::Panel) {
            if let Some(at) = self.menu_at {
                state.open_at(at);
            }
            entries = self.menu_entries(MenuCommand::for_panel(), None);
        }
        context_menu(list, entries, &state)
            .on_open(Message::OpenPanelMenu)
            .on_close(Message::CloseMenu)
            .into()
    }

    /// The menu entries of `groups`, separated by lines. `node` is the row the menu belongs to,
    /// none for the panel menu.
    pub(super) fn menu_entries(
        &self,
        groups: &[Group],
        node: Option<NodeId>,
    ) -> Vec<MenuEntry<Message>> {
        MenuCommand::separated(groups.iter().map(|group| {
            group
                .iter()
                .map(|command| self.menu_item(*command, node).into())
                .collect()
        }))
    }

    pub(super) fn menu_item(
        &self,
        command: MenuCommand,
        node: Option<NodeId>,
    ) -> MenuItem<Message> {
        let mut item = MenuItem::new(strings::menu_label(command), Message::Menu(command));
        if let Some(keys) = strings::menu_shortcut(command) {
            item = item.shortcut(keys);
        }
        match command {
            MenuCommand::Paste if self.clip.is_none() => item
                .enabled(false)
                .disabled_reason(strings::TREE_MENU_NOTHING_COPIED),
            MenuCommand::ConnectSelected if self.selection.sessions(&self.rows).is_empty() => item
                .enabled(false)
                .disabled_reason(strings::TREE_MENU_NO_SESSION_SELECTED),
            MenuCommand::BulkProperties
                if self
                    .selection
                    .bulk_targets(&self.rows, &self.model)
                    .sessions
                    .is_empty() =>
            {
                item.enabled(false)
                    .disabled_reason(strings::TREE_MENU_NO_SESSIONS_IN_SELECTION)
            }
            MenuCommand::ConnectFolder | MenuCommand::BulkPropertiesFolder if matches!(node, Some(NodeId::Folder(id)) if self.model.sessions_under(id).is_empty()) => {
                item.enabled(false)
                    .disabled_reason(strings::TREE_MENU_NO_SESSIONS_IN_FOLDER)
            }
            MenuCommand::MoveUp => item.enabled(self.can_move(node, Direction::Up)),
            MenuCommand::MoveDown => item.enabled(self.can_move(node, Direction::Down)),
            _ => item,
        }
    }

    pub(super) fn can_move(&self, node: Option<NodeId>, direction: Direction) -> bool {
        node.is_some_and(|node| self.model.can_move(node, direction))
    }
}
