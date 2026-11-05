//! The context menu of the file lists and of the typed-path pane.
//!
//! A right press on a row selects it and opens a menu of what the toolbar buttons do for the
//! selection; the Menu key or Shift+F10 in a focused list opens the same menu below the selected
//! row. Every item is the message of the matching button or key, so the menu adds no way to
//! reach anything the buttons cannot. What the pane cannot do is shown disabled with the reason.
//!
//! One menu is open at a time. Only the row it belongs to (the selected row of the pane that
//! opened it) is given the open state and the items; every other row is wrapped with a closed
//! menu, so a big folder builds no items for rows that cannot show them.

use iced::advanced::widget::Id;
use iced::{Element, Point, Task};
use transitus_ssh::sftp::EntryKind;

use super::{FileAction, FileBrowser, Message, RemoteChange, Side};
use crate::strings;
use crate::widgets::context_menu::{ContextMenuState, MenuEntry, MenuItem, context_menu};

/// What an open menu belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum MenuTarget {
    /// The selected row of a file list.
    Row(Side),
    /// The pane of a server without SFTP, which has no rows.
    Typed,
}

/// The browser's side of the context menu: which menu is open and its state.
#[derive(Debug)]
pub(super) struct PanelMenu {
    open: Option<(MenuTarget, ContextMenuState)>,
    /// The state of every menu that is not open.
    closed: ContextMenuState,
    /// An item was chosen, so it has already put keyboard focus where it wants it.
    activated: bool,
}

impl PanelMenu {
    pub fn new() -> Self {
        Self {
            open: None,
            closed: ContextMenuState::new(Id::new("sftp-menu-closed")),
            activated: false,
        }
    }

    pub fn target(&self) -> Option<MenuTarget> {
        self.open.as_ref().map(|(target, _)| *target)
    }

    pub fn is_open(&self) -> bool {
        self.open.is_some()
    }

    /// Opens the menu of `target` at `at`, relative to the row (or pane) it was opened on.
    /// `origin` gets keyboard focus back when the menu is dismissed.
    pub fn open_at(&mut self, target: MenuTarget, origin: Id, at: Point) {
        let mut state = ContextMenuState::new(origin);
        state.open_at(at);
        self.open = Some((target, state));
        self.activated = false;
    }

    /// Opens the menu of `target` below the row it is drawn on.
    pub fn open_on_content(&mut self, target: MenuTarget, origin: Id) {
        let mut state = ContextMenuState::new(origin);
        state.open_on_content();
        self.open = Some((target, state));
        self.activated = false;
    }

    /// Notes that a menu item was chosen.
    pub fn activated(&mut self) {
        self.activated = true;
    }

    /// The state to draw `target` with: the open one, or a closed one.
    fn state_for(&self, target: MenuTarget) -> &ContextMenuState {
        match &self.open {
            Some((open, state)) if *open == target => state,
            _ => &self.closed,
        }
    }

    /// Closes the menu. The task gives keyboard focus back to the widget that had it, unless an
    /// item was chosen: the item has moved focus where its action needs it.
    pub fn close(&mut self) -> Task<Message> {
        let task = match self.open.take() {
            Some((_, mut state)) if !self.activated => state.close(),
            _ => Task::none(),
        };
        self.activated = false;
        task
    }
}

impl Message {
    /// Whether the message is what a menu item sends. Nothing but a menu item or a button sends
    /// them, so one arriving while the menu is open is the item chosen.
    pub(super) fn is_menu_item(&self) -> bool {
        matches!(
            self,
            Self::OpenSelected(_)
                | Self::File(..)
                | Self::Transfer(_)
                | Self::RenameStart(_)
                | Self::DeleteStart(_)
                | Self::NewFolderStart(_)
                | Self::ChmodFocus
        )
    }
}

/// `item`, disabled with `reason` when there is one.
fn gated(item: MenuItem<Message>, reason: Option<&'static str>) -> MenuEntry<Message> {
    match reason {
        Some(reason) => item.enabled(false).disabled_reason(reason).into(),
        None => item.into(),
    }
}

impl FileBrowser {
    /// Wraps the row of entry `name` in the context menu. The menu is open on the menu row (the
    /// cursor row of the selection) of the pane that opened it.
    pub(super) fn with_row_menu<'a>(
        &'a self,
        side: Side,
        name: &str,
        menu_row: bool,
        row: Element<'a, Message>,
    ) -> Element<'a, Message> {
        let target = MenuTarget::Row(side);
        let entries = if menu_row && self.menu.target() == Some(target) {
            self.menu_entries(target)
        } else {
            Vec::new()
        };
        let state = if menu_row {
            self.menu.state_for(target)
        } else {
            &self.menu.closed
        };
        let name = name.to_owned();
        context_menu(row, entries, state)
            .on_open(move |at| Message::ContextOpen(side, Some(name.clone()), at))
            .on_close(Message::ContextClose)
            .into()
    }

    /// Wraps the pane of a server without SFTP in the context menu.
    pub(super) fn with_typed_menu<'a>(
        &'a self,
        pane: Element<'a, Message>,
    ) -> Element<'a, Message> {
        let entries = self.menu_entries(MenuTarget::Typed);
        context_menu(pane, entries, self.menu.state_for(MenuTarget::Typed))
            .on_open(|at| Message::ContextOpen(Side::Remote, None, at))
            .on_close(Message::ContextClose)
            .into()
    }

    /// The items of the open menu; none unless it is open for `target`.
    fn menu_entries(&self, target: MenuTarget) -> Vec<MenuEntry<Message>> {
        if self.menu.target() != Some(target) {
            return Vec::new();
        }
        match target {
            MenuTarget::Row(side) => self.row_entries(side),
            MenuTarget::Typed => self.typed_entries(),
        }
    }

    /// Why an item that needs exactly one row is off: several rows are selected.
    fn needs_one(&self, side: Side) -> Option<&'static str> {
        (self.pane(side).selection_len() > 1).then_some(strings::SFTP_MENU_SELECT_ONE)
    }

    /// `label` with the number of selected rows of `side` when it is above one.
    fn count_label(&self, label: &str, side: Side) -> String {
        strings::sftp_menu_count_label(label, self.pane(side).selection_len())
    }

    /// Upload with the number of selected rows; a browser without SFTP uploads one row at a time.
    fn upload_label(&self) -> String {
        if self.is_typed() {
            strings::SFTP_MENU_UPLOAD.to_owned()
        } else {
            self.count_label(strings::SFTP_MENU_UPLOAD, Side::Local)
        }
    }

    /// Why the selection of the local list cannot go up, if it cannot.
    fn upload_blocker(&self) -> Option<&'static str> {
        if self.is_typed() {
            self.typed_path()
                .is_err()
                .then_some(strings::SFTP_MENU_NEEDS_REMOTE_PATH)
        } else {
            self.server
                .path()
                .is_empty()
                .then_some(strings::SFTP_MENU_NO_SERVER_FOLDER)
        }
    }

    /// The menu of the selected row of `side`: open, open with and view, transfer, then what
    /// changes the entry.
    fn row_entries(&self, side: Side) -> Vec<MenuEntry<Message>> {
        let mut entries = vec![
            self.open_item(side),
            self.file_item(
                strings::SFTP_MENU_OPEN_WITH,
                side,
                FileAction::OpenWith,
                None,
            ),
            self.file_item(
                strings::SFTP_MENU_VIEW,
                side,
                FileAction::View,
                Some(strings::SFTP_MENU_VIEW_KEYS),
            ),
            self.transfer_item(side),
            MenuEntry::Separator,
        ];
        entries.extend(self.edit_items(side));
        if side == Side::Remote {
            entries.push(gated(
                MenuItem::new(strings::SFTP_COLUMN_PERMISSIONS, Message::ChmodFocus),
                self.change_blocker(side, RemoteChange::Permissions)
                    .or_else(|| self.needs_one(side)),
            ));
        }
        entries
    }

    /// Open: a folder (or a link, which may lead to one) opens in the pane, a file in its
    /// default application.
    fn open_item(&self, side: Side) -> MenuEntry<Message> {
        let opens = self.pane(side).selected_entry().is_some_and(|entry| {
            matches!(
                entry.kind,
                EntryKind::Dir | EntryKind::Symlink | EntryKind::File
            )
        });
        gated(
            MenuItem::new(strings::SFTP_MENU_OPEN, Message::OpenSelected(side))
                .shortcut(strings::SFTP_MENU_OPEN_KEYS),
            self.needs_one(side)
                .or_else(|| (!opens).then_some(strings::SFTP_MENU_NOT_OPENABLE)),
        )
    }

    /// Open with... and View: only a file can be handed to an application or the viewer.
    fn file_item(
        &self,
        label: &'static str,
        side: Side,
        action: FileAction,
        keys: Option<&'static str>,
    ) -> MenuEntry<Message> {
        let is_file = self
            .pane(side)
            .selected_entry()
            .is_some_and(|entry| entry.kind == EntryKind::File);
        let item = MenuItem::new(label, Message::File(side, action));
        gated(
            match keys {
                Some(keys) => item.shortcut(keys),
                None => item,
            },
            self.needs_one(side)
                .or_else(|| (!is_file).then_some(strings::SFTP_MENU_ONLY_FILES)),
        )
    }

    /// Upload from the local list, Download from the server list.
    fn transfer_item(&self, side: Side) -> MenuEntry<Message> {
        match side {
            Side::Local => gated(
                MenuItem::new(self.upload_label(), Message::Transfer(Side::Local))
                    .shortcut(strings::SFTP_MENU_TRANSFER_KEYS),
                self.upload_blocker(),
            ),
            Side::Remote => MenuItem::new(
                self.count_label(strings::SFTP_MENU_DOWNLOAD, side),
                Message::Transfer(Side::Remote),
            )
            .shortcut(strings::SFTP_MENU_TRANSFER_KEYS)
            .into(),
        }
    }

    /// Rename, Delete and New folder, the buttons under the list.
    fn edit_items(&self, side: Side) -> [MenuEntry<Message>; 3] {
        let no_folder = match side {
            Side::Local => strings::LOCAL_MENU_NO_FOLDER,
            Side::Remote => strings::SFTP_MENU_NO_SERVER_FOLDER,
        };
        [
            gated(
                MenuItem::new(strings::SFTP_RENAME, Message::RenameStart(side))
                    .shortcut(strings::SFTP_MENU_RENAME_KEYS),
                self.change_blocker(side, RemoteChange::Rename)
                    .or_else(|| self.needs_one(side)),
            ),
            gated(
                MenuItem::new(
                    self.count_label(strings::SFTP_DELETE, side),
                    Message::DeleteStart(side),
                )
                .shortcut(strings::SFTP_MENU_DELETE_KEYS),
                self.change_blocker(side, RemoteChange::Remove),
            ),
            gated(
                MenuItem::new(strings::SFTP_NEW_FOLDER, Message::NewFolderStart(side))
                    .shortcut(strings::SFTP_MENU_NEW_FOLDER_KEYS),
                self.change_blocker(side, RemoteChange::CreateDir)
                    .or_else(|| self.pane(side).path().is_empty().then_some(no_folder)),
            ),
        ]
    }

    fn typed_entries(&self) -> Vec<MenuEntry<Message>> {
        let no_path = self
            .typed_path()
            .is_err()
            .then_some(strings::SFTP_MENU_NEEDS_REMOTE_PATH);
        let no_local =
            (self.local.selection_len() == 0).then_some(strings::SFTP_MENU_NEEDS_LOCAL_ITEM);
        let needs_sftp = Some(strings::SFTP_MENU_NEEDS_SFTP);
        vec![
            gated(
                MenuItem::new(strings::SFTP_MENU_DOWNLOAD, Message::Transfer(Side::Remote)),
                no_path,
            ),
            gated(
                MenuItem::new(strings::SFTP_MENU_UPLOAD, Message::Transfer(Side::Local)),
                no_path.or(no_local),
            ),
            MenuEntry::Separator,
            gated(
                MenuItem::new(
                    strings::SFTP_NEW_FOLDER,
                    Message::NewFolderStart(Side::Remote),
                ),
                needs_sftp,
            ),
            gated(
                MenuItem::new(strings::SFTP_RENAME, Message::RenameStart(Side::Remote)),
                needs_sftp,
            ),
            gated(
                MenuItem::new(strings::SFTP_DELETE, Message::DeleteStart(Side::Remote)),
                needs_sftp,
            ),
            gated(
                MenuItem::new(strings::SFTP_COLUMN_PERMISSIONS, Message::ChmodFocus),
                needs_sftp,
            ),
        ]
    }
}
