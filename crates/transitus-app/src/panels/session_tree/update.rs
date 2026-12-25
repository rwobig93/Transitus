//! Message handling, the store watcher and the event subscription.

use super::*;

impl SessionTree {
    /// Ticks while the store is watched, and while visible listens for modifier keys and the end
    /// of a drag. A hidden panel only ticks, which drains an empty queue unless the store
    /// changed. Each message names the window whose event produced it (see [`FromWindow`]): the
    /// panel lives in the main window, so the host drops the others.
    pub fn subscription(&self) -> Subscription<FromWindow<Message>> {
        let mut parts = Vec::new();
        if self.watcher.is_some() {
            parts.push(time::every(TICK).map(|_| (None, Message::Tick)));
        }
        if !self.visible {
            return Subscription::batch(parts);
        }
        parts.push(event::listen_with(modifiers_event));
        // Always on, not only during a drag: a release that arrives in the same frame as its
        // press would otherwise be missed and leave a drag hanging.
        parts.push(event::listen_with(release_event));
        if self.drag.pressed.is_some() && !self.drag.active {
            parts.push(event::listen_with(drag_move_event));
        }
        // Escape only while there is something for it to cancel, so it stays free for the
        // panel framework otherwise. A rename's text input consumes Escape itself, so there it
        // is heard whatever its status.
        if self.rename.is_some() {
            parts.push(event::listen_with(escape_in_rename));
        } else if self.drag.active
            || self.menu.is_some()
            || self.delete.is_some()
            || self.connect.is_some()
            || self.clip.is_some()
        {
            parts.push(event::listen_with(escape_event));
        }
        Subscription::batch(parts)
    }

    pub fn update(&mut self, message: Message) -> Outcome {
        let mut outcome = self.handle(message);
        // Whatever set a current row used the list, so a quiet selection is drawn as usual.
        if self.focus.is_some() {
            self.selection_quiet = false;
        }
        if !self.reported.is_empty() {
            let events = std::mem::take(&mut self.reported);
            outcome.actions.push(Action::StoreChanged(events));
        }
        outcome
    }

    pub(super) fn handle(&mut self, message: Message) -> Outcome {
        match message {
            Message::Loaded(result) => self.loaded(result),
            Message::Tick => self.poll(),
            Message::SearchChanged(text) => {
                self.set_search(text);
                Outcome::task(self.refresh_rows())
            }
            Message::SearchCleared => {
                self.set_search(String::new());
                Outcome::task(self.refresh_rows())
            }
            Message::Pressed(node) => self.press(node),
            Message::Activated(node) => {
                // The button-up of a double click may land after the list collapsed.
                self.drag = Drag::default();
                match node {
                    NodeId::Session(id) => Outcome::actions(vec![Action::Connect(id)]),
                    NodeId::Folder(id) => self.toggle_folder(id),
                }
            }
            Message::DragMoved(point) => {
                self.drag.moved(point);
                Outcome::none()
            }
            Message::Entered(target) => {
                if self.drag.active {
                    self.drag.hover = Some(target);
                }
                Outcome::none()
            }
            Message::Exited(target) => self.exited(target),
            Message::Released => self.release(),
            Message::ToggleFolder(id) => self.toggle_folder(id),
            Message::ExpandAll => {
                self.model.expand_all();
                Outcome::task(self.refresh_rows())
            }
            Message::CollapseAll => {
                self.model.collapse_all();
                Outcome::task(self.refresh_rows())
            }
            Message::TogglePinned => Outcome::none(),
            Message::ModifiersChanged(modifiers) => {
                self.modifiers = modifiers;
                Outcome::none()
            }
            Message::Scrolled {
                offset_y,
                viewport_height,
            } => {
                self.scroll = Scroll {
                    offset_y,
                    viewport_height,
                };
                Outcome::none()
            }
            Message::Key(key, span) => {
                if span.height > 0.0 {
                    self.scroll = Scroll {
                        offset_y: span.offset_y,
                        viewport_height: span.height,
                    };
                }
                self.key(key)
            }
            Message::Cancel => self.cancel(),
            Message::OpenMenu(node) => {
                self.drag = Drag::default();
                self.open_menu(node, None);
                Outcome::none()
            }
            Message::OpenMenuAt(node, at) => {
                self.drag = Drag::default();
                self.open_menu(node, Some(at));
                Outcome::none()
            }
            Message::OpenPanelMenu(at) => {
                self.drag = Drag::default();
                self.open_menu_target(MenuTarget::Panel, at)
            }
            // A chosen item took the menu already and put focus where its command needs it.
            Message::CloseMenu => {
                if self.menu.take().is_some() {
                    Self::refocus_tree(Outcome::none())
                } else {
                    Outcome::none()
                }
            }
            Message::Menu(command) => self.menu_command(command),
            Message::MoveTo(nodes, folder) => {
                let target = folder.map_or(DropTarget::TopLevel, |id| {
                    DropTarget::Node(NodeId::Folder(id))
                });
                let (task, _) = self.move_all(&nodes, target);
                Outcome::task(task)
            }
            Message::NewFolder => {
                let parent = self.selected_target_folder();
                self.create_folder(parent)
            }
            Message::NewSession => {
                let folder = self.selected_target_folder();
                Outcome::actions(vec![Action::NewSession { folder }])
            }
            Message::RenameChanged(buffer) => {
                if let Some(rename) = &mut self.rename {
                    rename.buffer = buffer;
                }
                Outcome::none()
            }
            Message::RenameSubmit => {
                let outcome = self.submit_rename();
                // A refused name keeps the field open, and focus with it.
                if self.rename.is_none() {
                    Self::refocus_tree(outcome)
                } else {
                    outcome
                }
            }
            Message::RenameCancel => {
                self.rename = None;
                Self::refocus_tree(Outcome::none())
            }
            Message::DeleteConfirm => {
                let outcome = self.confirm_delete();
                Self::refocus_tree(outcome)
            }
            Message::DeleteCancel => {
                self.delete = None;
                Self::refocus_tree(Outcome::none())
            }
            Message::ConnectPick(scope) => {
                let outcome = self.pick_connect(scope);
                Self::refocus_tree(outcome)
            }
            Message::ConnectCancel => {
                self.connect = None;
                Self::refocus_tree(Outcome::none())
            }
            Message::DismissNotice => {
                self.notice = None;
                Outcome::none()
            }
            Message::HistoryActivated(id) => Outcome::actions(vec![Action::Connect(id)]),
            Message::OpenHistoryMenu(id, at) => {
                self.drag = Drag::default();
                self.open_menu_target(MenuTarget::History(id), at)
            }
            Message::HistoryRemove(id) => {
                self.menu = None;
                self.history.remove(id);
                Self::refocus_tree(Outcome::none())
            }
            Message::HistoryClear => {
                self.menu = None;
                self.history.clear();
                Self::refocus_tree(Outcome::none())
            }
            Message::HistoryResized(change) => {
                self.set_history_split(1.0 - change.fraction);
                Outcome::none()
            }
        }
    }

    /// The pointer left part of a row while dragging.
    fn exited(&mut self, target: DropTarget) -> Outcome {
        // The pointer may already be on another part of the same row.
        if self.drag.active
            && self
                .drag
                .hover
                .is_some_and(|hover| hover.row() == target.row())
        {
            self.drag.hover = None;
        }
        Outcome::none()
    }

    /// Opens a menu that is not tied to a row's own position, at `at`.
    fn open_menu_target(&mut self, target: MenuTarget, at: Point) -> Outcome {
        self.menu = Some(target);
        self.menu_at = Some(at);
        self.rename = None;
        Outcome::none()
    }

    /// The folder a new item goes into, given the current selection.
    fn selected_target_folder(&self) -> Option<FolderId> {
        self.model
            .target_folder(&self.selection.ordered(&self.rows))
    }

    pub(super) fn loaded(&mut self, result: Arc<Result<Snapshot, String>>) -> Outcome {
        let result = Arc::try_unwrap(result).unwrap_or_else(|shared| (*shared).clone());
        match result {
            Ok(snapshot) => {
                let (skipped, newer) = (snapshot.skipped, snapshot.newer);
                self.model.replace_all(snapshot.folders, snapshot.sessions);
                if let Some(startup) = self.folders.take_startup() {
                    startup.apply(&mut self.model);
                }
                self.load = LoadState::Ready { skipped, newer };
                Outcome::task(self.refresh_rows())
            }
            Err(reason) => {
                self.load = LoadState::Failed(reason);
                Outcome::none()
            }
        }
    }

    /// Applies what changed in the store since the last look. Only reloads the changed
    /// entities, so a script editing one session costs one file read however big the store is.
    /// Runs while the panel is hidden too, so the automation API hears of every change; before
    /// the first load finished the events stay queued, as the load already holds what they say.
    pub(super) fn poll(&mut self) -> Outcome {
        if !matches!(self.load, LoadState::Ready { .. }) {
            return Outcome::none();
        }
        let (Some(repo), Some(watcher)) = (&self.repo, &self.watcher) else {
            return Outcome::none();
        };
        let events = watcher.drain();
        if events.is_empty() {
            return Outcome::none();
        }
        let changes = repo.changes(&events);
        if changes.is_empty() {
            return Outcome::none();
        }
        self.apply_changes(changes);
        Outcome::task(self.refresh_rows())
    }

    /// Applies changes to the model and notes the automation event each one amounts to.
    pub(super) fn apply_changes(&mut self, changes: impl IntoIterator<Item = Change>) {
        let changes: Vec<Change> = changes.into_iter().collect();
        self.reported.extend(
            changes
                .iter()
                .filter_map(|change| self.model.event_for(change)),
        );
        self.model.apply(changes);
    }

    /// Recomputes the rows after any change to the model, filter or collapse state, and drops
    /// selection, menu and rename state that points at rows that are gone.
    pub(super) fn refresh_rows(&mut self) -> Task<Message> {
        let before = std::mem::replace(&mut self.rows, self.model.rows());
        // Other rows may now be under the pointer (a folder closed by a double click shortens the
        // list, which scrolls back), so a press made on the old rows must not drop on them. An
        // echo of the panel's own write leaves the rows as they were and keeps the drag.
        if !before
            .iter()
            .map(|row| row.node)
            .eq(self.rows.iter().map(|row| row.node))
        {
            self.drag = Drag::default();
        }
        self.selection.retain_visible(&self.rows);
        let shown = |node: NodeId| self.rows.iter().any(|row| row.node == node);
        if matches!(self.menu, Some(MenuTarget::Row(node)) if !shown(node))
            || matches!(self.menu, Some(MenuTarget::History(id)) if !self.model.contains(NodeId::Session(id)))
        {
            self.menu = None;
        }
        if self.focus.is_some_and(|node| !shown(node)) {
            self.focus = None;
        }
        if let Some(clip) = &mut self.clip {
            clip.nodes.retain(|node| self.model.contains(*node));
            if clip.nodes.is_empty() {
                self.clip = None;
            }
        }
        if self
            .rename
            .as_ref()
            .is_some_and(|rename| !shown(rename.node))
        {
            self.rename = None;
        }
        if let Some(pending) = &mut self.delete {
            pending.nodes.retain(|node| self.model.contains(*node));
            if pending.nodes.is_empty() {
                self.delete = None;
            }
        }
        if let Some(pending) = &mut self.connect {
            let known = |id: &SessionId| self.model.contains(NodeId::Session(*id));
            pending.direct.retain(known);
            pending.all.retain(known);
            if pending.all.is_empty() {
                self.connect = None;
            }
        }
        self.save_folders();
        if matches!(self.load, LoadState::Ready { .. }) {
            let model = &self.model;
            self.history.prune(|id| model.contains(NodeId::Session(id)));
        }
        self.clamp_scroll()
    }

    /// Scrolls back when the list got shorter than the current scroll position.
    pub(super) fn clamp_scroll(&mut self) -> Task<Message> {
        let content = self.rows.len() as f32 * ROW_HEIGHT;
        let max_offset = (content - self.scroll.viewport_height).max(0.0);
        if self.scroll.offset_y > max_offset {
            self.scroll.offset_y = max_offset;
            return widget::operation::scroll_to(
                TREE_SCROLL_ID,
                scrollable::AbsoluteOffset {
                    x: 0.0,
                    y: max_offset,
                },
            );
        }
        Task::none()
    }

    pub(super) fn set_search(&mut self, text: String) {
        self.search = text;
        self.model.set_filter(&self.search);
    }

    pub(super) fn toggle_folder(&mut self, id: FolderId) -> Outcome {
        self.model.toggle_collapsed(id);
        Outcome::task(self.refresh_rows())
    }

    pub(super) fn press(&mut self, node: NodeId) -> Outcome {
        self.drag = Drag::press(node);
        self.menu = None;
        self.focus = Some(node);
        if self.rename.as_ref().is_some_and(|r| r.node != node) {
            self.rename = None;
        }
        if self.modifiers.shift() {
            self.selection.extend_to(node, &self.rows);
        } else if self.modifiers.command() {
            self.selection.toggle(node);
        } else if self.selection.contains(node) && self.selection.len() > 1 {
            self.drag.collapse_on_release = true;
        } else {
            self.selection.select_only(node);
        }
        Outcome::none()
    }

    pub(super) fn release(&mut self) -> Outcome {
        let drag = std::mem::take(&mut self.drag);
        let Some(source) = drag.pressed else {
            return Outcome::none();
        };
        match drag.hover {
            Some(target) if drag.active && target.row() != Some(source) => {
                let nodes = self.dragged(source);
                let (task, _) = self.move_all(&nodes, target);
                Outcome::task(task)
            }
            hover => {
                // A release off every row cancels a drag and leaves the selection alone.
                if drag.collapse_on_release && hover.is_some() {
                    self.selection.select_only(source);
                }
                Outcome::none()
            }
        }
    }

    /// What a drag from `source` carries: every selected row when it is one of several (the
    /// content of a selected folder goes along with it), else only `source`.
    pub(super) fn dragged(&self, source: NodeId) -> Vec<NodeId> {
        if self.selection.contains(source) {
            self.model.outermost(&self.selection.ordered(&self.rows))
        } else {
            vec![source]
        }
    }

    /// Persists validated moves and applies the stored result to the tree once. The sibling
    /// orders are stored in one write before any folder changes, so a stale order refuses the
    /// whole move.
    pub(super) fn store_moves(&mut self, batch: MoveBatch) -> Outcome {
        let mut changes = Vec::new();
        if !batch.orders.is_empty() {
            match self.run(|repo| repo.reorder(&batch.orders)) {
                Some(saved) => changes.extend(saved),
                None => return self.reload_after_failed_write(),
            }
        }
        for (node, to) in &batch.reparents {
            let saved = match *node {
                NodeId::Session(id) => self
                    .run(|repo| repo.update_session(id, |s| s.folder = *to))
                    .map(Change::Session),
                NodeId::Folder(id) => self
                    .run(|repo| repo.update_folder(id, |f| f.parent = *to))
                    .map(Change::Folder),
            };
            match saved {
                Some(change) => changes.push(change),
                None if changes.is_empty() => return Outcome::none(),
                None => {
                    self.apply_changes(changes);
                    return self.reload_after_failed_write();
                }
            }
        }
        self.apply_changes(changes);
        // Show the moved nodes: open the folder they went into.
        if let Some(folder) = batch.to
            && self.model.is_collapsed(folder)
        {
            self.model.toggle_collapsed(folder);
        }
        let task = self.refresh_rows();
        self.selection.select_all(&batch.moved);
        self.focus = batch.moved.last().copied();
        Outcome::task(Task::batch([task, self.reveal_current()]))
    }

    /// Swaps the current row with its neighbour in `direction` and stores the new orders. The
    /// selection follows the row. If the stored order is not what the tree last saw, nothing is
    /// written and the tree is read again.
    pub(super) fn move_sibling(&mut self, direction: Direction) -> Outcome {
        let Some(node) = self.current_node() else {
            return Outcome::none();
        };
        let changes = self.model.move_within_parent(node, direction);
        if changes.is_empty() {
            return Outcome::none();
        }
        let Some(saved) = self.run(|repo| repo.reorder(&changes)) else {
            return self.reload_after_failed_write();
        };
        self.apply_changes(saved);
        let task = self.refresh_rows();
        self.pick(node);
        Outcome::task(Task::batch([task, self.reveal_current()]))
    }

    /// A failed write may have left some files written; show what is really there.
    pub(super) fn reload_after_failed_write(&mut self) -> Outcome {
        if self.repo.is_some() {
            Outcome::task(self.load_task())
        } else {
            Outcome::none()
        }
    }

    /// The index of the row the keyboard acts on: the current row, else the first selected one.
    pub(super) fn current_index(&self) -> Option<usize> {
        let current = self
            .focus
            .and_then(|node| self.rows.iter().position(|row| row.node == node));
        current.or_else(|| {
            self.rows
                .iter()
                .position(|row| self.selection.contains(row.node))
        })
    }

    pub(super) fn current_node(&self) -> Option<NodeId> {
        self.current_index().map(|index| self.rows[index].node)
    }

    /// Makes `node` the only selected row and the current one.
    pub(super) fn pick(&mut self, node: NodeId) {
        self.selection.select_only(node);
        self.focus = Some(node);
    }

    /// Scrolls the current row into view, and remembers the offset the list is moved to.
    pub(super) fn reveal_current(&mut self) -> Task<Message> {
        let Some(index) = self.current_index() else {
            return Task::none();
        };
        match model::reveal_offset(
            index,
            ROW_HEIGHT,
            self.scroll.offset_y,
            self.scroll.viewport_height,
        ) {
            Some(offset_y) => {
                self.scroll.offset_y = offset_y;
                widget::operation::scroll_to(
                    TREE_SCROLL_ID,
                    scrollable::AbsoluteOffset {
                        x: 0.0,
                        y: offset_y,
                    },
                )
            }
            None => Task::none(),
        }
    }

    /// Hands keyboard focus back to the row list after a control that had it went away.
    pub(super) fn refocus_tree(outcome: Outcome) -> Outcome {
        Outcome {
            task: Task::batch([outcome.task, widget::operation::focus(TREE_ID)]),
            actions: outcome.actions,
        }
    }

    /// What a key pressed in the row list does.
    pub(super) fn key(&mut self, key: TreeKey) -> Outcome {
        // While a name is being typed the text input owns the keyboard.
        if self.rename.is_some() {
            return Outcome::none();
        }
        let Some(node) = self.current_node() else {
            return match key {
                TreeKey::Move(step, reach) => self.move_current(step, reach),
                _ => Outcome::none(),
            };
        };
        match key {
            TreeKey::Move(step, reach) => self.move_current(step, reach),
            TreeKey::MoveSibling(direction) => self.move_sibling(direction),
            TreeKey::Collapse => self.collapse_current(),
            TreeKey::Expand => self.expand_current(),
            TreeKey::ToggleSelect => {
                self.focus = Some(node);
                self.selection.toggle(node);
                Outcome::none()
            }
            TreeKey::Open => match node {
                NodeId::Session(_) => self.connect_node(node),
                NodeId::Folder(id) => {
                    self.focus = Some(node);
                    self.toggle_folder(id)
                }
            },
            TreeKey::Rename => match self.model.name_of(node).map(str::to_owned) {
                Some(name) => {
                    self.focus = Some(node);
                    self.menu = None;
                    Outcome::task(self.begin_rename(node, name))
                }
                None => Outcome::none(),
            },
            TreeKey::Delete => {
                self.focus = Some(node);
                self.menu = None;
                Outcome::task(self.request_delete(node))
            }
            TreeKey::Menu => self.handle(Message::OpenMenu(node)),
            TreeKey::Cut => self.fill_clip(ClipMode::Cut, node),
            TreeKey::Copy => self.fill_clip(ClipMode::Copy, node),
            TreeKey::Paste => self.paste(DropTarget::Node(node)),
            TreeKey::PasteTopLevel => self.paste(DropTarget::TopLevel),
        }
    }

    /// Moves the current row, and the selection with it as `reach` says.
    pub(super) fn move_current(&mut self, step: Step, reach: Reach) -> Outcome {
        let Some(target) = step.target(self.current_index(), self.rows.len()) else {
            return Outcome::none();
        };
        let before = self.current_node();
        let node = self.rows[target].node;
        match reach {
            Reach::Select => self.selection.select_only(node),
            Reach::Extend => {
                // The range starts where the keyboard was, even if nothing was selected yet.
                if let Some(origin) = before {
                    self.selection.ensure_anchor(origin);
                }
                self.selection.extend_to(node, &self.rows);
            }
            Reach::Focus => {}
        }
        self.focus = Some(node);
        Outcome::task(self.reveal_current())
    }

    /// Right: expand a collapsed folder, else step into an open one.
    pub(super) fn expand_current(&mut self) -> Outcome {
        let Some(index) = self.current_index() else {
            return Outcome::none();
        };
        let row = self.rows[index];
        let NodeId::Folder(id) = row.node else {
            return Outcome::none();
        };
        self.focus = Some(row.node);
        if !row.has_children {
            return Outcome::none();
        }
        if !row.expanded {
            return self.toggle_folder(id);
        }
        match model::first_child_row(&self.rows, index) {
            Some(child) => self.go_to(child),
            None => Outcome::none(),
        }
    }

    /// Left: collapse an expanded folder, else step out to the folder that holds the row. While
    /// a search filter is on every folder shows open, so Left only steps out.
    pub(super) fn collapse_current(&mut self) -> Outcome {
        let Some(index) = self.current_index() else {
            return Outcome::none();
        };
        let row = self.rows[index];
        self.focus = Some(row.node);
        if let NodeId::Folder(id) = row.node
            && row.expanded
            && row.has_children
            && !self.model.is_filtering()
        {
            return self.toggle_folder(id);
        }
        match model::parent_row(&self.rows, index) {
            Some(parent) => self.go_to(parent),
            None => Outcome::none(),
        }
    }

    /// Selects only the row at `index` and makes it current.
    pub(super) fn go_to(&mut self, index: usize) -> Outcome {
        let node = self.rows[index].node;
        self.pick(node);
        Outcome::task(self.reveal_current())
    }

    /// The rows an action on `node` covers: the whole selection when `node` is part of it.
    pub(super) fn nodes_for(&self, node: NodeId) -> Vec<NodeId> {
        if self.selection.contains(node) {
            self.selection.ordered(&self.rows)
        } else {
            vec![node]
        }
    }

    /// Puts the rows `node` stands for on the clipboard, to be moved or copied by a paste.
    pub(super) fn fill_clip(&mut self, mode: ClipMode, node: NodeId) -> Outcome {
        self.focus = Some(node);
        self.clip = Some(Clip {
            mode,
            nodes: self.nodes_for(node),
        });
        Outcome::none()
    }

    /// Pastes the clipboard at `target`: a cut moves by the same rules as a drop on it, a copy
    /// makes copies there and stays for the next paste.
    pub(super) fn paste(&mut self, target: DropTarget) -> Outcome {
        let Some((mode, nodes)) = self
            .clip
            .as_ref()
            .map(|clip| (clip.mode, clip.nodes.clone()))
        else {
            return Outcome::none();
        };
        match mode {
            ClipMode::Cut => {
                let (task, refused) = self.move_all(&nodes, target);
                if !refused {
                    self.clip = None;
                }
                Outcome::task(task)
            }
            ClipMode::Copy => self.paste_copies(&nodes, target),
        }
    }

    /// Moves each node to `target`; an item that is there already is left alone. Says whether any
    /// move was refused (the notice tells why).
    pub(super) fn move_all(
        &mut self,
        nodes: &[NodeId],
        target: DropTarget,
    ) -> (Task<Message>, bool) {
        let batch = self.model.resolve_moves(nodes, target);
        let refused = batch.refused.is_some();
        if let Some(error) = batch.refused {
            self.notice = Some(strings::move_error(error).to_owned());
        }
        if batch.moved.is_empty() {
            return (Task::none(), refused);
        }
        (self.store_moves(batch).task, refused)
    }

    /// Saves a copy of each node under the folder `target` names.
    pub(super) fn paste_copies(&mut self, nodes: &[NodeId], target: DropTarget) -> Outcome {
        let parent = match self.model.drop_parent(target) {
            Ok(parent) => parent,
            Err(error) => {
                self.notice = Some(strings::move_error(error).to_owned());
                return Outcome::none();
            }
        };
        // Show the copies: open the folder they go into.
        if let Some(folder) = parent
            && self.model.is_collapsed(folder)
        {
            self.model.toggle_collapsed(folder);
        }
        let mut tasks = Vec::new();
        for node in nodes {
            if let Some(plan) = self.model.copy_plan(*node, parent) {
                tasks.push(self.save_copy(plan).task);
            }
        }
        Outcome::task(Task::batch(tasks))
    }

    /// Escape: closes the innermost thing that is open and gives focus back to the list.
    pub(super) fn cancel(&mut self) -> Outcome {
        // `||` stops at the first that was open: one Escape closes one thing.
        let dragging = std::mem::take(&mut self.drag).active;
        if dragging {
            return Outcome::none();
        }
        let acted = self.rename.take().is_some()
            || self.delete.take().is_some()
            || self.connect.take().is_some()
            || self.menu.take().is_some()
            || self.clip.take().is_some();
        if acted {
            Self::refocus_tree(Outcome::none())
        } else {
            Outcome::none()
        }
    }

    pub(super) fn create_folder(&mut self, parent: Option<FolderId>) -> Outcome {
        // A new folder would not match the filter, and it has to be visible to be named.
        self.set_search(String::new());
        let folder = self.model.new_folder(parent);
        if self.run(|repo| repo.save_folder(&folder)).is_none() {
            return Outcome::none();
        }
        let node = NodeId::Folder(folder.id);
        let name = folder.name.clone();
        self.apply_changes([Change::Folder(folder)]);
        if let Some(parent) = parent
            && self.model.is_collapsed(parent)
        {
            self.model.toggle_collapsed(parent);
        }
        let scroll = self.refresh_rows();
        self.pick(node);
        let reveal = self.reveal_current();
        let focus = self.begin_rename(node, name);
        Outcome::task(Task::batch([scroll, reveal, focus]))
    }

    pub(super) fn begin_rename(&mut self, node: NodeId, current: String) -> Task<Message> {
        self.rename = Some(Rename {
            node,
            buffer: current,
        });
        widget::operation::focus(RENAME_ID)
    }

    pub(super) fn submit_rename(&mut self) -> Outcome {
        let Some(rename) = self.rename.take() else {
            return Outcome::none();
        };
        let name = match model::validate_name(&rename.buffer) {
            Ok(name) => name,
            Err(error) => {
                // Keep the field open so the user can fix the name.
                self.notice = Some(strings::name_error(error).to_owned());
                self.rename = Some(rename);
                return Outcome::none();
            }
        };
        if self.model.name_of(rename.node) == Some(name.as_str()) {
            return Outcome::none();
        }
        if self
            .model
            .name_taken(self.model.parent_of(rename.node), rename.node, &name)
        {
            // Keep the field open so the user can pick another name.
            self.notice = Some(strings::TREE_NAME_TAKEN.to_owned());
            self.rename = Some(rename);
            return Outcome::none();
        }
        let saved = match rename.node {
            NodeId::Session(id) => self
                .run(|repo| repo.update_session(id, |s| s.name = name))
                .map(Change::Session),
            NodeId::Folder(id) => self
                .run(|repo| repo.update_folder(id, |f| f.name = name))
                .map(Change::Folder),
        };
        if let Some(change) = saved {
            self.apply_changes([change]);
        }
        Outcome::task(self.refresh_rows())
    }

    pub(super) fn duplicate(&mut self, node: NodeId) -> Outcome {
        let Some(plan) = self.model.duplicate_plan(node) else {
            return Outcome::none();
        };
        self.save_copy(plan)
    }

    /// Stores the copies of a plan, shows them and makes the copied node the current row.
    pub(super) fn save_copy(&mut self, plan: DuplicatePlan) -> Outcome {
        if self.run(|repo| repo.save_new(&plan)).is_none() {
            return Outcome::none();
        }
        let root = plan.root;
        let changes = plan
            .folders
            .into_iter()
            .map(Change::Folder)
            .chain(plan.sessions.into_iter().map(Change::Session));
        self.apply_changes(changes);
        let task = self.refresh_rows();
        self.pick(root);
        Outcome::task(Task::batch([task, self.reveal_current()]))
    }

    pub(super) fn confirm_delete(&mut self) -> Outcome {
        let Some(pending) = self.delete.take() else {
            return Outcome::none();
        };
        let kept_index = self.current_index();
        let plan = self.model.delete_plan(&pending.nodes);
        if plan.is_empty() {
            return Outcome::none();
        }
        if self.run(|repo| repo.delete(&plan)).is_none() {
            // Some files may have been deleted before the failure; read the store again to
            // show what is really there.
            self.load = LoadState::Loading;
            return Outcome::task(self.load_task());
        }
        let changes = plan
            .sessions
            .iter()
            .map(|id| Change::SessionRemoved(*id))
            .chain(plan.folders.iter().map(|id| Change::FolderRemoved(*id)));
        self.apply_changes(changes);
        let task = self.refresh_rows();
        // Keep the keyboard where it was: on the row that took the deleted one's place.
        if let Some(index) = kept_index {
            self.focus = self
                .rows
                .get(index.min(self.rows.len().saturating_sub(1)))
                .map(|row| row.node);
        }
        Outcome::task(task)
    }

    /// Runs a store operation. A failure (or a missing store) becomes the panel's notice.
    pub(super) fn run<R>(
        &mut self,
        operation: impl FnOnce(&SessionRepo) -> Result<R, RepoError>,
    ) -> Option<R> {
        let result = match &self.repo {
            Some(repo) => operation(repo),
            None => {
                self.notice = Some(strings::SESSION_STORE_UNAVAILABLE.to_owned());
                return None;
            }
        };
        match result {
            Ok(value) => Some(value),
            Err(err) => {
                tracing::warn!(error = %err, "a session tree change could not be saved");
                self.notice = Some(strings::session_change_failed(&err.to_string()));
                None
            }
        }
    }

    /// Moves `node` among its siblings the way Alt+Up and Alt+Down do.
    pub(super) fn move_sibling_of(&mut self, node: NodeId, direction: Direction) -> Outcome {
        self.focus = Some(node);
        Self::refocus_tree(self.move_sibling(direction))
    }

    /// Connects a session. It acts on the whole selection when the session is part of a
    /// multi-selection (the menu and the Enter key both work this way).
    pub(super) fn connect_node(&mut self, node: NodeId) -> Outcome {
        let NodeId::Session(id) = node else {
            return Outcome::none();
        };
        let selected = self.selection.sessions(&self.rows);
        if selected.len() > 1 && self.selection.contains(node) {
            self.connect_many(selected)
        } else {
            Outcome::actions(vec![Action::Connect(id)])
        }
    }

    /// Connects the sessions of `folder`. When a subfolder holds sessions too, asks which set;
    /// otherwise connects the folder's own at once, after the usual confirmation for many.
    pub(super) fn connect_folder(&mut self, folder: FolderId) -> Outcome {
        let all = self.model.sessions_under(folder);
        let direct = self.model.direct_sessions(folder);
        if all.len() > direct.len() {
            self.connect = Some(PendingConnect {
                folder: Some(folder),
                direct,
                all,
            });
            return Outcome::task(popup::focus(CONNECT_POPUP));
        }
        self.connect_many(direct)
    }

    /// Connects `ids` together, asking first when there are more than the setting allows.
    pub(super) fn connect_many(&mut self, ids: Vec<SessionId>) -> Outcome {
        let limit = self.confirm_connect_above as usize;
        if limit > 0 && ids.len() > limit {
            self.connect = Some(PendingConnect {
                folder: None,
                direct: ids.clone(),
                all: ids,
            });
            return Outcome::task(popup::focus(CONNECT_POPUP));
        }
        Outcome::actions(ids.into_iter().map(Action::Connect).collect())
    }

    /// Connects the pending sessions of `scope` that still exist.
    pub(super) fn pick_connect(&mut self, scope: ConnectScope) -> Outcome {
        let Some(pending) = self.connect.take() else {
            return Outcome::none();
        };
        let ids = match scope {
            ConnectScope::Direct => pending.direct,
            ConnectScope::All => pending.all,
        };
        let known = ids
            .into_iter()
            .filter(|id| self.model.contains(NodeId::Session(*id)));
        Outcome::actions(known.map(Action::Connect).collect())
    }

    /// Asks for confirmation to delete `node`, or the whole selection when it is part of it.
    /// Focus goes to Cancel, so a stray Enter cannot delete.
    pub(super) fn request_delete(&mut self, node: NodeId) -> Task<Message> {
        let nodes = if self.selection.contains(node) {
            self.selection.ordered(&self.rows)
        } else {
            vec![node]
        };
        self.delete = Some(PendingDelete { nodes });
        popup::focus(DELETE_POPUP)
    }

    /// Whether `node` is inside a selection of several rows, which gets its own menu.
    pub(super) fn is_multi(&self, node: NodeId) -> bool {
        self.selection.len() > 1 && self.selection.contains(node)
    }
}

pub(super) fn modifiers_event(
    event: iced::Event,
    _status: event::Status,
    window: window::Id,
) -> Option<FromWindow<Message>> {
    match event {
        iced::Event::Keyboard(keyboard::Event::ModifiersChanged(modifiers)) => {
            Some((Some(window), Message::ModifiersChanged(modifiers)))
        }
        _ => None,
    }
}

/// Escape that no widget used, while a menu, delete prompt or cut is pending.
pub(super) fn escape_event(
    event: iced::Event,
    status: event::Status,
    window: window::Id,
) -> Option<FromWindow<Message>> {
    (status == event::Status::Ignored)
        .then(|| escape_pressed(&event, window))
        .flatten()
}

/// Escape whatever its status: a rename's text input consumes it.
pub(super) fn escape_in_rename(
    event: iced::Event,
    _status: event::Status,
    window: window::Id,
) -> Option<FromWindow<Message>> {
    escape_pressed(&event, window)
}

pub(super) fn escape_pressed(
    event: &iced::Event,
    window: window::Id,
) -> Option<FromWindow<Message>> {
    match event {
        iced::Event::Keyboard(keyboard::Event::KeyPressed {
            key: keyboard::Key::Named(keyboard::key::Named::Escape),
            modifiers,
            ..
        }) if modifiers.is_empty() => Some((Some(window), Message::Cancel)),
        _ => None,
    }
}

pub(super) fn release_event(
    event: iced::Event,
    _status: event::Status,
    window: window::Id,
) -> Option<FromWindow<Message>> {
    match event {
        iced::Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left)) => {
            Some((Some(window), Message::Released))
        }
        _ => None,
    }
}

pub(super) fn drag_move_event(
    event: iced::Event,
    _status: event::Status,
    window: window::Id,
) -> Option<FromWindow<Message>> {
    match event {
        iced::Event::Mouse(mouse::Event::CursorMoved { position }) => {
            Some((Some(window), Message::DragMoved(position)))
        }
        _ => None,
    }
}
