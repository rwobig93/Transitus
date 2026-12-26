//! The browser's state changes: [`FileBrowser::step`] applies a message and returns the effects
//! it asks for, [`FileBrowser::update`] runs them and moves keyboard focus.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use iced::Task;
use iced::widget::{self, scrollable};
use transitus_ssh::sftp::EntryKind;
use transitus_ssh::sftp::mode;
use transitus_ssh::transfer::paths::display_safe;
use transitus_ssh::transfer::{
    CancelToken, ConflictPolicy, TransferDirection, TransferId, TransferJob, TransferProtocol,
    TransferQueue, TransferState,
};

use super::action::{ActionItem, Folder, TransferAction};
use super::browser::{Side, Viewport};
use super::complete::PathStyle;
use super::conflict::{Answer, ConflictQueue, Progress};
use super::lookup::{Found, Lookup};
use super::mark::MarkOfTheWeb;
use super::menu::MenuTarget;
use super::message::{Effect, Message, Planned};
use super::open::{FileAction, OpenResult};
use super::typed::RemotePath;
use super::{
    ActionPhase, CONFLICT_POPUP, DELETE_POPUP, DeleteAsk, DeleteItem, DeletePhase, Drag, EditKind,
    FileBrowser, MAX_ROWS, NameEdit, OPEN_POPUP, PendingAction, PlannedDelete, ROW_HEIGHT,
    join_notice, valid_name, within_remote,
};
use crate::dialogs::popup;
use crate::strings;

impl FileBrowser {
    /// Starts loading `path` into the pane.
    pub(super) fn load(&mut self, side: Side, path: String) -> Effect {
        let ticket = self.pane_mut(side).begin_load();
        match side {
            Side::Local => Effect::ListLocal { path, ticket },
            Side::Remote => Effect::ListRemote { path, ticket },
        }
    }

    /// The listing that fills the drop-down of `side`'s path box for what is typed in it, if one
    /// is needed. A browser without SFTP has no folders to offer on the server side.
    fn complete(&mut self, side: Side) -> Option<Effect> {
        if side == Side::Remote && self.is_typed() {
            return None;
        }
        let (dir, ticket) = self.pane_mut(side).next_completion(PathStyle::of(side))?;
        Some(Effect::ListForCompletion { side, dir, ticket })
    }

    pub(super) fn reload(&mut self, side: Side) -> Effect {
        let path = self.pane(side).path().to_owned();
        self.load(side, path)
    }

    /// The effect that sends the selected entries of `from` to the other pane as one action. The
    /// Upload and Download buttons, a drag release and the keyboard all come through here.
    pub(super) fn transfer_selected(&mut self, from: Side) -> Vec<Effect> {
        if self.is_typed() {
            return self.transfer_typed(from);
        }
        let pane = self.pane(from);
        let entries: Vec<_> = pane
            .selected_names()
            .into_iter()
            .filter_map(|name| pane.entry(name))
            .cloned()
            .collect();
        if entries.is_empty() {
            self.notice = Some(self.needs_one_notice(from));
            return Vec::new();
        }
        // Until the server folder is known there is nothing to upload into (the Upload button
        // is disabled for the same reason).
        if from == Side::Local && self.server.path().is_empty() {
            return Vec::new();
        }
        match from {
            Side::Local => {
                let items = entries
                    .iter()
                    .map(|entry| ActionItem::upload(PathBuf::from(self.local.child(&entry.name))))
                    .collect();
                self.start_upload(items)
            }
            Side::Remote => {
                let items = entries
                    .into_iter()
                    .map(|entry| {
                        // A link may lead to a file or a folder: what it is is learned when it
                        // is planned.
                        let incoming = matches!(entry.kind, EntryKind::File | EntryKind::Dir)
                            .then_some(entry.kind);
                        let source = self.server.child(&entry.name);
                        ActionItem::download(entry.name, source, incoming)
                    })
                    .collect();
                self.start_download(items)
            }
        }
    }

    /// [`transfer_selected`](Self::transfer_selected) for a browser without SFTP: the Download
    /// button fetches the typed path into the local folder, and uploading sends the selected
    /// local entry into the typed folder. The typed path is checked first, and nothing is
    /// requested when it fails.
    pub(super) fn transfer_typed(&mut self, from: Side) -> Vec<Effect> {
        match from {
            Side::Local => match self.local.selected().map(ToOwned::to_owned) {
                Some(name) => self.start_upload(vec![ActionItem::upload(PathBuf::from(
                    self.local.child(&name),
                ))]),
                None => {
                    self.notice = Some(self.needs_one_notice(Side::Local));
                    Vec::new()
                }
            },
            Side::Remote => {
                let item = self
                    .typed_path()
                    .and_then(|path| path.download_item(Path::new(self.local.path())));
                match item {
                    Ok(item) => self.start_download(vec![item]),
                    Err(reason) => {
                        self.notice = Some(strings::sftp_plan_failed(&reason));
                        Vec::new()
                    }
                }
            }
        }
    }

    /// Starts a download of `items` into the local folder shown.
    pub(super) fn start_download(&mut self, items: Vec<ActionItem>) -> Vec<Effect> {
        let dest = Folder::Local(PathBuf::from(self.local.path()));
        self.start_action(TransferDirection::Download, Side::Remote, dest, items)
    }

    /// Starts an upload of `items` into the server folder shown, or for a browser without SFTP into
    /// the typed folder (a notice says why not when that path cannot be used).
    pub(super) fn start_upload(&mut self, items: Vec<ActionItem>) -> Vec<Effect> {
        let folder = if self.is_typed() {
            match self.typed_path() {
                Ok(path) => path.as_str().to_owned(),
                Err(reason) => {
                    self.notice = Some(reason);
                    return Vec::new();
                }
            }
        } else {
            self.server.path().to_owned()
        };
        self.start_action(
            TransferDirection::Upload,
            Side::Local,
            Folder::Remote(folder),
            items,
        )
    }

    /// Starts an action: looks at what is already at the destinations before anything is
    /// planned. Ignored while an earlier action is still being looked at or asked about.
    pub(super) fn start_action(
        &mut self,
        direction: TransferDirection,
        from: Side,
        dest: Folder,
        items: Vec<ActionItem>,
    ) -> Vec<Effect> {
        if self.action.is_some() {
            return Vec::new();
        }
        self.action_ticket += 1;
        let action = TransferAction {
            ticket: self.action_ticket,
            direction,
            from,
            dest,
            items,
        };
        let effect = Effect::CheckDestinations {
            ticket: action.ticket,
            targets: action.targets(),
            lookup: Lookup::new(
                self.local_fs.clone(),
                self.remote.clone(),
                self.probe.clone(),
            ),
        };
        self.action = Some(PendingAction {
            action,
            phase: ActionPhase::Checking,
        });
        vec![effect]
    }

    /// The destinations of the action were looked at: ask about the ones that exist, or go on
    /// when none does.
    pub(super) fn destinations_checked(&mut self, ticket: u64, found: Vec<Found>) -> Vec<Effect> {
        // With typed paths the job makes the same check as the look, so where that got no answer
        // the upload can only go ahead if the user says so.
        let probed = self.is_typed() && self.probe.is_some();
        let Some(pending) = self.checking(ticket) else {
            return Vec::new();
        };
        let ask_unanswered = probed && pending.action.direction == TransferDirection::Upload;
        pending.action.record_found(found, ask_unanswered);
        let conflicts = pending.action.conflicts();
        if conflicts.is_empty() {
            return self.finish_action();
        }
        let total = pending.action.items.len();
        pending.phase = ActionPhase::Asking(ConflictQueue::new(total, conflicts));
        Vec::new()
    }

    pub(super) fn checking(&mut self, ticket: u64) -> Option<&mut PendingAction> {
        self.action.as_mut().filter(|pending| {
            pending.action.ticket == ticket && matches!(pending.phase, ActionPhase::Checking)
        })
    }

    /// A button of the popup: the next question, or the end of them.
    pub(super) fn conflict_answered(&mut self, ticket: u64, answer: Answer) -> Vec<Effect> {
        let Some(pending) = self.action.as_mut().filter(|p| p.action.ticket == ticket) else {
            return Vec::new();
        };
        let ActionPhase::Asking(queue) = &mut pending.phase else {
            return Vec::new();
        };
        let Progress::Done(verdicts) = queue.answer(answer) else {
            return Vec::new();
        };
        let renames = pending.action.apply(&verdicts);
        if renames.is_empty() {
            return self.finish_action();
        }
        let effect = Effect::ResolveRenames {
            ticket,
            folder: pending.action.dest.clone(),
            claimed: pending.action.claimed(&renames),
            wanted: renames,
            lookup: Lookup::new(
                self.local_fs.clone(),
                self.remote.clone(),
                self.probe.clone(),
            ),
        };
        pending.phase = ActionPhase::Renaming;
        vec![effect]
    }

    pub(super) fn renames_resolved(
        &mut self,
        ticket: u64,
        names: Vec<(usize, Option<String>)>,
    ) -> Vec<Effect> {
        match self.action.as_mut() {
            Some(pending)
                if pending.action.ticket == ticket
                    && matches!(pending.phase, ActionPhase::Renaming) =>
            {
                pending.action.set_names(names);
            }
            _ => return Vec::new(),
        }
        self.finish_action()
    }

    /// Every question is answered: plans what goes ahead, or says that nothing does.
    pub(super) fn finish_action(&mut self) -> Vec<Effect> {
        let Some(PendingAction { action, .. }) = self.action.take() else {
            return Vec::new();
        };
        let mut notes: Vec<String> = action
            .unnamed()
            .iter()
            .map(|name| strings::sftp_conflict_no_free_name(&display_safe(name)))
            .collect();
        if !action.has_items() {
            let cancelled = match action.direction {
                TransferDirection::Download => strings::SFTP_DOWNLOAD_CANCELLED,
                TransferDirection::Upload => strings::SFTP_UPLOAD_CANCELLED,
            };
            self.notice = Some(join_notice(cancelled.to_owned(), &notes));
            return Vec::new();
        }
        if action.declined() > 0 {
            notes.insert(0, strings::sftp_conflict_skipped(action.declined()));
        }
        self.notes = notes;
        match &action.dest {
            Folder::Remote(remote_dir) if self.is_typed() => match RemotePath::parse(remote_dir) {
                Ok(remote_dir) => vec![Effect::PlanTypedUpload {
                    items: action.upload_items(),
                    remote_dir,
                }],
                Err(problem) => {
                    let reason = strings::sftp_typed_path_problem(problem).to_owned();
                    self.planned(Err(reason));
                    Vec::new()
                }
            },
            Folder::Remote(remote_dir) => vec![Effect::PlanUpload {
                items: action.upload_items(),
                remote_dir: remote_dir.clone(),
            }],
            Folder::Local(local_dir) if !self.is_typed() => vec![Effect::PlanDownload {
                items: action.download_items(),
                local_dir: local_dir.clone(),
            }],
            Folder::Local(local_dir) => {
                let planned = action.download_items().iter().try_fold(
                    Planned::default(),
                    |mut planned, item| -> Result<Planned, String> {
                        let path = RemotePath::parse(&item.source).map_err(|problem| {
                            strings::sftp_typed_path_problem(problem).to_owned()
                        })?;
                        planned.requests.push(path.download(
                            local_dir,
                            item.target_name.as_deref(),
                            item.options(),
                        )?);
                        Ok(planned)
                    },
                );
                self.planned(planned);
                Vec::new()
            }
        }
    }

    /// The remote path typed into the server box, or the reason it cannot be used.
    pub(super) fn typed_path(&self) -> Result<RemotePath, String> {
        RemotePath::parse(self.server.input())
            .map_err(|problem| strings::sftp_typed_path_problem(problem).to_owned())
    }

    /// Applies `message` and returns the effects it asks for. No I/O happens here.
    pub fn step(&mut self, message: Message) -> Vec<Effect> {
        if self.is_typed() && message.needs_listing() {
            return Vec::new();
        }
        if let Some(reason) = message
            .remote_change()
            .and_then(|change| self.change_blocker(Side::Remote, change))
        {
            self.notice = Some(reason.to_owned());
            return Vec::new();
        }
        match message {
            Message::HomeResolved(Ok(path)) => vec![self.load(Side::Remote, path)],
            Message::HomeResolved(Err(reason)) => {
                let ticket = self.server.begin_load();
                self.server
                    .finish_load(ticket, Err(strings::sftp_listing_failed(&reason)));
                Vec::new()
            }
            Message::PathEdited(side, text) => {
                self.pane_mut(side).set_input(text);
                self.complete(side).into_iter().collect()
            }
            Message::CompletionChosen(side, path) => {
                self.pane_mut(side).set_input(path);
                self.complete(side).into_iter().collect()
            }
            Message::Completions {
                side,
                ticket,
                dir,
                result,
            } => {
                let names = result.unwrap_or_default();
                if !self
                    .pane_mut(side)
                    .completion_mut()
                    .finish(ticket, dir, names)
                {
                    return Vec::new();
                }
                // What was typed while that listing ran may ask about another folder.
                self.complete(side).into_iter().collect()
            }
            Message::FilterEdited(side, text) => {
                self.set_filter(side, text);
                Vec::new()
            }
            Message::FilterClear(side) => {
                self.set_filter(side, String::new());
                Vec::new()
            }
            Message::PathSubmitted(side) => {
                let path = self.pane(side).input().trim().to_owned();
                if path.is_empty() {
                    return Vec::new();
                }
                vec![self.load(side, path)]
            }
            Message::Up(side) => match self.pane(side).parent() {
                Some(parent) => vec![self.load(side, parent)],
                None => Vec::new(),
            },
            Message::Refresh(side) => vec![self.reload(side)],
            Message::Listed(side, ticket, result) => {
                let result = result.map_err(|reason| strings::sftp_listing_failed(&reason));
                let applied = self.pane_mut(side).finish_load(ticket, result);
                if applied
                    && self
                        .select_after
                        .as_ref()
                        .is_some_and(|(of, _)| *of == side)
                    && let Some((_, name)) = self.select_after.take()
                {
                    self.pane_mut(side).select(&name);
                    self.reveal = Some(side);
                }
                if side == Side::Remote {
                    self.sync_chmod_field();
                }
                Vec::new()
            }
            Message::ModifiersChanged(modifiers) => {
                self.modifiers = modifiers;
                Vec::new()
            }
            Message::Pressed(side, name) => {
                self.press_row(side, &name);
                self.drag = Some(Drag {
                    from: side,
                    hover: None,
                });
                Vec::new()
            }
            Message::ContextOpen(side, Some(name), at) => {
                // A right press inside the selection keeps it and acts on all of it.
                if self.pane(side).is_selected(&name) {
                    self.pane_mut(side).point_at(&name);
                } else {
                    self.select_row(side, &name);
                }
                self.menu
                    .open_at(MenuTarget::Row(side), self.list_id(side), at);
                Vec::new()
            }
            Message::ContextOpen(side, None, at) => {
                self.menu
                    .open_at(MenuTarget::Typed, self.path_input_id(side), at);
                Vec::new()
            }
            Message::ContextKey(side) => {
                if self.pane_mut(side).focus_menu_row() {
                    self.menu
                        .open_on_content(MenuTarget::Row(side), self.list_id(side));
                    self.reveal = Some(side);
                }
                Vec::new()
            }
            Message::ContextClose => {
                drop(self.menu.close());
                Vec::new()
            }
            Message::ChmodFocus => Vec::new(),
            Message::Activated(side, name) => {
                self.drag = None;
                self.collapse_on_release = None;
                self.open_entry(side, &name)
            }
            Message::Moved(side, step) => {
                let changed = self.pane_mut(side).move_selection(step, MAX_ROWS);
                self.selection_moved(side, changed);
                Vec::new()
            }
            Message::Extend(side, step) => {
                let changed = self.pane_mut(side).extend(step, MAX_ROWS);
                self.selection_moved(side, changed);
                Vec::new()
            }
            Message::SelectAll(side) => {
                let changed = self.pane_mut(side).select_all(MAX_ROWS);
                self.selection_moved(side, changed);
                Vec::new()
            }
            Message::Collapse(side) => {
                let pane = self.pane_mut(side);
                let changed = pane.collapse() || pane.clear_selection();
                self.selection_moved(side, changed);
                Vec::new()
            }
            Message::ClearSelections => {
                self.clear_selections();
                Vec::new()
            }
            Message::OpenSelected(side) => {
                if self.pane(side).selection_len() > 1 {
                    self.notice = Some(strings::SFTP_SELECT_ONE.to_owned());
                    return Vec::new();
                }
                match self.pane(side).selected().map(ToOwned::to_owned) {
                    Some(name) => self.open_entry(side, &name),
                    None => Vec::new(),
                }
            }
            Message::File(side, action) => {
                self.start_file(side, action);
                Vec::new()
            }
            Message::Opened(OpenResult::Failed(notice)) => {
                self.notice = Some(notice);
                Vec::new()
            }
            Message::OpenCancel => {
                self.cancel_open();
                Vec::new()
            }
            Message::Opened(_)
            | Message::OpenConfirm
            | Message::ProgramPicked { .. }
            | Message::ViewReady { .. } => Vec::new(),
            Message::FocusPane(_) => Vec::new(),
            Message::QueueScrolled(offset, height) => {
                self.queue_viewport = Viewport { offset, height };
                Vec::new()
            }
            Message::Scrolled(side, offset, height) => {
                self.pane_mut(side)
                    .set_viewport(Viewport { offset, height });
                Vec::new()
            }
            Message::Transfer(side) => self.transfer_selected(side),
            Message::DragEntered(side) => {
                if let Some(drag) = &mut self.drag {
                    drag.hover = Some(side);
                }
                Vec::new()
            }
            Message::DragExited(side) => {
                if let Some(drag) = &mut self.drag
                    && drag.hover == Some(side)
                {
                    drag.hover = None;
                }
                Vec::new()
            }
            Message::DragReleased => {
                let collapse = self.collapse_on_release.take();
                match self.drag.take() {
                    Some(Drag {
                        from,
                        hover: Some(over),
                    }) if over != from => self.transfer_selected(from),
                    _ => {
                        if let Some((side, name)) = collapse {
                            self.select_row(side, &name);
                        }
                        Vec::new()
                    }
                }
            }
            Message::DragCancelled => {
                self.drag = None;
                self.collapse_on_release = None;
                Vec::new()
            }
            Message::Dropped(path) => {
                // Dropped while a question is open, or with no folder to drop into: the server
                // folder is not known yet, or the typed one cannot be used (a notice says why).
                if self.action.is_some() {
                    return Vec::new();
                }
                if self.is_typed() {
                    if let Err(reason) = self.typed_path() {
                        self.notice = Some(reason);
                        return Vec::new();
                    }
                } else if self.server.path().is_empty() {
                    return Vec::new();
                }
                self.drop_batch.push(path);
                if self.drop_batch.len() == 1 {
                    vec![Effect::CollectDrops]
                } else {
                    Vec::new()
                }
            }
            Message::DropBatchReady => {
                let items = std::mem::take(&mut self.drop_batch)
                    .into_iter()
                    .map(ActionItem::upload)
                    .collect::<Vec<_>>();
                if items.is_empty() {
                    Vec::new()
                } else {
                    self.start_upload(items)
                }
            }
            Message::Planned(result) => {
                self.planned(result);
                Vec::new()
            }
            Message::ChmodEdited(text) => {
                self.chmod = text;
                self.chmod_problem = None;
                Vec::new()
            }
            Message::ChmodApply => self.apply_chmod(),
            Message::Chmodded(Ok((name, octal))) => {
                self.notice = Some(strings::sftp_chmod_done(&name, &octal));
                vec![self.reload(Side::Remote)]
            }
            Message::Chmodded(Err(reason)) => {
                self.notice = Some(strings::sftp_chmod_failed(&reason));
                Vec::new()
            }
            Message::NewFolderStart(side) => {
                if !self.pane(side).path().is_empty() {
                    self.start_edit(side, EditKind::New, String::new());
                }
                Vec::new()
            }
            Message::RenameStart(side) => {
                match self.pane(side).selected().map(ToOwned::to_owned) {
                    Some(name) => {
                        let text = display_safe(&name);
                        self.start_edit(side, EditKind::Rename(name), text);
                    }
                    None => self.notice = Some(self.needs_one_notice(side)),
                }
                Vec::new()
            }
            Message::EditEdited(text) => {
                if let Some(edit) = &mut self.edit {
                    edit.text = text;
                    edit.problem = None;
                }
                Vec::new()
            }
            Message::EditApply => self.apply_edit(),
            Message::EditCancel => {
                self.edit = None;
                Vec::new()
            }
            Message::NewFolderDone(side, Ok(name)) => {
                self.notice = Some(strings::sftp_created(&display_safe(&name)));
                self.select_after = Some((side, name));
                vec![self.reload(side)]
            }
            Message::NewFolderDone(_, Err(reason)) => {
                self.notice = Some(strings::sftp_create_failed(&reason));
                Vec::new()
            }
            Message::RenameDone(side, Ok((old, name))) => {
                self.notice = Some(strings::sftp_renamed(
                    &display_safe(&old),
                    &display_safe(&name),
                ));
                self.select_after = Some((side, name));
                vec![self.reload(side)]
            }
            Message::RenameDone(_, Err(reason)) => {
                self.notice = Some(strings::sftp_rename_failed(&reason));
                Vec::new()
            }
            Message::DeleteStart(side) => self.start_delete(side),
            Message::DeletePlanned(ticket, result) => {
                self.delete_planned(ticket, result);
                Vec::new()
            }
            Message::DeleteConfirm => self.confirm_delete(),
            Message::DeleteCancel => {
                self.cancel_delete();
                Vec::new()
            }
            Message::Deleted(report) => {
                let ask = self.delete.take();
                let side = ask.as_ref().map_or(Side::Remote, |ask| ask.side);
                let name = ask.as_ref().map(DeleteAsk::label).unwrap_or_default();
                let (removed, total) = (report.removed, report.total);
                self.notice = Some(match (&report.stopped, side) {
                    (None, _) => match &ask {
                        Some(ask) => ask.done_words(total),
                        None => strings::sftp_deleted(&name, total),
                    },
                    (Some(reason), Side::Remote) => {
                        strings::sftp_delete_stopped(&name, removed, total, reason)
                    }
                    (Some(reason), Side::Local) => {
                        strings::local_delete_stopped(&name, removed, total, reason)
                    }
                });
                vec![self.reload(side)]
            }
            Message::DestinationsChecked { ticket, found } => {
                self.destinations_checked(ticket, found)
            }
            Message::ConflictAnswered(ticket, answer) => self.conflict_answered(ticket, answer),
            Message::RenamesResolved { ticket, names } => self.renames_resolved(ticket, names),
            Message::Tick => self.tick(),
            Message::Cancel(id) => {
                self.queue.cancel(id);
                Vec::new()
            }
            Message::Retry(id) => {
                self.retry(id);
                Vec::new()
            }
            Message::Resume(id) => {
                self.queue.retry_with(id, ConflictPolicy::Resume);
                Vec::new()
            }
            Message::PartsDiscarded | Message::DownloadsMarked => Vec::new(),
            Message::Remove(id) => {
                let job = self.queue.job(id);
                match job.filter(|_| self.queue.remove(id)) {
                    Some(job) => discard_parts_of(&[job], &self.queue),
                    None => Vec::new(),
                }
            }
            Message::ClearFinished => {
                let finished: Vec<_> = self
                    .queue
                    .snapshot()
                    .into_iter()
                    .filter(|job| job.state.is_finished())
                    .collect();
                self.queue.clear_finished();
                discard_parts_of(&finished, &self.queue)
            }
            Message::DismissNotice => {
                self.notice = None;
                Vec::new()
            }
            Message::Resized(handle, change) => {
                self.resize(handle, change);
                Vec::new()
            }
        }
    }

    /// Sets the name filter of the pane; a selection it hides is dropped, and so is a Rename row
    /// whose entry it hides.
    pub(super) fn set_filter(&mut self, side: Side, text: String) {
        if self.pane_mut(side).set_filter(text) && side == Side::Remote {
            self.sync_chmod_field();
        }
        let hides_rename = self.edit.as_ref().is_some_and(|edit| {
            edit.side == side
                && matches!(&edit.kind, EditKind::Rename(old) if !self.pane(side).is_visible(old))
        });
        if hides_rename {
            self.edit = None;
        }
    }

    /// Selects only the row of `name` in the pane.
    pub(super) fn select_row(&mut self, side: Side, name: &str) {
        self.pane_mut(side).select(name);
        if side == Side::Remote {
            self.sync_chmod_field();
        }
    }

    /// A press on the row of `name`: Ctrl toggles it, Shift selects the range from the anchor, a
    /// plain press selects it alone. A plain press on a row of a multi-selection keeps the
    /// selection so a drag can take all of it; the release collapses it unless a drag left the
    /// pane.
    pub(super) fn press_row(&mut self, side: Side, name: &str) {
        self.collapse_on_release = None;
        let modifiers = self.modifiers;
        let pane = self.pane_mut(side);
        let in_many = pane.is_selected(name) && pane.selection_len() > 1;
        if modifiers.command() {
            pane.toggle(name);
        } else if modifiers.shift() {
            pane.select_range(name);
        } else if in_many {
            pane.point_at(name);
            self.collapse_on_release = Some((side, name.to_owned()));
        } else {
            pane.select(name);
        }
        // Selecting in one pane leaves nothing selected in the other.
        let other_cleared = match side {
            Side::Local => self.server.clear_selection(),
            Side::Remote => self.local.clear_selection(),
        };
        if side == Side::Remote || other_cleared {
            self.sync_chmod_field();
        }
    }

    /// Nothing stays selected in either pane; the chmod field follows the server pane.
    pub(super) fn clear_selections(&mut self) {
        self.local.clear_selection();
        if self.server.clear_selection() {
            self.sync_chmod_field();
        }
    }

    /// The keyboard changed the selection of the pane: the chmod field follows it and the list
    /// scrolls to the cursor.
    pub(super) fn selection_moved(&mut self, side: Side, changed: bool) {
        if changed {
            if side == Side::Remote {
                self.sync_chmod_field();
            }
            self.reveal = Some(side);
        }
    }

    /// What to tell the user when an action needs exactly one selected row of `side`.
    pub(super) fn needs_one_notice(&self, side: Side) -> String {
        if self.pane(side).selection_len() > 1 {
            strings::SFTP_SELECT_ONE
        } else {
            strings::SFTP_NOTHING_SELECTED
        }
        .to_owned()
    }

    /// Opens `name` in the pane when it is a folder (or a link, which may lead to one); a file
    /// opens with its default application.
    pub(super) fn open_entry(&mut self, side: Side, name: &str) -> Vec<Effect> {
        let Some(entry) = self.pane(side).entry(name).cloned() else {
            return Vec::new();
        };
        match entry.kind {
            EntryKind::Dir | EntryKind::Symlink => {
                let path = self.pane(side).child(name);
                vec![self.load(side, path)]
            }
            EntryKind::File => {
                self.begin_file(side, &entry, FileAction::Open);
                Vec::new()
            }
            EntryKind::Other => Vec::new(),
        }
    }

    /// Puts the selected server entry's mode into the chmod field.
    pub(super) fn sync_chmod_field(&mut self) {
        self.chmod = self
            .server
            .selected_entry()
            .and_then(|entry| entry.mode)
            .map(mode::octal)
            .unwrap_or_default();
        self.chmod_problem = None;
    }

    pub(super) fn apply_chmod(&mut self) -> Vec<Effect> {
        let Some(name) = self.server.selected().map(ToOwned::to_owned) else {
            self.notice = Some(self.needs_one_notice(Side::Remote));
            return Vec::new();
        };
        match mode::parse_mode(&self.chmod) {
            Ok(bits) => {
                self.chmod_problem = None;
                vec![Effect::Chmod {
                    path: self.server.child(&name),
                    name: display_safe(&name),
                    bits,
                }]
            }
            Err(problem) => {
                self.chmod_problem = Some(problem);
                Vec::new()
            }
        }
    }

    pub(super) fn start_edit(&mut self, side: Side, kind: EditKind, text: String) {
        if self.delete.is_some() {
            return;
        }
        self.edit = Some(NameEdit {
            side,
            kind,
            text,
            problem: None,
        });
    }

    /// Opens the delete for the selected entries of the pane and starts counting what the delete
    /// would remove. Nothing is removed before [`Message::DeleteConfirm`].
    pub(super) fn start_delete(&mut self, side: Side) -> Vec<Effect> {
        if self.delete.is_some() || self.edit.is_some() {
            return Vec::new();
        }
        let pane = self.pane(side);
        let items: Vec<_> = pane
            .selected_names()
            .into_iter()
            .filter_map(|name| pane.entry(name))
            .map(|entry| DeleteItem {
                name: entry.name.clone(),
                kind: entry.kind,
            })
            .collect();
        if items.is_empty() {
            self.notice = Some(self.needs_one_notice(side));
            return Vec::new();
        }
        let folder = pane.path().to_owned();
        let names = items.iter().map(|item| item.name.clone()).collect();
        self.delete_ticket += 1;
        let ask = DeleteAsk {
            side,
            ticket: self.delete_ticket,
            items,
            cancel: CancelToken::new(),
            phase: DeletePhase::Planning,
            plan: None,
        };
        let effect = Effect::PlanDelete {
            side,
            folder,
            names,
            ticket: ask.ticket,
            cancel: ask.cancel.clone(),
        };
        self.delete = Some(ask);
        vec![effect]
    }

    pub(super) fn delete_planned(&mut self, ticket: u64, result: Result<PlannedDelete, String>) {
        let Some(ask) = self
            .delete
            .as_mut()
            .filter(|ask| ask.ticket == ticket && ask.phase == DeletePhase::Planning)
        else {
            return;
        };
        match result {
            Ok(plan) => {
                ask.plan = Some(plan);
                ask.phase = DeletePhase::Asking;
            }
            Err(reason) => {
                self.delete = None;
                self.notice = Some(strings::sftp_delete_failed(&reason));
            }
        }
    }

    pub(super) fn confirm_delete(&mut self) -> Vec<Effect> {
        match &mut self.delete {
            Some(ask) if ask.phase == DeletePhase::Asking => {
                let Some(plan) = ask.plan.take() else {
                    return Vec::new();
                };
                ask.phase = DeletePhase::Deleting;
                vec![Effect::Delete {
                    plan,
                    cancel: ask.cancel.clone(),
                }]
            }
            _ => Vec::new(),
        }
    }

    /// Closes the question, or stops a walk or a removal that is under way (a removal then
    /// reports how far it got).
    pub(super) fn cancel_delete(&mut self) {
        let Some(ask) = &self.delete else {
            return;
        };
        match ask.phase {
            DeletePhase::Asking => self.delete = None,
            DeletePhase::Planning => {
                ask.cancel.cancel();
                self.delete = None;
            }
            DeletePhase::Deleting => ask.cancel.cancel(),
        }
    }

    /// The pane and the phase of the pending delete.
    pub(super) fn delete_state(&self) -> Option<(Side, DeletePhase)> {
        self.delete.as_ref().map(|ask| (ask.side, ask.phase))
    }

    /// Checks the typed name and asks for the create or rename; a bad name stays in the row
    /// with its reason. The row closes once the request is made, and the outcome is a notice.
    pub(super) fn apply_edit(&mut self) -> Vec<Effect> {
        let Some(edit) = &mut self.edit else {
            return Vec::new();
        };
        if let Err(problem) = valid_name(edit.side, &edit.text) {
            edit.problem = Some(problem);
            return Vec::new();
        }
        let Some(NameEdit {
            side, kind, text, ..
        }) = self.edit.take()
        else {
            return Vec::new();
        };
        let pane = self.pane(side);
        match kind {
            EditKind::New => vec![Effect::CreateDir {
                side,
                path: pane.child(&text),
                name: text,
            }],
            EditKind::Rename(old) if old == text => Vec::new(),
            EditKind::Rename(old) => vec![Effect::Rename {
                side,
                from: pane.child(&old),
                to: pane.child(&text),
                old,
                name: text,
            }],
        }
    }

    pub(super) fn planned(&mut self, result: Result<Planned, String>) {
        let notes = std::mem::take(&mut self.notes);
        let planned = match result {
            Ok(planned) => planned,
            Err(reason) => {
                self.notice = Some(strings::sftp_plan_failed(&reason));
                return;
            }
        };
        let mut requests = planned.requests;
        // Planning is SFTP's (it lists and stats the server); the bytes go the way the session's
        // transfer mode says.
        for request in &mut requests {
            request.protocol = self.protocol;
        }
        let Ok(added) = self.queue.enqueue_all(requests) else {
            self.notice = Some(strings::SFTP_NO_TRANSFER_BACKEND.to_owned());
            return;
        };
        let queued = added.len();
        let notice = match planned.skipped.first() {
            Some(first) => {
                strings::sftp_plan_skipped(planned.skipped.len(), &first.name, &first.reason)
            }
            None => strings::sftp_planned(queued),
        };
        self.notice = Some(join_notice(notice, &notes));
    }

    /// Starts a transfer again from zero, without a question: it replaces an existing file only
    /// if the user chose that for this transfer. Continuing from the temporary file is the
    /// separate Resume button.
    pub(super) fn retry(&mut self, id: TransferId) {
        let agreed = (self.queue.job(id)).is_some_and(|job| job.options.replace_agreed);
        let conflict = if agreed {
            ConflictPolicy::Overwrite
        } else {
            ConflictPolicy::Fail
        };
        self.queue.retry_with(id, conflict);
    }

    /// Whether a job that finished changed something the pane shows.
    pub(super) fn touches(&self, job: &TransferJob) -> Option<Side> {
        match job.direction {
            TransferDirection::Upload if within_remote(self.server.path(), &job.remote_path) => {
                Some(Side::Remote)
            }
            TransferDirection::Download if job.local_path.starts_with(self.local.path()) => {
                Some(Side::Local)
            }
            _ => None,
        }
    }

    /// Notices jobs that finished since the last tick and refreshes the pane each one changed.
    pub(super) fn tick(&mut self) -> Vec<Effect> {
        self.settle_files();
        // Read before the jobs, so a change made meanwhile is looked at on the next tick.
        let revision = self.queue.revision();
        if self.seen_revision.replace(revision) == Some(revision) {
            return Vec::new();
        }
        #[cfg(test)]
        {
            self.queue_reads += 1;
        }
        let mut finished = HashSet::new();
        let mut ended = Vec::new();
        self.queue.map_jobs(|job| {
            if job.state.is_finished() {
                finished.insert(job.id);
                if job.state.is_completed() && !self.seen.contains(&job.id) {
                    ended.push(job.clone());
                }
            }
        });
        // A retried job is unfinished again and must be noticed when it ends again.
        self.seen = finished;
        let mut refresh = Vec::new();
        let mut marks = Vec::new();
        for job in &ended {
            // A cached copy is marked by `settle_files`; only a download into the user's own
            // folder is marked here, and only when the setting asks for it.
            if job.direction == TransferDirection::Download
                && MarkOfTheWeb::user_downloads()
                && !self.opens.holds(&job.local_path)
            {
                marks.push(job.local_path.clone());
            }
            if let Some(side) = self.touches(job)
                && !refresh.contains(&side)
            {
                refresh.push(side);
            }
        }
        let mut effects: Vec<Effect> = refresh.into_iter().map(|side| self.reload(side)).collect();
        if !marks.is_empty() {
            effects.push(Effect::MarkDownloads { paths: marks });
        }
        effects
    }

    /// Whether the shared timer must keep running for this browser.
    pub fn wants_tick(&self) -> bool {
        self.visible
            && (self.queue.has_unfinished() || self.seen_revision != Some(self.queue.revision()))
    }

    /// Whether a drag is in progress (the release subscription is needed).
    pub fn drag_active(&self) -> bool {
        self.drag.is_some()
    }

    /// Runs the effects as tasks.
    pub(super) fn tasks(&self, effects: Vec<Effect>) -> Task<Message> {
        Task::batch(
            effects
                .into_iter()
                .map(|effect| Task::perform(self.filesystems().run(effect), |message| message)),
        )
    }

    /// Applies `message` and starts what it asks for.
    pub fn update(&mut self, message: Message) -> Task<Message> {
        if let Message::FocusPane(side) = message {
            return self.focus_pane(side);
        }
        if self.menu.is_open() && message.is_menu_item() {
            self.menu.activated();
        }
        match message {
            Message::ContextClose => return self.menu.close(),
            Message::ChmodFocus => return widget::operation::focus(self.chmod_input_id()),
            // The box holds new text from outside, so the caret goes to its end.
            Message::CompletionChosen(side, _) => {
                let caret = widget::operation::move_cursor_to_end(self.path_input_id(side));
                let effects = self.step(message);
                return Task::batch([caret, self.tasks(effects)]);
            }
            Message::Opened(OpenResult::NeedsProgram(file)) => return self.pick_program(file),
            Message::OpenConfirm => return self.confirm_open(),
            Message::ProgramPicked { file, program } => {
                return self.run_program(&file, program);
            }
            Message::ContextOpen(side, Some(_), _) => {
                // A right press takes keyboard focus into the list, as a left press does.
                let focus = widget::operation::focus(self.list_id(side));
                self.step(message);
                return focus;
            }
            _ => {}
        }
        let starts = matches!(
            message,
            Message::NewFolderStart(_) | Message::RenameStart(_)
        );
        let was_editing = self.edit.as_ref().map(|edit| edit.side);
        let was_deleting = self.delete_state();
        let was_asking = self.conflict_key();
        let from = self.action.as_ref().map(|pending| pending.action.from);
        let effects = self.step(message);
        // Each question starts on Cancel, so a stray Enter cannot replace anything; when the
        // last one closes the keyboard goes back to the pane the transfer came from.
        let conflict_focus = match (was_asking, self.conflict_key(), from) {
            (before, Some(now), _) if before != Some(now) => popup::focus(CONFLICT_POPUP),
            (Some(_), None, Some(side)) => self.focus_pane(side),
            _ => Task::none(),
        };
        // The name row takes the keyboard when it opens and gives it back to its list when it
        // closes, so the focused control never vanishes with it.
        let focus = match (starts, was_editing, self.edit.as_ref()) {
            (true, _, Some(edit)) => widget::operation::focus(self.edit_input_id(edit.side)),
            (_, Some(side), None) => widget::operation::focus(self.list_id(side)),
            _ => Task::none(),
        };
        // The question starts on Cancel, so a stray Enter cannot delete; when it closes the
        // keyboard goes back to the list.
        let phase_before = was_deleting.map(|(_, phase)| phase);
        let delete_focus = match (was_deleting, self.delete_state()) {
            (_, Some((_, DeletePhase::Asking))) if phase_before != Some(DeletePhase::Asking) => {
                popup::focus(DELETE_POPUP)
            }
            (_, Some((side, DeletePhase::Deleting)))
                if phase_before != Some(DeletePhase::Deleting) =>
            {
                widget::operation::focus(self.delete_cancel_id(side))
            }
            (Some((side, _)), None) => widget::operation::focus(self.list_id(side)),
            _ => Task::none(),
        };
        let scroll = self.reveal_task();
        let was_open_asking = self.opens.is_asking();
        let file_tasks = self.file_tasks();
        let open_focus = match (was_open_asking, self.opens.is_asking()) {
            (false, true) => popup::focus(OPEN_POPUP),
            (true, false) => self.focus_pane(Side::Remote),
            _ => Task::none(),
        };
        Task::batch([
            open_focus,
            self.tasks(effects),
            file_tasks,
            scroll,
            focus,
            delete_focus,
            conflict_focus,
        ])
    }

    /// Focuses the list of the pane; without a server list the typed path box stands in for it.
    pub(super) fn focus_pane(&self, side: Side) -> Task<Message> {
        widget::operation::focus(if self.is_typed() && side == Side::Remote {
            self.path_input_id(side)
        } else {
            self.list_id(side)
        })
    }

    /// Which question the popup is on: the action and the item it asks about.
    pub(super) fn conflict_key(&self) -> Option<(u64, usize)> {
        let pending = self.action.as_ref()?;
        let ActionPhase::Asking(queue) = &pending.phase else {
            return None;
        };
        Some((pending.action.ticket, queue.current()?.index))
    }

    /// Scrolls the pane the keyboard just moved so the selected row is visible.
    pub(super) fn reveal_task(&mut self) -> Task<Message> {
        let Some(side) = self.reveal.take() else {
            return Task::none();
        };
        match self.pane(side).reveal_offset(ROW_HEIGHT) {
            Some(y) => widget::operation::scroll_to(
                self.scroll_id(side),
                scrollable::AbsoluteOffset { x: 0.0, y },
            ),
            None => Task::none(),
        }
    }
}

/// The effects that remove the temporary files the `gone` jobs of `queue` left behind, except one
/// that may be the only whole copy of its file. An SCP download never leaves any.
pub(super) fn discard_parts_of(gone: &[TransferJob], queue: &TransferQueue) -> Vec<Effect> {
    let (mut local, mut remote, mut scp) = (Vec::new(), Vec::new(), Vec::new());
    for job in gone.iter().filter(|job| {
        matches!(
            job.state,
            TransferState::Failed(_) | TransferState::Cancelled
        ) && !job.part_is_only_copy
    }) {
        match (job.protocol, job.direction) {
            (TransferProtocol::Scp, TransferDirection::Upload) => scp.push(job.clone()),
            (TransferProtocol::Scp, TransferDirection::Download) => {}
            (_, TransferDirection::Download) => local.push(job.local_part()),
            (_, TransferDirection::Upload) => remote.push(job.remote_part()),
        }
    }
    let mut effects = Vec::new();
    if !local.is_empty() || !remote.is_empty() {
        effects.push(Effect::DiscardParts { local, remote });
    }
    if !scp.is_empty() {
        effects.push(Effect::DiscardScpParts {
            jobs: scp,
            queue: queue.clone(),
        });
    }
    effects
}
