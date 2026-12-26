//! What the browser draws: both panes, the transfer queue, the notice and the popups.

use std::ops::Range;

use iced::widget::{
    self, column, container, mouse_area, progress_bar, responsive, row, space, text, tooltip,
};
use iced::{Alignment, Element, Length, Task, Theme, mouse};
use transitus_ssh::sftp::mode;
use transitus_ssh::sftp::{EntryKind, FileEntry};
use transitus_ssh::transfer::paths::{display_safe, format_size, remote_file_name};
use transitus_ssh::transfer::{TransferDirection, TransferJob, TransferProtocol, TransferState};

use super::browser::{LOCAL_HAS_POSIX_MODES, Load, Pane, Side, format_mtime};
use super::complete::{Completion, PathStyle};
use super::conflict::Answer;
use super::message::Message;
use super::typed::{PathProblem, RemotePath};
use super::{
    ActionPhase, CONFLICT_POPUP, DELETE_POPUP, DeleteAsk, EditKind, FIRST_LINE_HEIGHT, FileAction,
    FileBrowser, GAP, LINE_GAP, MAX_ROWS, MIN_QUEUE_HEIGHT, MODIFIED_WIDTH, PERMISSIONS_WIDTH,
    QUEUE_OVERSCAN, ROW_HEIGHT, RemoteChange, SECOND_LINE_HEIGHT, SIZE_WIDTH, SMALL_TEXT_SIZE,
    TEXT_SIZE,
};
use crate::dialogs::ModalKeys;
use crate::dialogs::popup::{Popup, PopupButton};
use crate::panels::row_cues;
use crate::widgets::filter_select::filter_select;
use crate::widgets::hover_row::hover_row;
use crate::widgets::named_button::{tip, tip_element};
use crate::widgets::pane_keys::{PaneCommand, pane_keys};
use crate::widgets::press_away::press_away;
use crate::widgets::ui::ButtonKind;
use crate::{strings, style, theme};

/// The message a pane's key command stands for. Transfers, opening and going up are the
/// messages the mouse paths send, so the keyboard cannot reach anything they do not.
fn command_message(side: Side, command: PaneCommand) -> Message {
    match command {
        PaneCommand::Step(step) => Message::Moved(side, step),
        PaneCommand::Extend(step) => Message::Extend(side, step),
        PaneCommand::SelectAll => Message::SelectAll(side),
        PaneCommand::Collapse => Message::Collapse(side),
        PaneCommand::Open => Message::OpenSelected(side),
        PaneCommand::View => Message::File(side, FileAction::View),
        PaneCommand::Parent => Message::Up(side),
        PaneCommand::Transfer => Message::Transfer(side),
        PaneCommand::ToPane(target) => Message::FocusPane(target),
        PaneCommand::Rename => Message::RenameStart(side),
        PaneCommand::NewFolder => Message::NewFolderStart(side),
        PaneCommand::Delete => Message::DeleteStart(side),
        PaneCommand::Menu => Message::ContextKey(side),
    }
}

/// The width a row keeps for its name, below which the other columns give way.
const NAME_MIN_WIDTH: f32 = 90.0;

/// Which of a row's optional columns a pane is wide enough to draw. Size goes last, then the
/// modified time, then the permissions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Columns {
    pub(super) size: bool,
    pub(super) permissions: bool,
    pub(super) modified: bool,
}

impl Columns {
    #[cfg(test)]
    pub(super) const ALL: Self = Self {
        size: true,
        permissions: true,
        modified: true,
    };

    /// The columns that fit beside the name in a pane `width` wide.
    pub(super) fn fit(width: f32) -> Self {
        // The selection bar, the row's padding, and the mark and its gap before the name.
        let frame = row_cues::SELECTION_BAR_WIDTH + 2.0 * GAP + 2.0 * GAP + TEXT_SIZE;
        let mut left = width - frame - NAME_MIN_WIDTH;
        let mut take = |column: f32| {
            let fits = left >= column + GAP;
            if fits {
                left -= column + GAP;
            }
            fits
        };
        Self {
            size: take(SIZE_WIDTH),
            modified: take(MODIFIED_WIDTH),
            permissions: take(PERMISSIONS_WIDTH),
        }
    }

    fn header<'a>(self) -> iced::widget::Row<'a, Message> {
        let mut header = row![
            container(
                text(strings::SFTP_COLUMN_NAME)
                    .size(SMALL_TEXT_SIZE)
                    .wrapping(text::Wrapping::None)
            )
            .width(Length::Fill)
            .clip(true)
        ];
        if self.size {
            header = header.push(
                text(strings::SFTP_COLUMN_SIZE)
                    .size(SMALL_TEXT_SIZE)
                    .width(SIZE_WIDTH),
            );
        }
        if self.permissions {
            header = header.push(
                text(strings::SFTP_COLUMN_PERMISSIONS)
                    .size(SMALL_TEXT_SIZE)
                    .width(PERMISSIONS_WIDTH),
            );
        }
        if self.modified {
            header = header.push(
                text(strings::SFTP_COLUMN_MODIFIED)
                    .size(SMALL_TEXT_SIZE)
                    .width(MODIFIED_WIDTH),
            );
        }
        header
    }
}

/// The look of a file row: the selected fill, else the hover fill under the pointer, else bare.
pub(super) fn row_style(theme: &Theme, selected: bool, hovered: bool) -> container::Style {
    if selected {
        container::Style {
            background: Some(iced::Background::Color(
                theme::Derived::selected_row(theme).color,
            )),
            ..container::Style::default()
        }
    } else {
        style::row(theme, hovered)
    }
}

/// The line under a pane's list. While `target` (a dragged entry would land here) it says so in
/// words, so the drop target is not marked by its fill alone; otherwise it reports the load.
pub(super) fn status_words(pane: &Pane, target: bool) -> String {
    if let Some(words) = row_cues::pane_drop_label(target) {
        return words.to_owned();
    }
    match pane.load() {
        Load::Loading => strings::SFTP_LOADING.to_owned(),
        Load::Failed(reason) => reason.clone(),
        Load::Idle if pane.entries().is_empty() => strings::SFTP_EMPTY_FOLDER.to_owned(),
        Load::Idle => {
            let (matching, total) = (pane.matching().count(), pane.entries().len());
            let count = if matching < total {
                strings::sftp_filtered_count(matching, total)
            } else {
                strings::sftp_item_count(total)
            };
            match pane.selection_len() {
                0 | 1 => count,
                many => strings::sftp_with_selected(&count, many),
            }
        }
    }
}

/// [`status_words`] as the line under a pane's list.
pub(super) fn status_line<'a>(pane: &Pane, target: bool) -> Element<'a, Message> {
    text(status_words(pane, target))
        .size(SMALL_TEXT_SIZE)
        .style(match pane.load() {
            _ if target => text::base,
            Load::Failed(_) => text::danger,
            _ => theme::secondary_text,
        })
        .into()
}

pub(super) fn pane_style(theme: &Theme, target: bool) -> container::Style {
    let mut pane = style::card(theme);
    if target {
        pane.background = Some(iced::Background::Color(theme::Derived::drop_fill(
            theme, true,
        )));
    }
    pane
}

impl FileBrowser {
    /// Both panes, the transfer queue and the notice, placed as the browser's arrangement puts
    /// them. The popup is drawn by the host (see [`popup`](Self::popup)).
    pub fn view(&self) -> Element<'_, Message> {
        let body = self.arranged_view(
            self.pane_view(Side::Local),
            self.server_view(),
            self.queue_view().into(),
        );
        // The notice slot is always the first child, empty or not: the widget tree keeps its
        // shape when a notice appears, so the focused list or button keeps its focus (an F5
        // transfer posts a notice at once). The empty slot must not be zero-sized: a column
        // drops void children, which would shift every other child's widget state by one.
        let notice: Element<'_, Message> = match &self.notice {
            Some(notice) => container(self.notice_bar(notice))
                .padding(iced::Padding::ZERO.bottom(GAP))
                .into(),
            None => space::vertical().height(Length::Shrink).into(),
        };
        press_away(
            container(column![notice, body]).padding(GAP),
            Message::ClearSelections,
        )
        .into()
    }

    pub(super) fn notice_bar<'a>(&'a self, notice: &'a str) -> Element<'a, Message> {
        container(
            row![
                text(notice).size(SMALL_TEXT_SIZE).width(Length::Fill),
                ButtonKind::Secondary
                    .compact(strings::SFTP_DISMISS)
                    .on_press(Message::DismissNotice),
            ]
            .spacing(GAP)
            .align_y(Alignment::Center),
        )
        .padding(GAP)
        .width(Length::Fill)
        .style(style::card)
        .into()
    }

    /// The id of `side`'s path input; per browser, since several can be on screen.
    pub(super) fn path_input_id(&self, side: Side) -> widget::Id {
        self.pane_id("path", side)
    }

    /// The id of `side`'s name filter input.
    pub(super) fn filter_input_id(&self, side: Side) -> widget::Id {
        self.pane_id("filter", side)
    }

    /// The id of `side`'s focusable file list.
    pub(super) fn list_id(&self, side: Side) -> widget::Id {
        self.pane_id("list", side)
    }

    /// The id of the scrollable inside `side`'s file list.
    pub(super) fn scroll_id(&self, side: Side) -> widget::Id {
        self.pane_id("scroll", side)
    }

    /// The id of the input of the name row under `side`'s list.
    pub(super) fn edit_input_id(&self, side: Side) -> widget::Id {
        self.pane_id("edit", side)
    }

    /// The id of the permissions field.
    pub(super) fn chmod_input_id(&self) -> widget::Id {
        self.pane_id("chmod", Side::Remote)
    }

    /// The id of the Cancel button in the delete progress row under `side`'s list.
    pub(super) fn delete_cancel_id(&self, side: Side) -> widget::Id {
        self.pane_id("delete-cancel", side)
    }

    pub(super) fn pane_id(&self, part: &str, side: Side) -> widget::Id {
        let side = match side {
            Side::Local => "local",
            Side::Remote => "remote",
        };
        widget::Id::from(format!("sftp-{part}-{side}-{}", self.scope))
    }

    /// Whether a drag is over `side` that started in the other pane.
    pub(super) fn is_drop_target(&self, side: Side) -> bool {
        self.drag
            .is_some_and(|drag| drag.hover == Some(side) && drag.from != side)
    }

    /// The right-hand side: the server's list, or the box for a typed path when there is none.
    pub(super) fn server_view(&self) -> Element<'_, Message> {
        if self.is_typed() {
            self.typed_view()
        } else {
            self.pane_view(Side::Remote)
        }
    }

    /// The server side of a browser without SFTP: the remote path box, the transfer buttons and
    /// the area a dragged or dropped file lands on. What needs a listing is shown disabled, with
    /// the reason.
    pub(super) fn typed_view(&self) -> Element<'_, Message> {
        let side = Side::Remote;
        let target = self.is_drop_target(side);
        let typed = RemotePath::parse(self.server.input());
        let problem = match typed {
            Err(PathProblem::Empty) | Ok(_) => None,
            Err(problem) => Some(strings::sftp_typed_path_problem(problem)),
        };
        let usable = typed.is_ok();
        let path = style::text_field(strings::SFTP_TYPED_PLACEHOLDER, self.server.input())
            .id(self.path_input_id(side))
            .on_input(move |input| Message::PathEdited(side, input))
            .size(TEXT_SIZE)
            .padding(2.0)
            .width(Length::Fill);
        let transfers = row![
            ButtonKind::Secondary
                .compact(strings::SFTP_TYPED_DOWNLOAD)
                .on_press_maybe(usable.then_some(Message::Transfer(Side::Remote))),
            ButtonKind::Secondary
                .compact(strings::SFTP_TYPED_UPLOAD)
                .on_press_maybe(
                    (usable && self.local.selection_len() > 0)
                        .then_some(Message::Transfer(Side::Local))
                ),
        ]
        .spacing(GAP);
        let disabled = row![
            ButtonKind::Secondary.compact(strings::SFTP_NEW_FOLDER),
            ButtonKind::Secondary.compact(strings::SFTP_RENAME),
            ButtonKind::Secondary.compact(strings::SFTP_DELETE),
            ButtonKind::Secondary.compact(strings::SFTP_COLUMN_PERMISSIONS),
        ]
        .spacing(GAP);
        let mut content = column![
            text(strings::SFTP_TYPED_HEADING)
                .size(SMALL_TEXT_SIZE)
                .style(theme::secondary_text),
            path,
            transfers,
            text(row_cues::pane_drop_label(target).unwrap_or(strings::SFTP_TYPED_HELP))
                .size(SMALL_TEXT_SIZE)
                .style(if target {
                    text::base
                } else {
                    theme::secondary_text
                }),
        ]
        .spacing(GAP);
        if let Some(problem) = problem {
            content = content.push(text(problem).size(SMALL_TEXT_SIZE).style(text::danger));
        }
        let content = content.push(disabled).push(
            text(strings::SFTP_TYPED_DISABLED)
                .size(SMALL_TEXT_SIZE)
                .style(theme::secondary_text),
        );
        let framed = container(content)
            .padding(GAP)
            .width(Length::FillPortion(1))
            .height(Length::Fill)
            .style(move |theme: &Theme| pane_style(theme, target));
        let mut area = mouse_area(framed);
        if self.drag.is_some() {
            area = area
                .on_enter(Message::DragEntered(side))
                .on_exit(Message::DragExited(side));
        }
        self.with_typed_menu(area.into())
    }

    /// The path box of a pane: Enter opens what is typed, and a drop-down offers the folders the
    /// typed text leads to.
    pub(super) fn path_field(&self, side: Side) -> Element<'_, Message> {
        let pane = self.pane(side);
        filter_select(
            pane.offers(PathStyle::of(side)),
            pane.input(),
            move |input| Message::PathEdited(side, input),
            move |picked: Completion| Message::CompletionChosen(side, picked.path),
        )
        .id(self.path_input_id(side))
        .placeholder(strings::SFTP_PATH_PLACEHOLDER)
        .on_submit(Message::PathSubmitted(side))
        .stay_open()
        .text_size(TEXT_SIZE)
        .padding(2.0)
        .into()
    }

    pub(super) fn pane_view(&self, side: Side) -> Element<'_, Message> {
        let pane = self.pane(side);
        let heading = match side {
            Side::Local => strings::SFTP_LOCAL_HEADING,
            Side::Remote => strings::SFTP_REMOTE_HEADING,
        };
        let bar = row![
            ButtonKind::Secondary
                .compact(strings::SFTP_UP)
                .on_press_maybe(pane.parent().map(|_| Message::Up(side))),
            self.path_field(side),
            ButtonKind::Secondary
                .compact(strings::SFTP_REFRESH)
                .on_press(Message::Refresh(side)),
        ]
        .spacing(GAP)
        .align_y(Alignment::Center);

        // Escape clears the filter from inside its box, but only while this box has focus: the
        // other pane (or browser) has its own.
        let filter = ModalKeys::new("sftp-filter")
            .cancel(Message::FilterClear(side))
            .cancel_when_focused()
            .wrap(
                row![
                    style::text_field(strings::SFTP_FILTER_PLACEHOLDER, pane.filter())
                        .id(self.filter_input_id(side))
                        .on_input(move |input| Message::FilterEdited(side, input))
                        .on_submit(Message::FocusPane(side))
                        .size(TEXT_SIZE)
                        .padding(2.0)
                        .width(Length::Fill),
                    ButtonKind::Secondary
                        .compact(strings::SFTP_FILTER_CLEAR)
                        .on_press_maybe(
                            (!pane.filter().is_empty()).then_some(Message::FilterClear(side))
                        ),
                ]
                .spacing(GAP)
                .align_y(Alignment::Center)
                .into(),
            );

        // The pane a dragged entry would land in says so in words, not only in the fill.
        let target = self.is_drop_target(side);
        let status = status_line(pane, target);

        // The columns that fit depend on the pane's width, which only layout knows.
        let table = responsive(move |size| {
            let columns = Columns::fit(size.width);
            let header = columns
                .header()
                .spacing(GAP)
                // The rows start with the selection bar, so the headings start that far in too.
                .padding(iced::Padding {
                    left: GAP + row_cues::SELECTION_BAR_WIDTH,
                    right: GAP,
                    ..iced::Padding::ZERO
                });

            let matching: Vec<&FileEntry> = pane.matching().collect();
            let shown = matching.len().min(MAX_ROWS);
            let rows = matching[..shown]
                .iter()
                .map(|entry| self.entry_row_in(side, entry, columns))
                .collect::<Vec<_>>();
            let mut list = column(rows);
            if matching.len() > shown {
                list = list.push(
                    text(strings::sftp_rows_hidden(matching.len() - shown))
                        .size(SMALL_TEXT_SIZE)
                        .style(theme::secondary_text),
                );
            }

            let list = pane_keys(
                style::scroll(list)
                    .id(self.scroll_id(side))
                    .on_scroll(move |viewport| {
                        Message::Scrolled(
                            side,
                            viewport.absolute_offset().y,
                            viewport.bounds().height,
                        )
                    })
                    .height(Length::Fill)
                    .width(Length::Fill),
                move |command| command_message(side, command),
            )
            .collapses(pane.selection_len() > 0)
            .id(self.list_id(side));
            column![header, list]
                .spacing(GAP)
                .height(Length::Fill)
                .into()
        })
        .height(Length::Fill);

        let mut content = column![
            text(heading)
                .size(SMALL_TEXT_SIZE)
                .style(theme::secondary_text),
            bar,
            filter,
            table,
            status,
        ]
        .spacing(GAP)
        .height(Length::Fill);
        if side == Side::Remote
            && self
                .change_blocker(side, RemoteChange::Permissions)
                .is_none()
        {
            content = content.push(self.chmod_bar());
        }
        content = content.push(self.edit_bar(side));

        let framed = container(content)
            .padding(GAP)
            .width(Length::FillPortion(1))
            .height(Length::Fill)
            .style(move |theme: &Theme| pane_style(theme, target));
        let mut area = mouse_area(framed);
        if self.drag.is_some() {
            area = area
                .on_enter(Message::DragEntered(side))
                .on_exit(Message::DragExited(side));
        }
        area.into()
    }

    #[cfg(test)]
    pub(super) fn entry_row(&self, side: Side, entry: &FileEntry) -> Element<'_, Message> {
        self.entry_row_in(side, entry, Columns::ALL)
    }

    fn entry_row_in(
        &self,
        side: Side,
        entry: &FileEntry,
        columns: Columns,
    ) -> Element<'_, Message> {
        let mark = match entry.kind {
            EntryKind::Dir => strings::SFTP_MARK_FOLDER,
            EntryKind::Symlink => strings::SFTP_MARK_LINK,
            EntryKind::File | EntryKind::Other => strings::SFTP_MARK_FILE,
        };
        let size = match (entry.kind, entry.size) {
            (EntryKind::File, Some(bytes)) => format_size(bytes),
            _ => String::new(),
        };
        let symbolic = entry
            .mode
            .map(|bits| mode::symbolic(entry.kind, bits))
            .unwrap_or_default();
        let permissions = match side {
            Side::Remote if entry.mode.is_some() => symbolic,
            Side::Remote => strings::SFTP_PERMISSIONS_UNKNOWN.to_owned(),
            Side::Local => {
                strings::sftp_local_permissions(entry.mode, LOCAL_HAS_POSIX_MODES, &symbolic)
            }
        };
        let pane = self.pane(side);
        let selected = pane.is_selected(&entry.name);
        let menu_row = selected && pane.menu_row() == Some(entry.name.as_str());
        // The name takes the width the other cells leave and is cut at its edge.
        let mut line = row![
            text(mark).size(TEXT_SIZE),
            container(
                text(display_safe(&entry.name))
                    .size(TEXT_SIZE)
                    .wrapping(text::Wrapping::None)
            )
            .width(Length::Fill)
            .clip(true),
        ];
        if columns.size {
            line = line.push(text(size).size(SMALL_TEXT_SIZE).width(SIZE_WIDTH));
        }
        if columns.permissions {
            line = line.push(
                text(permissions)
                    .size(SMALL_TEXT_SIZE)
                    .width(PERMISSIONS_WIDTH),
            );
        }
        if columns.modified {
            line = line.push(
                text(format_mtime(entry.modified))
                    .size(SMALL_TEXT_SIZE)
                    .width(MODIFIED_WIDTH),
            );
        }
        let line = line.spacing(GAP).align_y(Alignment::Center);
        // A selected row also carries a bar at its left edge, not only the fill.
        let line = row![
            row_cues::selection_bar(selected),
            container(line)
                .padding([0.0, GAP])
                .width(Length::Fill)
                .height(Length::Fill)
                .align_y(Alignment::Center),
        ];
        let row = mouse_area(
            hover_row(
                container(line)
                    .height(ROW_HEIGHT)
                    .width(Length::Fill)
                    .clip(true),
            )
            .style(move |theme: &Theme, hovered| row_style(theme, selected, hovered)),
        )
        .on_press(Message::Pressed(side, entry.name.clone()))
        .on_double_click(Message::Activated(side, entry.name.clone()))
        .interaction(mouse::Interaction::Pointer);
        self.with_row_menu(side, &entry.name, menu_row, row.into())
    }

    /// The chmod controls of the server pane: shown for the selected entry.
    pub(super) fn chmod_bar(&self) -> Element<'_, Message> {
        let Some(entry) = self.server.selected_entry() else {
            return space::vertical().height(0.0).into();
        };
        let mut bar = column![
            row![
                text(strings::SFTP_CHMOD_LABEL).size(SMALL_TEXT_SIZE),
                style::text_field(strings::SFTP_CHMOD_PLACEHOLDER, &self.chmod)
                    .id(self.chmod_input_id())
                    .on_input(Message::ChmodEdited)
                    .on_submit(Message::ChmodApply)
                    .size(TEXT_SIZE)
                    .padding(2.0)
                    .width(64.0),
                ButtonKind::Secondary
                    .compact(strings::SFTP_CHMOD_APPLY)
                    .on_press(Message::ChmodApply),
                text(
                    entry
                        .mode
                        .map(|bits| mode::symbolic(entry.kind, bits))
                        .unwrap_or_default()
                )
                .size(SMALL_TEXT_SIZE)
                .style(theme::secondary_text),
            ]
            .spacing(GAP)
            .align_y(Alignment::Center),
        ]
        .spacing(GAP);
        if let Some(problem) = self.chmod_problem {
            bar = bar.push(
                text(strings::sftp_chmod_problem(problem))
                    .size(SMALL_TEXT_SIZE)
                    .style(text::danger),
            );
        }
        bar.into()
    }

    /// The create, rename and delete controls under `side`'s list: the three buttons, and the
    /// name row or the delete progress row while one of them is open for this pane.
    pub(super) fn edit_bar(&self, side: Side) -> Element<'_, Message> {
        let pane = self.pane(side);
        let can = |change| self.change_blocker(side, change).is_none();
        let buttons = row![
            ButtonKind::Secondary
                .compact(strings::SFTP_NEW_FOLDER)
                .on_press_maybe(
                    (!pane.path().is_empty() && can(RemoteChange::CreateDir))
                        .then_some(Message::NewFolderStart(side))
                ),
            ButtonKind::Secondary
                .compact(strings::SFTP_RENAME)
                .on_press_maybe(
                    pane.selected()
                        .filter(|_| can(RemoteChange::Rename))
                        .map(|_| Message::RenameStart(side))
                ),
            ButtonKind::Secondary
                .compact(strings::SFTP_DELETE)
                .on_press_maybe(
                    (pane.selection_len() > 0 && can(RemoteChange::Remove))
                        .then_some(Message::DeleteStart(side))
                ),
        ]
        .spacing(GAP);
        let mut bar = column![buttons].spacing(GAP);
        if let Some(ask) = self
            .delete
            .as_ref()
            .filter(|ask| ask.side == side && ask.is_progress())
        {
            bar = bar.push(self.delete_row(ask));
        }
        if let Some(edit) = self.edit.as_ref().filter(|edit| edit.side == side) {
            let (label, apply) = match edit.kind {
                EditKind::New => (strings::SFTP_NEW_FOLDER_LABEL, strings::SFTP_CREATE),
                EditKind::Rename(_) => (strings::SFTP_RENAME_LABEL, strings::SFTP_RENAME),
            };
            let name_row = row![
                text(label).size(SMALL_TEXT_SIZE),
                style::text_field(strings::SFTP_NAME_PLACEHOLDER, &edit.text)
                    .id(self.edit_input_id(side))
                    .on_input(Message::EditEdited)
                    .on_submit(Message::EditApply)
                    .size(TEXT_SIZE)
                    .padding(2.0)
                    .width(Length::Fill),
                ButtonKind::Secondary
                    .compact(apply)
                    .on_press(Message::EditApply),
                ButtonKind::Secondary
                    .compact(strings::SFTP_CANCEL)
                    .on_press(Message::EditCancel),
            ]
            .spacing(GAP)
            .align_y(Alignment::Center);
            // Escape works from inside the text input too, which would only unfocus itself. It
            // only counts while this row has focus: another browser may be on screen.
            let mut rows = column![
                ModalKeys::new("sftp-name")
                    .cancel(Message::EditCancel)
                    .cancel_when_focused()
                    .wrap(name_row.into())
            ]
            .spacing(GAP);
            if let Some(problem) = edit.problem {
                rows = rows.push(
                    text(strings::sftp_name_problem(problem))
                        .size(SMALL_TEXT_SIZE)
                        .style(text::danger),
                );
            }
            bar = bar.push(rows);
        }
        bar.into()
    }

    /// The progress row of a delete (counting, then removing) with a Cancel that stops it. The
    /// question before it is [`Self::delete_popup`]. Escape cancels.
    pub(super) fn delete_row<'a>(&self, ask: &'a DeleteAsk) -> Element<'a, Message> {
        let words = text(ask.words()).size(SMALL_TEXT_SIZE).width(Length::Fill);
        let cancel = ButtonKind::Secondary
            .compact(strings::SFTP_CANCEL)
            .on_press(Message::DeleteCancel)
            .id(self.delete_cancel_id(ask.side));
        let line = row![words, cancel].spacing(GAP).align_y(Alignment::Center);
        ModalKeys::new("sftp-delete")
            .cancel(Message::DeleteCancel)
            .wrap(line.into())
    }

    /// The blocking question, if one is open: the delete confirmation or the name-already-exists
    /// question. The host draws it over what it blocks.
    pub fn popup(&self) -> Option<Popup<'_, Message>> {
        self.delete_popup()
            .or_else(|| self.conflict_popup())
            .or_else(|| self.open_popup())
    }

    /// Puts the cursor in the local path input, the browser's first control (the host's focus
    /// hook, such as F6 on the drawer).
    pub fn focus_first(&self) -> Task<Message> {
        widget::operation::focus(self.path_input_id(Side::Local))
    }

    /// The delete question, while the walk has finished and the answer is awaited.
    pub(super) fn delete_popup(&self) -> Option<Popup<'_, Message>> {
        let ask = self.delete.as_ref().filter(|ask| !ask.is_progress())?;
        Some(Popup::confirm(
            DELETE_POPUP,
            strings::SFTP_DELETE_TITLE,
            ask.words(),
            strings::SFTP_DELETE,
            Message::DeleteConfirm,
            Message::DeleteCancel,
        ))
    }

    /// The question about the destination that exists: Replace, Rename and Cancel, and when more
    /// than one is waiting a second row that answers for all of them. Escape is Cancel.
    pub(super) fn conflict_popup(&self) -> Option<Popup<'_, Message>> {
        let pending = self.action.as_ref()?;
        let ActionPhase::Asking(queue) = &pending.phase else {
            return None;
        };
        let conflict = queue.current()?;
        let item = pending.action.items.get(conflict.index)?;
        let ticket = pending.action.ticket;
        let button = |label: &str, answer: Answer| {
            PopupButton::new(label, Message::ConflictAnswered(ticket, answer))
        };

        let name = display_safe(item.dest_name.as_deref().unwrap_or(&item.name));
        let (title, question) = if conflict.existing.is_some() {
            (
                strings::SFTP_CONFLICT_TITLE,
                strings::sftp_conflict_body(pending.action.direction, &name),
            )
        } else {
            (
                strings::SFTP_CONFLICT_UNKNOWN_TITLE,
                strings::sftp_conflict_unknown_body(&name),
            )
        };
        let mut body = column![text(question).size(style::TEXT_BASE)].spacing(GAP);
        if conflict.existing == Some(EntryKind::Dir) {
            body = body.push(text(strings::SFTP_CONFLICT_FOLDER_HINT).size(style::TEXT_BASE));
        }
        if queue.total() > 1 && conflict.existing.is_some() {
            body = body.push(
                text(strings::sftp_conflict_count(
                    queue.conflicts(),
                    queue.total(),
                ))
                .size(style::TEXT_BASE)
                .style(theme::secondary_text),
            );
        }

        let mut popup = Popup::new(
            CONFLICT_POPUP,
            title,
            Message::ConflictAnswered(ticket, Answer::Cancel),
        )
        .body(body.into());
        let mut first = Vec::new();
        let mut second = Vec::new();
        if queue.offers_replace() {
            first.push(button(strings::SFTP_CONFLICT_REPLACE, Answer::Replace).danger());
            second.push(button(strings::SFTP_CONFLICT_REPLACE_ALL, Answer::ReplaceAll).danger());
        }
        if queue.offers_rename() {
            first.push(button(strings::SFTP_CONFLICT_RENAME, Answer::Rename));
            second.push(button(strings::SFTP_CONFLICT_RENAME_ALL, Answer::RenameAll));
        }
        first.push(button(strings::SFTP_CONFLICT_CANCEL, Answer::Cancel).safe());
        second.push(button(strings::SFTP_CONFLICT_CANCEL_ALL, Answer::CancelAll).safe());
        for answer in first {
            popup = popup.button(answer);
        }
        if queue.offers_all() {
            popup = popup.button_row(second);
        }
        Some(popup)
    }

    /// The rows of the transfer list that are in view, and the height of the list above and
    /// below them.
    pub(super) fn queue_window(&self) -> QueueWindow {
        let heights = self.queue.map_jobs(row_height);
        let viewport = self.queue_viewport;
        let mut window = QueueWindow::of(
            &heights,
            viewport.offset,
            viewport.height.max(MIN_QUEUE_HEIGHT),
        );
        window.jobs = self.queue.window(window.range.clone());
        window
    }

    pub(super) fn queue_view(&self) -> iced::widget::Container<'_, Message> {
        let heading = row![
            text(strings::SFTP_QUEUE_HEADING)
                .size(SMALL_TEXT_SIZE)
                .style(theme::secondary_text)
                .width(Length::Fill),
            ButtonKind::Secondary
                .compact(strings::SFTP_CLEAR_FINISHED)
                .on_press_maybe(self.queue.has_finished().then_some(Message::ClearFinished)),
        ]
        .spacing(GAP)
        .align_y(Alignment::Center);
        let list: Element<'_, Message> = if self.queue.is_empty() {
            text(strings::SFTP_QUEUE_EMPTY)
                .size(SMALL_TEXT_SIZE)
                .style(theme::secondary_text)
                .into()
        } else {
            let window = self.queue_window();
            let mut rows = column![space::vertical().height(window.above)];
            for job in &window.jobs {
                rows = rows.push(container(job_row(job)).height(row_height(job)).clip(true));
            }
            rows = rows.push(space::vertical().height(window.below));
            style::scroll(rows)
                .on_scroll(|viewport| {
                    Message::QueueScrolled(viewport.absolute_offset().y, viewport.bounds().height)
                })
                .height(Length::Fill)
                .width(Length::Fill)
                .into()
        };
        container(column![heading, list].spacing(GAP).height(Length::Fill))
            .padding(GAP)
            .height(Length::Fill)
            .style(style::card)
    }
}

/// The part of the transfer list to build.
#[derive(Debug, Default)]
pub(super) struct QueueWindow {
    pub(super) range: Range<usize>,
    pub(super) jobs: Vec<TransferJob>,
    above: f32,
    below: f32,
}

impl QueueWindow {
    /// The rows of `heights` in a list scrolled to `offset` that shows `viewport` of it, plus
    /// [`QUEUE_OVERSCAN`] on each side.
    fn of(heights: &[f32], offset: f32, viewport: f32) -> Self {
        let total: f32 = heights.iter().sum();
        // A list that got shorter keeps an offset past its end until it is scrolled again.
        let offset = offset.min(total - viewport).max(0.0);
        let mut top = 0.0;
        let mut first = heights.len();
        let mut end = heights.len();
        for (index, height) in heights.iter().enumerate() {
            if top >= offset + viewport {
                end = index;
                break;
            }
            top += height;
            if top > offset && first == heights.len() {
                first = index;
            }
        }
        let start = first.saturating_sub(QUEUE_OVERSCAN);
        let end = end.saturating_add(QUEUE_OVERSCAN).min(heights.len());
        Self {
            range: start..end,
            jobs: Vec::new(),
            above: heights[..start].iter().sum(),
            below: heights[end..].iter().sum(),
        }
    }
}

/// The height of a job's row, the gap to the next one included.
fn row_height(job: &TransferJob) -> f32 {
    let warnings = match &job.state {
        TransferState::CompletedWithWarnings(warnings) => warnings.len(),
        _ => 0,
    };
    let details = usize::from(job.note.is_some()) + warnings;
    FIRST_LINE_HEIGHT
        + LINE_GAP
        + SECOND_LINE_HEIGHT
        + details as f32 * (LINE_GAP + SECOND_LINE_HEIGHT)
        + GAP
}

/// `line` cut at the width of the row, with all of it on hover.
fn one_line(line: String, style: fn(&Theme) -> text::Style) -> Element<'static, Message> {
    let shown = container(
        text(line.clone())
            .size(SMALL_TEXT_SIZE)
            .style(style)
            .wrapping(text::Wrapping::None),
    )
    .width(Length::Fill)
    .clip(true);
    tip(shown, tip_element(&line), tooltip::Position::Right)
}

/// One line pair of the transfer list: what and how far, and the buttons that fit its state.
pub(super) fn job_row(job: &TransferJob) -> Element<'static, Message> {
    let name = match job.direction {
        TransferDirection::Upload => job
            .local_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default(),
        TransferDirection::Download => remote_file_name(&job.remote_path)
            .unwrap_or_default()
            .to_owned(),
    };
    let done = format_size(job.bytes_done);
    let total = job.bytes_total.map(format_size);
    let buttons: Vec<Element<'static, Message>> = match &job.state {
        TransferState::Queued | TransferState::Running => {
            vec![
                ButtonKind::Secondary
                    .compact(strings::SFTP_CANCEL)
                    .on_press(Message::Cancel(job.id))
                    .into(),
            ]
        }
        TransferState::Cancelling => Vec::new(),
        TransferState::Failed(_) | TransferState::Cancelled => {
            let resumable = job.resumable();
            // SCP has no temporary file to continue from, so it can only start over.
            let again = if resumable || job.protocol == TransferProtocol::Scp {
                strings::SFTP_RESTART
            } else {
                strings::SFTP_RETRY
            };
            let mut buttons = Vec::new();
            if resumable {
                buttons.push(
                    ButtonKind::Secondary
                        .compact(strings::SFTP_RESUME)
                        .on_press(Message::Resume(job.id))
                        .into(),
                );
            }
            buttons.push(
                ButtonKind::Secondary
                    .compact(again)
                    .on_press(Message::Retry(job.id))
                    .into(),
            );
            buttons.push(
                ButtonKind::Secondary
                    .compact(strings::SFTP_REMOVE)
                    .on_press(Message::Remove(job.id))
                    .into(),
            );
            buttons
        }
        TransferState::Completed
        | TransferState::CompletedWithWarnings(_)
        | TransferState::Skipped => {
            vec![
                ButtonKind::Secondary
                    .compact(strings::SFTP_REMOVE)
                    .on_press(Message::Remove(job.id))
                    .into(),
            ]
        }
    };
    let first = row![
        text(strings::sftp_direction_label(job.direction)).size(SMALL_TEXT_SIZE),
        text(display_safe(&name))
            .size(TEXT_SIZE)
            .width(Length::Fill)
            .wrapping(text::Wrapping::None),
        row(buttons).spacing(GAP),
    ]
    .spacing(GAP)
    .align_y(Alignment::Center);
    let second = row![
        progress_bar(0.0..=1.0, job.fraction().unwrap_or(0.0))
            .length(Length::Fixed(90.0))
            .girth(6.0),
        text(strings::sftp_progress(&done, total.as_deref())).size(SMALL_TEXT_SIZE),
        match job.state {
            TransferState::Failed(_) => {
                one_line(strings::sftp_state_label(&job.state), text::danger)
            }
            _ => text(strings::sftp_state_label(&job.state))
                .size(SMALL_TEXT_SIZE)
                .style(theme::secondary_text)
                .into(),
        },
    ]
    .spacing(GAP)
    .align_y(Alignment::Center);
    let details = job_details(job).into_iter().map(|line| {
        container(one_line(line, theme::secondary_text))
            .height(SECOND_LINE_HEIGHT)
            .into()
    });
    column![
        first.height(FIRST_LINE_HEIGHT),
        second.height(SECOND_LINE_HEIGHT)
    ]
    .extend(details)
    .spacing(LINE_GAP)
    .into()
}

/// The lines under a job's status: the backend's note, then the warnings of a finished job.
fn job_details(job: &TransferJob) -> Vec<String> {
    let warnings = match &job.state {
        TransferState::CompletedWithWarnings(warnings) => warnings.as_slice(),
        _ => &[],
    };
    job.note
        .iter()
        .chain(warnings)
        .map(|line| display_safe(line))
        .collect()
}

#[cfg(test)]
mod column_tests {
    use super::*;

    #[test]
    fn columns_give_way_as_the_pane_narrows_and_never_crowd_the_name() {
        assert_eq!(Columns::fit(900.0), Columns::ALL);
        let widest_without_all = Columns::fit(400.0);
        assert!(widest_without_all.size && !widest_without_all.permissions);
        let narrow = Columns::fit(220.0);
        assert!(narrow.size && !narrow.modified && !narrow.permissions);
        assert_eq!(
            Columns::fit(100.0),
            Columns {
                size: false,
                permissions: false,
                modified: false
            }
        );
        for width in 0..1200 {
            let columns = Columns::fit(width as f32);
            let used = [
                (columns.size, SIZE_WIDTH),
                (columns.modified, MODIFIED_WIDTH),
                (columns.permissions, PERMISSIONS_WIDTH),
            ]
            .iter()
            .filter(|(shown, _)| *shown)
            .map(|(_, w)| w + GAP)
            .sum::<f32>();
            assert!(
                used == 0.0 || width as f32 - used >= NAME_MIN_WIDTH,
                "{width}"
            );
        }
    }
}
