//! Drawing of the tree, its header, rows, popups and history.

use iced::widget::{column, row};

use super::*;

impl SessionTree {
    pub(super) fn content(&self) -> Element<'_, Message> {
        let mut tree = column![self.with_panel_menu(self.tree_view())]
            .spacing(GAP)
            .height(Length::Fill);
        if self.shows_top_level_drop() {
            tree = tree.push(self.top_level_drop());
        }
        let lists: Element<'_, Message> = match self.history_split_state() {
            Some(state) => split(
                Axis::Vertical,
                state,
                tree,
                self.history_view(),
                Message::HistoryResized,
            )
            .id(HISTORY_SPLIT_ID)
            .name(strings::SESSION_HISTORY_SPLIT_NAME)
            .into(),
            None => tree.into(),
        };
        let mut body = column![self.header(), self.search_bar(), lists].spacing(GAP);
        if let Some(notice) = &self.notice {
            body = body.push(self.notice_bar(notice));
        }
        body.width(Length::Fill).height(Length::Fill).into()
    }

    /// The icon button row above the search box: pin, new folder, expand all, collapse all, new
    /// session. The pin shows the action it does, so its icon and name flip with the dock state.
    pub(super) fn header(&self) -> Element<'_, Message> {
        let (pin_icon, pin_name) = if self.pinned {
            (Icon::PinOff, strings::SESSION_HEADER_UNPIN)
        } else {
            (Icon::Pin, strings::SESSION_HEADER_PIN)
        };
        let button = |icon, name, message| {
            ButtonKind::Secondary
                .icon(icon, name, Some(message))
                .padding([3.0, 6.0])
        };
        row![
            button(pin_icon, pin_name, Message::TogglePinned),
            button(
                Icon::FolderPlus,
                strings::TREE_NEW_FOLDER,
                Message::NewFolder
            ),
            button(
                Icon::ChevronsDown,
                strings::TREE_EXPAND_ALL,
                Message::ExpandAll
            ),
            button(
                Icon::ChevronsUp,
                strings::TREE_COLLAPSE_ALL,
                Message::CollapseAll
            ),
            button(Icon::Plus, strings::TREE_NEW_SESSION, Message::NewSession),
        ]
        .spacing(GAP)
        .into()
    }

    pub(super) fn search_bar(&self) -> Element<'_, Message> {
        search_bar(
            strings::TREE_SEARCH_PLACEHOLDER,
            &self.search,
            SEARCH_ID,
            strings::TREE_CLEAR_SEARCH,
            Message::SearchChanged,
            Message::SearchCleared,
        )
    }

    pub(super) fn tree_view(&self) -> Element<'_, Message> {
        let status = match &self.load {
            LoadState::NotOpened => Some(strings::SESSION_STORE_UNAVAILABLE.to_owned()),
            LoadState::Loading => Some(strings::TREE_LOADING.to_owned()),
            LoadState::Failed(reason) => Some(strings::session_store_failed(reason)),
            LoadState::Ready { .. } if self.rows.is_empty() && self.model.is_filtering() => {
                Some(strings::TREE_NO_MATCHES.to_owned())
            }
            LoadState::Ready { .. } if self.rows.is_empty() => Some(strings::TREE_EMPTY.to_owned()),
            LoadState::Ready { .. } => None,
        };
        let mut view = column![].spacing(GAP).height(Length::Fill);
        match status {
            Some(status) => {
                view = view.push(text(status).size(TEXT_SIZE));
            }
            None => view = view.push(self.row_list()),
        }
        if let LoadState::Ready { skipped, newer } = self.load {
            if skipped > 0 {
                view = view.push(text(strings::skipped_items(skipped)).size(SMALL_TEXT_SIZE));
            }
            if newer > 0 {
                view = view.push(text(strings::newer_items(newer)).size(SMALL_TEXT_SIZE));
            }
        }
        view.into()
    }

    /// The rows in and near view, between two spacers that stand in for the rest, so the
    /// scrollbar still spans the whole list.
    pub(super) fn row_list(&self) -> Element<'_, Message> {
        let window = model::visible_window(
            self.rows.len(),
            self.scroll.offset_y,
            self.scroll.viewport_height.max(MIN_BUILT_HEIGHT),
            ROW_HEIGHT,
            OVERSCAN_ROWS,
        );
        let mut list = column![space::vertical().height(window.start as f32 * ROW_HEIGHT)];
        for row in &self.rows[window.clone()] {
            list = list.push(self.row_view(row));
        }
        list =
            list.push(space::vertical().height((self.rows.len() - window.end) as f32 * ROW_HEIGHT));
        let list = keys::key_rows(
            list.width(Length::Fill),
            TREE_ID,
            ROW_HEIGHT,
            self.current_index(),
            Message::Key,
        );
        style::scroll(list)
            .id(TREE_SCROLL_ID)
            .on_scroll(|viewport| Message::Scrolled {
                offset_y: viewport.absolute_offset().y,
                viewport_height: viewport.bounds().height,
            })
            .width(Length::Fill)
            .height(Length::Fill)
            .into()
    }

    pub(super) fn row_view(&self, line: &Row) -> Element<'_, Message> {
        let node = line.node;
        let indent = space::horizontal().width(line.depth as f32 * INDENT);
        if let Some(rename) = self.rename.as_ref().filter(|r| r.node == node) {
            return self.rename_row(rename, line.depth);
        }

        // A quiet selection keeps the row's own text colors on a light fill (see `quiet` below).
        let quiet = self.selection_quiet && self.selection.contains(node);
        let selected = self.selection.contains(node) && !quiet;
        let marker = self.row_marker(line);
        let label = self.row_label(node, selected);

        // A row waiting to be pasted says so in words, not only in the look.
        let label: Element<'_, Message> = match self.clip.as_ref() {
            Some(clip) if clip.nodes.contains(&node) => {
                let mark = match clip.mode {
                    ClipMode::Cut => keys::CUT_MARK,
                    ClipMode::Copy => keys::COPY_MARK,
                };
                row![label, text(mark).size(SMALL_TEXT_SIZE)]
                    .align_y(Alignment::Center)
                    .into()
            }
            _ => label,
        };

        // An accepted or refused drop says so in words, not only in the fill. An insertion
        // above or below the row is a line along that edge, and a refused one fills the row.
        let into = self.drop_hint(DropTarget::Node(node));
        let above = self.drop_hint(DropTarget::Before(node));
        let below = self.drop_hint(DropTarget::After(node));
        let hint = into.or(above.filter(|ok| !ok)).or(below.filter(|ok| !ok));
        let edge = match (above, below) {
            (Some(true), _) => Some(DropEdge::Above),
            (_, Some(true)) => Some(DropEdge::Below),
            _ => None,
        };
        let words = row_cues::drop_label(into)
            .or_else(|| row_cues::edge_drop_label(DropEdge::Above, above))
            .or_else(|| row_cues::edge_drop_label(DropEdge::Below, below));
        let label: Element<'_, Message> = match words {
            Some(words) => row![label, text(words).size(SMALL_TEXT_SIZE)]
                .align_y(Alignment::Center)
                .into(),
            None => label,
        };
        // A selected row also carries a bar at its left edge, not only the fill.
        // No hover fill during a drag: the drop highlight is the only fill then. A quiet
        // selection is drawn on the hover fill with a bar in the text color.
        let hoverable = self.drag.pressed.is_none();
        let bar = if quiet {
            row_cues::quiet_selection_bar()
        } else {
            row_cues::selection_bar(selected)
        };
        let line_box = hover_row(
            container(
                row![bar, indent]
                    .extend(marker)
                    .push(label)
                    .height(Length::Fill)
                    .align_y(Alignment::Center),
            )
            .height(ROW_HEIGHT)
            .width(Length::Fill)
            .align_y(Alignment::Center)
            .clip(true),
        )
        .style(move |theme: &Theme, hovered| {
            row_style(theme, selected, hint, (hovered && hoverable) || quiet)
        });

        let row_box = stack![line_box, row_cues::insertion_line(edge)]
            .width(Length::Fill)
            .height(ROW_HEIGHT);
        // The tip goes inside the mouse area: a press ends it for the drag, and a wrapper that
        // came and went around the area would reset the area's click memory and so a
        // double-click.
        let tipped = match node {
            NodeId::Session(id) if self.drag.pressed.is_none() => self.model.session(id),
            _ => None,
        };
        let content: Element<'_, Message> = match tipped {
            Some(session) => RowTip::of(session).wrap(row_box.into()),
            None => row_box.into(),
        };
        let mut area = mouse_area(content)
            .on_press(Message::Pressed(node))
            .on_double_click(Message::Activated(node))
            .interaction(mouse::Interaction::Pointer);
        if self.drag.active {
            // The part of the row under the pointer says whether this is before, into or after.
            let open = line.expanded && line.has_children;
            area = area
                .on_move(move |at| {
                    Message::Entered(DropTarget::in_row(node, at.y / ROW_HEIGHT, open))
                })
                .on_exit(Message::Exited(DropTarget::Node(node)));
        }
        self.with_row_menu(node, area.into())
    }

    /// The row of the node being renamed: the name field with its confirm and cancel buttons.
    fn rename_row(&self, rename: &Rename, depth: usize) -> Element<'_, Message> {
        let indent = space::horizontal().width(depth as f32 * INDENT);
        row![
            indent,
            style::text_field(strings::TREE_NAME_PLACEHOLDER, &rename.buffer)
                .id(RENAME_ID)
                .on_input(Message::RenameChanged)
                .on_submit(Message::RenameSubmit)
                .size(TEXT_SIZE)
                .padding(1.0)
                .width(Length::Fill),
            ButtonKind::Secondary
                .compact(strings::TREE_RENAME_OK)
                .on_press(Message::RenameSubmit),
            ButtonKind::Secondary
                .compact(strings::TREE_RENAME_CANCEL)
                .on_press(Message::RenameCancel),
        ]
        .spacing(GAP)
        .height(ROW_HEIGHT)
        .align_y(Alignment::Center)
        .into()
    }

    /// The folder icon, as a button that toggles the folder when it has children to show.
    fn row_marker(&self, line: &Row) -> Option<Element<'_, Message>> {
        match line.node {
            NodeId::Folder(id) => {
                let icon = folder_icon(line.expanded).view(TEXT_SIZE);
                Some(if line.has_children {
                    button(icon)
                        .padding(0.0)
                        .width(ICON_WIDTH)
                        .style(ButtonKind::Ghost.style())
                        .on_press(Message::ToggleFolder(id))
                        .into()
                } else {
                    container(icon).width(ICON_WIDTH).into()
                })
            }
            NodeId::Session(_) => None,
        }
    }

    /// What a row says about its node: the folder's name, or a session's accent, protocol,
    /// name and host.
    fn row_label(&self, node: NodeId, selected: bool) -> Element<'_, Message> {
        match node {
            NodeId::Folder(id) => {
                let name = self
                    .model
                    .folder(id)
                    .map(|f| f.name.as_str())
                    .unwrap_or_default();
                text(name)
                    .size(TEXT_SIZE)
                    .font(Font {
                        weight: iced::font::Weight::Bold,
                        ..theme::MONO_FONT
                    })
                    .wrapping(text::Wrapping::None)
                    .into()
            }
            NodeId::Session(id) => match self.model.session(id) {
                Some(session) => widget::Row::new()
                    .extend(session.accent.map(|accent| accent_dot(accent, selected)))
                    .push(
                        ProtocolTag::new(strings::protocol_tag(&session.protocol))
                            .selected(selected)
                            .view(),
                    )
                    .push(
                        text(session.name.as_str())
                            .size(TEXT_SIZE)
                            .wrapping(text::Wrapping::None),
                    )
                    .push(
                        text(model::host_of(session))
                            .size(SMALL_TEXT_SIZE)
                            .style(move |theme: &Theme| secondary_in_row(theme, selected))
                            .wrapping(text::Wrapping::None),
                    )
                    .spacing(GAP)
                    .align_y(Alignment::Center)
                    .into(),
                None => space::horizontal().into(),
            },
        }
    }

    /// Whether dropping on `target` now would be accepted (`Some(true)`), refused
    /// (`Some(false)`), or is not being considered at all (`None`), which includes a drop that
    /// would leave the node where it is.
    pub(super) fn drop_hint(&self, target: DropTarget) -> Option<bool> {
        let source = self.drag.source()?;
        if self.drag.hover != Some(target) || target.row() == Some(source) {
            return None;
        }
        match self.model.resolve_move(source, target) {
            Ok(_) => Some(true),
            Err(MoveError::AlreadyThere) => None,
            Err(_) => Some(false),
        }
    }

    /// A drag offers the top level as a drop target: folders and sessions may both live there.
    /// A press only starts one once the pointer has left the pressed row, so a plain click shows
    /// no strip.
    pub(super) fn shows_top_level_drop(&self) -> bool {
        self.drag
            .source()
            .is_some_and(|source| self.drag.hover.and_then(DropTarget::row) != Some(source))
    }

    pub(super) fn top_level_drop(&self) -> Element<'_, Message> {
        let hint = self.drop_hint(DropTarget::TopLevel);
        mouse_area(
            container(
                row![
                    text(strings::TREE_DROP_ROOT).size(SMALL_TEXT_SIZE),
                    text(row_cues::drop_label(hint).unwrap_or_default()).size(SMALL_TEXT_SIZE),
                ]
                .align_y(Alignment::Center),
            )
            .height(ROW_HEIGHT)
            .width(Length::Fill)
            .align_y(Alignment::Center)
            .padding([0.0, GAP])
            .style(move |theme: &Theme| row_style(theme, false, hint, false)),
        )
        .on_enter(Message::Entered(DropTarget::TopLevel))
        .on_exit(Message::Exited(DropTarget::TopLevel))
        .into()
    }

    /// The delete question, while one is pending.
    pub(super) fn delete_popup(&self) -> Option<Popup<'_, Message>> {
        let pending = self.delete.as_ref()?;
        let plan = self.model.delete_plan(&pending.nodes);
        let name = match pending.nodes.as_slice() {
            [only] => self.model.name_of(*only),
            _ => None,
        };
        Some(Popup::confirm(
            DELETE_POPUP,
            strings::TREE_DELETE_TITLE,
            strings::delete_prompt(name, plan.folders.len(), plan.sessions.len()),
            strings::TREE_DELETE_CONFIRM,
            Message::DeleteConfirm,
            Message::DeleteCancel,
        ))
    }

    /// The connect question, while one is pending: which set of a folder's sessions, or a
    /// confirmation of how many.
    pub(super) fn connect_popup(&self) -> Option<Popup<'_, Message>> {
        let pending = self.connect.as_ref()?;
        let (direct, all) = (pending.direct.len(), pending.all.len());
        let cancel = PopupButton::new(strings::POPUP_CANCEL, Message::ConnectCancel).safe();
        let popup = Popup::new(
            CONNECT_POPUP,
            strings::TREE_CONNECT_TITLE,
            Message::ConnectCancel,
        );
        Some(match pending.folder.filter(|_| all > direct) {
            Some(folder) => {
                let name = self
                    .model
                    .name_of(NodeId::Folder(folder))
                    .unwrap_or_default();
                popup
                    .text(strings::connect_scope_prompt(name, direct, all))
                    .button(cancel)
                    .button(
                        PopupButton::new(
                            strings::connect_scope_direct(direct),
                            Message::ConnectPick(ConnectScope::Direct),
                        )
                        .enabled(direct > 0),
                    )
                    .button(PopupButton::new(
                        strings::connect_scope_all(all),
                        Message::ConnectPick(ConnectScope::All),
                    ))
            }
            None => popup
                .text(strings::connect_many_prompt(all))
                .button(cancel)
                .button(PopupButton::new(
                    strings::TREE_CONNECT_CONFIRM,
                    Message::ConnectPick(ConnectScope::All),
                )),
        })
    }

    /// The history below the divider: its heading over the sessions connected to last, or the
    /// empty text.
    pub(super) fn history_view(&self) -> Element<'_, Message> {
        let heading = text(strings::SESSION_HISTORY_TITLE)
            .size(TEXT_SIZE)
            .font(Font {
                weight: iced::font::Weight::Bold,
                ..theme::MONO_FONT
            })
            .wrapping(text::Wrapping::None);
        let rows: Vec<Element<'_, Message>> = self
            .history_sessions()
            .map(|session| self.history_row(session))
            .collect();
        let body: Element<'_, Message> = if rows.is_empty() {
            text(strings::SESSION_HISTORY_EMPTY).size(TEXT_SIZE).into()
        } else {
            style::scroll(widget::Column::with_children(rows).width(Length::Fill))
                .width(Length::Fill)
                .height(Length::Fill)
                .into()
        };
        column![heading, body]
            .spacing(GAP)
            .width(Length::Fill)
            .height(Length::Fill)
            .into()
    }

    /// A history row: the session's protocol and name, then the path of its folder.
    pub(super) fn history_row<'a>(&'a self, session: &'a Session) -> Element<'a, Message> {
        let id = session.id;
        let path = self
            .model
            .parent_of(NodeId::Session(id))
            .map(|folder| self.model.path_of(folder));
        let label = widget::Row::new()
            .extend(session.accent.map(|accent| accent_dot(accent, false)))
            .push(ProtocolTag::new(strings::protocol_tag(&session.protocol)).view())
            .push(
                text(session.name.as_str())
                    .size(TEXT_SIZE)
                    .wrapping(text::Wrapping::None),
            )
            .extend(path.map(|path| {
                text(path)
                    .size(SMALL_TEXT_SIZE)
                    .style(|theme: &Theme| secondary_in_row(theme, false))
                    .wrapping(text::Wrapping::None)
                    .into()
            }))
            .spacing(GAP)
            .align_y(Alignment::Center);
        let line = hover_row(
            container(label)
                .height(ROW_HEIGHT)
                .width(Length::Fill)
                .align_y(Alignment::Center)
                .padding([0.0, GAP])
                .clip(true),
        );
        let area = mouse_area(RowTip::of(session).wrap(line.into()))
            .on_double_click(Message::HistoryActivated(id))
            .interaction(mouse::Interaction::Pointer);
        let mut state = ContextMenuState::new(TREE_ID);
        let mut entries = Vec::new();
        if self.menu == Some(MenuTarget::History(id)) {
            match self.menu_at {
                Some(at) => state.open_at(at),
                None => state.open_on_content(),
            }
            entries = vec![
                MenuItem::new(strings::SESSION_HISTORY_REMOVE, Message::HistoryRemove(id)).into(),
                MenuItem::new(strings::SESSION_HISTORY_CLEAR, Message::HistoryClear).into(),
            ];
        }
        context_menu(area, entries, &state)
            .on_open(move |at| Message::OpenHistoryMenu(id, at))
            .on_close(Message::CloseMenu)
            .into()
    }

    pub(super) fn notice_bar<'a>(&'a self, notice: &'a str) -> Element<'a, Message> {
        container(
            row![
                text(notice).size(SMALL_TEXT_SIZE).width(Length::Fill),
                ButtonKind::Secondary
                    .compact(strings::TREE_DISMISS)
                    .on_press(Message::DismissNotice),
            ]
            .spacing(GAP)
            .align_y(Alignment::Center),
        )
        .padding(GAP)
        .width(Length::Fill)
        .style(style::card_danger)
        .into()
    }
}

/// The icon of a folder row: open while its children show, closed otherwise.
pub(super) const fn folder_icon(expanded: bool) -> Icon {
    if expanded {
        Icon::FolderOpen
    } else {
        Icon::Folder
    }
}

/// What hovering a session row shows: the name (with the host the row shows) on the first line
/// and, when it has one, the description on the second.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct RowTip {
    title: String,
    description: Option<String>,
    accent: Option<String>,
}

impl RowTip {
    pub(super) fn of(session: &Session) -> Self {
        let host = model::host_of(session);
        Self {
            title: if host.is_empty() {
                session.name.clone()
            } else {
                strings::session_option_label(&session.name, host)
            },
            description: Some(session.description.trim())
                .filter(|description| !description.is_empty())
                .map(str::to_owned),
            accent: session.accent.map(strings::session_accent_tip),
        }
    }

    pub(super) fn lines(&self) -> impl Iterator<Item = &str> {
        std::iter::once(self.title.as_str())
            .chain(self.description.as_deref())
            .chain(self.accent.as_deref())
    }

    /// `row` with the tip shown while the pointer rests on it.
    pub(super) fn wrap<'a>(&self, row: Element<'a, Message>) -> Element<'a, Message> {
        let lines = self.lines().fold(column![].spacing(2), |lines, line| {
            lines.push(text(line.to_owned()).size(12))
        });
        let body = container(lines).padding(4).style(style::chip);
        tip(row, body, tooltip::Position::Right)
    }
}

/// The look of a row: highlighted as an accepted or refused drop target, else selected, else
/// under the pointer (`hovered`), else bare.
pub(super) fn row_style(
    theme: &Theme,
    selected: bool,
    drop: Option<bool>,
    hovered: bool,
) -> container::Style {
    let background = match drop {
        Some(accepted) => theme::Derived::drop_fill(theme, accepted),
        None if selected => theme::Derived::selected_row(theme).color,
        None => return style::row(theme, hovered),
    };
    container::Style {
        background: Some(iced::Background::Color(background)),
        ..container::Style::default()
    }
}
