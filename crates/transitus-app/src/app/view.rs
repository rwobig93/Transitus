//! Drawing: [`App::view`] and [`App::title`] dispatch on the window's role; the main window's
//! toolbar, panels and status bar, and the dialogs drawn over a window.

use iced::widget::column;

use super::*;

impl App {
    /// Draws window `window`: the main window with its toolbar, panels and status bar, a
    /// workspace window with only its tabs. With the custom title bar (`title_bar`) the toolbar
    /// is the main window's bar and the other windows get a slim one; every dialog of the window
    /// is inside the frame, so its buttons and resize zones stay usable.
    pub fn view(&self, window: window::Id) -> Element<'_, Message> {
        let view = self.framed_view(window);
        let view = match self.windows.role(window) {
            // While a dialog is open elsewhere, or a file-manager tab or connect prompt moves
            // focus in another workspace window, Tab must not leave it for this window, so its
            // focusable widgets (title bar included) are hidden from focus traversal.
            Some(WindowRole::Main | WindowRole::Workspace) => focus::inert_when(
                view,
                (self.modal_open() && !self.modal_in(window))
                    || self
                        .tabbing_window()
                        .is_some_and(|tabbing| tabbing != window),
            ),
            _ => view,
        };
        // An invisible 1x1 shader in the top-left corner of every window: whichever window draws
        // first registers the graphics device with the probe.
        stack![view, GpuProbe::element()].into()
    }

    fn framed_view(&self, window: window::Id) -> Element<'_, Message> {
        let role = self.windows.role(window);
        let content = self.window_content(window);
        // Alt chords stay out of every input; a remote monitor sends all its keys to the host.
        fn guard(role: Option<WindowRole>, view: Element<'_, Message>) -> Element<'_, Message> {
            if role == Some(WindowRole::RemoteMonitor) {
                view
            } else {
                chord_guard(view)
            }
        }
        let Some(bar) = self.windows.title_bar(window) else {
            return guard(role, content);
        };
        let height = role.map_or(title_bar::SLIM_HEIGHT, title_bar::bar_height);
        // The toolbar's own controls take presses unless a dialog covers them.
        let drag_on_top = role != Some(WindowRole::Main) || self.modal_in(window);
        guard(
            role,
            bar.drag_on_top(drag_on_top)
                .frame(content, height, move |message| {
                    Message::Windows(window_modes::Message::TitleBar(window, message))
                }),
        )
    }

    /// What [`App::view`] draws inside the title bar's frame.
    fn window_content(&self, window: window::Id) -> Element<'_, Message> {
        let theme = self.active_theme().terminal_theme();
        // A window without the main window's toolbar shows its title on a slim bar of its own;
        // the slot stays when it is empty, so the content below keeps its widget state.
        let slim: Element<'_, Message> = match self.windows.title_bar(window) {
            Some(_) => TitleBar::slim(self.title(window)),
            None => space().height(0).into(),
        };
        match self.windows.role(window) {
            Some(WindowRole::Main) => self.main_window_view(window, theme),
            Some(WindowRole::Workspace) => self.workspace_window_view(window, theme, slim),
            // One monitor of a remote desktop, nothing else.
            Some(WindowRole::RemoteMonitor) => self
                .windows
                .monitor_window_view(window)
                .map(Message::Windows),
            Some(WindowRole::SessionProperties) => {
                ChildWindows::frame(slim, self.session_properties_window_view(window))
            }
            // The bulk editor's own keys keep Tab inside the window; it is empty while closing.
            Some(WindowRole::BulkProperties) => {
                let editor = self
                    .bulk_editors
                    .view(window)
                    .map(move |message| Message::BulkProperties(window, message));
                ChildWindows::frame(slim, editor)
            }
            // Tab stays inside the window's own content, not the main window's widgets.
            Some(WindowRole::Settings) => {
                let settings = ModalKeys::new("settings")
                    .with_tab_traversal()
                    .find(Message::Settings(settings_screen::Message::FocusSearch))
                    .wrap(self.settings.view(&self.themes).map(Message::Settings));
                ChildWindows::frame(slim, settings)
            }
            // Empty while closing; the window's own keys keep Tab inside it.
            Some(WindowRole::ImportExport) => {
                let content = self
                    .import_export
                    .view()
                    .map_or_else(|| space().into(), |view| view.map(Message::ImportExport));
                ChildWindows::frame(slim, content)
            }
            // The manager's own keys keep Tab inside the window; it is empty while closing.
            Some(WindowRole::Credentials) => {
                let manager = self
                    .session_lock
                    .manager_view()
                    .map_or_else(|| space().into(), |view| view.map(Message::VaultManager));
                ChildWindows::frame(slim, manager)
            }
            // Empty while closing; the editors' own keys keep Tab inside the window.
            Some(WindowRole::Profiles) => {
                let editors = self
                    .profile_editors
                    .view()
                    .map_or_else(|| space().into(), |view| view.map(Message::ProfileEditors));
                ChildWindows::frame(slim, editors)
            }
            // Empty while closing; the editor's own keys keep Tab inside the window.
            Some(WindowRole::ThemeEditor) => {
                let editor = self
                    .theme_editors
                    .view()
                    .map_or_else(|| space().into(), |view| view.map(Message::ThemeEditor));
                ChildWindows::frame(slim, editor)
            }
            // Empty while closing; the viewer's own keys keep Tab inside the window.
            Some(WindowRole::FileViewer) => {
                let viewer = self
                    .viewers
                    .view(window)
                    .map(move |message| Message::Viewer(window, message));
                ChildWindows::frame(slim, viewer)
            }
            // Empty while closing; the window's own keys keep Tab inside it.
            Some(WindowRole::Update) => {
                let update = self
                    .updates
                    .window_view()
                    .map_or_else(|| space().into(), |view| view.map(Message::Updates));
                ChildWindows::frame(slim, update)
            }
            // Empty while closing; the window's own keys keep Tab inside it.
            Some(WindowRole::FailureDetail) => {
                let detail = self
                    .failure_details
                    .view(window)
                    .map(move |message| Message::FailureDetail(window, message));
                ChildWindows::frame(slim, detail)
            }
            // Empty while closing; the window's own keys keep Tab inside it.
            Some(WindowRole::ScriptProperties | WindowRole::ScriptRun | WindowRole::ScriptBulk) => {
                let shown = self
                    .script_windows
                    .view(window)
                    .map(move |message| Message::ScriptWindow(window, message));
                ChildWindows::frame(slim, shown)
            }
            // Empty while closing; the window's own keys keep Tab inside it.
            Some(WindowRole::SessionDetails) => {
                ChildWindows::frame(slim, self.session_details_window_view(window))
            }
            // Empty while closing; the window's own keys keep Tab inside it.
            Some(WindowRole::SessionWarnings) => {
                ChildWindows::frame(slim, self.session_warnings_window_view(window))
            }
            // Empty while closing; the window's own keys keep Tab inside it.
            Some(WindowRole::LiveForwards) => {
                ChildWindows::frame(slim, self.live_forwards_window_view(window))
            }
            // The window's own keys keep Tab inside it.
            Some(WindowRole::TriggerFailures) => {
                ChildWindows::frame(slim, self.trigger_failures_window_view(window))
            }
            // The window's own keys keep Tab inside it.
            Some(WindowRole::LogFormatHelp) => {
                let help = LogFormatHelp::view()
                    .map(move |message| Message::LogFormatHelp(window, message));
                ChildWindows::frame(slim, help)
            }
            // The window's own keys keep Tab inside it.
            Some(WindowRole::Keymaps) => {
                let shortcuts = KeymapsWindow::current(&self.keymaps_filter)
                    .map(move |message| Message::Keymaps(window, message));
                ChildWindows::frame(slim, shortcuts)
            }
            // The window's own keys keep Tab inside it; empty once its button is gone.
            Some(WindowRole::SendOptions) => {
                let options = self.profile_editors.options_target_name().map_or_else(
                    || space().into(),
                    |target| {
                        SendOptions::view(&target)
                            .map(move |message| Message::SendOptions(window, message))
                    },
                );
                ChildWindows::frame(slim, options)
            }
            // A window that is still opening or already closed.
            None => space().into(),
        }
    }

    /// The main window: the toolbar, panels and status bar with its dialogs over them.
    fn main_window_view(&self, window: window::Id, theme: TerminalTheme) -> Element<'_, Message> {
        let main = self.main_view(theme);
        let main = self.paste_review_overlay(window, main);
        let main = self.close_confirm_overlay(window, main);
        let main = self.prompt_overlays(window, main);
        let main = self.one_time_overlay(window, main);
        let main = self.session_lock.overlay_main(main, Message::VaultSetup);
        self.unlock_overlay(window, main)
    }

    /// A workspace window: its tabs under the slim title bar, its status bar or pills, and its
    /// dialogs over them.
    fn workspace_window_view<'a>(
        &'a self,
        window: window::Id,
        theme: TerminalTheme,
        slim: Element<'a, Message>,
    ) -> Element<'a, Message> {
        // Without the status bar the pills keep a strip of their own.
        let status = if self.panels.view_prefs().shows(ViewItem::StatusBar) {
            Some(Element::from(layout::status_region(
                self.status_bar(window, false),
            )))
        } else {
            let (failures, warnings) = (self.failures_pill(), self.status_pills(window));
            (failures.is_some() || warnings.is_some())
                .then(|| Element::from(layout::pills_strip(failures, warnings)))
        };
        let content = column![
            slim,
            self.windows
                .workspace_window_view(window, theme)
                .map(Message::Windows),
        ]
        .extend(status)
        .height(Length::Fill);
        let content = self.paste_review_overlay(window, content.into());
        let content = self.close_confirm_overlay(window, content);
        let content = self.prompt_overlays(window, content);
        let content = self.one_time_overlay(window, content);
        self.unlock_overlay(window, content)
    }

    /// The session editor of a session properties window.
    fn session_properties_window_view(&self, window: window::Id) -> Element<'_, Message> {
        let live_tabs = self
            .session_editors
            .session_of(window)
            .is_some_and(|session| self.has_open_tabs(session));
        self.session_editors
            .view(window, live_tabs)
            .map(move |message| Message::SessionProperties(window, message))
    }

    /// The content of a session details window: the details of its tab, if it is still open, as last
    /// synced.
    fn session_details_window_view(&self, window: window::Id) -> Element<'_, Message> {
        let tab = self.session_detail_windows.tab(window);
        let forwards = tab.is_some_and(|tab| self.offers_live_forwards(tab));
        self.session_detail_windows
            .view(window, forwards)
            .map(move |message| Message::SessionDetails(window, message))
    }

    /// The content of a session warnings window: the warnings of its tab.
    fn session_warnings_window_view(&self, window: window::Id) -> Element<'_, Message> {
        let lines = self
            .session_warning_windows
            .tab(window)
            .map(|tab| self.session_warnings_of(tab))
            .unwrap_or_default();
        self.session_warning_windows
            .view(window, &lines)
            .map(move |message| Message::SessionWarnings(window, message))
    }

    /// The content of a live forwards window: the forwards of its tab.
    fn live_forwards_window_view(&self, window: window::Id) -> Element<'_, Message> {
        let credentials = self.session_lock.credential_names();
        let active = self
            .live_forward_windows
            .tab(window)
            .map(|tab| self.sessions.forwards(tab))
            .unwrap_or_default();
        let context = live_forwards::Context {
            active: &active,
            gate: self.settings.effective().ssh_forwarding_gate,
            credentials: &credentials,
            vault_unopened: self.session_lock.vault_slot().is_unopened(),
        };
        self.live_forward_windows
            .view(window, &context)
            .map(move |message| Message::LiveForwards(window, message))
    }

    /// The script, session, RDP and VNC prompt dialogs over `base`, when their owner is in
    /// `window`.
    fn prompt_overlays<'a>(
        &'a self,
        window: window::Id,
        base: Element<'a, Message>,
    ) -> Element<'a, Message> {
        let base = match self.automation.dialog_owner() {
            Some(owner) if self.windows.window_for(owner) == window => {
                self.automation.overlay(base, Message::Automation)
            }
            _ => base,
        };
        let base = match self.rdp.dialog_owner() {
            Some(owner) if self.windows.window_for(owner) == window => {
                self.rdp.overlay(base, Message::Rdp)
            }
            _ => base,
        };
        let base = match self.vnc.dialog_owner() {
            Some(owner) if self.windows.window_for(owner) == window => {
                self.vnc.overlay(base, Message::Vnc)
            }
            _ => base,
        };
        match self.sessions.dialog_owner() {
            Some(owner) if self.windows.window_for(owner) == window => {
                self.sessions.overlay(base, Message::Session)
            }
            _ => base,
        }
    }

    /// The one-time connect dialog over `base`, when `window` is the one that draws it.
    fn one_time_overlay<'a>(
        &'a self,
        window: window::Id,
        base: Element<'a, Message>,
    ) -> Element<'a, Message> {
        match &self.one_time_dialog {
            Some(open) if self.windows.window_for(open.owner) == window => {
                crate::dialogs::modal(base, open.dialog.view().map(Message::OneTimeDialog))
            }
            _ => base,
        }
    }

    /// The vault unlock dialog over `base`, when `window` is the one used last.
    fn unlock_overlay<'a>(
        &'a self,
        window: window::Id,
        base: Element<'a, Message>,
    ) -> Element<'a, Message> {
        match self.session_lock.unlock_owner() {
            Some(owner) if self.windows.window_for(owner) == window => {
                let base = self
                    .session_lock
                    .source_overlay(base, Message::SourceUnlock);
                self.session_lock.overlay(base, Message::VaultUnlock)
            }
            _ => base,
        }
    }
    /// The status bar segment of the session in `window`'s active tab, if it has one.
    fn session_segment(&self, window: window::Id) -> Option<Element<'_, Message>> {
        self.sessions
            .segment(&self.windows, window)
            .map(|segment| segment.map(Message::Session))
            .or_else(|| {
                self.rdp
                    .segment(&self.windows, window)
                    .map(|segment| segment.map(Message::Rdp))
            })
    }

    /// The standing warnings of the session behind `tab`, in full: SSH, Telnet, Serial, local
    /// shell and RDP sessions.
    pub(super) fn session_warnings_of(&self, tab: TabId) -> Vec<String> {
        if let Some(details) = self.session_details_of(tab) {
            return details.warning_lines().to_vec();
        }
        let Some(found) = self.find_tab(tab) else {
            return Vec::new();
        };
        if let Some(vnc) = found.chrome_as::<VncTab>() {
            return vnc.warnings().into_iter().map(str::to_owned).collect();
        }
        found
            .content()
            .files()
            .map_or_else(Vec::new, |files| files.warnings().to_vec())
    }

    /// The warnings pill of the active tab of `window`: how many warnings it has, opening their
    /// window; `None` when the tab has none.
    pub(super) fn warnings_pill(&self, window: window::Id) -> Option<Element<'_, Message>> {
        let tab = self.windows.workspace(window)?.active_tab()?.id();
        let lines = self.session_warnings_of(tab);
        let shown = !lines.is_empty() && self.dismissed_warnings.get(&tab) != Some(&lines);
        shown.then(|| {
            Pill::new(
                PillKind::Warning,
                strings::session_warnings_pill(lines.len()),
            )
            .on_press(Message::OpenSessionWarnings(tab))
            .on_dismiss(Message::DismissWarningsPill(tab))
            .id(status_bar::WARNINGS_PILL)
            .view()
        })
    }

    /// The status bar content of `window`: the panels notice when `notice` (the main window
    /// only), the segment of the active session, the pills and the Details button.
    pub(super) fn status_bar(&self, window: window::Id, notice: bool) -> Element<'_, Message> {
        let status = self
            .panels
            .notice()
            .filter(|_| notice)
            .unwrap_or_default()
            .to_owned();
        layout::StatusBar::new(status)
            .session(self.session_segment(window))
            .details(self.details_button(window))
            .failures(self.failures_pill())
            .warnings(self.status_pills(window))
            .update(self.updates.status_pill(Message::Updates))
            .into()
    }

    /// The Details button for the active tab of `window` when it has details (a session, remote
    /// desktop or file tab); `None` otherwise.
    pub(super) fn details_button(&self, window: window::Id) -> Option<Element<'_, Message>> {
        let tab = self.windows.workspace(window)?.active_tab()?.id();
        self.session_details_of(tab)?;
        Some(status_bar::details_button(Some(
            Message::OpenSessionDetails(tab),
        )))
    }

    /// The paste review popup over `base`, in the window that holds the pasting tab only.
    fn paste_review_overlay<'a>(
        &'a self,
        window: window::Id,
        base: Element<'a, Message>,
    ) -> Element<'a, Message> {
        match self.paste_review_in(window) {
            Some(review) => {
                let ask = self.confirms_multiline_paste(window, review.tab());
                popup::over(base, review.popup(ask).map(Message::PasteReview))
            }
            None => base,
        }
    }

    /// The question before closing tabs a script run holds over `base`, in the window that
    /// raised it only.
    fn close_confirm_overlay<'a>(
        &'a self,
        window: window::Id,
        base: Element<'a, Message>,
    ) -> Element<'a, Message> {
        match self
            .pending_close
            .as_ref()
            .filter(|_| self.close_confirm_in(window))
        {
            Some(pending) => popup::over(base, pending.popup().map(Message::CloseConfirm)),
            None => base,
        }
    }

    /// Whether the terminal of `tab` in `window` asks before a multi-line paste: its input
    /// options, the resolved units of its session.
    pub(super) fn confirms_multiline_paste(&self, window: window::Id, tab: TabId) -> bool {
        self.windows
            .workspace(window)
            .and_then(|workspace| workspace.tabs().find(|candidate| candidate.id() == tab))
            .and_then(|tab| tab.content().terminal())
            .map_or(InputConfig::default(), |terminal| terminal.input_config())
            .confirm_multiline_paste
    }

    /// The toolbar's View button with its menu.
    pub(super) fn view_button(&self) -> Element<'_, Message> {
        context_menu(
            layout::view_button(Message::OpenViewMenu),
            self.view_entries(),
            &self.view_menu,
        )
        .on_close(Message::CloseViewMenu)
        .into()
    }

    /// The View menu: one checkbox per part of the window, then the keyboard shortcuts window,
    /// checked while it is open. The session list and the drawer exist only in Central mode, so
    /// in Session list mode the menu holds the status bar and the shortcuts.
    fn view_entries(&self) -> Vec<MenuEntry<Message>> {
        let prefs = self.panels.view_prefs();
        let entry = |label: &str, item: ViewItem| {
            MenuItem::new(label, Message::Panels(panels::Message::ToggleView(item)))
                .checked(prefs.shows(item))
                .into()
        };
        let mut entries = Vec::new();
        if self.windows.mode() != WindowMode::SessionList {
            entries.push(entry(
                strings::VIEW_MENU_SESSION_LIST,
                ViewItem::SessionList,
            ));
            entries.push(entry(strings::VIEW_MENU_DRAWER, ViewItem::Drawer));
        }
        entries.push(entry(strings::VIEW_MENU_STATUS_BAR, ViewItem::StatusBar));
        entries.push(entry(
            strings::VIEW_MENU_SESSION_HISTORY,
            ViewItem::SessionHistory,
        ));
        entries.push(MenuEntry::Separator);
        entries.push(
            MenuItem::new(strings::VIEW_MENU_KEYMAPS, Message::ToggleKeymaps)
                .checked(self.keymaps_window().is_some())
                .into(),
        );
        entries
    }

    pub(super) fn main_view(&self, theme: TerminalTheme) -> Element<'_, Message> {
        let session_list = self.windows.mode() == WindowMode::SessionList;
        let content = if session_list {
            self.session_list_view()
        } else {
            self.windows
                .main_workspace_view(theme)
                .map(|view| view.map(Message::Windows))
        };
        let workspace = Some(content.unwrap_or_else(|| space().into()));
        let status_visible = self.panels.view_prefs().shows(ViewItem::StatusBar);
        // The connect bar takes the room up to the icon buttons on the right (at most its
        // width), in both modes. Settings is the last of them, next to the window controls.
        let toolbar_pill = self
            .status_pills(self.windows.main_window())
            .filter(|_| !status_visible);
        let right = layout::button_group(
            [profile_editors::toolbar().map(Message::ProfileEditors)]
                .into_iter()
                .chain(
                    self.session_lock
                        .toolbar()
                        .map(|vault| vault.map(Message::SessionLock)),
                )
                .chain(self.failures_pill().filter(|_| !status_visible))
                .chain(toolbar_pill)
                .chain([
                    self.view_button(),
                    layout::settings_button(Message::OpenSettings),
                ]),
        );
        // The system title bar cannot show the name, so while an update waits the toolbar does.
        let main = self.windows.main_window();
        let name = title_bar::AppName::new(self.updates.offer()).glowing_at(self.glow_level());
        let bar = self.windows.title_bar(main);
        let open = Message::Updates(updates::Message::Open);
        let leading = (bar.is_none() && name.is_offered()).then(|| name.view(open.clone()));
        let toolbar = layout::toolbar_row(
            leading,
            self.connect_bar
                .view(Placement::Toolbar)
                .map(Message::ConnectBar),
            right,
        );
        // With the custom title bar the toolbar is the window's bar, so no row is added. The name
        // is a control of the toolbar for keyboard focus either way.
        let toolbar = match bar {
            Some(bar) => {
                let title_bar_message =
                    move |message| Message::Windows(window_modes::Message::TitleBar(main, message));
                // Only while up to date: with an offer the name opens it, otherwise there is
                // nothing a click could usefully do.
                let check = self
                    .updates
                    .is_up_to_date()
                    .then(|| title_bar_message(title_bar::Message::NameReleased));
                bar.bar(name.view_checking(open, check), toolbar, title_bar_message)
            }
            None => toolbar,
        };
        let toolbar = focus_report(toolbar, Message::ToolbarFocused);
        // The pointer moving onto the toolbar leaves a hover-opened panel overlay.
        let toolbar = mouse_area(toolbar).on_enter(Message::Panels(panels::Message::OverlayLeft));
        let mut slots = layout::Slots {
            toolbar: Some(toolbar.into()),
            workspace,
            status: status_visible.then(|| self.status_bar(main, true)),
            status_visible,
            ..layout::Slots::default()
        };
        let base = if session_list {
            // The session tree is the content itself, so it is not docked a second time.
            layout::view_without_panels(slots)
        } else {
            self.panels.fill_slots(&mut slots, Message::Panels);
            layout::view(slots)
        };
        // Questions of the window itself: a panel's (the session tree's delete) or the mode switch.
        let base = self.panels.overlay_popup(base);
        let base = match self.windows.confirmation_view() {
            Some(popup) => popup::over(base, popup.map(Message::Windows)),
            None => base,
        };
        let base = if self.automation.is_exiting() {
            popup::over(base, Self::exit_scripts_popup())
        } else {
            base
        };
        match &self.folder_picker {
            Some(open) => {
                crate::dialogs::modal(base, open.picker.view().map(Message::FolderPicker))
            }
            None => base,
        }
    }

    /// What the main window shows while the app waits for the exit scripts.
    fn exit_scripts_popup<'a>() -> popup::Popup<'a, Message> {
        popup::Popup::new(
            EXIT_SCRIPTS_POPUP,
            strings::EXIT_SCRIPTS_TITLE,
            Message::ExitScriptsSkip,
        )
        .text(strings::EXIT_SCRIPTS_BODY)
        .button(
            popup::PopupButton::new(strings::EXIT_SCRIPTS_SKIP, Message::ExitScriptsSkip).safe(),
        )
    }

    /// The main window's content in Session-list mode: the session tree.
    fn session_list_view(&self) -> Option<Element<'_, Message>> {
        self.panels
            .host::<SessionTree>(&SessionTree::panel_id())
            .map(PanelHost::view)
    }

    pub fn theme(&self, _window: window::Id) -> iced::Theme {
        self.active_theme().iced()
    }

    pub fn title(&self, window: window::Id) -> String {
        match self.windows.role(window) {
            Some(WindowRole::SessionProperties) => self.session_editors.title(window),
            Some(WindowRole::ImportExport) => self.import_export.title(),
            Some(WindowRole::BulkProperties) => self.bulk_editors.title(window),
            Some(WindowRole::ThemeEditor) => self.theme_editors.title(),
            Some(WindowRole::FileViewer) => self.viewers.title(window),
            Some(WindowRole::FailureDetail) => self.failure_details.title(window),
            Some(WindowRole::ScriptProperties | WindowRole::ScriptRun | WindowRole::ScriptBulk) => {
                self.script_windows.title(window)
            }
            Some(WindowRole::SessionDetails) => self
                .session_detail_windows
                .tab(window)
                .and_then(|tab| self.find_tab(tab))
                .map_or_else(
                    || self.windows.title(window),
                    |tab| strings::session_details_window_title(tab.title()),
                ),
            Some(WindowRole::SessionWarnings) => self
                .session_warning_windows
                .tab(window)
                .and_then(|tab| self.find_tab(tab))
                .map_or_else(
                    || self.windows.title(window),
                    |tab| strings::session_warnings_window_title(tab.title()),
                ),
            Some(WindowRole::LiveForwards) => self
                .live_forward_windows
                .tab(window)
                .and_then(|tab| self.find_tab(tab))
                .map_or_else(
                    || self.windows.title(window),
                    |tab| strings::live_forwards_window_title(tab.title()),
                ),
            _ => self.windows.title(window),
        }
    }

    /// The pill that says the display runs without a graphics device; `None` otherwise.
    pub(super) fn no_graphics_pill(&self) -> Option<Element<'_, Message>> {
        self.render_health.shows_pill().then(|| {
            Pill::new(PillKind::Warning, strings::NO_GRAPHICS_PILL)
                .tip(strings::NO_GRAPHICS_PILL_TIP)
                .on_dismiss(Message::DismissGraphicsPill)
                .view()
        })
    }

    /// The pills at the right end of a status bar: no graphics device, then the warnings of the
    /// active tab of `window`.
    fn status_pills(&self, window: window::Id) -> Option<Element<'_, Message>> {
        match (self.no_graphics_pill(), self.warnings_pill(window)) {
            (Some(graphics), Some(warnings)) => Some(
                row![graphics, warnings]
                    .spacing(style::SPACE_XS)
                    .align_y(iced::Alignment::Center)
                    .into(),
            ),
            (graphics, warnings) => graphics.or(warnings),
        }
    }
}
