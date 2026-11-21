use super::*;

impl VncTab {
    /// Draws into `targets` from now on (empty: spanning again), shown as a split from `source`.
    pub fn set_split(&mut self, source: SplitSource, targets: Vec<MonitorTarget>) {
        self.split_shown = (!targets.is_empty()).then_some((source, targets.len()));
        if targets.is_empty() {
            self.split.clear();
        } else {
            self.split.set(&self.framebuffer, targets);
        }
    }

    pub fn split_source(&self) -> Option<SplitSource> {
        self.split_shown.map(|(source, _)| source)
    }

    /// Shows `note` (a layout problem) in the bar until the next accepted layout.
    pub fn set_layout_note(&mut self, note: Option<String>) {
        self.layout_note = note;
    }

    /// Sends a SetDesktopSize built from `request`, or explains why not.
    pub fn request_layout(&mut self, request: Result<SetDesktopSize, LayoutError>) {
        let note = match request {
            Err(error) => Some(strings::vnc_layout_not_sent(&error)),
            Ok(_) if !self.features.extended_desktop_size() || self.view_only => {
                Some(strings::VNC_LAYOUT_UNSUPPORTED.to_owned())
            }
            Ok(request) => match self.handle() {
                Some(handle) if handle.set_desktop_size(request) => None,
                _ => Some(strings::VNC_LAYOUT_UNSUPPORTED.to_owned()),
            },
        };
        self.layout_note = note;
    }

    /// The pointer shape the server last sent.
    pub fn last_cursor(&self) -> Option<&CursorImage> {
        self.last_cursor.as_ref()
    }

    /// The multi-monitor buttons of the bar: split when connected, span and fit (when
    /// the server takes layout requests and the session is interactive) when split.
    pub(super) fn monitor_buttons(&self) -> Vec<(&'static str, Request)> {
        if self.split_shown.is_some() {
            let mut buttons = vec![(strings::VNC_SPAN, Request::Span)];
            if self.features.extended_desktop_size() && !self.view_only {
                buttons.push((strings::VNC_FIT_MONITORS, Request::FitToMonitors));
            }
            buttons
        } else if self.state == TabState::Connected && self.info.is_some() {
            vec![(strings::VNC_SPLIT, Request::Split)]
        } else {
            Vec::new()
        }
    }
}
