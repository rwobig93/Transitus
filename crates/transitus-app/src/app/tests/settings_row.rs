//! Open settings on a row of the window that is already open: the page shows the row's section,
//! scrolls to the row and focuses its control.

use iced::advanced::widget::{Id, Operation};
use iced::{Rectangle, Size, Vector};

use super::*;
use crate::panels::focus_probe::Probe;

/// Reads how far the settings page is scrolled.
#[derive(Default)]
struct PageOffset(Option<f32>);

impl Operation for PageOffset {
    fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
        operate(self);
    }

    fn scrollable(
        &mut self,
        id: Option<&Id>,
        _: Rectangle,
        _: Rectangle,
        translation: Vector,
        _: &mut dyn iced::advanced::widget::operation::Scrollable,
    ) {
        if id == Some(&settings_screen::SCROLL_ID) {
            self.0 = Some(translation.y);
        }
    }
}

/// A window short enough that the host key rows do not all fit.
const SHORT: Size = Size::new(1000.0, 120.0);

#[test]
fn open_settings_with_the_window_open_scrolls_to_the_row_and_focuses_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let _ = app.update(Message::OpenSettings);
    let windows = settings_windows(&app);
    assert_eq!(windows.len(), 1);
    let window = windows[0];

    let focused_at = |app: &mut App, row: settings_screen::RowId| {
        let task = app.open_settings_at(row);
        assert_eq!(settings_windows(app), [window], "the open window is reused");
        let mut probe = Probe::sized(app.view(window), SHORT);
        assert!(probe.apply(task) >= 1, "the page operations run");
        let mut offset = PageOffset::default();
        probe.operate(&mut offset);
        (
            probe.focused_position().expect("a focused control"),
            offset.0,
        )
    };

    let (tofu, tofu_offset) = focused_at(&mut app, settings_screen::RowId::HostKeyTofu);
    assert_eq!(
        app.settings.selected_section(),
        settings_screen::SettingsSection::SshHostKeys
    );
    let (legacy, legacy_offset) = focused_at(&mut app, settings_screen::RowId::HostKeyLegacy);

    assert!(tofu < legacy, "each row focuses its own control");
    assert!(
        legacy_offset > tofu_offset,
        "the lower row scrolls further: {tofu_offset:?} then {legacy_offset:?}"
    );
}
