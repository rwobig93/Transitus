//! Where the areas go in each arrangement, what the handles do to the shared sizes and that every
//! browser of an arrangement draws with them.

use iced::Rectangle;
use iced::advanced::widget::Operation;
use iced::advanced::widget::operation::focusable;

use super::*;
use crate::panels::focus_probe::{Probe, named};
use crate::panels::state::{FileSplitPrefs, TabSplit};
use crate::widgets::split::{HANDLE_THICKNESS, SplitChange};

/// The window the probes draw in.
const WINDOW: iced::Size = iced::Size::new(900.0, 700.0);

/// The bounds of every focusable with an id, in focus order.
#[derive(Default)]
struct Focusables(Vec<(String, Rectangle)>);

impl Operation for Focusables {
    fn focusable(
        &mut self,
        id: Option<&widget::Id>,
        bounds: Rectangle,
        _: &mut dyn focusable::Focusable,
    ) {
        if let Some(id) = id {
            self.0.push((format!("{id:?}"), bounds));
        }
    }

    fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
        operate(self);
    }
}

impl Focusables {
    fn of(browser: &FileBrowser) -> Self {
        let mut found = Self::default();
        Probe::sized(browser.view(), WINDOW).operate(&mut found);
        found
    }

    fn position(&self, id: widget::Id) -> usize {
        let id = named(id);
        self.0
            .iter()
            .position(|(seen, _)| *seen == id)
            .expect("focusable")
    }

    fn bounds(&self, id: widget::Id) -> Rectangle {
        self.0[self.position(id)].1
    }
}

impl Rig {
    /// The rig with its browser placed as `arrangement`, sized by `splits`.
    fn arranged(self, arrangement: Arrangement, splits: &FileSplits) -> Self {
        Self {
            browser: self.browser.arranged(arrangement, splits),
            ..self
        }
    }
}

fn close(actual: f32, expected: f32, within: f32) -> bool {
    (actual - expected).abs() <= within
}

fn moved(handle: SplitHandle, fraction: f32, finished: bool) -> Message {
    Message::Resized(handle, SplitChange { fraction, finished })
}

#[tokio::test]
async fn the_drawer_puts_this_computer_server_and_transfers_side_by_side_at_3_3_4() {
    let rig = Rig::new().await;
    assert_eq!(rig.browser.arrangement(), Arrangement::Columns);
    let found = Focusables::of(&rig.browser);
    let panes = found.bounds(rig.browser.split_id(SplitHandle::Panes));
    let transfers = found.bounds(rig.browser.split_id(SplitHandle::Transfers));

    // Both handles are as high as the body and as wide as a handle.
    assert_eq!(panes.width, HANDLE_THICKNESS);
    assert_eq!(transfers.width, HANDLE_THICKNESS);
    assert_eq!(panes.height, transfers.height);
    assert_eq!(panes.y, transfers.y);
    let width = WINDOW.width - 2.0 * GAP;
    let room = width - 2.0 * HANDLE_THICKNESS;
    let local = panes.x - GAP;
    let server = transfers.x - panes.x - HANDLE_THICKNESS;
    let queue = WINDOW.width - GAP - transfers.x - HANDLE_THICKNESS;
    assert!(close(local + server + queue, room, 0.5));
    assert!(close(local / room, 0.3, 0.01), "{local} of {room}");
    assert!(close(server / room, 0.3, 0.01), "{server} of {room}");
    assert!(close(queue / room, 0.4, 0.01), "{queue} of {room}");

    let local_list = found.bounds(rig.browser.list_id(Side::Local));
    let remote_list = found.bounds(rig.browser.list_id(Side::Remote));
    assert!(local_list.x + local_list.width <= panes.x);
    assert!(remote_list.x >= panes.x + HANDLE_THICKNESS);
    assert!(remote_list.x + remote_list.width <= transfers.x);
}

#[tokio::test]
async fn a_tab_puts_both_panes_over_a_full_width_transfers_row_a_quarter_high() {
    let rig = Rig::new()
        .await
        .arranged(Arrangement::Stacked, &FileSplits::default());
    let found = Focusables::of(&rig.browser);
    let panes = found.bounds(rig.browser.split_id(SplitHandle::Panes));
    let transfers = found.bounds(rig.browser.split_id(SplitHandle::Transfers));

    assert_eq!(transfers.width, WINDOW.width - 2.0 * GAP, "full width");
    assert_eq!(transfers.height, HANDLE_THICKNESS);
    assert_eq!(panes.width, HANDLE_THICKNESS);
    assert_eq!(
        panes.y + panes.height,
        transfers.y,
        "the column handle is in the top row"
    );
    let top = transfers.y - panes.y;
    let bottom = WINDOW.height - GAP - transfers.y - HANDLE_THICKNESS;
    assert!(
        close(bottom / (top + bottom), 0.25, 0.01),
        "{bottom} of {top} + {bottom}"
    );
    let columns = WINDOW.width - 2.0 * GAP - HANDLE_THICKNESS;
    assert!(close((panes.x - GAP) / columns, 0.5, 0.01));

    let local_list = found.bounds(rig.browser.list_id(Side::Local));
    let remote_list = found.bounds(rig.browser.list_id(Side::Remote));
    assert!(remote_list.x >= panes.x + HANDLE_THICKNESS);
    for list in [local_list, remote_list] {
        assert!(
            list.y + list.height <= transfers.y,
            "{list:?} is above Transfers"
        );
    }
}

#[tokio::test]
async fn tab_order_is_this_computer_its_handle_server_then_the_transfers_handle() {
    for arrangement in [Arrangement::Columns, Arrangement::Stacked] {
        let rig = Rig::new()
            .await
            .arranged(arrangement, &FileSplits::default());
        let found = Focusables::of(&rig.browser);
        let at = |id| found.position(id);

        let order = [
            at(rig.browser.list_id(Side::Local)),
            at(rig.browser.split_id(SplitHandle::Panes)),
            at(rig.browser.path_input_id(Side::Remote)),
            at(rig.browser.list_id(Side::Remote)),
            at(rig.browser.split_id(SplitHandle::Transfers)),
        ];
        assert!(order.is_sorted(), "{arrangement:?}: {order:?}");
    }
}

#[tokio::test]
async fn a_resize_shows_in_every_browser_of_the_arrangement_and_the_other_keeps_its_sizes() {
    let splits = FileSplits::default();
    let mut tab = Rig::with_scope("tab")
        .await
        .arranged(Arrangement::Stacked, &splits);
    let other_tab = Rig::with_scope("other-tab")
        .await
        .arranged(Arrangement::Stacked, &splits);
    let drawer = Rig::with_scope("drawer")
        .await
        .arranged(Arrangement::Columns, &splits);
    let drawer_before =
        Focusables::of(&drawer.browser).bounds(drawer.browser.split_id(SplitHandle::Transfers));
    let before = Focusables::of(&other_tab.browser)
        .bounds(other_tab.browser.split_id(SplitHandle::Transfers));

    let message = moved(SplitHandle::Transfers, 0.5, false);
    assert!(!message.resize_finished(), "a drag is not over");
    tab.send(message).await;

    assert_eq!(splits.get().tab.transfers_height, 0.5);
    assert_eq!(splits.get().drawer, FileSplitPrefs::default().drawer);
    let after = Focusables::of(&other_tab.browser)
        .bounds(other_tab.browser.split_id(SplitHandle::Transfers));
    assert!(
        after.y < before.y,
        "the other tab's Transfers row grew at once: {before:?} -> {after:?}"
    );
    assert_eq!(
        Focusables::of(&drawer.browser).bounds(drawer.browser.split_id(SplitHandle::Transfers)),
        drawer_before,
        "the drawer is another arrangement"
    );
    assert!(moved(SplitHandle::Transfers, 0.5, true).resize_finished());
}

#[tokio::test]
async fn the_arrow_keys_on_a_focused_handle_resize_the_tab_and_finish_the_resize() {
    let splits = FileSplits::default();
    let mut rig = Rig::new().await.arranged(Arrangement::Stacked, &splits);
    let mut keys = Keyboard::default();
    keys.focus_id(&rig, rig.browser.split_id(SplitHandle::Transfers));

    let sent = keys.send(&mut rig, &tap(Named::ArrowUp)).await;

    assert!(
        matches!(sent.as_slice(), [message] if message.resize_finished()),
        "{sent:?}"
    );
    let grown = splits.get().tab.transfers_height;
    assert!(
        grown > TabSplit::DEFAULT.transfers_height,
        "Up moves the handle up, so Transfers grows: {grown}"
    );
    let sent = keys.send(&mut rig, &tap(Named::ArrowLeft)).await;
    assert!(
        sent.is_empty(),
        "the row handle does not move sideways: {sent:?}"
    );
}
