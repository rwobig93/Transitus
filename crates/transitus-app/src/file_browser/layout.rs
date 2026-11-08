//! How a browser arranges This computer, Server and Transfers, and how big it makes each.
//!
//! - [`Arrangement::Columns`] (the SFTP drawer): the three side by side, 3:3:4 by default. The
//!   handle between the file panes trades width between them only; the handle before Transfers
//!   resizes Transfers while the file panes keep their ratio.
//! - [`Arrangement::Stacked`] (the SFTP, SCP and FTP tabs): This computer and Server side by
//!   side over a full-width Transfers row, a quarter of the height by default. One handle sets
//!   the column widths, the other the row heights.
//!
//! The sizes are a [`FileSplitPrefs`] (fractions, saved in the panel layout) behind a
//! [`FileSplits`] the app hands to every host, so a resize shows at once in every browser of the
//! same arrangement. A browser updates it on [`Message::Resized`]; the host saves it when
//! [`Message::resize_finished`] says the resize is over. The pixel minimums below apply when a
//! browser is drawn; a window too small for them shows the default proportions.

use std::cell::Cell;
use std::rc::Rc;

use iced::widget;
use iced::{Element, Length};

use super::FileBrowser;
use super::message::Message;
use crate::panels::state::{DrawerSplit, FileSplitPrefs, TabSplit};
use crate::strings;
use crate::widgets::split::{Axis, HANDLE_THICKNESS, SplitChange, SplitState, split};

/// The narrowest This computer or Server is drawn, in logical pixels.
pub const PANE_MIN_WIDTH: f32 = 180.0;
/// The narrowest the Transfers column of the drawer is drawn.
pub const TRANSFERS_MIN_WIDTH: f32 = 180.0;
/// The lowest the file panes' row of a tab is drawn: room for their bars and a few rows.
pub const PANES_MIN_HEIGHT: f32 = 160.0;
/// The lowest the Transfers row of a tab is drawn.
pub const TRANSFERS_MIN_HEIGHT: f32 = 80.0;

/// Where a browser puts its three areas. See the module docs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Arrangement {
    /// This computer, Server and Transfers side by side (the SFTP drawer).
    #[default]
    Columns,
    /// This computer and Server over a full-width Transfers row (the file-manager tabs).
    Stacked,
}

/// Which handle of a browser moved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SplitHandle {
    /// Between This computer and Server.
    Panes,
    /// Between the file panes and Transfers.
    Transfers,
}

impl Arrangement {
    /// The direction of the split between the file panes and Transfers.
    fn transfers_axis(self) -> Axis {
        match self {
            Self::Columns => Axis::Horizontal,
            Self::Stacked => Axis::Vertical,
        }
    }

    /// This computer's share of the file panes' room, and its default.
    pub fn panes(self, prefs: &FileSplitPrefs) -> SplitState {
        let state = match self {
            Self::Columns => {
                let ratio = |split: &DrawerSplit| {
                    let share = split.local + split.server;
                    if share > 0.0 {
                        split.local / share
                    } else {
                        0.5
                    }
                };
                SplitState::new(ratio(&prefs.drawer), ratio(&DrawerSplit::DEFAULT))
            }
            Self::Stacked => SplitState::new(prefs.tab.top_columns, TabSplit::DEFAULT.top_columns),
        };
        state.with_minimums(PANE_MIN_WIDTH, PANE_MIN_WIDTH)
    }

    /// The file panes' share of the browser's room (Transfers has the rest), and its default.
    pub fn transfers(self, prefs: &FileSplitPrefs) -> SplitState {
        match self {
            Self::Columns => {
                let share = |split: &DrawerSplit| split.local + split.server;
                SplitState::new(share(&prefs.drawer), share(&DrawerSplit::DEFAULT))
                    .with_minimums(2.0 * PANE_MIN_WIDTH + HANDLE_THICKNESS, TRANSFERS_MIN_WIDTH)
            }
            Self::Stacked => SplitState::new(
                1.0 - prefs.tab.transfers_height,
                1.0 - TabSplit::DEFAULT.transfers_height,
            )
            .with_minimums(PANES_MIN_HEIGHT, TRANSFERS_MIN_HEIGHT),
        }
    }

    /// `prefs` with `handle` moved to `fraction` (the first area's share of what the handle
    /// divides, as [`SplitChange`] reports it); only this arrangement's sizes change.
    pub fn resized(
        self,
        prefs: FileSplitPrefs,
        handle: SplitHandle,
        fraction: f32,
    ) -> FileSplitPrefs {
        if !fraction.is_finite() {
            return prefs;
        }
        let mut next = prefs;
        let fraction = fraction.clamp(0.0, 1.0);
        match (self, handle) {
            (Self::Columns, SplitHandle::Panes) => {
                let share = prefs.drawer.local + prefs.drawer.server;
                next.drawer.local = fraction * share;
                next.drawer.server = share - next.drawer.local;
            }
            (Self::Columns, SplitHandle::Transfers) => {
                let ratio = self.panes(&prefs).fraction();
                next.drawer.local = fraction * ratio;
                next.drawer.server = fraction - next.drawer.local;
            }
            (Self::Stacked, SplitHandle::Panes) => next.tab.top_columns = fraction,
            (Self::Stacked, SplitHandle::Transfers) => next.tab.transfers_height = 1.0 - fraction,
        }
        next.sanitized()
    }
}

/// The browser sizes every host shares: a clone is the same value, so a change made through one
/// shows in every browser that holds it.
#[derive(Clone, Debug, Default)]
pub struct FileSplits(Rc<Cell<FileSplitPrefs>>);

impl FileSplits {
    pub fn new(prefs: FileSplitPrefs) -> Self {
        Self(Rc::new(Cell::new(prefs)))
    }

    pub fn get(&self) -> FileSplitPrefs {
        self.0.get()
    }

    pub fn set(&self, prefs: FileSplitPrefs) {
        self.0.set(prefs);
    }
}

/// A browser's arrangement and the sizes it shares.
#[derive(Clone, Debug, Default)]
pub(super) struct BrowserLayout {
    arrangement: Arrangement,
    splits: FileSplits,
}

impl FileBrowser {
    /// The browser places its areas as `arrangement`, sized by `splits` (shared with the other
    /// browsers the host shows).
    #[must_use]
    pub fn arranged(mut self, arrangement: Arrangement, splits: &FileSplits) -> Self {
        self.layout = BrowserLayout {
            arrangement,
            splits: splits.clone(),
        };
        self
    }

    /// The id of a handle; per browser, since several can be on screen.
    pub(super) fn split_id(&self, handle: SplitHandle) -> widget::Id {
        let part = match handle {
            SplitHandle::Panes => "panes",
            SplitHandle::Transfers => "transfers",
        };
        widget::Id::from(format!("sftp-split-{part}-{}", self.scope))
    }

    /// The handle moved: every browser that shares the sizes is drawn with the new ones.
    pub(super) fn resize(&self, handle: SplitHandle, change: SplitChange) {
        let splits = &self.layout.splits;
        splits.set(
            self.layout
                .arrangement
                .resized(splits.get(), handle, change.fraction),
        );
    }

    /// `local`, `server` and `transfers` placed as the arrangement puts them, with the handles
    /// between them. The focus order is This computer, its handle, Server, the Transfers handle,
    /// Transfers in both arrangements.
    pub(super) fn arranged_view<'a>(
        &self,
        local: Element<'a, Message>,
        server: Element<'a, Message>,
        transfers: Element<'a, Message>,
    ) -> Element<'a, Message> {
        let prefs = self.layout.splits.get();
        let arrangement = self.layout.arrangement;
        let panes = split(
            Axis::Horizontal,
            arrangement.panes(&prefs),
            local,
            server,
            |change| Message::Resized(SplitHandle::Panes, change),
        )
        .id(self.split_id(SplitHandle::Panes))
        .name(strings::SFTP_SPLIT_PANES_NAME);
        let transfers = widget::container(transfers)
            .width(Length::Fill)
            .height(Length::Fill);
        split(
            arrangement.transfers_axis(),
            arrangement.transfers(&prefs),
            panes,
            transfers,
            |change| Message::Resized(SplitHandle::Transfers, change),
        )
        .id(self.split_id(SplitHandle::Transfers))
        .name(strings::SFTP_SPLIT_TRANSFERS_NAME)
        .into()
    }
}

#[cfg(test)]
impl FileBrowser {
    pub(crate) fn arrangement(&self) -> Arrangement {
        self.layout.arrangement
    }

    /// The sizes the browser is drawn with.
    pub(crate) fn splits(&self) -> &FileSplits {
        &self.layout.splits
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn close(actual: f32, expected: f32) -> bool {
        (actual - expected).abs() < 1e-5
    }

    #[test]
    fn the_drawer_columns_start_at_3_3_4() {
        let prefs = FileSplitPrefs::default();

        assert!(close(
            Arrangement::Columns.panes(&prefs).clamp(10_000.0),
            0.5
        ));
        assert!(close(
            Arrangement::Columns.transfers(&prefs).clamp(10_000.0),
            0.6
        ));
    }

    #[test]
    fn the_tab_rows_start_with_transfers_a_quarter_high_under_even_columns() {
        let prefs = FileSplitPrefs::default();

        assert!(close(
            Arrangement::Stacked.panes(&prefs).clamp(10_000.0),
            0.5
        ));
        assert!(close(
            Arrangement::Stacked.transfers(&prefs).clamp(10_000.0),
            0.75
        ));
    }

    #[test]
    fn the_drawer_pane_handle_trades_width_between_the_file_panes_only() {
        let prefs =
            Arrangement::Columns.resized(FileSplitPrefs::default(), SplitHandle::Panes, 0.25);

        assert!(close(prefs.drawer.local, 0.15), "{prefs:?}");
        assert!(close(prefs.drawer.server, 0.45), "{prefs:?}");
        assert!(
            close(prefs.drawer.transfers(), 0.4),
            "Transfers keeps its width"
        );
        assert_eq!(prefs.tab, TabSplit::DEFAULT, "the tabs' sizes stay");
    }

    #[test]
    fn the_drawer_transfers_handle_keeps_the_file_panes_ratio() {
        let start = FileSplitPrefs {
            drawer: DrawerSplit {
                local: 0.2,
                server: 0.4,
            },
            ..FileSplitPrefs::default()
        };
        let prefs = Arrangement::Columns.resized(start, SplitHandle::Transfers, 0.75);

        assert!(close(prefs.drawer.local, 0.25), "{prefs:?}");
        assert!(close(prefs.drawer.server, 0.5), "{prefs:?}");
        assert!(close(prefs.drawer.transfers(), 0.25));
    }

    #[test]
    fn the_tab_handles_set_the_columns_and_the_transfers_height() {
        let columns =
            Arrangement::Stacked.resized(FileSplitPrefs::default(), SplitHandle::Panes, 0.3);
        assert!(close(columns.tab.top_columns, 0.3));
        assert_eq!(
            columns.drawer,
            DrawerSplit::DEFAULT,
            "the drawer's sizes stay"
        );

        let rows = Arrangement::Stacked.resized(columns, SplitHandle::Transfers, 0.6);
        assert!(close(rows.tab.transfers_height, 0.4));
        assert!(close(rows.tab.top_columns, 0.3));
    }

    #[test]
    fn a_resize_that_is_not_a_number_changes_nothing_and_the_rest_is_clamped() {
        let prefs = FileSplitPrefs::default();
        for arrangement in [Arrangement::Columns, Arrangement::Stacked] {
            for handle in [SplitHandle::Panes, SplitHandle::Transfers] {
                assert_eq!(arrangement.resized(prefs, handle, f32::NAN), prefs);
                let pushed = arrangement.resized(prefs, handle, 1.0);
                assert_eq!(pushed, pushed.sanitized(), "{arrangement:?} {handle:?}");
            }
        }
    }

    #[test]
    fn a_change_through_one_handle_shows_in_every_clone() {
        let splits = FileSplits::default();
        let other = splits.clone();
        let mut prefs = FileSplitPrefs::default();
        prefs.tab.transfers_height = 0.5;

        splits.set(prefs);

        assert_eq!(other.get(), prefs);
    }
}
