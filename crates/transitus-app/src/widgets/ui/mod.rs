//! Shared visual components: buttons, pills and the headers of drawers, windows and sections, so
//! every part of the app draws them the same way.
//!
//! Each component that states something wraps itself with [`Part`], so a test reads what a real
//! view shows with `annotated::probe::collect::<Part, _>`.

mod button;
mod collapsible;
mod header;
mod pill;

pub use button::{ButtonKind, ButtonRow};
pub use collapsible::Collapsible;
pub use header::{DrawerHeader, PaneHeader, SectionHeader, WindowHeader};
pub use pill::Pill;

pub use crate::style::PillKind;

/// What a shared component shows, read back from a built view by a test.
#[derive(Clone, Debug, PartialEq)]
pub enum Part {
    WindowTitle(String),
    SectionTitle(String),
    DrawerTitle(String),
    Pill(PillKind, String),
    /// A collapsible section: its title and whether it is expanded.
    Collapsible(String, bool),
    /// The heading strip above a list in a pane.
    PaneTitle(String),
    /// A link button: its label.
    Link(String),
}
