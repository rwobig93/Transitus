//! Shared visual components: buttons, pills and the headers of drawers, windows and sections, so
//! every part of the app draws them the same way.
//!
//! Each component that states something wraps itself with [`Part`], so a test reads what a real
//! view shows with `annotated::probe::collect::<Part, _>`.
#![allow(
    dead_code,
    unused_imports,
    reason = "the components are adopted screen by screen"
)]

mod button;
mod header;
mod pill;

pub use super::section_card::SectionCard;
pub use button::{ButtonKind, ButtonRow};
pub use header::{DrawerHeader, SectionHeader, WindowHeader};
pub use pill::Pill;

pub use crate::style::PillKind;

/// What a shared component shows, read back from a built view by a test.
#[derive(Clone, Debug, PartialEq)]
pub enum Part {
    WindowTitle(String),
    SectionTitle(String),
    DrawerTitle(String),
    Pill(PillKind, String),
}
