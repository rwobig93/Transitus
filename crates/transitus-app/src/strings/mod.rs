//! Every user-facing string of the app, in one place, grouped by feature area.
//!
//! The product is English-only for now, but keeping the text here lets a later i18n
//! framework replace this module without touching a call site. Rules for every UI module:
//!
//! - Add new user-facing text here (a `const`, or a `fn` when it takes arguments or depends on
//!   an enum) and refer to it from the widget code; never put a string literal in a widget
//!   constructor such as `text("...")` or `button("...")`. A test in `tests.rs` scans the crate's
//!   sources for that.
//! - A label that depends on an enum is a `match` without a wildcard arm, so adding a variant
//!   fails to compile until it has a string.
//! - Log messages, TOML keys and other developer-facing text are not user-facing and stay where
//!   they are used.

mod chrome;
mod credentials;
mod import_export;
mod remote;
mod scripts;
mod send;
mod session_editor;
mod session_status;
mod session_tree;
mod settings;
mod terminal;
mod ui;
mod updates;

pub use chrome::*;
pub use credentials::*;
pub use import_export::*;
pub use remote::*;
pub use scripts::*;
pub use send::*;
pub use session_editor::*;
pub use session_status::*;
pub use session_tree::*;
pub use settings::*;
pub use terminal::*;
pub use ui::*;
pub use updates::*;

#[cfg(test)]
mod tests;
