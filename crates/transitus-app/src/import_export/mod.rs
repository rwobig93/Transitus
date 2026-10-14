//! Settings > Import and export: one window (`child_window::ChildKind::ImportExport`) that
//! exports to and imports from files.
//!
//! # Layout of the code
//!
//! - [`service`] is the app side of `transitus-import`: the app's stores and vault, what the
//!   ticked categories select, and the work that runs off the UI thread;
//! - [`picker`] shows the native save, open and folder dialogs ([`picker::FilePicker`] is the
//!   seam tests replace);
//! - [`window`] is the window's state and the owner the app keeps
//!   ([`window::ImportExportWindow`]), one [`window::Mode`] per [`window::Direction`];
//! - [`export_view`] is the Export mode.
//!
//! # How the app uses it
//!
//! The settings ask for the window in a direction (`SettingsRequest::OpenImportExport`); the app
//! opens it or focuses it ([`window::ImportExportWindow::show`]), routes its messages through
//! `Message::ImportExport`, passes the vault's state after every message
//! ([`window::ImportExportWindow::set_vault`]) and carries out [`window::Request`]s (the vault
//! unlock). Closing asks first while an export runs; closing anyway stops it before it writes.
//!
//! # Keyboard
//!
//! The usual contract of `dialogs`: the first control takes focus when a mode opens, Tab walks
//! the controls inside the window, Escape closes (asking first while work runs) and Enter in a
//! passphrase field starts the export.

pub mod export_view;
pub mod picker;
pub mod service;
pub mod window;

pub use window::{Direction, ImportExportWindow, Message, Request};

#[cfg(test)]
mod tests;
