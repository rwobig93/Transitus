//! The registry both [`SessionEditors`](super::SessionEditors) and
//! [`BulkEditors`](super::BulkEditors) wrap: one editor per window and what new editors inherit.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use iced::window;

use crate::session_lock::CredentialName;

/// What the registry needs of an editor.
pub trait WindowEditor {
    /// Whether the editor holds edits that are not saved.
    fn is_dirty(&self) -> bool;
    /// Gives the editor the vault's credentials again (they changed).
    fn set_credentials(&mut self, credentials: &[CredentialName]);
}

/// One editor per window, plus the stores' location and the PKCS#11 module that editors opened
/// from now on start with.
pub struct EditorWindows<E> {
    pub(super) data_dir: Option<PathBuf>,
    pub(super) pkcs11_module: Option<PathBuf>,
    pub(super) editors: BTreeMap<window::Id, E>,
    /// How many editors were opened; numbers each one's focus ids and loads.
    pub(super) opened: u64,
}

impl<E> Default for EditorWindows<E> {
    fn default() -> Self {
        Self {
            data_dir: None,
            pkcs11_module: None,
            editors: BTreeMap::new(),
            opened: 0,
        }
    }
}

impl<E: WindowEditor> EditorWindows<E> {
    /// Tells the editors where the stores are; until then an editor shows an error.
    pub fn set_data_dir(&mut self, data_dir: &Path) {
        self.data_dir = Some(data_dir.to_owned());
    }

    /// The PKCS#11 module the smart card key picker of editors opened from now on reads.
    pub fn set_pkcs11_module(&mut self, module: Option<PathBuf>) {
        self.pkcs11_module = module;
    }

    /// Gives every editor the vault's credentials again (they changed).
    pub fn set_credentials(&mut self, credentials: &[CredentialName]) {
        for editor in self.editors.values_mut() {
            editor.set_credentials(credentials);
        }
    }

    /// Keeps only the editors whose window `open` says still exists.
    pub fn retain_open(&mut self, open: impl Fn(window::Id) -> bool) {
        self.editors.retain(|window, _| open(*window));
    }

    /// Whether no editor window is open.
    pub fn is_empty(&self) -> bool {
        self.editors.is_empty()
    }

    /// How many editors hold edits that are not saved.
    pub fn dirty_count(&self) -> usize {
        self.editors
            .values()
            .filter(|editor| editor.is_dirty())
            .count()
    }

    /// Whether `window` has an editor.
    #[cfg(test)]
    pub fn is_open(&self, window: window::Id) -> bool {
        self.editors.contains_key(&window)
    }
}
