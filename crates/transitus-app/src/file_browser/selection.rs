//! Which rows of a pane are selected: the set of names, the anchor a Shift range starts from and
//! the cursor the keyboard moves. The pane decides which names may be selected (the rows it
//! draws); this type only keeps the sets consistent.

use std::collections::HashSet;

#[derive(Debug, Default)]
pub struct Selection {
    names: HashSet<String>,
    anchor: Option<String>,
    cursor: Option<String>,
}

impl Selection {
    pub fn len(&self) -> usize {
        self.names.len()
    }

    pub fn contains(&self, name: &str) -> bool {
        self.names.contains(name)
    }

    /// The selected name when exactly one is selected.
    pub fn only(&self) -> Option<&str> {
        match self.names.len() {
            1 => self.names.iter().next().map(String::as_str),
            _ => None,
        }
    }

    pub fn anchor(&self) -> Option<&str> {
        self.anchor.as_deref()
    }

    pub fn cursor(&self) -> Option<&str> {
        self.cursor.as_deref()
    }

    /// Selects only `name`; it becomes the anchor and the cursor.
    pub fn set_one(&mut self, name: &str) {
        self.names.clear();
        self.names.insert(name.to_owned());
        self.anchor = Some(name.to_owned());
        self.cursor = Some(name.to_owned());
    }

    /// Selects nothing and forgets the anchor and the cursor; whether anything was selected.
    pub fn clear(&mut self) -> bool {
        let had = !self.names.is_empty();
        self.names.clear();
        self.anchor = None;
        self.cursor = None;
        had
    }

    /// Flips `name`; it becomes the anchor and the cursor.
    pub fn toggle(&mut self, name: &str) {
        if !self.names.remove(name) {
            self.names.insert(name.to_owned());
        }
        self.anchor = Some(name.to_owned());
        self.cursor = Some(name.to_owned());
    }

    /// Selects exactly `names` and puts the cursor on `cursor`; the anchor stays, or becomes the
    /// cursor when there is none.
    pub fn set_range(&mut self, names: impl IntoIterator<Item = String>, cursor: &str) {
        self.names = names.into_iter().collect();
        self.anchor.get_or_insert_with(|| cursor.to_owned());
        self.cursor = Some(cursor.to_owned());
    }

    /// Selects exactly `names`; the anchor and cursor stay, or become `first` when there are none.
    pub fn set_all(&mut self, names: impl IntoIterator<Item = String>, first: &str) {
        self.names = names.into_iter().collect();
        self.anchor.get_or_insert_with(|| first.to_owned());
        self.cursor.get_or_insert_with(|| first.to_owned());
    }

    /// Puts the cursor on `name` and leaves the set alone.
    pub fn move_cursor(&mut self, name: &str) {
        self.cursor = Some(name.to_owned());
    }

    /// Keeps only the names `keep` accepts, including the anchor and the cursor.
    pub fn retain(&mut self, keep: impl Fn(&str) -> bool) {
        self.names.retain(|name| keep(name));
        self.anchor.take_if(|name| !keep(name));
        self.cursor.take_if(|name| !keep(name));
    }
}
