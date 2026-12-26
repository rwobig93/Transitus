//! A secret the user types into a dialog (a master password, an entry's password or key
//! passphrase), and the explicit, temporary "Show" that applies to a dialog's secret fields.
//!
//! The typed text lives in a `Zeroizing` string, wiped as each keystroke replaces it, when it is
//! cleared and when the field is dropped; [`SecretField::take`] moves it into a `Secret` without
//! a copy. It is never prefilled from a stored secret, and `Debug` never prints it. The field is
//! drawn masked unless the dialog's [`Reveal`] shows it: only holding the Show control shows it, and
//! it hides again when the control is released, by itself after [`REVEAL_FOR`], and whenever the
//! dialog hides it (a save, a change of view, closing).
//!
//! While masked, iced is only given a string of bullets, one per character, so the secret never
//! reaches its per-grapheme copies. What iced hands back is that bullet string with the typed or
//! pasted characters in it; [`SecretField::set`] reads the edit from it (an insertion shows where
//! it went, a deletion only how much went) and applies it to the buffer. A deletion that leaves
//! only bullets cannot say where it happened, so it removes from the end, where editing normally
//! is; a bullet typed or pasted into a masked field counts as a bullet and is appended. What
//! iced still copies is the text of the single edit (a keystroke or a paste), and the whole text
//! while it is shown, which is why showing is short-lived.

use std::cell::Cell;
use std::fmt;
use std::time::Duration;

use iced::Task;
use iced::widget::TextInput;
use transitus_core::logging::Secret;
use zeroize::Zeroizing;

use crate::style;

/// How long a shown secret stays visible.
pub const REVEAL_FOR: Duration = Duration::from_secs(20);

/// One typed secret.
#[derive(Default)]
pub struct SecretField {
    value: Zeroizing<String>,
    /// Whether the last view drew the text in clear, which decides how the next edit reads.
    shown: Cell<bool>,
}

/// What a masked field shows for each character.
const MASK: char = '\u{2022}';

impl fmt::Debug for SecretField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretField(<redacted>)")
    }
}

impl SecretField {
    /// Applies what the input now holds: the whole text while shown, otherwise the bullet string
    /// with the edit in it. The old text and `typed` are wiped.
    pub fn set(&mut self, typed: String) {
        let typed = Zeroizing::new(typed);
        if self.shown.get() {
            self.value = typed;
        } else {
            self.value = self.apply_masked_edit(&typed);
        }
    }

    /// The text after the edit that turned the bullet string into `typed`.
    fn apply_masked_edit(&self, typed: &str) -> Zeroizing<String> {
        let old: Vec<(usize, char)> = self.value.char_indices().collect();
        let kept = |count: usize| old.get(count).map_or(self.value.len(), |&(at, _)| at);
        let chars: Vec<char> = typed.chars().collect();
        let mut result = Zeroizing::new(String::with_capacity(self.value.len() + typed.len()));

        let Some(first) = chars.iter().position(|&c| c != MASK) else {
            let length = chars.len().min(old.len());
            result.push_str(&self.value[..kept(length)]);
            result.extend(std::iter::repeat_n(MASK, chars.len() - length));
            return result;
        };
        let last = chars.iter().rposition(|&c| c != MASK).unwrap_or(first);
        let prefix = first.min(old.len());
        let suffix = (chars.len() - 1 - last).min(old.len() - prefix);
        result.push_str(&self.value[..kept(prefix)]);
        result.extend(&chars[first..=last]);
        result.push_str(&self.value[kept(old.len() - suffix)..]);
        result
    }

    /// The bullets drawn in place of the text.
    fn mask(&self) -> Zeroizing<String> {
        Zeroizing::new(MASK.to_string().repeat(self.chars()))
    }

    pub fn is_empty(&self) -> bool {
        self.value.is_empty()
    }

    /// The length in characters, for a strength hint.
    pub fn chars(&self) -> usize {
        self.value.chars().count()
    }

    /// Whether both fields hold the same text.
    pub fn matches(&self, other: &Self) -> bool {
        *self.value == *other.value
    }

    /// Moves the text out, leaving the field empty.
    pub fn take(&mut self) -> Secret<String> {
        Secret::new(std::mem::take(&mut *self.value))
    }

    /// A copy of the text, for a save that may fail and leave the field as typed. The copy is
    /// allocated at its exact size, so no reallocation leaves a partial copy behind.
    pub fn to_secret(&self) -> Secret<String> {
        Secret::new(self.value.as_str().to_owned())
    }

    /// Wipes the text.
    pub fn clear(&mut self) {
        self.value = Zeroizing::default();
    }

    /// The typed text, to check it in place against a length or similar rule; never copy, print
    /// or keep it.
    pub fn expose_secret(&self) -> &str {
        &self.value
    }

    /// The text field, masked unless `reveal` shows it.
    pub fn input<'a, M: Clone + 'a>(
        &'a self,
        id: &'static str,
        placeholder: &'a str,
        reveal: &Reveal,
    ) -> TextInput<'a, M> {
        if reveal.is_shown() {
            self.plain(placeholder).id(id)
        } else {
            self.masked(placeholder).id(id)
        }
    }

    /// The text field in clear: for an answer whose server asks for it to be echoed.
    pub fn plain<'a, M: Clone + 'a>(&'a self, placeholder: &'a str) -> TextInput<'a, M> {
        self.shown.set(true);
        style::text_field(placeholder, &self.value)
    }

    /// The text field, always masked: for a secret that may never be shown.
    pub fn masked<'a, M: Clone + 'a>(&'a self, placeholder: &'a str) -> TextInput<'a, M> {
        self.shown.set(false);
        style::text_field(placeholder, &self.mask()).secure(true)
    }

    /// The text iced is given for the field as drawn now.
    #[cfg(test)]
    pub fn view_text(&self) -> String {
        if self.shown.get() {
            self.value.to_string()
        } else {
            self.mask().to_string()
        }
    }

    #[cfg(test)]
    pub fn as_str(&self) -> &str {
        &self.value
    }

    /// Fails to compile when the text is not held in a `Zeroizing` string.
    #[cfg(test)]
    pub fn zeroizing(&self) -> &Zeroizing<String> {
        &self.value
    }
}

/// Whether a dialog's secret fields are shown in clear right now. Hidden by default.
#[derive(Debug, Default)]
pub struct Reveal {
    shown: bool,
    /// Counts every show and hide, so a timer that ends after the user hid and showed again
    /// does not cut the newer showing short.
    generation: u64,
}

impl Reveal {
    pub fn is_shown(&self) -> bool {
        self.shown
    }

    /// Shows or hides as the user toggled. Showing returns the task that hides again after
    /// [`REVEAL_FOR`], answering with `expired(generation)`.
    pub fn toggle<M: Send + 'static>(
        &mut self,
        show: bool,
        expired: impl FnOnce(u64) -> M + Send + 'static,
    ) -> Task<M> {
        if !show {
            self.hide();
            return Task::none();
        }
        self.generation += 1;
        self.shown = true;
        let generation = self.generation;
        Task::perform(async { tokio::time::sleep(REVEAL_FOR).await }, move |()| {
            expired(generation)
        })
    }

    /// Hides the secrets.
    pub fn hide(&mut self) {
        self.generation += 1;
        self.shown = false;
    }

    /// The timer of the showing `generation` ran out: hides unless the user hid or showed again
    /// since.
    pub fn expire(&mut self, generation: u64) {
        if generation == self.generation {
            self.hide();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_typed_text_is_wiped_when_replaced_and_moved_out_without_a_copy() {
        let mut field = SecretField::default();
        fn wiped_when_replaced_or_dropped(_: &Zeroizing<String>) {}
        wiped_when_replaced_or_dropped(field.zeroizing());

        field.set("first".to_owned());
        field.set("second-secret".to_owned());
        assert_eq!(field.as_str(), "second-secret");
        assert_eq!(field.chars(), 13);

        let taken = field.take();
        assert_eq!(taken.expose_secret(), "second-secret");
        assert!(field.is_empty(), "nothing stays behind");
        assert!(!format!("{field:?} {taken:?}").contains("second"));
    }

    /// What the input hands back after the user typed or pasted `text` at character `at`,
    /// replacing `removed` characters, in a field drawn masked.
    fn edit(field: &mut SecretField, at: usize, removed: usize, text: &str) {
        let mut shown: Vec<char> = field.view_text().chars().collect();
        shown.splice(at..at + removed, text.chars());
        field.set(shown.into_iter().collect());
    }

    #[test]
    fn a_masked_field_gives_iced_only_bullets_and_keeps_the_edits() {
        let mut field = SecretField::default();
        let _: TextInput<'_, ()> = field.masked("");

        edit(&mut field, 0, 0, "p");
        edit(&mut field, 1, 0, "ass");
        assert_eq!(field.as_str(), "pass");
        assert_eq!(field.view_text(), "\u{2022}".repeat(4));

        edit(&mut field, 4, 0, "w\u{e9}\u{4e2d}");
        assert_eq!(field.as_str(), "passw\u{e9}\u{4e2d}");
        assert_eq!(field.view_text(), "\u{2022}".repeat(7));

        edit(&mut field, 2, 0, "-");
        assert_eq!(field.as_str(), "pa-ssw\u{e9}\u{4e2d}");

        edit(&mut field, 1, 2, "XY");
        assert_eq!(
            field.as_str(),
            "pXYssw\u{e9}\u{4e2d}",
            "typed over a selection"
        );

        edit(&mut field, 6, 1, "");
        edit(&mut field, 5, 1, "");
        assert_eq!(field.as_str(), "pXYssw", "deleted from the end");

        edit(&mut field, 0, 6, "pasted");
        assert_eq!(field.as_str(), "pasted");
        edit(&mut field, 0, 6, "");
        assert!(field.is_empty());
        assert!(!field.view_text().contains('p'));
    }

    #[test]
    fn a_shown_field_takes_the_whole_text_from_the_input() {
        let mut field = SecretField::default();
        field.set("a".to_owned());
        let _: TextInput<'_, ()> = field.input("id", "", &{
            let mut reveal = Reveal::default();
            let _ = reveal.toggle(true, |generation| generation);
            reveal
        });
        assert_eq!(field.view_text(), "a");
        field.set("ab".to_owned());
        assert_eq!(field.as_str(), "ab");
    }

    #[test]
    fn showing_is_explicit_and_hides_again_by_itself_or_when_asked() {
        let mut reveal = Reveal::default();
        assert!(!reveal.is_shown(), "hidden until the user asks");

        let _ = reveal.toggle(true, |generation| generation);
        assert!(reveal.is_shown());
        let first = reveal.generation;
        reveal.expire(first);
        assert!(!reveal.is_shown(), "the timer hides it");

        let _ = reveal.toggle(true, |generation| generation);
        let _ = reveal.toggle(false, |generation| generation);
        assert!(!reveal.is_shown(), "toggled off");

        let _ = reveal.toggle(true, |generation| generation);
        let stale = reveal.generation - 1;
        reveal.expire(stale);
        assert!(
            reveal.is_shown(),
            "an older timer does not cut a newer showing short"
        );
        reveal.hide();
        assert!(!reveal.is_shown());
    }
}
