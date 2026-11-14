//! A secret the user types into a dialog (a master password, an entry's password or key
//! passphrase), and the explicit, temporary "Show" that applies to a dialog's secret fields.
//!
//! The typed text lives in a `Zeroizing` string, wiped as each keystroke replaces it, when it is
//! cleared and when the field is dropped; [`SecretField::take`] moves it into a `Secret` without
//! a copy. It is never prefilled from a stored secret, and `Debug` never prints it. The field is
//! drawn masked unless the dialog's [`Reveal`] shows it: only holding the Show control shows it, and
//! it hides again when the control is released, by itself after [`REVEAL_FOR`], and whenever the
//! dialog hides it (a save, a change of view, closing). Copies iced makes while drawing an
//! unmasked field are outside our control, which is why showing is short-lived.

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
}

impl fmt::Debug for SecretField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretField(<redacted>)")
    }
}

impl SecretField {
    /// Replaces the text with what the field now holds; the old text is wiped.
    pub fn set(&mut self, typed: String) {
        self.value = Zeroizing::new(typed);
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
        self.masked(placeholder).id(id).secure(!reveal.is_shown())
    }

    /// The text field, always masked: for a secret that may never be shown.
    pub fn masked<'a, M: Clone + 'a>(&'a self, placeholder: &'a str) -> TextInput<'a, M> {
        style::text_field(placeholder, &self.value).secure(true)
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
