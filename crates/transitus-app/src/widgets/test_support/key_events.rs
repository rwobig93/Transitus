//! The events a keyboard and an input method send.

use iced::keyboard::key::{self, Named};
use iced::keyboard::{self, Key, Location, Modifiers};

/// A key press of `key` with `modifiers`, typing `text`.
pub fn key_press(key: Key, modifiers: Modifiers, text: Option<&str>) -> iced::Event {
    iced::Event::Keyboard(keyboard::Event::KeyPressed {
        modified_key: key.clone(),
        key,
        physical_key: key::Physical::Unidentified(key::NativeCode::Unidentified),
        location: Location::Standard,
        modifiers,
        text: text.map(Into::into),
        repeat: false,
    })
}

/// The letter `x`, typed.
pub fn typed_x() -> iced::Event {
    key_press(Key::Character("x".into()), Modifiers::empty(), Some("x"))
}

/// Enter, typed.
pub fn enter() -> iced::Event {
    key_press(Key::Named(Named::Enter), Modifiers::empty(), Some("\r"))
}

/// An IME commit of `text` (what a CJK input method sends when a word is chosen).
pub fn ime_commit(text: &str) -> iced::Event {
    iced::Event::InputMethod(iced::advanced::input_method::Event::Commit(text.to_owned()))
}
