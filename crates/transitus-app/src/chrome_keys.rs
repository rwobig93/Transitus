//! Listens in every window for the chords of the window chrome ([`Chord`], see `chords::chrome`).

use iced::{Subscription, event, window};

pub use crate::chords::chrome::*;
use crate::windows::FromWindow;

/// The chrome chords of every window, each tagged with the window it was pressed in.
pub fn subscription() -> Subscription<FromWindow<Chord>> {
    event::listen_with(key_event)
}

fn key_event(
    event: iced::Event,
    _status: event::Status,
    window: window::Id,
) -> Option<FromWindow<Chord>> {
    match event {
        iced::Event::Keyboard(event) => {
            Chord::from_event(&event).map(|chord| (Some(window), chord))
        }
        _ => None,
    }
}
