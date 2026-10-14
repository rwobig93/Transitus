//! What every host of browsers shares: the subscriptions (an iced subscription cannot carry a
//! per-browser id, so one set serves all browsers of a host) and the choice of the browser that
//! receives files dropped from the file manager.

use std::path::PathBuf;

use iced::{Subscription, event, mouse, time, window};

use super::message::Message;
use super::{FileBrowser, TICK};
use crate::windows::FromWindow;

/// An event of the shared subscriptions.
#[derive(Clone, Debug)]
pub enum HostEvent {
    /// The progress timer.
    Tick,
    /// The left mouse button was released (ends a drag in whichever browser has one).
    Released,
    /// A file or folder was dropped on a window.
    FileDropped(PathBuf),
}

impl HostEvent {
    /// The file-drop listener while any browser is open, the timer while one wants it and the
    /// release listener while one has a drag going. Tagged with the window where it matters, so
    /// the host can narrow drops to its window.
    pub fn subscription<'a>(
        browsers: impl IntoIterator<Item = &'a FileBrowser>,
    ) -> Subscription<FromWindow<Self>> {
        let (mut any, mut tick, mut drag) = (false, false, false);
        for browser in browsers {
            any = true;
            tick |= browser.wants_tick();
            drag |= browser.drag_active();
        }
        if !any {
            return Subscription::none();
        }
        let mut parts = vec![event::listen_with(file_drop_event)];
        if tick {
            parts.push(time::every(TICK).map(|_| (None, Self::Tick)));
        }
        if drag {
            parts.push(event::listen_with(release_event));
        }
        Subscription::batch(parts)
    }

    /// The message a browser gets for the event: every browser for the timer and a release,
    /// only the [drop target](pick_drop_target) for a drop.
    pub fn message(self) -> Message {
        match self {
            Self::Tick => Message::Tick,
            Self::Released => Message::DragReleased,
            Self::FileDropped(path) => Message::Dropped(path),
        }
    }
}

/// The browser that receives files dropped from the file manager: the focused one among `open`
/// (oldest first), otherwise the most recently opened one that is visible.
pub fn pick_drop_target<'a, K: PartialEq>(
    open: &'a [K],
    focused: Option<&K>,
    visible: impl Fn(&K) -> bool,
) -> Option<&'a K> {
    open.iter()
        .find(|key| Some(*key) == focused)
        .or_else(|| open.iter().rev().find(|key| visible(key)))
}

fn file_drop_event(
    event: iced::Event,
    _status: event::Status,
    window: window::Id,
) -> Option<FromWindow<HostEvent>> {
    match event {
        iced::Event::Window(window::Event::FileDropped(path)) => {
            Some((Some(window), HostEvent::FileDropped(path)))
        }
        _ => None,
    }
}

fn release_event(
    event: iced::Event,
    _status: event::Status,
    _window: window::Id,
) -> Option<FromWindow<HostEvent>> {
    match event {
        // Wherever the release lands, it ends the drag.
        iced::Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left)) => {
            Some((None, HostEvent::Released))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_drop_goes_to_the_focused_browser_else_the_newest_visible_one() {
        let open = ["a", "b", "c"];
        let all = |_: &&str| true;
        let only_a = |key: &&str| *key == "a";

        assert_eq!(pick_drop_target(&open, Some(&"a"), all), Some(&"a"));
        assert_eq!(pick_drop_target(&open, None, all), Some(&"c"));
        assert_eq!(pick_drop_target(&open, Some(&"x"), only_a), Some(&"a"));
        assert_eq!(pick_drop_target(&open, None, |_: &&str| false), None);
        assert_eq!(pick_drop_target::<&str>(&[], Some(&"a"), all), None);
    }

    #[test]
    fn each_event_becomes_the_message_the_browsers_handle() {
        assert!(matches!(HostEvent::Tick.message(), Message::Tick));
        assert!(matches!(
            HostEvent::Released.message(),
            Message::DragReleased
        ));
        let path = PathBuf::from("dropped.txt");
        assert!(matches!(
            HostEvent::FileDropped(path.clone()).message(),
            Message::Dropped(p) if p == path
        ));
    }
}
