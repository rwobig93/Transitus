//! Helpers that drive any iced view in tests. They name no feature of the app, so the widgets'
//! tests need none.

pub mod focus_probe;
pub mod key_events;
pub mod log_capture;
pub mod modal;
pub mod paint;
pub mod texts;

use std::future::Future;
use std::task::{Context, Poll, Waker};

use iced::advanced::renderer::Headless;
use iced::{Font, Pixels};

/// The software renderer the tests build views on.
pub fn renderer() -> iced::Renderer {
    renderer_with(Font::default())
}

/// [`renderer`] with `font` as its default font.
pub fn renderer_with(font: Font) -> iced::Renderer {
    // Asking for the software backend finishes without waiting on anything (the GPU one
    // declines at once), so one poll is enough and this also works inside a tokio test.
    let creating = std::pin::pin!(<iced::Renderer as Headless>::new(
        font,
        Pixels(16.0),
        Some("tiny-skia"),
    ));
    let mut context = Context::from_waker(Waker::noop());
    match creating.poll(&mut context) {
        Poll::Ready(renderer) => renderer.expect("the software renderer"),
        Poll::Pending => panic!("the software renderer waited on something"),
    }
}
