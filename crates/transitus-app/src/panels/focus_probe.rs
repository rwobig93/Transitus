//! Test helper: builds a panel's real `view()` on a headless renderer, runs the widget
//! operations of a hook's [`Task`] against it (as the iced runtime would) and reports which
//! widget ended up with keyboard focus. Lets a test prove that `focus_changed(true)` really
//! lands on a control of the panel, not only that some task was returned.

use std::future::Future;
use std::task::{Context, Poll, Waker};

use iced::advanced::renderer::Headless;
use iced::advanced::widget::operation::{Outcome, focusable};
use iced::advanced::widget::{Id, Operation};
use iced::futures::StreamExt;
use iced::{Element, Font, Pixels, Rectangle, Size, Task, Theme};
use iced_runtime::Action;
use iced_runtime::task::into_stream;
use iced_runtime::user_interface::{Cache, UserInterface};

/// A built panel view and the renderer it was built with.
pub struct Probe<'a, M> {
    ui: UserInterface<'a, M, Theme, iced::Renderer>,
    renderer: iced::Renderer,
}

#[derive(Default)]
struct Seen {
    seen: Vec<(Option<Id>, bool)>,
}

impl Operation for Seen {
    fn focusable(&mut self, id: Option<&Id>, _: Rectangle, state: &mut dyn focusable::Focusable) {
        self.seen.push((id.cloned(), state.is_focused()));
    }

    fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
        operate(self);
    }
}

fn renderer() -> iced::Renderer {
    let creating = std::pin::pin!(<iced::Renderer as Headless>::new(
        Font::default(),
        Pixels(16.0),
        Some("tiny-skia"),
    ));
    let mut context = Context::from_waker(Waker::noop());
    match creating.poll(&mut context) {
        Poll::Ready(renderer) => renderer.expect("the software renderer"),
        Poll::Pending => panic!("the software renderer waited on something"),
    }
}

impl<'a, M: 'a> Probe<'a, M> {
    pub fn new(view: Element<'a, M, Theme, iced::Renderer>) -> Self {
        let mut renderer = renderer();
        let ui = UserInterface::build(
            view,
            Size::new(900.0, 700.0),
            Cache::default(),
            &mut renderer,
        );
        Self { ui, renderer }
    }

    /// Runs every widget operation `task` starts that is ready at once; other effects are
    /// ignored. Returns how many operations ran.
    pub fn apply<T: Send + 'static>(&mut self, task: Task<T>) -> usize {
        let Some(mut stream) = into_stream(task) else {
            return 0;
        };
        let mut context = Context::from_waker(Waker::noop());
        let mut ran = 0;
        loop {
            let next = std::pin::pin!(stream.next());
            match next.poll(&mut context) {
                Poll::Ready(Some(Action::Widget(mut operation))) => {
                    loop {
                        self.ui.operate(&self.renderer, operation.as_mut());
                        match operation.finish() {
                            Outcome::Chain(next) => operation = next,
                            _ => break,
                        }
                    }
                    ran += 1;
                }
                Poll::Ready(Some(_)) => {}
                Poll::Ready(None) | Poll::Pending => return ran,
            }
        }
    }

    /// The id (as [`named`] prints it) of the focused widget.
    pub fn focused(&mut self) -> Option<String> {
        let mut seen = Seen::default();
        self.ui.operate(&self.renderer, &mut seen);
        seen.seen
            .into_iter()
            .find(|(_, focused)| *focused)
            .and_then(|(id, _)| id)
            .map(|id| format!("{id:?}"))
    }
}

/// How an id prints, to compare with [`Probe::focused`].
pub fn named(id: impl Into<Id>) -> String {
    format!("{:?}", id.into())
}
