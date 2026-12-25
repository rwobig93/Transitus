//! [`Mailbox`]: the server data an owner has not read yet, one value of each kind.

use super::SessionEvent;
use crate::multimonitor::{ExtendedDesktopSize, LayoutReason, LayoutStatus};
use crate::pseudo::cursor::CursorImage;

/// Each `put_` method returns the event to send, `None` while the owner still has one to read.
#[derive(Default)]
pub(super) struct Mailbox {
    pub(super) clipboard_text: Option<String>,
    pub(super) cursor: Option<CursorImage>,
    layout: Option<ExtendedDesktopSize>,
    refusal: Option<ExtendedDesktopSize>,
    /// The unread refusal arrived after the unread layout.
    refused_last: bool,
    pub(super) offered: bool,
    pub(super) bell: bool,
}

impl Mailbox {
    pub(super) fn put_clipboard_text(&mut self, text: String) -> Option<SessionEvent> {
        self.clipboard_text
            .replace(text)
            .is_none()
            .then_some(SessionEvent::ClipboardText)
    }

    pub(super) fn put_cursor(&mut self, cursor: CursorImage) -> Option<SessionEvent> {
        self.cursor
            .replace(cursor)
            .is_none()
            .then_some(SessionEvent::Cursor)
    }

    pub(super) fn put_offer(&mut self) -> Option<SessionEvent> {
        (!std::mem::replace(&mut self.offered, true)).then_some(SessionEvent::ClipboardOffered)
    }

    pub(super) fn put_bell(&mut self) -> Option<SessionEvent> {
        (!std::mem::replace(&mut self.bell, true)).then_some(SessionEvent::Bell)
    }

    pub(super) fn put_layout(&mut self, mut layout: ExtendedDesktopSize) -> Option<SessionEvent> {
        let first = self.layout.is_none() && self.refusal.is_none();
        if layout.is_refusal() {
            self.refusal = Some(layout);
            self.refused_last = true;
        } else {
            if let Some(unread) = &self.layout {
                let forwarded = |l: &ExtendedDesktopSize| l.status == LayoutStatus::Forwarded;
                // The owner applies no forwarded layout, so it must not displace a real one.
                if forwarded(&layout) && !forwarded(unread) {
                    return None;
                }
                // The answer to the owner's own request still counts as one.
                if unread.reason == LayoutReason::ThisClient
                    && !forwarded(unread)
                    && !self.refused_last
                {
                    layout.reason = LayoutReason::ThisClient;
                    layout.status = LayoutStatus::Ok;
                }
            }
            self.layout = Some(layout);
            self.refused_last = false;
        }
        first.then_some(SessionEvent::DesktopLayout)
    }

    /// The unread layout and refusal, the older first.
    pub(super) fn take_layouts(&mut self) -> Vec<ExtendedDesktopSize> {
        let (first, second) = if std::mem::take(&mut self.refused_last) {
            (self.layout.take(), self.refusal.take())
        } else {
            (self.refusal.take(), self.layout.take())
        };
        first.into_iter().chain(second).collect()
    }
}
