//! Scoping subscription messages to the window whose event produced them.

use iced::{Subscription, window};

/// A subscription message and the window whose event produced it. `None` marks a message that
/// belongs to no single window (a timer) or that any window may deliver (the pointer release
/// ending a drag).
pub type FromWindow<M> = (Option<window::Id>, M);

/// Whether a message from `source` is for the window `owner` (see [`FromWindow`]).
pub fn belongs_to(owner: window::Id, source: Option<window::Id>) -> bool {
    source.is_none_or(|source| source == owner)
}

/// Narrows a tagged subscription to the messages for `owner`, paired with it. Each owner gets
/// its own subscription instance, so the same listener used for two windows is not merged.
pub fn scoped<M>(
    subscription: Subscription<FromWindow<M>>,
    owner: window::Id,
) -> Subscription<(window::Id, M)>
where
    M: Send + 'static,
{
    subscription
        .with(owner)
        .filter_map(|(owner, (source, message))| {
            belongs_to(owner, source).then_some((owner, message))
        })
}
