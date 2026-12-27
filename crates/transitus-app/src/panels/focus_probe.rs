//! Moves keyboard focus into a panel and out again on the panel's real view (see
//! [`Probe`]).

use iced::Task;

use super::{BlurCause, Message, PanelHost, Panels, Slot};
pub(crate) use crate::widgets::test_support::focus_probe::{Probe, named};

/// Registers `panel` in `slot` (a bottom panel opened as the drawer), moves keyboard focus to it
/// (F6) and then back to the workspace, running the tasks the framework returns against the
/// panel's real view. Returns the widget that had focus after each step.
pub fn focus_round_trip<M, H>(panel: H, slot: Slot) -> (Option<String>, Option<String>)
where
    M: Send + 'static,
    H: PanelHost<M> + 'static,
{
    round_trip(panel, slot, Panels::focus_workspace)
}

/// Like [`focus_round_trip`], with the main window losing focus to another application
/// ([`Panels::blur`]) instead of focus moving to the workspace.
pub fn blur_round_trip<M, H>(panel: H, slot: Slot) -> (Option<String>, Option<String>)
where
    M: Send + 'static,
    H: PanelHost<M> + 'static,
{
    round_trip(panel, slot, |panels| {
        panels.blur(BlurCause::WindowUnfocus, None)
    })
}

fn round_trip<M, H>(
    panel: H,
    slot: Slot,
    leave: impl FnOnce(&mut Panels<M>) -> Task<M>,
) -> (Option<String>, Option<String>)
where
    M: Send + 'static,
    H: PanelHost<M> + 'static,
{
    let id = panel.id();
    let mut panels = Panels::<M>::default();
    panels.register(panel, slot).expect("register");
    let _ = panels.open_drawer(&id);
    let gained = panels.update(Message::FocusNext);
    let lost = leave(&mut panels);
    let mut probe = Probe::new(panels.host::<H>(&id).expect("the panel").view());
    probe.apply(gained);
    let held = probe.focused();
    probe.apply(lost);
    (held, probe.focused())
}
