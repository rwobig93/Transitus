//! A session without a credential never signs in silently: a name typed earlier this run only
//! fills the next sign-in prompt, while one with a credential reuses it as before.

use super::{Harness, Message, QuickProtocol, Recording, RecordingTransport, quick};
use crate::session::prompt;
use crate::session::{Resolution, Sessions};

fn harness() -> Harness {
    Harness::new(Recording(RecordingTransport::new()))
}

fn type_username(h: &mut Harness, name: &str) {
    for message in [
        prompt::Message::Input(0, name.into()),
        prompt::Message::Submit,
    ] {
        let _ = h.sessions.update(
            Message::Prompt(message),
            &h.effective,
            &h.locked,
            &mut h.windows,
        );
    }
}

fn prefill(sessions: &mut Sessions) -> Option<Option<String>> {
    match sessions.resolve_username(quick(QuickProtocol::Ssh, 22), false) {
        Resolution::Prompt(_, prefill) => Some(prefill),
        _ => None,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_quick_connect_prompts_with_the_typed_name_filled() {
    let mut h = harness();
    assert_eq!(prefill(&mut h.sessions), Some(None));

    let _ = h.sessions.connect_spec(
        quick(QuickProtocol::Ssh, 22),
        None,
        &h.effective,
        &h.locked,
        &mut h.windows,
    );
    assert!(h.sessions.has_prompt());
    type_username(&mut h, "bob");

    assert_eq!(
        prefill(&mut h.sessions),
        Some(Some("bob".to_owned())),
        "prompted again, never Ready"
    );
    let before = h.sessions.tabs().count();
    let _ = h.sessions.connect_spec(
        quick(QuickProtocol::Ssh, 22),
        None,
        &h.effective,
        &h.locked,
        &mut h.windows,
    );
    assert!(h.sessions.has_prompt());
    assert_eq!(h.sessions.tabs().count(), before, "nothing connected yet");
}
