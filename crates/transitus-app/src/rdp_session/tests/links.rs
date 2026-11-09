//! RDP connects whose credentials link to an external source: the source is read once per
//! connect, never on the thread that runs `update`, and a source the policy blocks is named in
//! the account dialog.

use std::sync::atomic::Ordering;

use iced::futures::StreamExt as _;

use super::*;
use crate::session_lock::link_fixture::LinkedVault;

/// The messages `task` yields, waiting for its futures (a source is read on the blocking pool).
pub(super) async fn outputs_waiting(task: Task<Message>) -> Vec<Message> {
    let Some(stream) = iced_runtime::task::into_stream(task) else {
        return Vec::new();
    };
    stream
        .filter_map(|action| async move {
            match action {
                iced_runtime::Action::Output(message) => Some(message),
                _ => None,
            }
        })
        .collect()
        .await
}

/// RDP sessions reading `linked`'s vault, in a data folder of their own.
pub(super) fn sessions(linked: &LinkedVault, dir: &tempfile::TempDir) -> RdpSessions {
    let mut rdp = RdpSessions::default();
    rdp.open_system(dir.path(), linked.slot(), false);
    rdp
}

/// Feeds `messages` back in, settling what each asks for.
pub(super) fn feed(rdp: &mut RdpSessions, windows: &mut WindowModes, messages: Vec<Message>) {
    for message in messages {
        let effects = rdp.update(message, windows);
        settle(rdp, windows, effects);
    }
}

#[tokio::test]
async fn a_linked_credential_is_read_once_per_connect_and_never_by_update() {
    let linked = LinkedVault::new(Some("carol"), "from the source");
    let elsewhere = linked.fetches_elsewhere();
    let dir = tempfile::tempdir().expect("tempdir");
    let mut rdp = sessions(&linked, &dir);
    let mut windows = windows();
    let base = local(target(RdpSecurity::Nla));

    let effects = rdp.ask_account(Ok(with_credential(&base, Some(linked.link))), None, false);

    assert_eq!(
        linked.fake.fetches(),
        0,
        "update returned before the source was read"
    );
    assert!(!rdp.has_prompt(), "no dialog while the source is read");
    let read = outputs_waiting(effects.task).await;
    assert_eq!(linked.fake.fetches(), 1);
    assert!(
        elsewhere.load(Ordering::SeqCst),
        "fetched off the calling thread"
    );

    feed(&mut rdp, &mut windows, read);
    assert_eq!(
        linked.fake.fetches(),
        1,
        "the connect does not read it again"
    );
    assert!(!rdp.has_prompt(), "the link answered everything");
    let tab = first_tab(&windows);
    let waiting = rdp.entries[&tab]
        .waiting
        .as_ref()
        .expect("waiting to start");
    assert_eq!(waiting.username(), "carol", "the item's user name");
}

#[tokio::test]
async fn a_link_to_a_blocked_source_asks_for_the_password_and_names_the_policy() {
    let linked = LinkedVault::new(Some("carol"), "from the source");
    let blocked = linked.blocked_link();
    let dir = tempfile::tempdir().expect("tempdir");
    let mut rdp = sessions(&linked, &dir);
    let base = local(target(RdpSecurity::Nla));

    let effects = rdp.ask_account(Ok(with_credential(&base, Some(blocked))), None, false);

    assert!(
        outputs(effects.task).is_empty(),
        "nothing to read off the UI thread"
    );
    assert!(asks_for_password(&rdp));
    let request = rdp.prompts.account_request().expect("the account dialog");
    assert_eq!(
        request.credential_note(),
        Some(strings::CREDENTIAL_SOURCE_BLOCKED)
    );
    assert_eq!(linked.fake.fetches(), 0);
}
