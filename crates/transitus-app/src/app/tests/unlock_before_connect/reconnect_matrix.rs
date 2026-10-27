//! Every manual reconnect entry point of a saved RDP or VNC tab raises the unlock dialog before
//! the protocol asks for anything, whatever happened to the dialog before: the cool-down that
//! follows a Skip belongs to SSH and file tabs.

use super::*;

#[derive(Clone, Copy, Debug)]
enum Entry {
    /// The RDP status bar button.
    RdpBar,
    /// The Retry button of an RDP failure panel.
    RdpRetry,
    /// The tab menu, the chord and Enter in a down tab.
    RdpMenu,
    /// The VNC tab menu, the chord and Enter in a down tab.
    VncMenu,
    /// The VNC bar button and the Retry button of its failure panel.
    VncBar,
}

const ENTRIES: [Entry; 5] = [
    Entry::RdpBar,
    Entry::RdpRetry,
    Entry::RdpMenu,
    Entry::VncMenu,
    Entry::VncBar,
];

impl Entry {
    fn is_rdp(self) -> bool {
        matches!(self, Self::RdpBar | Self::RdpRetry | Self::RdpMenu)
    }
}

/// A saved tab with a stored credential that connected once without the vault (Skip) and
/// stands still, over a locked vault.
struct Case {
    app: App,
    tab: TabId,
    entry: Entry,
    _dir: tempfile::TempDir,
    _closed: ClosedPort,
}

impl Case {
    fn new(entry: Entry) -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let closed = ClosedPort::reserve();
        let (mut app, credential) = app_with_locked_vault(&dir);
        let (key, content) = if entry.is_rdp() {
            let id = rdp_session(dir.path(), credential);
            (RdpKey::Saved(id).to_string(), blank_display())
        } else {
            let id = vnc_session(dir.path(), credential, closed.port());
            (VncKey::Saved(id).to_string(), vnc_placeholder())
        };
        save_layout(&dir, vec![(key.clone(), content)]);
        restore_layout(&mut app, dir.path());
        skip(&mut app);
        let tab = tab_of(&app, &key);
        let mut case = Self {
            app,
            tab,
            entry,
            _dir: dir,
            _closed: closed,
        };
        case.settle();
        case
    }

    /// Dismisses the account dialog an RDP connect without the vault leaves.
    fn settle(&mut self) {
        if self.entry.is_rdp() {
            cancel_account(&mut self.app);
        }
    }

    fn trigger(&mut self) {
        let tab = self.tab;
        let message = match self.entry {
            Entry::RdpBar => Message::Rdp(rdp_session::Message::Bar(tab, BarAction::Reconnect)),
            Entry::RdpRetry => Message::Rdp(rdp_session::Message::Tab(tab, RdpTabAction::Retry)),
            Entry::VncBar => Message::Vnc(crate::vnc::Message::Reconnect { tab }),
            Entry::RdpMenu => {
                let _ = self.app.tab_action(tab, TabAction::Reconnect);
                return;
            }
            // The menu offers Reconnect only once the connection has ended, which takes events
            // this test does not deliver; the action itself is what the menu runs.
            Entry::VncMenu => {
                let _ = self.app.vnc_connection_action(tab, TabAction::Reconnect);
                return;
            }
        };
        let _ = self.app.update(message);
    }

    /// How far the connection got: the account dialogs asked for (RDP) or the connection number
    /// (VNC), which moves when a connect starts.
    fn progress(&mut self) -> u64 {
        if self.entry.is_rdp() {
            u64::from(self.app.rdp.has_prompt())
        } else {
            vnc_generation(&mut self.app, self.tab)
        }
    }

    fn asks_to_unlock(&self) -> bool {
        self.app.session_lock.is_dialog_open()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_rdp_and_vnc_reconnect_asks_to_unlock_before_anything_else() {
    for entry in ENTRIES {
        let mut case = Case::new(entry);
        let before = case.progress();

        case.trigger();

        assert!(case.asks_to_unlock(), "{entry:?}");
        assert_eq!(case.progress(), before, "{entry:?}: nothing started yet");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn skipping_goes_on_to_the_protocols_own_prompt_and_the_next_reconnect_asks_again() {
    for entry in ENTRIES {
        let mut case = Case::new(entry);
        let before = case.progress();

        case.trigger();
        skip(&mut case.app);
        assert!(!case.asks_to_unlock(), "{entry:?}");
        assert_ne!(case.progress(), before, "{entry:?}: Skip goes on");
        case.settle();

        case.trigger();
        assert!(
            case.asks_to_unlock(),
            "{entry:?}: no cool-down after a Skip"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unlocking_connects_with_the_stored_credential_and_the_next_reconnect_does_not_ask() {
    for entry in ENTRIES {
        let mut case = Case::new(entry);
        let before = case.progress();

        case.trigger();
        unlock(&mut case.app);
        assert!(!case.asks_to_unlock(), "{entry:?}");
        if entry.is_rdp() {
            assert_eq!(case.progress(), 0, "{entry:?}: no account dialog");
        } else {
            assert_eq!(case.progress(), before + 1, "{entry:?}: connected");
        }

        case.trigger();
        assert!(!case.asks_to_unlock(), "{entry:?}: the vault is unlocked");
    }
}
