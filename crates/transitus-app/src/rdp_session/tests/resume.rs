//! A manual reconnect of an RDP tab that holds the server's auto-reconnect cookie resumes the
//! server's session (`resume`): the cookie goes into the next session and the account that
//! signed in answers the account dialog, until the server rejects the cookie, a sign-in is
//! refused, the user disconnects or the tab goes elsewhere.

use transitus_rdp::reconnect::ResumeCookie;

use super::*;
use crate::rdp_session::resume::TabResume;

const LOGON_ID: u32 = 0x005E_C2E7;
const BITS: [u8; 16] = [
    0xA5, 0x5A, 0xC3, 0x3C, 0x96, 0x69, 0xF0, 0x0F, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
];

/// The server gave `tab`'s session an auto-reconnect cookie; the returned clone is the
/// session's.
fn issue_cookie(rdp: &mut RdpSessions, tab: TabId) -> ResumeCookie {
    let cookie = ResumeCookie::held(LOGON_ID, BITS);
    rdp.entries.get_mut(&tab).expect("entry").resume.cookie = cookie.clone();
    cookie
}

fn reconnect(rdp: &mut RdpSessions, windows: &mut WindowModes, tab: TabId) {
    let effects = rdp.update(Message::Bar(tab, BarAction::Reconnect), windows);
    settle(rdp, windows, effects);
}

/// The config of the session `tab` would start now.
fn next_config(rdp: &RdpSessions, tab: TabId) -> RdpConfig {
    rdp.entries[&tab].session_config(Credentials::new("alice", Secret::new("pw".to_owned())))
}

fn lost(rdp: &mut RdpSessions, windows: &mut WindowModes, tab: TabId) {
    send(
        rdp,
        windows,
        tab,
        RdpEvent::State(TransportState::Failed(ErrorKind::Io)),
    );
}

#[test]
fn a_manual_reconnect_with_the_cookie_resumes_without_the_dialog_and_sends_the_cookie() {
    let mut rdp = RdpSessions::default();
    let mut windows = windows();
    let tab = connect(&mut rdp, &mut windows, target(RdpSecurity::Nla));
    issue_cookie(&mut rdp, tab);
    lost(&mut rdp, &mut windows, tab);

    reconnect(&mut rdp, &mut windows, tab);

    assert!(!rdp.has_prompt(), "the account dialog is not shown");
    let entry = &rdp.entries[&tab];
    assert_eq!(entry.generation, 2, "a new session of the same tab");
    let account = entry
        .waiting
        .as_ref()
        .expect("the session waits for its size");
    assert_eq!(account.username(), "alice", "the account that signed in");
    assert_eq!(
        entry
            .resume
            .password()
            .as_ref()
            .map(|password| password.expose_secret().as_str()),
        Some("pw")
    );
    assert!(
        next_config(&rdp, tab).resume.is_held(),
        "the new session sends the cookie"
    );
}

#[test]
fn without_a_cookie_or_after_a_rejected_one_a_manual_reconnect_asks_for_the_account() {
    let mut rdp = RdpSessions::default();
    let mut windows = windows();
    let tab = connect(&mut rdp, &mut windows, target(RdpSecurity::Nla));
    reconnect(&mut rdp, &mut windows, tab);
    assert!(asks_for_password(&rdp), "no cookie was given");
    cancel_dialog(&mut rdp, &mut windows);

    let session = issue_cookie(&mut rdp, tab);
    // What the session does when the server rejects the cookie it sent.
    session.clear();
    reconnect(&mut rdp, &mut windows, tab);
    assert!(
        asks_for_password(&rdp),
        "the rejected cookie leaves the sign-in"
    );
    finish_reconnect(&mut rdp, &mut windows);
    assert!(!next_config(&rdp, tab).resume.is_held());
}

#[test]
fn a_refused_sign_in_a_password_to_edit_or_a_user_disconnect_asks_for_the_account() {
    let mut rdp = RdpSessions::default();
    let mut windows = windows();

    let refused = connect(&mut rdp, &mut windows, target(RdpSecurity::Nla));
    issue_cookie(&mut rdp, refused);
    rdp.entries.get_mut(&refused).expect("entry").auth_failed = true;
    reconnect(&mut rdp, &mut windows, refused);
    assert!(
        asks_for_password(&rdp),
        "the refused password is typed again"
    );
    cancel_dialog(&mut rdp, &mut windows);

    let editing = connect(&mut rdp, &mut windows, target(RdpSecurity::Nla));
    issue_cookie(&mut rdp, editing);
    // What Edit credentials asks for (`on_tab_action`); the body offers it once a started
    // session failed.
    let effects = rdp.ask_again(
        editing,
        Retype {
            password: true,
            gateway: false,
        },
    );
    settle(&mut rdp, &mut windows, effects);
    assert!(asks_for_password(&rdp), "Edit credentials always asks");
    cancel_dialog(&mut rdp, &mut windows);

    let ended = connect(&mut rdp, &mut windows, target(RdpSecurity::Nla));
    let session = issue_cookie(&mut rdp, ended);
    rdp.disconnect(ended);
    assert!(
        !session.is_held(),
        "a session the user ended is not resumed"
    );
    reconnect(&mut rdp, &mut windows, ended);
    assert!(asks_for_password(&rdp));
}

#[test]
fn a_cookie_is_dropped_when_the_tab_connects_to_another_server() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut session, store, mut rdp) = stored_session(dir.path());
    let mut windows = windows();
    let tab = connect(
        &mut rdp,
        &mut windows,
        resolve(&session, &ProxyMode::System, false)
            .expect("an RDP session")
            .expect("connectable"),
    );
    let cookie = issue_cookie(&mut rdp, tab);
    if let ProtocolConfig::Rdp(config) = &mut session.protocol {
        config.host = "new.example".into();
    }
    store.save(&session).expect("edit");

    reconnect(&mut rdp, &mut windows, tab);
    assert!(asks_for_password(&rdp), "another server asks");
    finish_reconnect(&mut rdp, &mut windows);
    assert!(!cookie.is_held(), "the cookie belongs to the other server");
    assert!(!next_config(&rdp, tab).resume.is_held());
}

#[test]
fn a_cookie_is_bound_to_the_server_and_the_account_that_got_it() {
    let nla = target(RdpSecurity::Nla);
    let pw = || Secret::new("pw".to_owned());
    let mut resume = TabResume::default();
    resume.signing_in(None, &nla, "alice", &pw());
    assert_eq!(resume.username_for(&nla, &nla), None, "no cookie yet");
    assert!(resume.password().is_none());

    resume.cookie = ResumeCookie::held(LOGON_ID, BITS);
    assert_eq!(resume.username_for(&nla, &nla), Some("alice"));
    let tls = RdpTarget {
        security: RdpSecurity::TlsOnly,
        ..nla.clone()
    };
    assert_eq!(
        resume.username_for(&nla, &tls),
        None,
        "another security mode"
    );

    resume.signing_in(Some(&nla), &nla, "alice", &pw());
    assert!(resume.cookie.is_held(), "the same account keeps it");
    resume.signing_in(Some(&nla), &nla, "bob", &pw());
    assert!(!resume.cookie.is_held(), "another account drops it");

    resume.cookie = ResumeCookie::held(LOGON_ID, BITS);
    resume.session_ended(false);
    assert!(resume.password().is_some(), "kept while the cookie is held");
    resume.session_ended(true);
    assert!(resume.password().is_none(), "a refused sign-in drops it");
    resume.cookie = ResumeCookie::held(LOGON_ID, BITS);
    assert_eq!(
        resume.username_for(&nla, &nla),
        None,
        "the account went too"
    );
}

/// Every file under `dir`, read whole.
fn files_in(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut found = Vec::new();
    let mut pending = vec![dir.to_path_buf()];
    while let Some(next) = pending.pop() {
        for item in std::fs::read_dir(&next).expect("read dir").flatten() {
            let path = item.path();
            if path.is_dir() {
                pending.push(path);
            } else if let Ok(bytes) = std::fs::read(&path) {
                found.push((path, bytes));
            }
        }
    }
    found
}

#[test]
fn the_cookie_is_never_persisted_or_shown_and_goes_with_the_tab() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (session, _store, mut rdp) = stored_session(dir.path());
    let mut windows = windows();
    let tab = connect(
        &mut rdp,
        &mut windows,
        resolve(&session, &ProxyMode::System, false)
            .expect("an RDP session")
            .expect("connectable"),
    );
    issue_cookie(&mut rdp, tab);
    lost(&mut rdp, &mut windows, tab);
    reconnect(&mut rdp, &mut windows, tab);
    assert!(!rdp.has_prompt(), "resumed");

    let encodings = [
        BITS.to_vec(),
        BITS.iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
            .into_bytes(),
        format!("{:?}", &BITS[..4])
            .trim_matches(['[', ']'])
            .as_bytes()
            .to_vec(),
        LOGON_ID.to_string().into_bytes(),
        LOGON_ID.to_le_bytes().to_vec(),
        format!("{LOGON_ID:x}").into_bytes(),
    ];
    let shown = format!("{rdp:?} {:?}", next_config(&rdp, tab));
    for (path, bytes) in files_in(dir.path())
        .into_iter()
        .chain([(PathBuf::from("Debug"), shown.into_bytes())])
    {
        for encoding in &encodings {
            assert!(
                !bytes
                    .windows(encoding.len())
                    .any(|window| window == encoding.as_slice()),
                "{} holds the cookie",
                path.display()
            );
        }
    }

    rdp.close(tab);
    assert!(!rdp.contains(tab), "the cookie went with the tab's entry");
    assert!(files_in(dir.path()).iter().all(|(_, bytes)| {
        !bytes
            .windows(BITS.len())
            .any(|window| window == BITS.as_slice())
    }));
}

#[test]
fn a_vault_lock_drops_the_cookie_and_account_so_a_reconnect_asks_for_the_account() {
    let mut rdp = RdpSessions::default();
    let mut windows = windows();
    let tab = connect(&mut rdp, &mut windows, target(RdpSecurity::Nla));
    let session = issue_cookie(&mut rdp, tab);
    let other = connect(&mut rdp, &mut windows, target(RdpSecurity::Nla));
    issue_cookie(&mut rdp, other);
    lost(&mut rdp, &mut windows, tab);

    rdp.forget_resume();

    assert!(!session.is_held(), "the live session's cookie is cleared");
    assert!(rdp.entries[&other].resume.password().is_none());
    reconnect(&mut rdp, &mut windows, tab);
    assert!(asks_for_password(&rdp), "the account dialog is shown");
    finish_reconnect(&mut rdp, &mut windows);
    assert!(
        !next_config(&rdp, tab).resume.is_held(),
        "no cookie is sent"
    );
}
