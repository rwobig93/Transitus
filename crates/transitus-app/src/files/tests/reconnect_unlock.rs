//! A reconnect of an SFTP or FTP tab against a locked vault asks to unlock it when the dial
//! reads the stored login, before any sign-in prompt. A Skip goes on to the prompt, and asks
//! again only once the skip cool-down has passed. Each reconnect reads the stored login again,
//! so one edited after a refusal signs in.

use std::any::Any;
use std::time::{Duration, Instant};

use transitus_core::model::FtpSecurity;

use super::ftp::server::{FtpServer, Options, PASSWORD, USER};
use super::ftp::{ftp_rig, saved};
use super::*;
use crate::session::spec::Target;
use crate::session::test_support::LockedLogin;
use crate::session_lock::SKIP_COOLDOWN;

/// A file tab of a saved session with a stored login, connected once (the vault unlocked for
/// it), then ended by the user, with the vault locked again.
struct Case {
    protocol: &'static str,
    rig: Rig,
    login: LockedLogin,
    tab: TabId,
    _server: Box<dyn Any>,
}

impl Case {
    async fn sftp() -> Self {
        let server = SshServer::start_with_sftp(SftpFiles::new()).await;
        let login = LockedLogin::new(None, SSH_PASSWORD);
        let mut rig = Rig::with(harness_over(&server, login.slot(), Some(login.hub.clone())));
        let mut spec = sftp_spec(&server);
        if let Target::Ssh(ssh) = &mut spec.target {
            ssh.credential = Some(login.id);
        }
        let tab = rig.open(spec, None);
        Self::opened("sftp", rig, login, tab, Box::new(server)).await
    }

    async fn ftp() -> Self {
        let server = FtpServer::start(Options::plain()).await;
        let login = LockedLogin::new(Some(USER), PASSWORD);
        let mut rig = ftp_rig(Some(PASSWORD), &Arc::default());
        rig.h
            .sessions
            .set_vault(login.vault(), Some(login.hub.clone()));
        let tab = rig.open(
            saved(&server, FtpSecurity::Plain, Some(USER), Some(login.id)),
            None,
        );
        Self::opened("ftp", rig, login, tab, Box::new(server)).await
    }

    async fn opened(
        protocol: &'static str,
        rig: Rig,
        login: LockedLogin,
        tab: TabId,
        server: Box<dyn Any>,
    ) -> Self {
        let mut case = Self {
            protocol,
            rig,
            login,
            tab,
            _server: server,
        };
        case.login.request().await;
        case.login.answer_at(true, Instant::now());
        case.connected().await;
        assert_eq!(
            case.prompts(),
            0,
            "{}: the stored login signed in",
            case.protocol
        );
        case.end().await;
        case
    }

    fn prompts(&self) -> usize {
        self.rig.h.prompts_answered
    }

    async fn connected(&mut self) {
        self.rig
            .until(self.tab, |status| *status == Status::Connected)
            .await;
    }

    /// Ends the connection as the user and locks the vault again.
    async fn end(&mut self) {
        self.rig.files.disconnect(self.tab, &mut self.rig.h.windows);
        self.rig
            .until(self.tab, |status| matches!(status, Status::Down(_)))
            .await;
        self.login.lock();
    }

    fn reconnect(&mut self) {
        let _ = self.rig.files.reconnect(
            self.tab,
            &mut self.rig.h.sessions,
            &self.rig.h.effective,
            &self.rig.h.locked,
            &mut self.rig.h.windows,
        );
    }
}

async fn cases() -> [Case; 2] {
    [Case::sftp().await, Case::ftp().await]
}

/// A file tab of a session whose stored login the server refuses, connecting with the vault
/// locked, with the login to store once it is edited; the refusal takes the tab down.
async fn refused_cases() -> [(Case, Option<&'static str>, &'static str); 2] {
    let server = SshServer::start_with_sftp(SftpFiles::new()).await;
    let login = LockedLogin::new(None, "not the password");
    let mut rig = Rig::with(harness_over(&server, login.slot(), Some(login.hub.clone())));
    let mut spec = sftp_spec(&server);
    if let Target::Ssh(ssh) = &mut spec.target {
        ssh.credential = Some(login.id);
    }
    let tab = rig.open(spec, None);
    let sftp = Case {
        protocol: "sftp",
        rig,
        login,
        tab,
        _server: Box::new(server),
    };

    let server = FtpServer::start(Options::plain()).await;
    let login = LockedLogin::new(Some(USER), "not the password");
    let mut rig = ftp_rig(None, &Arc::default());
    rig.h
        .sessions
        .set_vault(login.vault(), Some(login.hub.clone()));
    let tab = rig.open(
        saved(&server, FtpSecurity::Plain, Some(USER), Some(login.id)),
        None,
    );
    let ftp = Case {
        protocol: "ftp",
        rig,
        login,
        tab,
        _server: Box::new(server),
    };
    [(sftp, None, SSH_PASSWORD), (ftp, Some(USER), PASSWORD)]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_file_tab_reconnect_signs_in_with_the_login_as_edited_after_a_refusal() {
    for (mut case, user, password) in refused_cases().await {
        case.login.request().await;
        case.login.answer_at(true, Instant::now());
        case.rig
            .until(case.tab, |status| matches!(status, Status::Down(_)))
            .await;
        let asked = case.rig.h.auth_asked.len();

        case.login.store(user, password);
        case.reconnect();
        case.connected().await;

        assert_eq!(
            case.rig.h.auth_asked.len(),
            asked,
            "{}: the edited login signed in without a prompt",
            case.protocol
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_file_tab_reconnect_asks_to_unlock_and_the_stored_login_signs_in() {
    for mut case in cases().await {
        case.reconnect();
        case.login.request().await;
        assert_eq!(case.prompts(), 0, "{}: unlock first", case.protocol);
        case.login.answer_at(true, Instant::now());
        case.connected().await;

        assert_eq!(
            case.prompts(),
            0,
            "{}: no prompt after unlocking",
            case.protocol
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn skipping_the_unlock_of_a_file_tab_reconnect_goes_on_to_one_sign_in_prompt() {
    for mut case in cases().await {
        case.reconnect();
        case.login.request().await;
        case.login.answer_at(false, Instant::now());
        case.connected().await;

        assert_eq!(case.prompts(), 1, "{}: Skip asks to sign in", case.protocol);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_file_tab_reconnect_asks_again_only_after_the_skip_cool_down() {
    let long_ago = Instant::now()
        .checked_sub(SKIP_COOLDOWN + Duration::from_secs(1))
        .expect("a clock past the cool-down");
    for mut case in cases().await {
        case.reconnect();
        case.login.request().await;
        case.login.answer_at(false, long_ago);
        case.connected().await;
        assert_eq!(case.prompts(), 1, "{}: Skip asks to sign in", case.protocol);

        // The skip above is older than the cool-down, so this reconnect asks again.
        case.end().await;
        case.reconnect();
        case.login.request().await;
        case.login.answer_at(false, Instant::now());
        case.connected().await;
        assert_eq!(
            case.prompts(),
            2,
            "{}: a skip older than the cool-down",
            case.protocol
        );

        case.end().await;
        case.reconnect();
        case.connected().await;
        assert_eq!(
            case.prompts(),
            3,
            "{}: straight to the prompt",
            case.protocol
        );
        assert!(
            !case.login.has_request(),
            "{}: a fresh skip is not asked again",
            case.protocol
        );
    }
}
