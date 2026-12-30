use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use transitus_core::logging::Secret;
use transitus_core::model::{
    CredentialChoice, FolderId, ProxyChoice, ProxyRef, RdpDisplayOverrides, RdpProtocolProfile,
    RdpSecurity, RdpSessionConfig, SshProtocolProfile, SshSessionConfig, TerminalSettings,
    VncDisplaySettings, VncProtocolProfile, VncSecurityPreference, VncSessionConfig,
};
use transitus_core::profiles::Profiles;
use transitus_core::profiles::protocol::ProtocolKind;
use transitus_core::sync::MutexExt;
use transitus_ssh::credentials::{CredentialError, CredentialProvider};
use transitus_ssh::jump::{JumpHop, ProxyChain};
use transitus_ssh::prompt::AuthPause;
use transitus_vault::{
    EntryKind, KeyringStore, MasterPasswordKek, Result as VaultResult, UnattendedKeyringKek,
    VaultEntry, VaultError,
};

use super::*;
use crate::os_session::ScriptedSource;
use crate::session::spec::ResolvingLookup;
use crate::session::transports::UnlockingCredentials;
pub(crate) use crate::widgets::test_support::log_capture::Capture;

const PASSWORD: &str = "correct horse battery";

fn detector() -> (ResumeDetector, Instant, SystemTime) {
    let (mono, wall) = (Instant::now(), SystemTime::now());
    (ResumeDetector::new(mono, wall), mono, wall)
}

/// Keyring entries by service and account.
type Entries = HashMap<(String, String), Vec<u8>>;

/// An in-memory keyring; clones share their entries.
#[derive(Clone, Default)]
struct MemoryKeyring(Arc<Mutex<Entries>>);

impl KeyringStore for MemoryKeyring {
    fn get(&self, service: &str, account: &str) -> VaultResult<Option<Secret<Vec<u8>>>> {
        let entries = self.0.lock().expect("lock");
        Ok(entries
            .get(&(service.to_owned(), account.to_owned()))
            .map(|bytes| Secret::new(bytes.clone())))
    }

    fn set(&self, service: &str, account: &str, secret: &[u8]) -> VaultResult<()> {
        let mut entries = self.0.lock().expect("lock");
        entries.insert((service.to_owned(), account.to_owned()), secret.to_vec());
        Ok(())
    }

    fn delete(&self, service: &str, account: &str) -> VaultResult<()> {
        let mut entries = self.0.lock().expect("lock");
        entries.remove(&(service.to_owned(), account.to_owned()));
        Ok(())
    }
}

fn password_kek(password: &str) -> MasterPasswordKek {
    MasterPasswordKek::for_tests(Secret::new(password.to_owned())).expect("kek")
}

/// A password vault in `dir` holding one password entry, closed again; returns the entry's id.
fn password_vault(dir: &Path) -> CredentialRef {
    let mut vault = Vault::create(dir, &password_kek(PASSWORD)).expect("create vault");
    let entry = VaultEntry::new(EntryKind::Password(Secret::new("hunter2".to_owned())));
    vault.put_entry(&entry).expect("put");
    entry.id
}

/// A keyring vault in `dir` whose key lives in `keyring`.
fn keyring_vault(dir: &Path, keyring: &MemoryKeyring) -> Vault {
    let kek = KeyringKek::with_store(Box::new(keyring.clone()), Uuid::new_v4());
    kek.provision().expect("provision");
    Vault::create(dir, &kek).expect("create vault")
}

/// A session lock over the vault in `dir`, opened (locked) as at start.
fn locked_at_start(dir: &Path) -> SessionLock {
    let start = VaultAtStart::open_with(dir, |_| panic!("a password vault never asks the keyring"));
    assert!(start.problem.is_none());
    SessionLock::new(start.vault)
}

fn attempt(lock: &SessionLock, password: &str, min_time: Duration) -> Result<(), Failure> {
    attempt_pausing(lock, password, min_time).0
}

/// [`attempt`] with the wait for the minimum time recorded instead of slept.
fn attempt_pausing(
    lock: &SessionLock,
    password: &str,
    min_time: Duration,
) -> (Result<(), Failure>, Duration) {
    let paused = std::cell::Cell::new(None);
    let result = UnlockAttempt {
        vault: lock.vault().expect("vault"),
        password: Some(Secret::new(password.to_owned())),
        min_time,
        mark: lock.lock_request.mark(),
    }
    .run_with(|pause| paused.set(Some(pause)));
    (result, paused.get().expect("the attempt asked for a pause"))
}

/// Types `password`, presses Unlock and runs the attempt the dialog asked for, the way the
/// blocking task does, then reports its end to the dialog.
fn unlock_with(lock: &mut SessionLock, password: &str) -> (Result<(), Failure>, Vec<Deferred>) {
    let _ = lock.dialog_update(vault_unlock::Message::Input(password.to_owned()));
    // The task runs nothing until iced polls it; dropping it drops the password it holds.
    let _ = lock.dialog_update(vault_unlock::Message::Unlock);
    assert!(lock.dialog.is_busy(), "an attempt was requested");
    let result = attempt(lock, password, Duration::ZERO);
    let (_, resumed) = lock.dialog_update(vault_unlock::Message::Finished(result.clone()));
    (result, resumed)
}

#[test]
fn regular_ticks_are_not_a_resume() {
    let (mut detector, mono, wall) = detector();

    for i in 1..=10u32 {
        let step = TICK_INTERVAL * i;
        assert!(detector.observe(mono + step, wall + step).is_none());
    }
}

#[test]
fn a_stalled_monotonic_clock_with_a_wall_clock_jump_is_a_resume() {
    // Linux suspend: CLOCK_MONOTONIC barely moves, the wall clock jumps.
    let (mut detector, mono, wall) = detector();

    assert_eq!(
        detector.observe(mono + TICK_INTERVAL, wall + Duration::from_secs(3600)),
        Some(Duration::from_secs(3600) - TICK_INTERVAL),
        "the time the monotonic clock missed"
    );
}

#[test]
fn a_long_gap_on_the_monotonic_clock_alone_is_a_resume() {
    let (mut detector, mono, wall) = detector();

    assert_eq!(
        detector.observe(mono + Duration::from_secs(3600), wall + TICK_INTERVAL),
        Some(Duration::ZERO)
    );
}

#[test]
fn a_backwards_wall_clock_step_is_not_a_resume() {
    let (mut detector, mono, wall) = detector();

    assert!(
        detector
            .observe(mono + TICK_INTERVAL, wall - Duration::from_secs(3600))
            .is_none()
    );
}

#[test]
fn detection_resets_after_reporting() {
    let (mut detector, mono, wall) = detector();
    let after = Duration::from_secs(3600);
    assert!(detector.observe(mono + after, wall + after).is_some());

    assert!(
        detector
            .observe(mono + after + TICK_INTERVAL, wall + after + TICK_INTERVAL)
            .is_none()
    );
}

#[test]
fn a_resume_tick_locks_an_unlocked_vault() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut lock = SessionLock::new(Some(keyring_vault(dir.path(), &MemoryKeyring::default())));
    lock.set_lock_on_screen_lock(true);
    assert_eq!(lock.state(), VaultState::Unlocked);
    let (mono, wall) = (Instant::now(), SystemTime::now());

    assert!(!lock.tick_at(mono + TICK_INTERVAL, wall + TICK_INTERVAL));
    assert!(lock.tick_at(mono + TICK_INTERVAL, wall + Duration::from_secs(3600)));

    assert_eq!(lock.state(), VaultState::Locked);
    assert!(!lock.vault_is_unlocked());
}

/// The settings a user who turned screen-lock locking off and the idle lock to never resolves
/// to under `policy`.
fn lax_user_under(
    policy: &transitus_core::settings::AdminPolicy,
) -> transitus_core::settings::EffectiveSettings {
    let user = transitus_core::settings::UserSettings {
        vault_idle_lock_minutes: None,
        lock_vault_on_screen_lock: false,
        ..transitus_core::settings::UserSettings::default()
    };
    transitus_core::settings::resolve_settings(
        policy,
        Some(&user),
        &transitus_core::settings::UserSettings::default(),
    )
    .0
}

#[test]
fn a_policy_forced_screen_lock_switch_locks_the_vault_on_resume_whatever_the_user_chose() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut lock = SessionLock::new(Some(keyring_vault(dir.path(), &MemoryKeyring::default())));
    let (mono, wall) = (Instant::now(), SystemTime::now());

    lock.apply_settings(&lax_user_under(&Default::default()));
    assert!(!lock.tick_at(mono + TICK_INTERVAL, wall + Duration::from_secs(3600)));
    assert_eq!(
        lock.state(),
        VaultState::Unlocked,
        "the user's choice stands"
    );

    lock.apply_settings(&lax_user_under(&transitus_core::settings::AdminPolicy {
        lock_vault_on_screen_lock: Some(true),
        ..Default::default()
    }));
    assert!(lock.tick_at(mono + 2 * TICK_INTERVAL, wall + Duration::from_secs(7200)));
    assert_eq!(lock.state(), VaultState::Locked);
}

#[test]
fn a_policy_idle_maximum_locks_a_vault_the_user_set_never_to_lock() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut lock = SessionLock::new(Some(keyring_vault(dir.path(), &MemoryKeyring::default())));
    lock.apply_settings(&lax_user_under(&transitus_core::settings::AdminPolicy {
        vault_idle_lock_max_minutes: Some(30),
        ..Default::default()
    }));
    let start = Instant::now();
    lock.touch_at(start);

    assert!(!lock.check_idle_at(start + 29 * MINUTE));
    assert!(lock.check_idle_at(start + 30 * MINUTE));
    assert_eq!(lock.state(), VaultState::Locked);
}

#[test]
fn locking_drops_the_vault_key_wipes_reads_and_is_idempotent() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut vault = keyring_vault(dir.path(), &MemoryKeyring::default());
    let entry = VaultEntry::new(EntryKind::Password(Secret::new("hunter2".to_owned())));
    vault.put_entry(&entry).expect("put");
    let mut lock = SessionLock::new(Some(vault));
    assert!(lock.vault_is_unlocked());

    let _ = lock.update(Message::Lock);
    assert!(!lock.vault_is_unlocked());
    assert_eq!(lock.state(), VaultState::Locked);
    let vault = lock.vault().expect("vault");
    assert!(matches!(
        vault.lock_recover().get_entry(entry.id),
        Err(VaultError::Locked)
    ));
    lock.lock();
    assert!(!lock.vault_is_unlocked());
}

#[test]
fn the_credential_ids_are_listed_without_unlocking_and_empty_without_a_vault() {
    assert!(SessionLock::new(None).credential_names().is_empty());

    let dir = tempfile::tempdir().expect("tempdir");
    let id = password_vault(dir.path());
    let lock = locked_at_start(dir.path());

    assert_eq!(lock.credential_names(), vec![CredentialName::new(id, None)]);
}

#[test]
fn without_a_vault_nothing_locks_asks_or_shows() {
    let dir = tempfile::tempdir().expect("tempdir");
    let start = VaultAtStart::open(dir.path());
    assert!(start.vault.is_none() && start.problem.is_none());
    let mut lock = SessionLock::new(start.vault);

    lock.lock();
    let _ = lock.update(Message::Tick);
    let _ = lock.update(Message::OpenUnlock);

    assert_eq!(lock.state(), VaultState::Missing);
    assert!(!lock.vault_is_unlocked());
    assert!(!lock.is_dialog_open());
    assert!(!lock.vault_slot().is_filled());
    assert!(lock.toolbar().is_none());
    let _ = lock.open_at_start();
    assert!(!lock.is_dialog_open());
}

#[test]
fn a_password_vault_opens_locked_at_start_and_asks_for_the_password() {
    let dir = tempfile::tempdir().expect("tempdir");
    password_vault(dir.path());

    let mut lock = locked_at_start(dir.path());

    assert_eq!(lock.state(), VaultState::Locked);
    assert_eq!(lock.method, UnlockMethod::Password);
    assert!(lock.toolbar().is_some());
    let _ = lock.open_at_start();
    assert!(lock.is_dialog_open());
    assert_eq!(lock.dialog.opened_by(), Some(Opened::ByUser));
}

#[test]
fn a_vault_that_cannot_be_opened_is_reported_and_left_alone() {
    let dir = tempfile::tempdir().expect("tempdir");
    let file = dir.path().join(VAULT_FILE);
    std::fs::write(&file, "schema_version = 99\nnot a vault").expect("write");

    let start = VaultAtStart::open(dir.path());

    assert!(start.vault.is_none());
    assert!(start.problem.is_some());
    let lock = SessionLock::at_start(start);
    assert_eq!(lock.state(), VaultState::Unopened);
    assert!(lock.vault_slot().is_unopened());
    assert_eq!(
        lock.vault_slot().tag_credentials(),
        TagCredentials::unknown()
    );
    assert_eq!(
        std::fs::read_to_string(&file).expect("still there"),
        "schema_version = 99\nnot a vault"
    );
}

#[test]
fn a_keyring_vault_unlocks_at_start_without_asking() {
    let dir = tempfile::tempdir().expect("tempdir");
    let keyring = MemoryKeyring::default();
    drop(keyring_vault(dir.path(), &keyring));

    let start = VaultAtStart::open_with(dir.path(), |id| {
        KeyringKek::with_store(Box::new(keyring.clone()), id)
    });
    let mut lock = SessionLock::new(start.vault);

    assert_eq!(lock.state(), VaultState::Unlocked);
    let _ = lock.open_at_start();
    assert!(!lock.is_dialog_open());
}

#[test]
fn a_keyring_vault_without_its_keyring_entry_stays_locked_without_a_dialog_at_start() {
    let dir = tempfile::tempdir().expect("tempdir");
    drop(keyring_vault(dir.path(), &MemoryKeyring::default()));

    let start = VaultAtStart::open_with(dir.path(), |id| {
        KeyringKek::with_store(Box::new(MemoryKeyring::default()), id)
    });
    let mut lock = SessionLock::new(start.vault);

    assert_eq!(lock.state(), VaultState::Locked);
    assert_eq!(lock.method, UnlockMethod::Keyring);
    let _ = lock.open_at_start();
    assert!(
        !lock.is_dialog_open(),
        "the toolbar offers the dialog instead"
    );
}

#[test]
fn a_wrong_password_keeps_the_vault_locked_and_the_right_one_unlocks_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    password_vault(dir.path());
    let mut lock = locked_at_start(dir.path());
    let _ = lock.open_at_start();

    let (result, _) = unlock_with(&mut lock, "wrong horse");
    assert_eq!(result, Err(Failure::WrongPassword));
    assert_eq!(lock.state(), VaultState::Locked);
    assert!(lock.is_dialog_open(), "the dialog asks again");

    let (result, _) = unlock_with(&mut lock, PASSWORD);
    assert_eq!(result, Ok(()));
    assert_eq!(lock.state(), VaultState::Unlocked);
    assert!(!lock.is_dialog_open());
    assert!(lock.vault_is_unlocked());
}

#[test]
fn skip_leaves_the_vault_locked() {
    let dir = tempfile::tempdir().expect("tempdir");
    password_vault(dir.path());
    let mut lock = locked_at_start(dir.path());
    let _ = lock.open_at_start();

    let _ = lock.dialog_update(vault_unlock::Message::Input(PASSWORD.to_owned()));
    let (_, resumed) = lock.dialog_update(vault_unlock::Message::Skip);

    assert!(resumed.is_empty());
    assert!(!lock.is_dialog_open());
    assert_eq!(lock.state(), VaultState::Locked);
    let _ = lock.update(Message::OpenUnlock);
    assert!(lock.is_dialog_open(), "the toolbar button opens it again");
    assert_eq!(lock.dialog.opened_by(), Some(Opened::ByUser));
}

#[test]
fn a_wrong_password_never_reaches_the_log() {
    const TYPED: &str = "Tr0ub4dor&3-typed";
    let dir = tempfile::tempdir().expect("tempdir");
    password_vault(dir.path());
    let capture = Capture::global();

    let mut lock = locked_at_start(dir.path());
    let _ = lock.open_at_start();
    let message = vault_unlock::Message::Input(TYPED.to_owned());
    tracing::debug!(?message, dialog = ?lock.dialog, "dialog message");
    let (result, _) = unlock_with(&mut lock, TYPED);
    assert_eq!(result, Err(Failure::WrongPassword));

    let logged = capture.logged();
    assert!(
        logged.contains("not unlocked"),
        "the capture works: {logged}"
    );
    assert!(!logged.contains(TYPED), "logged: {logged}");
    assert!(!logged.contains("Tr0ub4dor"), "logged: {logged}");
}

#[test]
fn an_attempt_takes_at_least_its_minimum_time_whatever_the_outcome() {
    // A password against a keyring vault fails before any key derivation, so the time spent
    // is the minimum alone.
    let dir = tempfile::tempdir().expect("tempdir");
    let mut vault = keyring_vault(dir.path(), &MemoryKeyring::default());
    vault.lock();
    let lock = SessionLock::new(Some(vault));

    let (result, pause) = attempt_pausing(&lock, "anything", Duration::ZERO);
    assert!(result.is_err());
    assert_eq!(pause, Duration::ZERO, "no delay");

    let (result, pause) = attempt_pausing(&lock, "anything", Duration::from_secs(1));
    assert!(result.is_err());
    assert!(
        pause > Duration::ZERO && pause <= Duration::from_secs(1),
        "slowed down: {pause:?}"
    );
}

/// An unlocked keyring vault with the idle lock at 15 minutes, last touched at the returned
/// instant.
fn idle_lock() -> (SessionLock, Instant, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut lock = SessionLock::new(Some(keyring_vault(dir.path(), &MemoryKeyring::default())));
    lock.set_idle_minutes(Some(15));
    let start = Instant::now();
    lock.touch_at(start);
    (lock, start, dir)
}

const MINUTE: Duration = Duration::from_secs(60);

#[test]
fn the_vault_locks_after_the_idle_time_and_user_input_postpones_it() {
    let (mut lock, start, _dir) = idle_lock();

    assert!(!lock.check_idle_at(start + 14 * MINUTE));
    lock.touch_at(start + 14 * MINUTE);
    assert!(
        !lock.check_idle_at(start + 28 * MINUTE),
        "input reset the timer"
    );
    assert_eq!(lock.state(), VaultState::Unlocked);

    assert!(lock.check_idle_at(start + 29 * MINUTE));
    assert_eq!(lock.state(), VaultState::Locked);
    assert!(!lock.vault_is_unlocked());
}

#[test]
fn a_suspend_counts_towards_the_idle_time_even_with_the_screen_lock_setting_off() {
    let (mut lock, start, _dir) = idle_lock();
    lock.set_lock_on_screen_lock(false);
    let wall = SystemTime::now();
    // Linux suspend: the monotonic clock barely moves, the wall clock jumps.
    let mono = start + TICK_INTERVAL;

    assert!(!lock.tick_at(mono, wall + TICK_INTERVAL));
    assert!(lock.tick_at(mono, wall + 20 * MINUTE), "20 minutes asleep");
    assert_eq!(lock.state(), VaultState::Locked);
}

#[test]
fn a_short_suspend_does_not_lock_on_idle() {
    let (mut lock, start, _dir) = idle_lock();
    lock.set_lock_on_screen_lock(false);
    let wall = SystemTime::now();

    assert!(!lock.tick_at(start + TICK_INTERVAL, wall + 5 * MINUTE));
    assert_eq!(lock.state(), VaultState::Unlocked);
}

#[test]
fn reading_credentials_is_not_activity() {
    let (mut lock, start, _dir) = idle_lock();
    let vault = lock.vault().expect("vault");
    let entry = VaultEntry::new(EntryKind::Password(Secret::new("hunter2".to_owned())));
    vault.lock_recover().put_entry(&entry).expect("put");

    for _ in 0..3 {
        vault.lock_recover().get_entry(entry.id).expect("read");
        let _ = lock.credential_names();
    }

    assert!(lock.check_idle_at(start + 15 * MINUTE));
}

#[test]
fn an_idle_lock_of_never_never_locks() {
    let (mut lock, start, _dir) = idle_lock();
    lock.set_idle_minutes(None);

    assert!(!lock.check_idle_at(start + 1000 * 60 * MINUTE));
    assert_eq!(lock.state(), VaultState::Unlocked);
}

#[test]
fn only_a_person_s_input_counts_and_at_most_once_a_second() {
    use iced::keyboard::{Key, Location, Modifiers, key};

    let key = iced::Event::Keyboard(keyboard::Event::KeyPressed {
        key: Key::Character("a".into()),
        modified_key: Key::Character("a".into()),
        physical_key: key::Physical::Unidentified(key::NativeCode::Unidentified),
        location: Location::Standard,
        modifiers: Modifiers::empty(),
        text: None,
        repeat: false,
    });
    let moved = iced::Event::Mouse(mouse::Event::CursorMoved {
        position: iced::Point::ORIGIN,
    });
    let resized = iced::Event::Window(iced::window::Event::Resized(iced::Size::new(1.0, 1.0)));
    let redraw = iced::Event::Window(iced::window::Event::RedrawRequested(Instant::now()));
    assert!(is_user_input(&key) && is_user_input(&moved));
    assert!(!is_user_input(&resized) && !is_user_input(&redraw));

    let throttle = InputThrottle::new();
    let start = Instant::now();
    assert!(throttle.admit(start));
    assert!(!throttle.admit(start + Duration::from_millis(500)));
    assert!(throttle.admit(start + INPUT_INTERVAL));
}

fn saved(protocol: ProtocolConfig) -> Session {
    Session {
        accent: None,
        id: SessionId::random(),
        name: "saved".into(),
        folder: Some(FolderId::random()),
        tags: Vec::new(),
        protocol,
        schema_version: Session::SCHEMA_VERSION,
        description: String::new(),
        notes: String::new(),
        protocol_profile: None,
        terminal: TerminalSettings::default(),
        order: None,
    }
}

fn save(dir: &Path, session: &Session) {
    TypedStore::<Session>::open(dir, STORE_BACKUPS)
        .expect("store")
        .save(session)
        .expect("save");
}

#[test]
fn an_rdp_connect_with_a_stored_password_waits_for_the_dialog_and_then_goes_on() {
    let dir = tempfile::tempdir().expect("tempdir");
    let vault_dir = dir.path().join("vault");
    let credential = password_vault(&vault_dir);
    let rdp = saved(ProtocolConfig::Rdp(RdpSessionConfig {
        host: "win.example".into(),
        port: Some(3389),
        display: RdpDisplayOverrides::default(),
        credential: Some(credential.into()),
        proxy: None,
        security: Some(RdpSecurity::Nla),
        connect_timeout_secs: None,
        connect_attempts: Some(3),
        channels: Default::default(),
        action_bar: None,
        action_bar_position: None,
        gateway: None,
    }));
    let ssh = saved(ProtocolConfig::Ssh(SshSessionConfig {
        credential: Some(credential.into()),
        ..SshSessionConfig::default()
    }));
    save(dir.path(), &rdp);
    save(dir.path(), &ssh);
    let mut lock = locked_at_start(&vault_dir);

    assert!(
        lock.defer_connect(Some(dir.path()), ssh.id).is_none(),
        "SSH asks when it reads the credential"
    );
    assert!(lock.defer_connect(Some(dir.path()), rdp.id).is_some());
    assert!(lock.is_dialog_open());
    assert_eq!(lock.dialog.opened_by(), Some(Opened::OnDemand));
    assert!(lock.defer_connect(Some(dir.path()), rdp.id).is_some());

    let (_, resumed) = unlock_with(&mut lock, PASSWORD);
    assert_eq!(
        resumed,
        vec![Deferred::Connect(rdp.id)],
        "once, after the unlock"
    );
    assert!(
        lock.defer_connect(Some(dir.path()), rdp.id).is_none(),
        "unlocked: connects at once"
    );

    lock.lock();
    assert!(lock.defer_connect(Some(dir.path()), rdp.id).is_some());
    let (_, resumed) = lock.dialog_update(vault_unlock::Message::Skip);
    assert_eq!(
        resumed,
        vec![Deferred::Connect(rdp.id)],
        "Skip goes on too, to the password dialog"
    );
}

fn rdp_session(credential: Option<CredentialRef>) -> Session {
    saved(ProtocolConfig::Rdp(RdpSessionConfig {
        host: "win.example".into(),
        port: Some(3389),
        display: RdpDisplayOverrides::default(),
        credential: credential.map(Into::into),
        proxy: None,
        security: Some(RdpSecurity::Nla),
        connect_timeout_secs: None,
        connect_attempts: Some(3),
        channels: Default::default(),
        action_bar: None,
        action_bar_position: None,
        gateway: None,
    }))
}

fn vnc_session(credential: Option<CredentialRef>) -> Session {
    saved(ProtocolConfig::Vnc(VncSessionConfig {
        connect_timeout_secs: None,
        connect_attempts: None,
        host: "desk.example".into(),
        port: Some(5900),
        display: VncDisplaySettings::default().into(),
        credential: credential.map(Into::into),
        proxy: None,
        action_bar: None,
        allow_cleartext_credential: None,
    }))
}

#[test]
fn tab_reconnects_and_a_restore_wait_for_one_dialog_and_go_on_once_each_in_order() {
    let dir = tempfile::tempdir().expect("tempdir");
    let vault_dir = dir.path().join("vault");
    let credential = password_vault(&vault_dir);
    let rdp = rdp_session(Some(credential));
    let vnc = vnc_session(Some(credential));
    let (tab, other) = (TabId::test(1), TabId::test(2));
    let window = window::Id::unique();
    for session in [&rdp, &vnc] {
        save(dir.path(), session);
    }
    let mut lock = locked_at_start(&vault_dir);
    let data = Some(dir.path());

    assert!(
        lock.defer(data, [rdp.id], Deferred::RdpReconnect(tab))
            .is_some()
    );
    assert!(lock.is_dialog_open());
    assert_eq!(lock.dialog.opened_by(), Some(Opened::OnDemand));
    assert!(
        lock.defer(data, [rdp.id], Deferred::RdpReconnect(tab))
            .is_some()
    );
    assert!(
        lock.defer(data, [rdp.id], Deferred::RdpRetry(other))
            .is_some()
    );
    assert!(
        lock.defer(data, [vnc.id], Deferred::VncReconnect(other))
            .is_some()
    );
    assert!(
        lock.defer(data, [vnc.id, rdp.id], Deferred::Restore(window))
            .is_some()
    );

    let (_, resumed) = unlock_with(&mut lock, PASSWORD);
    assert_eq!(
        resumed,
        vec![
            Deferred::RdpReconnect(tab),
            Deferred::RdpRetry(other),
            Deferred::VncReconnect(other),
            Deferred::Restore(window),
        ],
        "each once, in the order they asked"
    );
    assert!(
        lock.defer(data, [rdp.id], Deferred::RdpReconnect(tab))
            .is_none(),
        "unlocked: reconnects at once"
    );

    lock.lock();
    assert!(
        lock.defer(data, [vnc.id], Deferred::Restore(window))
            .is_some()
    );
    let (_, resumed) = lock.dialog_update(vault_unlock::Message::Skip);
    assert_eq!(
        resumed,
        vec![Deferred::Restore(window)],
        "Skip goes on too, to the password prompt"
    );
}

#[test]
fn nothing_waits_that_needs_no_stored_credential_from_the_locked_vault() {
    let dir = tempfile::tempdir().expect("tempdir");
    let vault_dir = dir.path().join("vault");
    let credential = password_vault(&vault_dir);
    let ssh = saved(ProtocolConfig::Ssh(SshSessionConfig {
        credential: Some(credential.into()),
        ..SshSessionConfig::default()
    }));
    let bare_rdp = rdp_session(None);
    let bare_vnc = vnc_session(None);
    for session in [&ssh, &bare_rdp, &bare_vnc] {
        save(dir.path(), session);
    }
    let mut lock = locked_at_start(&vault_dir);
    let data = Some(dir.path());
    let tab = TabId::test(1);

    assert!(
        lock.defer(data, [ssh.id], Deferred::RdpReconnect(tab))
            .is_none(),
        "SSH asks when it reads the credential"
    );
    assert!(
        lock.defer(data, [bare_rdp.id], Deferred::RdpRetry(tab))
            .is_none()
    );
    assert!(
        lock.defer(data, [bare_vnc.id], Deferred::VncReconnect(tab))
            .is_none()
    );
    assert!(
        lock.defer(data, [], Deferred::RdpReconnect(tab)).is_none(),
        "a quick tab has no saved session"
    );
    assert!(
        lock.defer(data, [SessionId::random()], Deferred::RdpReconnect(tab))
            .is_none(),
        "a deleted session"
    );
    let restore = Deferred::Restore(window::Id::unique());
    assert!(
        lock.defer(data, [ssh.id, bare_rdp.id, bare_vnc.id], restore)
            .is_none(),
        "a restore of tabs that need nothing from the vault"
    );
    assert!(
        lock.defer(None, [ssh.id], Deferred::RdpReconnect(tab))
            .is_none()
    );
    assert!(!lock.is_dialog_open());
    let _ = lock.update(Message::OpenUnlock);
    let (_, resumed) = lock.dialog_update(vault_unlock::Message::Skip);
    assert!(resumed.is_empty(), "nothing was held back");
}

/// A locked password vault with one stored password, a session lock over it and the receiver
/// of its unlock requests.
fn hub_setup(dir: &Path) -> (SessionLock, CredentialRef, mpsc::UnboundedReceiver<()>) {
    let credential = password_vault(dir);
    let mut lock = locked_at_start(dir);
    let requests = lock.hub_rx.take().expect("requests");
    (lock, credential, requests)
}

fn password_of(entry: &EntryKind) -> &str {
    match entry {
        EntryKind::Password(password) => password.expose_secret(),
        _ => panic!("not a password"),
    }
}

#[tokio::test]
async fn an_ssh_credential_read_while_locked_asks_to_unlock_and_reads_after_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut lock, credential, mut requests) = hub_setup(dir.path());
    let provider = Arc::new(UnlockingCredentials::new(
        lock.vault().expect("vault"),
        lock.unlock_hub(),
    ));
    let reading = tokio::spawn({
        let provider = provider.clone();
        async move { provider.resolve(credential).await }
    });

    requests.recv().await.expect("an unlock request");
    let _ = lock.update(Message::Requested);
    assert!(lock.is_dialog_open());
    assert_eq!(lock.dialog.opened_by(), Some(Opened::OnDemand));
    assert!(!reading.is_finished(), "the read waits for the dialog");
    let (result, _) = unlock_with(&mut lock, PASSWORD);
    assert_eq!(result, Ok(()));

    let entry = reading.await.expect("task").expect("read after the unlock");
    assert_eq!(password_of(&entry), "hunter2");
}

#[tokio::test]
async fn an_unlock_asked_for_during_authentication_pauses_its_timeout_while_it_waits() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut lock, credential, mut requests) = hub_setup(dir.path());
    let pause = AuthPause::new();
    let provider = Arc::new(
        UnlockingCredentials::new(lock.vault().expect("vault"), lock.unlock_hub())
            .with_pause(pause.clone()),
    );
    let reading = tokio::spawn({
        let provider = provider.clone();
        async move { provider.resolve(credential).await }
    });

    requests.recv().await.expect("an unlock request");
    assert!(pause.is_paused(), "the dialog waits on the user");
    let _ = lock.update(Message::Requested);
    let (result, _) = unlock_with(&mut lock, PASSWORD);
    assert_eq!(result, Ok(()));
    reading.await.expect("task").expect("read after the unlock");
    assert!(!pause.is_paused());
}

#[tokio::test]
async fn skipping_the_unlock_lets_ssh_go_on_to_the_password_prompt_and_asks_once() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut lock, credential, mut requests) = hub_setup(dir.path());
    let provider = Arc::new(UnlockingCredentials::new(
        lock.vault().expect("vault"),
        lock.unlock_hub(),
    ));
    let reading = tokio::spawn({
        let provider = provider.clone();
        async move { provider.resolve(credential).await }
    });

    requests.recv().await.expect("an unlock request");
    let _ = lock.update(Message::Requested);
    let _ = lock.dialog_update(vault_unlock::Message::Skip);

    assert!(matches!(
        reading.await.expect("task"),
        Err(CredentialError::Locked)
    ));
    assert!(matches!(
        provider.resolve(credential).await,
        Err(CredentialError::Locked)
    ));
    assert!(requests.try_recv().is_err(), "the second read did not ask");
    assert!(!lock.is_dialog_open());
}

#[tokio::test]
async fn a_request_that_finds_the_vault_unlocked_or_nobody_waiting_opens_no_dialog() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut lock, _credential, mut requests) = hub_setup(dir.path());
    let hub = lock.unlock_hub();

    // The asking task gave up before the UI saw the request.
    let gave_up = tokio::spawn({
        let hub = hub.clone();
        async move { hub.ask().await }
    });
    requests.recv().await.expect("request");
    gave_up.abort();
    let _ = gave_up.await;
    let _ = lock.update(Message::Requested);
    assert!(!lock.is_dialog_open());

    // Unlocked meanwhile: answered at once.
    lock.vault()
        .expect("vault")
        .lock_recover()
        .unlock(&password_kek(PASSWORD))
        .expect("unlock");
    lock.refresh_state();
    let asking = tokio::spawn(async move { hub.ask().await });
    requests.recv().await.expect("request");
    let _ = lock.update(Message::Requested);
    assert!(!lock.is_dialog_open());
    assert!(asking.await.expect("task"));
}

/// A read through a provider of a new registry; fails the test instead of hanging when the
/// read waits for an unlock dialog.
async fn read_without_waiting(
    lock: &SessionLock,
    credential: CredentialRef,
) -> Result<EntryKind, CredentialError> {
    let provider = UnlockingCredentials::new(lock.vault().expect("vault"), lock.unlock_hub());
    tokio::time::timeout(Duration::from_secs(5), provider.resolve(credential))
        .await
        .expect("the read waited for an unlock")
}

#[tokio::test]
async fn after_a_skip_a_new_connect_does_not_bring_the_dialog_back() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut lock, credential, mut requests) = hub_setup(dir.path());
    let first = tokio::spawn({
        let provider = UnlockingCredentials::new(lock.vault().expect("vault"), lock.unlock_hub());
        async move { provider.resolve(credential).await }
    });
    requests.recv().await.expect("an unlock request");
    let _ = lock.update(Message::Requested);
    let _ = lock.dialog_update(vault_unlock::Message::Skip);
    assert!(matches!(
        first.await.expect("task"),
        Err(CredentialError::Locked)
    ));

    // Every connect builds a new registry and so a new provider, as a retry loop does.
    for _ in 0..3 {
        assert!(matches!(
            read_without_waiting(&lock, credential).await,
            Err(CredentialError::Locked)
        ));
    }

    assert!(requests.try_recv().is_err(), "no new request");
    assert!(!lock.is_dialog_open());
    assert!(!lock.vault_is_unlocked(), "nothing unlocked without Unlock");
}

#[tokio::test]
async fn a_skip_refuses_asks_for_a_minute_and_an_unlock_ends_that_at_once() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (lock, _credential, mut requests) = hub_setup(dir.path());
    let hub = lock.unlock_hub();
    let start = Instant::now();

    // A skip nobody waited for starts nothing.
    hub.answer_at(false, start);
    let asking = tokio::spawn({
        let hub = hub.clone();
        async move { hub.ask_at(start).await }
    });
    requests.recv().await.expect("asked");
    hub.answer_at(false, start);
    assert!(!asking.await.expect("task"));

    let refused = tokio::time::timeout(
        Duration::from_secs(5),
        hub.ask_at(start + SKIP_COOLDOWN - Duration::from_secs(1)),
    )
    .await
    .expect("refused at once, not left waiting");
    assert!(!refused);
    assert!(requests.try_recv().is_err(), "refused without a request");

    hub.answer_at(true, start + Duration::from_secs(10));
    let asking = tokio::spawn({
        let hub = hub.clone();
        async move { hub.ask_at(start + Duration::from_secs(11)).await }
    });
    requests.recv().await.expect("asked after an unlock");
    hub.answer_at(true, start + Duration::from_secs(11));
    assert!(asking.await.expect("task"));
}

#[tokio::test]
async fn asks_are_allowed_again_when_the_cool_down_is_over() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (lock, _credential, mut requests) = hub_setup(dir.path());
    let hub = lock.unlock_hub();
    let start = Instant::now();
    let asking = tokio::spawn({
        let hub = hub.clone();
        async move { hub.ask_at(start).await }
    });
    requests.recv().await.expect("asked");
    hub.answer_at(false, start);
    assert!(!asking.await.expect("task"));

    let asking = tokio::spawn({
        let hub = hub.clone();
        async move { hub.ask_at(start + SKIP_COOLDOWN).await }
    });
    requests
        .recv()
        .await
        .expect("asked once the minute is over");
    hub.answer_at(false, start + SKIP_COOLDOWN);
    assert!(!asking.await.expect("task"));
}

#[test]
fn the_input_listener_runs_only_while_an_unlocked_vault_can_lock_on_idle() {
    let (mut lock, _start, _dir) = idle_lock();
    assert_eq!(lock.state(), VaultState::Unlocked);
    assert_eq!(lock.subscription().units(), 3, "tick, OS events and input");

    lock.set_idle_minutes(None);
    assert_eq!(
        lock.subscription().units(),
        2,
        "never locks: tick and OS events only"
    );

    lock.set_idle_minutes(Some(15));
    lock.lock();
    assert_eq!(
        lock.subscription().units(),
        2,
        "locked: tick and OS events only"
    );
}

/// Feeds what `source` reports to `lock` and returns after which events the vault locked.
async fn feed(lock: &mut SessionLock, source: ScriptedSource, count: usize) -> Vec<bool> {
    use iced::futures::StreamExt;
    let events: Vec<SessionEvent> = SessionEvents::watch(Box::new(source))
        .take(count)
        .collect()
        .await;
    events
        .into_iter()
        .map(|event| lock.on_session_event(event))
        .collect()
}

#[tokio::test]
async fn a_reported_screen_lock_locks_an_unlocked_vault_only_while_the_setting_is_on() {
    let dir = tempfile::tempdir().expect("tempdir");
    let keyring = MemoryKeyring::default();
    let mut lock = SessionLock::new(Some(keyring_vault(dir.path(), &keyring)));
    assert_eq!(lock.state(), VaultState::Unlocked);

    let source = ScriptedSource::new([SessionEvent::ScreenLocked]);
    assert_eq!(feed(&mut lock, source, 1).await, [false], "off by default");
    assert_eq!(lock.state(), VaultState::Unlocked);

    lock.set_lock_on_screen_lock(false);
    let source = ScriptedSource::new([SessionEvent::ScreenLocked]);
    assert_eq!(feed(&mut lock, source, 1).await, [false]);
    assert_eq!(lock.state(), VaultState::Unlocked);
    assert!(lock.vault_is_unlocked());

    lock.set_lock_on_screen_lock(true);
    let source = ScriptedSource::new([SessionEvent::ScreenLocked, SessionEvent::ScreenLocked]);
    assert_eq!(
        feed(&mut lock, source, 2).await,
        [true, false],
        "an already locked vault does not lock again"
    );
    assert_eq!(lock.state(), VaultState::Locked);
    assert!(!lock.vault_is_unlocked());
}

#[tokio::test]
async fn a_reported_suspend_locks_only_while_the_screen_lock_setting_is_on() {
    for (setting, locks) in [(false, false), (true, true)] {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut lock = SessionLock::new(Some(keyring_vault(dir.path(), &MemoryKeyring::default())));
        lock.set_lock_on_screen_lock(setting);
        let source = ScriptedSource::new([SessionEvent::Suspending]);
        assert_eq!(feed(&mut lock, source, 1).await, [locks], "{setting}");
        let expected = if locks {
            VaultState::Locked
        } else {
            VaultState::Unlocked
        };
        assert_eq!(lock.state(), expected, "{setting}");
    }
}

#[test]
fn with_the_screen_lock_setting_off_neither_a_suspend_nor_a_screen_lock_locks() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut lock = SessionLock::new(Some(keyring_vault(dir.path(), &MemoryKeyring::default())));
    lock.set_lock_on_screen_lock(false);
    for event in [SessionEvent::Suspending, SessionEvent::ScreenLocked] {
        assert!(!lock.on_session_event(event), "{event:?}");
        assert_eq!(lock.state(), VaultState::Unlocked, "{event:?}");
    }

    lock.set_lock_on_screen_lock(true);
    assert!(lock.on_session_event(SessionEvent::Suspending));
    assert_eq!(lock.state(), VaultState::Locked);
}

#[test]
fn with_the_screen_lock_setting_off_a_resume_tick_does_not_lock() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut lock = SessionLock::new(Some(keyring_vault(dir.path(), &MemoryKeyring::default())));
    lock.set_lock_on_screen_lock(false);
    let (mono, wall) = (Instant::now(), SystemTime::now());

    assert!(!lock.tick_at(mono + TICK_INTERVAL, wall + TICK_INTERVAL));
    assert!(!lock.tick_at(mono + TICK_INTERVAL, wall + Duration::from_secs(3600)));
    assert_eq!(lock.state(), VaultState::Unlocked);
}

#[test]
fn a_reported_event_without_a_vault_or_through_the_message_is_handled() {
    let mut none = SessionLock::new(None);
    assert!(!none.on_session_event(SessionEvent::Suspending));
    assert_eq!(none.state(), VaultState::Missing);

    let dir = tempfile::tempdir().expect("tempdir");
    let mut lock = SessionLock::new(Some(keyring_vault(dir.path(), &MemoryKeyring::default())));
    lock.set_lock_on_screen_lock(true);
    let _ = lock.update(Message::SessionEvent(SessionEvent::ScreenLocked));
    assert_eq!(lock.state(), VaultState::Locked);
}

#[test]
fn the_idle_check_and_input_wait_for_nothing_while_an_unlock_attempt_holds_the_vault() {
    let (mut lock, start, _dir) = idle_lock();
    let vault = lock.vault().expect("vault");
    let (done, finished) = std::sync::mpsc::channel();

    let held = vault.lock_recover();
    let checking = std::thread::spawn(move || {
        let locked = lock.check_idle_at(start + 60 * MINUTE);
        lock.touch_at(start + 61 * MINUTE);
        let _ = done.send(locked);
        lock
    });
    let outcome = finished.recv_timeout(Duration::from_secs(5));
    drop(held);

    assert_eq!(outcome, Ok(false), "skipped, not blocked or locked");
    let mut lock = checking.join().expect("thread");
    assert!(
        lock.check_idle_at(start + 60 * MINUTE),
        "checked again once the vault is free"
    );
    assert_eq!(lock.state(), VaultState::Locked);
}

#[test]
fn the_vault_is_free_while_an_attempt_waits_out_its_minimum_time() {
    let dir = tempfile::tempdir().expect("tempdir");
    password_vault(dir.path());
    let lock = locked_at_start(dir.path());
    let vault = lock.vault().expect("vault");
    let attempt = UnlockAttempt {
        vault: vault.clone(),
        password: Some(Secret::new("wrong horse".to_owned())),
        min_time: Duration::from_secs(30),
        mark: lock.lock_request.mark(),
    };

    let mut waited = None;
    let result = attempt.run_with(|wait| {
        assert!(
            vault.try_lock().is_ok(),
            "the vault was held during the wait"
        );
        waited = Some(wait);
    });

    assert_eq!(result, Err(Failure::WrongPassword));
    assert!(waited.expect("it paused") > Duration::from_secs(20));
}

/// A session lock without a vault that creates one in `{dir}/vault`, with cheap key costs and
/// an in-memory keyring.
fn without_a_vault(dir: &Path) -> SessionLock {
    let mut lock = SessionLock::new(None);
    lock.set_dirs(dir, dir, dir.join("scripts"), dir.join("vault"));
    let keyring = MemoryKeyring::default();
    lock.keks = Keks::for_tests(move |id| KeyringKek::with_store(Box::new(keyring.clone()), id));
    lock
}

/// Creates the vault through the dialog as the user does, running the creation here instead
/// of on a blocking thread.
fn create_through_the_dialog(lock: &mut SessionLock, password: &str) {
    let _ = lock.open_setup();
    assert!(lock.setup.is_open());
    let _ = lock.setup_update(vault_setup::Message::Password(password.to_owned()));
    let _ = lock.setup_update(vault_setup::Message::Confirm(password.to_owned()));
    let (_, request) = lock.setup.update(vault_setup::Message::Create);
    let Some(vault_setup::Request::Create(chosen)) = request else {
        panic!("no creation: {request:?}");
    };
    let result = lock.creation(chosen).expect("a vault folder").run();
    let _ = lock.setup_update(vault_setup::Message::Finished(result));
}

fn toolbar_buttons(lock: &SessionLock) -> usize {
    lock.toolbar().map_or(0, |toolbar| {
        crate::dialogs::keys::harness::Ui::new(toolbar)
            .focusables()
            .len()
    })
}

/// The icons the toolbar draws for the vault, which tell its state without a color.
fn toolbar_icons(lock: &SessionLock) -> Vec<Icon> {
    lock.toolbar_buttons().map_or_else(Vec::new, |buttons| {
        buttons.iter().map(|(icon, ..)| *icon).collect()
    })
}

#[test]
fn a_vault_that_cannot_be_opened_is_not_offered_to_be_created() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut lock = SessionLock::at_start(VaultAtStart {
        vault: None,
        problem: Some("the file is damaged".to_owned()),
    });
    lock.set_dirs(
        dir.path(),
        dir.path(),
        dir.path().join("scripts"),
        dir.path().join("vault"),
    );

    assert_eq!(lock.state(), VaultState::Unopened);
    assert_eq!(toolbar_icons(&lock), [Icon::TriangleAlert]);
    let ManagerOpening::Notice(notice) = lock.open_manager() else {
        panic!("the manager offers no new vault");
    };
    assert_eq!(notice, strings::vault_open_failed("the file is damaged"));
    let _ = lock.open_setup();
    assert!(!lock.setup.is_open());
    assert!(lock.credential_reader().is_unopened());
}

#[test]
fn a_vault_created_with_a_master_password_is_used_at_once_and_locks_and_unlocks_again() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut lock = without_a_vault(dir.path());
    assert_eq!(toolbar_buttons(&lock), 1, "Create vault");
    assert_eq!(toolbar_icons(&lock), [Icon::ShieldPlus]);

    create_through_the_dialog(&mut lock, PASSWORD);

    assert!(!lock.is_dialog_open());
    assert_eq!(lock.state(), VaultState::Unlocked);
    assert_eq!(lock.method, UnlockMethod::Password);
    assert!(lock.vault_slot().is_filled());
    assert!(dir.path().join("vault").join(VAULT_FILE).is_file());
    assert_eq!(toolbar_buttons(&lock), 2, "Credentials and Lock vault");
    assert_eq!(toolbar_icons(&lock), [Icon::KeyRound, Icon::LockOpen]);

    lock.lock();
    assert_eq!(lock.state(), VaultState::Locked);
    assert_eq!(toolbar_icons(&lock), [Icon::Lock]);
    let _ = lock.update(Message::OpenUnlock);
    let (result, _) = unlock_with(&mut lock, PASSWORD);
    assert_eq!(result, Ok(()));
    assert_eq!(lock.state(), VaultState::Unlocked);
}

#[test]
fn a_vault_created_while_running_reaches_slots_handed_out_before_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut lock = without_a_vault(dir.path());
    let handed_out = lock.vault_slot();
    assert!(handed_out.get().is_none());

    create_through_the_dialog(&mut lock, PASSWORD);

    let vault = handed_out.get().expect("the created vault");
    assert!(Arc::ptr_eq(&vault, &lock.vault().expect("vault")));
    assert!(vault.lock_recover().is_unlocked());
    lock.lock();
    assert!(
        !vault.lock_recover().is_unlocked(),
        "one vault, locked for every holder"
    );
}

#[tokio::test]
async fn without_a_vault_an_unlock_ask_is_refused_without_a_dialog() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut lock = without_a_vault(dir.path());
    let mut requests = lock.hub_rx.take().expect("requests");
    let hub = lock.unlock_hub();

    let asking = tokio::spawn(async move { hub.ask().await });
    requests.recv().await.expect("request");
    let _ = lock.update(Message::Requested);

    assert!(!lock.is_dialog_open());
    assert!(!asking.await.expect("task"));
}

#[test]
fn create_is_offered_only_without_a_vault_and_an_existing_one_is_never_replaced() {
    let dir = tempfile::tempdir().expect("tempdir");
    let vault_dir = dir.path().join("vault");
    password_vault(&vault_dir);
    let before = std::fs::read(vault_dir.join(VAULT_FILE)).expect("vault file");

    let mut opened = locked_at_start(&vault_dir);
    opened.set_dirs(
        dir.path(),
        dir.path(),
        dir.path().join("scripts"),
        vault_dir.clone(),
    );
    let _ = opened.open_setup();
    assert!(!opened.setup.is_open(), "there is a vault");

    // A vault the app could not open at start is still there.
    let mut lock = without_a_vault(dir.path());
    let _ = lock.open_setup();
    assert!(lock.setup.is_open());
    let (_, request) = lock.setup.update(vault_setup::Message::Create);
    assert!(request.is_none(), "nothing can be created");
    let attempt = lock
        .creation(Chosen::Password(Secret::new(PASSWORD.to_owned())))
        .expect("a vault folder");
    assert!(matches!(attempt.run(), Err(SetupFailure::Exists)));
    assert_eq!(
        std::fs::read(vault_dir.join(VAULT_FILE)).expect("vault file"),
        before
    );
}

#[test]
fn the_manager_waits_for_the_unlock_and_closes_wiping_its_form_when_the_vault_locks() {
    let dir = tempfile::tempdir().expect("tempdir");
    password_vault(dir.path());
    let mut lock = locked_at_start(dir.path());

    assert!(matches!(lock.open_manager(), ManagerOpening::Unlock(_)));
    assert!(!lock.is_manager_open());
    assert!(!lock.manager_after_unlock(), "the dialog is still open");
    let (result, _) = unlock_with(&mut lock, PASSWORD);
    assert_eq!(result, Ok(()));
    assert!(lock.manager_after_unlock());
    assert!(!lock.manager_after_unlock(), "only once");

    assert!(matches!(lock.open_manager(), ManagerOpening::Manager(_)));
    assert!(lock.is_manager_open());
    let _ = lock.manager_update(vault_manager::Message::New);
    let _ = lock.manager_update(vault_manager::Message::Name("late".to_owned()));
    let _ = lock.manager_update(vault_manager::Message::Password("typed".to_owned()));

    let _ = lock.update(Message::Lock);
    assert!(!lock.is_manager_open(), "closed, the form dropped");
    let _ = lock.manager_update(vault_manager::Message::Save);
    assert!(!lock.is_manager_open());
    assert_eq!(lock.credential_names().len(), 1, "nothing was added");

    // A skipped unlock does not bring the manager.
    assert!(matches!(lock.open_manager(), ManagerOpening::Unlock(_)));
    let _ = lock.dialog_update(vault_unlock::Message::Skip);
    assert!(!lock.manager_after_unlock());
}

/// An unlocked keyring vault with the idle lock at 15 minutes and the manager open on a form
/// with typed text, and the time of the last input.
fn manager_with_typed_text() -> (SessionLock, Instant, tempfile::TempDir) {
    let (mut lock, start, dir) = idle_lock();
    assert!(matches!(lock.open_manager(), ManagerOpening::Manager(_)));
    let _ = lock.manager_update(vault_manager::Message::New);
    let _ = lock.manager_update(vault_manager::Message::Password("typed".to_owned()));
    assert!(lock.is_manager_open());
    (lock, start, dir)
}

#[test]
fn the_idle_lock_closes_the_manager() {
    let (mut lock, start, _dir) = manager_with_typed_text();

    assert!(!lock.check_idle_at(start + 14 * MINUTE));
    assert!(lock.is_manager_open(), "not idle long enough");
    assert!(lock.check_idle_at(start + 15 * MINUTE));

    assert_eq!(lock.state(), VaultState::Locked);
    assert!(!lock.is_manager_open());
}

#[test]
fn a_resume_closes_the_manager() {
    let (mut lock, _start, _dir) = manager_with_typed_text();
    lock.set_lock_on_screen_lock(true);
    let (mono, wall) = (Instant::now(), SystemTime::now());

    assert!(!lock.tick_at(mono + TICK_INTERVAL, wall + TICK_INTERVAL));
    assert!(lock.is_manager_open());
    assert!(lock.tick_at(mono + TICK_INTERVAL, wall + Duration::from_secs(3600)));

    assert_eq!(lock.state(), VaultState::Locked);
    assert!(!lock.is_manager_open());
}

#[test]
fn a_message_arriving_after_a_lock_is_wiped_not_kept() {
    let (mut lock, _start, _dir) = manager_with_typed_text();
    let _ = lock.update(Message::Lock);
    assert!(!lock.is_manager_open());
    let before = vault_manager::wiped_bytes();

    let _ = lock.manager_update(vault_manager::Message::Password("late".to_owned()));
    let _ = lock.manager_update(vault_manager::Message::KeyPasted(Some("paste".to_owned())));
    let _ = lock.manager_update(vault_manager::Message::Name("name".to_owned()));

    assert_eq!(vault_manager::wiped_bytes() - before, 9);
    assert!(!lock.is_manager_open());
}

#[test]
fn the_manager_lock_button_locks_the_vault() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut lock = without_a_vault(dir.path());
    create_through_the_dialog(&mut lock, PASSWORD);
    assert!(matches!(lock.open_manager(), ManagerOpening::Manager(_)));

    let _ = lock.manager_update(vault_manager::Message::Lock);

    assert!(!lock.is_manager_open());
    assert_eq!(lock.state(), VaultState::Locked);
}

fn add_through_the_manager(lock: &mut SessionLock, name: &str, password: &str) {
    for message in [
        vault_manager::Message::New,
        vault_manager::Message::Name(name.to_owned()),
        vault_manager::Message::Password(password.to_owned()),
        vault_manager::Message::Save,
    ] {
        let _ = lock.manager_update(message);
    }
}

#[test]
fn pickers_show_labels_while_unlocked_and_short_ids_while_locked() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut lock = without_a_vault(dir.path());
    create_through_the_dialog(&mut lock, PASSWORD);
    let _ = lock.open_manager();
    add_through_the_manager(&mut lock, "prod bastion", "hunter2");

    let names = lock.credential_names();
    assert_eq!(names.len(), 1);
    assert_eq!(names[0].display(), "prod bastion");

    lock.lock();
    let names = lock.credential_names();
    assert_eq!(names[0].display(), strings::credential_label(names[0].id));
    assert_eq!(names[0].label(), None);
}

#[test]
fn a_credential_name_shows_its_username_after_the_name_and_never_in_debug() {
    let id = CredentialRef::random();
    let named = CredentialName::new(id, Some("prod".to_owned()))
        .with_username(Some("USERNAME-SENTINEL\u{202e}\n".to_owned()));
    assert_eq!(named.display(), "prod (USERNAME-SENTINEL)");
    assert!(!format!("{named:?}").contains("SENTINEL"));

    let unnamed = CredentialName::new(id, None).with_username(Some("alice".to_owned()));
    assert_eq!(
        unnamed.display(),
        format!("{} (alice)", strings::credential_label(id))
    );
    let blank =
        CredentialName::new(id, Some("prod".to_owned())).with_username(Some(" \t".to_owned()));
    assert_eq!(blank.display(), "prod");
}

#[test]
fn pickers_list_usernames_while_unlocked_only() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut lock = without_a_vault(dir.path());
    create_through_the_dialog(&mut lock, PASSWORD);
    let _ = lock.open_manager();
    for message in [
        vault_manager::Message::New,
        vault_manager::Message::Name("prod bastion".to_owned()),
        vault_manager::Message::Username("deploy".to_owned()),
        vault_manager::Message::Password("hunter2".to_owned()),
        vault_manager::Message::Save,
    ] {
        let _ = lock.manager_update(message);
    }

    assert_eq!(
        lock.credential_names()[0].display(),
        "prod bastion (deploy)"
    );

    lock.lock();
    let names = lock.credential_names();
    assert_eq!(names[0].display(), strings::credential_label(names[0].id));
}

#[test]
fn secrets_and_names_typed_into_the_vault_dialogs_never_reach_the_log() {
    const MASTER: &str = "MASTER-SENTINEL-password";
    const NAME: &str = "LABEL-SENTINEL";
    const SECRET: &str = "ENTRY-SENTINEL";
    let capture = Capture::global();
    let dir = tempfile::tempdir().expect("tempdir");
    let mut lock = without_a_vault(dir.path());

    create_through_the_dialog(&mut lock, MASTER);
    let _ = lock.open_manager();
    add_through_the_manager(&mut lock, NAME, SECRET);
    let id = lock.credential_names()[0].id;
    for message in [
        vault_manager::Message::Select(id),
        vault_manager::Message::Delete,
        vault_manager::Message::ConfirmDelete,
    ] {
        tracing::debug!(?message, manager = ?lock.manager, "manager message");
        let _ = lock.manager_update(message);
    }
    let typed = vault_setup::Message::Password(MASTER.to_owned());
    let names = lock.credential_names();
    tracing::debug!(?typed, setup = ?lock.setup, ?names, "setup message");

    let logged = capture.logged();
    assert!(
        logged.contains("vault created"),
        "the capture works: {logged}"
    );
    assert!(logged.contains("vault entry deleted"), "{logged}");
    assert!(!logged.contains("SENTINEL"), "logged: {logged}");
}

/// Saves `profile` in the store under `dir`, as the default of its protocol when asked.
fn save_profile<P: ProtocolKind>(dir: &Path, profile: &P, default: bool) {
    let mut profiles = Profiles::<P>::open(dir).expect("profiles");
    profiles.store.save(profile).expect("save profile");
    if default {
        profiles.set_default(Some(profile.id())).expect("default");
    }
}

fn rdp_profile_holding(credential: CredentialRef) -> RdpProtocolProfile {
    let mut profile = RdpProtocolProfile::empty("Prod RDP".to_owned());
    profile.login.credential = Some(CredentialChoice::Use(credential));
    profile
}

#[test]
fn a_credential_from_a_protocol_profile_defers_the_connect_like_one_the_session_holds() {
    let dir = tempfile::tempdir().expect("tempdir");
    let vault_dir = dir.path().join("vault");
    let credential = password_vault(&vault_dir);
    let profile = rdp_profile_holding(credential);
    save_profile(dir.path(), &profile, false);
    let mut named = rdp_session(None);
    named.protocol_profile = Some(profile.id);
    let plain = rdp_session(None);
    let mut ssh = saved(ProtocolConfig::Ssh(SshSessionConfig::default()));
    ssh.protocol_profile = Some(profile.id);
    let vnc = vnc_session(None);
    for session in [&named, &plain, &ssh, &vnc] {
        save(dir.path(), session);
    }
    let mut lock = locked_at_start(&vault_dir);
    let data = Some(dir.path());

    assert!(
        lock.defer_connect(data, named.id).is_some(),
        "the named profile holds the credential"
    );
    assert_eq!(lock.dialog.opened_by(), Some(Opened::OnDemand));
    assert!(
        lock.defer_connect(data, plain.id).is_none(),
        "a non-default profile does not reach a session that does not name it"
    );
    assert!(
        lock.defer_connect(data, ssh.id).is_none(),
        "SSH asks itself"
    );
    assert!(lock.defer_connect(data, vnc.id).is_none());

    let (_, resumed) = unlock_with(&mut lock, PASSWORD);
    assert_eq!(resumed, vec![Deferred::Connect(named.id)]);
    assert!(
        lock.defer_connect(data, named.id).is_none(),
        "unlocked: connects at once"
    );
}

#[test]
fn a_vnc_credential_the_connect_withholds_does_not_defer_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let vault_dir = dir.path().join("vault");
    let credential = password_vault(&vault_dir);
    let mut profile = VncProtocolProfile::empty("Lab VNC".to_owned());
    profile.login.credential = Some(CredentialChoice::Use(credential));
    save_profile(dir.path(), &profile, true);
    let open = vnc_session(None);
    let mut checked = vnc_session(None);
    if let ProtocolConfig::Vnc(config) = &mut checked.protocol {
        config.display.security = Some(VncSecurityPreference::Ra2);
    }
    let own = vnc_session(Some(credential));
    for session in [&open, &checked, &own] {
        save(dir.path(), session);
    }
    let mut lock = locked_at_start(&vault_dir);
    let data = Some(dir.path());

    assert!(
        lock.defer_connect(data, open.id).is_none(),
        "an inherited credential no negotiable type checks the server for is withheld"
    );
    assert!(!lock.is_dialog_open());

    assert!(
        lock.defer_connect(data, checked.id).is_some(),
        "every type checks the server: the inherited credential is used"
    );
    let (_, resumed) = lock.dialog_update(vault_unlock::Message::Skip);
    assert_eq!(resumed, vec![Deferred::Connect(checked.id)]);

    assert!(
        lock.defer_connect(data, own.id).is_some(),
        "a credential the session sets is always used"
    );
    let _ = lock.dialog_update(vault_unlock::Message::Skip);

    profile.cleartext.allow_cleartext_credential = Some(true);
    save_profile(dir.path(), &profile, true);
    assert!(
        lock.defer_connect(data, open.id).is_some(),
        "the cleartext opt-in sends it anyway"
    );
}

#[test]
fn the_default_profile_of_the_protocol_defers_a_session_that_names_none() {
    let dir = tempfile::tempdir().expect("tempdir");
    let vault_dir = dir.path().join("vault");
    let credential = password_vault(&vault_dir);
    save_profile(dir.path(), &rdp_profile_holding(credential), true);
    let rdp = rdp_session(None);
    let vnc = vnc_session(None);
    save(dir.path(), &rdp);
    save(dir.path(), &vnc);
    let mut lock = locked_at_start(&vault_dir);

    assert!(lock.defer_connect(Some(dir.path()), rdp.id).is_some());
    assert!(
        lock.defer_connect(Some(dir.path()), vnc.id).is_none(),
        "the RDP default is not the VNC one"
    );
}

#[tokio::test]
async fn a_jump_host_from_a_profile_reads_its_credential_through_the_unlock_path() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut lock, credential, mut requests) = hub_setup(&dir.path().join("vault"));
    let jump = saved(ProtocolConfig::Ssh(SshSessionConfig {
        host: "jump.lan".into(),
        credential: Some(credential.into()),
        proxy: Some(ProxyChoice::Direct),
        ..SshSessionConfig::default()
    }));
    let target = saved(ProtocolConfig::Ssh(SshSessionConfig {
        host: "target.lan".into(),
        ..SshSessionConfig::default()
    }));
    let mut profile = SshProtocolProfile::empty("Through the jump".to_owned());
    profile.connect_through.connect_through = Some(ProxyChoice::Via(ProxyRef::Session(jump.id)));
    save_profile(dir.path(), &profile, true);
    let sessions: HashMap<SessionId, Session> = [&jump, &target]
        .into_iter()
        .map(|session| (session.id, session.clone()))
        .collect();
    let profiles = transitus_core::profiles::ProtocolProfileSet::load(
        dir.path(),
        &transitus_core::profiles::PolicyBaseline::default(),
    );

    let chain = ProxyChain::resolve(target.id, &ResolvingLookup::new(&sessions, &profiles))
        .expect("a chain through the profile's jump host");

    let [JumpHop::Ssh(hop)] = chain.hops() else {
        panic!("{chain:?}");
    };
    assert_eq!(hop.credential, Some(credential));
    let provider = Arc::new(UnlockingCredentials::new(
        lock.vault().expect("vault"),
        lock.unlock_hub(),
    ));
    let reading = tokio::spawn({
        let hop_credential = hop.credential.expect("hop credential");
        async move { provider.resolve(hop_credential).await }
    });
    requests.recv().await.expect("an unlock request");
    let _ = lock.update(Message::Requested);
    assert!(lock.is_dialog_open());
    let (result, _) = unlock_with(&mut lock, PASSWORD);
    assert_eq!(result, Ok(()));
    let entry = reading.await.expect("task").expect("read after the unlock");
    assert_eq!(password_of(&entry), "hunter2");
}

mod sources;

/// Opens the unlock dialog, types `password` and presses Unlock. The attempt the blocking task
/// would run is returned instead.
fn press_unlock(lock: &mut SessionLock, password: &str) -> UnlockAttempt {
    let _ = lock.update(Message::OpenUnlock);
    let _ = lock.dialog_update(vault_unlock::Message::Input(password.to_owned()));
    let _ = lock.dialog_update(vault_unlock::Message::Unlock);
    assert!(lock.dialog.is_busy(), "an attempt was requested");
    UnlockAttempt {
        vault: lock.vault().expect("vault"),
        password: Some(Secret::new(password.to_owned())),
        min_time: Duration::ZERO,
        mark: lock.attempt_mark,
    }
}

fn locked_again() -> Failure {
    Failure::Other(strings::VAULT_UNLOCK_LOCKED_AGAIN.to_owned())
}

/// The vault holds no key any more, which a pending request alone does not show.
fn assert_locked(lock: &SessionLock) {
    assert!(!lock.lock_request.pending(), "the lock is still due");
    assert!(!lock.vault_is_unlocked());
    assert_eq!(lock.state(), VaultState::Locked);
}

#[test]
fn a_screen_lock_during_an_unlock_attempt_leaves_the_vault_locked() {
    let dir = tempfile::tempdir().expect("tempdir");
    password_vault(dir.path());
    let mut lock = locked_at_start(dir.path());
    lock.set_lock_on_screen_lock(true);

    // Before the attempt gets hold of the vault.
    let attempt = press_unlock(&mut lock, PASSWORD);
    assert!(lock.on_session_event(SessionEvent::ScreenLocked));
    let result = attempt.run_with(|_| {});
    assert_eq!(result, Err(locked_again()));
    let _ = lock.dialog_update(vault_unlock::Message::Finished(result));
    assert_locked(&lock);
    assert!(lock.dialog.is_open(), "it can be tried again");

    // While the attempt waits out its minimum time, with the vault already open.
    let attempt = press_unlock(&mut lock, PASSWORD);
    let result = attempt.run_with(|_| {
        assert!(lock.vault_is_unlocked());
        assert!(lock.on_session_event(SessionEvent::ScreenLocked));
    });
    assert_eq!(result, Err(locked_again()));
    assert_locked(&lock);
    let _ = lock.dialog_update(vault_unlock::Message::Finished(result));

    // After the attempt ended, before the dialog hears of it.
    let result = press_unlock(&mut lock, PASSWORD).run_with(|_| {});
    assert_eq!(result, Ok(()));
    assert!(lock.on_session_event(SessionEvent::Suspending));
    let _ = lock.dialog_update(vault_unlock::Message::Finished(result));
    assert_locked(&lock);
    assert!(lock.dialog.is_open() && !lock.dialog.is_busy());
}

#[test]
fn with_the_setting_off_a_screen_lock_during_an_attempt_does_nothing() {
    let dir = tempfile::tempdir().expect("tempdir");
    password_vault(dir.path());
    let mut lock = locked_at_start(dir.path());
    lock.set_lock_on_screen_lock(false);

    let attempt = press_unlock(&mut lock, PASSWORD);
    assert!(!lock.on_session_event(SessionEvent::ScreenLocked));
    let result = attempt.run_with(|_| {});
    assert_eq!(result, Ok(()));
    let _ = lock.dialog_update(vault_unlock::Message::Finished(result));

    assert_eq!(lock.state(), VaultState::Unlocked);
}

#[test]
fn a_screen_lock_during_a_vault_creation_leaves_the_new_vault_locked() {
    // Before the creation ends, and between its end and the dialog hearing of it.
    for after_it_ended in [false, true] {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut lock = without_a_vault(dir.path());
        lock.set_lock_on_screen_lock(true);
        assert!(!lock.on_session_event(SessionEvent::ScreenLocked));
        let _ = lock.open_setup();
        let _ = lock.setup_update(vault_setup::Message::Password(PASSWORD.to_owned()));
        let _ = lock.setup_update(vault_setup::Message::Confirm(PASSWORD.to_owned()));
        let (_, request) = lock.setup.update(vault_setup::Message::Create);
        let Some(vault_setup::Request::Create(chosen)) = request else {
            panic!("no creation: {request:?}");
        };
        let creation = lock.creation(chosen).expect("a vault folder");

        let result = if after_it_ended {
            let result = creation.run();
            assert!(lock.on_session_event(SessionEvent::ScreenLocked));
            result
        } else {
            assert!(lock.on_session_event(SessionEvent::ScreenLocked));
            creation.run()
        };
        let _ = lock.setup_update(vault_setup::Message::Finished(result));

        assert_locked(&lock);
        assert!(!lock.setup.is_open(), "the vault was created");
        let result = press_unlock(&mut lock, PASSWORD).run_with(|_| {});
        let _ = lock.dialog_update(vault_unlock::Message::Finished(result));
        assert_eq!(lock.state(), VaultState::Unlocked);
    }
}

#[test]
fn locking_while_the_vault_is_busy_returns_at_once_and_shows_locked() {
    let (mut lock, start, _dir) = manager_with_typed_text();
    let vault = lock.vault().expect("vault");
    let held = vault.lock().expect("hold the vault");
    let (done, finished) = std::sync::mpsc::channel();
    let locking = std::thread::spawn(move || {
        let _ = lock.update(Message::Lock);
        let _ = done.send(lock.state());
        lock
    });
    let state = finished.recv_timeout(Duration::from_secs(5));
    drop(held);

    assert_eq!(state, Ok(VaultState::Locked));
    let mut lock = locking.join().expect("thread");
    assert!(!lock.is_manager_open());
    assert!(lock.lock_request.pending(), "nothing locked it yet");
    lock.tick_at(start, SystemTime::now());
    assert_locked(&lock);
}

/// An in-memory keyring whose reads ask for a lock of the vault.
struct LockingKeyring(MemoryKeyring, LockRequest);

impl KeyringStore for LockingKeyring {
    fn get(&self, service: &str, account: &str) -> VaultResult<Option<Secret<Vec<u8>>>> {
        self.1.ask();
        self.0.get(service, account)
    }

    fn set(&self, service: &str, account: &str, secret: &[u8]) -> VaultResult<()> {
        self.0.set(service, account, secret)
    }

    fn delete(&self, service: &str, account: &str) -> VaultResult<()> {
        self.0.delete(service, account)
    }
}

#[test]
fn a_lock_during_a_rotation_locks_when_the_rotation_ends() {
    let dir = tempfile::tempdir().expect("tempdir");
    let keyring = MemoryKeyring::default();
    let mut vault = keyring_vault(dir.path(), &keyring);
    let entry = VaultEntry::new(EntryKind::Password(Secret::new("hunter2".to_owned())));
    vault.put_entry(&entry).expect("put");
    let mut lock = SessionLock::new(Some(vault));
    let _ = lock.open_manager();
    let request = lock.lock_request.clone();
    let shared = keyring.clone();
    let keks = Keks::for_tests(move |id| {
        KeyringKek::with_store(
            Box::new(LockingKeyring(shared.clone(), request.clone())),
            id,
        )
    });

    let vault = lock.vault().expect("vault");
    let result = vault_manager::Rotation::through_the_keyring().run(&vault, &keks);
    assert_eq!(result, Ok(()));
    assert!(!lock.lock_request.pending(), "locked before the UI knows");
    lock.refresh_state();
    let _ = lock.manager_update(vault_manager::Message::Rotated(result));

    assert_locked(&lock);
    assert_eq!(
        lock.take_notice().as_deref(),
        Some(strings::VAULT_MANAGER_ROTATED)
    );
    let mut vault = vault.lock_recover();
    let kek = KeyringKek::with_store(Box::new(keyring), vault.id());
    vault.unlock(&kek).expect("unlock");
    assert!(!vault.rotation_pending().expect("header"));
    assert!(vault.get_entry(entry.id).is_ok());
}

#[test]
fn a_rotation_that_ends_with_the_manager_closed_and_the_vault_open_is_a_notice() {
    let dir = tempfile::tempdir().expect("tempdir");
    let keyring = MemoryKeyring::default();
    let vault = keyring_vault(dir.path(), &keyring);
    let mut lock = SessionLock::new(Some(vault));
    let vault = lock.vault().expect("vault");
    let keks = Keks::for_tests(move |id| KeyringKek::with_store(Box::new(keyring.clone()), id));
    let rotate = || vault_manager::Rotation::through_the_keyring().run(&vault, &keks);
    let mut told = |result| {
        let _ = lock.manager_update(vault_manager::Message::Rotated(result));
        assert_eq!(lock.state(), VaultState::Unlocked);
        lock.take_notice()
    };

    let interrupted = vault_manager::KeyFailure::Interrupted;
    assert_eq!(
        told(Err(interrupted.clone())),
        Some(strings::vault_key_failed_locked(&interrupted))
    );

    // A file that is no entry stops the rotation half-way.
    let bad = dir
        .path()
        .join("entries")
        .join(format!("{}.toml", Uuid::new_v4()));
    std::fs::create_dir_all(dir.path().join("entries")).expect("entries");
    std::fs::write(&bad, b"not an entry").expect("write");
    let failure = rotate().expect_err("the bad file stops it");
    assert_eq!(
        told(Err(failure.clone())),
        Some(strings::vault_rotation_unfinished(&failure))
    );

    std::fs::remove_file(bad).expect("remove");
    assert_eq!(
        told(rotate()),
        Some(strings::VAULT_MANAGER_ROTATED.to_owned())
    );
}

/// Marks `lock` as rotating; the task that would run the rotation is dropped.
fn start_rotation(lock: &mut SessionLock) -> Arc<Mutex<Vault>> {
    let vault = lock.vault().expect("vault");
    let rotation = vault_manager::Rotation::through_the_keyring();
    let _ = lock.rotate_key(rotation, vault.clone());
    vault
}

#[test]
fn credentials_are_listed_without_waiting_for_a_rotation() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut lock = without_a_vault(dir.path());
    create_through_the_dialog(&mut lock, PASSWORD);
    let _ = lock.open_manager();
    add_through_the_manager(&mut lock, "prod bastion", "hunter2");
    let vault = start_rotation(&mut lock);
    let held = vault.lock().expect("hold the vault");

    // This thread holds the vault: a listing that waited for it would never return.
    let names = lock.credential_names();
    assert_eq!(names.len(), 1, "listed before the rotation started");
    assert_eq!(names[0].display(), strings::credential_label(names[0].id));
    assert!(!lock.take_unlisted(), "still rotating");
    drop(held);
    assert!(
        !lock.take_unlisted(),
        "free, but the rotation has not ended"
    );

    let _ = lock.manager_update(vault_manager::Message::Rotated(Ok(())));
    assert!(lock.take_unlisted(), "the names can be read again");
    assert!(!lock.take_unlisted(), "once");
    assert_eq!(lock.credential_names()[0].display(), "prod bastion");
}

#[test]
fn a_closed_manager_opens_again_only_when_the_rotation_ended() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut lock = without_a_vault(dir.path());
    create_through_the_dialog(&mut lock, PASSWORD);
    let vault = start_rotation(&mut lock);
    let held = vault.lock().expect("hold the vault");

    let ManagerOpening::Notice(notice) = lock.open_manager() else {
        panic!("the manager would wait for the vault");
    };
    assert_eq!(notice, strings::VAULT_MANAGER_ROTATING);
    assert!(!lock.is_manager_open());
    drop(held);

    let failed = Err(vault_manager::KeyFailure::Interrupted);
    let _ = lock.manager_update(vault_manager::Message::Rotated(failed));
    assert!(matches!(lock.open_manager(), ManagerOpening::Manager(_)));
    // A manager that is open is still brought forward.
    start_rotation(&mut lock);
    assert!(matches!(lock.open_manager(), ManagerOpening::Manager(_)));
}

#[test]
fn a_lock_during_a_password_change_locks_when_the_change_ends() {
    let dir = tempfile::tempdir().expect("tempdir");
    let keyring = MemoryKeyring::default();
    let mut vault = keyring_vault(dir.path(), &keyring);
    let vault_id = vault.id();
    let unattended = UnattendedKeyringKek::with_store(Box::new(keyring.clone()), vault_id);
    unattended.provision().expect("provision");
    vault.enroll(&unattended).expect("enroll");
    let mut lock = SessionLock::new(Some(vault));
    let _ = lock.open_manager();
    let retired = Arc::new(Mutex::new(Vec::new()));
    let seen = retired.clone();
    lock.manager = VaultManager::with_retire(move |id| {
        seen.lock_recover().push(id);
        Ok(())
    });
    let vault = lock.vault().expect("vault");
    // Reading the old key asks for the lock, so it comes in the middle of the change.
    let old = KeyringKek::with_store(
        Box::new(LockingKeyring(keyring, lock.lock_request.clone())),
        vault_id,
    );
    let new = password_kek(PASSWORD);

    let result = vault_manager::Change::switch(&vault, &old, &new);
    assert!(result.is_ok(), "{result:?}");
    assert!(!lock.lock_request.pending(), "locked before the UI knows");
    lock.refresh_state();
    assert_locked(&lock);

    let id = vault_manager::ChangeId::unique();
    let _ = lock.manager_update(vault_manager::Message::PasswordChanged(id, result));

    assert_eq!(
        lock.take_notice().as_deref(),
        Some(strings::VAULT_MANAGER_PASSWORD_CHANGED_UNATTENDED)
    );
    assert_eq!(
        *retired.lock_recover(),
        [vault_id],
        "the keyring entry of the dropped slot is still deleted"
    );
    let mut vault = vault.lock_recover();
    vault.unlock(&new).expect("the new password opens it");
}

/// An in-memory keyring that notes on each read whether another thread could use the vault.
struct VaultProbe {
    entries: MemoryKeyring,
    vault: Arc<Mutex<Vault>>,
    free: Arc<Mutex<Vec<bool>>>,
}

impl KeyringStore for VaultProbe {
    fn get(&self, service: &str, account: &str) -> VaultResult<Option<Secret<Vec<u8>>>> {
        let free = self.vault.try_lock().is_ok();
        self.free.lock_recover().push(free);
        self.entries.get(service, account)
    }

    fn set(&self, service: &str, account: &str, secret: &[u8]) -> VaultResult<()> {
        self.entries.set(service, account, secret)
    }

    fn delete(&self, service: &str, account: &str) -> VaultResult<()> {
        self.entries.delete(service, account)
    }
}

#[test]
fn the_vault_is_free_while_a_password_change_derives_keys() {
    let dir = tempfile::tempdir().expect("tempdir");
    let keyring = MemoryKeyring::default();
    let vault = keyring_vault(dir.path(), &keyring);
    let vault_id = vault.id();
    let vault = Arc::new(Mutex::new(vault));
    let free = Arc::default();
    let probe = VaultProbe {
        entries: keyring,
        vault: vault.clone(),
        free: Arc::clone(&free),
    };
    let old = KeyringKek::with_store(Box::new(probe), vault_id);

    let result = vault_manager::Change::switch(&vault, &old, &password_kek(PASSWORD));

    assert!(result.is_ok(), "{result:?}");
    assert_eq!(*free.lock_recover(), [true]);
}

/// Opens the credential manager, types a change of the master password and saves it; the change
/// the blocking task would run is returned instead.
fn press_change_password(lock: &mut SessionLock, new: &str) -> vault_manager::Change {
    assert!(matches!(lock.open_manager(), ManagerOpening::Manager(_)));
    let vault = lock.vault().expect("vault");
    for message in [
        vault_manager::Message::ChangePassword,
        vault_manager::Message::Current(PASSWORD.to_owned()),
        vault_manager::Message::NewPassword(new.to_owned()),
        vault_manager::Message::ConfirmPassword(new.to_owned()),
    ] {
        let _ = lock.manager_update(message);
    }
    let (_, request) = lock
        .manager
        .update(vault_manager::Message::Save, &vault, None);
    match request {
        Some(vault_manager::Request::ChangePassword(change)) => change,
        other => panic!("no password change: {other:?}"),
    }
}

#[test]
fn a_password_change_that_ends_with_the_manager_closed_and_the_vault_open_is_a_notice() {
    let dir = tempfile::tempdir().expect("tempdir");
    password_vault(dir.path());
    let mut lock = locked_at_start(dir.path());
    lock.keks = Keks::for_tests(KeyringKek::new);
    let _ = lock.update(Message::OpenUnlock);
    assert_eq!(unlock_with(&mut lock, PASSWORD).0, Ok(()));
    let vault = lock.vault().expect("vault");
    let changed = Some(strings::VAULT_MANAGER_PASSWORD_CHANGED.to_owned());
    let failed = Some(strings::vault_key_failed_locked(
        &vault_manager::KeyFailure::WrongPassword,
    ));

    // The second one finds the password the first one set.
    for (now, told) in [(PASSWORD, changed), ("another long password", failed)] {
        let change = press_change_password(&mut lock, "another long password");
        let id = change.id();
        lock.lock();
        assert_locked(&lock);
        assert!(!lock.is_manager_open());
        let unlocked = vault.lock_recover().unlock(&password_kek(now));
        unlocked.expect("unlock again");
        lock.refresh_state();
        assert_eq!(lock.state(), VaultState::Unlocked);

        let result = change.run(&vault, &lock.keks);
        let _ = lock.manager_update(vault_manager::Message::PasswordChanged(id, result));

        assert_eq!(lock.take_notice(), told);
        assert_eq!(lock.state(), VaultState::Unlocked, "the vault stays open");
        assert!(!lock.is_manager_open());
    }
}

#[test]
fn no_credential_is_read_between_a_lock_request_and_the_lock() {
    let dir = tempfile::tempdir().expect("tempdir");
    let id = password_vault(dir.path());
    let mut lock = locked_at_start(dir.path());
    assert_eq!(attempt(&lock, PASSWORD, Duration::ZERO), Ok(()));
    lock.refresh_state();
    assert_eq!(lock.credential_names().len(), 1);
    let vault = lock.vault().expect("vault");
    let held = vault.lock().expect("hold the vault");

    lock.lock();

    assert!(matches!(held.get_entry(id), Err(VaultError::Locked)));
    // This thread holds the vault: a listing that waited for it would never return.
    let names = lock.credential_names();
    assert_eq!(names.iter().map(|name| name.id).collect::<Vec<_>>(), [id]);
    assert!(!lock.take_unlisted(), "still busy");
    drop(held);
    assert!(matches!(
        vault.lock_recover().get_entry(id),
        Err(VaultError::Locked)
    ));
    lock.refresh_state();
    assert!(lock.take_unlisted(), "the names can be read again");
    assert!(!lock.take_unlisted(), "once");
}

#[test]
fn a_new_unlock_attempt_after_a_lock_request_opens_the_vault() {
    let dir = tempfile::tempdir().expect("tempdir");
    password_vault(dir.path());
    let mut lock = locked_at_start(dir.path());
    assert_eq!(attempt(&lock, PASSWORD, Duration::ZERO), Ok(()));
    lock.refresh_state();
    let vault = lock.vault().expect("vault");
    let held = vault.lock().expect("hold the vault");
    lock.lock();
    drop(held);
    assert!(lock.lock_request.pending());

    let result = press_unlock(&mut lock, PASSWORD).run_with(|_| {});
    assert_eq!(result, Ok(()));
    let _ = lock.dialog_update(vault_unlock::Message::Finished(result));

    assert_eq!(lock.state(), VaultState::Unlocked);
    assert!(lock.vault_is_unlocked());
    lock.tick_at(Instant::now(), SystemTime::now());
    assert_eq!(
        lock.state(),
        VaultState::Unlocked,
        "nothing is due any more"
    );
}

#[test]
fn a_wrong_password_after_a_lock_request_leaves_the_vault_locked() {
    let dir = tempfile::tempdir().expect("tempdir");
    password_vault(dir.path());
    let mut lock = locked_at_start(dir.path());
    assert_eq!(attempt(&lock, PASSWORD, Duration::ZERO), Ok(()));
    lock.refresh_state();
    let vault = lock.vault().expect("vault");
    let held = vault.lock().expect("hold the vault");
    lock.lock();
    drop(held);

    let result = press_unlock(&mut lock, "wrong horse").run_with(|_| {});
    assert_eq!(result, Err(Failure::WrongPassword));
    let _ = lock.dialog_update(vault_unlock::Message::Finished(result));

    assert_locked(&lock);
}

#[test]
fn a_suspend_while_the_vault_is_busy_still_counts_toward_the_idle_time() {
    let (mut lock, start, _dir) = idle_lock();
    lock.set_lock_on_screen_lock(false);
    let wall = SystemTime::now();
    let mono = start + TICK_INTERVAL;
    let vault = lock.vault().expect("vault");
    let held = vault.lock().expect("hold the vault");

    assert!(!lock.tick_at(mono, wall + 20 * MINUTE), "20 minutes asleep");
    assert_eq!(lock.state(), VaultState::Unlocked);
    drop(held);

    assert!(lock.tick_at(mono + TICK_INTERVAL, wall + 20 * MINUTE + TICK_INTERVAL));
    assert_locked(&lock);
}
